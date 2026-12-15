//! The directory (spec/06): host users, their identity keys, device credentials and KeyPackages.
//!
//! It knows nothing about groups, queues or mailboxes beyond the mailbox inside each KeyPackage, and it
//! never shares a database, credentials or logs with the delivery service (spec/05 §5.10). It can't
//! make a device credential valid: it doesn't hold any identity key.

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Bytes,
    extract::{FromRequestParts, Path, Query, State},
    http::{request::Parts, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{SigningKey, VerifyingKey};
use jsonwebtoken::jwk::JwkSet;
use openmls::prelude::{Credential, CredentialType, KeyPackageIn, ProtocolVersion};
use openmls_libcrux_crypto::CryptoProvider;
use serde::Deserialize;
use serde_json::{json, Value};
use sigilo_proto::mls::{self, DeviceCredential, DeviceRevocationTbs, HostRemovalTbs};
use sqlx::PgPool;
use tls_codec::{Deserialize as _, Serialize as _, VLBytes};

const DAY: u64 = 86_400;
/// What a KeyPackage must have left to be handed out (spec/04 §4.5): made at least a day ago, valid for 31 more days.
const MIN_AGE: u64 = DAY;
const MIN_REMAINING: u64 = 31 * DAY;
const MAX_STOCK_PER_DEVICE: i64 = 1_000;
const REPLACE_LOGIN_MAX_AGE: u64 = 600;
/// How far in the future a device credential's `issued_at` may be.
const ISSUED_AT_SKEW: u64 = 300;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock after 1970").as_secs()
}

/// Who may fetch whose keys: the host's decision (spec/06 §6.7).
///
pub trait Policy: Send + Sync {
    fn fetch_keys<'a>(&'a self, requester: &'a str, target: &'a str)
        -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
}

/// With the host's policy URL, its answer decides (spec/06 §6.7); a host that doesn't answer in time denies.
impl Policy for sigilo_webhook::Webhook {
    fn fetch_keys<'a>(
        &'a self,
        requester: &'a str,
        target: &'a str,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            self.ask(&json!({ "action": "fetch_keys", "requester": requester, "target": target })).await.allow
        })
    }
}

/// Without a webhook, everyone may (spec/06 §6.7).
pub struct AllowAll;

impl Policy for AllowAll {
    fn fetch_keys<'a>(&'a self, _: &'a str, _: &'a str) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async { true })
    }
}

#[derive(Clone)]
pub struct Config {
    /// The `aud` the host's JWTs must have.
    pub audience: String,
    pub issuer: Option<String>,
    /// The host's signing keys, which can be refreshed while it runs.
    pub jwks: sigilo_hostjwt::Jwks,
    /// Shared with the host, for its removals (spec/06 §6.8).
    pub hmac_key: Vec<u8>,
    /// Signs host removals (spec/01 §1.6).
    pub host_removal_key: SigningKey,
    /// The `amr` values that count as a second factor.
    pub mfa_values: Vec<String>,
    /// Claims of other users' KeyPackages per requester and hour.
    pub claims_per_hour: i32,
    pub policy: Arc<dyn Policy>,
    /// The token issuer's base URL. With it, `GET /v0/token-keys` mirrors the issuer's keys to everyone,
    /// the same list for all and without a login, so the issuer can't give one user a key of their own
    /// (spec/07 §7.5).
    pub token_issuer: Option<String>,
}

impl Config {
    pub fn new(audience: String, jwks: JwkSet, hmac_key: Vec<u8>, host_removal_key: SigningKey) -> Self {
        Self {
            audience,
            issuer: None,
            jwks: sigilo_hostjwt::Jwks::new(jwks),
            hmac_key,
            host_removal_key,
            mfa_values: vec!["mfa".into()],
            claims_per_hour: 200,
            policy: Arc::new(AllowAll),
            token_issuer: None,
        }
    }
}

#[derive(Clone)]
struct AppState {
    pool: PgPool,
    config: Arc<Config>,
    mirror: Arc<tokio::sync::Mutex<Option<(Instant, Value)>>>,
}

/// How long the mirrored list is served before asking the issuer again.
const MIRROR_TTL: Duration = Duration::from_secs(60);

/// Creates the tables and returns the router.
pub async fn app(pool: PgPool, config: Config) -> Result<Router, sqlx::Error> {
    sqlx::raw_sql(include_str!("schema.sql")).execute(&pool).await?;
    Ok(Router::new()
        .route("/v0/register", post(register))
        .route("/v0/me/identity", put(set_identity))
        .route("/v0/me/devices", post(register_device))
        .route("/v0/me/revocations", post(revoke))
        .route("/v0/me/devices/{device_id}/key-packages", put(put_key_packages))
        .route("/v0/me/devices/{device_id}/key-packages/count", get(count_key_packages))
        .route("/v0/users/{user_id}/devices", get(devices))
        .route("/v0/users/{user_id}/key-packages/claim", post(claim))
        .route("/v0/lookup", get(lookup))
        .route("/v0/host/removals", post(host_removal))
        .route("/v0/host-removal-key", get(host_removal_key))
        .route("/v0/removals", get(removals))
        .route("/v0/token-keys", get(token_keys))
        .with_state(AppState { pool, config: Arc::new(config), mirror: Arc::default() }))
}

// ---- errors and encodings

#[derive(Debug)]
pub struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(_: sqlx::Error) -> Self {
        // Nothing that names a user goes to a log (spec/06 §6.6).
        eprintln!("database error");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

type Api<T> = Result<T, ApiError>;

fn bad(reason: &'static str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, reason)
}

fn forbidden(reason: &'static str) -> ApiError {
    ApiError(StatusCode::FORBIDDEN, reason)
}

fn conflict(reason: &'static str) -> ApiError {
    ApiError(StatusCode::CONFLICT, reason)
}

fn not_found(reason: &'static str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, reason)
}

fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode(text: &str) -> Api<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).map_err(|_| bad("not base64url"))
}

fn id16(text: &str) -> Api<[u8; 16]> {
    decode(text)?.try_into().map_err(|_| bad("an ID is 16 bytes"))
}

/// A structure in its TLS encoding, in base64url (spec/06 §6.1).
fn tls<T: tls_codec::Deserialize>(text: &str) -> Api<T> {
    T::tls_deserialize_exact(decode(text)?).map_err(|_| bad("malformed structure"))
}

fn tls_out(value: &impl tls_codec::Serialize) -> String {
    encode(&value.tls_serialize_detached().expect("in-memory serialization"))
}

fn public_key(text: &str) -> Api<Vec<u8>> {
    let key: VLBytes = tls(text)?;
    let valid = <[u8; 32]>::try_from(key.as_slice()).is_ok_and(|k| VerifyingKey::from_bytes(&k).is_ok());
    if valid {
        Ok(key.as_slice().to_vec())
    } else {
        Err(bad("not an Ed25519 public key"))
    }
}

// ---- the host's JWT

/// Who the host's JWT says is calling.
struct Authed(sigilo_hostjwt::Authed);

impl std::ops::Deref for Authed {
    type Target = sigilo_hostjwt::Authed;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Config {
    fn verify(&self, token: &str) -> Option<Authed> {
        sigilo_hostjwt::verify(&self.jwks.current(), &self.audience, self.issuer.as_deref(), token).map(Authed)
    }
}

impl FromRequestParts<AppState> for Authed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(ApiError(StatusCode::UNAUTHORIZED, "no token"))?;
        state.config.verify(token).ok_or(ApiError(StatusCode::UNAUTHORIZED, "invalid token"))
    }
}

struct User {
    id: [u8; 16],
    identity_key: Option<Vec<u8>>,
}

impl AppState {
    /// The caller, who must have registered.
    async fn user(&self, auth: &Authed) -> Api<User> {
        let row: Option<(Vec<u8>, Option<Vec<u8>>)> =
            sqlx::query_as("SELECT user_id, identity_key FROM users WHERE subject = $1")
                .bind(&auth.subject)
                .fetch_optional(&self.pool)
                .await?;
        let (id, identity_key) = row.ok_or(forbidden("register first"))?;
        Ok(User { id: id.try_into().map_err(|_| bad("stored ID has the wrong size"))?, identity_key })
    }

    /// The devices a user has, with their signature keys. A host-removed device never shows; a revoked one
    /// shows only if `with_revoked` (the list a contact reads keeps it, next to its revocation).
    async fn devices_of(&self, user: &[u8], with_revoked: bool) -> Result<Vec<DeviceRow>, sqlx::Error> {
        sqlx::query_as(
            "SELECT d.device_id, d.credential, d.signature_key FROM devices d \
             WHERE d.user_id = $1 \
               AND ($3 OR NOT EXISTS (SELECT 1 FROM revocations r WHERE r.user_id = d.user_id AND r.device_id = d.device_id)) \
               AND NOT EXISTS (SELECT 1 FROM host_removals h WHERE h.user_id = d.user_id \
                               AND (h.device_id = d.device_id OR h.device_id = $2) AND d.issued_at <= h.removed_at) \
             ORDER BY d.device_id",
        )
        .bind(user)
        .bind(&[0u8; 16][..])
        .bind(with_revoked)
        .fetch_all(&self.pool)
        .await
    }

    async fn subject_of(&self, user: &[u8]) -> Api<String> {
        sqlx::query_scalar("SELECT subject FROM users WHERE user_id = $1")
            .bind(user)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(not_found("no such user"))
    }
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    device_id: Vec<u8>,
    credential: Vec<u8>,
    signature_key: Vec<u8>,
}

// ---- registering, identity key, devices

/// `POST /v0/register` (spec/06 §6.2). The same host subject always gets the same `user_id`.
async fn register(State(s): State<AppState>, auth: Authed) -> Api<Json<Value>> {
    let id: Vec<u8> = sqlx::query_scalar(
        "INSERT INTO users (user_id, subject) VALUES ($1, $2) \
         ON CONFLICT (subject) DO UPDATE SET subject = EXCLUDED.subject RETURNING user_id",
    )
    .bind(&rand::random::<[u8; 16]>()[..])
    .bind(&auth.subject)
    .fetch_one(&s.pool)
    .await?;
    Ok(Json(json!({ "user_id": encode(&id) })))
}

#[derive(Deserialize)]
struct IdentityBody {
    identity_key: String,
    #[serde(default)]
    replace: bool,
}

/// `PUT /v0/me/identity` (spec/06 §6.3).
async fn set_identity(State(s): State<AppState>, auth: Authed, Json(body): Json<IdentityBody>) -> Api<StatusCode> {
    let user = s.user(&auth).await?;
    let key = public_key(&body.identity_key)?;
    match &user.identity_key {
        Some(current) if *current == key => return Ok(StatusCode::NO_CONTENT),
        Some(_) if !body.replace => return Err(conflict("the user has an identity key: send replace")),
        Some(_) => {
            // Otherwise whoever steals a session could become that user for all their contacts.
            let recent = auth.auth_time.is_some_and(|t| now().saturating_sub(t) <= REPLACE_LOGIN_MAX_AGE);
            let strong = auth.amr.iter().any(|a| s.config.mfa_values.contains(a));
            if !(recent && strong) {
                return Err(forbidden(
                    "replacing the identity key needs a login with a second factor, from the last 10 minutes",
                ));
            }
        }
        None => {}
    }
    let mut tx = s.pool.begin().await?;
    // The old devices were signed by the old key: nobody could verify them any more.
    sqlx::query("DELETE FROM devices WHERE user_id = $1").bind(&user.id[..]).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM revocations WHERE user_id = $1").bind(&user.id[..]).execute(&mut *tx).await?;
    let changed_at = user.identity_key.as_ref().map(|_| now() as i64);
    sqlx::query("UPDATE users SET identity_key = $2, identity_changed_at = $3 WHERE user_id = $1")
        .bind(&user.id[..])
        .bind(&key)
        .bind(changed_at)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct DeviceBody {
    credential: String,
    device_signature_key: String,
    host_device: Option<String>,
}

/// `POST /v0/me/devices` (spec/06 §6.4).
async fn register_device(State(s): State<AppState>, auth: Authed, Json(body): Json<DeviceBody>) -> Api<StatusCode> {
    let user = s.user(&auth).await?;
    let identity = user.identity_key.clone().ok_or(conflict("set the identity key first"))?;
    let credential_bytes = decode(&body.credential)?;
    let credential: DeviceCredential = tls(&body.credential)?;
    let signature_key = public_key(&body.device_signature_key)?;
    if credential.user_id != user.id
        || credential.identity_key.as_slice() != identity
        || !credential.verify(&signature_key)
    {
        return Err(bad("the credential isn't this user's, or its signature is wrong"));
    }
    // A later `issued_at` would escape a host removal (spec/06 §6.8).
    if credential.issued_at > now() + ISSUED_AT_SKEW {
        return Err(bad("issued_at is in the future"));
    }
    let revoked: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM revocations WHERE user_id = $1 AND device_id = $2)")
            .bind(&user.id[..])
            .bind(&credential.device_id[..])
            .fetch_one(&s.pool)
            .await?;
    if revoked {
        return Err(conflict("that device is revoked"));
    }
    let removed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM host_removals WHERE user_id = $1 AND (device_id = $2 OR device_id = $3) \
         AND $4 <= removed_at)",
    )
    .bind(&user.id[..])
    .bind(&credential.device_id[..])
    .bind(&[0u8; 16][..])
    .bind(credential.issued_at as i64)
    .fetch_one(&s.pool)
    .await?;
    if removed {
        return Err(forbidden("the host removed this user's devices"));
    }
    let inserted = sqlx::query(
        "INSERT INTO devices (user_id, device_id, credential, signature_key, issued_at, host_device) \
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(&user.id[..])
    .bind(&credential.device_id[..])
    .bind(&credential_bytes)
    .bind(&signature_key)
    .bind(credential.issued_at as i64)
    .bind(&body.host_device)
    .execute(&s.pool)
    .await?;
    if inserted.rows_affected() == 0 {
        // The same registration twice is fine; another credential for the same device ID isn't.
        let same: bool = sqlx::query_scalar(
            "SELECT credential = $3 AND signature_key = $4 FROM devices WHERE user_id = $1 AND device_id = $2",
        )
        .bind(&user.id[..])
        .bind(&credential.device_id[..])
        .bind(&credential_bytes)
        .bind(&signature_key)
        .fetch_one(&s.pool)
        .await?;
        if !same {
            return Err(conflict("that device ID is taken by another credential"));
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct RevocationBody {
    revocation: String,
    signature: String,
}

/// `POST /v0/me/revocations` (spec/06 §6.4).
async fn revoke(State(s): State<AppState>, auth: Authed, Json(body): Json<RevocationBody>) -> Api<StatusCode> {
    let user = s.user(&auth).await?;
    let identity = user.identity_key.clone().ok_or(conflict("set the identity key first"))?;
    let tbs: DeviceRevocationTbs = tls(&body.revocation)?;
    let signature = decode(&body.signature)?;
    if tbs.user_id != user.id || !tbs.verify(&identity, &signature) {
        return Err(bad("the revocation isn't this user's, or its signature is wrong"));
    }
    let mut tx = s.pool.begin().await?;
    sqlx::query(
        "INSERT INTO revocations (user_id, device_id, revocation, signature) VALUES ($1, $2, $3, $4) \
         ON CONFLICT DO NOTHING",
    )
    .bind(&user.id[..])
    .bind(&tbs.device_id[..])
    .bind(decode(&body.revocation)?)
    .bind(&signature)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM key_packages WHERE user_id = $1 AND device_id = $2")
        .bind(&user.id[..])
        .bind(&tbs.device_id[..])
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v0/users/{user_id}/devices` (spec/06 §6.4).
async fn devices(State(s): State<AppState>, auth: Authed, Path(user_id): Path<String>) -> Api<Json<Value>> {
    let me = s.user(&auth).await?;
    let target = id16(&user_id)?;
    if target != me.id && !s.config.policy.fetch_keys(&auth.subject, &s.subject_of(&target).await?).await {
        return Err(forbidden("the host doesn't allow it"));
    }
    let identity: Option<(Option<Vec<u8>>, Option<i64>)> =
        sqlx::query_as("SELECT identity_key, identity_changed_at FROM users WHERE user_id = $1")
            .bind(&target[..])
            .fetch_optional(&s.pool)
            .await?;
    let (identity_key, changed_at) = identity.ok_or(not_found("no such user"))?;
    let devices: Vec<Value> = s
        .devices_of(&target, true)
        .await?
        .into_iter()
        .map(|d| json!({ "credential": encode(&d.credential), "device_signature_key": tls_out(&VLBytes::new(d.signature_key)) }))
        .collect();
    let revocations: Vec<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT revocation, signature FROM revocations WHERE user_id = $1 ORDER BY device_id")
            .bind(&target[..])
            .fetch_all(&s.pool)
            .await?;
    Ok(Json(json!({
        "identity_key": identity_key.map(|k| tls_out(&VLBytes::new(k))),
        "identity_changed_at": changed_at,
        "devices": devices,
        "revocations": revocations
            .into_iter()
            .map(|(r, sig)| json!({ "revocation": encode(&r), "signature": encode(&sig) }))
            .collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
struct LookupQuery {
    subject: String,
}

/// `GET /v0/lookup?subject=` (spec/06 §6.4).
async fn lookup(State(s): State<AppState>, auth: Authed, Query(q): Query<LookupQuery>) -> Api<Json<Value>> {
    s.user(&auth).await?;
    if q.subject != auth.subject && !s.config.policy.fetch_keys(&auth.subject, &q.subject).await {
        return Err(forbidden("the host doesn't allow it"));
    }
    let id: Vec<u8> = sqlx::query_scalar("SELECT user_id FROM users WHERE subject = $1")
        .bind(&q.subject)
        .fetch_optional(&s.pool)
        .await?
        .ok_or(not_found("no such user"))?;
    Ok(Json(json!({ "user_id": encode(&id) })))
}

// ---- KeyPackages

#[derive(Deserialize)]
struct KeyPackagesBody {
    #[serde(default)]
    one_time: Vec<String>,
    last_resort: Option<String>,
}

/// Checks a KeyPackage of `device` (spec/06 §6.5) and returns its lifetime.
fn check_key_package(device: &DeviceRow, text: &str) -> Api<(i64, i64)> {
    let crypto = CryptoProvider::new().map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;
    let key_package = KeyPackageIn::tls_deserialize_exact(decode(text)?)
        .map_err(|_| bad("malformed KeyPackage"))?
        .validate(&crypto, ProtocolVersion::Mls10)
        .map_err(|_| bad("the KeyPackage's signature or lifetime is wrong"))?;
    let leaf = key_package.leaf_node();
    if !mls::xwing_keys_ok(key_package.hpke_init_key(), leaf.encryption_key()) {
        return Err(bad("the KeyPackage's keys have the wrong length"));
    }
    let credential: &Credential = leaf.credential();
    // It must be this device's registered credential, on this device's key (spec/06 §6.5).
    if credential.credential_type() != CredentialType::Other(mls::CREDENTIAL_DEVICE)
        || credential.serialized_content() != device.credential
        || leaf.signature_key().as_slice() != device.signature_key
    {
        return Err(bad("the KeyPackage isn't of this device"));
    }
    if key_package
        .extensions()
        .unknown(mls::EXT_MAILBOX)
        .and_then(|e| mls::Mailbox::tls_deserialize_exact(&e.0).ok())
        .is_none()
    {
        return Err(bad("the KeyPackage has no mailbox"));
    }
    let lifetime = key_package.life_time();
    Ok((lifetime.not_before() as i64, lifetime.not_after() as i64))
}

/// `PUT /v0/me/devices/{device_id}/key-packages` (spec/06 §6.5).
async fn put_key_packages(
    State(s): State<AppState>,
    auth: Authed,
    Path(device_id): Path<String>,
    Json(body): Json<KeyPackagesBody>,
) -> Api<StatusCode> {
    let user = s.user(&auth).await?;
    let device_id = id16(&device_id)?;
    let device = s
        .devices_of(&user.id, false)
        .await?
        .into_iter()
        .find(|d| d.device_id == device_id)
        .ok_or(not_found("not a device of yours, or it's revoked"))?;
    let stock: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM key_packages WHERE user_id = $1 AND device_id = $2 AND NOT last_resort",
    )
    .bind(&user.id[..])
    .bind(&device_id[..])
    .fetch_one(&s.pool)
    .await?;
    if stock + body.one_time.len() as i64 > MAX_STOCK_PER_DEVICE {
        return Err(conflict("too many KeyPackages stored for this device"));
    }
    let mut checked = Vec::new();
    for (text, last_resort) in
        body.one_time.iter().map(|t| (t, false)).chain(body.last_resort.iter().map(|t| (t, true)))
    {
        let (not_before, not_after) = check_key_package(&device, text)?;
        checked.push((decode(text)?, last_resort, not_before, not_after));
    }
    let mut tx = s.pool.begin().await?;
    if body.last_resort.is_some() {
        sqlx::query("DELETE FROM key_packages WHERE user_id = $1 AND device_id = $2 AND last_resort")
            .bind(&user.id[..])
            .bind(&device_id[..])
            .execute(&mut *tx)
            .await?;
    }
    for (key_package, last_resort, not_before, not_after) in checked {
        sqlx::query(
            "INSERT INTO key_packages (user_id, device_id, key_package, last_resort, not_before, not_after) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&user.id[..])
        .bind(&device_id[..])
        .bind(key_package)
        .bind(last_resort)
        .bind(not_before)
        .bind(not_after)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The window a KeyPackage must be in to be handed out (spec/04 §4.5).
fn window() -> (i64, i64) {
    ((now() - MIN_AGE) as i64, (now() + MIN_REMAINING) as i64)
}

/// `GET /v0/me/devices/{device_id}/key-packages/count` (spec/06 §6.5).
async fn count_key_packages(
    State(s): State<AppState>,
    auth: Authed,
    Path(device_id): Path<String>,
) -> Api<Json<Value>> {
    let user = s.user(&auth).await?;
    let (latest_start, earliest_end) = window();
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM key_packages WHERE user_id = $1 AND device_id = $2 AND NOT last_resort \
         AND not_before <= $3 AND not_after >= $4",
    )
    .bind(&user.id[..])
    .bind(&id16(&device_id)?[..])
    .bind(latest_start)
    .bind(earliest_end)
    .fetch_one(&s.pool)
    .await?;
    Ok(Json(json!({ "count": count })))
}

/// `POST /v0/users/{user_id}/key-packages/claim` (spec/06 §6.6).
async fn claim(State(s): State<AppState>, auth: Authed, Path(user_id): Path<String>) -> Api<Json<Value>> {
    let me = s.user(&auth).await?;
    let target = id16(&user_id)?;
    if target != me.id {
        if !s.config.policy.fetch_keys(&auth.subject, &s.subject_of(&target).await?).await {
            return Err(forbidden("the host doesn't allow it"));
        }
        // The only trace of a claim: a counter per requester and hour.
        let hour = (now() / 3600) as i64;
        sqlx::query("DELETE FROM claim_counters WHERE hour < $1").bind(hour - 2).execute(&s.pool).await?;
        let n: i32 = sqlx::query_scalar(
            "INSERT INTO claim_counters VALUES ($1, $2, 1) \
             ON CONFLICT (requester, hour) DO UPDATE SET n = claim_counters.n + 1 RETURNING n",
        )
        .bind(&me.id[..])
        .bind(hour)
        .fetch_one(&s.pool)
        .await?;
        if n > s.config.claims_per_hour {
            return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too many claims, try later"));
        }
    }
    let (latest_start, earliest_end) = window();
    let mut tx = s.pool.begin().await?;
    let mut claimed = Vec::new();
    for device in s.devices_of(&target, false).await? {
        // A one-time KeyPackage goes out once; when there are none, the last resort, which stays.
        let one_time: Option<Vec<u8>> = sqlx::query_scalar(
            "DELETE FROM key_packages WHERE id = (SELECT id FROM key_packages \
             WHERE user_id = $1 AND device_id = $2 AND NOT last_resort AND not_before <= $3 AND not_after >= $4 \
             ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING key_package",
        )
        .bind(&target[..])
        .bind(&device.device_id)
        .bind(latest_start)
        .bind(earliest_end)
        .fetch_optional(&mut *tx)
        .await?;
        let key_package = match one_time {
            Some(kp) => Some(kp),
            None => {
                sqlx::query_scalar(
                    "SELECT key_package FROM key_packages WHERE user_id = $1 AND device_id = $2 AND last_resort \
                     AND not_before <= $3 AND not_after >= $4",
                )
                .bind(&target[..])
                .bind(&device.device_id)
                .bind(latest_start)
                .bind(earliest_end)
                .fetch_optional(&mut *tx)
                .await?
            }
        };
        // A device without a usable KeyPackage is left out (spec/06 §6.6).
        claimed.extend(key_package.map(|kp| encode(&kp)));
    }
    tx.commit().await?;
    Ok(Json(json!({ "key_packages": claimed })))
}

// ---- host removals

/// The host's request, signed like the policy webhook, in the other direction (spec/06 §6.7, §6.8).
fn verify_host_signature(config: &Config, headers: &HeaderMap, body: &[u8]) -> Api<()> {
    let header = headers.get("sigilo-signature").and_then(|v| v.to_str().ok()).ok_or(forbidden("not signed"))?;
    sigilo_webhook::verify(&config.hmac_key, header, body, now()).map_err(forbidden)
}

#[derive(Deserialize)]
struct HostRemovalBody {
    subject: String,
    host_device: Option<String>,
}

/// `POST /v0/host/removals` (spec/06 §6.8).
async fn host_removal(State(s): State<AppState>, headers: HeaderMap, body: Bytes) -> Api<Json<Value>> {
    verify_host_signature(&s.config, &headers, &body)?;
    let request: HostRemovalBody = serde_json::from_slice(&body).map_err(|_| bad("malformed request"))?;
    let user: Vec<u8> = sqlx::query_scalar("SELECT user_id FROM users WHERE subject = $1")
        .bind(&request.subject)
        .fetch_optional(&s.pool)
        .await?
        .ok_or(not_found("no such user"))?;
    let device_id: Vec<u8> = match &request.host_device {
        Some(name) => sqlx::query_scalar("SELECT device_id FROM devices WHERE user_id = $1 AND host_device = $2")
            .bind(&user)
            .bind(name)
            .fetch_optional(&s.pool)
            .await?
            .ok_or(not_found("no such device"))?,
        None => vec![0; 16],
    };
    let tbs = HostRemovalTbs {
        user_id: user.try_into().map_err(|_| bad("stored ID has the wrong size"))?,
        device_id: device_id.try_into().map_err(|_| bad("stored ID has the wrong size"))?,
        removed_at: now(),
    };
    let signature = tbs.sign(&s.config.host_removal_key);
    let n: i64 = sqlx::query_scalar(
        "INSERT INTO host_removals (user_id, device_id, removed_at, removal, signature) \
         VALUES ($1, $2, $3, $4, $5) RETURNING n",
    )
    .bind(&tbs.user_id[..])
    .bind(&tbs.device_id[..])
    .bind(tbs.removed_at as i64)
    .bind(tbs.tls_serialize_detached().expect("in-memory serialization"))
    .bind(&signature)
    .fetch_one(&s.pool)
    .await?;
    Ok(Json(json!({ "n": n, "removal": tls_out(&tbs), "signature": encode(&signature) })))
}

/// `GET /v0/host-removal-key` (spec/06 §6.8).
async fn host_removal_key(State(s): State<AppState>) -> Json<Value> {
    let key = s.config.host_removal_key.verifying_key().to_bytes().to_vec();
    Json(json!({ "host_removal_key": tls_out(&VLBytes::new(key)) }))
}

/// `GET /v0/token-keys`: the issuer's list, the same for everyone (spec/07 §7.5). No login, so the
/// directory can't tell who asks; if the issuer is down, the last list it gave is served.
async fn token_keys(State(s): State<AppState>) -> Api<Json<Value>> {
    let issuer = s.config.token_issuer.as_ref().ok_or(not_found("this directory doesn't mirror token keys"))?;
    let mut cached = s.mirror.lock().await;
    if let Some((_, keys)) = cached.as_ref().filter(|(at, _)| at.elapsed() < MIRROR_TTL) {
        return Ok(Json(keys.clone()));
    }
    let fresh = async {
        let response = reqwest::Client::new()
            .get(format!("{}/v0/token-keys", issuer.trim_end_matches('/')))
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        response.json::<Value>().await.ok().filter(|v| v["keys"].is_array())
    }
    .await;
    match (fresh, cached.as_ref()) {
        (Some(keys), _) => {
            *cached = Some((Instant::now(), keys.clone()));
            Ok(Json(keys))
        }
        (None, Some((_, stale))) => Ok(Json(stale.clone())),
        (None, None) => Err(ApiError(StatusCode::BAD_GATEWAY, "the token issuer doesn't answer")),
    }
}

#[derive(Deserialize)]
struct RemovalsQuery {
    #[serde(default)]
    after: i64,
}

/// `GET /v0/removals?after=<n>` (spec/06 §6.8): the same list for every caller.
async fn removals(State(s): State<AppState>, Query(q): Query<RemovalsQuery>) -> Api<Json<Value>> {
    let rows: Vec<(i64, Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT n, removal, signature FROM host_removals WHERE n > $1 ORDER BY n LIMIT 1000")
            .bind(q.after)
            .fetch_all(&s.pool)
            .await?;
    let removals: Vec<Value> = rows
        .into_iter()
        .map(|(n, removal, signature)| json!({ "n": n, "removal": encode(&removal), "signature": encode(&signature) }))
        .collect();
    Ok(Json(json!({ "removals": removals })))
}
