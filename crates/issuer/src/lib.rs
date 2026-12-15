//! The token issuer (spec/07): it checks the host's JWT, counts each subject's tokens and signs blinded requests.
//! It never learns what the tokens are spent on, and the delivery service never learns who asked for them.

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{FromRequestParts, State},
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use jsonwebtoken::jwk::JwkSet;
use serde::Deserialize;
use serde_json::{json, Value};
use sigilo_proto::token::{IssuerKey, TokenRequest, TOKEN_TYPE};
use sqlx::PgPool;
use tls_codec::{Deserialize as _, Serialize as _};

/// The most requests in one call (spec/07 §7.3).
const MAX_REQUESTS: usize = 32;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock after 1970").as_secs()
}

/// One signing key and when tokens made with it are good.
pub struct KeyEntry {
    pub key: IssuerKey,
    pub not_before: u64,
    pub not_after: u64,
}

pub struct Config {
    /// The `aud` the host's JWTs must have.
    pub audience: String,
    pub issuer: Option<String>,
    pub jwks: sigilo_hostjwt::Jwks,
    /// The keys it signs with. A new one is published before the old one retires, so tokens don't run out.
    pub keys: Vec<KeyEntry>,
    /// Tokens per host subject and period.
    pub quota: u32,
    /// Seconds.
    pub period: u64,
    /// The host's policy (spec/06 §6.7): it can refuse a user, or give them another quota. Without it, everyone
    /// gets `quota`.
    pub policy: Option<sigilo_webhook::Webhook>,
}

impl Config {
    pub fn new(audience: String, jwks: JwkSet, keys: Vec<KeyEntry>) -> Self {
        Self {
            audience,
            issuer: None,
            jwks: sigilo_hostjwt::Jwks::new(jwks),
            keys,
            quota: 64,
            period: 86_400,
            policy: None,
        }
    }
}

#[derive(Clone)]
struct AppState {
    pool: PgPool,
    config: Arc<Config>,
}

/// Creates its table and returns the router.
pub async fn app(pool: PgPool, config: Config) -> Result<Router, sqlx::Error> {
    sqlx::raw_sql(include_str!("schema.sql")).execute(&pool).await?;
    Ok(Router::new()
        .route("/v0/tokens", post(issue))
        .route("/v0/token-keys", get(keys))
        .with_state(AppState { pool, config: Arc::new(config) }))
}

#[derive(Debug)]
pub struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(_: sqlx::Error) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "database error")
    }
}

/// Who the host's JWT says is asking.
struct Caller(sigilo_hostjwt::Authed);

impl FromRequestParts<AppState> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(ApiError(StatusCode::UNAUTHORIZED, "no token"))?;
        let config = &state.config;
        sigilo_hostjwt::verify(&config.jwks.current(), &config.audience, config.issuer.as_deref(), token)
            .map(Caller)
            .ok_or(ApiError(StatusCode::UNAUTHORIZED, "invalid token"))
    }
}

/// `GET /v0/token-keys`: the keys whose tokens are still good, for clients and for the delivery service.
async fn keys(State(s): State<AppState>) -> Json<Value> {
    let at = now();
    let keys: Vec<Value> = s
        .config
        .keys
        .iter()
        .filter(|k| k.not_after >= at)
        .map(|k| {
            json!({
                "token_key_id": B64.encode(k.key.public().key_id()),
                "public_key": B64.encode(k.key.public().spki()),
                "not_before": k.not_before,
                "not_after": k.not_after,
            })
        })
        .collect();
    Json(json!({ "keys": keys }))
}

#[derive(Deserialize)]
struct Issue {
    token_requests: Vec<String>,
}

/// `POST /v0/tokens` (spec/07 §7.3, RFC 9578 §6).
async fn issue(State(s): State<AppState>, caller: Caller, Json(body): Json<Issue>) -> Result<Json<Value>, ApiError> {
    let n = body.token_requests.len();
    if n == 0 || n > MAX_REQUESTS {
        return Err(ApiError(StatusCode::UNPROCESSABLE_ENTITY, "between 1 and 32 requests"));
    }
    let at = now();
    // Each request names a key by its last byte; it has to be one that's signing now.
    let mut work = Vec::new();
    for text in &body.token_requests {
        let request = B64
            .decode(text)
            .ok()
            .and_then(|b| TokenRequest::tls_deserialize_exact(b).ok())
            .filter(|r| r.token_type == TOKEN_TYPE)
            .ok_or(ApiError(StatusCode::UNPROCESSABLE_ENTITY, "bad token request"))?;
        let key = s
            .config
            .keys
            .iter()
            .find(|k| {
                k.key.public().key_id()[31] == request.truncated_token_key_id && k.not_before <= at && at <= k.not_after
            })
            .ok_or(ApiError(StatusCode::UNPROCESSABLE_ENTITY, "no such key"))?;
        work.push((key, request));
    }

    let mut quota = s.config.quota;
    if let Some(policy) = &s.config.policy {
        let answer = policy.ask(&json!({ "action": "issue_tokens", "requester": caller.0.subject })).await;
        if !answer.allow {
            return Err(ApiError(StatusCode::FORBIDDEN, "the host doesn't allow tokens for this user"));
        }
        quota = answer.quota.unwrap_or(quota);
    }

    // The quota is taken before anything is signed, in one statement.
    let period = (at / s.config.period) as i64;
    sqlx::query("DELETE FROM token_quota WHERE period < $1").bind(period - 1).execute(&s.pool).await?;
    let quota = i64::from(quota);
    let taken: Option<i32> = if n as i64 > quota {
        None
    } else {
        sqlx::query_scalar(
            "INSERT INTO token_quota (subject, period, issued) VALUES ($1, $2, $3) \
             ON CONFLICT (subject, period) DO UPDATE SET issued = token_quota.issued + $3 \
             WHERE token_quota.issued + $3 <= $4 RETURNING issued",
        )
        .bind(&caller.0.subject)
        .bind(period)
        .bind(n as i32)
        .bind(quota)
        .fetch_optional(&s.pool)
        .await?
    };
    if taken.is_none() {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "token quota used up"));
    }

    let mut responses = Vec::new();
    for (key, request) in work {
        let response =
            key.key.sign(&request).map_err(|_| ApiError(StatusCode::UNPROCESSABLE_ENTITY, "bad token request"))?;
        responses.push(B64.encode(response.tls_serialize_detached().expect("in-memory serialization")));
    }
    Ok(Json(json!({ "token_responses": responses })))
}
