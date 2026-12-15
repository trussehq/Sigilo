//! The directory (spec/06) on a real Postgres, called in-process: the host's JWTs, identity keys,
//! devices, KeyPackages, revocations and host removals.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{pkcs8::EncodePrivateKey, SigningKey};
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use jsonwebtoken::{jwk::JwkSet, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use sha2::Sha256;
use sigilo_client::Device;
use sigilo_directory::{app, Config, Policy};
use sigilo_proto::mls::{DeviceRevocationTbs, HostRemovalTbs, RemovalProof, Revocation};
use tls_codec::{Deserialize, Serialize, VLBytes};
use tower::ServiceExt;

/// The tests share one database, and the directory creates its tables when it starts.
static STARTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

fn tls(value: &impl Serialize) -> String {
    b64(&value.tls_serialize_detached().unwrap())
}

fn key(bytes: &[u8]) -> String {
    tls(&VLBytes::new(bytes.to_vec()))
}

/// The host: signs the JWTs the directory checks.
struct Host {
    signing: SigningKey,
    hmac_key: Vec<u8>,
    removal_key: SigningKey,
}

impl Host {
    fn new() -> Self {
        Self {
            signing: SigningKey::from_bytes(&rand::random()),
            hmac_key: rand::random::<[u8; 32]>().to_vec(),
            removal_key: SigningKey::from_bytes(&rand::random()),
        }
    }

    fn jwks(&self) -> JwkSet {
        serde_json::from_value(json!({ "keys": [{
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k1",
            "x": b64(self.signing.verifying_key().as_bytes()),
        }]}))
        .unwrap()
    }

    fn token_for(&self, claims: Value) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("k1".into());
        let key = EncodingKey::from_ed_der(self.signing.to_pkcs8_der().unwrap().as_bytes());
        jsonwebtoken::encode(&header, &claims, &key).unwrap()
    }

    fn token(&self, subject: &str) -> String {
        self.token_for(json!({ "sub": subject, "aud": "sigilo", "exp": now() + 3600 }))
    }

    /// A login with a second factor, just now.
    fn strong_token(&self, subject: &str) -> String {
        self.token_for(json!({
            "sub": subject, "aud": "sigilo", "exp": now() + 3600, "auth_time": now(), "amr": ["pwd", "mfa"],
        }))
    }

    fn signed(&self, body: &str, at: u64) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.hmac_key).unwrap();
        mac.update(format!("{at}.{body}").as_bytes());
        let hex: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
        format!("t={at},v1={hex}")
    }
}

async fn directory(host: &Host, configure: impl FnOnce(&mut Config)) -> Router {
    let _starting = STARTING.lock().await;
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL");
    let pool = sqlx::PgPool::connect(&database).await.unwrap();
    let mut config = Config::new("sigilo".into(), host.jwks(), host.hmac_key.clone(), host.removal_key.clone());
    configure(&mut config);
    app(pool, config).await.unwrap()
}

async fn call(app: &Router, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    }
    .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// A user who has registered, set an identity key and registered one device.
struct Person {
    token: String,
    user_id: [u8; 16],
    identity: SigningKey,
    device: Device,
    device_id: [u8; 16],
    _dir: tempfile::TempDir,
}

fn unique(name: &str) -> String {
    format!("{name}-{}", b64(&rand::random::<[u8; 8]>()))
}

async fn person(app: &Router, host: &Host, name: &str, host_device: Option<&str>) -> Person {
    let subject = unique(name);
    let token = host.token(&subject);
    let (status, user) = call(app, "POST", "/v0/register", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK, "{user}");
    let user_id: [u8; 16] = B64.decode(user["user_id"].as_str().unwrap()).unwrap().try_into().unwrap();
    let identity = SigningKey::from_bytes(&rand::random());
    let (status, _) = call(
        app,
        "PUT",
        "/v0/me/identity",
        Some(&token),
        Some(json!({ "identity_key": key(identity.verifying_key().as_bytes()) })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let dir = tempfile::tempdir().unwrap();
    let device = Device::create(&dir.path().join("device.db"), &rand::random(), &identity, user_id).unwrap();
    let (credential, signature_key) = device.registration();
    let (status, answer) = call(
        app,
        "POST",
        "/v0/me/devices",
        Some(&token),
        Some(json!({ "credential": b64(&credential), "device_signature_key": key(&signature_key), "host_device": host_device })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
    let device_id = device.device_id();
    Person { token, user_id, identity, device, device_id, _dir: dir }
}

/// Uploads `n` one-time KeyPackages and a last resort for the person's device.
async fn upload(app: &Router, who: &mut Person, n: usize) {
    let mailbox = rand::random();
    let one_time: Vec<String> = (0..n).map(|_| b64(&who.device.key_package(mailbox).unwrap())).collect();
    let last_resort = b64(&who.device.key_package(mailbox).unwrap());
    let path = format!("/v0/me/devices/{}/key-packages", b64(&who.device_id));
    let (status, answer) =
        call(app, "PUT", &path, Some(&who.token), Some(json!({ "one_time": one_time, "last_resort": last_resort })))
            .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
}

async fn claim(app: &Router, by: &Person, target: &Person) -> (StatusCode, Vec<String>) {
    let path = format!("/v0/users/{}/key-packages/claim", b64(&target.user_id));
    let (status, answer) = call(app, "POST", &path, Some(&by.token), None).await;
    let packages = answer["key_packages"]
        .as_array()
        .map(|a| a.iter().map(|k| k.as_str().unwrap().to_string()).collect())
        .unwrap_or_default();
    (status, packages)
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_host_jwt_is_the_only_way_in() {
    let host = Host::new();
    let app = directory(&host, |_| {}).await;
    let subject = unique("ana");
    // no token, a token for another audience, an expired one, one signed by a key the host doesn't have
    let wrong_audience = host.token_for(json!({ "sub": subject, "aud": "other", "exp": now() + 60 }));
    let expired = host.token_for(json!({ "sub": subject, "aud": "sigilo", "exp": now() - 3600 }));
    let stranger = Host::new().token(&subject);
    for token in [None, Some(wrong_audience.as_str()), Some(expired.as_str()), Some(stranger.as_str())] {
        let (status, _) = call(&app, "POST", "/v0/register", token, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // the same subject always gets the same user_id
    let token = host.token(&subject);
    let first = call(&app, "POST", "/v0/register", Some(&token), None).await.1;
    let second = call(&app, "POST", "/v0/register", Some(&token), None).await.1;
    assert_eq!(first, second);
    // a user who hasn't registered can do nothing else
    let (status, _) =
        call(&app, "GET", &format!("/v0/lookup?subject={subject}"), Some(&host.token("nadie")), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn devices_key_packages_and_revocations() {
    let host = Host::new();
    let app = directory(&host, |_| {}).await;
    let (mut ana, bruno) = (person(&app, &host, "ana", None).await, person(&app, &host, "bruno", None).await);

    // A device whose credential isn't signed by the user's identity key is refused.
    let mallory_dir = tempfile::tempdir().unwrap();
    let fake = Device::create(
        &mallory_dir.path().join("d.db"),
        &rand::random(),
        &SigningKey::from_bytes(&rand::random()),
        ana.user_id,
    )
    .unwrap();
    let (credential, signature_key) = fake.registration();
    let body = json!({ "credential": b64(&credential), "device_signature_key": key(&signature_key) });
    assert_eq!(call(&app, "POST", "/v0/me/devices", Some(&ana.token), Some(body)).await.0, StatusCode::BAD_REQUEST);

    // What a contact reads: the identity key and the device, with the signature key to check it.
    let (status, list) =
        call(&app, "GET", &format!("/v0/users/{}/devices", b64(&ana.user_id)), Some(&bruno.token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["identity_key"], key(ana.identity.verifying_key().as_bytes()));
    assert_eq!(list["devices"].as_array().unwrap().len(), 1);

    // One-time KeyPackages go out once each, then the last resort, which stays.
    upload(&app, &mut ana, 2).await;
    let count = format!("/v0/me/devices/{}/key-packages/count", b64(&ana.device_id));
    assert_eq!(call(&app, "GET", &count, Some(&ana.token), None).await.1["count"], 2);
    let (_, first) = claim(&app, &bruno, &ana).await;
    let (_, second) = claim(&app, &bruno, &ana).await;
    let (_, third) = claim(&app, &bruno, &ana).await;
    let (_, fourth) = claim(&app, &bruno, &ana).await;
    assert!(first.len() == 1 && second.len() == 1 && third.len() == 1 && fourth.len() == 1);
    assert_ne!(first, second);
    assert_eq!(third, fourth, "the last resort is served again");
    assert!(![&first, &second].contains(&&third));
    assert_eq!(call(&app, "GET", &count, Some(&ana.token), None).await.1["count"], 0);

    // A KeyPackage of someone else's device is refused.
    let mut other = person(&app, &host, "carla", None).await;
    let theirs = b64(&other.device.key_package(rand::random()).unwrap());
    let path = format!("/v0/me/devices/{}/key-packages", b64(&ana.device_id));
    let body = json!({ "one_time": [theirs] });
    assert_eq!(call(&app, "PUT", &path, Some(&ana.token), Some(body)).await.0, StatusCode::BAD_REQUEST);

    // Revoking: only with the user's identity key. Then the device isn't claimable, and the list says why.
    upload(&app, &mut ana, 1).await;
    let tbs = DeviceRevocationTbs { user_id: ana.user_id, device_id: ana.device_id, revoked_at: now() };
    let forged = Revocation::sign(&SigningKey::from_bytes(&rand::random()), ana.user_id, ana.device_id, tbs.revoked_at);
    let body = json!({ "revocation": tls(&tbs), "signature": b64(forged.signature.as_slice()) });
    assert_eq!(call(&app, "POST", "/v0/me/revocations", Some(&ana.token), Some(body)).await.0, StatusCode::BAD_REQUEST);
    let real = Revocation::sign(&ana.identity, ana.user_id, ana.device_id, tbs.revoked_at);
    let body = json!({ "revocation": tls(&tbs), "signature": b64(real.signature.as_slice()) });
    assert_eq!(call(&app, "POST", "/v0/me/revocations", Some(&ana.token), Some(body)).await.0, StatusCode::NO_CONTENT);
    assert_eq!(claim(&app, &bruno, &ana).await.1, Vec::<String>::new());
    let (_, list) =
        call(&app, "GET", &format!("/v0/users/{}/devices", b64(&ana.user_id)), Some(&bruno.token), None).await;
    let revocation = &list["revocations"][0];
    let tbs =
        DeviceRevocationTbs::tls_deserialize_exact(B64.decode(revocation["revocation"].as_str().unwrap()).unwrap())
            .unwrap();
    let signature = B64.decode(revocation["signature"].as_str().unwrap()).unwrap();
    assert!(tbs.verify(ana.identity.verifying_key().as_bytes(), &signature), "a contact can check it by itself");
    // and a revoked device can't register again
    let (credential, signature_key) = ana.device.registration();
    let body = json!({ "credential": b64(&credential), "device_signature_key": key(&signature_key) });
    assert_eq!(call(&app, "POST", "/v0/me/devices", Some(&ana.token), Some(body)).await.0, StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_identity_key_changes_only_with_a_fresh_second_factor() {
    let host = Host::new();
    let app = directory(&host, |_| {}).await;
    let ana = person(&app, &host, "ana", None).await;
    let new_key = key(SigningKey::from_bytes(&rand::random()).verifying_key().as_bytes());
    let replace = json!({ "identity_key": new_key, "replace": true });

    // Without `replace` it's a conflict. With it, a plain login isn't enough: a stolen session mustn't do it.
    let plain = json!({ "identity_key": new_key });
    assert_eq!(call(&app, "PUT", "/v0/me/identity", Some(&ana.token), Some(plain)).await.0, StatusCode::CONFLICT);
    assert_eq!(
        call(&app, "PUT", "/v0/me/identity", Some(&ana.token), Some(replace.clone())).await.0,
        StatusCode::FORBIDDEN
    );
    let old_login = host.token_for(json!({
        "sub": "x", "aud": "sigilo", "exp": now() + 3600, "auth_time": now() - 3600, "amr": ["mfa"],
    }));
    assert_eq!(
        call(&app, "PUT", "/v0/me/identity", Some(&old_login), Some(replace.clone())).await.0,
        StatusCode::FORBIDDEN
    );

    // The directory's answer to a fresh login with a second factor: the key changes, with the date, and
    // the devices signed by the old key are gone.
    let subject = {
        // the subject of `ana` is inside her token
        let (_, payload) = ana.token.split('.').nth(1).map(|p| (0, p)).unwrap();
        let claims: Value = serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap();
        claims["sub"].as_str().unwrap().to_string()
    };
    let strong = host.strong_token(&subject);
    assert_eq!(call(&app, "PUT", "/v0/me/identity", Some(&strong), Some(replace)).await.0, StatusCode::NO_CONTENT);
    let (_, list) = call(&app, "GET", &format!("/v0/users/{}/devices", b64(&ana.user_id)), Some(&strong), None).await;
    assert_eq!(list["identity_key"], new_key);
    assert!(list["identity_changed_at"].as_u64().unwrap() >= now() - 5);
    assert_eq!(list["devices"], json!([]));
}

struct Deny(String);

impl Policy for Deny {
    fn fetch_keys<'a>(
        &'a self,
        _: &'a str,
        target: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move { target != self.0 })
    }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_hosts_policy_and_the_rate_limit_decide_who_can_fetch_keys() {
    let host = Host::new();
    let secret = unique("secreto");
    let denied = secret.clone();
    let app = directory(&host, move |c| {
        c.claims_per_hour = 2;
        c.policy = Arc::new(Deny(denied));
    })
    .await;
    let (mut ana, bruno) = (person(&app, &host, "ana", None).await, person(&app, &host, "bruno", None).await);
    // the host forbids fetching the keys of this one
    let hidden = {
        let token = host.token(&secret);
        let id = call(&app, "POST", "/v0/register", Some(&token), None).await.1;
        B64.decode(id["user_id"].as_str().unwrap()).unwrap()
    };
    let path = format!("/v0/users/{}/key-packages/claim", b64(&hidden));
    assert_eq!(call(&app, "POST", &path, Some(&bruno.token), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        call(&app, "GET", &format!("/v0/lookup?subject={secret}"), Some(&bruno.token), None).await.0,
        StatusCode::FORBIDDEN
    );

    // two claims an hour, then too many; claiming one's own isn't counted
    upload(&app, &mut ana, 3).await;
    assert_eq!(claim(&app, &bruno, &ana).await.0, StatusCode::OK);
    assert_eq!(claim(&app, &bruno, &ana).await.0, StatusCode::OK);
    assert_eq!(claim(&app, &bruno, &ana).await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(claim(&app, &ana, &ana).await.0, StatusCode::OK);
    assert_eq!(claim(&app, &ana, &ana).await.0, StatusCode::OK);
    assert_eq!(claim(&app, &ana, &ana).await.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_host_removes_a_user_or_a_device_and_everyone_can_check_it() {
    let host = Host::new();
    let app = directory(&host, |_| {}).await;
    let (mut ana, mut bruno) =
        (person(&app, &host, "ana", Some("telefono")).await, person(&app, &host, "bruno", None).await);
    upload(&app, &mut ana, 1).await;
    upload(&app, &mut bruno, 1).await;
    let removal = |body: Value, at: u64, host: &Host| {
        let body = body.to_string();
        Request::builder()
            .method("POST")
            .uri("/v0/host/removals")
            .header("sigilo-signature", host.signed(&body, at))
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let send = |request: Request<Body>| {
        let app = app.clone();
        async move {
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null))
        }
    };

    // Only the host can ask: a wrong key and a stale timestamp are refused.
    let subject = json!({ "subject": "whoever" });
    assert_eq!(send(removal(subject.clone(), now(), &Host::new())).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(removal(subject, now() - 3600, &host)).await.0, StatusCode::FORBIDDEN);

    // The host removes Ana's phone by its own name for it. The answer is signed with the directory's key.
    let (_, key_answer) = call(&app, "GET", "/v0/host-removal-key", None, None).await;
    let directory_key: VLBytes =
        VLBytes::tls_deserialize_exact(B64.decode(key_answer["host_removal_key"].as_str().unwrap()).unwrap()).unwrap();
    let subject = {
        let payload = ana.token.split('.').nth(1).unwrap();
        let claims: Value = serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap();
        claims["sub"].as_str().unwrap().to_string()
    };
    let (status, answer) = send(removal(json!({ "subject": subject, "host_device": "telefono" }), now(), &host)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let tbs = HostRemovalTbs::tls_deserialize_exact(B64.decode(answer["removal"].as_str().unwrap()).unwrap()).unwrap();
    let signature = B64.decode(answer["signature"].as_str().unwrap()).unwrap();
    assert_eq!((tbs.user_id, tbs.device_id), (ana.user_id, ana.device_id));
    assert!(tbs.verify(directory_key.as_slice(), &signature));

    // It works as the proof a group accepts to remove that leaf (spec/04 §4.5), and not for Bruno's.
    let (credential, _) = ana.device.registration();
    let credential = sigilo_proto::mls::DeviceCredential::tls_deserialize_exact(&credential).unwrap();
    let proof = RemovalProof::host_removal(&host.removal_key, 0, tbs.user_id, tbs.device_id, tbs.removed_at);
    assert!(proof.verify(&credential, directory_key.as_slice()));
    let (bruno_credential, _) = bruno.device.registration();
    let bruno_credential = sigilo_proto::mls::DeviceCredential::tls_deserialize_exact(&bruno_credential).unwrap();
    assert!(!proof.verify(&bruno_credential, directory_key.as_slice()));

    // Ana's device is no longer served nor claimable; Bruno's still is. The list is public and the same for all.
    let (_, list) =
        call(&app, "GET", &format!("/v0/users/{}/devices", b64(&ana.user_id)), Some(&bruno.token), None).await;
    assert_eq!(list["devices"], json!([]));
    assert_eq!(claim(&app, &bruno, &ana).await.1, Vec::<String>::new());
    assert_eq!(claim(&app, &ana, &bruno).await.1.len(), 1);
    let (_, all) = call(&app, "GET", "/v0/removals?after=0", None, None).await;
    assert!(all["removals"].as_array().unwrap().iter().any(|r| r["n"] == answer["n"]));
    let (_, none) = call(&app, "GET", &format!("/v0/removals?after={}", answer["n"]), None, None).await;
    assert!(none["removals"].as_array().unwrap().iter().all(|r| r["n"].as_i64() > answer["n"].as_i64()));

    // The same device can't come back with a credential issued before the removal; a new one can.
    let (credential, signature_key) = ana.device.registration();
    let body = json!({ "credential": b64(&credential), "device_signature_key": key(&signature_key) });
    assert_eq!(call(&app, "POST", "/v0/me/devices", Some(&ana.token), Some(body)).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_hosts_signed_webhook_decides_who_may_fetch_keys() {
    use axum::{body::Bytes, http::HeaderMap, routing::post, Json};
    use std::time::Duration;

    let key = b"shared with the host".to_vec();
    let secret = unique("secreto");
    let denied = secret.clone();
    let hmac_key = key.clone();
    let router = Router::new().route(
        "/",
        post(move |headers: HeaderMap, body: Bytes| {
            let (key, denied) = (hmac_key.clone(), denied.clone());
            async move {
                let header = headers.get("sigilo-signature").and_then(|v| v.to_str().ok()).unwrap_or_default();
                if sigilo_webhook::verify(&key, header, &body, now()).is_err() {
                    return (StatusCode::UNAUTHORIZED, Json(json!({})));
                }
                let request: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(request["action"], "fetch_keys");
                (StatusCode::OK, Json(json!({ "allow": request["target"] != denied.as_str() })))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let host = Host::new();
    let webhook = sigilo_webhook::Webhook::new(&url, key.clone(), Duration::from_secs(2));
    let app = directory(&host, move |c| c.policy = Arc::new(webhook)).await;
    let (mut ana, bruno) = (person(&app, &host, "ana", None).await, person(&app, &host, "bruno", None).await);
    upload(&app, &mut ana, 2).await;
    let hidden = call(&app, "POST", "/v0/register", Some(&host.token(&secret)), None).await.1;
    let hidden = hidden["user_id"].as_str().unwrap().to_string();

    // The host says yes for one and no for the other.
    assert_eq!(claim(&app, &bruno, &ana).await.0, StatusCode::OK);
    let path = format!("/v0/users/{hidden}/key-packages/claim");
    assert_eq!(call(&app, "POST", &path, Some(&bruno.token), None).await.0, StatusCode::FORBIDDEN);

    // A host that doesn't answer, or signs with another key, means no.
    for webhook in [
        sigilo_webhook::Webhook::new("http://127.0.0.1:1/", key, Duration::from_secs(1)),
        sigilo_webhook::Webhook::new(&url, b"another key".to_vec(), Duration::from_secs(1)),
    ] {
        let app = directory(&host, move |c| c.policy = Arc::new(webhook)).await;
        assert_eq!(claim(&app, &bruno, &ana).await.0, StatusCode::FORBIDDEN);
    }
}
