//! What the tests that need the delivery service and the directory both have in common.

#![allow(dead_code)]

use std::path::PathBuf;

use axum::http::StatusCode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{pkcs8::EncodePrivateKey, SigningKey};
use hmac::{Hmac, Mac};
use jsonwebtoken::{jwk::JwkSet, Algorithm, EncodingKey, Header};
use serde_json::json;
use sha2::Sha256;
use sigilo_client::{Connection, Device, Directory, Error, Received};
use sqlx::PgPool;

/// The tests share one database, and both services create their tables when they start.
static STARTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// The host: it signs the JWTs and the removals.
pub struct Host {
    pub signing: SigningKey,
    pub hmac_key: Vec<u8>,
    pub removal_key: SigningKey,
}

impl Host {
    pub fn new() -> Self {
        Self {
            signing: SigningKey::from_bytes(&rand::random()),
            hmac_key: rand::random::<[u8; 32]>().to_vec(),
            removal_key: SigningKey::from_bytes(&rand::random()),
        }
    }

    pub fn jwks(&self) -> JwkSet {
        serde_json::from_value(json!({ "keys": [{
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k1",
            "x": B64.encode(self.signing.verifying_key().as_bytes()),
        }]}))
        .unwrap()
    }

    pub fn token(&self, subject: &str, strong: bool) -> String {
        let mut claims = json!({ "sub": subject, "aud": "sigilo", "exp": now() + 3600 });
        if strong {
            claims["auth_time"] = json!(now());
            claims["amr"] = json!(["pwd", "mfa"]);
        }
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("k1".into());
        jsonwebtoken::encode(
            &header,
            &claims,
            &EncodingKey::from_ed_der(self.signing.to_pkcs8_der().unwrap().as_bytes()),
        )
        .unwrap()
    }

    /// The host asks the directory to remove a user.
    pub async fn remove(&self, directory_url: &str, subject: &str) {
        let body = json!({ "subject": subject }).to_string();
        let at = now();
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.hmac_key).unwrap();
        mac.update(format!("{at}.{body}").as_bytes());
        let hex: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let response = reqwest::Client::new()
            .post(format!("{directory_url}/v0/host/removals"))
            .header("sigilo-signature", format!("t={at},v1={hex}"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}

pub struct Services {
    pub delivery: String,
    pub directory: String,
    pub host: Host,
    /// The object storage the delivery service uses for attachments and backup boxes.
    pub store: FakeStore,
}

pub async fn services() -> Services {
    services_with(sigilo_server::Limits::default(), None).await
}

/// The services, with the delivery service's limits and the time between its retention sweeps set.
pub async fn services_with(limits: sigilo_server::Limits, sweep_every: Option<std::time::Duration>) -> Services {
    services_on(None, limits, sweep_every).await
}

/// The services, with the delivery service on `objects` instead of the storage in memory, if given.
pub async fn services_on(
    objects: Option<std::sync::Arc<dyn sigilo_server::ObjectStore>>,
    limits: sigilo_server::Limits,
    sweep_every: Option<std::time::Duration>,
) -> Services {
    let _starting = STARTING.lock().await;
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL");
    let pool = PgPool::connect(&database).await.unwrap();
    let host = Host::new();
    let store = FakeStore::start().await;
    let options = sigilo_server::Options {
        objects: Some(objects.unwrap_or_else(|| std::sync::Arc::new(store.clone()))),
        limits,
        sweep_every,
        ..Default::default()
    };
    let delivery = sigilo_server::app_with(pool.clone(), options).await.unwrap();
    let config =
        sigilo_directory::Config::new("sigilo".into(), host.jwks(), host.hmac_key.clone(), host.removal_key.clone());
    let directory = sigilo_directory::app(pool, config).await.unwrap();
    let mut urls = Vec::new();
    for (router, scheme, path) in [(delivery, "ws", "/v0/ws"), (directory, "http", "")] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        urls.push(format!("{scheme}://{}{path}", listener.local_addr().unwrap()));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    }
    Services { delivery: urls[0].clone(), directory: urls[1].clone(), host, store }
}

/// A person with one phone, registered with the directory.
pub struct Person {
    pub subject: String,
    pub user_id: [u8; 16],
    pub identity: SigningKey,
    pub directory: Directory,
    pub connection: Connection,
    pub device: Device,
    pub mailbox: [u8; 16],
    pub path: PathBuf,
    pub key: [u8; 32],
    pub _dir: tempfile::TempDir,
}

impl Person {
    pub async fn new(services: &Services, name: &str) -> Self {
        let subject = format!("{name}-{}", B64.encode(rand::random::<[u8; 6]>()));
        let directory = Directory::new(&services.directory, &services.host.token(&subject, false));
        let user_id = directory.register().await.unwrap();
        let identity = SigningKey::from_bytes(&rand::random());
        directory.set_identity(&identity.verifying_key(), false).await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = (dir.path().join("device.db"), rand::random());
        let mut device = Device::create(&path, &key, &identity, user_id).unwrap();
        directory.register_device(&device.registration(), Some("telefono")).await.unwrap();
        let mut connection = Connection::connect(&services.delivery).await.unwrap();
        let mailbox = device.create_mailbox(&mut connection).await.unwrap();
        device.upload_key_packages(&directory, mailbox, 3).await.unwrap();
        Self { subject, user_id, identity, directory, connection, device, mailbox, path, key, _dir: dir }
    }

    /// Another device of the same person, with the same identity key.
    pub async fn another_device(&self, services: &Services, host_device: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = (dir.path().join("device.db"), rand::random());
        let mut device = Device::create(&path, &key, &self.identity, self.user_id).unwrap();
        let directory = Directory::new(&services.directory, &services.host.token(&self.subject, false));
        directory.register_device(&device.registration(), Some(host_device)).await.unwrap();
        let mut connection = Connection::connect(&services.delivery).await.unwrap();
        let mailbox = device.create_mailbox(&mut connection).await.unwrap();
        device.upload_key_packages(&directory, mailbox, 3).await.unwrap();
        Self {
            subject: self.subject.clone(),
            user_id: self.user_id,
            identity: self.identity.clone(),
            directory,
            connection,
            device,
            mailbox,
            path,
            key,
            _dir: dir,
        }
    }

    pub async fn join(&mut self) -> Vec<u8> {
        self.device.join(&mut self.connection, self.mailbox).await.unwrap().pop().expect("a Welcome")
    }

    pub async fn receive(&mut self, group: &[u8]) -> Result<Vec<Received>, Error> {
        self.device.receive(&mut self.connection, group).await
    }

    pub async fn send(&mut self, group: &[u8], text: &[u8]) {
        self.device.send(&mut self.connection, group, text).await.unwrap();
    }
}

pub fn from(sender: [u8; 16], content: &[u8]) -> Received {
    Received { sender, device_id: [0; 16], content: content.to_vec(), event: sigilo_client::Event::Message }
}

/// The delivery service with tokens on, and the issuer that makes them. The names are what both are configured with.
pub struct TokenServices {
    pub delivery: String,
    pub issuer: String,
    pub host: Host,
    /// What the delivery service accepts, to change while it runs.
    pub policy: std::sync::Arc<sigilo_server::TokenPolicy>,
    pub pool: PgPool,
    pub store: FakeStore,
}

pub const ISSUER_NAME: &str = "issuer.test";
pub const ORIGIN_NAME: &str = "delivery.test";

/// Starts a token issuer on its own and returns its URL.
pub async fn start_issuer(pool: &PgPool, host: &Host, quota: u32, policy: Option<sigilo_webhook::Webhook>) -> String {
    let entry = sigilo_issuer::KeyEntry {
        key: sigilo_proto::token::IssuerKey::generate().unwrap(),
        not_before: now() - 60,
        not_after: now() + 3600,
    };
    let mut config = sigilo_issuer::Config::new("sigilo".into(), host.jwks(), vec![entry]);
    config.quota = quota;
    config.policy = policy;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let router = sigilo_issuer::app(pool.clone(), config).await.unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}

/// An issuer alone, with the host's policy if given.
pub async fn issuer_only(quota: u32, policy: Option<sigilo_webhook::Webhook>) -> (String, Host) {
    let _starting = STARTING.lock().await;
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL");
    let pool = PgPool::connect(&database).await.unwrap();
    let host = Host::new();
    (start_issuer(&pool, &host, quota, policy).await, host)
}

/// `quota` tokens per subject and day.
pub async fn token_services(quota: u32) -> TokenServices {
    let _starting = STARTING.lock().await;
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL");
    let pool = PgPool::connect(&database).await.unwrap();
    let host = Host::new();
    let issuer = start_issuer(&pool, &host, quota, None).await;

    // The delivery service learns the public keys the way anyone does, from the issuer.
    let keys = sigilo_client::Issuer::new(&issuer, "", ISSUER_NAME, ORIGIN_NAME).keys().await.unwrap();
    let policy = std::sync::Arc::new(sigilo_server::TokenPolicy::new(
        keys.into_iter().map(|k| k.key).collect(),
        ISSUER_NAME,
        ORIGIN_NAME,
    ));
    let store = FakeStore::start().await;
    let options = sigilo_server::Options {
        tokens: Some(policy.clone()),
        objects: Some(std::sync::Arc::new(store.clone())),
        ..Default::default()
    };
    let delivery = sigilo_server::app_with(pool.clone(), options).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v0/ws", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, delivery).await.unwrap() });
    TokenServices { delivery: url, issuer, host, policy, pool, store }
}

/// A host that answers the policy webhook with `decide`, after checking the signature with `key`.
pub async fn fake_host(
    key: Vec<u8>,
    decide: impl Fn(&serde_json::Value) -> serde_json::Value + Send + Sync + 'static,
) -> String {
    use axum::{body::Bytes, http::HeaderMap, routing::post, Json, Router};
    let decide = std::sync::Arc::new(decide);
    let router = Router::new().route(
        "/",
        post(move |headers: HeaderMap, body: Bytes| {
            let (key, decide) = (key.clone(), decide.clone());
            async move {
                let header = headers.get("sigilo-signature").and_then(|v| v.to_str().ok()).unwrap_or_default();
                if sigilo_webhook::verify(&key, header, &body, now()).is_err() {
                    return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({})));
                }
                (StatusCode::OK, Json(decide(&serde_json::from_slice(&body).unwrap())))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}

/// A directory that mirrors the keys of the issuer at `issuer_url` (spec/07 §7.5); returns its URL.
pub async fn start_mirror(issuer_url: &str) -> String {
    let _starting = STARTING.lock().await;
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL");
    let pool = PgPool::connect(&database).await.unwrap();
    let host = Host::new();
    let mut config =
        sigilo_directory::Config::new("sigilo".into(), host.jwks(), host.hmac_key.clone(), host.removal_key.clone());
    config.token_issuer = Some(issuer_url.into());
    let router = sigilo_directory::app(pool, config).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}

/// An object storage in memory: it signs nothing, and serves what the URLs it makes up say.
#[derive(Clone)]
pub struct FakeStore {
    base: String,
    pub objects: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>>,
    /// Set it and deleting fails, as when the storage is down.
    pub failing: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// How many uploads still go through: the next one fails, and every one after it, until it is set high again.
    pub uploads_left: std::sync::Arc<std::sync::atomic::AtomicI64>,
    /// Set it and reading fails (not a missing object: the storage errors), as when the storage is down.
    pub unreadable: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl FakeStore {
    pub async fn start() -> Self {
        use axum::{
            body::Bytes,
            extract::{Path, State},
            routing::get,
            Router,
        };
        type Objects = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>>;
        let objects = Objects::default();
        let uploads_left = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(i64::MAX));
        let left = uploads_left.clone();
        let unreadable = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let broken = unreadable.clone();
        let router = Router::new()
            .route(
                "/o/{*key}",
                get(move |State(o): State<Objects>, Path(key): Path<String>| {
                    let broken = broken.clone();
                    async move {
                        if broken.load(std::sync::atomic::Ordering::SeqCst) {
                            return (StatusCode::INTERNAL_SERVER_ERROR, Vec::new());
                        }
                        match o.lock().unwrap().get(&key) {
                            Some(bytes) => (StatusCode::OK, bytes.clone()),
                            None => (StatusCode::NOT_FOUND, Vec::new()),
                        }
                    }
                })
                .put(move |State(o): State<Objects>, Path(key): Path<String>, body: Bytes| {
                    let left = left.clone();
                    async move {
                        if left.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) <= 0 {
                            return StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        o.lock().unwrap().insert(key, body.to_vec());
                        StatusCode::OK
                    }
                }),
            )
            .with_state(objects.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/o/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self { base, objects, failing: Default::default(), uploads_left, unreadable }
    }

    pub fn count(&self, prefix: &str) -> usize {
        self.objects.lock().unwrap().keys().filter(|k| k.starts_with(prefix)).count()
    }
}

impl sigilo_server::ObjectStore for FakeStore {
    fn urls(
        &self,
        object: &str,
        _size: u64,
        _lifetime: u32,
    ) -> Result<sigilo_server::Links, sigilo_server::StoreError> {
        let url = format!("{}{object}", self.base);
        Ok(sigilo_server::Links { upload: url.clone(), download: url })
    }

    fn delete<'a>(
        &'a self,
        object: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), sigilo_server::StoreError>> + Send + 'a>> {
        Box::pin(async move {
            if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(sigilo_server::StoreError);
            }
            self.objects.lock().unwrap().remove(object);
            Ok(())
        })
    }
}
