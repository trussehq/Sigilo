//! Throwaway services for trying the plugin by hand (see `examples/tauri-app`): the delivery service, the
//! directory and a "login" that hands out host JWTs to anyone who asks. FOR TESTING ONLY: a real host signs
//! tokens only for people who have logged in.
//!
//! Environment: `SIGILO_DEV_DATABASE_URL` (a Postgres that can be thrown away), `SIGILO_DEV_BIND` (default
//! `127.0.0.1`), `SIGILO_DEV_PORT` (default 8081: delivery; the directory, the login and the object storage take
//! the next three), `SIGILO_DEV_SEED` (any text: the same seed gives the same host keys across restarts),
//! `SIGILO_DEV_OBJECTS` (the folder the object storage keeps its files in, `dev-objects` by default) and
//! `SIGILO_DEV_PUBLIC` (the host name the clients reach the object storage by, `127.0.0.1` by default).

use std::{collections::HashMap, future::Future, path::PathBuf, pin::Pin};

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{pkcs8::EncodePrivateKey, SigningKey};
use jsonwebtoken::{jwk::JwkSet, Algorithm, EncodingKey, Header};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

/// What the delivery service needs for attachments and the backup box, kept in a folder and served over plain HTTP:
/// the pre-signed URLs of a real object storage, without one.
struct Folder {
    dir: PathBuf,
    base: String,
}

impl Folder {
    fn file(dir: &std::path::Path, object: &str) -> PathBuf {
        // The slashes of an object's name go, so that nothing leaves the folder.
        dir.join(object.replace('/', "%2F"))
    }
}

impl sigilo_server::ObjectStore for Folder {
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
    ) -> Pin<Box<dyn Future<Output = Result<(), sigilo_server::StoreError>> + Send + 'a>> {
        Box::pin(async move {
            let _ = std::fs::remove_file(Self::file(&self.dir, object));
            Ok(())
        })
    }
}

/// A key that only depends on the seed and on what it is for.
fn derive(seed: &str, what: &str) -> [u8; 32] {
    Sha256::digest(format!("sigilo-dev-services/{what}/{seed}")).into()
}

#[tokio::main]
async fn main() {
    let database = std::env::var("SIGILO_DEV_DATABASE_URL").expect("SIGILO_DEV_DATABASE_URL");
    let bind = std::env::var("SIGILO_DEV_BIND").unwrap_or_else(|_| "127.0.0.1".into());
    let port: u16 = std::env::var("SIGILO_DEV_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8081);
    let seed = std::env::var("SIGILO_DEV_SEED").unwrap_or_else(|_| "dev".into());

    let signing = SigningKey::from_bytes(&derive(&seed, "jwt"));
    let removal = SigningKey::from_bytes(&derive(&seed, "removal"));
    let hmac_key = derive(&seed, "hmac").to_vec();
    let jwks: JwkSet = serde_json::from_value(json!({ "keys": [{
        "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k1",
        "x": B64.encode(signing.verifying_key().as_bytes()),
    }]}))
    .unwrap();

    let public = std::env::var("SIGILO_DEV_PUBLIC").unwrap_or_else(|_| "127.0.0.1".into());
    let objects = PathBuf::from(std::env::var("SIGILO_DEV_OBJECTS").unwrap_or_else(|_| "dev-objects".into()));
    std::fs::create_dir_all(&objects).expect("the folder for the objects");
    let folder = Folder { dir: objects.clone(), base: format!("http://{public}:{}/o/", port + 3) };

    let pool = PgPool::connect(&database).await.expect("the database");
    let options = sigilo_server::Options { objects: Some(std::sync::Arc::new(folder)), ..Default::default() };
    let delivery = sigilo_server::app_with(pool.clone(), options).await.unwrap();
    let config = sigilo_directory::Config::new("sigilo".into(), jwks, hmac_key, removal);
    let directory = sigilo_directory::app(pool, config).await.unwrap();

    let encoding = EncodingKey::from_ed_der(signing.to_pkcs8_der().unwrap().as_bytes());
    let login = Router::new().route(
        "/token",
        get(move |Query(query): Query<HashMap<String, String>>| {
            let exp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 3600;
            let claims = json!({ "sub": query.get("sub").cloned().unwrap_or_default(), "aud": "sigilo", "exp": exp });
            let mut header = Header::new(Algorithm::EdDSA);
            header.kid = Some("k1".into());
            let token = jsonwebtoken::encode(&header, &claims, &encoding).unwrap();
            // The example app's webview is on another origin and fetches this.
            async move { ([("access-control-allow-origin", "*")], token) }
        }),
    );

    let storage = Router::new()
        .route(
            "/o/{*key}",
            get(|State(dir): State<PathBuf>, Path(key): Path<String>| async move {
                match std::fs::read(Folder::file(&dir, &key)) {
                    Ok(bytes) => (StatusCode::OK, bytes),
                    Err(_) => (StatusCode::NOT_FOUND, Vec::new()),
                }
            })
            .put(|State(dir): State<PathBuf>, Path(key): Path<String>, body: Bytes| async move {
                match std::fs::write(Folder::file(&dir, &key), body) {
                    Ok(()) => StatusCode::OK,
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
                }
            }),
        )
        .with_state(objects);

    for (offset, router) in [delivery, directory, login, storage].into_iter().enumerate() {
        let listener = tokio::net::TcpListener::bind((bind.as_str(), port + offset as u16)).await.unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    }
    println!("delivery  ws://{bind}:{port}/v0/ws");
    println!("directory http://{bind}:{}", port + 1);
    println!("login     http://{bind}:{}/token?sub=NAME", port + 2);
    println!("objects   http://{public}:{}/o/", port + 3);
    std::future::pending::<()>().await;
}
