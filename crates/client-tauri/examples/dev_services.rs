//! Throwaway services for trying the plugin by hand (see `examples/tauri-app`): the delivery service, the
//! directory and a "login" that hands out host JWTs to anyone who asks. FOR TESTING ONLY: a real host signs
//! tokens only for people who have logged in.
//!
//! Environment: `SIGILO_DEV_DATABASE_URL` (a Postgres that can be thrown away), `SIGILO_DEV_BIND` (default
//! `127.0.0.1`), `SIGILO_DEV_PORT` (default 8081: delivery; the directory is the next port and the login the
//! one after), `SIGILO_DEV_SEED` (any text: the same seed gives the same host keys across restarts).

use std::collections::HashMap;

use axum::{extract::Query, routing::get, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{pkcs8::EncodePrivateKey, SigningKey};
use jsonwebtoken::{jwk::JwkSet, Algorithm, EncodingKey, Header};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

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

    let pool = PgPool::connect(&database).await.expect("the database");
    let delivery = sigilo_server::app_with(pool.clone(), sigilo_server::Options::default()).await.unwrap();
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

    for (offset, router) in [delivery, directory, login].into_iter().enumerate() {
        let listener = tokio::net::TcpListener::bind((bind.as_str(), port + offset as u16)).await.unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    }
    println!("delivery  ws://{bind}:{port}/v0/ws");
    println!("directory http://{bind}:{}", port + 1);
    println!("login     http://{bind}:{}/token?sub=NAME", port + 2);
    std::future::pending::<()>().await;
}
