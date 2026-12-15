//! The token issuer as a program (spec/07). It is set up with environment variables:
//!
//! - `SIGILO_DATABASE_URL`, `SIGILO_LISTEN` (default `127.0.0.1:8081`);
//! - `SIGILO_AUDIENCE` and optionally `SIGILO_HOST_ISSUER`: the `aud` and `iss` of the host's JWTs;
//! - `SIGILO_JWKS_URL`, or else the host's OIDC discovery under `SIGILO_HOST_ISSUER`; read again every
//!   `SIGILO_JWKS_REFRESH` seconds (600);
//! - `SIGILO_ISSUER_KEYS`: the file with the signing keys, made by `sigilo-issuer new-key FILE DAYS`;
//! - `SIGILO_TOKEN_QUOTA` (64) and `SIGILO_TOKEN_PERIOD` (86400 seconds);
//! - `SIGILO_POLICY_URL` and `SIGILO_POLICY_KEY`: the host's policy webhook and the secret it signs with.

use std::{
    os::unix::fs::OpenOptionsExt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::{json, Value};
use sigilo_issuer::{app, Config, KeyEntry};
use sigilo_proto::token::IssuerKey;
use sqlx::postgres::PgPoolOptions;

type Failure = Box<dyn std::error::Error>;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock after 1970").as_secs()
}

fn env(name: &str) -> Result<String, Failure> {
    std::env::var(name).map_err(|_| format!("{name} isn't set").into())
}

fn number(name: &str, default: u64) -> Result<u64, Failure> {
    std::env::var(name).map_or(Ok(default), |v| v.parse().map_err(|_| format!("{name} isn't a number").into()))
}

/// `new-key FILE DAYS`: adds a signing key, good for tokens from now on and for `DAYS` days.
fn new_key(file: &str, days: u64) -> Result<(), Failure> {
    let mut keys: Vec<Value> = match std::fs::read_to_string(file) {
        Ok(text) => serde_json::from_str(&text)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let key = IssuerKey::generate().map_err(|e| e.0)?;
    keys.push(
        json!({ "pem": key.to_pem().map_err(|e| e.0)?, "not_before": now(), "not_after": now() + days * 86_400 }),
    );
    // The file holds private keys: only its owner reads it.
    let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(file)?;
    std::io::Write::write_all(&mut out, serde_json::to_string_pretty(&keys)?.as_bytes())?;
    eprintln!("key added to {file}: {} keys in all", keys.len());
    Ok(())
}

fn load_keys(file: &str) -> Result<Vec<KeyEntry>, Failure> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("can't read {file}: {e}"))?;
    let keys: Vec<Value> = serde_json::from_str(&text)?;
    keys.iter()
        .map(|k| {
            Ok(KeyEntry {
                key: IssuerKey::from_pem(k["pem"].as_str().ok_or("a key has no pem")?).map_err(|e| e.0)?,
                not_before: k["not_before"].as_u64().ok_or("a key has no not_before")?,
                not_after: k["not_after"].as_u64().ok_or("a key has no not_after")?,
            })
        })
        .collect()
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().collect();
    if let [_, command, file, days] = &args[..] {
        if command == "new-key" {
            return new_key(file, days.parse()?);
        }
    }
    if args.len() > 1 {
        return Err("usage: sigilo-issuer [new-key FILE DAYS]".into());
    }

    let issuer = std::env::var("SIGILO_HOST_ISSUER").ok();
    let jwks = sigilo_hostjwt::Jwks::load(
        std::env::var("SIGILO_JWKS_URL").ok().as_deref(),
        issuer.as_deref(),
        Duration::from_secs(number("SIGILO_JWKS_REFRESH", 600)?),
    )
    .await?;
    let keys = load_keys(&env("SIGILO_ISSUER_KEYS")?)?;
    if keys.is_empty() {
        return Err("SIGILO_ISSUER_KEYS has no keys: make one with `sigilo-issuer new-key FILE DAYS`".into());
    }
    let mut config = Config::new(env("SIGILO_AUDIENCE")?, jsonwebtoken::jwk::JwkSet { keys: Vec::new() }, keys);
    config.jwks = jwks;
    config.issuer = issuer;
    config.quota = number("SIGILO_TOKEN_QUOTA", 64)?.try_into()?;
    config.period = number("SIGILO_TOKEN_PERIOD", 86_400)?;
    if let Ok(url) = std::env::var("SIGILO_POLICY_URL") {
        let key = env("SIGILO_POLICY_KEY")?;
        config.policy = Some(sigilo_webhook::Webhook::new(&url, key.into_bytes(), Duration::from_secs(3)));
    }

    let pool = PgPoolOptions::new().max_connections(10).connect(&env("SIGILO_DATABASE_URL")?).await?;
    let router = app(pool, config).await?;
    let listen = std::env::var("SIGILO_LISTEN").unwrap_or_else(|_| "127.0.0.1:8081".into());
    // Plain HTTP: TLS is terminated in front of it.
    axum::serve(tokio::net::TcpListener::bind(&listen).await?, router).await?;
    Ok(())
}
