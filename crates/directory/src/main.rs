//! The directory as a program (spec/06). It is set up with environment variables:
//!
//! - `SIGILO_DATABASE_URL`, `SIGILO_LISTEN` (default `127.0.0.1:8082`);
//! - `SIGILO_AUDIENCE` and optionally `SIGILO_HOST_ISSUER`: the `aud` and `iss` of the host's JWTs;
//! - `SIGILO_JWKS_URL`, or else the host's OIDC discovery under `SIGILO_HOST_ISSUER`; read again every
//!   `SIGILO_JWKS_REFRESH` seconds (600);
//! - `SIGILO_HOST_HMAC_KEY`: the secret the host signs its removals with (spec/06 §6.8);
//! - `SIGILO_HOST_REMOVAL_KEY_FILE`: the key that signs host removals (spec/01 §1.6), made on first start;
//! - `SIGILO_MFA_VALUES` (`mfa`, comma-separated) and `SIGILO_CLAIMS_PER_HOUR` (200);
//! - `SIGILO_POLICY_URL` and `SIGILO_POLICY_KEY`: the host's policy webhook and the secret it signs with;
//! - `SIGILO_TOKEN_ISSUER_URL`: with it, `GET /v0/token-keys` mirrors the issuer's keys (spec/07 §7.5).

use std::{os::unix::fs::OpenOptionsExt, sync::Arc, time::Duration};

use ed25519_dalek::SigningKey;
use sigilo_directory::{app, Config};
use sqlx::postgres::PgPoolOptions;

type Failure = Box<dyn std::error::Error>;

fn env(name: &str) -> Result<String, Failure> {
    std::env::var(name).map_err(|_| format!("{name} isn't set").into())
}

fn number(name: &str, default: u64) -> Result<u64, Failure> {
    std::env::var(name).map_or(Ok(default), |v| v.parse().map_err(|_| format!("{name} isn't a number").into()))
}

/// The removal key lives in a file as 64 hex digits. If there is none, a new one is made, readable only by its owner.
fn removal_key(file: &str) -> Result<SigningKey, Failure> {
    match std::fs::read_to_string(file) {
        Ok(text) => {
            let text = text.trim();
            let bytes: Vec<u8> = (0..text.len() / 2)
                .map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2).unwrap_or("zz"), 16))
                .collect::<Result<_, _>>()
                .map_err(|_| format!("{file} isn't 64 hex digits"))?;
            Ok(SigningKey::from_bytes(&bytes.try_into().map_err(|_| format!("{file} isn't 64 hex digits"))?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = SigningKey::from_bytes(&rand::random());
            let hex: String = key.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
            let mut out = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(file)?;
            std::io::Write::write_all(&mut out, hex.as_bytes())?;
            eprintln!("made the host removal key in {file}");
            Ok(key)
        }
        Err(e) => Err(e.into()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let issuer = std::env::var("SIGILO_HOST_ISSUER").ok();
    let jwks = sigilo_hostjwt::Jwks::load(
        std::env::var("SIGILO_JWKS_URL").ok().as_deref(),
        issuer.as_deref(),
        Duration::from_secs(number("SIGILO_JWKS_REFRESH", 600)?),
    )
    .await?;
    let mut config = Config::new(
        env("SIGILO_AUDIENCE")?,
        jsonwebtoken::jwk::JwkSet { keys: Vec::new() },
        env("SIGILO_HOST_HMAC_KEY")?.into_bytes(),
        removal_key(&env("SIGILO_HOST_REMOVAL_KEY_FILE")?)?,
    );
    config.jwks = jwks;
    config.issuer = issuer;
    if let Ok(values) = std::env::var("SIGILO_MFA_VALUES") {
        config.mfa_values = values.split(',').map(|v| v.trim().to_string()).collect();
    }
    config.claims_per_hour = number("SIGILO_CLAIMS_PER_HOUR", 200)?.try_into()?;
    if let Ok(url) = std::env::var("SIGILO_POLICY_URL") {
        let key = env("SIGILO_POLICY_KEY")?;
        config.policy = Arc::new(sigilo_webhook::Webhook::new(&url, key.into_bytes(), Duration::from_secs(3)));
    }
    config.token_issuer = std::env::var("SIGILO_TOKEN_ISSUER_URL").ok();

    let pool = PgPoolOptions::new().max_connections(10).connect(&env("SIGILO_DATABASE_URL")?).await?;
    let router = app(pool, config).await?;
    let listen = std::env::var("SIGILO_LISTEN").unwrap_or_else(|_| "127.0.0.1:8082".into());
    // Plain HTTP: TLS is terminated in front of it.
    axum::serve(tokio::net::TcpListener::bind(&listen).await?, router).await?;
    Ok(())
}
