//! The delivery service as a program (spec/05). It is set up with environment variables:
//!
//! - `SIGILO_DATABASE_URL`, `SIGILO_LISTEN` (default `127.0.0.1:8080`);
//! - `SIGILO_TOKEN_KEYS_URL`: where the issuer's keys are listed (`…/v0/token-keys`, on the issuer or on a
//!   directory that mirrors it), read again every `SIGILO_TOKEN_KEYS_REFRESH` seconds (600);
//! - `SIGILO_ISSUER_NAME` and `SIGILO_ORIGIN_NAME`: the names that make up the fixed challenge (spec/07 §7.2);
//! - `SIGILO_DEV_NO_TOKENS=1` instead of the three above: nothing costs a token. For development only.
//!
//! `CreateAttachment` answers `not_found` until an object storage is plugged in (`app_with`).

use std::{sync::Arc, time::Duration};

use sigilo_server::{app_with, fetch_token_keys, keep_token_keys_fresh, TokenPolicy};
use sqlx::postgres::PgPoolOptions;

type Failure = Box<dyn std::error::Error>;

fn env(name: &str) -> Result<String, Failure> {
    std::env::var(name).map_err(|_| format!("{name} isn't set").into())
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let pool = PgPoolOptions::new().max_connections(10).connect(&env("SIGILO_DATABASE_URL")?).await?;
    let policy = if std::env::var("SIGILO_DEV_NO_TOKENS").as_deref() == Ok("1") {
        None
    } else {
        let url = env("SIGILO_TOKEN_KEYS_URL")
            .map_err(|e| format!("{e}; set SIGILO_DEV_NO_TOKENS=1 to run without tokens, for development only"))?;
        let keys = fetch_token_keys(&url).await?;
        if keys.is_empty() {
            return Err("the issuer lists no keys".into());
        }
        let policy = Arc::new(TokenPolicy::new(keys, &env("SIGILO_ISSUER_NAME")?, &env("SIGILO_ORIGIN_NAME")?));
        let every = std::env::var("SIGILO_TOKEN_KEYS_REFRESH").ok().map_or(Ok(600), |v| v.parse::<u64>())?;
        keep_token_keys_fresh(policy.clone(), pool.clone(), url, Duration::from_secs(every));
        Some(policy)
    };
    let router = app_with(pool, policy, None).await?;
    let listen = std::env::var("SIGILO_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
    // Plain WebSocket: TLS 1.3 is terminated in front of it (spec/05 §5.2).
    axum::serve(tokio::net::TcpListener::bind(&listen).await?, router).await?;
    Ok(())
}
