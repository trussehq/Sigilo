//! The delivery service as a program (spec/05). It is set up with environment variables:
//!
//! - `SIGILO_DATABASE_URL`, `SIGILO_LISTEN` (default `127.0.0.1:8080`);
//! - `SIGILO_TOKEN_KEYS_URL`: where the issuer's keys are listed (`…/v0/token-keys`, on the issuer or on a
//!   directory that mirrors it), read again every `SIGILO_TOKEN_KEYS_REFRESH` seconds (600);
//! - `SIGILO_ISSUER_NAME` and `SIGILO_ORIGIN_NAME`: the names that make up the fixed challenge (spec/07 §7.2);
//! - the limits of spec/05 §5.9, per queue or mailbox: `SIGILO_LIMIT_QUEUE_PER_MINUTE` (300),
//!   `SIGILO_LIMIT_QUEUE_BYTES` (256 MiB), `SIGILO_LIMIT_KNOCKS_PER_DAY` (24),
//!   `SIGILO_LIMIT_WELCOMES_PER_HOUR` (120), `SIGILO_LIMIT_MAILBOX_BYTES` (64 MiB),
//!   `SIGILO_LIMIT_QUEUE_READS_PER_MINUTE` (1200), `SIGILO_LIMIT_MAILBOX_READS_PER_MINUTE` (600),
//!   `SIGILO_LIMIT_QUEUE_SUBSCRIBERS` (2000);
//! - the backup boxes (spec/09): `SIGILO_LIMIT_BOX_BYTES` (1 GiB), `SIGILO_LIMIT_BOX_ENTRY_BYTES` (32 MiB),
//!   `SIGILO_LIMIT_BOX_WRITERS` (64), `SIGILO_LIMIT_BOX_REQUESTS_PER_MINUTE` (600),
//!   `SIGILO_BOX_IDLE_EXPIRY_DAYS` (365);
//! - ephemeral envelopes (spec/03 §3.1): `SIGILO_LIMIT_QUEUE_EPHEMERAL_PER_MINUTE` (120),
//!   `SIGILO_EPHEMERAL_TTL_SECONDS` (60);
//! - `SIGILO_DEV_NO_TOKENS=1` instead of the three above: nothing costs a token. For development only.
//!
//! `CreateAttachment` and the backup box answer `not_found` until an object storage is plugged in (`app_with`).

use std::{sync::Arc, time::Duration};

use sigilo_server::{app_with, fetch_token_keys, keep_token_keys_fresh, Options, TokenPolicy};
use sqlx::postgres::PgPoolOptions;

type Failure = Box<dyn std::error::Error>;

fn env(name: &str) -> Result<String, Failure> {
    std::env::var(name).map_err(|_| format!("{name} isn't set").into())
}

fn number(name: &str, default: u64) -> Result<u64, Failure> {
    std::env::var(name).map_or(Ok(default), |v| v.parse().map_err(|_| format!("{name} isn't a number").into()))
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
    let limits = sigilo_server::Limits {
        queue_envelopes_per_minute: number("SIGILO_LIMIT_QUEUE_PER_MINUTE", 300)?.try_into()?,
        queue_bytes: number("SIGILO_LIMIT_QUEUE_BYTES", 256 << 20)?,
        knocks_per_day: number("SIGILO_LIMIT_KNOCKS_PER_DAY", 24)?.try_into()?,
        mailbox_welcomes_per_hour: number("SIGILO_LIMIT_WELCOMES_PER_HOUR", 120)?.try_into()?,
        mailbox_bytes: number("SIGILO_LIMIT_MAILBOX_BYTES", 64 << 20)?,
        queue_reads_per_minute: number("SIGILO_LIMIT_QUEUE_READS_PER_MINUTE", 1200)?.try_into()?,
        mailbox_reads_per_minute: number("SIGILO_LIMIT_MAILBOX_READS_PER_MINUTE", 600)?.try_into()?,
        queue_subscribers: number("SIGILO_LIMIT_QUEUE_SUBSCRIBERS", 2000)?.try_into()?,
        box_bytes: number("SIGILO_LIMIT_BOX_BYTES", 1 << 30)?,
        box_entry_max: number("SIGILO_LIMIT_BOX_ENTRY_BYTES", 32 << 20)?,
        box_writers: number("SIGILO_LIMIT_BOX_WRITERS", 64)?.try_into()?,
        box_requests_per_minute: number("SIGILO_LIMIT_BOX_REQUESTS_PER_MINUTE", 600)?.try_into()?,
        box_idle_expiry: number("SIGILO_BOX_IDLE_EXPIRY_DAYS", 365)? * 86_400,
        queue_ephemeral_per_minute: number("SIGILO_LIMIT_QUEUE_EPHEMERAL_PER_MINUTE", 120)?.try_into()?,
        ephemeral_ttl: number("SIGILO_EPHEMERAL_TTL_SECONDS", 60)?,
    };
    let router = app_with(pool, Options { tokens: policy, limits, ..Options::default() }).await?;
    let listen = std::env::var("SIGILO_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
    // Plain WebSocket: TLS 1.3 is terminated in front of it (spec/05 §5.2).
    axum::serve(tokio::net::TcpListener::bind(&listen).await?, router).await?;
    Ok(())
}
