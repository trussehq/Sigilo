//! The delivery service (spec/05): ordered queues and mailboxes of opaque envelopes.
//!
//! It never logs anything about a request: IDs, keys and addresses stay out of
//! every output (spec/05 §5.10).

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{
        ws::{Message, WebSocket},
        State, WebSocketUpgrade,
    },
    response::Response as HttpResponse,
    routing::get,
    Router,
};
use ed25519_dalek::VerifyingKey;
use sigilo_proto::{
    crypto::verify_with_label,
    envelope::{inspect, Kind},
    frames::*,
    token::{challenge_digest, Token, TokenKey},
};
use sqlx::PgPool;
use tls_codec::{Deserialize, Serialize, VLBytes};

const QUEUE_RETENTION: u64 = 30 * 86_400;
const MAILBOX_RETENTION: u64 = 180 * 86_400;
const ROTATION_GRACE: u64 = 600;
const MAX_ITEMS: u16 = 100;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock after 1970").as_secs()
}

/// What the delivery service needs to check anonymous tokens (spec/07 §7.4): the issuer's public keys, current
/// and previous, and the digest of the fixed challenge. It shares nothing else with the issuer.
pub struct TokenPolicy {
    pub keys: Vec<TokenKey>,
    pub challenge_digest: [u8; 32],
}

impl TokenPolicy {
    pub fn new(keys: Vec<TokenKey>, issuer_name: &str, origin_name: &str) -> Self {
        Self { keys, challenge_digest: challenge_digest(issuer_name, origin_name) }
    }

    /// The token's key and nonce, if it's a valid token for this service. It says nothing about whether the
    /// nonce is already spent.
    fn check(&self, bytes: &[u8]) -> Result<([u8; 32], [u8; 32]), Status> {
        let token = Token::from_bytes(bytes).ok_or(Status::BadToken)?;
        let key = self.keys.iter().find(|k| k.key_id() == token.token_key_id).ok_or(Status::BadToken)?;
        if token.challenge_digest != self.challenge_digest || !key.verify(&token) {
            return Err(Status::BadToken);
        }
        Ok((token.token_key_id, token.nonce))
    }
}

/// Creates the tables and returns the router. Nothing costs a token: anyone can create queues and mailboxes.
/// Use [`app_with_tokens`] anywhere that isn't a test.
///
/// shortcut: no rate limits or quotas besides the tokens; add them before any deployment.
pub async fn app(pool: PgPool) -> Result<Router, sqlx::Error> {
    app_with_tokens(pool, None).await
}

/// [`app`], and with a [`TokenPolicy`] a queue or a mailbox costs one token (spec/07 §7.4).
pub async fn app_with_tokens(pool: PgPool, tokens: Option<TokenPolicy>) -> Result<Router, sqlx::Error> {
    sqlx::raw_sql(include_str!("schema.sql")).execute(&pool).await?;
    if let Some(policy) = &tokens {
        // When a key retires, its spent set goes with it.
        let ids: Vec<Vec<u8>> = policy.keys.iter().map(|k| k.key_id().to_vec()).collect();
        sqlx::query("DELETE FROM spent_tokens WHERE token_key_id <> ALL($1)").bind(ids).execute(&pool).await?;
    }
    let tokens = tokens.map(Arc::new);
    let sweeper = pool.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_secs(600));
        loop {
            every.tick().await;
            // Each sweep also records, per queue, the highest sequence number it deleted.
            for (items, owners, key) in
                [("queue_items", "queues", "queue_id"), ("mailbox_items", "mailboxes", "mailbox_id")]
            {
                let sql = format!(
                    "WITH gone AS (DELETE FROM {items} WHERE expires_at <= $1 RETURNING {key}, seq) \
                     UPDATE {owners} o SET purged_seq = GREATEST(o.purged_seq, g.top) \
                     FROM (SELECT {key}, max(seq) AS top FROM gone GROUP BY {key}) g WHERE o.{key} = g.{key}"
                );
                if sqlx::query(&sql).bind(now() as i64).execute(&sweeper).await.is_err() {
                    eprintln!("retention sweep failed");
                }
            }
        }
    });
    Ok(Router::new().route("/v0/ws", get(upgrade)).with_state(Shared { pool, tokens }))
}

#[derive(Clone)]
struct Shared {
    pool: PgPool,
    tokens: Option<Arc<TokenPolicy>>,
}

async fn upgrade(ws: WebSocketUpgrade, State(Shared { pool, tokens }): State<Shared>) -> HttpResponse {
    ws.max_message_size(MAX_FRAME as usize).on_upgrade(move |socket| connection(socket, pool, tokens))
}

async fn connection(mut socket: WebSocket, pool: PgPool, tokens: Option<Arc<TokenPolicy>>) {
    let nonce: [u8; 32] = rand::random();
    let hello = Hello { version: 0, nonce, max_frame_size: MAX_FRAME };
    if send(&mut socket, &hello).await.is_err() {
        return;
    }
    let mut expected = 1u64;
    while let Some(Ok(message)) = socket.recv().await {
        let Message::Binary(bytes) = message else { continue };
        // A frame that doesn't parse, or a request_id out of order, ends the connection.
        let Ok(frame) = ClientFrame::tls_deserialize_exact(bytes) else { break };
        if frame.request_id != expected {
            break;
        }
        expected += 1;
        let (status, body) = match handle(&pool, tokens.as_deref(), &nonce, &frame).await {
            Ok(body) => (Status::Ok, body),
            Err(status) => (status, Vec::new()),
        };
        let response = Response { request_id: frame.request_id, status, body: VLBytes::new(body) };
        if send(&mut socket, &response).await.is_err() {
            break;
        }
    }
}

async fn send(socket: &mut WebSocket, value: &impl Serialize) -> Result<(), ()> {
    let bytes = value.tls_serialize_detached().map_err(drop)?;
    socket.send(Message::Binary(bytes.into())).await.map_err(drop)
}

fn parse<T: Deserialize>(frame: &ClientFrame) -> Result<T, Status> {
    T::tls_deserialize_exact(frame.body.as_slice()).map_err(|_| Status::Malformed)
}

fn database(_: sqlx::Error) -> Status {
    eprintln!("database error");
    Status::Internal
}

#[derive(Clone, Copy)]
enum Owner {
    Queue,
    Mailbox,
}

/// spec/05 §5.3. A missing resource and a wrong signature answer the same.
/// Returns the key that signed, which may be a queue's previous key still in its grace period.
async fn authorize(
    pool: &PgPool,
    owner: Owner,
    id: &[u8],
    nonce: &[u8; 32],
    frame: &ClientFrame,
) -> Result<Vec<u8>, Status> {
    let keys: Option<(Vec<u8>, Option<Vec<u8>>)> = match owner {
        Owner::Queue => sqlx::query_as(
            "SELECT auth_key, CASE WHEN prev_valid_until > $2 THEN prev_auth_key END FROM queues WHERE queue_id = $1",
        )
        .bind(id)
        .bind(now() as i64)
        .fetch_optional(pool)
        .await,
        Owner::Mailbox => {
            sqlx::query_as("SELECT auth_key, NULL::bytea FROM mailboxes WHERE mailbox_id = $1")
                .bind(id)
                .fetch_optional(pool)
                .await
        }
    }
    .map_err(database)?;
    let (current, previous) = keys.ok_or(Status::BadSignature)?;
    let tbs = SignedRequestTbs {
        nonce: *nonce,
        request_id: frame.request_id,
        request_type: frame.request_type,
        body: frame.body.clone(),
    }
    .tls_serialize_detached()
    .map_err(|_| Status::Malformed)?;
    [Some(current), previous]
        .into_iter()
        .flatten()
        .find(|key| verify_with_label(key, "request", &tbs, frame.signature.as_slice()))
        .ok_or(Status::BadSignature)
}

/// spec/05 §5.6. A rotation to the key already registered changes nothing.
async fn rotate(pool: &PgPool, signer: &[u8], request: &RotateQueueKey) -> Result<Vec<u8>, Status> {
    let new_key = request.tbs.new_auth_public_key.as_slice();
    if !<[u8; 32]>::try_from(new_key).is_ok_and(|k| VerifyingKey::from_bytes(&k).is_ok()) {
        return Err(Status::Malformed);
    }
    let content = request.tbs.tls_serialize_detached().map_err(|_| Status::Malformed)?;
    if !verify_with_label(signer, "queue key rotation", &content, request.rotation_signature.as_slice()) {
        return Err(Status::BadSignature);
    }
    sqlx::query(
        "UPDATE queues SET prev_auth_key = auth_key, prev_valid_until = $3, auth_key = $2 \
         WHERE queue_id = $1 AND auth_key <> $2",
    )
    .bind(&request.tbs.queue_id[..])
    .bind(new_key)
    .bind((now() + ROTATION_GRACE) as i64)
    .execute(pool)
    .await
    .map_err(database)?;
    Ok(Vec::new())
}

/// Makes a queue or a mailbox. With a [`TokenPolicy`] it costs a token, which is marked spent in the same
/// transaction that makes the resource: a request that fails leaves the token unspent.
async fn create(
    pool: &PgPool,
    tokens: Option<&TokenPolicy>,
    owner: Owner,
    token: &[u8],
    id: &[u8],
    key: &[u8],
) -> Result<Vec<u8>, Status> {
    let spend = match tokens {
        None if token.is_empty() => None,
        None => return Err(Status::BadToken),
        Some(policy) => Some(policy.check(token)?),
    };
    let valid = <[u8; 32]>::try_from(key).is_ok_and(|k| VerifyingKey::from_bytes(&k).is_ok());
    if !valid {
        return Err(Status::Malformed);
    }
    let sql = match owner {
        Owner::Queue => "INSERT INTO queues (queue_id, auth_key) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        Owner::Mailbox => "INSERT INTO mailboxes (mailbox_id, auth_key) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    };
    let mut tx = pool.begin().await.map_err(database)?;
    if let Some((key_id, nonce)) = spend {
        let spent = sqlx::query("INSERT INTO spent_tokens VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(&key_id[..])
            .bind(&nonce[..])
            .execute(&mut *tx)
            .await
            .map_err(database)?;
        if spent.rows_affected() != 1 {
            return Err(Status::BadToken);
        }
    }
    let done = sqlx::query(sql).bind(id).bind(key).execute(&mut *tx).await.map_err(database)?;
    if done.rows_affected() != 1 {
        return Err(Status::IdTaken);
    }
    tx.commit().await.map_err(database)?;
    Ok(Vec::new())
}

/// The sequence number is taken and the envelope stored in one statement, so each
/// queue has a total order without gaps: the row lock serializes the writers.
async fn append(pool: &PgPool, owner: Owner, id: &[u8], envelope: &[u8], ttl: u64) -> Result<Option<u64>, Status> {
    let sql = match owner {
        Owner::Queue => {
            "WITH n AS (UPDATE queues SET last_seq = last_seq + 1 WHERE queue_id = $1 RETURNING last_seq) \
             INSERT INTO queue_items SELECT $1, last_seq, $2, $3, $4 FROM n RETURNING seq"
        }
        Owner::Mailbox => {
            "WITH n AS (UPDATE mailboxes SET last_seq = last_seq + 1 WHERE mailbox_id = $1 RETURNING last_seq) \
             INSERT INTO mailbox_items SELECT $1, last_seq, $2, $3, $4 FROM n RETURNING seq"
        }
    };
    let time = now();
    let seq: Option<i64> = sqlx::query_scalar(sql)
        .bind(id)
        .bind((time - time % 60) as i64)
        .bind((time + ttl) as i64)
        .bind(envelope)
        .fetch_optional(pool)
        .await
        .map_err(database)?;
    Ok(seq.map(|s| s as u64))
}

async fn read(pool: &PgPool, owner: Owner, fetch: &Fetch) -> Result<Vec<u8>, Status> {
    let sql = match owner {
        Owner::Queue => {
            "SELECT seq, received_at, envelope FROM queue_items \
             WHERE queue_id = $1 AND seq > $2 AND expires_at > $3 ORDER BY seq LIMIT $4"
        }
        Owner::Mailbox => {
            "SELECT seq, received_at, envelope FROM mailbox_items \
             WHERE mailbox_id = $1 AND seq > $2 AND expires_at > $3 ORDER BY seq LIMIT $4"
        }
    };
    // Everything up to `purged` is gone, deleted or expired and not swept yet.
    // shortcut: an item with a short `expires_in` counts as gone for every reader behind it, and the
    // response doesn't carry the oldest sequence number kept; the SDK doesn't use it.
    let (items, owners, key) = match owner {
        Owner::Queue => ("queue_items", "queues", "queue_id"),
        Owner::Mailbox => ("mailbox_items", "mailboxes", "mailbox_id"),
    };
    let purged: i64 = sqlx::query_scalar(&format!(
        "SELECT GREATEST(purged_seq, COALESCE((SELECT max(seq) FROM {items} WHERE {key} = $1 AND expires_at <= $2), 0)) \
         FROM {owners} WHERE {key} = $1"
    ))
    .bind(&fetch.id[..])
    .bind(now() as i64)
    .fetch_one(pool)
    .await
    .map_err(database)?;
    if i64::try_from(fetch.after_seq).map_err(|_| Status::Malformed)? < purged {
        return Err(Status::CursorExpired);
    }
    let rows: Vec<(i64, i64, Vec<u8>)> = sqlx::query_as(sql)
        .bind(&fetch.id[..])
        .bind(i64::try_from(fetch.after_seq).map_err(|_| Status::Malformed)?)
        .bind(now() as i64)
        .bind(i64::from(fetch.max.min(MAX_ITEMS)))
        .fetch_all(pool)
        .await
        .map_err(database)?;
    let items = rows
        .into_iter()
        .map(|(seq, received_at, envelope)| Item {
            seq: seq as u64,
            received_at: received_at as u64,
            envelope: VLBytes::new(envelope),
        })
        .collect();
    Items { items }.tls_serialize_detached().map_err(|_| Status::Internal)
}

async fn handle(
    pool: &PgPool,
    tokens: Option<&TokenPolicy>,
    nonce: &[u8; 32],
    frame: &ClientFrame,
) -> Result<Vec<u8>, Status> {
    match frame.request_type {
        RequestType::CreateQueue => {
            let r: CreateQueue = parse(frame)?;
            create(pool, tokens, Owner::Queue, r.token.as_slice(), &r.queue_id, r.auth_public_key.as_slice()).await
        }
        RequestType::Publish => {
            let r: Publish = parse(frame)?;
            authorize(pool, Owner::Queue, &r.queue_id, nonce, frame).await?;
            let envelope = r.envelope.as_slice();
            if !matches!(inspect(envelope), Ok(Kind::Message | Kind::ExternalCommit)) {
                return Err(Status::EnvelopeRejected);
            }
            let ttl = match u64::from(r.expires_in) {
                0 => QUEUE_RETENTION,
                t => t.min(QUEUE_RETENTION),
            };
            let seq = append(pool, Owner::Queue, &r.queue_id, envelope, ttl).await?.ok_or(Status::BadSignature)?;
            Ok(seq.to_be_bytes().to_vec())
        }
        RequestType::PutGroupInfo => {
            let r: PutGroupInfo = parse(frame)?;
            authorize(pool, Owner::Queue, &r.queue_id, nonce, frame).await?;
            if inspect(r.envelope.as_slice()) != Ok(Kind::GroupInfo) {
                return Err(Status::EnvelopeRejected);
            }
            sqlx::query("INSERT INTO group_infos VALUES ($1, $2) ON CONFLICT (queue_id) DO UPDATE SET envelope = $2")
                .bind(&r.queue_id[..])
                .bind(r.envelope.as_slice())
                .execute(pool)
                .await
                .map_err(database)?;
            Ok(Vec::new())
        }
        RequestType::GetGroupInfo => {
            let r: GetGroupInfo = parse(frame)?;
            authorize(pool, Owner::Queue, &r.queue_id, nonce, frame).await?;
            sqlx::query_scalar("SELECT envelope FROM group_infos WHERE queue_id = $1")
                .bind(&r.queue_id[..])
                .fetch_optional(pool)
                .await
                .map_err(database)?
                .ok_or(Status::NotFound)
        }
        RequestType::RotateQueueKey => {
            let r: RotateQueueKey = parse(frame)?;
            let signer = authorize(pool, Owner::Queue, &r.tbs.queue_id, nonce, frame).await?;
            rotate(pool, &signer, &r).await
        }
        RequestType::Fetch => {
            let r: Fetch = parse(frame)?;
            authorize(pool, Owner::Queue, &r.id, nonce, frame).await?;
            read(pool, Owner::Queue, &r).await
        }
        RequestType::CreateMailbox => {
            let r: CreateMailbox = parse(frame)?;
            create(pool, tokens, Owner::Mailbox, r.token.as_slice(), &r.mailbox_id, r.mailbox_public_key.as_slice())
                .await
        }
        RequestType::PostWelcome => {
            let r: PostWelcome = parse(frame)?;
            let envelope = r.envelope.as_slice();
            if inspect(envelope) != Ok(Kind::Welcome) {
                return Err(Status::EnvelopeRejected);
            }
            append(pool, Owner::Mailbox, &r.mailbox_id, envelope, MAILBOX_RETENTION)
                .await?
                .ok_or(Status::UnknownMailbox)?;
            Ok(Vec::new())
        }
        RequestType::FetchMailbox => {
            let r: Fetch = parse(frame)?;
            authorize(pool, Owner::Mailbox, &r.id, nonce, frame).await?;
            read(pool, Owner::Mailbox, &r).await
        }
    }
}
