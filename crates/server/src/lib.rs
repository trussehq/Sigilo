//! The delivery service (spec/05): ordered queues and mailboxes of opaque envelopes.
//!
//! It never logs anything about a request: IDs, keys and addresses stay out of
//! every output (spec/05 §5.10).

mod boxes;
mod s3;

pub use s3::{S3Config, S3Store};

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, RwLock},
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
/// shortcut: a queue rotated more often than this in its retention forgets the oldest keys, so whoever holds one
/// has to be added again. Raise it for groups that remove people that often.
const OLD_KEYS: i64 = 100;
const MAX_ITEMS: u16 = 100;
/// Attachments are padded to a power of two (spec/05 §5.8): from 1 KiB to 1 GiB, which is also the most a
/// user keeps in total.
const MIN_ATTACHMENT: u64 = 1 << 10;
const MAX_ATTACHMENT: u64 = 1 << 30;
const ATTACHMENT_RETENTION: u64 = 30 * 86_400;
/// A subscriber also looks at its queues now and then, in case a notification got lost (the listener's
/// connection dropped, say).
const SAFETY_POLL: Duration = Duration::from_secs(300);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock after 1970").as_secs()
}

/// What the delivery service needs to check anonymous tokens (spec/07 §7.4): the issuer's public keys, current
/// and previous, and the digest of the fixed challenge. It shares nothing else with the issuer.
pub struct TokenPolicy {
    keys: RwLock<Vec<TokenKey>>,
    challenge_digest: [u8; 32],
}

impl TokenPolicy {
    pub fn new(keys: Vec<TokenKey>, issuer_name: &str, origin_name: &str) -> Self {
        Self { keys: RwLock::new(keys), challenge_digest: challenge_digest(issuer_name, origin_name) }
    }

    fn key_ids(&self) -> Vec<Vec<u8>> {
        self.keys.read().expect("nobody panics holding the lock").iter().map(|k| k.key_id().to_vec()).collect()
    }

    /// The issuer's keys changed: a key that retired stops being accepted and its spent set is deleted
    /// (spec/07 §7.4). An empty list is refused, so a bad answer can't switch every token off.
    pub async fn set_keys(&self, pool: &PgPool, keys: Vec<TokenKey>) -> Result<(), sqlx::Error> {
        if keys.is_empty() {
            return Ok(());
        }
        *self.keys.write().expect("nobody panics holding the lock") = keys;
        sqlx::query("DELETE FROM spent_tokens WHERE token_key_id <> ALL($1)")
            .bind(self.key_ids())
            .execute(pool)
            .await?;
        Ok(())
    }

    /// The token's key and nonce, if it's a valid token for this service. It says nothing about whether the
    /// nonce is already spent.
    fn check(&self, bytes: &[u8]) -> Result<([u8; 32], [u8; 32]), Status> {
        let token = Token::from_bytes(bytes).ok_or(Status::BadToken)?;
        let keys = self.keys.read().expect("nobody panics holding the lock");
        let key = keys.iter().find(|k| k.key_id() == token.token_key_id).ok_or(Status::BadToken)?;
        if token.challenge_digest != self.challenge_digest || !key.verify(&token) {
            return Err(Status::BadToken);
        }
        Ok((token.token_key_id, token.nonce))
    }
}

/// The issuer's keys as `GET /v0/token-keys` lists them, from `url` (the issuer's, or a directory that mirrors them).
/// A key whose ID isn't the one its bytes give is refused (spec/07 §7.3).
pub async fn fetch_token_keys(url: &str) -> Result<Vec<TokenKey>, String> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    let client = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().map_err(|e| e.to_string())?;
    let answer: serde_json::Value =
        client.get(url).send().await.map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
    let now = now();
    let mut keys = Vec::new();
    for listed in answer["keys"].as_array().ok_or("no keys")? {
        let spki = B64.decode(listed["public_key"].as_str().unwrap_or_default()).map_err(|e| e.to_string())?;
        let key = TokenKey::from_spki(&spki).map_err(|e| e.0.to_string())?;
        if B64.encode(key.key_id()) != listed["token_key_id"].as_str().unwrap_or_default() {
            return Err("a key's ID isn't the one its bytes give".into());
        }
        // The list already leaves out keys that retired; one that isn't valid yet is accepted early.
        if listed["not_after"].as_u64().is_some_and(|t| t >= now) {
            keys.push(key);
        }
    }
    Ok(keys)
}

/// Reads the issuer's keys again every `every`, so a new key is accepted before it signs and an old one stops.
pub fn keep_token_keys_fresh(policy: Arc<TokenPolicy>, pool: PgPool, url: String, every: Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.tick().await;
        loop {
            tick.tick().await;
            match fetch_token_keys(&url).await {
                Ok(keys) => {
                    if policy.set_keys(&pool, keys).await.is_err() {
                        eprintln!("the issuer's keys couldn't be stored");
                    }
                }
                Err(_) => eprintln!("the issuer's keys couldn't be refreshed"),
            }
        }
    });
}

/// Where attachments and backup entries live (spec/05 §5.8, spec/09 §9.5): the object storage the operator
/// runs. The delivery service only hands out pre-signed URLs and deletes objects, and never sees a content.
/// An `object` is a name the delivery service makes up; it says nothing about whose it is.
pub trait ObjectStore: Send + Sync {
    /// The upload and the download URL of an object of `size` bytes that is kept for `lifetime` seconds more (0:
    /// until it is deleted). The URLs are short-lived, never outlive the object, and the upload takes exactly
    /// `size` bytes.
    fn urls(&self, object: &str, size: u64, lifetime: u32) -> Result<Links, StoreError>;

    /// Deletes an object. One that isn't there is not an error.
    fn delete<'a>(&'a self, object: &'a str) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>>;
}

/// The two pre-signed URLs of an object.
pub struct Links {
    pub upload: String,
    pub download: String,
}

/// The object storage couldn't sign the URLs.
#[derive(Debug)]
pub struct StoreError;

/// A token's key ID and nonce.
type Spend = ([u8; 32], [u8; 32]);

/// What the operator allows (spec/05 §5.9). Every limit is per queue or per mailbox, never per connection or
/// per client: the service doesn't know who is behind a request.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Envelopes published to one queue per minute, by all its members together.
    pub queue_envelopes_per_minute: u32,
    /// Bytes stored in one queue at once.
    pub queue_bytes: u64,
    /// Knocks stored in one queue per day.
    pub knocks_per_day: u32,
    /// Welcomes posted to one mailbox per hour.
    pub mailbox_welcomes_per_hour: u32,
    /// Bytes stored in one mailbox at once.
    pub mailbox_bytes: u64,
    /// Fetches and subscriptions on one queue per minute, by all its readers together. Counted by each
    /// instance on its own.
    pub queue_reads_per_minute: u32,
    /// The same for a mailbox, which one device reads.
    pub mailbox_reads_per_minute: u32,
    /// `GetAttachment` per minute for one attachment, counted by each instance.
    pub attachment_reads_per_minute: u32,
    /// Connections subscribed to one queue at once, on each instance.
    pub queue_subscribers: u32,
    /// Bytes stored in one backup box (spec/09 §9.4), padded.
    pub box_bytes: u64,
    /// The largest entry of a box.
    pub box_entry_max: u64,
    /// Writer keys of one box.
    pub box_writers: u32,
    /// Signed requests on one box per minute, counted by each instance.
    pub box_requests_per_minute: u32,
    /// Seconds without a write after which a box is deleted.
    pub box_idle_expiry: u64,
    /// Ephemeral envelopes published to one queue per minute, apart from the members' messages (spec/03 §3.1).
    pub queue_ephemeral_per_minute: u32,
    /// Seconds an ephemeral envelope is kept at most.
    pub ephemeral_ttl: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            queue_envelopes_per_minute: 300,
            queue_bytes: 256 << 20,
            knocks_per_day: 24,
            mailbox_welcomes_per_hour: 120,
            mailbox_bytes: 64 << 20,
            queue_reads_per_minute: 1200,
            mailbox_reads_per_minute: 600,
            attachment_reads_per_minute: 600,
            queue_subscribers: 2000,
            box_bytes: 1 << 30,
            box_entry_max: 32 << 20,
            box_writers: 64,
            box_requests_per_minute: 600,
            box_idle_expiry: 365 * 86_400,
            queue_ephemeral_per_minute: 120,
            ephemeral_ttl: 60,
        }
    }
}

/// Counts per owner in a sliding window, in memory: the reads. A read doesn't change anything in the database,
/// so counting it there would turn every read into a write on the row every publisher waits for. Each instance
/// counts on its own, so with several the limit is that many times larger.
#[derive(Default)]
struct Windows(std::sync::Mutex<HashMap<[u8; 16], (u64, u32, u32)>>);

impl Windows {
    /// Takes one from `id`'s allowance of `max` per `window` seconds, if there is any left. The estimate is
    /// the current window's count plus the previous window's, weighted by how much of it still overlaps.
    fn take(&self, id: &[u8; 16], at: u64, window: u64, max: u32) -> bool {
        let this = at / window;
        let mut all = self.0.lock().expect("nobody panics holding the lock");
        let (seen, current, previous) = all.entry(*id).or_insert((this, 0, 0));
        match this.saturating_sub(*seen) {
            0 => {}
            1 => (*previous, *current, *seen) = (*current, 0, this),
            _ => (*previous, *current, *seen) = (0, 0, this),
        }
        let estimate = u64::from(*previous) * (window - at % window) / window + u64::from(*current);
        if estimate >= u64::from(max) {
            return false;
        }
        *current += 1;
        true
    }

    /// Forgets owners that haven't been read for two windows.
    fn forget_idle(&self, at: u64, window: u64) {
        self.0.lock().expect("nobody panics holding the lock").retain(|_, (seen, ..)| at / window <= *seen + 1);
    }
}

/// How many connections are subscribed to each queue, in this instance.
#[derive(Default)]
struct Subscribers(std::sync::Mutex<HashMap<[u8; 16], u32>>);

impl Subscribers {
    fn add(&self, queue: &[u8; 16], max: u32) -> bool {
        let mut all = self.0.lock().expect("nobody panics holding the lock");
        let count = all.entry(*queue).or_insert(0);
        if *count >= max {
            return false;
        }
        *count += 1;
        true
    }

    fn remove(&self, queue: &[u8; 16]) {
        let mut all = self.0.lock().expect("nobody panics holding the lock");
        if let Some(count) = all.get_mut(queue) {
            *count -= 1;
            if *count == 0 {
                all.remove(queue);
            }
        }
    }
}

/// A connection's subscriptions: the last sequence number it was sent from each, and the key it subscribed with.
/// When it goes, so do they.
struct Held {
    last: HashMap<[u8; 16], (u64, Vec<u8>)>,
    counts: Arc<Subscribers>,
}

impl std::ops::Deref for Held {
    type Target = HashMap<[u8; 16], (u64, Vec<u8>)>;
    fn deref(&self) -> &Self::Target {
        &self.last
    }
}

impl std::ops::DerefMut for Held {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.last
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        for queue in self.last.keys() {
            self.counts.remove(queue);
        }
    }
}

/// How long a knock waits in a queue. Short, so that knocks can't pile up (spec/05 §5.4).
const KNOCK_RETENTION: u64 = 7 * 86_400;

fn attachment_object(id: &[u8; 16]) -> String {
    format!("attachments/{}", id.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// When to delete a dead object for the last time: two days from today. By then no upload URL works, so nothing
/// can write it again. A day, not a moment, so the list says little about when something was deleted.
fn last_deletion_day() -> i64 {
    (now() - now() % 86_400 + 2 * 86_400) as i64
}

/// Whether the object of something deleted is still waiting for its last deletion. Its name can't be used again
/// until then, or that deletion would take the new content with it.
async fn is_dead(connection: &mut sqlx::PgConnection, object: &str) -> Result<bool, Status> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM dead_objects WHERE object = $1)")
        .bind(object)
        .fetch_one(connection)
        .await
        .map_err(database)
}

/// Deletes objects that are already listed as dead, so their content doesn't wait for the sweep.
async fn delete_now(store: &dyn ObjectStore, objects: &[String]) {
    for object in objects {
        if store.delete(object).await.is_err() {
            // The sweep deletes it again anyway.
            eprintln!("an object couldn't be deleted");
            return;
        }
    }
}

/// The last deletion of every dead object whose day has come. One that fails stays listed and is tried again.
async fn delete_dead(pool: &PgPool, store: &dyn ObjectStore) {
    let due: Vec<String> = sqlx::query_scalar("SELECT object FROM dead_objects WHERE delete_after <= $1 LIMIT 10000")
        .bind(now() as i64)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    for object in due {
        if store.delete(&object).await.is_err() {
            eprintln!("an object couldn't be deleted");
            return;
        }
        let forget = sqlx::query("DELETE FROM dead_objects WHERE object = $1").bind(&object);
        if forget.execute(pool).await.is_err() {
            return;
        }
    }
}

/// Forgets the attachments whose time is over and deletes their objects.
async fn expire_attachments(pool: &PgPool, store: Option<&dyn ObjectStore>) {
    let gone: Result<Vec<String>, _> = sqlx::query_scalar(
        "WITH gone AS (DELETE FROM attachments WHERE expires_at <= $1 RETURNING attachment_id) \
         INSERT INTO dead_objects SELECT 'attachments/' || encode(attachment_id, 'hex'), $2 FROM gone \
         ON CONFLICT (object) DO UPDATE SET delete_after = EXCLUDED.delete_after RETURNING object",
    )
    .bind(now() as i64)
    .bind(last_deletion_day())
    .fetch_all(pool)
    .await;
    match (gone, store) {
        (Ok(objects), Some(store)) => delete_now(store, &objects).await,
        (Ok(_), None) => {}
        (Err(_), _) => eprintln!("retention sweep failed"),
    }
}

/// What a delivery service is started with.
#[derive(Default)]
pub struct Options {
    /// With it a queue or a mailbox costs one token (spec/07 §7.4).
    pub tokens: Option<Arc<TokenPolicy>>,
    /// With it `CreateAttachment` and the backup box are answered.
    pub objects: Option<Arc<dyn ObjectStore>>,
    pub limits: Limits,
    /// How often expired items are deleted. Ten minutes if not set.
    pub sweep_every: Option<Duration>,
}

/// Creates the tables and returns the router. Nothing costs a token: anyone can create queues and mailboxes.
/// Use [`app_with`] with a [`TokenPolicy`] anywhere that isn't a test.
pub async fn app(pool: PgPool) -> Result<Router, sqlx::Error> {
    app_with(pool, Options::default()).await
}

/// [`app`], and with a [`TokenPolicy`] a queue or a mailbox costs one token (spec/07 §7.4).
pub async fn app_with_tokens(pool: PgPool, tokens: Option<TokenPolicy>) -> Result<Router, sqlx::Error> {
    app_with(pool, Options { tokens: tokens.map(Arc::new), ..Options::default() }).await
}

/// The delivery service with everything an operator sets.
pub async fn app_with(pool: PgPool, options: Options) -> Result<Router, sqlx::Error> {
    let Options { tokens, objects, limits, sweep_every } = options;
    sqlx::raw_sql(include_str!("schema.sql")).execute(&pool).await?;
    if let Some(policy) = &tokens {
        // When a key retires, its spent set goes with it.
        sqlx::query("DELETE FROM spent_tokens WHERE token_key_id <> ALL($1)")
            .bind(policy.key_ids())
            .execute(&pool)
            .await?;
    }
    let sweeper = pool.clone();
    let sweeping_store = objects.clone();
    let box_idle_expiry = limits.box_idle_expiry;
    let reads = Arc::new(Reads::default());
    let forgetting = reads.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(sweep_every.unwrap_or(Duration::from_secs(600)));
        loop {
            every.tick().await;
            // Each sweep also records, per queue, the highest sequence number it deleted, and gives back the
            // room the deleted items took.
            for (items, owners, key) in
                [("queue_items", "queues", "queue_id"), ("mailbox_items", "mailboxes", "mailbox_id")]
            {
                let sql = format!(
                    "WITH gone AS (DELETE FROM {items} WHERE expires_at <= $1 \
                                   RETURNING {key}, seq, octet_length(envelope) AS size, transient) \
                     UPDATE {owners} o SET purged_seq = GREATEST(o.purged_seq, g.top), \
                                           stored_bytes = GREATEST(o.stored_bytes - g.freed, 0) \
                     FROM (SELECT {key}, max(seq) FILTER (WHERE NOT transient) AS top, sum(size) AS freed \
                           FROM gone GROUP BY {key}) g \
                     WHERE o.{key} = g.{key}"
                );
                if sqlx::query(&sql).bind(now() as i64).execute(&sweeper).await.is_err() {
                    eprintln!("retention sweep failed");
                }
            }
            let old = sqlx::query("DELETE FROM old_queue_keys WHERE valid_until <= $1").bind(now() as i64);
            if old.execute(&sweeper).await.is_err() {
                eprintln!("retention sweep failed");
            }
            forgetting.queues.forget_idle(now(), 60);
            forgetting.old_keys.forget_idle(now(), 60);
            forgetting.mailboxes.forget_idle(now(), 60);
            forgetting.boxes.forget_idle(now(), 60);
            forgetting.attachments.forget_idle(now(), 60);
            boxes::expire(&sweeper, sweeping_store.as_deref(), box_idle_expiry).await;
            expire_attachments(&sweeper, sweeping_store.as_deref()).await;
            if let Some(store) = &sweeping_store {
                delete_dead(&sweeper, store.as_ref()).await;
            }
        }
    });
    let (wake, _) = tokio::sync::broadcast::channel(1024);
    tokio::spawn(listen(pool.clone(), wake.clone()));
    Ok(Router::new().route("/v0/ws", get(upgrade)).with_state(Shared {
        pool,
        tokens,
        objects,
        limits,
        wake,
        reads,
        subscribers: Arc::default(),
    }))
}

/// What wakes a subscriber.
#[derive(Clone, Copy)]
enum Wake {
    /// Something was stored in this queue.
    Queue([u8; 16]),
    /// Notifications may have been lost: look at everything.
    All,
}

/// Turns Postgres' `NOTIFY sigilo_queue` into wake-ups, so a subscriber hears about an item stored by any
/// instance of the service. It needs a connection that isn't behind a transaction-mode pooler.
async fn listen(pool: PgPool, wake: tokio::sync::broadcast::Sender<Wake>) {
    loop {
        if let Ok(mut listener) = sqlx::postgres::PgListener::connect_with(&pool).await {
            if listener.listen("sigilo_queue").await.is_ok() {
                let _ = wake.send(Wake::All);
                while let Ok(note) = listener.recv().await {
                    let id: Option<[u8; 16]> = (0..16)
                        .map(|i| note.payload().get(2 * i..2 * i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
                        .collect::<Option<Vec<u8>>>()
                        .and_then(|v| v.try_into().ok());
                    let _ = wake.send(id.map_or(Wake::All, Wake::Queue));
                }
            }
        }
        eprintln!("the notification listener was lost");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[derive(Clone)]
struct Shared {
    pool: PgPool,
    tokens: Option<Arc<TokenPolicy>>,
    objects: Option<Arc<dyn ObjectStore>>,
    limits: Limits,
    wake: tokio::sync::broadcast::Sender<Wake>,
    reads: Arc<Reads>,
    subscribers: Arc<Subscribers>,
}

/// Reads counted per queue and per mailbox.
#[derive(Default)]
struct Reads {
    queues: Windows,
    old_keys: Windows,
    mailboxes: Windows,
    boxes: Windows,
    attachments: Windows,
}

async fn upgrade(ws: WebSocketUpgrade, State(shared): State<Shared>) -> HttpResponse {
    ws.max_message_size(MAX_FRAME as usize).on_upgrade(move |socket| connection(socket, shared))
}

async fn connection(mut socket: WebSocket, shared: Shared) {
    let nonce: [u8; 32] = rand::random();
    let hello = Hello { version: 0, nonce, max_frame_size: MAX_FRAME };
    if send(&mut socket, &hello).await.is_err() {
        return;
    }
    let mut expected = 1u64;
    let mut wake = shared.wake.subscribe();
    // The queues this connection subscribed to, and the last sequence number it was sent from each.
    let mut subscriptions = Held { last: HashMap::new(), counts: shared.subscribers.clone() };
    let mut safety = tokio::time::interval(SAFETY_POLL);
    loop {
        let check: Vec<[u8; 16]> = tokio::select! {
            message = socket.recv() => {
                let Some(Ok(message)) = message else { break };
                let Message::Binary(bytes) = message else { continue };
                // A frame that doesn't parse, or a request_id out of order, ends the connection.
                let Ok(frame) = ClientFrame::tls_deserialize_exact(bytes) else { break };
                if frame.request_id != expected {
                    break;
                }
                expected += 1;
                let mut subscribed = None;
                let result = match frame.request_type {
                    RequestType::Subscribe | RequestType::Unsubscribe => {
                        subscription(&shared, &nonce, &frame, &mut subscriptions).await.map(|queue| {
                            subscribed = queue;
                            Vec::new()
                        })
                    }
                    _ => handle(&shared, &nonce, &frame).await,
                };
                let (status, body) = match result {
                    Ok(body) => (Status::Ok, body),
                    Err(status) => (status, Vec::new()),
                };
                let response = Response { request_id: frame.request_id, status, body: VLBytes::new(body) };
                if send(&mut socket, &response).await.is_err() {
                    break;
                }
                // What is stored after `after_seq` goes out right after the answer.
                subscribed.into_iter().collect()
            }
            note = wake.recv() => match note {
                Ok(Wake::Queue(queue)) if subscriptions.contains_key(&queue) => vec![queue],
                Ok(Wake::Queue(_)) => continue,
                Ok(Wake::All) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    subscriptions.keys().copied().collect()
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            _ = safety.tick() => subscriptions.keys().copied().collect(),
        };
        for queue in check {
            if push_new(&mut socket, &shared.pool, &mut subscriptions, queue).await.is_err() {
                return;
            }
        }
    }
}

/// `Subscribe` and `Unsubscribe` (spec/05 §5.4). Returns the queue to send what's stored from, if it's a new
/// subscription.
async fn subscription(
    shared: &Shared,
    nonce: &[u8; 32],
    frame: &ClientFrame,
    subscriptions: &mut Held,
) -> Result<Option<[u8; 16]>, Status> {
    let pool = &shared.pool;
    let request: Subscribe = parse(frame)?;
    let key = authorize(pool, Owner::Queue, &request.queue_id, nonce, frame).await?;
    if frame.request_type == RequestType::Unsubscribe {
        if subscriptions.last.remove(&request.queue_id).is_some() {
            subscriptions.counts.remove(&request.queue_id);
        }
        return Ok(None);
    }
    if !shared.reads.queues.take(&request.queue_id, now(), 60, shared.limits.queue_reads_per_minute) {
        return Err(Status::RateLimited);
    }
    // The same rule as a fetch: a reader too far behind has to resync instead.
    check_cursor(pool, Owner::Queue, &request.queue_id, request.after_seq).await?;
    // A queue holds so many subscribers; one that is already subscribed only moves its cursor.
    if !subscriptions.last.contains_key(&request.queue_id)
        && !subscriptions.counts.add(&request.queue_id, shared.limits.queue_subscribers)
    {
        return Err(Status::QuotaExceeded);
    }
    subscriptions.last.insert(request.queue_id, (request.after_seq, key));
    Ok(Some(request.queue_id))
}

/// Sends a subscriber what was stored in `queue` since the last thing it was sent, as pushes. Once the key it
/// subscribed with has been replaced, it gets what that key still reads and the subscription ends (spec/05 §5.4).
/// A read that fails sends nothing: the next wake-up reads again from the same place.
async fn push_new(socket: &mut WebSocket, pool: &PgPool, subscriptions: &mut Held, queue: [u8; 16]) -> Result<(), ()> {
    loop {
        let Some((last, key)) = subscriptions.get(&queue).cloned() else { return Ok(()) };
        // One statement: nothing stored after a rotation is read for the key it replaced.
        let rows: Vec<(i64, i64, Vec<u8>)> = match sqlx::query_as(
            "SELECT seq, received_at, envelope FROM queue_items \
             WHERE queue_id = $1 AND seq > $2 AND expires_at > $3 \
               AND (EXISTS (SELECT 1 FROM queues WHERE queue_id = $1 AND auth_key = $5) \
                    OR seq <= (SELECT upto_seq FROM old_queue_keys WHERE queue_id = $1 AND auth_key = $5)) \
             ORDER BY seq LIMIT $4",
        )
        .bind(&queue[..])
        .bind(last as i64)
        .bind(now() as i64)
        .bind(i64::from(MAX_ITEMS))
        .bind(&key)
        .fetch_all(pool)
        .await
        {
            Ok(rows) => rows,
            Err(_) => {
                eprintln!("database error");
                return Ok(());
            }
        };
        if rows.is_empty() {
            return match read_limit(pool, &queue, &key).await {
                Ok(Some(_)) => end_subscription(socket, subscriptions, queue).await,
                _ => Ok(()),
            };
        }
        for (seq, received_at, envelope) in rows {
            let item = Item { seq: seq as u64, received_at: received_at as u64, envelope: VLBytes::new(envelope) };
            let body = Push { queue_id: queue, item }.tls_serialize_detached().map_err(drop)?;
            // request_id 0 marks what the server sends on its own.
            send(socket, &Response { request_id: 0, status: Status::Ok, body: VLBytes::new(body) }).await?;
            subscriptions.insert(queue, (seq as u64, key.clone()));
        }
    }
}

/// Tells the subscriber that there will be no more pushes for `queue`: it has to subscribe with the new key.
async fn end_subscription(socket: &mut WebSocket, held: &mut Held, queue: [u8; 16]) -> Result<(), ()> {
    if held.last.remove(&queue).is_some() {
        held.counts.remove(&queue);
    }
    // request_id 0 marks what the server sends on its own; a status other than ok, that it isn't an item.
    let ended = Response { request_id: 0, status: Status::BadSignature, body: VLBytes::new(queue.to_vec()) };
    send(socket, &ended).await
}

/// What `key` reads of a queue: all of it if it's the current one, and if not up to where it was replaced.
async fn read_limit(pool: &PgPool, queue_id: &[u8], key: &[u8]) -> Result<Option<u64>, Status> {
    let upto: Option<i64> = sqlx::query_scalar(
        "SELECT CASE WHEN q.auth_key <> $2 THEN COALESCE(o.upto_seq, 0) END FROM queues q \
         LEFT JOIN old_queue_keys o ON o.queue_id = q.queue_id AND o.auth_key = $2 AND o.valid_until > $3 \
         WHERE q.queue_id = $1",
    )
    .bind(queue_id)
    .bind(key)
    .bind(now() as i64)
    .fetch_one(pool)
    .await
    .map_err(database)?;
    Ok(upto.map(|seq| seq as u64))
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
    let tbs = signed_bytes(nonce, frame)?;
    [Some(current), previous]
        .into_iter()
        .flatten()
        .find(|key| verify_with_label(key, "request", &tbs, frame.signature.as_slice()))
        .ok_or(Status::BadSignature)
}

fn signed_bytes(nonce: &[u8; 32], frame: &ClientFrame) -> Result<Vec<u8>, Status> {
    SignedRequestTbs {
        nonce: *nonce,
        request_id: frame.request_id,
        request_type: frame.request_type,
        body: frame.body.clone(),
    }
    .tls_serialize_detached()
    .map_err(|_| Status::Malformed)
}

/// A `Fetch` signed with a key the queue had before (spec/05 §5.6). Returns that key.
async fn authorize_old_key(pool: &PgPool, id: &[u8], nonce: &[u8; 32], frame: &ClientFrame) -> Result<Vec<u8>, Status> {
    let keys: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT auth_key FROM old_queue_keys WHERE queue_id = $1 AND valid_until > $2")
            .bind(id)
            .bind(now() as i64)
            .fetch_all(pool)
            .await
            .map_err(database)?;
    let tbs = signed_bytes(nonce, frame)?;
    keys.into_iter()
        .find(|key| verify_with_label(key, "request", &tbs, frame.signature.as_slice()))
        .ok_or(Status::BadSignature)
}

/// spec/05 §5.6. Only the current key changes it: the previous one, still in its grace period, is for requests in
/// flight, and it may be a removed member's. A rotation to the key already registered changes nothing.
async fn rotate(pool: &PgPool, signer: &[u8], request: &RotateQueueKey) -> Result<Vec<u8>, Status> {
    let new_key = request.tbs.new_auth_public_key.as_slice();
    if !<[u8; 32]>::try_from(new_key).is_ok_and(|k| VerifyingKey::from_bytes(&k).is_ok()) {
        return Err(Status::Malformed);
    }
    let content = request.tbs.tls_serialize_detached().map_err(|_| Status::Malformed)?;
    if !verify_with_label(signer, "queue key rotation", &content, request.rotation_signature.as_slice()) {
        return Err(Status::BadSignature);
    }
    let queue_id = &request.tbs.queue_id[..];
    // What the replaced key still reads ends at the last thing published so far: the commit that made the new
    // key is in there, and nothing that came after it.
    let done: Option<bool> = sqlx::query_scalar(
        "WITH changed AS ( \
             UPDATE queues SET prev_auth_key = auth_key, prev_valid_until = $3, auth_key = $2 \
             WHERE queue_id = $1 AND auth_key = $4 AND auth_key <> $2 \
             RETURNING queue_id, prev_auth_key, last_seq), \
         kept AS ( \
             INSERT INTO old_queue_keys SELECT queue_id, prev_auth_key, last_seq, $5 FROM changed \
             ON CONFLICT (queue_id, auth_key) DO UPDATE SET upto_seq = EXCLUDED.upto_seq, \
                 valid_until = EXCLUDED.valid_until) \
         SELECT auth_key = $2 OR EXISTS (SELECT 1 FROM changed) FROM queues WHERE queue_id = $1",
    )
    .bind(queue_id)
    .bind(new_key)
    .bind((now() + ROTATION_GRACE) as i64)
    .bind(signer)
    .bind((now() + QUEUE_RETENTION) as i64)
    .fetch_optional(pool)
    .await
    .map_err(database)?;
    if done != Some(true) {
        return Err(Status::BadSignature);
    }
    // Subscriptions made with the replaced key end now, on every instance.
    sqlx::query("SELECT pg_notify('sigilo_queue', encode($1, 'hex'))")
        .bind(queue_id)
        .execute(pool)
        .await
        .map_err(database)?;
    sqlx::query(
        "DELETE FROM old_queue_keys WHERE queue_id = $1 AND auth_key IN \
         (SELECT auth_key FROM old_queue_keys WHERE queue_id = $1 ORDER BY upto_seq DESC, valid_until DESC OFFSET $2)",
    )
    .bind(queue_id)
    .bind(OLD_KEYS)
    .execute(pool)
    .await
    .map_err(database)?;
    Ok(Vec::new())
}

/// What a request pays: with a [`TokenPolicy`] one valid token, which isn't marked spent yet; without one,
/// nothing, and a token is refused (the delivery service in a test says what it is).
fn price(tokens: Option<&TokenPolicy>, token: &[u8]) -> Result<Option<Spend>, Status> {
    match tokens {
        None if token.is_empty() => Ok(None),
        None => Err(Status::BadToken),
        Some(policy) => policy.check(token).map(Some),
    }
}

/// Marks the token spent inside `tx`, the transaction that does what it pays for: a request that fails leaves
/// the token unspent.
async fn spend(tx: &mut sqlx::PgConnection, price: Option<Spend>) -> Result<(), Status> {
    let Some((key_id, nonce)) = price else { return Ok(()) };
    let spent = sqlx::query("INSERT INTO spent_tokens VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(&key_id[..])
        .bind(&nonce[..])
        .execute(tx)
        .await
        .map_err(database)?;
    if spent.rows_affected() == 1 {
        Ok(())
    } else {
        Err(Status::BadToken)
    }
}

/// Makes a queue or a mailbox. With a [`TokenPolicy`] it costs a token (spec/07 §7.4).
async fn create(
    pool: &PgPool,
    tokens: Option<&TokenPolicy>,
    owner: Owner,
    token: &[u8],
    id: &[u8],
    key: &[u8],
) -> Result<Vec<u8>, Status> {
    let price = price(tokens, token)?;
    let valid = <[u8; 32]>::try_from(key).is_ok_and(|k| VerifyingKey::from_bytes(&k).is_ok());
    if !valid {
        return Err(Status::Malformed);
    }
    let sql = match owner {
        Owner::Queue => "INSERT INTO queues (queue_id, auth_key) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        Owner::Mailbox => "INSERT INTO mailboxes (mailbox_id, auth_key) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    };
    let mut tx = pool.begin().await.map_err(database)?;
    spend(&mut tx, price).await?;
    let done = sqlx::query(sql).bind(id).bind(key).execute(&mut *tx).await.map_err(database)?;
    if done.rows_affected() != 1 {
        return Err(Status::IdTaken);
    }
    tx.commit().await.map_err(database)?;
    Ok(Vec::new())
}

/// How much one append may take of an owner's allowance: `per_window` envelopes in each `window` seconds
/// (counted in the columns that start with `column`), and `bytes` in all.
struct Cap {
    column: &'static str,
    window: u64,
    per_window: u32,
    bytes: u64,
    /// Whether the envelope is meant to be gone soon (a knock, an ephemeral): its going is not a reason for a
    /// reader behind it to be told its cursor expired.
    transient: bool,
}

/// The sequence number is taken and the envelope stored in one statement, so each queue has a total order
/// without gaps: the row lock serializes the writers. The same statement counts the envelope against the
/// owner's allowance (a sliding window: the count of this window plus the part of the last one that still
/// overlaps), so there is no gap between checking a limit and using it. `None` if the owner doesn't exist.
async fn append<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    owner: Owner,
    id: &[u8],
    envelope: &[u8],
    ttl: u64,
    cap: &Cap,
) -> Result<Option<u64>, Status> {
    let (owners, items, key, notify) = match owner {
        // The NOTIFY goes out when the transaction commits, and wakes the connections that subscribed.
        Owner::Queue => (
            "queues",
            "queue_items",
            "queue_id",
            "WHERE pg_notify('sigilo_queue', encode($1, 'hex'))::text IS NOT NULL",
        ),
        Owner::Mailbox => ("mailboxes", "mailbox_items", "mailbox_id", ""),
    };
    let c = cap.column;
    // Envelopes in the window so far, and in the one before it (which counts for the part that still overlaps).
    let seen = format!("CASE WHEN {c}win = $5 THEN {c}win_count ELSE 0 END");
    let before = format!("CASE WHEN {c}win = $5 THEN {c}prev_count WHEN {c}win = $5 - 1 THEN {c}win_count ELSE 0 END");
    let sql = format!(
        "WITH cur AS (SELECT stored_bytes AS bytes FROM {owners} WHERE {key} = $1), \
         n AS (UPDATE {owners} SET last_seq = last_seq + 1, stored_bytes = stored_bytes + $6, \
                 {c}prev_count = {before}, {c}win_count = {seen} + 1, {c}win = $5 \
               WHERE {key} = $1 AND ({before}) * ($9::bigint - $10::bigint) / $9::bigint + ({seen}) < $7 \
                 AND stored_bytes + $6 <= $8 \
               RETURNING last_seq), \
         i AS (INSERT INTO {items} ({key}, seq, received_at, expires_at, envelope, transient) \
               SELECT $1, last_seq, $2, $3, $4, $11 FROM n RETURNING seq) \
         SELECT (SELECT seq FROM i {notify}), (SELECT bytes + $6 > $8 FROM cur)"
    );
    let time = now();
    let (seq, over_quota): (Option<i64>, Option<bool>) = sqlx::query_as(&sql)
        .bind(id)
        .bind((time - time % 60) as i64)
        .bind((time + ttl) as i64)
        .bind(envelope)
        .bind((time / cap.window) as i64)
        .bind(envelope.len() as i64)
        .bind(i64::from(cap.per_window))
        .bind(i64::try_from(cap.bytes).unwrap_or(i64::MAX))
        .bind(cap.window as i64)
        .bind((time % cap.window) as i64)
        .bind(cap.transient)
        .fetch_one(executor)
        .await
        .map_err(database)?;
    match (seq, over_quota) {
        (Some(seq), _) => Ok(Some(seq as u64)),
        // Nothing was stored, and the owner exists: it was the room or the rate.
        (None, Some(true)) => Err(Status::QuotaExceeded),
        (None, Some(false)) => Err(Status::RateLimited),
        (None, None) => Ok(None),
    }
}

/// `after_seq` has to be newer than what the retention has deleted (spec/05 §5.4).
///
/// shortcut: an item with a short `expires_in` counts as gone for every reader behind it, and the
/// response doesn't carry the oldest sequence number kept; the SDK doesn't use it.
async fn check_cursor(pool: &PgPool, owner: Owner, id: &[u8], after_seq: u64) -> Result<(), Status> {
    let (items, owners, key) = match owner {
        Owner::Queue => ("queue_items", "queues", "queue_id"),
        Owner::Mailbox => ("mailbox_items", "mailboxes", "mailbox_id"),
    };
    // Everything up to `purged` is gone, deleted or expired and not swept yet. What was meant to be gone soon
    // doesn't count: a reader that was offline while a typing signal came and went hasn't lost anything.
    let purged: i64 = sqlx::query_scalar(&format!(
        "SELECT GREATEST(purged_seq, COALESCE((SELECT max(seq) FROM {items} WHERE {key} = $1 AND expires_at <= $2 AND NOT transient), 0)) \
         FROM {owners} WHERE {key} = $1"
    ))
    .bind(id)
    .bind(now() as i64)
    .fetch_one(pool)
    .await
    .map_err(database)?;
    if i64::try_from(after_seq).map_err(|_| Status::Malformed)? < purged {
        return Err(Status::CursorExpired);
    }
    Ok(())
}

/// The items after `fetch.after_seq`. An old key reads none after `upto`, and when nothing is left for it the answer
/// is the one for a wrong signature: its reader can't take that for the end of the queue.
async fn read(pool: &PgPool, owner: Owner, fetch: &Fetch, upto: Option<u64>) -> Result<Vec<u8>, Status> {
    let sql = match owner {
        Owner::Queue => {
            "SELECT seq, received_at, envelope FROM queue_items \
             WHERE queue_id = $1 AND seq > $2 AND expires_at > $3 AND seq <= $5 ORDER BY seq LIMIT $4"
        }
        Owner::Mailbox => {
            "SELECT seq, received_at, envelope FROM mailbox_items \
             WHERE mailbox_id = $1 AND seq > $2 AND expires_at > $3 AND seq <= $5 ORDER BY seq LIMIT $4"
        }
    };
    // An old key can't resync, so it gets what is left: what expired after its time isn't something it lost.
    if upto.is_none() {
        check_cursor(pool, owner, &fetch.id, fetch.after_seq).await?;
    }
    let rows: Vec<(i64, i64, Vec<u8>)> = sqlx::query_as(sql)
        .bind(&fetch.id[..])
        .bind(i64::try_from(fetch.after_seq).map_err(|_| Status::Malformed)?)
        .bind(now() as i64)
        .bind(i64::from(fetch.max.min(MAX_ITEMS)))
        .bind(upto.map_or(i64::MAX, |seq| seq as i64))
        .fetch_all(pool)
        .await
        .map_err(database)?;
    if upto.is_some() && rows.is_empty() {
        return Err(Status::BadSignature);
    }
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

async fn handle(shared: &Shared, nonce: &[u8; 32], frame: &ClientFrame) -> Result<Vec<u8>, Status> {
    let (pool, tokens) = (&shared.pool, shared.tokens.as_deref());
    match frame.request_type {
        RequestType::CreateQueue => {
            let r: CreateQueue = parse(frame)?;
            create(pool, tokens, Owner::Queue, r.token.as_slice(), &r.queue_id, r.auth_public_key.as_slice()).await
        }
        RequestType::Publish => {
            let r: Publish = parse(frame)?;
            authorize(pool, Owner::Queue, &r.queue_id, nonce, frame).await?;
            let envelope = r.envelope.as_slice();
            let kind = inspect(envelope);
            if !matches!(kind, Ok(Kind::Message | Kind::ExternalCommit | Kind::Ephemeral)) {
                return Err(Status::EnvelopeRejected);
            }
            let cap = if kind == Ok(Kind::Ephemeral) {
                // A signal that is kept for seconds, with an allowance of its own: typing indicators don't take
                // the members' room to speak (spec/05 §5.4).
                Cap {
                    column: "eph_",
                    window: 60,
                    per_window: shared.limits.queue_ephemeral_per_minute,
                    bytes: u64::MAX,
                    transient: true,
                }
            } else {
                Cap {
                    column: "",
                    window: 60,
                    per_window: shared.limits.queue_envelopes_per_minute,
                    bytes: shared.limits.queue_bytes,
                    transient: false,
                }
            };
            let retention = if cap.transient { shared.limits.ephemeral_ttl } else { QUEUE_RETENTION };
            let ttl = match u64::from(r.expires_in) {
                0 => retention,
                t => t.min(retention),
            };
            let seq =
                append(pool, Owner::Queue, &r.queue_id, envelope, ttl, &cap).await?.ok_or(Status::BadSignature)?;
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
            let signer = match authorize(pool, Owner::Queue, &r.id, nonce, frame).await {
                Err(Status::BadSignature) => authorize_old_key(pool, &r.id, nonce, frame).await?,
                other => other?,
            };
            // A replaced key, in its grace period or not, reads nothing that came after it, and has an allowance
            // of its own: a removed member can't use up the members' reads.
            let upto = read_limit(pool, &r.id, &signer).await?;
            let reads = if upto.is_some() { &shared.reads.old_keys } else { &shared.reads.queues };
            if !reads.take(&r.id, now(), 60, shared.limits.queue_reads_per_minute) {
                return Err(Status::RateLimited);
            }
            read(pool, Owner::Queue, &r, upto).await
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
            let cap = Cap {
                column: "",
                window: 3600,
                per_window: shared.limits.mailbox_welcomes_per_hour,
                bytes: shared.limits.mailbox_bytes,
                transient: false,
            };
            append(pool, Owner::Mailbox, &r.mailbox_id, envelope, MAILBOX_RETENTION, &cap)
                .await?
                .ok_or(Status::UnknownMailbox)?;
            Ok(Vec::new())
        }
        RequestType::Knock => {
            let r: Knock = parse(frame)?;
            let envelope = r.envelope.as_slice();
            if inspect(envelope) != Ok(Kind::JoinRequest) {
                return Err(Status::EnvelopeRejected);
            }
            let price = price(tokens, r.token.as_slice())?;
            let mut tx = pool.begin().await.map_err(database)?;
            spend(&mut tx, price).await?;
            // The answer is the same whether the queue exists or not, so a knock can't be used to find IDs
            // (spec/05 §5.4); the token is spent either way. For the same reason a knock past the limit is
            // dropped without saying so. Knocks don't use up the members' allowance of envelopes, and they
            // aren't held to the queue's room: how many there can be, and how long they stay, bounds them.
            let cap = Cap {
                column: "knock_",
                window: 86_400,
                per_window: shared.limits.knocks_per_day,
                bytes: u64::MAX,
                transient: true,
            };
            match append(&mut *tx, Owner::Queue, &r.queue_id, envelope, KNOCK_RETENTION, &cap).await {
                Ok(_) | Err(Status::RateLimited) => {}
                Err(status) => return Err(status),
            }
            tx.commit().await.map_err(database)?;
            Ok(Vec::new())
        }
        RequestType::CreateAttachment => {
            let r: CreateAttachment = parse(frame)?;
            let store = shared.objects.as_deref().ok_or(Status::NotFound)?;
            if !r.size.is_power_of_two() || !(MIN_ATTACHMENT..=MAX_ATTACHMENT).contains(&r.size) {
                return Err(Status::Malformed);
            }
            let ttl = match u64::from(r.expires_in) {
                0 => ATTACHMENT_RETENTION,
                t => t.min(ATTACHMENT_RETENTION),
            };
            let price = price(tokens, r.token.as_slice())?;
            let object = attachment_object(&r.attachment_id);
            let links = store.urls(&object, r.size, ttl as u32).map_err(|StoreError| Status::Internal)?;
            let mut tx = pool.begin().await.map_err(database)?;
            spend(&mut tx, price).await?;
            let made = sqlx::query("INSERT INTO attachments VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
                .bind(&r.attachment_id[..])
                .bind(r.size as i64)
                .bind((now() + ttl) as i64)
                .execute(&mut *tx)
                .await
                .map_err(database)?;
            if made.rows_affected() != 1 || is_dead(&mut tx, &object).await? {
                return Err(Status::IdTaken);
            }
            tx.commit().await.map_err(database)?;
            AttachmentUrls {
                upload_url: VLBytes::new(links.upload.into_bytes()),
                download_url: VLBytes::new(links.download.into_bytes()),
            }
            .tls_serialize_detached()
            .map_err(|_| Status::Internal)
        }
        // Not signed and free: knowing the ID is what gives the right to read (spec/05 §5.8).
        RequestType::GetAttachment => {
            let r: GetAttachment = parse(frame)?;
            let store = shared.objects.as_deref().ok_or(Status::NotFound)?;
            let at = now();
            let found: Option<(i64, i64)> =
                sqlx::query_as("SELECT size, expires_at FROM attachments WHERE attachment_id = $1 AND expires_at > $2")
                    .bind(&r.attachment_id[..])
                    .bind(at as i64)
                    .fetch_optional(pool)
                    .await
                    .map_err(database)?;
            let (size, expires_at) = found.ok_or(Status::NotFound)?;
            if !shared.reads.attachments.take(&r.attachment_id, at, 60, shared.limits.attachment_reads_per_minute) {
                return Err(Status::RateLimited);
            }
            let left = (expires_at as u64 - at) as u32;
            let links = store
                .urls(&attachment_object(&r.attachment_id), size as u64, left)
                .map_err(|StoreError| Status::Internal)?;
            AttachmentUrl { download_url: VLBytes::new(links.download.into_bytes()) }
                .tls_serialize_detached()
                .map_err(|_| Status::Internal)
        }
        RequestType::FetchMailbox => {
            let r: Fetch = parse(frame)?;
            authorize(pool, Owner::Mailbox, &r.id, nonce, frame).await?;
            if !shared.reads.mailboxes.take(&r.id, now(), 60, shared.limits.mailbox_reads_per_minute) {
                return Err(Status::RateLimited);
            }
            read(pool, Owner::Mailbox, &r, None).await
        }
        RequestType::CreateBox => boxes::create(shared, frame).await,
        RequestType::AddBoxWriter => boxes::writer(shared, nonce, frame, true).await,
        RequestType::RemoveBoxWriter => boxes::writer(shared, nonce, frame, false).await,
        RequestType::PutBoxEntry => boxes::put(shared, nonce, frame).await,
        RequestType::DeleteBoxEntry => boxes::delete_entry(shared, nonce, frame).await,
        RequestType::ListBox => boxes::list(shared, nonce, frame).await,
        RequestType::GetBoxEntry => boxes::get(shared, nonce, frame).await,
        RequestType::DeleteBox => boxes::delete(shared, nonce, frame).await,
        // The connection answers these: they need its list of subscriptions.
        RequestType::Subscribe | RequestType::Unsubscribe => Err(Status::Internal),
    }
}
