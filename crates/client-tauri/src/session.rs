//! One signed-in user's device, run by a thread of its own: it serves the application's requests, listens for
//! what the delivery service pushes, reconnects, and does the upkeep the SDK leaves to the application.
//!
//! Nothing here knows about Tauri. The SDK uses a device and a connection for one thing at a time, so a
//! single task owns both; a thread of its own because the SDK's futures can't move between threads.

use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sigilo_client::{
    content::{self, Body, Content, MessageId, Part},
    new_recovery_key, read_box, recovery_access, Connection, Device, DeviceApprovalRequest, Directory, Error, Event,
    IdentityRequest, Issuer, Pushed, Received, Settings, Status,
};
use tokio::sync::{mpsc, oneshot};

/// How often the mailbox and the self group are read.
const POLL: Duration = Duration::from_secs(10);
/// Longer than this and the connection is taken for dead: a laptop that slept, a network that changed.
const PATIENCE: Duration = Duration::from_secs(60);
/// What a restore, and the requests that move the whole backup, are given: they do one request for each entry of
/// the box and for each group, and one that is cut short is started again from nothing.
const LONG_PATIENCE: Duration = Duration::from_secs(600);
/// To open the connection: the requests wait behind it.
const CONNECT: Duration = Duration::from_secs(10);
/// The upkeep that costs a directory request per user or per group, counted in polls: 30 seconds and 5 minutes.
const OWN_DEVICES_EVERY: u32 = 3;
const UPKEEP_EVERY: u32 = 30;
/// The most a computer waits to ask again for the identity key, in upkeeps: six hours at the defaults.
const IDENTITY_WAIT_MAX: u32 = 72;
/// KeyPackages live 82 days and have to have 31 left to be used (spec/04 §4.5).
const PACKAGES_EVERY: Duration = Duration::from_secs(7 * 86_400);

/// Where the services are and how the device's database is locked. The application sets it in Rust: what the
/// webview runs can't point the device somewhere else.
pub struct Config {
    /// The delivery service's WebSocket, such as `wss://chat.example/v0/ws`.
    pub delivery_url: String,
    pub directory_url: String,
    pub issuer: Option<IssuerConfig>,
    /// The directory's host removal key: with it, groups made here let the host take people out. Empty: it can't.
    pub host_removal_key: Vec<u8>,
    /// Where each user's database goes. `None`: the application's data folder.
    pub data_dir: Option<PathBuf>,
    /// The key of a user's database. It has to be the same every time, and belongs in the operating system's
    /// key store.
    pub key: Box<KeyProvider>,
    /// How often to look for invitations and requests of the user's other devices.
    pub poll_every: Duration,
    /// How long a computer waits before it knocks again on a group a restore couldn't bring it back to (less than the
    /// five days of the SDK: for tests). `None`: five days.
    pub knock_every: Option<Duration>,
    /// How long a computer waits before it looks at a group's GroupInfo slot after another computer rejoined the
    /// group, and fills it if it is still old (less than the SDK's ten seconds, and up to as many more: for tests).
    /// `None`: the SDK's.
    pub group_info_wait: Option<Duration>,
}

/// From a `user_id` to the 32 bytes that lock that user's database.
pub type KeyProvider = dyn Fn(&[u8; 16]) -> Result<[u8; 32], String> + Send + Sync;

pub struct IssuerConfig {
    pub url: String,
    pub issuer_name: String,
    pub origin_name: String,
    /// How long a token waits before it's spent (spec/07 §7.5): less than the hour the SDK waits links
    /// fetching and spending more closely. `None`: that hour.
    pub min_age_seconds: Option<u64>,
}

impl Config {
    pub fn new(
        delivery_url: impl Into<String>,
        directory_url: impl Into<String>,
        key: impl Fn(&[u8; 16]) -> Result<[u8; 32], String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            delivery_url: delivery_url.into(),
            directory_url: directory_url.into(),
            issuer: None,
            host_removal_key: Vec::new(),
            data_dir: None,
            key: Box::new(key),
            poll_every: POLL,
            knock_every: None,
            group_info_wait: None,
        }
    }
}

/// Why a request failed, for the webview: `code` is stable, `message` is for a log.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure {
    pub code: &'static str,
    pub message: String,
    /// Whose identity key changed, for `identityChanged`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
}

impl Failure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), user_id: None }
    }

    pub fn not_connected() -> Self {
        Self::new("notConnected", "call connect first")
    }

    fn offline() -> Self {
        Self::new("offline", "no connection to the delivery service yet")
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let code = match &e {
            Error::Server(_) => "server",
            Error::Transport(_) => "transport",
            Error::Mls(_) => "mls",
            Error::Store(_) => "store",
            Error::Directory(..) => "directory",
            Error::IdentityChanged(_) => "identityChanged",
            Error::Removed => "removed",
            Error::Issuer(..) => "issuer",
            Error::NoToken => "noToken",
            Error::KeyOutdated => "keyOutdated",
            Error::Refused(_) => "refused",
        };
        let user_id = match &e {
            Error::IdentityChanged(user) => Some(hex(user)),
            _ => None,
        };
        let message = match e {
            Error::Refused(why) => why.into(),
            other => format!("{other:?}"),
        };
        Self { code, message, user_id }
    }
}

/// A message to send (spec/10). Without `text` it says nothing: with `replaces`, that deletes a message.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Outgoing {
    pub text: Option<String>,
    /// `text/plain;charset=utf-8` if it doesn't say.
    pub content_type: Option<String>,
    /// What it is for (`content::disposition`): 1 to show, 2 a reaction. 1 if it doesn't say.
    pub disposition: Option<u8>,
    pub in_reply_to: Option<String>,
    pub replaces: Option<String>,
}

#[derive(Debug)]
pub enum Request {
    SetToken(String),
    /// The `user_id` of one of the host's users.
    Lookup(String),
    CreateGroup,
    AddUser {
        group: String,
        user_id: String,
    },
    RemoveUser {
        group: String,
        user_id: String,
    },
    Leave {
        group: String,
    },
    Groups,
    History {
        group: String,
    },
    Send {
        group: String,
        message: Outgoing,
    },
    /// What the new device showed. The application confirmed with the user that it's theirs.
    ApproveDevice {
        request: String,
    },
    TrustNewIdentity {
        user_id: String,
    },
    /// Makes the user's backup and gives back the key that opens it, once.
    CreateRecoveryKey,
    /// The user's devices, as the directory lists them.
    Devices,
    /// Makes a new recovery key, moves the backup to it and gives the key back, once. The old one stops working.
    ChangeRecoveryKey,
    /// The new recovery key, typed on a device that was writing to the backup the old one opened.
    UseRecoveryKey {
        key: String,
    },
    /// This computer is a personal one and wants the identity key from the user's other computers. Asked again
    /// until it comes.
    RequestIdentityKey,
    /// The user said that the computer that asked is a personal one: gives it the identity key.
    SendIdentityKey {
        device_id: String,
    },
    /// The user said no: the computer that asked is told and stops asking, and the user's other trusted computers
    /// drop the request, so `send_identity_key` for it answers `refused` there (the application isn't told).
    DeclineIdentityKey {
        device_id: String,
    },
    /// The user said yes to a computer that asked to be added to a group (`joinRequested`).
    AcceptJoinRequest {
        group: String,
        device_id: String,
    },
    /// The user said no: the request is dropped.
    DeclineJoinRequest {
        group: String,
        device_id: String,
    },
    /// Takes one of the user's other devices out of the directory's list and out of every group.
    RevokeDevice {
        device_id: String,
    },
}

type Job = (Request, oneshot::Sender<Result<Value, Failure>>);

/// What the application is told on its own.
pub type Events = Box<dyn Fn(Value) + Send>;

/// A handle to a running session. Dropping it ends the session.
pub struct Session {
    jobs: mpsc::Sender<Job>,
    thread: std::thread::JoinHandle<()>,
}

impl Session {
    /// Signs in with the host's token of a user: opens that user's device, or makes it. The first answer says
    /// `ready`, or `needsApproval` with what to show another of the user's devices, and then there is no
    /// session: call again once it has approved. With the user's `recovery_key` (hexadecimal) a computer that has
    /// no database yet comes back from the backup instead, as a new device, and `ready` says what came back.
    pub async fn start(
        config: std::sync::Arc<Config>,
        data_dir: PathBuf,
        token: String,
        recovery_key: Option<String>,
        events: Events,
    ) -> Result<(Value, Option<Self>), Failure> {
        let (jobs, receiver) = mpsc::channel(64);
        let (ready, answer) = oneshot::channel();
        let thread = std::thread::Builder::new()
            .name("sigilo".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(runtime) => runtime,
                    Err(e) => return drop(ready.send(Err(Failure::new("store", e.to_string())))),
                };
                runtime.block_on(run(config, data_dir, token, recovery_key, events, receiver, ready));
            })
            .map_err(|e| Failure::new("store", e.to_string()))?;
        let status = answer.await.map_err(|_| Failure::new("store", "the session ended while starting"))??;
        let running = status["state"] == "ready";
        Ok((status, running.then_some(Self { jobs, thread })))
    }

    pub async fn request(&self, request: Request) -> Result<Value, Failure> {
        let (reply, answer) = oneshot::channel();
        self.jobs.send((request, reply)).await.map_err(|_| Failure::not_connected())?;
        answer.await.map_err(|_| Failure::not_connected())?
    }

    /// Ends the session and waits until its database is closed.
    pub async fn stop(self) {
        drop(self.jobs);
        let thread = self.thread;
        let _ = tokio::task::spawn_blocking(move || thread.join()).await;
    }
}

async fn run(
    config: std::sync::Arc<Config>,
    data_dir: PathBuf,
    token: String,
    recovery_key: Option<String>,
    events: Events,
    mut jobs: mpsc::Receiver<Job>,
    ready: oneshot::Sender<Result<Value, Failure>>,
) {
    let patience = if recovery_key.is_some() { LONG_PATIENCE } else { PATIENCE };
    let mut actor = match tokio::time::timeout(patience, sign_in(config, data_dir, token, recovery_key, events)).await {
        Ok(Ok(Ok(actor))) => actor,
        Ok(Ok(Err(status))) => return drop(ready.send(Ok(status))),
        Ok(Err(failure)) => return drop(ready.send(Err(failure))),
        Err(_) => return drop(ready.send(Err(Failure::new("transport", "the directory didn't answer")))),
    };
    // Connected and caught up before the application is told it's ready, unless the delivery service is away.
    actor.tick().await;
    let mut status = json!({
        "state": "ready",
        "userId": hex(&actor.device.user_id),
        "deviceId": hex(&actor.device.device_id()),
    });
    if let Some(restored) = actor.restored.take() {
        status["restored"] = restored;
    }
    if ready.send(Ok(status)).is_err() {
        return;
    }
    let mut poll = tokio::time::interval(actor.config.poll_every);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    poll.tick().await;
    loop {
        // Only waiting is raced: whatever wins is then done to the end.
        tokio::select! {
            job = jobs.recv() => {
                let Some((request, reply)) = job else { return };
                let answer = actor.answer(request).await;
                let _ = reply.send(answer);
            }
            pushed = next_push(&mut actor.connection) => actor.pushed(pushed).await,
            _ = poll.tick() => actor.tick().await,
        }
    }
}

async fn next_push(connection: &mut Option<Connection>) -> Result<Pushed, Error> {
    match connection {
        Some(connection) => connection.next_push().await,
        None => std::future::pending().await,
    }
}

/// The device of the token's user, ready to use, or what to tell the application instead.
async fn sign_in(
    config: std::sync::Arc<Config>,
    data_dir: PathBuf,
    token: String,
    recovery_key: Option<String>,
    events: Events,
) -> Result<Result<Actor, Value>, Failure> {
    let directory = Directory::new(&config.directory_url, &token);
    let user_id = directory.register().await?;
    std::fs::create_dir_all(&data_dir).map_err(|e| Failure::new("store", e.to_string()))?;
    let path = data_dir.join(format!("{}.db", hex(&user_id)));
    let key = (config.key)(&user_id).map_err(|e| Failure::new("key", e))?;
    let mut restored = None;
    // A restore that was cut short (a timeout, a crash) left a database that is missing what the backup had: it is
    // not a device that came back, and it holds nothing that isn't in the backup.
    let unfinished = restore_marker(&path);
    if unfinished.exists() {
        remove_database(&path);
        if path.exists() {
            return Err(Failure::new("store", "an unfinished restore left a database that can't be deleted"));
        }
        let _ = std::fs::remove_file(&unfinished);
    }
    let mut device = match Device::open(&path, &key) {
        Ok(device) => device,
        // No device in it yet. A wrong key ends up here too and is refused again below.
        Err(Error::Refused(_)) => {
            if directory.contact(user_id).await?.identity_key.is_none() {
                if recovery_key.is_some() {
                    return Err(Failure::new("refused", "this user has no device and no backup to come back to"));
                }
                // The user's first device anywhere: it makes the identity key and holds it.
                let identity = SigningKey::from_bytes(&rand::random());
                let device = Device::create(&path, &key, &identity, user_id)?;
                // shortcut: a crash between these two lines leaves a database to delete by hand.
                device.keep_identity_key(&identity)?;
                device
            } else if let Some(recovery_key) = recovery_key {
                let (device, came_back) = restore(&config, &path, &key, user_id, &recovery_key).await?;
                restored = Some(came_back);
                device
            } else {
                let request = Device::request_approval(&path, &key, user_id)?;
                match Device::finish_enrollment(&path, &key, &directory).await {
                    Ok(device) => device,
                    Err(Error::Refused(_)) => {
                        return Ok(Err(json!({
                            "state": "needsApproval",
                            "userId": hex(&user_id),
                            "request": hex(&request.to_bytes()),
                        })))
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Err(e) => return Err(e.into()),
    };
    // A first device that stopped half way finishes here.
    let contact = directory.contact(user_id).await?;
    if contact.identity_key.is_none() {
        let identity = device.identity_key()?.ok_or_else(|| Failure::new("store", "no identity key to publish"))?;
        directory.set_identity(&identity.verifying_key(), false).await?;
    }
    // A computer that was revoked can't sign in again, and the directory wouldn't take it back.
    if device.is_revoked(&directory).await? {
        return Err(Failure::new("revoked", "the user took this computer out of their devices"));
    }
    if !contact.devices.iter().any(|d| d.credential.device_id == device.device_id()) {
        directory.register_device(&device.registration(), None).await?;
    }
    device.keep_received();
    if let Some(seconds) = config.issuer.as_ref().and_then(|i| i.min_age_seconds) {
        device.set_token_min_age(seconds);
    }
    if let Some(every) = config.knock_every {
        device.set_knock_every(every.as_secs());
    }
    if let Some(wait) = config.group_info_wait {
        device.set_group_info_wait(wait.as_secs());
    }
    let issuer = config.issuer.as_ref().map(|i| Issuer::new(&i.url, &token, &i.issuer_name, &i.origin_name));
    let mut told = std::collections::HashSet::new();
    for group in device.groups()? {
        if !device.is_active(&group)? {
            told.insert(group);
        }
    }
    Ok(Ok(Actor {
        config,
        events,
        device,
        directory,
        issuer,
        connection: None,
        own_devices_done: None,
        upkeep_done: None,
        packages_done: None,
        told,
        restored,
        dirty: false,
        backup_closed: false,
        box_key_asked: None,
        revoked: false,
        asking_identity: false,
        identity_asked: None,
        identity_asks: 0,
        identity_requests: Vec::new(),
        nos: Nos::default(),
        join_told: Default::default(),
        unanswered_told: Default::default(),
        declined_told: false,
    }))
}

/// A computer with no database comes back from the user's backup, as a new device of the user (spec/09 §9.6).
/// The one that was lost stays among the user's devices until it is revoked.
async fn restore(
    config: &Config,
    path: &std::path::Path,
    key: &[u8; 32],
    user_id: [u8; 16],
    recovery_key: &str,
) -> Result<(Device, Value), Failure> {
    let bad_key = || Failure::new("recoveryKey", "the recovery key is 64 hexadecimal digits");
    let recovery: [u8; 32] = unhex(recovery_key).map_err(|_| bad_key())?.try_into().map_err(|_| bad_key())?;
    let access = recovery_access(&recovery)?;
    let mut connection = tokio::time::timeout(CONNECT, Connection::connect(&config.delivery_url))
        .await
        .map_err(|_| Failure::new("transport", "the delivery service didn't answer"))??;
    // What is here has no device in it, or the key above is wrong (and this fails): either way it holds nothing to
    // lose, and a restore that stopped half way would leave a device that is missing groups.
    // This is the check that the database is no device of the user's (or that the key is the right one): a database
    // that is, and is only not opened here because the key is wrong, must not be marked to be deleted.
    Device::request_approval(path, key, user_id)?;
    let marker = restore_marker(path);
    std::fs::write(&marker, []).map_err(|e| Failure::new("store", e.to_string()))?;
    remove_database(path);
    let restored = match Device::restore(path, key, &mut connection, &access, None).await {
        Ok(restored) => restored,
        Err(e) => {
            remove_database(path);
            // A database that couldn't be deleted keeps the note, and the next connect tries again.
            if !path.exists() {
                let _ = std::fs::remove_file(&marker);
            }
            return Err(match e {
                // An unknown box and a wrong key answer alike (spec/05).
                Error::Server(Status::BadSignature) => {
                    Failure::new("recoveryKey", "no backup answers to this recovery key")
                }
                e => e.into(),
            });
        }
    };
    // A personal device: it can approve others and read the backup.
    restored.device.keep_identity_key(&restored.identity)?;
    restored.device.keep_box_read_access(&access)?;
    let own = restored.device.self_group()?;
    let groups = restored.groups.iter().filter(|g| Some(*g) != own.as_ref()).count();
    let came_back = json!({ "groups": groups, "skipped": restored.skipped.len() });
    let _ = std::fs::remove_file(&marker);
    Ok((restored.device, came_back))
}

/// The file that says a restore into `path` hasn't finished: written before it starts, removed when it ends.
fn restore_marker(path: &std::path::Path) -> PathBuf {
    let mut marker = path.as_os_str().to_owned();
    marker.push(".restoring");
    marker.into()
}

fn remove_database(path: &std::path::Path) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        let _ = std::fs::remove_file(file);
    }
}

struct Actor {
    config: std::sync::Arc<Config>,
    events: Events,
    device: Device,
    directory: Directory,
    issuer: Option<Issuer>,
    connection: Option<Connection>,
    own_devices_done: Option<Instant>,
    upkeep_done: Option<Instant>,
    packages_done: Option<Instant>,
    /// Groups this device is out of and the application knows it.
    told: std::collections::HashSet<Vec<u8>>,
    /// What came back from the backup, for the first answer.
    restored: Option<Value>,
    /// The groups changed since the backup was written to.
    dirty: bool,
    /// The backup this device writes to doesn't take it any more, and the application knows.
    backup_closed: bool,
    /// When this computer last asked for the new access to the backup.
    box_key_asked: Option<Instant>,
    /// The user revoked this device and the application knows: there is nothing left to keep up.
    revoked: bool,
    /// This computer asked for the identity key and hasn't got it, and when it last asked.
    asking_identity: bool,
    identity_asked: Option<Instant>,
    /// How many times it asked since the app did: each wait is twice the one before, up to [`IDENTITY_WAIT_MAX`].
    identity_asks: u32,
    /// Computers of the user that ask for the identity key, the last request of each, until the user answers.
    /// shortcut: kept in memory, so a restart before the user answers forgets them; the computer asks again, slower
    /// each time, and a persisted list is for when that proves too slow.
    identity_requests: Vec<IdentityRequest>,
    /// What the user said no to.
    nos: Nos,
    /// Join requests the application was told about.
    join_told: std::collections::HashSet<(Vec<u8>, [u8; 16])>,
    /// The groups nobody let this computer into that the application was told about, in this session: a session that
    /// starts again tells them again, because the application may not have been listening.
    unanswered_told: std::collections::HashSet<[u8; 16]>,
    /// Whether the application was told, in this session, that the user said no to this computer's request for the
    /// identity key. A session that starts again tells it again until the computer asks anew.
    declined_told: bool,
}

fn due(last: Option<Instant>, every: Duration) -> bool {
    last.is_none_or(|at| at.elapsed() >= every)
}

/// The nos of the user to computers that asked for the identity key.
#[derive(Default)]
struct Nos {
    /// The ones acted on, by computer and the key it asked with. A signed no that comes again (a terminal can keep
    /// one and play it back) does nothing, and can't take a real request away.
    seen: std::collections::HashSet<([u8; 16], Vec<u8>)>,
    /// When the last new no to each computer was heard.
    at: std::collections::HashMap<[u8; 16], Instant>,
}

impl Nos {
    /// A no to the request `public_key` of `device_id`; false if it was heard before.
    fn hear(&mut self, device_id: [u8; 16], public_key: &[u8]) -> bool {
        let new = self.seen.insert((device_id, public_key.to_vec()));
        if new {
            self.at.insert(device_id, Instant::now());
        }
        new
    }

    /// Whether a request of `device_id` is the one that was already on its way when the no was said, which isn't
    /// shown. It takes away one request, not a time of silence: the next one is the user changing their mind.
    fn swallows(&mut self, device_id: &[u8; 16], within: Duration) -> bool {
        self.at.remove(device_id).is_some_and(|at| at.elapsed() < within)
    }
}

/// The wait before asking for the identity key again, after `asks` asks: `every` the first time, then twice the
/// one before, up to [`IDENTITY_WAIT_MAX`] times `every`.
fn identity_wait(every: Duration, asks: u32) -> Duration {
    (every * 2u32.saturating_pow(asks.saturating_sub(1))).min(every * IDENTITY_WAIT_MAX)
}

impl Actor {
    fn emit(&self, event: Value) {
        (self.events)(event)
    }

    fn drop_connection(&mut self) {
        if self.connection.take().is_some() {
            self.emit(json!({ "type": "offline" }));
        }
    }

    /// Lets go of a connection that stopped working, for the next tick to open another.
    fn check_connection(&mut self) -> bool {
        let closed = self.connection.as_ref().is_some_and(Connection::is_closed);
        if closed {
            self.drop_connection();
        }
        closed
    }

    /// Something went wrong outside a request: tell the application what it can act on.
    fn failed(&mut self, group: Option<&[u8]>, e: Error) {
        // What was read before it went wrong comes first.
        self.deliver();
        // `offline` says all there is to say about a connection that dropped.
        if self.check_connection() {
            return;
        }
        match (e, group) {
            // `deliver` just told the application.
            (Error::Removed, _) => {}
            (e, group) => {
                let group = group.map(hex);
                self.emit(json!({ "type": "error", "group": group, "error": Failure::from(e) }));
            }
        }
    }

    /// Tells the application what the last operation read, whatever it was. The self group is the SDK's own
    /// business.
    fn deliver(&mut self) {
        let received = self.device.take_received();
        let own = self.device.self_group().ok().flatten();
        for chunk in received.chunk_by(|a, b| a.0 == b.0) {
            let group = &chunk[0].0;
            if own.as_ref() == Some(group) {
                continue;
            }
            // A request to join isn't a message: `joinRequested` tells it, now and not at the next upkeep.
            let asked = chunk.iter().any(|(_, received)| received.event == Event::JoinRequest);
            let messages: Vec<Value> = chunk
                .iter()
                .filter(|(_, received)| received.event != Event::JoinRequest)
                .map(|(_, received)| event(group, received))
                .collect();
            if !messages.is_empty() {
                self.emit(json!({ "type": "messages", "group": hex(group), "messages": messages }));
            }
            if asked {
                if let Err(e) = self.tell_join_requests() {
                    self.failed(Some(group), e);
                }
            }
        }
        // Whichever way this device found out that it's out: the SDK sometimes reads a group on its way to
        // something else and ends up out of it without saying so.
        for group in self.device.groups().unwrap_or_default() {
            if own.as_ref() == Some(&group) {
                continue;
            }
            if !self.device.is_active(&group).unwrap_or(true) && self.told.insert(group.clone()) {
                self.emit(json!({ "type": "removed", "group": hex(&group) }));
            }
        }
    }

    async fn pushed(&mut self, pushed: Result<Pushed, Error>) {
        let pushed = match pushed {
            Ok(pushed) => pushed,
            Err(e) => return self.failed(None, e),
        };
        let queue = match &pushed {
            Pushed::Item(push) => push.queue_id,
            Pushed::Ended(queue) => *queue,
        };
        let group = self
            .device
            .groups()
            .unwrap_or_default()
            .into_iter()
            .find(|g| self.device.queue_id(g).is_ok_and(|q| q == queue));
        let Some(connection) = self.connection.as_mut() else { return };
        match tokio::time::timeout(PATIENCE, self.device.handle_push(connection, pushed)).await {
            Ok(Ok(_)) => self.deliver(),
            Ok(Err(Error::KeyOutdated)) => self.ask_back(group.as_deref()).await,
            Ok(Err(e)) => self.failed(group.as_deref(), e),
            Err(_) => self.drop_connection(),
        }
    }

    /// This device can't read the group any more: the user's other devices put it back.
    async fn ask_back(&mut self, group: Option<&[u8]>) {
        let (Some(group), Some(connection)) = (group, self.connection.as_mut()) else { return };
        let asked = self.device.ask_to_be_added_again(connection, group).await;
        self.emit(json!({ "type": "outdated", "group": hex(group) }));
        if let Err(e) = asked {
            self.failed(Some(group), e);
        }
    }

    /// Nothing is said while there is no way to the delivery service: `online` hasn't come, or `offline` has.
    async fn connect(&mut self) -> Result<(), Error> {
        let opening = Connection::connect(&self.config.delivery_url);
        let Ok(Ok(connection)) = tokio::time::timeout(CONNECT, opening).await else { return Ok(()) };
        self.connection = Some(connection);
        self.emit(json!({ "type": "online" }));
        for group in self.device.groups()? {
            if self.device.is_active(&group)? && self.device.self_group()?.as_deref() != Some(&group) {
                self.listen(&group).await;
            }
        }
        Ok(())
    }

    /// Reads what is waiting in a group and asks for what comes later.
    async fn listen(&mut self, group: &[u8]) {
        let Some(connection) = self.connection.as_mut() else { return };
        match self.device.subscribe(connection, group).await {
            Ok(_) => self.deliver(),
            Err(Error::KeyOutdated) => self.ask_back(Some(group)).await,
            Err(e) => self.failed(Some(group), e),
        }
    }

    async fn tick(&mut self) {
        match tokio::time::timeout(PATIENCE, self.upkeep()).await {
            Ok(Ok(())) => self.deliver(),
            Ok(Err(e)) => self.failed(None, e),
            Err(_) => self.drop_connection(),
        }
    }

    /// Everything the SDK leaves to the application, each step safe to repeat. One that fails doesn't stop the
    /// others, and is tried again later.
    async fn upkeep(&mut self) -> Result<(), Error> {
        if self.connection.is_none() {
            self.connect().await?;
        }
        let slow = due(self.upkeep_done, self.config.poll_every * UPKEEP_EVERY);
        if self.revoked {
            return Ok(());
        }
        if slow && self.noticed_revocation().await {
            return Ok(());
        }
        // Tokens first: a mailbox and a group each cost one (spec/07).
        if let Some(issuer) = &self.issuer {
            if slow && self.device.tokens()? < 8 {
                if let Err(e) = self.device.fetch_tokens(issuer, 16).await {
                    self.failed(None, e);
                }
            }
        }
        let Some(connection) = self.connection.as_mut() else { return Ok(()) };
        if self.device.mailboxes()?.is_empty() {
            match self.device.create_mailbox(connection).await {
                // Without a mailbox nobody can invite this device: nothing else to do until a token is old enough.
                Err(Error::NoToken) => return Ok(()),
                other => other?,
            };
        }
        let mailbox = self.device.mailboxes()?[0];
        if slow {
            if let Err(e) = self.hand_out_keys(mailbox).await {
                // The directory refuses a revoked computer's KeyPackages before this one has looked: not an error.
                if self.noticed_revocation().await {
                    return Ok(());
                }
                self.failed(None, e);
            }
        }
        if let Err(e) = self.join(mailbox).await {
            self.failed(None, e);
        }
        if let Err(e) = self.ask_to_join(mailbox).await {
            self.failed(None, e);
        }
        if let Err(e) = self.tell_join_requests() {
            self.failed(None, e);
        }
        if slow || self.dirty {
            self.back_up().await;
        }
        if self.backup_closed && due(self.box_key_asked, self.config.poll_every * UPKEEP_EVERY) {
            self.ask_box_key().await;
        }
        if let Err(e) = self.own_devices().await {
            self.failed(None, e);
        }
        if self.asking_identity && due(self.identity_asked, self.identity_wait()) {
            self.ask_identity_key().await;
        }
        if slow {
            if let Err(e) = self.take_out().await {
                self.failed(None, e);
            }
            self.upkeep_done = Some(Instant::now());
        }
        Ok(())
    }

    /// Whether the user revoked this device, told to the application once (spec/01 §1.6).
    async fn noticed_revocation(&mut self) -> bool {
        if !self.revoked && self.device.is_revoked(&self.directory).await.unwrap_or(false) {
            self.revoked = true;
            self.emit(json!({ "type": "revoked" }));
        }
        self.revoked
    }

    /// Keeps KeyPackages in the directory, for others to add this device with.
    async fn hand_out_keys(&mut self, mailbox: [u8; 16]) -> Result<(), Error> {
        let left = self.directory.key_package_count(self.device.device_id()).await?;
        if left < 3 || due(self.packages_done, PACKAGES_EVERY) {
            self.device.upload_key_packages(&self.directory, mailbox, 10).await?;
            self.packages_done = Some(Instant::now());
        }
        Ok(())
    }

    async fn join(&mut self, mailbox: [u8; 16]) -> Result<(), Error> {
        let Some(connection) = self.connection.as_mut() else { return Ok(()) };
        for group in self.device.join(connection, mailbox).await? {
            if self.device.self_group()?.as_deref() != Some(&group) {
                self.dirty = true;
                self.emit(json!({ "type": "joined", "group": hex(&group) }));
                self.listen(&group).await;
            }
        }
        Ok(())
    }

    /// Asks the groups a restore couldn't come back to, as soon as there is a token for it and again each time it is
    /// due, a few times (spec/04 §4.8).
    async fn ask_to_join(&mut self, mailbox: [u8; 16]) -> Result<(), Error> {
        let Some(connection) = self.connection.as_mut() else { return Ok(()) };
        for group in self.device.pending_join_requests()? {
            match self.device.request_to_join(connection, mailbox, group.queue_id, &group.knock_key, &[]).await {
                Ok(()) => {}
                Err(Error::NoToken) => break,
                Err(e) => return Err(e),
            }
        }
        // Asked as many times as it will: the user has to be added by hand, and the application says so.
        for queue in self.device.abandoned_join_requests()? {
            if self.unanswered_told.insert(queue) {
                self.emit(json!({ "type": "joinUnanswered", "queue": hex(&queue) }));
            }
        }
        Ok(())
    }

    /// Tells the application of each request to join a group that is waiting for the user's answer, once.
    fn tell_join_requests(&mut self) -> Result<(), Error> {
        for request in self.device.join_requests()? {
            if self.join_told.insert((request.group.clone(), request.device_id)) {
                self.emit(json!({
                    "type": "joinRequested",
                    "group": hex(&request.group),
                    "userId": hex(&request.user_id),
                    "deviceId": hex(&request.device_id),
                    "replaces": request.replaces.iter().map(|d| hex(d)).collect::<Vec<_>>(),
                }));
            }
        }
        Ok(())
    }

    /// The group of the user's own devices, and what they ask of this one through it.
    async fn own_devices(&mut self) -> Result<(), Error> {
        let Some(connection) = self.connection.as_mut() else { return Ok(()) };
        // The first device makes it; the others are invited.
        if self.device.self_group()?.is_none() && self.device.identity_key()?.is_some() {
            match self.device.create_self_group(connection).await {
                Err(Error::NoToken) => {}
                other => drop(other?),
            }
        }
        let Some(own) = self.device.self_group()? else { return Ok(()) };
        let mut answered = self.device.answer_other_devices(&self.directory, connection).await?;
        // What it answered before it stopped is told to the application first.
        let stopped = answered.stopped.take();
        for declined in answered.identity_declined {
            if !self.nos.hear(declined.device_id, declined.public_key.as_slice()) {
                continue;
            }
            self.identity_requests
                .retain(|r| !(r.device_id == declined.device_id && r.public_key == declined.public_key));
            if declined.device_id == self.device.device_id() {
                self.asking_identity = false;
                self.declined_told = true;
                (self.events)(json!({ "type": "identityDeclined" }));
            }
        }
        // A no that came while nobody was listening, in a session before this one: the SDK kept it.
        if !self.declined_told && self.device.identity_declined()? {
            self.declined_told = true;
            self.asking_identity = false;
            (self.events)(json!({ "type": "identityDeclined" }));
        }
        for request in answered.identity_requests {
            // A request sent before its computer read the no.
            // It takes away one request, not a time of silence: the next one is the user changing their mind.
            if self.nos.swallows(&request.device_id, self.config.poll_every * UPKEEP_EVERY) {
                continue;
            }
            let known = self.identity_requests.iter().any(|r| r.device_id == request.device_id);
            self.identity_requests.retain(|r| r.device_id != request.device_id);
            // Told once per computer: asking again only brings a fresher key.
            if !known {
                (self.events)(json!({ "type": "identityRequested", "deviceId": hex(&request.device_id) }));
            }
            self.identity_requests.push(request);
        }
        if answered.identity_key_received {
            self.asking_identity = false;
            (self.events)(json!({ "type": "identityKeyReceived" }));
        }
        if answered.box_key_received {
            self.backup_closed = false;
            self.dirty = true;
            (self.events)(json!({ "type": "backupReopened" }));
        }
        if let Some(stopped) = stopped {
            return Err(stopped);
        }
        if due(self.own_devices_done, self.config.poll_every * OWN_DEVICES_EVERY) {
            let user = self.device.user_id;
            // A new device that hasn't uploaded its KeyPackages yet is refused: next time.
            match self.device.add_user(&self.directory, connection, &own, user).await {
                Err(Error::Refused(_)) => {}
                other => drop(other?),
            }
            self.device.add_own_devices(&self.directory, connection).await?;
            self.own_devices_done = Some(Instant::now());
        }
        Ok(())
    }

    /// Writes to the user's backup what changed since, if this device has one. Tried again at the next tick when
    /// it couldn't.
    async fn back_up(&mut self) {
        if self.backup_closed || !matches!(self.device.box_write_access(), Ok(Some(_))) {
            self.dirty = false;
            return;
        }
        let Some(connection) = self.connection.as_mut() else { return };
        match tokio::time::timeout(PATIENCE, self.device.back_up(connection)).await {
            Ok(Ok(_)) => self.dirty = false,
            // Waits for a token that is old enough, without a word.
            Ok(Err(Error::NoToken)) => {}
            // The user changed the recovery key, or took this device out of the backup: once is all it takes to say.
            Ok(Err(Error::Server(Status::BadSignature))) => {
                self.backup_closed = true;
                self.dirty = false;
                self.emit(json!({ "type": "backupClosed" }));
            }
            Ok(Err(e)) => self.failed(None, e),
            Err(_) => self.drop_connection(),
        }
    }

    /// The user's other personal computers send the new access if they have it (spec/09 §9.6). A computer that
    /// doesn't hold the identity key (an approved one) can't ask, and the application asks the user for the key.
    /// Asked again until it comes: the group of the user's devices may not have this computer yet, and nobody who
    /// has it may be on.
    async fn ask_box_key(&mut self) {
        self.box_key_asked = Some(Instant::now());
        if !self.device.identity_key().is_ok_and(|k| k.is_some()) {
            return;
        }
        let Some(connection) = self.connection.as_mut() else { return };
        match tokio::time::timeout(PATIENCE, self.device.request_box_key(connection)).await {
            Ok(Err(Error::Refused(_) | Error::NoToken)) | Ok(Ok(())) => {}
            Ok(Err(e)) => self.failed(None, e),
            Err(_) => self.drop_connection(),
        }
    }

    /// How long to wait before asking for the identity key again: the others may not have had this computer in
    /// their group, or been on, and the request waits for them in the group; asking more and more slowly keeps
    /// a computer nobody answers from filling every device's database.
    fn identity_wait(&self) -> Duration {
        identity_wait(self.config.poll_every * UPKEEP_EVERY, self.identity_asks)
    }

    /// Asks again for the identity key.
    async fn ask_identity_key(&mut self) {
        let Some(connection) = self.connection.as_mut() else { return };
        match tokio::time::timeout(PATIENCE, self.device.request_identity_key(connection)).await {
            Ok(Ok(())) => {
                self.identity_asked = Some(Instant::now());
                self.identity_asks += 1;
            }
            // No group of the user's computers yet, or no token old enough: at the next tick.
            Ok(Err(Error::Refused(_) | Error::NoToken)) => {}
            Ok(Err(e)) => self.failed(None, e),
            Err(_) => self.drop_connection(),
        }
    }

    /// Takes out of every group the devices that the host removed or that their users revoked.
    async fn take_out(&mut self) -> Result<(), Error> {
        let Some(connection) = self.connection.as_mut() else { return Ok(()) };
        self.device.enforce_host_removals(&self.directory, connection).await?;
        for group in self.device.groups()? {
            let Some(connection) = self.connection.as_mut() else { break };
            if !self.device.is_active(&group)? {
                continue;
            }
            match self.device.remove_revoked_devices(&self.directory, connection, &group).await {
                // Another member's commit got there first: the next upkeep sees what is left to do.
                Ok(_) | Err(Error::Refused(_)) => {}
                Err(e) => self.failed(Some(&group), e),
            }
        }
        Ok(())
    }

    async fn answer(&mut self, request: Request) -> Result<Value, Failure> {
        let changes_groups = matches!(
            request,
            Request::CreateGroup | Request::AddUser { .. } | Request::RemoveUser { .. } | Request::Leave { .. }
        );
        let patience = match request {
            Request::CreateRecoveryKey | Request::ChangeRecoveryKey => LONG_PATIENCE,
            _ => PATIENCE,
        };
        match tokio::time::timeout(patience, self.serve(request)).await {
            Ok(answer) => {
                if changes_groups && answer.is_ok() {
                    self.dirty = true;
                    self.back_up().await;
                }
                self.deliver();
                // A dead connection is noticed here too, not only at the next push.
                self.check_connection();
                answer
            }
            Err(_) => {
                self.drop_connection();
                Err(Failure::new("transport", "no answer in time"))
            }
        }
    }

    async fn serve(&mut self, request: Request) -> Result<Value, Failure> {
        // What works without a connection.
        match &request {
            Request::SetToken(token) => {
                self.directory.set_token(token);
                if let Some(issuer) = &mut self.issuer {
                    issuer.set_token(token);
                }
                return Ok(Value::Null);
            }
            Request::Lookup(subject) => return Ok(hex(&self.directory.lookup(subject).await?).into()),
            Request::Groups => return self.groups(),
            Request::History { group } => {
                let group = unhex(group)?;
                let history: Vec<Value> = self
                    .device
                    .history(&group)?
                    .into_iter()
                    .map(|stored| {
                        let mut message = message(stored.sender, &group, &stored.content);
                        message["sent"] = stored.sent.into();
                        message
                    })
                    .collect();
                return Ok(history.into());
            }
            Request::TrustNewIdentity { user_id } => {
                self.device.trust_new_identity(&self.directory, id(user_id)?).await?;
                return Ok(Value::Null);
            }
            Request::Devices => {
                let own = self.device.device_id();
                let mut devices = self.device.devices_of(&self.directory, self.device.user_id).await?;
                devices.sort_by_key(|d| d.issued_at);
                let devices: Vec<Value> = devices
                    .iter()
                    .map(|d| json!({ "deviceId": hex(&d.device_id), "issuedAt": d.issued_at, "current": d.device_id == own }))
                    .collect();
                return Ok(devices.into());
            }
            Request::RevokeDevice { device_id } => {
                let target = id(device_id)?;
                let identity = self
                    .device
                    .identity_key()?
                    .ok_or_else(|| Failure::new("refused", "only a device that holds the identity key can revoke"))?;
                if target == self.device.device_id() {
                    return Err(Failure::new(
                        "refused",
                        "this is the computer in use: revoking it would lock the user out",
                    ));
                }
                let user = self.device.user_id;
                if !self.device.devices_of(&self.directory, user).await?.iter().any(|d| d.device_id == target) {
                    return Err(Failure::new("refused", "the user has no such device"));
                }
                let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |t| t.as_secs());
                self.directory.revoke(&identity, user, target, at).await?;
                // Out of the groups now, not at the next upkeep. If that fails the upkeep does it.
                if let Err(e) = self.take_out().await {
                    self.failed(None, e);
                }
                return Ok(Value::Null);
            }
            _ => {}
        }
        let connection = self.connection.as_mut().ok_or_else(Failure::offline)?;
        match request {
            Request::CreateGroup => {
                let settings = Settings { host_removal_key: self.config.host_removal_key.clone() };
                let group = self.device.create_group_with(connection, &settings).await?;
                self.listen(&group).await;
                Ok(hex(&group).into())
            }
            Request::AddUser { group, user_id } => {
                let (group, user) = (unhex(&group)?, id(&user_id)?);
                self.device.add_user(&self.directory, connection, &group, user).await?;
                Ok(Value::Null)
            }
            Request::RemoveUser { group, user_id } => {
                let (group, user) = (unhex(&group)?, id(&user_id)?);
                self.device.remove(connection, &group, user, None).await?;
                Ok(Value::Null)
            }
            Request::Leave { group } => {
                let group = unhex(&group)?;
                self.device.leave_group(connection, &group).await?;
                // The user asked for it: no need to be told.
                self.told.insert(group);
                Ok(Value::Null)
            }
            Request::Send { group, message } => {
                let group = unhex(&group)?;
                let (message_id, _) = self.device.send_content(connection, &group, &content(message)?).await?;
                Ok(hex(&message_id).into())
            }
            Request::ApproveDevice { request } => {
                let request = DeviceApprovalRequest::from_bytes(&unhex(&request)?)
                    .ok_or_else(|| Failure::new("refused", "that isn't a request to approve a device"))?;
                let identity = self
                    .device
                    .identity_key()?
                    .ok_or_else(|| Failure::new("refused", "this device doesn't hold the identity key"))?;
                self.device.approve_device(&self.directory, &identity, &request).await?;
                // Bring it into the groups as soon as it has KeyPackages.
                self.own_devices_done = None;
                Ok(Value::Null)
            }
            Request::AcceptJoinRequest { group, device_id } => {
                let (group, device_id) = (unhex(&group)?, id(&device_id)?);
                self.device.accept_join_request(&self.directory, connection, &group, device_id).await?;
                self.join_told.remove(&(group, device_id));
                Ok(Value::Null)
            }
            Request::DeclineJoinRequest { group, device_id } => {
                let (group, device_id) = (unhex(&group)?, id(&device_id)?);
                self.device.decline_join_request(&group, device_id)?;
                self.join_told.remove(&(group, device_id));
                Ok(Value::Null)
            }
            Request::RequestIdentityKey => {
                if self.device.identity_key()?.is_some() {
                    return Err(Failure::new("refused", "this device holds the identity key already"));
                }
                self.asking_identity = true;
                self.declined_told = false;
                self.identity_asked = None;
                self.identity_asks = 0;
                self.ask_identity_key().await;
                Ok(Value::Null)
            }
            Request::SendIdentityKey { device_id } => {
                let device_id = unhex(&device_id)?;
                let request = self
                    .identity_requests
                    .iter()
                    .find(|r| r.device_id[..] == device_id[..])
                    .ok_or_else(|| Failure::new("refused", "that computer hasn't asked for the identity key"))?
                    .clone();
                self.device.send_identity_key(connection, &request).await?;
                self.identity_requests.retain(|r| r.device_id != request.device_id);
                Ok(Value::Null)
            }
            Request::DeclineIdentityKey { device_id } => {
                let device_id = unhex(&device_id)?;
                let request = self
                    .identity_requests
                    .iter()
                    .find(|r| r.device_id[..] == device_id[..])
                    .ok_or_else(|| Failure::new("refused", "that computer hasn't asked for the identity key"))?
                    .clone();
                self.device.decline_identity_key(connection, &request).await?;
                self.identity_requests.retain(|r| r.device_id != request.device_id);
                self.nos.hear(request.device_id, request.public_key.as_slice());
                Ok(Value::Null)
            }
            Request::CreateRecoveryKey => {
                if self.device.box_write_access()?.is_some() {
                    return Err(Failure::new("refused", "this user already has a recovery key"));
                }
                if self.device.identity_key()?.is_none() {
                    return Err(Failure::new("refused", "only a device that holds the identity key can make it"));
                }
                // shortcut: the key isn't zeroed once it has been handed out.
                let key = new_recovery_key();
                self.device.create_box(connection, &recovery_access(&key)?).await?;
                self.device.back_up(connection).await?;
                Ok(hex(&key).into())
            }
            Request::ChangeRecoveryKey => {
                if self.device.box_read_access()?.is_none() || self.device.identity_key()?.is_none() {
                    return Err(Failure::new(
                        "refused",
                        "only a device that holds the identity key and reads the backup can change its key",
                    ));
                }
                let key = new_recovery_key();
                let changed = self.device.change_recovery_key(connection, &recovery_access(&key)?).await?;
                self.backup_closed = false;
                // If writing this device's own entries to the new box failed on the way, the next tick tries again.
                self.dirty = true;
                Ok(json!({ "key": hex(&key), "oldBackupDeleted": changed.old_box_deleted }))
            }
            Request::UseRecoveryKey { key } => {
                let bad_key = || Failure::new("recoveryKey", "the recovery key is 64 hexadecimal digits");
                let key: [u8; 32] = unhex(&key).map_err(|_| bad_key())?.try_into().map_err(|_| bad_key())?;
                let access = recovery_access(&key)?;
                // Only the backup that exists answers, and it has to be the user's own.
                match read_box(connection, &access).await {
                    Err(Error::Server(Status::BadSignature)) => {
                        return Err(Failure::new("recoveryKey", "no backup answers to this recovery key"));
                    }
                    other => other?,
                };
                let personal = self.device.box_read_access()?.is_some();
                self.device.join_box(connection, &access, personal).await?;
                self.backup_closed = false;
                self.dirty = true;
                Ok(Value::Null)
            }
            Request::SetToken(_)
            | Request::Lookup(_)
            | Request::Groups
            | Request::History { .. }
            | Request::TrustNewIdentity { .. }
            | Request::Devices
            | Request::RevokeDevice { .. } => unreachable!("answered above"),
        }
    }

    fn groups(&self) -> Result<Value, Failure> {
        let own = self.device.self_group()?;
        let mut groups = Vec::new();
        for group in self.device.groups()? {
            if own.as_deref() == Some(&group) {
                continue;
            }
            let active = self.device.is_active(&group)?;
            let members: Vec<Value> = if active {
                self.device
                    .members(&group)?
                    .iter()
                    .map(|m| json!({ "userId": hex(&m.user_id), "deviceId": hex(&m.device_id) }))
                    .collect()
            } else {
                Vec::new()
            };
            groups.push(json!({ "id": hex(&group), "active": active, "members": members }));
        }
        Ok(groups.into())
    }
}

fn content(message: Outgoing) -> Result<Content, Failure> {
    let body = match message.text {
        Some(text) => Body::Single {
            content_type: message.content_type.unwrap_or_else(|| "text/plain;charset=utf-8".into()),
            content: text.into_bytes(),
        },
        None => Body::Null,
    };
    let disposition = message.disposition.unwrap_or(content::disposition::RENDER);
    let mut content = Content::new(Part { disposition, language: String::new(), body });
    let named = |id: Option<String>| -> Result<Option<MessageId>, Failure> {
        id.map(|id| unhex(&id)?.try_into().map_err(|_| Failure::new("refused", "a message ID is 32 bytes"))).transpose()
    };
    content.in_reply_to = named(message.in_reply_to)?;
    content.replaces = named(message.replaces)?;
    Ok(content)
}

fn event(group: &[u8], received: &Received) -> Value {
    if received.event == Event::Left {
        return json!({ "sender": hex(&received.sender), "kind": "left" });
    }
    let mut message = message(received.sender, group, &received.content);
    if received.event == Event::Ephemeral {
        message["kind"] = "ephemeral".into();
    }
    message
}

/// A message as the webview gets it. An edit or a delete (`replaces`) counts only if its `sender` is the one of
/// the message it names: that's for the application to check, which keeps the list.
fn message(sender: [u8; 16], group: &[u8], bytes: &[u8]) -> Value {
    let mut message = json!({ "sender": hex(&sender), "kind": "message" });
    let Ok((message_id, content)) = content::read(bytes, sender, group) else {
        // Not the format, or it claims to be from someone else.
        message["kind"] = "invalid".into();
        return message;
    };
    message["id"] = hex(&message_id).into();
    message["disposition"] = content.part.disposition.into();
    message["inReplyTo"] = content.in_reply_to.map(|id| hex(&id)).into();
    message["replaces"] = content.replaces.map(|id| hex(&id)).into();
    match content.part.body {
        Body::Null => message["text"] = Value::Null,
        Body::Single { content_type, content } => {
            message["contentType"] = content_type.into();
            match String::from_utf8(content) {
                Ok(text) => message["text"] = text.into(),
                Err(_) => message["kind"] = "unsupported".into(),
            }
        }
        // shortcut: attachments and messages of several parts reach the webview as `unsupported`.
        Body::External(_) | Body::Multi { .. } => message["kind"] = "unsupported".into(),
    }
    message
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, Failure> {
    let digit = |c: u8| (c as char).to_digit(16);
    let bytes = text.as_bytes();
    bytes
        .chunks(2)
        .map(|pair| match pair {
            &[a, b] => Some((digit(a)? * 16 + digit(b)?) as u8),
            _ => None,
        })
        .collect::<Option<_>>()
        .ok_or_else(|| Failure::new("refused", "not hexadecimal"))
}

fn id(text: &str) -> Result<[u8; 16], Failure> {
    unhex(text)?.try_into().map_err(|_| Failure::new("refused", "a user ID is 16 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_no_takes_away_one_request_that_was_on_its_way_and_playing_it_back_takes_none() {
        let (tablet, minute) = ([1; 16], Duration::from_secs(60));
        let mut nos = Nos::default();
        assert!(!nos.swallows(&tablet, minute), "no no was said");
        assert!(nos.hear(tablet, b"first"));
        assert!(nos.swallows(&tablet, minute));
        // The request after the one on its way is the user changing their mind.
        assert!(!nos.swallows(&tablet, minute));
        // The same no again, by someone who kept it: nothing happens, and no request is lost.
        assert!(!nos.hear(tablet, b"first"));
        assert!(!nos.swallows(&tablet, minute));
        // A no to another request of the same computer is a new one.
        assert!(nos.hear(tablet, b"second"));
        assert!(nos.swallows(&tablet, minute));
        // A request that comes long after isn't the one that was on its way.
        assert!(nos.hear(tablet, b"third"));
        assert!(!nos.swallows(&tablet, Duration::ZERO));
    }

    #[test]
    fn asking_for_the_identity_key_slows_down_to_a_limit() {
        let every = Duration::from_secs(300);
        let waits: Vec<u64> = (0..9).map(|asks| identity_wait(every, asks).as_secs() / 60).collect();
        // Five minutes, five, ten, twenty... up to six hours, and no more.
        assert_eq!(waits, [5, 5, 10, 20, 40, 80, 160, 320, 360]);
        assert_eq!(identity_wait(every, u32::MAX), every * IDENTITY_WAIT_MAX);
    }
}
