//! The first milestone (architecture §21) and the encrypted database: devices
//! talk through the delivery service on a real Postgres, the server stores
//! nothing readable, and a device survives a restart or a crash.

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use sigilo_client::{
    content::{self, Content, Part},
    Connection, Device, Error, Received, Stored,
};
use sigilo_proto::frames::{ClientFrame, Fetch, Hello, Items, RequestType, Response, Status};
use sigilo_proto::mls::Revocation;
use sqlx::PgPool;
use tls_codec::{Deserialize, Serialize, VLBytes};
use tokio_tungstenite::tungstenite::Message;

/// The tests share one database, and the server creates its tables when it starts.
static STARTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn server() -> (String, PgPool) {
    let _starting = STARTING.lock().await;
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL");
    let pool = PgPool::connect(&database).await.unwrap();
    let app = sigilo_server::app(pool.clone()).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v0/ws", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, pool)
}

/// A server whose queues are empty, that hangs up on the second request: a connection that drops mid-way.
async fn dropping_server() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v0/ws", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let hello = Hello { version: 0, nonce: [0; 32], max_frame_size: 1 << 24 };
            socket.send(Message::Binary(hello.tls_serialize_detached().unwrap().into())).await.unwrap();
            let Some(Ok(Message::Binary(frame))) = socket.next().await else { continue };
            let request = ClientFrame::tls_deserialize_exact(&frame).unwrap();
            let empty = Items { items: Vec::new() }.tls_serialize_detached().unwrap();
            let response = Response { request_id: request.request_id, status: Status::Ok, body: VLBytes::new(empty) };
            socket.send(Message::Binary(response.tls_serialize_detached().unwrap().into())).await.unwrap();
            let _ = socket.next().await;
        }
    });
    url
}

struct Phone {
    path: PathBuf,
    key: [u8; 32],
    user_id: [u8; 16],
    _dir: tempfile::TempDir,
}

impl Phone {
    fn new(n: u8) -> (Self, Device) {
        Self::of(n, &SigningKey::from_bytes(&rand::random()))
    }

    /// A device of the user `n`, whose identity key is `identity`.
    fn of(n: u8, identity: &SigningKey) -> (Self, Device) {
        let dir = tempfile::tempdir().unwrap();
        let (path, key, user_id) = (dir.path().join("device.db"), rand::random(), [n; 16]);
        let device = Device::create(&path, &key, identity, user_id).unwrap();
        (Self { path, key, user_id, _dir: dir }, device)
    }

    /// The same device after a restart: everything comes from the file.
    fn reopen(&self) -> Device {
        Device::open(&self.path, &self.key).unwrap()
    }
}

fn from(sender: [u8; 16], content: &[u8]) -> Received {
    Received { sender, device_id: [0; 16], content: content.to_vec(), event: sigilo_client::Event::Message }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn three_devices_talk_and_the_server_learns_nothing() {
    let (url, pool) = server().await;
    let (mut ac, mut bc, mut cc) = (
        Connection::connect(&url).await.unwrap(),
        Connection::connect(&url).await.unwrap(),
        Connection::connect(&url).await.unwrap(),
    );
    let ((pa, mut alice), (pb, mut bob), (pc, mut carol)) = (Phone::new(1), Phone::new(2), Phone::new(3));
    let (a, b, c) = (pa.user_id, pb.user_id, pc.user_id);

    let bob_mailbox = bob.create_mailbox(&mut bc).await.unwrap();
    let group = alice.create_group(&mut ac).await.unwrap();
    alice.add(&mut ac, &group, &bob.key_package(bob_mailbox).unwrap()).await.unwrap();
    let bobs = bob.join(&mut bc, bob_mailbox).await.unwrap().pop().expect("a Welcome for Bob");

    alice.send(&mut ac, &group, b"hola bob").await.unwrap();
    assert_eq!(bob.receive(&mut bc, &bobs).await.unwrap(), [from(a, b"hola bob")]);
    bob.send(&mut bc, &bobs, b"hola alice").await.unwrap();
    assert_eq!(alice.receive(&mut ac, &group).await.unwrap(), [from(b, b"hola alice")]);

    // A third device joins: Bob applies the commit from the queue.
    let carol_mailbox = carol.create_mailbox(&mut cc).await.unwrap();
    alice.add(&mut ac, &group, &carol.key_package(carol_mailbox).unwrap()).await.unwrap();
    let carols = carol.join(&mut cc, carol_mailbox).await.unwrap().pop().expect("a Welcome for Carol");
    assert_eq!(bob.receive(&mut bc, &bobs).await.unwrap(), []);
    carol.send(&mut cc, &carols, b"llegue").await.unwrap();
    assert_eq!(bob.receive(&mut bc, &bobs).await.unwrap(), [from(c, b"llegue")]);
    assert_eq!(alice.receive(&mut ac, &group).await.unwrap(), [from(c, b"llegue")]);

    // What the database holds: padded blobs, none of them readable.
    let envelopes: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT envelope FROM queue_items UNION ALL SELECT envelope FROM mailbox_items")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(envelopes.len() >= 7);
    for envelope in &envelopes {
        assert!(envelope.len().is_power_of_two(), "{}", envelope.len());
        for secret in [&b"hola bob"[..], b"hola alice", b"llegue", &a, &b, &c] {
            assert!(!envelope.windows(secret.len()).any(|w| w == secret));
        }
    }

    // Without the queue's key, a queue that exists and one that doesn't answer the same.
    let queues: Vec<Vec<u8>> = sqlx::query_scalar("SELECT queue_id FROM queues").fetch_all(&pool).await.unwrap();
    let wrong = SigningKey::from_bytes(&rand::random());
    for id in [queues[0].clone().try_into().unwrap(), rand::random::<[u8; 16]>()] {
        let request = Fetch { id, after_seq: 0, max: 10 };
        let answer = ac.request(RequestType::Fetch, &request, Some(&wrong)).await;
        assert!(matches!(answer, Err(Error::Server(Status::BadSignature))), "{answer:?}");
    }
}

fn sent(sender: [u8; 16], content: &[u8]) -> Stored {
    Stored { sender, content: content.to_vec(), sent: true }
}

/// Everything in the file's bytes, wherever SQLite put it (database, journal).
fn disk_bytes(path: &Path) -> Vec<u8> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(path.parent().unwrap()).unwrap() {
        all.extend(std::fs::read(entry.unwrap().path()).unwrap());
    }
    all
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_restarted_device_keeps_talking_and_the_file_says_nothing() {
    let (url, _pool) = server().await;
    let (mut ac, mut bc) = (Connection::connect(&url).await.unwrap(), Connection::connect(&url).await.unwrap());
    let ((pa, mut alice), (pb, mut bob)) = (Phone::new(1), Phone::new(2));
    let bob_mailbox = bob.create_mailbox(&mut bc).await.unwrap();
    let group = alice.create_group(&mut ac).await.unwrap();
    alice.add(&mut ac, &group, &bob.key_package(bob_mailbox).unwrap()).await.unwrap();
    let bobs = bob.join(&mut bc, bob_mailbox).await.unwrap().pop().unwrap();
    alice.send(&mut ac, &group, b"antes del reinicio").await.unwrap();
    assert_eq!(bob.receive(&mut bc, &bobs).await.unwrap(), [from(pa.user_id, b"antes del reinicio")]);

    // Both phones restart: all they know comes back from the encrypted files.
    drop((alice, bob));
    let (mut alice, mut bob) = (pa.reopen(), pb.reopen());
    assert_eq!(alice.groups().unwrap(), std::slice::from_ref(&group));
    bob.send(&mut bc, &bobs, b"despues del reinicio").await.unwrap();
    assert_eq!(alice.receive(&mut ac, &group).await.unwrap(), [from(pb.user_id, b"despues del reinicio")]);
    alice.send(&mut ac, &group, b"y otra mas").await.unwrap();
    assert_eq!(bob.receive(&mut bc, &bobs).await.unwrap(), [from(pa.user_id, b"y otra mas")]);
    assert_eq!(
        bob.history(&bobs).unwrap(),
        [
            sent(pa.user_id, b"antes del reinicio"),
            sent(pb.user_id, b"despues del reinicio"),
            sent(pa.user_id, b"y otra mas")
        ]
    );

    // A wrong key opens nothing, and the file has no plaintext.
    assert!(matches!(Device::open(&pa.path, &rand::random()), Err(Error::Refused(_))));
    drop((alice, bob));
    for (phone, secrets) in [(&pa, &b"antes del reinicio"[..]), (&pb, b"despues del reinicio")] {
        let bytes = disk_bytes(&phone.path);
        for secret in [secrets, b"SQLite format 3", &phone.user_id[..]] {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret));
        }
    }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_commit_that_didnt_reach_the_server_is_finished_later() {
    let (url, _pool) = server().await;
    let (mut ac, mut bc) = (Connection::connect(&url).await.unwrap(), Connection::connect(&url).await.unwrap());
    let ((pa, mut alice), (_pb, mut bob)) = (Phone::new(1), Phone::new(2));
    let bob_mailbox = bob.create_mailbox(&mut bc).await.unwrap();
    let group = alice.create_group(&mut ac).await.unwrap();
    let key_package = bob.key_package(bob_mailbox).unwrap();

    // The connection drops after Alice has staged the commit (the first request, the read, is answered), so it is never published.
    let mut dropped = Connection::connect(&dropping_server().await).await.unwrap();
    assert!(alice.add(&mut dropped, &group, &key_package).await.is_err());
    assert!(bob.join(&mut bc, bob_mailbox).await.unwrap().is_empty());

    // Alice's phone restarts. Whatever she does next with the group finishes the job.
    drop(alice);
    let mut alice = pa.reopen();
    alice.receive(&mut ac, &group).await.unwrap();
    let bobs = bob.join(&mut bc, bob_mailbox).await.unwrap().pop().expect("the Welcome got delivered");
    alice.send(&mut ac, &group, b"hola").await.unwrap();
    assert_eq!(bob.receive(&mut bc, &bobs).await.unwrap(), [from(pa.user_id, b"hola")]);
}

/// `member` joins `group`, added by `by`.
async fn join(
    (by, by_connection): (&mut Device, &mut Connection),
    group: &[u8],
    (member, member_connection): (&mut Device, &mut Connection),
) -> Vec<u8> {
    let mailbox = member.create_mailbox(member_connection).await.unwrap();
    by.add(by_connection, group, &member.key_package(mailbox).unwrap()).await.unwrap();
    member.join(member_connection, mailbox).await.unwrap().pop().expect("a Welcome")
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_removed_member_is_out_and_the_queue_key_changes() {
    let (url, pool) = server().await;
    let (mut ac, mut bc, mut cc) = (
        Connection::connect(&url).await.unwrap(),
        Connection::connect(&url).await.unwrap(),
        Connection::connect(&url).await.unwrap(),
    );
    let ((pa, mut alice), (pb, mut bob), (pc, mut carol)) = (Phone::new(1), Phone::new(2), Phone::new(3));
    let group = alice.create_group(&mut ac).await.unwrap();
    let bobs = join((&mut alice, &mut ac), &group, (&mut bob, &mut bc)).await;
    bob.receive(&mut bc, &bobs).await.unwrap();
    let carols = join((&mut alice, &mut ac), &group, (&mut carol, &mut cc)).await;
    bob.receive(&mut bc, &bobs).await.unwrap();
    carol.send(&mut cc, &carols, b"hola, soy carol").await.unwrap();

    // Bob isn't an admin: the group's rules stop him before he sends anything.
    assert!(matches!(bob.remove(&mut bc, &bobs, pa.user_id, None).await, Err(Error::Refused(_))));

    let queue = alice.queue_id(&group).unwrap().to_vec();
    let key = || sqlx::query_scalar::<_, Vec<u8>>("SELECT auth_key FROM queues WHERE queue_id = $1").bind(&queue);
    let before = key().fetch_one(&pool).await.unwrap();
    alice.remove(&mut ac, &group, pc.user_id, None).await.unwrap();
    // Everyone who stays follows: the commit applies and the queue's key is the new one.
    bob.receive(&mut bc, &bobs).await.unwrap();
    let after = key().fetch_one(&pool).await.unwrap();
    assert_ne!(before, after);

    // Carol finds out, and from then on can neither send nor read.
    assert!(matches!(carol.receive(&mut cc, &carols).await, Err(Error::Removed)));
    assert!(matches!(carol.send(&mut cc, &carols, b"sigo aca").await, Err(Error::Removed)));
    assert_eq!(carol.history(&carols).unwrap(), [sent(pc.user_id, b"hola, soy carol")]);

    // The old key stops passing requests when the grace period ends, and the group goes on with the new one.
    sqlx::query("UPDATE queues SET prev_valid_until = 0 WHERE queue_id = $1")
        .bind(&queue)
        .execute(&pool)
        .await
        .unwrap();
    alice.send(&mut ac, &group, b"ya no esta carol").await.unwrap();
    assert_eq!(bob.receive(&mut bc, &bobs).await.unwrap(), [from(pa.user_id, b"ya no esta carol")]);
    bob.send(&mut bc, &bobs, b"cierto").await.unwrap();
    assert_eq!(alice.receive(&mut ac, &group).await.unwrap(), [from(pb.user_id, b"cierto")]);
}

/// Alice takes Carol out and then Dave, saying something after each, while Bob is off. Returns the queue's key
/// before, between and after the two removals.
async fn two_leave_while_bob_is_off(
    url: &str,
    pool: &PgPool,
) -> ((Phone, Connection, Device, Vec<u8>), (Phone, Connection, Device, Vec<u8>), Vec<u8>, [Vec<u8>; 3]) {
    let (mut ac, mut bc, mut cc, mut dc) = (
        Connection::connect(url).await.unwrap(),
        Connection::connect(url).await.unwrap(),
        Connection::connect(url).await.unwrap(),
        Connection::connect(url).await.unwrap(),
    );
    let ((pa, mut alice), (pb, mut bob)) = (Phone::new(1), Phone::new(2));
    let ((pc, mut carol), (pd, mut dave)) = (Phone::new(3), Phone::new(4));
    let group = alice.create_group(&mut ac).await.unwrap();
    let bobs = join((&mut alice, &mut ac), &group, (&mut bob, &mut bc)).await;
    join((&mut alice, &mut ac), &group, (&mut carol, &mut cc)).await;
    join((&mut alice, &mut ac), &group, (&mut dave, &mut dc)).await;
    bob.receive(&mut bc, &bobs).await.unwrap();

    let queue = alice.queue_id(&group).unwrap().to_vec();
    let key = || sqlx::query_scalar::<_, Vec<u8>>("SELECT auth_key FROM queues WHERE queue_id = $1").bind(&queue);
    let first = key().fetch_one(pool).await.unwrap();
    alice.remove(&mut ac, &group, pc.user_id, None).await.unwrap();
    let second = key().fetch_one(pool).await.unwrap();
    alice.send(&mut ac, &group, b"sin carol").await.unwrap();
    alice.remove(&mut ac, &group, pd.user_id, None).await.unwrap();
    let third = key().fetch_one(pool).await.unwrap();
    alice.send(&mut ac, &group, b"sin dave").await.unwrap();
    assert!(first != second && second != third);
    ((pa, ac, alice, group), (pb, bc, bob, bobs), queue, [first, second, third])
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_device_that_was_off_catches_up_through_the_keys_it_missed() {
    let (url, pool) = server().await;
    let ((_pa, mut ac, mut alice, group), (_pb, mut bc, mut bob, bobs), queue, _) =
        two_leave_while_bob_is_off(&url, &pool).await;
    sqlx::query("UPDATE queues SET prev_valid_until = 0 WHERE queue_id = $1")
        .bind(&queue)
        .execute(&pool)
        .await
        .unwrap();

    let read = bob.receive(&mut bc, &bobs).await.unwrap();
    assert_eq!(read, [from([1; 16], b"sin carol"), from([1; 16], b"sin dave")]);
    bob.send(&mut bc, &bobs, b"volvi").await.unwrap();
    assert_eq!(alice.receive(&mut ac, &group).await.unwrap(), [from([2; 16], b"volvi")]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_rotation_nobody_registered_is_registered_by_whoever_reads_it_behind() {
    let (url, pool) = server().await;
    let ((_pa, mut ac, mut alice, group), (_pb, mut bc, mut bob, bobs), queue, [first, second, third]) =
        two_leave_while_bob_is_off(&url, &pool).await;
    // As if the second rotation had never reached the server, and the first one only after both removals: the
    // first key reads past both commits in one go.
    sqlx::query("UPDATE queues SET auth_key = $2, prev_auth_key = $3 WHERE queue_id = $1")
        .bind(&queue)
        .bind(&second)
        .bind(&first)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE old_queue_keys SET upto_seq = 1000 WHERE queue_id = $1 AND auth_key = $2")
        .bind(&queue)
        .bind(&first)
        .execute(&pool)
        .await
        .unwrap();

    bob.receive(&mut bc, &bobs).await.unwrap();
    let registered: Vec<u8> = sqlx::query_scalar("SELECT auth_key FROM queues WHERE queue_id = $1")
        .bind(&queue)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(registered, third);
    bob.send(&mut bc, &bobs, b"volvi").await.unwrap();
    assert_eq!(alice.receive(&mut ac, &group).await.unwrap(), [from([2; 16], b"volvi")]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_revoked_device_can_be_removed_by_any_member_with_the_revocation() {
    let (url, _pool) = server().await;
    let (mut ac, mut bc, mut c1c, mut c2c) = (
        Connection::connect(&url).await.unwrap(),
        Connection::connect(&url).await.unwrap(),
        Connection::connect(&url).await.unwrap(),
        Connection::connect(&url).await.unwrap(),
    );
    let carol_identity = SigningKey::from_bytes(&rand::random());
    let ((_pa, mut alice), (_pb, mut bob)) = (Phone::new(1), Phone::new(2));
    let ((pc, mut carol1), (_pc2, mut carol2)) = (Phone::of(3, &carol_identity), Phone::of(3, &carol_identity));
    let group = alice.create_group(&mut ac).await.unwrap();
    let bobs = join((&mut alice, &mut ac), &group, (&mut bob, &mut bc)).await;
    let carols1 = join((&mut alice, &mut ac), &group, (&mut carol1, &mut c1c)).await;
    let carols2 = join((&mut carol1, &mut c1c), &carols1, (&mut carol2, &mut c2c)).await;
    for (device, connection, group) in [(&mut alice, &mut ac, &group), (&mut bob, &mut bc, &bobs)] {
        device.receive(connection, group).await.unwrap();
    }
    carol1.receive(&mut c1c, &carols1).await.unwrap();

    // Without a proof, a member who isn't an admin can't remove anybody. A proof signed by someone
    // else's key doesn't count either.
    let device = carol2.device_id();
    assert!(matches!(bob.remove(&mut bc, &bobs, pc.user_id, Some(device)).await, Err(Error::Refused(_))));
    let forged = Revocation::sign(&SigningKey::from_bytes(&rand::random()), pc.user_id, device, 1);
    assert!(matches!(bob.remove_revoked(&mut bc, &bobs, &forged).await, Err(Error::Refused(_))));

    // With Carol's own revocation, Bob can. Everyone applies it, and the revoked device is out.
    let revocation = Revocation::sign(&carol_identity, pc.user_id, device, 1);
    bob.remove_revoked(&mut bc, &bobs, &revocation).await.unwrap();
    alice.receive(&mut ac, &group).await.unwrap();
    carol1.receive(&mut c1c, &carols1).await.unwrap();
    assert!(matches!(carol2.receive(&mut c2c, &carols2).await, Err(Error::Removed)));
    carol1.send(&mut c1c, &carols1, b"sigo yo").await.unwrap();
    assert_eq!(bob.receive(&mut bc, &bobs).await.unwrap(), [from(pc.user_id, b"sigo yo")]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_device_away_for_longer_than_the_queue_keeps_comes_back_with_an_external_commit() {
    let (url, pool) = server().await;
    let (mut ac, mut bc) = (Connection::connect(&url).await.unwrap(), Connection::connect(&url).await.unwrap());
    let ((pa, mut alice), (pb, mut bob)) = (Phone::new(1), Phone::new(2));
    let group = alice.create_group(&mut ac).await.unwrap();
    let bobs = join((&mut alice, &mut ac), &group, (&mut bob, &mut bc)).await;
    bob.receive(&mut bc, &bobs).await.unwrap();

    // Bob's phone is off while Alice writes, and the queue forgets what she wrote.
    alice.send(&mut ac, &group, b"mientras dormias").await.unwrap();
    alice.receive(&mut ac, &group).await.unwrap();
    let queue = alice.queue_id(&group).unwrap().to_vec();
    sqlx::query("UPDATE queue_items SET expires_at = 0 WHERE queue_id = $1").bind(&queue).execute(&pool).await.unwrap();

    // Bob comes back by himself: the server says his cursor is too old and he rejoins with the
    // GroupInfo in the slot. What was said meanwhile is lost; what comes after isn't.
    assert_eq!(bob.receive(&mut bc, &bobs).await.unwrap(), []);
    bob.send(&mut bc, &bobs, b"volvi").await.unwrap();
    assert_eq!(alice.receive(&mut ac, &group).await.unwrap(), [from(pb.user_id, b"volvi")]);
    alice.send(&mut ac, &group, b"bienvenido").await.unwrap();
    assert_eq!(bob.receive(&mut bc, &bobs).await.unwrap(), [from(pa.user_id, b"bienvenido")]);
    assert_eq!(bob.history(&bobs).unwrap(), [sent(pb.user_id, b"volvi"), sent(pa.user_id, b"bienvenido")]);

    // Restarting Bob's phone doesn't undo it.
    drop(bob);
    let mut bob = pb.reopen();
    bob.send(&mut bc, &bobs, b"sigo aca").await.unwrap();
    assert_eq!(alice.receive(&mut ac, &group).await.unwrap(), [from(pb.user_id, b"sigo aca")]);
}

async fn slot(pool: &PgPool, queue: &[u8]) -> Option<Vec<u8>> {
    sqlx::query_scalar("SELECT envelope FROM group_infos WHERE queue_id = $1")
        .bind(queue)
        .fetch_optional(pool)
        .await
        .unwrap()
}

/// Bob was away for longer than the queue keeps and has come back with an external commit, and the GroupInfo he
/// put in the slot is there. Alice, who looks at the slot after `wait` seconds, hasn't read the commit. Returns what the
/// slot held before he came back.
async fn bob_came_back(wait: u64) -> (PgPool, Vec<u8>, (Phone, Device), Connection, Vec<u8>, Vec<u8>) {
    let (url, pool) = server().await;
    let (mut ac, mut bc) = (Connection::connect(&url).await.unwrap(), Connection::connect(&url).await.unwrap());
    let ((pa, mut alice), (_pb, mut bob)) = (Phone::new(1), Phone::new(2));
    alice.set_group_info_wait(wait);
    let group = alice.create_group(&mut ac).await.unwrap();
    let bobs = join((&mut alice, &mut ac), &group, (&mut bob, &mut bc)).await;
    bob.receive(&mut bc, &bobs).await.unwrap();
    alice.send(&mut ac, &group, b"mientras dormias").await.unwrap();
    alice.receive(&mut ac, &group).await.unwrap();
    let queue = alice.queue_id(&group).unwrap().to_vec();
    sqlx::query("UPDATE queue_items SET expires_at = 0 WHERE queue_id = $1").bind(&queue).execute(&pool).await.unwrap();
    let before = slot(&pool, &queue).await.expect("Alice put one there when Bob joined");
    bob.receive(&mut bc, &bobs).await.unwrap();
    assert_ne!(slot(&pool, &queue).await.unwrap(), before, "Bob put the GroupInfo of his epoch there");
    (pool, queue, (pa, alice), ac, group, before)
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_member_that_reads_an_external_commit_leaves_the_slot_alone_when_the_device_that_joined_filled_it() {
    let (pool, queue, (_phone, mut alice), mut ac, group, _) = bob_came_back(0).await;
    let bobs = slot(&pool, &queue).await.unwrap();
    alice.receive(&mut ac, &group).await.unwrap();
    assert_eq!(slot(&pool, &queue).await.unwrap(), bobs, "Alice found it as new as hers and didn't write it again");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_member_that_reads_an_external_commit_fills_the_slot_when_the_device_that_joined_didnt() {
    // What the device that joined may have left in the slot: the GroupInfo of the epoch before, junk, or nothing.
    for left in ["the epoch before", "junk", "nothing"] {
        let (pool, queue, (_phone, mut alice), mut ac, group, before) = bob_came_back(0).await;
        let put = match left {
            "the epoch before" => Some(before.clone()),
            "junk" => Some(b"junk".to_vec()),
            _ => None,
        };
        match &put {
            Some(envelope) => {
                sqlx::query("UPDATE group_infos SET envelope = $2 WHERE queue_id = $1").bind(&queue).bind(envelope)
            }
            None => sqlx::query("DELETE FROM group_infos WHERE queue_id = $1").bind(&queue),
        }
        .execute(&pool)
        .await
        .unwrap();

        alice.receive(&mut ac, &group).await.unwrap();
        let now =
            slot(&pool, &queue).await.unwrap_or_else(|| panic!("with {left} in the slot, Alice put nothing there"));
        assert_ne!(Some(&now), put.as_ref(), "with {left} in the slot, Alice left it");
    }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_member_that_was_not_picked_leaves_an_old_slot_alone() {
    // In a group of more than five members each one decides by chance; with none picked, this one doesn't look.
    let (pool, queue, (_phone, mut alice), mut ac, group, before) = bob_came_back(0).await;
    alice.set_group_info_backups(0);
    sqlx::query("UPDATE group_infos SET envelope = $2 WHERE queue_id = $1")
        .bind(&queue)
        .bind(&before)
        .execute(&pool)
        .await
        .unwrap();
    alice.receive(&mut ac, &group).await.unwrap();
    assert_eq!(slot(&pool, &queue).await.unwrap(), before, "Alice wasn't picked and the slot is still the old one");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_member_that_reads_an_external_commit_waits_before_it_looks_at_the_slot() {
    let (pool, queue, (_phone, mut alice), mut ac, group, before) = bob_came_back(3600).await;
    sqlx::query("UPDATE group_infos SET envelope = $2 WHERE queue_id = $1")
        .bind(&queue)
        .bind(&before)
        .execute(&pool)
        .await
        .unwrap();
    alice.receive(&mut ac, &group).await.unwrap();
    assert_eq!(
        slot(&pool, &queue).await.unwrap(),
        before,
        "Alice's wait isn't over: the device that joined may still be uploading"
    );
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_reply_names_the_message_by_the_id_both_sides_compute() {
    let (url, _pool) = server().await;
    let (mut ac, mut bc) = (Connection::connect(&url).await.unwrap(), Connection::connect(&url).await.unwrap());
    let ((pa, mut alice), (pb, mut bob)) = (Phone::new(1), Phone::new(2));
    let group = alice.create_group(&mut ac).await.unwrap();
    let bobs = join((&mut alice, &mut ac), &group, (&mut bob, &mut bc)).await;

    let hello = Content::new(Part::text("hola"));
    let (sent, _) = alice.send_content(&mut ac, &group, &hello).await.unwrap();
    let received = bob.receive(&mut bc, &bobs).await.unwrap();
    let (id, read) = content::read(&received[0].content, received[0].sender, &bobs).unwrap();
    assert_eq!((id, &read), (sent, &hello));

    let mut reply = Content::new(Part::text("buenas"));
    reply.in_reply_to = Some(id);
    let (answered, _) = bob.send_content(&mut bc, &bobs, &reply).await.unwrap();
    let received = alice.receive(&mut ac, &group).await.unwrap();
    let (id, read) = content::read(&received[0].content, received[0].sender, &group).unwrap();
    assert_eq!((id, read.in_reply_to), (answered, Some(sent)));
    assert_eq!(received[0].sender, pb.user_id);

    // The history has what it takes to name an old message again.
    let history = alice.history(&group).unwrap();
    assert_eq!(history[0].sender, pa.user_id);
    assert_eq!(content::read(&history[0].content, history[0].sender, &group).unwrap().0, sent);
}

/// Whether the device doesn't know yet that its external commit won (read from its database).
fn unconfirmed(phone: &Phone) -> bool {
    let db = rusqlite::Connection::open(&phone.path).unwrap();
    db.pragma_update(None, "key", format!("x'{}'", phone.key.map(|b| format!("{b:02x}")).concat())).unwrap();
    db.query_row("SELECT unconfirmed FROM groups", [], |r| r.get::<_, bool>(0)).unwrap()
}

/// How many external commits the queue holds.
async fn external_commits(pool: &PgPool, queue: &[u8]) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM queue_items WHERE queue_id = $1 AND get_byte(envelope, 1) = 3")
        .bind(queue)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_device_whose_external_commit_lost_the_race_finds_out_and_comes_back() {
    let (url, pool) = server().await;
    let (mut ac, mut bc, mut cc) = (
        Connection::connect(&url).await.unwrap(),
        Connection::connect(&url).await.unwrap(),
        Connection::connect(&url).await.unwrap(),
    );
    let ((_pa, mut alice), (_pb, mut bob), (_pc, mut carol)) = (Phone::new(1), Phone::new(2), Phone::new(3));
    alice.set_group_info_wait(0);
    let group = alice.create_group(&mut ac).await.unwrap();
    let bobs = join((&mut alice, &mut ac), &group, (&mut bob, &mut bc)).await;
    bob.receive(&mut bc, &bobs).await.unwrap();
    let queue = alice.queue_id(&group).unwrap().to_vec();

    // Bob is away for longer than the queue keeps.
    alice.send(&mut ac, &group, b"mientras dormias").await.unwrap();
    alice.receive(&mut ac, &group).await.unwrap();
    sqlx::query("UPDATE queue_items SET expires_at = 0 WHERE queue_id = $1").bind(&queue).execute(&pool).await.unwrap();
    // Alice commits, and the slot has the GroupInfo of her epoch. Then it has again what Bob finds when he comes
    // back at the wrong moment: the epoch before, with her commit already in the queue.
    let before = slot(&pool, &queue).await.unwrap();
    join((&mut alice, &mut ac), &group, (&mut carol, &mut cc)).await;
    let hers = slot(&pool, &queue).await.unwrap();
    assert_ne!(hers, before);
    sqlx::query("UPDATE group_infos SET envelope = $1 WHERE queue_id = $2")
        .bind(&before)
        .bind(&queue)
        .execute(&pool)
        .await
        .unwrap();

    // Bob's external commit comes after Alice's, for the same epoch: it loses, and he puts his GroupInfo in the slot.
    bob.receive(&mut bc, &bobs).await.unwrap();
    let bobs_slot = slot(&pool, &queue).await.unwrap();
    assert_ne!(bobs_slot, before);
    assert_eq!(external_commits(&pool, &queue).await, 1);

    // Alice reads it, sees that it is stale and that the slot holds a GroupInfo of her epoch that began later than hers:
    // she puts hers back.
    alice.receive(&mut ac, &group).await.unwrap();
    assert_ne!(slot(&pool, &queue).await.unwrap(), bobs_slot);
    alice.send(&mut ac, &group, b"ya estoy en la nueva").await.unwrap();

    // What Alice says doesn't open for Bob, and the slot shows him why: he comes back with a second external commit.
    bob.receive(&mut bc, &bobs).await.unwrap();
    assert_eq!(external_commits(&pool, &queue).await, 2);
    alice.receive(&mut ac, &group).await.unwrap();
    alice.send(&mut ac, &group, b"bienvenido de nuevo").await.unwrap();
    let heard = bob.receive(&mut bc, &bobs).await.unwrap();
    assert!(heard.iter().any(|r| r.content == b"bienvenido de nuevo"), "{heard:?}");
    bob.send(&mut bc, &bobs, b"te escucho").await.unwrap();
    let heard = alice.receive(&mut ac, &group).await.unwrap();
    assert!(heard.iter().any(|r| r.content == b"te escucho"), "{heard:?}");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_device_whose_external_commit_won_goes_on_without_coming_back_again() {
    let (url, pool) = server().await;
    let (mut ac, mut bc) = (Connection::connect(&url).await.unwrap(), Connection::connect(&url).await.unwrap());
    let ((_pa, mut alice), (pb, mut bob)) = (Phone::new(1), Phone::new(2));
    alice.set_group_info_wait(0);
    let group = alice.create_group(&mut ac).await.unwrap();
    let bobs = join((&mut alice, &mut ac), &group, (&mut bob, &mut bc)).await;
    bob.receive(&mut bc, &bobs).await.unwrap();
    let queue = alice.queue_id(&group).unwrap().to_vec();
    alice.send(&mut ac, &group, b"mientras dormias").await.unwrap();
    alice.receive(&mut ac, &group).await.unwrap();
    sqlx::query("UPDATE queue_items SET expires_at = 0 WHERE queue_id = $1").bind(&queue).execute(&pool).await.unwrap();

    bob.receive(&mut bc, &bobs).await.unwrap();
    assert!(unconfirmed(&pb), "nobody has said anything in his epoch yet");
    alice.receive(&mut ac, &group).await.unwrap();
    // Something that doesn't open for Bob while he hasn't heard anyone, a message of the epoch before, doesn't make him
    // go back: the slot holds his own epoch's GroupInfo, begun where his commit is.
    alice.send(&mut ac, &group, b"hola de nuevo").await.unwrap();
    let heard = bob.receive(&mut bc, &bobs).await.unwrap();
    assert!(heard.iter().any(|r| r.content == b"hola de nuevo"), "{heard:?}");
    assert!(!unconfirmed(&pb), "what Alice sent opened in his epoch");
    assert_eq!(external_commits(&pool, &queue).await, 1);
}
