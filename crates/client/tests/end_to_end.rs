//! The first milestone (architecture §21) and the encrypted database: devices
//! talk through the delivery service on a real Postgres, the server stores
//! nothing readable, and a device survives a restart or a crash.

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use sigilo_client::{Connection, Device, Error, Received, Stored};
use sigilo_proto::frames::{ClientFrame, Fetch, Hello, Items, RequestType, Response, Status};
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
        let dir = tempfile::tempdir().unwrap();
        let (path, key, user_id) = (dir.path().join("device.db"), rand::random(), [n; 16]);
        let device = Device::create(&path, &key, &SigningKey::from_bytes(&rand::random()), user_id).unwrap();
        (Self { path, key, user_id, _dir: dir }, device)
    }

    /// The same device after a restart: everything comes from the file.
    fn reopen(&self) -> Device {
        Device::open(&self.path, &self.key).unwrap()
    }
}

fn from(sender: [u8; 16], content: &[u8]) -> Received {
    Received { sender, content: content.to_vec() }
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
