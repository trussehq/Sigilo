//! Subscribe (spec/05 §5.4): the delivery service pushes what is stored, from any instance of it.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use sigilo_client::{Connection, Device, Error, Pushed, Received};
use sigilo_proto::{
    crypto::sign_with_label,
    frames::{CreateQueue, Publish, Push, RequestType, RotateQueueKey, RotateQueueKeyTbs, Status, Subscribe},
};
use sqlx::PgPool;
use tls_codec::{Serialize, VLBytes};

/// The tests share one database, and the server creates its tables when it starts.
static STARTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One more instance of the delivery service on the shared database.
async fn server() -> String {
    let _starting = STARTING.lock().await;
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL");
    let app = sigilo_server::app(PgPool::connect(&database).await.unwrap()).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v0/ws", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

fn device(n: u8) -> (tempfile::TempDir, Device) {
    let dir = tempfile::tempdir().unwrap();
    let device =
        Device::create(&dir.path().join("d.db"), &rand::random(), &SigningKey::from_bytes(&rand::random()), [n; 16])
            .unwrap();
    (dir, device)
}

fn from(sender: [u8; 16], content: &[u8]) -> Received {
    Received { sender, device_id: [0; 16], content: content.to_vec(), event: sigilo_client::Event::Message }
}

async fn next(device: &mut Device, connection: &mut Connection) -> Result<(Vec<u8>, Vec<Received>), Error> {
    tokio::time::timeout(Duration::from_secs(10), device.next_event(connection)).await.expect("a push in time")
}

async fn pushed(connection: &mut Connection) -> Pushed {
    tokio::time::timeout(Duration::from_secs(10), connection.next_push()).await.expect("a push in time").unwrap()
}

async fn item(connection: &mut Connection) -> Push {
    match pushed(connection).await {
        Pushed::Item(push) => push,
        ended => panic!("{ended:?}"),
    }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn what_is_stored_is_pushed_to_whoever_subscribed_whichever_instance_stored_it() {
    let (first, second) = (server().await, server().await);
    let ((_a, mut alice), (_b, mut bob), (_c, mut carol)) = (device(1), device(2), device(3));
    // Alice talks to the second instance and Bob listens on the first: Postgres' NOTIFY is what links them.
    let (mut ac, mut bc, mut cc) = (
        Connection::connect(&second).await.unwrap(),
        Connection::connect(&first).await.unwrap(),
        Connection::connect(&first).await.unwrap(),
    );
    let (a, c) = ([1; 16], [3; 16]);
    let bob_mailbox = bob.create_mailbox(&mut bc).await.unwrap();
    let group = alice.create_group(&mut ac).await.unwrap();
    alice.add(&mut ac, &group, &bob.key_package(bob_mailbox).unwrap()).await.unwrap();
    let bobs = bob.join(&mut bc, bob_mailbox).await.unwrap().pop().unwrap();
    assert_eq!(bob.subscribe(&mut bc, &bobs).await.unwrap(), []);

    alice.send(&mut ac, &group, b"uno").await.unwrap();
    assert_eq!(next(&mut bob, &mut bc).await.unwrap(), (bobs.clone(), vec![from(a, b"uno")]));

    // A commit is pushed too, and applied: what Carol sends afterwards opens.
    let carol_mailbox = carol.create_mailbox(&mut cc).await.unwrap();
    alice.add(&mut ac, &group, &carol.key_package(carol_mailbox).unwrap()).await.unwrap();
    assert_eq!(next(&mut bob, &mut bc).await.unwrap(), (bobs.clone(), vec![]));
    let carols = carol.join(&mut cc, carol_mailbox).await.unwrap().pop().unwrap();
    carol.send(&mut cc, &carols, b"llegue").await.unwrap();
    assert_eq!(next(&mut bob, &mut bc).await.unwrap(), (bobs.clone(), vec![from(c, b"llegue")]));

    // What Bob already read by fetching comes again as a push, and is let go.
    alice.send(&mut ac, &group, b"a").await.unwrap();
    alice.send(&mut ac, &group, b"b").await.unwrap();
    assert_eq!(bob.receive(&mut bc, &bobs).await.unwrap(), [from(a, b"a"), from(a, b"b")]);
    alice.send(&mut ac, &group, b"c").await.unwrap();
    assert_eq!(next(&mut bob, &mut bc).await.unwrap(), (bobs.clone(), vec![from(a, b"c")]));

    // After Unsubscribe nothing is pushed; the messages wait in the queue.
    bob.unsubscribe(&mut bc, &bobs).await.unwrap();
    alice.send(&mut ac, &group, b"d").await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(800), bob.next_event(&mut bc)).await.is_err());
    assert_eq!(bob.receive(&mut bc, &bobs).await.unwrap(), [from(a, b"d")]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn only_the_queues_key_can_subscribe_and_a_missing_queue_answers_the_same() {
    let url = server().await;
    let ((_a, mut alice), mut connection) = (device(1), Connection::connect(&url).await.unwrap());
    let group = alice.create_group(&mut connection).await.unwrap();
    let wrong = SigningKey::from_bytes(&rand::random());
    for queue_id in [alice.queue_id(&group).unwrap(), rand::random()] {
        let request = Subscribe { queue_id, after_seq: 0 };
        let answer = connection.request(RequestType::Subscribe, &request, Some(&wrong)).await;
        assert!(matches!(answer, Err(Error::Server(Status::BadSignature))), "{answer:?}");
    }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_subscription_first_gets_what_is_stored_after_its_cursor_and_then_what_comes() {
    let url = server().await;
    let (mut writer, mut reader) = (Connection::connect(&url).await.unwrap(), Connection::connect(&url).await.unwrap());
    let (key, queue_id): (SigningKey, [u8; 16]) = (SigningKey::from_bytes(&rand::random()), rand::random());
    let create = CreateQueue {
        token: VLBytes::new(Vec::new()),
        queue_id,
        auth_public_key: VLBytes::new(key.verifying_key().to_bytes().to_vec()),
    };
    writer.request(RequestType::CreateQueue, &create, None).await.unwrap();
    // A message envelope: version, kind, and padded to the smallest bucket. The server can't read it.
    // The filler never repeats a byte, so that other tests scanning the shared database for plaintext find none.
    let envelope =
        |n: u8| [&[0u8, 1][..], &(0..254).map(|i: u8| i.wrapping_mul(7).wrapping_add(n)).collect::<Vec<_>>()].concat();
    for n in 1..=3 {
        let publish = Publish { queue_id, envelope: VLBytes::new(envelope(n)), expires_in: 0 };
        writer.request(RequestType::Publish, &publish, Some(&key)).await.unwrap();
    }

    // From seq 1: items 2 and 3 are stored, and come right after the answer.
    reader.request(RequestType::Subscribe, &Subscribe { queue_id, after_seq: 1 }, Some(&key)).await.unwrap();
    for (seq, n) in [(2, 2), (3, 3)] {
        let push = item(&mut reader).await;
        assert_eq!((push.queue_id, push.item.seq, push.item.envelope.as_slice()), (queue_id, seq, &envelope(n)[..]));
    }
    // Then what is stored later, in order and once.
    for n in 4..=5 {
        let publish = Publish { queue_id, envelope: VLBytes::new(envelope(n)), expires_in: 0 };
        writer.request(RequestType::Publish, &publish, Some(&key)).await.unwrap();
    }
    for seq in [4, 5] {
        assert_eq!(item(&mut reader).await.item.seq, seq);
    }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_removal_ends_the_removed_members_subscription_and_the_rest_subscribe_again() {
    let (first, second) = (server().await, server().await);
    let ((_a, mut alice), (_b, mut bob), (_c, mut carol)) = (device(1), device(2), device(3));
    let (mut ac, mut bc, mut cc) = (
        Connection::connect(&second).await.unwrap(),
        Connection::connect(&first).await.unwrap(),
        Connection::connect(&first).await.unwrap(),
    );
    let (a, c) = ([1; 16], [3; 16]);
    let group = alice.create_group(&mut ac).await.unwrap();
    let mailbox = bob.create_mailbox(&mut bc).await.unwrap();
    alice.add(&mut ac, &group, &bob.key_package(mailbox).unwrap()).await.unwrap();
    let bobs = bob.join(&mut bc, mailbox).await.unwrap().pop().unwrap();
    let mailbox = carol.create_mailbox(&mut cc).await.unwrap();
    alice.add(&mut ac, &group, &carol.key_package(mailbox).unwrap()).await.unwrap();
    let carols = carol.join(&mut cc, mailbox).await.unwrap().pop().unwrap();
    bob.subscribe(&mut bc, &bobs).await.unwrap();
    carol.subscribe(&mut cc, &carols).await.unwrap();

    alice.remove(&mut ac, &group, c, None).await.unwrap();
    alice.send(&mut ac, &group, b"sin carol").await.unwrap();

    // Bob gets the commit, and reading it brings what came after. Then his subscription is the new key's: what
    // is sent later is still pushed to him.
    assert_eq!(next(&mut bob, &mut bc).await.unwrap(), (bobs.clone(), vec![from(a, b"sin carol")]));
    for later in [&b"y otra"[..], b"y una mas"] {
        alice.send(&mut ac, &group, later).await.unwrap();
        assert_eq!(next(&mut bob, &mut bc).await.unwrap(), (bobs.clone(), vec![from(a, later)]));
    }

    // Carol's connection stays open: she learns she is out, and not one envelope more arrives.
    assert!(matches!(next(&mut carol, &mut cc).await, Err(Error::Removed)));
    loop {
        match tokio::time::timeout(Duration::from_millis(800), cc.next_push()).await {
            Err(_) => break,
            Ok(Ok(Pushed::Ended(_))) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// The key the queue had still passes requests for a while: not so a subscription, which ends with what that key
/// reads.
#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_replaced_key_gets_what_it_reads_and_then_the_subscription_ends() {
    let url = server().await;
    let (mut writer, mut reader) = (Connection::connect(&url).await.unwrap(), Connection::connect(&url).await.unwrap());
    let (old, new) = (SigningKey::from_bytes(&rand::random()), SigningKey::from_bytes(&rand::random()));
    let public = |key: &SigningKey| VLBytes::new(key.verifying_key().to_bytes().to_vec());
    let queue_id: [u8; 16] = rand::random();
    let create = CreateQueue { token: VLBytes::new(Vec::new()), queue_id, auth_public_key: public(&old) };
    writer.request(RequestType::CreateQueue, &create, None).await.unwrap();
    let publish = Publish {
        queue_id,
        envelope: VLBytes::new([&[0u8, 1][..], &(0..254).map(|i: u8| i.wrapping_mul(13)).collect::<Vec<_>>()].concat()),
        expires_in: 0,
    };
    writer.request(RequestType::Publish, &publish, Some(&old)).await.unwrap();
    let tbs = RotateQueueKeyTbs { queue_id, new_auth_public_key: public(&new) };
    let signature = sign_with_label(&old, "queue key rotation", &tbs.tls_serialize_detached().unwrap());
    let rotate = RotateQueueKey { tbs, rotation_signature: VLBytes::new(signature) };
    writer.request(RequestType::RotateQueueKey, &rotate, Some(&old)).await.unwrap();
    writer.request(RequestType::Publish, &publish, Some(&new)).await.unwrap();

    // In its grace period: the subscription is taken, and gets only what came before.
    reader.request(RequestType::Subscribe, &Subscribe { queue_id, after_seq: 0 }, Some(&old)).await.unwrap();
    assert_eq!(item(&mut reader).await.item.seq, 1);
    assert!(matches!(pushed(&mut reader).await, Pushed::Ended(id) if id == queue_id));
    writer.request(RequestType::Publish, &publish, Some(&new)).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(800), reader.next_push()).await.is_err());

    // A rotation ends a subscription right away, without anything new being stored.
    reader.request(RequestType::Subscribe, &Subscribe { queue_id, after_seq: 3 }, Some(&new)).await.unwrap();
    let third = SigningKey::from_bytes(&rand::random());
    let tbs = RotateQueueKeyTbs { queue_id, new_auth_public_key: public(&third) };
    let signature = sign_with_label(&new, "queue key rotation", &tbs.tls_serialize_detached().unwrap());
    let rotate = RotateQueueKey { tbs, rotation_signature: VLBytes::new(signature) };
    writer.request(RequestType::RotateQueueKey, &rotate, Some(&new)).await.unwrap();
    assert!(matches!(pushed(&mut reader).await, Pushed::Ended(id) if id == queue_id));
}
