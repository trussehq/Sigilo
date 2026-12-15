//! The first milestone (architecture §21): devices talk through the delivery
//! service on a real Postgres, and the server stores nothing readable.

use ed25519_dalek::SigningKey;
use sigilo_client::{Connection, Device, Error, Received};
use sigilo_proto::frames::{Fetch, RequestType, Status};
use sqlx::PgPool;

async fn server() -> (String, PgPool) {
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL");
    let pool = PgPool::connect(&database).await.unwrap();
    let app = sigilo_server::app(pool.clone()).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v0/ws", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, pool)
}

fn user(n: u8) -> (Device, [u8; 16]) {
    let user_id = [n; 16];
    (Device::new(&SigningKey::from_bytes(&rand::random()), user_id).unwrap(), user_id)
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
    let ((mut alice, a), (mut bob, b), (mut carol, c)) = (user(1), user(2), user(3));

    let mut bob_mailbox = bob.create_mailbox(&mut bc).await.unwrap();
    let mut group = alice.create_group(&mut ac).await.unwrap();
    alice.add(&mut ac, &mut group, &bob.key_package(&bob_mailbox).unwrap()).await.unwrap();
    let mut bobs = bob.join(&mut bc, &mut bob_mailbox).await.unwrap().pop().expect("a Welcome for Bob");

    alice.send(&mut ac, &mut group, b"hola bob").await.unwrap();
    assert_eq!(bob.receive(&mut bc, &mut bobs).await.unwrap(), [from(a, b"hola bob")]);
    bob.send(&mut bc, &mut bobs, b"hola alice").await.unwrap();
    assert_eq!(alice.receive(&mut ac, &mut group).await.unwrap(), [from(b, b"hola alice")]);

    // A third device joins: Bob applies the commit from the queue.
    let mut carol_mailbox = carol.create_mailbox(&mut cc).await.unwrap();
    alice.add(&mut ac, &mut group, &carol.key_package(&carol_mailbox).unwrap()).await.unwrap();
    let mut carols = carol.join(&mut cc, &mut carol_mailbox).await.unwrap().pop().expect("a Welcome for Carol");
    assert_eq!(bob.receive(&mut bc, &mut bobs).await.unwrap(), []);
    carol.send(&mut cc, &mut carols, b"llegue").await.unwrap();
    assert_eq!(bob.receive(&mut bc, &mut bobs).await.unwrap(), [from(c, b"llegue")]);
    assert_eq!(alice.receive(&mut ac, &mut group).await.unwrap(), [from(c, b"llegue")]);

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
