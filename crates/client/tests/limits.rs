//! Limits (spec/05 §5.9): per queue and per mailbox, never per connection, and the service can't tell who is behind.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use sigilo_client::{Connection, Error};
use sigilo_proto::{
    envelope::seal_welcome,
    frames::{CreateMailbox, CreateQueue, PostWelcome, Publish, RequestType, Status},
};
use sigilo_server::{Limits, Options};
use sqlx::PgPool;
use tls_codec::VLBytes;

/// The tests share one database, and the server creates its tables when it starts.
static STARTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn pool() -> PgPool {
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL");
    PgPool::connect(&database).await.unwrap()
}

async fn server(limits: Limits, sweep_every: Option<Duration>) -> String {
    let _starting = STARTING.lock().await;
    let app =
        sigilo_server::app_with(pool().await, Options { limits, sweep_every, ..Options::default() }).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v0/ws", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

fn big() -> Limits {
    Limits {
        queue_envelopes_per_minute: 1_000_000,
        queue_bytes: 1 << 40,
        knocks_per_day: 1_000_000,
        mailbox_welcomes_per_hour: 1_000_000,
        mailbox_bytes: 1 << 40,
    }
}

/// An envelope of `kind` in its smallest bucket. The server only looks at version, kind and size. The filler
/// never repeats a byte, so that other tests scanning the shared database for plaintext find none.
fn envelope(kind: u8, size: usize, n: u8) -> Vec<u8> {
    [&[0u8, kind][..], &(2..size).map(|i| (i as u8).wrapping_mul(7).wrapping_add(n)).collect::<Vec<_>>()].concat()
}

struct Queue {
    id: [u8; 16],
    key: SigningKey,
}

async fn queue(connection: &mut Connection) -> Queue {
    let (key, id): (SigningKey, [u8; 16]) = (SigningKey::from_bytes(&rand::random()), rand::random());
    let create = CreateQueue {
        token: VLBytes::new(Vec::new()),
        queue_id: id,
        auth_public_key: VLBytes::new(key.verifying_key().to_bytes().to_vec()),
    };
    connection.request(RequestType::CreateQueue, &create, None).await.unwrap();
    Queue { id, key }
}

async fn publish(connection: &mut Connection, queue: &Queue, n: u8, expires_in: u32) -> Result<Vec<u8>, Error> {
    let publish = Publish { queue_id: queue.id, envelope: VLBytes::new(envelope(1, 256, n)), expires_in };
    connection.request(RequestType::Publish, &publish, Some(&queue.key)).await
}

fn refused(result: Result<Vec<u8>, Error>, status: Status) {
    assert!(matches!(&result, Err(Error::Server(s)) if *s == status), "{result:?}");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_queue_takes_so_many_envelopes_a_minute_whoever_sends_them() {
    let url = server(Limits { queue_envelopes_per_minute: 3, ..big() }, None).await;
    let (mut one, mut another) = (Connection::connect(&url).await.unwrap(), Connection::connect(&url).await.unwrap());
    let (busy, quiet) = (queue(&mut one).await, queue(&mut one).await);

    // Two connections share the queue's three; a third queue on the same connection has its own.
    publish(&mut one, &busy, 1, 0).await.unwrap();
    publish(&mut another, &busy, 2, 0).await.unwrap();
    publish(&mut one, &busy, 3, 0).await.unwrap();
    refused(publish(&mut another, &busy, 4, 0).await, Status::RateLimited);
    refused(publish(&mut one, &busy, 4, 0).await, Status::RateLimited);
    publish(&mut one, &quiet, 5, 0).await.unwrap();

    // A refused envelope takes no sequence number: the queue has no gap.
    let pool = pool().await;
    let last: i64 = sqlx::query_scalar("SELECT last_seq FROM queues WHERE queue_id = $1")
        .bind(&busy.id[..])
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(last, 3);

    // The next minute starts again from nothing.
    sqlx::query("UPDATE queues SET win = win - 1 WHERE queue_id = $1").bind(&busy.id[..]).execute(&pool).await.unwrap();
    publish(&mut another, &busy, 6, 0).await.unwrap();
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_queue_holds_so_many_bytes_and_gets_the_room_back_when_items_expire() {
    // 256-byte envelopes, room for three; expired items are swept every second.
    let url = server(Limits { queue_bytes: 1000, ..big() }, Some(Duration::from_secs(1))).await;
    let mut connection = Connection::connect(&url).await.unwrap();
    let (full, other) = (queue(&mut connection).await, queue(&mut connection).await);

    for n in 1..=3 {
        publish(&mut connection, &full, n, 1).await.unwrap();
    }
    refused(publish(&mut connection, &full, 4, 1).await, Status::QuotaExceeded);
    publish(&mut connection, &other, 5, 0).await.unwrap();

    // The three expire after a second and the sweep gives their room back.
    let mut room = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if publish(&mut connection, &full, 6, 0).await.is_ok() {
            room = true;
            break;
        }
    }
    assert!(room, "the room never came back");
    let stored: i64 = sqlx::query_scalar("SELECT stored_bytes FROM queues WHERE queue_id = $1")
        .bind(&full.id[..])
        .fetch_one(&pool().await)
        .await
        .unwrap();
    assert_eq!(stored, 256);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn knocks_are_few_and_short_lived_and_never_say_whether_the_queue_exists() {
    let url = server(Limits { knocks_per_day: 2, queue_envelopes_per_minute: 3, ..big() }, None).await;
    let mut connection = Connection::connect(&url).await.unwrap();
    let target = queue(&mut connection).await;
    let knock = |queue_id: [u8; 16], n: u8| sigilo_proto::frames::Knock {
        token: VLBytes::new(Vec::new()),
        queue_id,
        envelope: VLBytes::new(envelope(6, 4096, n)),
    };

    // The third knock of the day is dropped, and still answers ok.
    for n in 1..=3 {
        connection.request(RequestType::Knock, &knock(target.id, n), None).await.unwrap();
    }
    let missing: [u8; 16] = rand::random();
    connection.request(RequestType::Knock, &knock(missing, 4), None).await.unwrap();

    let pool = pool().await;
    let (stored, shortest): (i64, i64) = sqlx::query_as(
        "SELECT count(*), min(expires_at - received_at) FROM queue_items WHERE queue_id = $1 AND get_byte(envelope, 1) = 6",
    )
    .bind(&target.id[..])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, 2);
    assert!((6 * 86_400..=7 * 86_400 + 60).contains(&shortest), "{shortest}");
    let on_the_missing: i64 = sqlx::query_scalar("SELECT count(*) FROM queue_items WHERE queue_id = $1")
        .bind(&missing[..])
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(on_the_missing, 0);

    // Knocks didn't use up the members' three envelopes a minute.
    for n in 1..=3 {
        publish(&mut connection, &target, n, 0).await.unwrap();
    }
    refused(publish(&mut connection, &target, 9, 0).await, Status::RateLimited);
}

async fn mailbox(connection: &mut Connection) -> [u8; 16] {
    let (key, id): (SigningKey, [u8; 16]) = (SigningKey::from_bytes(&rand::random()), rand::random());
    let create = CreateMailbox {
        token: VLBytes::new(Vec::new()),
        mailbox_id: id,
        mailbox_public_key: VLBytes::new(key.verifying_key().to_bytes().to_vec()),
    };
    connection.request(RequestType::CreateMailbox, &create, None).await.unwrap();
    id
}

async fn welcome(connection: &mut Connection, mailbox_id: [u8; 16], n: u8) -> Result<Vec<u8>, Error> {
    let content: Vec<u8> = (0..50u8).map(|i| i.wrapping_mul(7).wrapping_add(n)).collect();
    let post = PostWelcome { mailbox_id, envelope: VLBytes::new(seal_welcome(&content).unwrap()) };
    connection.request(RequestType::PostWelcome, &post, None).await
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_mailbox_takes_so_many_welcomes_an_hour_and_so_many_bytes() {
    // An hour's worth: two.
    let url = server(Limits { mailbox_welcomes_per_hour: 2, ..big() }, None).await;
    let mut connection = Connection::connect(&url).await.unwrap();
    let (first, second) = (mailbox(&mut connection).await, mailbox(&mut connection).await);
    welcome(&mut connection, first, 1).await.unwrap();
    welcome(&mut connection, first, 2).await.unwrap();
    refused(welcome(&mut connection, first, 3).await, Status::RateLimited);
    welcome(&mut connection, second, 4).await.unwrap();
    // The mailbox that doesn't exist is still said not to.
    refused(welcome(&mut connection, rand::random(), 5).await, Status::UnknownMailbox);

    // The room: 256-byte Welcomes, two fit in 600.
    let url = server(Limits { mailbox_bytes: 600, ..big() }, None).await;
    let mut connection = Connection::connect(&url).await.unwrap();
    let mailbox = mailbox(&mut connection).await;
    welcome(&mut connection, mailbox, 1).await.unwrap();
    welcome(&mut connection, mailbox, 2).await.unwrap();
    refused(welcome(&mut connection, mailbox, 3).await, Status::QuotaExceeded);
}
