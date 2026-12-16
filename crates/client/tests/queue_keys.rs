//! What a queue's replaced key can still do (spec/05 §5.6): read what came before it was replaced, and nothing else.

use ed25519_dalek::SigningKey;
use sigilo_client::{Connection, Error};
use sigilo_proto::{crypto::sign_with_label, frames::*};
use sigilo_server::{Limits, Options};
use sqlx::PgPool;
use tls_codec::{Deserialize, Serialize, VLBytes};

/// The tests share one database, and the server creates its tables when it starts.
static STARTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn server(limits: Limits) -> (Connection, PgPool) {
    let _starting = STARTING.lock().await;
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL");
    let pool = PgPool::connect(&database).await.unwrap();
    let app = sigilo_server::app_with(pool.clone(), Options { limits, ..Options::default() }).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v0/ws", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (Connection::connect(&url).await.unwrap(), pool)
}

fn public(key: &SigningKey) -> VLBytes {
    VLBytes::new(key.verifying_key().to_bytes().to_vec())
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&rand::random())
}

/// An envelope of `kind` in its smallest bucket; the server only looks at version, kind and size.
fn envelope(kind: u8) -> VLBytes {
    VLBytes::new([&[0u8, kind][..], &(2..256).map(|i| (i as u8).wrapping_mul(11)).collect::<Vec<_>>()].concat())
}

async fn queue(connection: &mut Connection, key: &SigningKey) -> [u8; 16] {
    let id: [u8; 16] = rand::random();
    let create = CreateQueue { token: VLBytes::new(Vec::new()), queue_id: id, auth_public_key: public(key) };
    connection.request(RequestType::CreateQueue, &create, None).await.unwrap();
    id
}

async fn publish(c: &mut Connection, id: [u8; 16], key: &SigningKey) -> Result<Vec<u8>, Error> {
    let publish = Publish { queue_id: id, envelope: envelope(1), expires_in: 0 };
    c.request(RequestType::Publish, &publish, Some(key)).await
}

async fn rotate(c: &mut Connection, id: [u8; 16], with: &SigningKey, to: &SigningKey) -> Result<Vec<u8>, Error> {
    let tbs = RotateQueueKeyTbs { queue_id: id, new_auth_public_key: public(to) };
    let content = tbs.tls_serialize_detached().unwrap();
    let signature = VLBytes::new(sign_with_label(with, "queue key rotation", &content));
    c.request(RequestType::RotateQueueKey, &RotateQueueKey { tbs, rotation_signature: signature }, Some(with)).await
}

/// The sequence numbers a fetch after `after_seq` returns.
async fn fetch(c: &mut Connection, id: [u8; 16], key: &SigningKey, after_seq: u64) -> Result<Vec<u64>, Error> {
    let body = c.request(RequestType::Fetch, &Fetch { id, after_seq, max: 100 }, Some(key)).await?;
    Ok(Items::tls_deserialize_exact(body).unwrap().items.iter().map(|item| item.seq).collect())
}

fn refused<T: std::fmt::Debug>(result: Result<T, Error>) {
    assert!(matches!(&result, Err(Error::Server(Status::BadSignature))), "{result:?}");
}

/// What the grace period would do by itself in ten minutes.
async fn end_grace(pool: &PgPool, id: [u8; 16]) {
    let end = sqlx::query("UPDATE queues SET prev_valid_until = 0 WHERE queue_id = $1").bind(&id[..]);
    end.execute(pool).await.unwrap();
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_replaced_key_reads_what_came_before_it_and_does_nothing_else() {
    let (mut c, pool) = server(Limits::default()).await;
    let (first, second, third) = (key(), key(), key());
    let id = queue(&mut c, &first).await;
    publish(&mut c, id, &first).await.unwrap();
    rotate(&mut c, id, &first, &second).await.unwrap();
    publish(&mut c, id, &second).await.unwrap();

    // In its grace period the previous key passes what was in flight, and may say what is already so: it can't
    // change the key, which would take the queue from the members.
    refused(rotate(&mut c, id, &first, &third).await);
    rotate(&mut c, id, &first, &second).await.unwrap();
    // It reads nothing that came after it was replaced, not even in those minutes.
    assert_eq!(fetch(&mut c, id, &first, 0).await.unwrap(), [1]);
    refused(fetch(&mut c, id, &first, 1).await);
    end_grace(&pool, id).await;

    assert_eq!(fetch(&mut c, id, &first, 0).await.unwrap(), [1]);
    refused(fetch(&mut c, id, &first, 1).await);
    assert_eq!(fetch(&mut c, id, &second, 0).await.unwrap(), [1, 2]);
    refused(publish(&mut c, id, &first).await);
    refused(rotate(&mut c, id, &first, &second).await);
    let info = PutGroupInfo { queue_id: id, envelope: envelope(3) };
    refused(c.request(RequestType::PutGroupInfo, &info, Some(&first)).await);
    refused(c.request(RequestType::GetGroupInfo, &GetGroupInfo { queue_id: id }, Some(&first)).await);
    let subscribe = Subscribe { queue_id: id, after_seq: 0 };
    refused(c.request(RequestType::Subscribe, &subscribe, Some(&first)).await);

    // What went after its time isn't something an old key's reader lost: it can't resync, and reads what is left.
    let purge = sqlx::query("UPDATE queues SET purged_seq = 2 WHERE queue_id = $1").bind(&id[..]);
    purge.execute(&pool).await.unwrap();
    assert_eq!(fetch(&mut c, id, &first, 0).await.unwrap(), [1]);
    let current = fetch(&mut c, id, &second, 0).await;
    assert!(matches!(current, Err(Error::Server(Status::CursorExpired))), "{current:?}");

    // It goes when the queue's retention passes.
    let expire = sqlx::query("UPDATE old_queue_keys SET valid_until = 0 WHERE queue_id = $1").bind(&id[..]);
    expire.execute(&pool).await.unwrap();
    refused(fetch(&mut c, id, &first, 0).await);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_replaced_keys_reads_dont_use_up_the_members() {
    let (mut c, pool) = server(Limits { queue_reads_per_minute: 2, ..Limits::default() }).await;
    let (first, second) = (key(), key());
    let id = queue(&mut c, &first).await;
    publish(&mut c, id, &first).await.unwrap();
    rotate(&mut c, id, &first, &second).await.unwrap();
    end_grace(&pool, id).await;

    fetch(&mut c, id, &first, 0).await.unwrap();
    fetch(&mut c, id, &first, 0).await.unwrap();
    let third = fetch(&mut c, id, &first, 0).await;
    assert!(matches!(third, Err(Error::Server(Status::RateLimited))), "{third:?}");
    fetch(&mut c, id, &second, 0).await.unwrap();
}
