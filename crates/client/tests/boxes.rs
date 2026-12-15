//! The backup box on the delivery service (spec/09 §9.5): who may write, who may read, the room, and the expiry.
//! The service never sees an entry's content: these tests use bytes it can't tell from anything else.

mod common;

use std::time::Duration;

use common::FakeStore;
use ed25519_dalek::SigningKey;
use sigilo_client::{Connection, Error};
use sigilo_proto::frames::{
    BoxEntryRef, BoxListings, BoxUrl, BoxWriter, CreateBox, DeleteBox, ListBox, PutBoxEntry, RequestType, Status,
};
use sigilo_server::{Limits, Options};
use sqlx::PgPool;
use tls_codec::{DeserializeBytes, VLBytes};

static STARTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn pool() -> PgPool {
    PgPool::connect(&std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL")).await.unwrap()
}

struct Server {
    url: String,
    store: FakeStore,
    pool: PgPool,
}

async fn server(limits: Limits, sweep_every: Option<Duration>) -> Server {
    let _starting = STARTING.lock().await;
    let (pool, store) = (pool().await, FakeStore::start().await);
    let options =
        Options { objects: Some(std::sync::Arc::new(store.clone())), limits, sweep_every, ..Options::default() };
    let app = sigilo_server::app_with(pool.clone(), options).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v0/ws", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server { url, store, pool }
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&rand::random())
}

fn public(key: &SigningKey) -> VLBytes {
    VLBytes::new(key.verifying_key().to_bytes().to_vec())
}

/// Bytes that never repeat, so that tests that scan the shared database for plaintext find none.
fn blob(len: usize, n: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(7).wrapping_add(n)).collect()
}

struct Box {
    id: [u8; 16],
    read: SigningKey,
}

async fn create(c: &mut Connection) -> Box {
    let (id, read) = (rand::random(), key());
    let body = CreateBox { token: VLBytes::new(Vec::new()), box_id: id, read_public_key: public(&read) };
    c.request(RequestType::CreateBox, &body, None).await.unwrap();
    Box { id, read }
}

async fn add_writer(c: &mut Connection, b: &Box, writer: &SigningKey) -> Result<Vec<u8>, Error> {
    let body = BoxWriter { box_id: b.id, writer: public(writer) };
    c.request(RequestType::AddBoxWriter, &body, Some(&b.read)).await
}

/// Asks where to put an entry, and puts it there.
async fn put(c: &mut Connection, b: &Box, writer: &SigningKey, entry: [u8; 16], bytes: &[u8]) -> Result<(), Error> {
    let body = PutBoxEntry { box_id: b.id, entry_id: entry, size: bytes.len() as u64 };
    let answer = c.request(RequestType::PutBoxEntry, &body, Some(writer)).await?;
    let url = String::from_utf8(BoxUrl::tls_deserialize_exact_bytes(&answer).unwrap().url.as_slice().to_vec()).unwrap();
    let put = reqwest::Client::new().put(url).body(bytes.to_vec()).send().await.unwrap();
    assert!(put.status().is_success());
    Ok(())
}

async fn get(c: &mut Connection, b: &Box, entry: [u8; 16]) -> Result<Vec<u8>, Error> {
    let answer =
        c.request(RequestType::GetBoxEntry, &BoxEntryRef { box_id: b.id, entry_id: entry }, Some(&b.read)).await?;
    let url = String::from_utf8(BoxUrl::tls_deserialize_exact_bytes(&answer).unwrap().url.as_slice().to_vec()).unwrap();
    Ok(reqwest::get(url).await.unwrap().bytes().await.unwrap().to_vec())
}

async fn list(c: &mut Connection, b: &Box, signer: &SigningKey) -> Result<Vec<([u8; 16], u64)>, Error> {
    let body = ListBox { box_id: b.id, after_seq: 0, max: 500 };
    let answer = c.request(RequestType::ListBox, &body, Some(signer)).await?;
    let listings = BoxListings::tls_deserialize_exact_bytes(&answer).unwrap();
    Ok(listings.entries.into_iter().map(|e| (e.entry_id, e.size)).collect())
}

async fn delete_entry(c: &mut Connection, b: &Box, signer: &SigningKey, entry: [u8; 16]) -> Result<Vec<u8>, Error> {
    c.request(RequestType::DeleteBoxEntry, &BoxEntryRef { box_id: b.id, entry_id: entry }, Some(signer)).await
}

fn status(result: Result<impl Sized, Error>) -> Status {
    match result {
        Err(Error::Server(status)) => status,
        Err(other) => panic!("not a server answer: {other:?}"),
        Ok(_) => Status::Ok,
    }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn writers_write_and_only_the_read_key_reads() {
    let s = server(Limits::default(), None).await;
    let mut c = Connection::connect(&s.url).await.unwrap();
    let (b, writer) = (create(&mut c).await, key());
    add_writer(&mut c, &b, &writer).await.unwrap();

    let (first, second) = (rand::random(), rand::random());
    put(&mut c, &b, &writer, first, &blob(300, 1)).await.unwrap();
    put(&mut c, &b, &writer, second, &blob(500, 2)).await.unwrap();
    assert_eq!(status(put(&mut c, &b, &writer, first, &blob(300, 3)).await), Status::IdTaken);

    assert_eq!(list(&mut c, &b, &b.read).await.unwrap(), vec![(first, 300), (second, 500)]);
    assert_eq!(get(&mut c, &b, second).await.unwrap(), blob(500, 2));

    // A device that can write can't read, list or delete the box, and the read key can't write: a stolen
    // terminal can add entries and no more.
    assert_eq!(status(list(&mut c, &b, &writer).await), Status::BadSignature);
    let to_get = BoxEntryRef { box_id: b.id, entry_id: first };
    assert_eq!(status(c.request(RequestType::GetBoxEntry, &to_get, Some(&writer)).await), Status::BadSignature);
    assert_eq!(
        status(c.request(RequestType::DeleteBox, &DeleteBox { box_id: b.id }, Some(&writer)).await),
        Status::BadSignature
    );
    assert_eq!(status(put(&mut c, &b, &b.read, rand::random(), &blob(10, 4)).await), Status::BadSignature);
    // An unknown box and a wrong key answer alike.
    let unknown = Box { id: rand::random(), read: key() };
    assert_eq!(status(list(&mut c, &unknown, &unknown.read).await), Status::BadSignature);
    assert_eq!(status(list(&mut c, &b, &key()).await), Status::BadSignature);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_writer_deletes_what_it_wrote_and_the_read_key_anything() {
    let s = server(Limits::default(), None).await;
    let mut c = Connection::connect(&s.url).await.unwrap();
    let (b, (ana, bea)) = (create(&mut c).await, (key(), key()));
    add_writer(&mut c, &b, &ana).await.unwrap();
    add_writer(&mut c, &b, &bea).await.unwrap();
    let (hers, mine): ([u8; 16], [u8; 16]) = (rand::random(), rand::random());
    put(&mut c, &b, &ana, hers, &blob(100, 5)).await.unwrap();
    put(&mut c, &b, &bea, mine, &blob(100, 6)).await.unwrap();
    assert_eq!(s.store.count("boxes/"), 2);

    assert_eq!(status(delete_entry(&mut c, &b, &bea, hers).await), Status::NotFound);
    delete_entry(&mut c, &b, &bea, mine).await.unwrap();
    delete_entry(&mut c, &b, &b.read, hers).await.unwrap();
    assert!(list(&mut c, &b, &b.read).await.unwrap().is_empty());
    assert_eq!(s.store.count("boxes/"), 0);
    assert_eq!(status(delete_entry(&mut c, &b, &b.read, hers).await), Status::NotFound);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn removing_a_writer_stops_its_writes_and_deletes_nothing() {
    let s = server(Limits::default(), None).await;
    let mut c = Connection::connect(&s.url).await.unwrap();
    let (b, lost) = (create(&mut c).await, key());
    add_writer(&mut c, &b, &lost).await.unwrap();
    let entry = rand::random();
    put(&mut c, &b, &lost, entry, &blob(100, 7)).await.unwrap();

    let body = BoxWriter { box_id: b.id, writer: public(&lost) };
    c.request(RequestType::RemoveBoxWriter, &body, Some(&b.read)).await.unwrap();
    assert_eq!(status(put(&mut c, &b, &lost, rand::random(), &blob(100, 8)).await), Status::BadSignature);
    assert_eq!(list(&mut c, &b, &b.read).await.unwrap(), vec![(entry, 100)]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_box_has_so_much_room_and_so_many_writers() {
    let limits = Limits { box_bytes: 1000, box_entry_max: 700, box_writers: 2, ..Limits::default() };
    let s = server(limits, None).await;
    let mut c = Connection::connect(&s.url).await.unwrap();
    let (b, writer) = (create(&mut c).await, key());
    add_writer(&mut c, &b, &writer).await.unwrap();
    // Adding the same writer twice is not another writer.
    add_writer(&mut c, &b, &writer).await.unwrap();
    add_writer(&mut c, &b, &key()).await.unwrap();
    assert_eq!(status(add_writer(&mut c, &b, &key()).await), Status::QuotaExceeded);

    let (first, second): ([u8; 16], [u8; 16]) = (rand::random(), rand::random());
    put(&mut c, &b, &writer, first, &blob(600, 9)).await.unwrap();
    assert_eq!(status(put(&mut c, &b, &writer, second, &blob(600, 10)).await), Status::QuotaExceeded);
    assert_eq!(status(put(&mut c, &b, &writer, second, &blob(800, 10)).await), Status::Malformed);
    assert_eq!(status(put(&mut c, &b, &writer, second, &[]).await), Status::Malformed);
    // What was refused left nothing behind, and deleting gives the room back.
    assert_eq!(list(&mut c, &b, &b.read).await.unwrap(), vec![(first, 600)]);
    delete_entry(&mut c, &b, &b.read, first).await.unwrap();
    put(&mut c, &b, &writer, second, &blob(600, 10)).await.unwrap();
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_box_takes_so_many_requests_a_minute() {
    let s = server(Limits { box_requests_per_minute: 4, ..Limits::default() }, None).await;
    let mut c = Connection::connect(&s.url).await.unwrap();
    let b = create(&mut c).await;
    for _ in 0..4 {
        list(&mut c, &b, &b.read).await.unwrap();
    }
    assert_eq!(status(list(&mut c, &b, &b.read).await), Status::RateLimited);
    // Another box is another count, and a request that isn't signed right doesn't count against this one.
    let other = create(&mut c).await;
    list(&mut c, &other, &other.read).await.unwrap();
    assert_eq!(status(list(&mut c, &b, &key()).await), Status::BadSignature);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_read_key_deletes_the_box_and_what_it_holds() {
    let s = server(Limits::default(), None).await;
    let mut c = Connection::connect(&s.url).await.unwrap();
    let (b, writer) = (create(&mut c).await, key());
    add_writer(&mut c, &b, &writer).await.unwrap();
    put(&mut c, &b, &writer, rand::random(), &blob(100, 11)).await.unwrap();
    put(&mut c, &b, &writer, rand::random(), &blob(100, 12)).await.unwrap();
    assert_eq!(s.store.count("boxes/"), 2);

    c.request(RequestType::DeleteBox, &DeleteBox { box_id: b.id }, Some(&b.read)).await.unwrap();
    assert_eq!(s.store.count("boxes/"), 0);
    assert_eq!(status(list(&mut c, &b, &b.read).await), Status::BadSignature);
    // The box ID is free again.
    let body = CreateBox { token: VLBytes::new(Vec::new()), box_id: b.id, read_public_key: public(&b.read) };
    c.request(RequestType::CreateBox, &body, None).await.unwrap();
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_box_nobody_writes_to_is_deleted() {
    let limits = Limits { box_idle_expiry: 100 * 86_400, ..Limits::default() };
    let s = server(limits, Some(Duration::from_millis(200))).await;
    let mut c = Connection::connect(&s.url).await.unwrap();
    let (idle, used, writer) = (create(&mut c).await, create(&mut c).await, key());
    add_writer(&mut c, &idle, &writer).await.unwrap();
    add_writer(&mut c, &used, &writer).await.unwrap();
    put(&mut c, &idle, &writer, rand::random(), &blob(100, 13)).await.unwrap();
    put(&mut c, &used, &writer, rand::random(), &blob(100, 14)).await.unwrap();
    // The box only keeps the day of its last write. This one is older than this server's expiry and younger than
    // the default one, so that no other test's server (they share the database) deletes it first.
    sqlx::query("UPDATE boxes SET last_write = last_write - 200 * 86400 WHERE box_id = $1")
        .bind(&idle.id[..])
        .execute(&s.pool)
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(status(list(&mut c, &idle, &idle.read).await), Status::BadSignature);
    assert_eq!(list(&mut c, &used, &used.read).await.unwrap().len(), 1);
    assert_eq!(s.store.count("boxes/"), 1);
}
