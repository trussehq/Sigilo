//! Attachments and what the object storage keeps (spec/05 §5.8, spec/09 §9.5): asking for a URL again, and
//! deleting what is gone even if the storage fails or an upload arrives late.
//!
//! One test at a time: they share the database, and one's sweeps would take the others' dead objects and delete
//! them from the wrong storage.

mod common;

use std::time::Duration;

use common::*;
use ed25519_dalek::SigningKey;
use sigilo_client::{attachment_url, Connection, Error};
use sigilo_proto::frames::{
    BoxEntryRef, BoxUrl, BoxWriter, CreateAttachment, CreateBox, PutBoxEntry, RequestType, Status,
};
use sigilo_server::Limits;
use sqlx::PgPool;
use tls_codec::{DeserializeBytes, VLBytes};

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn pool() -> PgPool {
    PgPool::connect(&std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL")).await.unwrap()
}

async fn upload(url: &str, bytes: &[u8]) {
    reqwest::Client::new().put(url).body(bytes.to_vec()).send().await.unwrap().error_for_status().unwrap();
}

async fn until(what: &str, done: impl AsyncFn() -> bool) {
    for _ in 0..100 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never happened: {what}");
}

async fn listed_as_dead(pool: &PgPool, object: &str) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM dead_objects WHERE object = $1)")
        .bind(object)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// As if two days had passed.
async fn day_of_last_deletion_comes(pool: &PgPool, object: &str) {
    sqlx::query("UPDATE dead_objects SET delete_after = 0 WHERE object = $1").bind(object).execute(pool).await.unwrap();
}

async fn expire(pool: &PgPool, id: [u8; 16]) {
    sqlx::query("UPDATE attachments SET expires_at = 1 WHERE attachment_id = $1")
        .bind(&id[..])
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_reader_asks_for_a_url_again_while_the_attachment_lasts() {
    let _one = ONE_AT_A_TIME.lock().await;
    let limits = Limits { attachment_reads_per_minute: 2, ..Limits::default() };
    let (services, pool) = (services_with(limits, None).await, pool().await);
    let mut ana = Person::new(&services, "ana").await;
    let attachment = ana.device.create_attachment(&mut ana.connection, 1024, 0).await.unwrap();
    upload(&attachment.upload_url, &[7; 1024]).await;

    // Someone who only knows the ID, on a connection of their own.
    let mut reader = Connection::connect(&services.delivery).await.unwrap();
    let url = attachment_url(&mut reader, attachment.id).await.unwrap();
    assert_eq!(reqwest::get(url).await.unwrap().bytes().await.unwrap().as_ref(), [7; 1024]);
    let unknown = attachment_url(&mut reader, rand::random()).await;
    assert!(matches!(unknown, Err(Error::Server(Status::NotFound))), "{unknown:?}");
    attachment_url(&mut reader, attachment.id).await.unwrap();
    let third = attachment_url(&mut reader, attachment.id).await;
    assert!(matches!(third, Err(Error::Server(Status::RateLimited))), "{third:?}");

    // Past its time it isn't handed out, swept or not.
    expire(&pool, attachment.id).await;
    let late = attachment_url(&mut reader, attachment.id).await;
    assert!(matches!(late, Err(Error::Server(Status::NotFound))), "{late:?}");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn an_expired_attachment_leaves_the_storage_even_if_it_fails_at_first() {
    let _one = ONE_AT_A_TIME.lock().await;
    let services = services_with(Limits::default(), Some(Duration::from_millis(100))).await;
    let pool = pool().await;
    let mut ana = Person::new(&services, "ana").await;
    let attachment = ana.device.create_attachment(&mut ana.connection, 1024, 0).await.unwrap();
    upload(&attachment.upload_url, &[7; 1024]).await;
    let object = format!("attachments/{}", attachment.id.iter().map(|b| format!("{b:02x}")).collect::<String>());

    services.store.failing.store(true, std::sync::atomic::Ordering::SeqCst);
    expire(&pool, attachment.id).await;
    until("the expired attachment is listed as dead", async || listed_as_dead(&pool, &object).await).await;
    assert_eq!(services.store.count("attachments/"), 1);

    // Its ID can't be taken again while its object waits to be deleted.
    let again =
        CreateAttachment { token: VLBytes::new(Vec::new()), attachment_id: attachment.id, size: 1024, expires_in: 0 };
    let taken = ana.connection.request(RequestType::CreateAttachment, &again, None).await;
    assert!(matches!(taken, Err(Error::Server(Status::IdTaken))), "{taken:?}");

    services.store.failing.store(false, std::sync::atomic::Ordering::SeqCst);
    day_of_last_deletion_comes(&pool, &object).await;
    until("the object is deleted", async || {
        services.store.count("attachments/") == 0 && !listed_as_dead(&pool, &object).await
    })
    .await;
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn an_upload_that_arrives_after_its_entry_was_deleted_doesnt_stay() {
    let _one = ONE_AT_A_TIME.lock().await;
    let services = services_with(Limits::default(), Some(Duration::from_millis(100))).await;
    let pool = pool().await;
    let mut connection = Connection::connect(&services.delivery).await.unwrap();
    let (box_id, entry_id) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let (read, writer) = (SigningKey::from_bytes(&rand::random()), SigningKey::from_bytes(&rand::random()));
    let public = |key: &SigningKey| VLBytes::new(key.verifying_key().to_bytes().to_vec());
    let create = CreateBox { token: VLBytes::new(Vec::new()), box_id, read_public_key: public(&read) };
    connection.request(RequestType::CreateBox, &create, None).await.unwrap();
    let add = BoxWriter { box_id, writer: public(&writer) };
    connection.request(RequestType::AddBoxWriter, &add, Some(&read)).await.unwrap();

    // The writer gets its upload URL, takes the entry back, which frees its room, and only then uploads.
    let put = PutBoxEntry { box_id, entry_id, size: 1024 };
    let digest = sigilo_proto::token::sha256(&[&box_id[..], &entry_id[..]].concat());
    let object = format!("boxes/{}", digest.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let answer = connection.request(RequestType::PutBoxEntry, &put, Some(&writer)).await.unwrap();
    let url = String::from_utf8(BoxUrl::tls_deserialize_exact_bytes(&answer).unwrap().url.as_slice().to_vec()).unwrap();
    let delete = BoxEntryRef { box_id, entry_id };
    connection.request(RequestType::DeleteBoxEntry, &delete, Some(&writer)).await.unwrap();
    upload(&url, &[7; 1024]).await;
    assert_eq!(services.store.count("boxes/"), 1);

    let taken = connection.request(RequestType::PutBoxEntry, &put, Some(&writer)).await;
    assert!(matches!(taken, Err(Error::Server(Status::IdTaken))), "{taken:?}");

    // Two days later. The ID is free once the object is forgotten, which comes after it is deleted.
    day_of_last_deletion_comes(&pool, &object).await;
    until("the late upload is deleted", async || {
        services.store.count("boxes/") == 0 && !listed_as_dead(&pool, &object).await
    })
    .await;
    connection.request(RequestType::PutBoxEntry, &put, Some(&writer)).await.unwrap();
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn an_id_stays_taken_until_the_dead_object_is_forgotten() {
    let _one = ONE_AT_A_TIME.lock().await;
    let services = services_with(Limits::default(), Some(Duration::from_millis(100))).await;
    let pool = pool().await;
    let mut connection = Connection::connect(&services.delivery).await.unwrap();
    let (box_id, entry_id) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let (read, writer) = (SigningKey::from_bytes(&rand::random()), SigningKey::from_bytes(&rand::random()));
    let public = |key: &SigningKey| VLBytes::new(key.verifying_key().to_bytes().to_vec());
    let create = CreateBox { token: VLBytes::new(Vec::new()), box_id, read_public_key: public(&read) };
    connection.request(RequestType::CreateBox, &create, None).await.unwrap();
    let add = BoxWriter { box_id, writer: public(&writer) };
    connection.request(RequestType::AddBoxWriter, &add, Some(&read)).await.unwrap();
    let put = PutBoxEntry { box_id, entry_id, size: 1024 };
    let answer = connection.request(RequestType::PutBoxEntry, &put, Some(&writer)).await.unwrap();
    let url = String::from_utf8(BoxUrl::tls_deserialize_exact_bytes(&answer).unwrap().url.as_slice().to_vec()).unwrap();
    let delete = BoxEntryRef { box_id, entry_id };
    connection.request(RequestType::DeleteBoxEntry, &delete, Some(&writer)).await.unwrap();
    upload(&url, &[7; 1024]).await;
    let digest = sigilo_proto::token::sha256(&[&box_id[..], &entry_id[..]].concat());
    let object = format!("boxes/{}", digest.iter().map(|b| format!("{b:02x}")).collect::<String>());

    // A lock on the row stops the sweeper from forgetting it, after it has deleted the object: the order spec/05
    // §5.8 asks for, because forgetting first would let a new put's content be deleted with the old object.
    let mut hold = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM dead_objects WHERE object = $1 FOR KEY SHARE")
        .bind(&object)
        .execute(&mut *hold)
        .await
        .unwrap();
    day_of_last_deletion_comes(&pool, &object).await;
    until("the late upload is deleted", async || services.store.count("boxes/") == 0).await;
    let taken = connection.request(RequestType::PutBoxEntry, &put, Some(&writer)).await;
    assert!(matches!(taken, Err(Error::Server(Status::IdTaken))), "{taken:?}");
    hold.commit().await.unwrap();
    until("the entry is forgotten", async || !listed_as_dead(&pool, &object).await).await;
    connection.request(RequestType::PutBoxEntry, &put, Some(&writer)).await.unwrap();
}
