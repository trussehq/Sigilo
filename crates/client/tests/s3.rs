//! The delivery service on a real S3-compatible storage. `scripts/test-store.sh` starts one.

mod common;

use std::{sync::Arc, time::Duration};

use common::*;
use sigilo_client::{attachment_url, new_recovery_key, read_box, recovery_access, Connection};
use sigilo_server::{Limits, ObjectStore, S3Config, S3Store};
use sqlx::PgPool;

fn store() -> S3Store {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name}"));
    S3Store::new(S3Config {
        endpoint: var("SIGILO_TEST_S3_ENDPOINT"),
        internal_endpoint: None,
        bucket: "sigilo-test".into(),
        region: "garage".into(),
        access_key: var("SIGILO_TEST_S3_ACCESS_KEY"),
        secret_key: var("SIGILO_TEST_S3_SECRET_KEY"),
    })
    .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres and an S3 storage: set SIGILO_TEST_DATABASE_URL and SIGILO_TEST_S3_*"]
async fn a_real_storage_takes_exactly_what_was_declared_and_forgets_what_expired() {
    let services = services_on(Some(Arc::new(store())), Limits::default(), Some(Duration::from_millis(200))).await;
    let pool = PgPool::connect(&std::env::var("SIGILO_TEST_DATABASE_URL").unwrap()).await.unwrap();
    let mut ana = Person::new(&services, "ana").await;
    let attachment = ana.device.create_attachment(&mut ana.connection, 1024, 0).await.unwrap();

    // Not a byte more or less than was declared, so the room that was counted is the room taken.
    let http = reqwest::Client::new();
    for len in [1023, 1025, 4096] {
        let put = http.put(&attachment.upload_url).body(vec![7; len]).send().await.unwrap();
        assert!(put.status().is_client_error(), "{len} bytes: {}", put.status());
    }
    http.put(&attachment.upload_url).body(vec![7; 1024]).send().await.unwrap().error_for_status().unwrap();

    let mut reader = Connection::connect(&services.delivery).await.unwrap();
    let url = attachment_url(&mut reader, attachment.id).await.unwrap();
    assert_eq!(http.get(&url).send().await.unwrap().bytes().await.unwrap().as_ref(), [7; 1024]);

    // The backup box, written and read the way the SDK does it.
    ana.device.keep_identity_key(&ana.identity).unwrap();
    let access = recovery_access(&new_recovery_key()).unwrap();
    ana.device.create_box(&mut ana.connection, &access).await.unwrap();
    let written = ana.device.back_up(&mut ana.connection).await.unwrap();
    assert!(written > 0);
    assert_eq!(read_box(&mut reader, &access).await.unwrap().len(), written);

    // What expires is deleted from the storage: the URL that was good a moment ago finds nothing.
    sqlx::query("UPDATE attachments SET expires_at = 1 WHERE attachment_id = $1")
        .bind(&attachment.id[..])
        .execute(&pool)
        .await
        .unwrap();
    for _ in 0..50 {
        if http.get(&url).send().await.unwrap().status() == 404 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(http.get(&url).send().await.unwrap().status(), 404);

    // Deleting what isn't there is fine.
    assert!(store().delete("attachments/nothing").await.is_ok());
}
