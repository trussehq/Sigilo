//! Anonymous tokens (spec/07): a queue or a mailbox costs one, the issuer counts them per user and the delivery
//! service can't tell whose they are.

mod common;

use common::*;
use ed25519_dalek::SigningKey;
use sigilo_client::{Connection, Device, Error, Issuer};
use sigilo_proto::{
    frames::{CreateQueue, RequestType, Status},
    token::TokenKey,
};
use tls_codec::VLBytes;

fn issuer(services: &TokenServices, subject: &str, origin: &str) -> Issuer {
    Issuer::new(&services.issuer, &services.host.token(subject, false), ISSUER_NAME, origin)
}

/// A token of `issuer`, made for `key`, as bytes.
async fn token(issuer: &Issuer, key: &TokenKey) -> Vec<u8> {
    let (request, pending) = key.request(issuer.challenge_digest()).unwrap();
    let response = issuer.issue(&[request]).await.unwrap().remove(0);
    pending.finalize(key, &response).unwrap().to_bytes()
}

fn create_queue(token: Vec<u8>, id: [u8; 16]) -> CreateQueue {
    let key = SigningKey::from_bytes(&rand::random()).verifying_key().to_bytes().to_vec();
    CreateQueue { token: VLBytes::new(token), queue_id: id, auth_public_key: VLBytes::new(key) }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn queues_and_mailboxes_cost_one_anonymous_token_each() {
    let services = token_services(4).await;
    let ana = issuer(&services, &format!("ana-{}", rand::random::<u32>()), ORIGIN_NAME);
    let dir = tempfile::tempdir().unwrap();
    let identity = SigningKey::from_bytes(&rand::random());
    let mut device = Device::create(&dir.path().join("d.db"), &rand::random(), &identity, [1; 16]).unwrap();
    let mut connection = Connection::connect(&services.delivery).await.unwrap();

    // Without a token there are no mailboxes.
    assert!(matches!(device.create_mailbox(&mut connection).await, Err(Error::NoToken)));

    // Tokens wait before they're spent, so that fetching and spending can't be matched by time.
    device.fetch_tokens(&ana, 3).await.unwrap();
    assert_eq!(device.tokens().unwrap(), 3);
    assert!(matches!(device.create_mailbox(&mut connection).await, Err(Error::NoToken)));
    assert_eq!(device.tokens().unwrap(), 3);

    device.set_token_min_age(0);
    device.create_mailbox(&mut connection).await.unwrap();
    assert_eq!(device.tokens().unwrap(), 2);
    device.create_group(&mut connection).await.unwrap();
    assert_eq!(device.tokens().unwrap(), 1);

    // The issuer counts per user and day: 3 of 4 are gone.
    let refused = device.fetch_tokens(&ana, 2).await;
    assert!(matches!(refused, Err(Error::Issuer(429, _))), "{refused:?}");
    device.fetch_tokens(&ana, 1).await.unwrap();
    assert_eq!(device.tokens().unwrap(), 2);
    assert!(matches!(device.fetch_tokens(&ana, 1).await, Err(Error::Issuer(429, _))));

    // Someone else's JWT, or none, gets nothing.
    let stranger = Issuer::new(&services.issuer, "not a jwt", ISSUER_NAME, ORIGIN_NAME);
    assert!(matches!(device.fetch_tokens(&stranger, 1).await, Err(Error::Issuer(401, _))));

    // What the delivery service checks, with tokens made by hand for another user.
    let ids: [[u8; 16]; 4] = rand::random();
    let bruno = issuer(&services, &format!("bruno-{}", rand::random::<u32>()), ORIGIN_NAME);
    let key = bruno.keys().await.unwrap().remove(0).key;
    let good = token(&bruno, &key).await;
    let ok = connection.request(RequestType::CreateQueue, &create_queue(good.clone(), ids[0]), None).await;
    assert!(ok.is_ok(), "{ok:?}");
    // Spent: the same token doesn't buy a second queue.
    let again = connection.request(RequestType::CreateQueue, &create_queue(good, ids[1]), None).await;
    assert!(matches!(again, Err(Error::Server(Status::BadToken))), "{again:?}");

    // A forged token, a token for another service and no token at all.
    let mut forged = token(&bruno, &key).await;
    *forged.last_mut().unwrap() ^= 1;
    let other = issuer(&services, &format!("bruno-{}", rand::random::<u32>()), "another.test");
    let for_another = token(&other, &key).await;
    for bad in [forged, for_another, Vec::new()] {
        let refused = connection.request(RequestType::CreateQueue, &create_queue(bad, ids[2]), None).await;
        assert!(matches!(refused, Err(Error::Server(Status::BadToken))), "{refused:?}");
    }

    // A request that fails for another reason doesn't spend the token.
    let kept = token(&bruno, &key).await;
    let taken = connection.request(RequestType::CreateQueue, &create_queue(kept.clone(), ids[0]), None).await;
    assert!(matches!(taken, Err(Error::Server(Status::IdTaken))), "{taken:?}");
    let ok = connection.request(RequestType::CreateQueue, &create_queue(kept, ids[3]), None).await;
    assert!(ok.is_ok(), "{ok:?}");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_hosts_policy_can_refuse_a_user_or_give_them_another_quota() {
    use std::time::Duration;
    let key = b"shared with the host".to_vec();
    let host_url = fake_host(key.clone(), |request| {
        assert_eq!(request["action"], "issue_tokens");
        let subject = request["requester"].as_str().unwrap();
        match subject.split('-').next().unwrap() {
            "ana" => serde_json::json!({ "allow": true, "quota": 2 }),
            "bruno" => serde_json::json!({ "allow": true }),
            _ => serde_json::json!({ "allow": false }),
        }
    })
    .await;
    let policy = sigilo_webhook::Webhook::new(&host_url, key, Duration::from_secs(2));
    let (url, host) = issuer_only(5, Some(policy)).await;
    let who = |name: &str| {
        Issuer::new(&url, &host.token(&format!("{name}-{}", rand::random::<u32>()), false), ISSUER_NAME, ORIGIN_NAME)
    };
    let dir = tempfile::tempdir().unwrap();
    let mut device =
        Device::create(&dir.path().join("d.db"), &rand::random(), &SigningKey::from_bytes(&rand::random()), [1; 16])
            .unwrap();

    // The host's quota replaces the configured one, whichever way it goes.
    let ana = who("ana");
    device.fetch_tokens(&ana, 2).await.unwrap();
    assert!(matches!(device.fetch_tokens(&ana, 1).await, Err(Error::Issuer(429, _))));
    let bruno = who("bruno");
    device.fetch_tokens(&bruno, 5).await.unwrap();
    assert!(matches!(device.fetch_tokens(&bruno, 1).await, Err(Error::Issuer(429, _))));
    // The host says no.
    let refused = device.fetch_tokens(&who("mallory"), 1).await;
    assert!(matches!(refused, Err(Error::Issuer(403, _))), "{refused:?}");

    // A host that is down, or whose key isn't ours, doesn't answer yes.
    for policy in [
        sigilo_webhook::Webhook::new("http://127.0.0.1:1/", b"k".to_vec(), Duration::from_secs(1)),
        sigilo_webhook::Webhook::new(&host_url, b"another key".to_vec(), Duration::from_secs(1)),
    ] {
        let (url, host) = issuer_only(5, Some(policy)).await;
        let issuer = Issuer::new(&url, &host.token("ana-x", false), ISSUER_NAME, ORIGIN_NAME);
        let refused = device.fetch_tokens(&issuer, 1).await;
        assert!(matches!(refused, Err(Error::Issuer(403, _))), "{refused:?}");
    }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn an_issuer_cant_give_one_user_a_key_the_others_dont_see() {
    let (honest, host) = issuer_only(5, None).await;
    let mirror = start_mirror(&honest).await;
    let dir = tempfile::tempdir().unwrap();
    let mut device =
        Device::create(&dir.path().join("d.db"), &rand::random(), &SigningKey::from_bytes(&rand::random()), [1; 16])
            .unwrap();
    let subject = format!("ana-{}", rand::random::<u32>());
    let through_mirror =
        |url: &str| Issuer::new(url, &host.token(&subject, false), ISSUER_NAME, ORIGIN_NAME).with_key_source(&mirror);

    // The mirror serves the issuer's own list, and tokens made with it work.
    let direct = Issuer::new(&honest, "", ISSUER_NAME, ORIGIN_NAME).keys().await.unwrap();
    let mirrored = through_mirror(&honest).keys().await.unwrap();
    assert_eq!(direct.len(), 1);
    assert_eq!(direct[0].key.key_id(), mirrored[0].key.key_id());
    device.fetch_tokens(&through_mirror(&honest), 1).await.unwrap();
    assert_eq!(device.tokens().unwrap(), 1);

    // An issuer that answers this user with a key of its own signs with something the mirror never showed:
    // the token doesn't come out, so the user can't be picked out later by the key they spend.
    let (rogue, _) = issuer_only(5, None).await;
    let rogue_issuer =
        Issuer::new(&rogue, &host.token(&subject, false), ISSUER_NAME, ORIGIN_NAME).with_key_source(&mirror);
    assert!(device.fetch_tokens(&rogue_issuer, 1).await.is_err());
    assert_eq!(device.tokens().unwrap(), 1);

    // A directory that doesn't mirror says so, instead of passing off an empty list.
    let plain = services().await;
    let refused = Issuer::new(&plain.directory, "", ISSUER_NAME, ORIGIN_NAME).keys().await;
    assert!(matches!(refused, Err(Error::Issuer(404, _))), "{:?}", refused.err());
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_knock_and_an_attachment_cost_a_token_each() {
    use sigilo_proto::envelope::{seal, Kind};

    let services = token_services(10).await;
    let ana = issuer(&services, &format!("ana-{}", rand::random::<u32>()), ORIGIN_NAME);
    let dir = tempfile::tempdir().unwrap();
    let mut device =
        Device::create(&dir.path().join("d.db"), &rand::random(), &SigningKey::from_bytes(&rand::random()), [1; 16])
            .unwrap();
    let mut connection = Connection::connect(&services.delivery).await.unwrap();
    device.fetch_tokens(&ana, 6).await.unwrap();
    device.set_token_min_age(0);
    let group = device.create_group(&mut connection).await.unwrap();
    let queue = device.queue_id(&group).unwrap();
    assert_eq!(device.tokens().unwrap(), 5);

    let crypto = openmls_libcrux_crypto::CryptoProvider::new().unwrap();
    let envelope = |kind, queue: &[u8; 16]| seal(&crypto, kind, &[7; 32], queue, rand::random(), b"hello").unwrap();
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&database).await.unwrap();
    let stored = |queue: [u8; 16]| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM queue_items WHERE queue_id = $1 AND get_byte(envelope, 1) = 6",
            )
            .bind(&queue[..])
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    // A knock lands in the queue as a join request, and costs a token.
    device.knock(&mut connection, queue, &envelope(Kind::JoinRequest, &queue)).await.unwrap();
    assert_eq!((stored(queue).await, device.tokens().unwrap()), (1, 4));

    // On a queue that doesn't exist it answers the same, and the token is gone all the same.
    let nowhere: [u8; 16] = rand::random();
    device.knock(&mut connection, nowhere, &envelope(Kind::JoinRequest, &nowhere)).await.unwrap();
    assert_eq!((stored(nowhere).await, device.tokens().unwrap()), (0, 3));

    // Only a join request can knock, and a refused knock leaves the token unspent.
    let wrong = device.knock(&mut connection, queue, &envelope(Kind::Message, &queue)).await;
    assert!(matches!(wrong, Err(Error::Server(Status::EnvelopeRejected))), "{wrong:?}");
    assert_eq!((stored(queue).await, device.tokens().unwrap()), (1, 3));

    // An attachment gets its two URLs from the object storage, and costs a token.
    let attachment = device.create_attachment(&mut connection, 1 << 20, 3600).await.unwrap();
    assert!(attachment.upload_url.contains("/attachments/"), "{attachment:?}");
    // The content goes to the storage and comes back from it; the delivery service never sees it.
    let client = reqwest::Client::new();
    client.put(&attachment.upload_url).body(b"sealed".to_vec()).send().await.unwrap().error_for_status().unwrap();
    assert_eq!(client.get(&attachment.download_url).send().await.unwrap().bytes().await.unwrap().as_ref(), b"sealed");
    assert_eq!(device.tokens().unwrap(), 2);

    // The size is a power of two between 1 KiB and 1 GiB; a request that fails keeps its token.
    assert!(matches!(device.create_attachment(&mut connection, 3000, 0).await, Err(Error::Refused(_))));
    for size in [512, 1 << 31] {
        let too = device.create_attachment(&mut connection, size, 0).await;
        assert!(matches!(too, Err(Error::Server(Status::Malformed))), "{too:?}");
    }
    assert_eq!(device.tokens().unwrap(), 2);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn when_the_issuers_key_retires_its_tokens_stop_and_its_spent_set_goes() {
    let services = token_services(5).await;
    let ana = issuer(&services, &format!("ana-{}", rand::random::<u32>()), ORIGIN_NAME);
    let dir = tempfile::tempdir().unwrap();
    let mut device =
        Device::create(&dir.path().join("d.db"), &rand::random(), &SigningKey::from_bytes(&rand::random()), [1; 16])
            .unwrap();
    let mut connection = Connection::connect(&services.delivery).await.unwrap();
    device.fetch_tokens(&ana, 2).await.unwrap();
    device.set_token_min_age(0);
    device.create_mailbox(&mut connection).await.unwrap();
    let old = Issuer::new(&services.issuer, "", ISSUER_NAME, ORIGIN_NAME).keys().await.unwrap()[0].key.key_id();
    let spent = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM spent_tokens WHERE token_key_id = $1")
            .bind(&old[..])
            .fetch_one(&services.pool)
            .await
            .unwrap()
    };
    assert_eq!(spent().await, 1);

    // The issuer moves to another key: the delivery service takes the new list, and the old set is deleted.
    let another = sigilo_proto::token::IssuerKey::generate().unwrap();
    services.policy.set_keys(&services.pool, vec![another.public().clone()]).await.unwrap();
    assert_eq!(spent().await, 0);
    let refused = device.create_mailbox(&mut connection).await;
    assert!(matches!(refused, Err(Error::Server(Status::BadToken))), "{refused:?}");

    // An empty list, as a bad answer would give, changes nothing.
    services.policy.set_keys(&services.pool, Vec::new()).await.unwrap();
    device.fetch_tokens(&ana, 0).await.unwrap();
}
