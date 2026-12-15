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
