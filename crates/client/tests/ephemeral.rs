//! Ephemeral envelopes (spec/03 §3.1, spec/05 §5.4): signals that the delivery service keeps for seconds, that the
//! history doesn't keep, and that a device which wasn't listening never misses.

mod common;

use std::time::Duration;

use common::*;
use ed25519_dalek::SigningKey;
use sigilo_client::{Connection, Error};
use sigilo_proto::frames::{CreateQueue, Fetch, Items, Publish, RequestType, Status};
use sigilo_server::Limits;
use tls_codec::{DeserializeBytes, VLBytes};

fn limits(ephemeral_ttl: u64) -> Limits {
    Limits {
        queue_envelopes_per_minute: 1_000_000,
        queue_ephemeral_per_minute: 1_000_000,
        queue_reads_per_minute: 1_000_000,
        ephemeral_ttl,
        ..Limits::default()
    }
}

/// An envelope of `kind` in its smallest bucket. The server only looks at version, kind and size.
fn envelope(kind: u8, n: u8) -> Vec<u8> {
    [&[0u8, kind][..], &(2..256usize).map(|i| (i as u8).wrapping_mul(7).wrapping_add(n)).collect::<Vec<_>>()].concat()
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

async fn publish(c: &mut Connection, q: &Queue, kind: u8, n: u8, expires_in: u32) -> Result<Vec<u8>, Error> {
    let publish = Publish { queue_id: q.id, envelope: VLBytes::new(envelope(kind, n)), expires_in };
    c.request(RequestType::Publish, &publish, Some(&q.key)).await
}

/// The sequence numbers a reader that has read up to `after_seq` gets.
async fn fetch(c: &mut Connection, q: &Queue, after_seq: u64) -> Result<Vec<u64>, Error> {
    let body = c.request(RequestType::Fetch, &Fetch { id: q.id, after_seq, max: 100 }, Some(&q.key)).await?;
    Ok(Items::tls_deserialize_exact_bytes(&body).unwrap().items.iter().map(|i| i.seq).collect())
}

fn status(result: Result<impl Sized, Error>) -> Status {
    match result {
        Err(Error::Server(status)) => status,
        Err(other) => panic!("not a server answer: {other:?}"),
        Ok(_) => Status::Ok,
    }
}

const MESSAGE: u8 = 1;
const EPHEMERAL: u8 = 2;

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn an_ephemeral_envelope_goes_in_a_few_seconds_and_nobody_is_told_their_cursor_expired() {
    let s = services_with(limits(2), Some(Duration::from_millis(200))).await;
    let mut c = Connection::connect(&s.delivery).await.unwrap();
    let q = queue(&mut c).await;
    publish(&mut c, &q, EPHEMERAL, 1, 0).await.unwrap();
    publish(&mut c, &q, MESSAGE, 2, 0).await.unwrap();
    // A reader gets it while it lasts, in the queue's order.
    assert_eq!(fetch(&mut c, &q, 0).await.unwrap(), vec![1, 2]);

    tokio::time::sleep(Duration::from_secs(3)).await;
    // Gone, swept; and a reader that hadn't read anything isn't told it lost something.
    assert_eq!(fetch(&mut c, &q, 0).await.unwrap(), vec![2]);

    // An ordinary envelope with a short life that goes before it was read is another thing: that reader missed it.
    publish(&mut c, &q, MESSAGE, 3, 1).await.unwrap();
    publish(&mut c, &q, MESSAGE, 4, 0).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(status(fetch(&mut c, &q, 2).await), Status::CursorExpired);
    assert_eq!(fetch(&mut c, &q, 3).await.unwrap(), vec![4]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn an_ephemeral_envelope_is_never_kept_longer_than_the_operator_says() {
    let s = services_with(limits(2), None).await;
    let mut c = Connection::connect(&s.delivery).await.unwrap();
    let (long, short) = (queue(&mut c).await, queue(&mut c).await);
    // Asking for an hour gets the operator's seconds; asking for fewer seconds gets those.
    publish(&mut c, &long, EPHEMERAL, 1, 3600).await.unwrap();
    publish(&mut c, &short, EPHEMERAL, 2, 1).await.unwrap();
    assert_eq!(fetch(&mut c, &long, 0).await.unwrap().len(), 1);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(fetch(&mut c, &long, 0).await.unwrap().is_empty());
    assert!(fetch(&mut c, &short, 0).await.unwrap().is_empty());
    // Not an ephemeral kind in a message's place, nor the other way round: the kind says what it is.
    let rejected = c
        .request(
            RequestType::Publish,
            &Publish { queue_id: long.id, envelope: VLBytes::new(envelope(4, 3)), expires_in: 0 },
            Some(&long.key),
        )
        .await;
    assert_eq!(status(rejected), Status::EnvelopeRejected);
}

fn seconds_into_the_minute() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() % 60
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn signals_have_an_allowance_of_their_own() {
    let limits = Limits { queue_ephemeral_per_minute: 5, queue_envelopes_per_minute: 3, ..limits(60) };
    let s = services_with(limits, None).await;
    let mut c = Connection::connect(&s.delivery).await.unwrap();
    let q = queue(&mut c).await;
    // A window that doesn't roll over while the test runs.
    while !(5..30).contains(&seconds_into_the_minute()) {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    for n in 0..5 {
        publish(&mut c, &q, EPHEMERAL, n, 0).await.unwrap();
    }
    assert_eq!(status(publish(&mut c, &q, EPHEMERAL, 5, 0).await), Status::RateLimited);
    // They took nothing from the members' three messages a minute, and the messages take nothing from them.
    for n in 0..3 {
        publish(&mut c, &q, MESSAGE, n, 0).await.unwrap();
    }
    assert_eq!(status(publish(&mut c, &q, MESSAGE, 3, 0).await), Status::RateLimited);
    assert_eq!(status(publish(&mut c, &q, EPHEMERAL, 6, 0).await), Status::RateLimited);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_signal_reaches_the_group_and_leaves_no_trace_in_the_history() {
    let s = services_with(limits(60), None).await;
    let (mut ana, mut bruno) = (Person::new(&s, "ana").await, Person::new(&s, "bruno").await);
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno.user_id).await.unwrap();
    let bruno_group = bruno.join().await;

    ana.device.send_ephemeral(&mut ana.connection, &group, b"escribiendo").await.unwrap();
    let signal = bruno.receive(&bruno_group).await.unwrap();
    assert_eq!(signal.len(), 1);
    assert_eq!(
        (signal[0].sender, signal[0].content.as_slice(), signal[0].event),
        (ana.user_id, &b"escribiendo"[..], sigilo_client::Event::Ephemeral)
    );
    // Nobody keeps it, the sender included.
    assert!(bruno.device.history(&bruno_group).unwrap().is_empty());
    assert!(ana.device.history(&group).unwrap().is_empty());

    // An ordinary message in between works as always, and is the only thing in the history.
    ana.send(&group, b"hola").await;
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), vec![from(ana.user_id, b"hola")]);
    assert_eq!(bruno.device.history(&bruno_group).unwrap().len(), 1);

    // A subscriber is pushed it like anything else.
    bruno.device.subscribe(&mut bruno.connection, &bruno_group).await.unwrap();
    ana.device.send_ephemeral(&mut ana.connection, &group, b"visto").await.unwrap();
    let (queue, pushed) = bruno.device.next_event(&mut bruno.connection).await.unwrap();
    assert_eq!(queue, bruno_group);
    assert_eq!(pushed.len(), 1);
    assert_eq!(pushed[0].event, sigilo_client::Event::Ephemeral);

    // It has to fit the smallest buckets.
    let too_big = ana.device.send_ephemeral(&mut ana.connection, &group, &[7; 2000]).await;
    assert!(matches!(too_big, Err(Error::Mls(_))), "{too_big:?}");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_device_that_was_away_while_many_signals_came_and_went_still_reads_what_follows() {
    // The sender's ratchet moves on with every signal, and the device that didn't hear them sees it jump by far
    // more than the library's default of a thousand.
    let s = services_with(limits(1), Some(Duration::from_millis(200))).await;
    let (mut ana, mut bruno) = (Person::new(&s, "ana").await, Person::new(&s, "bruno").await);
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno.user_id).await.unwrap();
    let bruno_group = bruno.join().await;
    ana.send(&group, b"antes").await;
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), vec![from(ana.user_id, b"antes")]);

    for _ in 0..1100 {
        ana.device.send_ephemeral(&mut ana.connection, &group, b".").await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    ana.send(&group, b"despues").await;
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), vec![from(ana.user_id, b"despues")]);
    bruno.send(&bruno_group, b"gracias").await;
    assert_eq!(ana.receive(&group).await.unwrap(), vec![from(bruno.user_id, b"gracias")]);
}
