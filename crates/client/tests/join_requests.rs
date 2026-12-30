//! Join requests (spec/04 §4.8): a device that can't get back into a group by itself knocks, and a member adds it
//! once its user says so.

mod common;

use common::*;
use sigilo_client::{
    new_recovery_key, recovery_access, BoxReadAccess, BoxRestored, Connection, Device, Error, Event, Revocation,
};

struct Restored {
    restored: BoxRestored,
    connection: Connection,
    mailbox: [u8; 16],
    _dir: tempfile::TempDir,
}

/// Brings `access`'s box back on a new device, and gives it a mailbox for the Welcome it will ask for.
async fn restore(services: &Services, access: &BoxReadAccess) -> Restored {
    let dir = tempfile::tempdir().unwrap();
    let mut connection = Connection::connect(&services.delivery).await.unwrap();
    let mut restored =
        Device::restore(&dir.path().join("device.db"), &rand::random(), &mut connection, access, None).await.unwrap();
    let mailbox = restored.device.create_mailbox(&mut connection).await.unwrap();
    Restored { restored, connection, mailbox, _dir: dir }
}

/// Ana (the admin), Bruno and Carla in a group; Bruno and Carla each keep a box. Then Ana takes Carla out, which
/// rotates the queue key, so that nobody's box has the current secret.
struct Scene {
    services: Services,
    ana: Person,
    bruno: Person,
    group: Vec<u8>,
    bruno_box: BoxReadAccess,
    carla_box: BoxReadAccess,
}

async fn scene() -> Scene {
    let services = services().await;
    let (mut ana, mut bruno, mut carla) = (
        Person::new(&services, "ana").await,
        Person::new(&services, "bruno").await,
        Person::new(&services, "carla").await,
    );
    ana.device.create_self_group(&mut ana.connection).await.unwrap();
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno.user_id).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, carla.user_id).await.unwrap();
    bruno.join().await;
    carla.join().await;
    let mut boxes = Vec::new();
    for person in [&mut bruno, &mut carla] {
        person.device.keep_identity_key(&person.identity).unwrap();
        let access = recovery_access(&new_recovery_key()).unwrap();
        person.device.create_box(&mut person.connection, &access).await.unwrap();
        person.device.back_up(&mut person.connection).await.unwrap();
        boxes.push(access);
    }
    ana.device.remove(&mut ana.connection, &group, carla.user_id, None).await.unwrap();
    // Bruno's group moves on with the new key; his box still has the old one.
    bruno.receive(&group).await.unwrap();
    let carla_box = boxes.pop().unwrap();
    Scene { services, ana, bruno, group, bruno_box: boxes.pop().unwrap(), carla_box }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_device_the_box_can_not_bring_back_asks_and_a_member_adds_it_when_the_user_says_so() {
    let mut s = scene().await;
    let mut new = restore(&s.services, &s.bruno_box).await;
    let skipped = new.restored.skipped.clone();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].queue_id, s.ana.device.queue_id(&s.group).unwrap());
    let id = new.restored.device.device_id();
    // The device keeps what it takes to ask, until it has.
    assert_eq!(new.restored.device.pending_join_requests().unwrap(), skipped);
    new.restored
        .device
        .request_to_join(&mut new.connection, new.mailbox, skipped[0].queue_id, &skipped[0].knock_key, &[])
        .await
        .unwrap();
    assert!(new.restored.device.pending_join_requests().unwrap().is_empty());

    // Only a member that may add users keeps it, and shows it: Bruno's other device may not, under this policy.
    assert!(s.bruno.receive(&s.group).await.unwrap().is_empty());
    assert!(s.bruno.device.join_requests().unwrap().is_empty());
    // Ana's `receive` tells her: nothing in it but who asks.
    let told = s.ana.receive(&s.group).await.unwrap();
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!((told[0].sender, told[0].device_id, told[0].event), (s.bruno.user_id, id, Event::JoinRequest));
    assert!(told[0].content.is_empty());
    let requests = s.ana.device.join_requests().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!((requests[0].user_id, requests[0].device_id), (s.bruno.user_id, id));
    assert!(requests[0].replaces.is_empty());
    // Nothing was added: the user hasn't answered.
    assert!(new.restored.device.join(&mut new.connection, new.mailbox).await.unwrap().is_empty());

    s.ana.device.accept_join_request(&s.ana.directory, &mut s.ana.connection, &s.group, id).await.unwrap();
    assert!(s.ana.device.join_requests().unwrap().is_empty());
    assert_eq!(new.restored.device.join(&mut new.connection, new.mailbox).await.unwrap(), vec![s.group.clone()]);

    // Everybody talks again, and the group saw an ordinary Add.
    new.restored.device.send(&mut new.connection, &s.group, b"ya estoy").await.unwrap();
    assert_eq!(s.ana.receive(&s.group).await.unwrap(), vec![from(s.bruno.user_id, b"ya estoy")]);
    s.ana.send(&s.group, b"bienvenido").await;
    assert_eq!(
        new.restored.device.receive(&mut new.connection, &s.group).await.unwrap(),
        vec![from(s.ana.user_id, b"bienvenido")]
    );
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_user_can_say_no_and_nothing_is_added() {
    let mut s = scene().await;
    let mut new = restore(&s.services, &s.bruno_box).await;
    let queue = new.restored.skipped[0].clone();
    let id = new.restored.device.device_id();
    new.restored
        .device
        .request_to_join(&mut new.connection, new.mailbox, queue.queue_id, &queue.knock_key, &[])
        .await
        .unwrap();
    s.ana.receive(&s.group).await.unwrap();
    assert_eq!(s.ana.device.join_requests().unwrap().len(), 1);

    s.ana.device.decline_join_request(&s.group, id).unwrap();
    assert!(s.ana.device.join_requests().unwrap().is_empty());
    let refused = s.ana.device.accept_join_request(&s.ana.directory, &mut s.ana.connection, &s.group, id).await;
    assert!(matches!(refused, Err(Error::Refused("no such join request"))), "{refused:?}");
    assert!(new.restored.device.join(&mut new.connection, new.mailbox).await.unwrap().is_empty());
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_devices_a_request_replaces_go_out_first_in_a_commit_of_their_own() {
    let mut s = scene().await;
    // Bruno's phone was stolen: his identity key signs its revocation, and the new device carries it.
    let revocation = Revocation::sign(&s.bruno.identity, s.bruno.user_id, s.bruno.device.device_id(), 1_700_000_000);
    let mut new = restore(&s.services, &s.bruno_box).await;
    let queue = new.restored.skipped[0].clone();
    let id = new.restored.device.device_id();
    new.restored
        .device
        .request_to_join(&mut new.connection, new.mailbox, queue.queue_id, &queue.knock_key, &[revocation])
        .await
        .unwrap();
    s.ana.receive(&s.group).await.unwrap();
    let requests = s.ana.device.join_requests().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].replaces, vec![s.bruno.device.device_id()]);

    s.ana.device.accept_join_request(&s.ana.directory, &mut s.ana.connection, &s.group, id).await.unwrap();
    // The stolen phone is out; the new one is in.
    let phone = s.bruno.receive(&s.group).await;
    assert!(matches!(phone, Err(Error::Removed)), "{phone:?}");
    assert_eq!(new.restored.device.join(&mut new.connection, new.mailbox).await.unwrap(), vec![s.group.clone()]);
    new.restored.device.send(&mut new.connection, &s.group, b"con otro telefono").await.unwrap();
    assert_eq!(s.ana.receive(&s.group).await.unwrap(), vec![from(s.bruno.user_id, b"con otro telefono")]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_knock_whose_tokens_are_too_young_builds_nothing() {
    let s = scene().await;
    let (dir, key) = (tempfile::tempdir().unwrap(), [9u8; 32]);
    let path = dir.path().join("device.db");
    let mut connection = Connection::connect(&s.services.delivery).await.unwrap();
    let mut restored = Device::restore(&path, &key, &mut connection, &s.bruno_box, None).await.unwrap();
    let mailbox = restored.device.create_mailbox(&mut connection).await.unwrap();
    let queue = restored.skipped[0].clone();
    // It has a token, and it isn't old enough yet.
    restored.device.set_token_min_age(1_000_000);
    let db = || {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.pragma_update(None, "key", format!("x'{}'", key.map(|b| format!("{b:02x}")).concat())).unwrap();
        db
    };
    db().execute("INSERT INTO tokens VALUES (x'00', strftime('%s', 'now'))", []).unwrap();
    let key_packages =
        || db().query_row("SELECT count(*) FROM openmls_key_packages", [], |r| r.get::<_, i64>(0)).unwrap();
    let before = key_packages();
    for _ in 0..3 {
        let refused =
            restored.device.request_to_join(&mut connection, mailbox, queue.queue_id, &queue.knock_key, &[]).await;
        assert!(matches!(refused, Err(Error::NoToken)), "{refused:?}");
    }
    assert_eq!(key_packages(), before);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_request_that_fails_when_it_is_accepted_is_not_the_users_no() {
    let mut s = scene().await;
    let mut new = restore(&s.services, &s.bruno_box).await;
    let queue = new.restored.skipped[0].clone();
    let id = new.restored.device.device_id();
    // Whoever holds the knock key can word a request that doesn't hold: a revocation nobody signed.
    let doctored = Revocation::sign(
        &ed25519_dalek::SigningKey::from_bytes(&rand::random()),
        s.bruno.user_id,
        s.bruno.device.device_id(),
        1_700_000_000,
    );
    new.restored
        .device
        .request_to_join(&mut new.connection, new.mailbox, queue.queue_id, &queue.knock_key, &[doctored])
        .await
        .unwrap();
    s.ana.receive(&s.group).await.unwrap();
    assert_eq!(s.ana.device.join_requests().unwrap().len(), 1);
    let refused = s.ana.device.accept_join_request(&s.ana.directory, &mut s.ana.connection, &s.group, id).await;
    assert!(matches!(refused, Err(Error::Refused("a revocation in the request doesn't verify"))), "{refused:?}");
    assert!(s.ana.device.join_requests().unwrap().is_empty());

    // The device itself did nothing wrong: its next request, as it makes it, is kept.
    new.restored
        .device
        .request_to_join(&mut new.connection, new.mailbox, queue.queue_id, &queue.knock_key, &[])
        .await
        .unwrap();
    s.ana.receive(&s.group).await.unwrap();
    assert_eq!(s.ana.device.join_requests().unwrap().len(), 1);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_user_whose_last_device_was_taken_out_for_being_revoked_can_ask_again() {
    let mut s = scene().await;
    let revocation = Revocation::sign(&s.bruno.identity, s.bruno.user_id, s.bruno.device.device_id(), 1_700_000_000);
    s.ana.device.remove_revoked(&mut s.ana.connection, &s.group, &revocation).await.unwrap();

    // Bruno has no leaf now, and Ana took the last one out for a revoked device: that is the exception.
    let mut new = restore(&s.services, &s.bruno_box).await;
    let queue = new.restored.skipped[0].clone();
    let id = new.restored.device.device_id();
    new.restored
        .device
        .request_to_join(&mut new.connection, new.mailbox, queue.queue_id, &queue.knock_key, &[])
        .await
        .unwrap();
    s.ana.receive(&s.group).await.unwrap();
    assert_eq!(s.ana.device.join_requests().unwrap().len(), 1);
    s.ana.device.accept_join_request(&s.ana.directory, &mut s.ana.connection, &s.group, id).await.unwrap();
    assert_eq!(new.restored.device.join(&mut new.connection, new.mailbox).await.unwrap(), vec![s.group.clone()]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn requests_that_fail_a_check_are_ignored() {
    let mut s = scene().await;

    // Carla was taken out of the group, not revoked: her new device has the knock key and nothing else.
    let mut carla = restore(&s.services, &s.carla_box).await;
    let queue = carla.restored.skipped[0].clone();
    carla
        .restored
        .device
        .request_to_join(&mut carla.connection, carla.mailbox, queue.queue_id, &queue.knock_key, &[])
        .await
        .unwrap();

    // Someone with Bruno's user ID and an identity key of their own.
    let dir = tempfile::tempdir().unwrap();
    let mut mallory = Device::create(
        &dir.path().join("device.db"),
        &rand::random(),
        &ed25519_dalek::SigningKey::from_bytes(&rand::random()),
        s.bruno.user_id,
    )
    .unwrap();
    let mut connection = Connection::connect(&s.services.delivery).await.unwrap();
    let mailbox = mallory.create_mailbox(&mut connection).await.unwrap();
    mallory.request_to_join(&mut connection, mailbox, queue.queue_id, &queue.knock_key, &[]).await.unwrap();

    // A request for a device the group has: Bruno's own phone, asking again.
    let mailbox = s.bruno.mailbox;
    s.bruno
        .device
        .request_to_join(&mut s.bruno.connection, mailbox, queue.queue_id, &queue.knock_key, &[])
        .await
        .unwrap();

    // A request sealed with a key that isn't the knock key.
    let mut c = Connection::connect(&s.services.delivery).await.unwrap();
    mallory.request_to_join(&mut c, mailbox, queue.queue_id, &[7; 32], &[]).await.unwrap();

    // A valid device of Bruno's that asks to take out a device of Ana's.
    let mut bruno_again = restore(&s.services, &s.bruno_box).await;
    let foreign = Revocation::sign(
        &ed25519_dalek::SigningKey::from_bytes(&rand::random()),
        s.ana.user_id,
        s.ana.device.device_id(),
        1_700_000_000,
    );
    bruno_again
        .restored
        .device
        .request_to_join(&mut bruno_again.connection, bruno_again.mailbox, queue.queue_id, &queue.knock_key, &[foreign])
        .await
        .unwrap();

    // Nothing was kept, so nothing is told either.
    assert!(s.ana.receive(&s.group).await.unwrap().is_empty());
    assert!(s.ana.device.join_requests().unwrap().is_empty(), "{:?}", s.ana.device.join_requests());
    // Ana's own group still works.
    s.ana.send(&s.group, b"sigo").await;
    assert_eq!(s.bruno.receive(&s.group).await.unwrap(), vec![from(s.ana.user_id, b"sigo")]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_device_that_was_in_the_group_and_was_taken_out_is_not_asked_for_again() {
    use sigilo_client::{read_box, BoxEntryType};
    use sigilo_proto::backup::BoxGroupBody;
    use tls_codec::DeserializeBytes;

    let mut s = scene().await;
    // Bruno's tablet is added to the group, writes its secrets to the box, and Ana takes it out.
    let mut tablet = s.bruno.another_device(&s.services, "tablet").await;
    s.ana.device.add_user(&s.ana.directory, &mut s.ana.connection, &s.group, s.bruno.user_id).await.unwrap();
    assert_eq!(tablet.join().await, s.group);
    let tablet_id = tablet.device.device_id();
    s.ana.device.remove(&mut s.ana.connection, &s.group, s.bruno.user_id, Some(tablet_id)).await.unwrap();

    // Bruno's phone, that has the read key, finds the group's address in the box.
    let items = read_box(&mut s.bruno.connection, &s.bruno_box).await.unwrap();
    let body = items
        .iter()
        .filter(|i| i.entry_type == BoxEntryType::Group)
        .find_map(|i| BoxGroupBody::tls_deserialize_exact_bytes(&i.body).ok())
        .unwrap();
    assert_eq!(body.queue_id, s.ana.device.queue_id(&s.group).unwrap());
    tablet
        .device
        .request_to_join(&mut tablet.connection, tablet.mailbox, body.queue_id, &body.knock_key, &[])
        .await
        .unwrap();
    s.ana.receive(&s.group).await.unwrap();
    assert!(s.ana.device.join_requests().unwrap().is_empty(), "{:?}", s.ana.device.join_requests());
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_request_is_asked_again_until_the_device_is_in_and_the_member_keeps_one() {
    let mut s = scene().await;
    let mut new = restore(&s.services, &s.bruno_box).await;
    // No time between knocks, so that the next one is due at once.
    new.restored.device.set_knock_every(0);
    let (queue, id) = (new.restored.skipped[0].clone(), new.restored.device.device_id());
    for _ in 0..2 {
        assert_eq!(new.restored.device.pending_join_requests().unwrap(), vec![queue.clone()]);
        new.restored
            .device
            .request_to_join(&mut new.connection, new.mailbox, queue.queue_id, &queue.knock_key, &[])
            .await
            .unwrap();
    }
    // Two knocks, one request: the second takes the first's place.
    s.ana.receive(&s.group).await.unwrap();
    assert_eq!(s.ana.device.join_requests().unwrap().len(), 1);

    s.ana.device.accept_join_request(&s.ana.directory, &mut s.ana.connection, &s.group, id).await.unwrap();
    assert_eq!(new.restored.device.join(&mut new.connection, new.mailbox).await.unwrap(), vec![s.group.clone()]);
    // It is in the group: nothing is left to ask, though nothing says it isn't due.
    assert!(new.restored.device.pending_join_requests().unwrap().is_empty());
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_knock_is_not_sent_again_before_its_time_and_not_after_the_last_try() {
    let s = scene().await;
    let mut new = restore(&s.services, &s.bruno_box).await;
    let queue = new.restored.skipped[0].clone();
    // The default wait is days: right after a knock there is nothing to send, so a restart spends no token.
    assert_eq!(new.restored.device.pending_join_requests().unwrap().len(), 1);
    new.restored
        .device
        .request_to_join(&mut new.connection, new.mailbox, queue.queue_id, &queue.knock_key, &[])
        .await
        .unwrap();
    assert!(new.restored.device.pending_join_requests().unwrap().is_empty());
    assert!(new.restored.device.abandoned_join_requests().unwrap().is_empty());

    // Nobody answers: it knocks as many times as it will, and then gives up, once.
    new.restored.device.set_knock_every(0);
    let mut knocks = 1;
    while !new.restored.device.pending_join_requests().unwrap().is_empty() {
        assert!(knocks < 20, "it never gives up");
        new.restored
            .device
            .request_to_join(&mut new.connection, new.mailbox, queue.queue_id, &queue.knock_key, &[])
            .await
            .unwrap();
        knocks += 1;
    }
    // The first knock and five more.
    assert_eq!(knocks, 6);
    assert_eq!(new.restored.device.abandoned_join_requests().unwrap(), vec![queue.queue_id]);
    // It stays on the list, for an application that wasn't listening, until the device is in the group.
    assert_eq!(new.restored.device.abandoned_join_requests().unwrap(), vec![queue.queue_id]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_device_the_user_said_no_to_is_not_kept_again_by_its_next_knock() {
    let mut s = scene().await;
    let mut new = restore(&s.services, &s.bruno_box).await;
    new.restored.device.set_knock_every(0);
    let (queue, id) = (new.restored.skipped[0].clone(), new.restored.device.device_id());
    new.restored
        .device
        .request_to_join(&mut new.connection, new.mailbox, queue.queue_id, &queue.knock_key, &[])
        .await
        .unwrap();
    s.ana.receive(&s.group).await.unwrap();
    assert_eq!(s.ana.device.join_requests().unwrap().len(), 1);
    s.ana.device.decline_join_request(&s.group, id).unwrap();

    new.restored
        .device
        .request_to_join(&mut new.connection, new.mailbox, queue.queue_id, &queue.knock_key, &[])
        .await
        .unwrap();
    s.ana.receive(&s.group).await.unwrap();
    assert!(s.ana.device.join_requests().unwrap().is_empty());
}
