//! A user's own devices (spec/01 §1.4, §1.5 and §1.7): approving a new one, the self group, and putting a
//! device back in a group it lost.

mod common;

use common::*;
use ed25519_dalek::SigningKey;
use sigilo_client::{Connection, Device, DeviceApprovalRequest, Directory, Error};

/// A second device of `phone`'s user, approved from the phone as in spec/01 §1.4 and added to the self group.
async fn enroll(services: &Services, phone: &mut Person) -> Person {
    let dir = tempfile::tempdir().unwrap();
    let (path, key) = (dir.path().join("device.db"), rand::random::<[u8; 32]>());
    let request = Device::request_approval(&path, &key, phone.user_id).unwrap();
    // Asking again, as after a restart, gives the same request.
    assert_eq!(Device::request_approval(&path, &key, phone.user_id).unwrap(), request);
    // The QR code carries bytes.
    let request = DeviceApprovalRequest::from_bytes(&request.to_bytes()).unwrap();

    // Until the phone approves it, the new device has no credential.
    let directory = Directory::new(&services.directory, &services.host.token(&phone.subject, false));
    assert!(matches!(Device::finish_enrollment(&path, &key, &directory).await, Err(Error::Refused(_))));
    phone.device.approve_device(&phone.directory, &phone.identity, &request).await.unwrap();
    let mut device = Device::finish_enrollment(&path, &key, &directory).await.unwrap();

    let mut connection = Connection::connect(&services.delivery).await.unwrap();
    let mailbox = device.create_mailbox(&mut connection).await.unwrap();
    device.upload_key_packages(&directory, mailbox, 3).await.unwrap();
    let own = phone.device.self_group().unwrap().unwrap();
    phone.device.add_user(&phone.directory, &mut phone.connection, &own, phone.user_id).await.unwrap();
    let mut tablet = Person {
        subject: phone.subject.clone(),
        user_id: phone.user_id,
        identity: phone.identity.clone(),
        directory,
        connection,
        device,
        mailbox,
        path,
        key,
        _dir: dir,
    };
    // The only Welcome it has is the self group's, and from it the device pins its user's identity key.
    assert_eq!(tablet.device.join(&mut tablet.connection, tablet.mailbox).await.unwrap(), std::slice::from_ref(&own));
    assert_eq!(tablet.device.self_group().unwrap(), Some(own));
    tablet
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_new_device_is_approved_and_ends_up_in_every_group_of_its_user() {
    let services = services().await;
    let (mut ana, mut bruno) = (Person::new(&services, "ana").await, Person::new(&services, "bruno").await);
    let own = ana.device.create_self_group(&mut ana.connection).await.unwrap();
    assert_eq!(ana.device.self_group().unwrap(), Some(own.clone()));
    assert!(ana.device.create_self_group(&mut ana.connection).await.is_err());
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno.user_id).await.unwrap();
    let bruno_group = bruno.join().await;

    // Only the user's own devices belong to a self group, and nobody else's approval counts.
    let bruno_own = bruno.device.create_self_group(&mut bruno.connection).await.unwrap();
    let refused = bruno.device.add_user(&bruno.directory, &mut bruno.connection, &bruno_own, ana.user_id).await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");
    let request = Device::request_approval(&bruno.path.with_extension("new"), &[1; 32], bruno.user_id).unwrap();
    let refused = ana.device.approve_device(&ana.directory, &ana.identity, &request).await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");
    let request = Device::request_approval(&ana.path.with_extension("new"), &[2; 32], ana.user_id).unwrap();
    let wrong_key = SigningKey::from_bytes(&rand::random());
    let refused = ana.device.approve_device(&ana.directory, &wrong_key, &request).await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");

    let mut tablet = enroll(&services, &mut ana).await;

    // The phone brings the tablet into the group Bruno is in; Bruno sees an ordinary Add. Doing it, the phone
    // reads what was waiting there: the call doesn't return it, and it isn't lost.
    ana.device.keep_received();
    bruno.send(&bruno_group, b"antes de la tablet").await;
    assert_eq!(ana.device.add_own_devices(&ana.directory, &mut ana.connection).await.unwrap(), Vec::<Vec<u8>>::new());
    let read = ana.device.take_received();
    assert!(read.contains(&(group.clone(), from(bruno.user_id, b"antes de la tablet"))), "{read:?}");
    assert_eq!(ana.device.take_received(), []);
    let tablet_group = tablet.join().await;
    assert_eq!(tablet_group, group);
    bruno.receive(&bruno_group).await.unwrap();
    ana.send(&group, b"hola desde el telefono").await;
    tablet.send(&group, b"hola desde la tablet").await;
    assert_eq!(
        bruno.receive(&bruno_group).await.unwrap(),
        [from(ana.user_id, b"hola desde el telefono"), from(ana.user_id, b"hola desde la tablet"),]
    );
    assert_eq!(tablet.receive(&group).await.unwrap(), [from(ana.user_id, b"hola desde el telefono")]);

    // Nothing is missing any more.
    assert_eq!(ana.device.add_own_devices(&ana.directory, &mut ana.connection).await.unwrap(), Vec::<Vec<u8>>::new());
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_device_that_lost_a_group_while_it_was_off_is_put_back_by_another_device_of_its_user() {
    let services = services().await;
    let mut ana = Person::new(&services, "ana").await;
    let (mut bruno, mut carla, mut dora) = (
        Person::new(&services, "bruno").await,
        Person::new(&services, "carla").await,
        Person::new(&services, "dora").await,
    );
    ana.device.create_self_group(&mut ana.connection).await.unwrap();
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    for other in [&bruno, &carla, &dora] {
        ana.device.add_user(&ana.directory, &mut ana.connection, &group, other.user_id).await.unwrap();
    }
    let mut tablet = enroll(&services, &mut ana).await;
    ana.device.add_own_devices(&ana.directory, &mut ana.connection).await.unwrap();
    let tablet_group = tablet.join().await;
    let (_, _, dora_group) = (bruno.join().await, carla.join().await, dora.join().await);
    tablet.receive(&tablet_group).await.unwrap();
    dora.receive(&dora_group).await.unwrap();

    // The tablet is off. Two people leave in a row.
    for leaver in [bruno.user_id, carla.user_id] {
        ana.device.remove(&mut ana.connection, &group, leaver, None).await.unwrap();
        // Dora is online and keeps up.
        dora.receive(&dora_group).await.unwrap();
    }
    // It was off for longer than the delivery service keeps the keys that were replaced.
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&database).await.unwrap();
    let queue = ana.device.queue_id(&group).unwrap().to_vec();
    for expire in [
        "UPDATE queues SET prev_valid_until = 0 WHERE queue_id = $1",
        "UPDATE old_queue_keys SET valid_until = 0 WHERE queue_id = $1",
    ] {
        sqlx::query(expire).bind(&queue).execute(&pool).await.unwrap();
    }
    assert!(matches!(tablet.receive(&tablet_group).await, Err(Error::KeyOutdated)));

    // It asks, through the self group, and its user's phone puts it back with a new leaf.
    tablet.device.upload_key_packages(&tablet.directory, tablet.mailbox, 3).await.unwrap();
    tablet.device.ask_to_be_added_again(&mut tablet.connection, &tablet_group).await.unwrap();
    let answered = ana.device.answer_other_devices(&ana.directory, &mut ana.connection).await.unwrap();
    assert_eq!(answered.readded, std::slice::from_ref(&group));
    assert_eq!(tablet.join().await, group);

    dora.receive(&dora_group).await.unwrap();
    ana.send(&group, b"de vuelta").await;
    tablet.send(&group, b"estoy").await;
    assert_eq!(
        dora.receive(&dora_group).await.unwrap(),
        [from(ana.user_id, b"de vuelta"), from(ana.user_id, b"estoy")]
    );
    assert_eq!(tablet.receive(&group).await.unwrap(), [from(ana.user_id, b"de vuelta")]);
    dora.send(&dora_group, b"bienvenida").await;
    assert_eq!(tablet.receive(&group).await.unwrap(), [from(dora.user_id, b"bienvenida")]);

    // The ones who left are still out.
    for left in [&mut bruno, &mut carla] {
        let read = left.receive(&group).await;
        assert!(matches!(read, Err(Error::Removed | Error::KeyOutdated)), "{read:?}");
    }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn what_was_answered_before_a_request_that_fails_is_not_lost_and_what_comes_after_waits() {
    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let group = phone.device.create_group(&mut phone.connection).await.unwrap();
    let mut tablet = enroll(&services, &mut phone).await;
    let mut terminal = enroll(&services, &mut phone).await;

    // The tablet asks for the identity key; then the terminal asks to be put back in a group, which the phone
    // can't do while the directory doesn't answer; then the terminal asks for the key too.
    tablet.device.request_identity_key(&mut tablet.connection).await.unwrap();
    terminal.device.ask_to_be_added_again(&mut terminal.connection, &group).await.unwrap();
    terminal.device.request_identity_key(&mut terminal.connection).await.unwrap();
    let away = Directory::new("http://127.0.0.1:1", "x");
    let answered = phone.device.answer_other_devices(&away, &mut phone.connection).await.unwrap();
    assert!(answered.stopped.is_some());
    let asked: Vec<_> = answered.identity_requests.iter().map(|r| r.device_id).collect();
    assert_eq!(asked, vec![tablet.device.device_id()], "what came before it is there, and not what comes after");

    // The next time, the one that failed is gone and the one after it is answered.
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert!(answered.stopped.is_none(), "{:?}", answered.stopped);
    assert!(answered.readded.is_empty());
    let asked: Vec<_> = answered.identity_requests.iter().map(|r| r.device_id).collect();
    assert_eq!(asked, vec![terminal.device.device_id()]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_request_to_put_a_device_back_in_a_group_this_one_cant_read_either_doesnt_stop_the_rest() {
    let services = services().await;
    let mut ana = Person::new(&services, "ana").await;
    let (mut bruno, mut carla) = (Person::new(&services, "bruno").await, Person::new(&services, "carla").await);
    ana.device.keep_identity_key(&ana.identity).unwrap();
    ana.device.create_self_group(&mut ana.connection).await.unwrap();
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    for other in [&bruno, &carla] {
        ana.device.add_user(&ana.directory, &mut ana.connection, &group, other.user_id).await.unwrap();
    }
    let mut tablet = enroll(&services, &mut ana).await;
    let mut terminal = enroll(&services, &mut ana).await;
    ana.device.add_own_devices(&ana.directory, &mut ana.connection).await.unwrap();
    let tablet_group = tablet.join().await;
    bruno.join().await;
    carla.join().await;
    tablet.receive(&tablet_group).await.unwrap();

    // The tablet is off while two people leave, for longer than the delivery service keeps the keys that were replaced.
    for leaver in [bruno.user_id, carla.user_id] {
        ana.device.remove(&mut ana.connection, &group, leaver, None).await.unwrap();
    }
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&database).await.unwrap();
    let queue = ana.device.queue_id(&group).unwrap().to_vec();
    for expire in [
        "UPDATE queues SET prev_valid_until = 0 WHERE queue_id = $1",
        "UPDATE old_queue_keys SET valid_until = 0 WHERE queue_id = $1",
    ] {
        sqlx::query(expire).bind(&queue).execute(&pool).await.unwrap();
    }
    assert!(matches!(tablet.receive(&tablet_group).await, Err(Error::KeyOutdated)));

    // The tablet asks for the identity key and gets it; then the terminal asks to be put back in that group, which
    // the tablet can't do: it can't read it either.
    tablet.device.request_identity_key(&mut tablet.connection).await.unwrap();
    let answered = ana.device.answer_other_devices(&ana.directory, &mut ana.connection).await.unwrap();
    ana.device.send_identity_key(&mut ana.connection, &answered.identity_requests[0]).await.unwrap();
    terminal.device.ask_to_be_added_again(&mut terminal.connection, &group).await.unwrap();
    let answered = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert!(answered.stopped.is_none(), "{:?}", answered.stopped);
    assert!(answered.identity_key_received);
    assert!(answered.readded.is_empty());
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_identity_key_reaches_only_the_personal_device_that_asked_and_the_user_allowed() {
    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let mut tablet = enroll(&services, &mut phone).await;
    let mut terminal = enroll(&services, &mut phone).await;
    // Both ask; the user only says yes to the tablet.
    assert!(tablet.device.identity_key().unwrap().is_none());
    tablet.device.request_identity_key(&mut tablet.connection).await.unwrap();
    terminal.device.request_identity_key(&mut terminal.connection).await.unwrap();

    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert_eq!(answered.identity_requests.len(), 2);
    let for_tablet = answered
        .identity_requests
        .iter()
        .find(|r| r.device_id == tablet.device.device_id())
        .expect("the tablet's request");
    phone.device.send_identity_key(&mut phone.connection, for_tablet).await.unwrap();

    // The terminal reads the self group too, and gets nothing out of it.
    let seen = terminal.device.answer_other_devices(&terminal.directory, &mut terminal.connection).await.unwrap();
    assert!(!seen.identity_key_received);
    assert!(terminal.device.identity_key().unwrap().is_none());
    let seen = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert!(seen.identity_key_received);
    assert_eq!(tablet.device.identity_key().unwrap().unwrap().to_bytes(), phone.identity.to_bytes());

    // With it the tablet approves a device of its own, and the terminal can't.
    let dir = tempfile::tempdir().unwrap();
    let request = Device::request_approval(&dir.path().join("new.db"), &[3; 32], phone.user_id).unwrap();
    let identity = tablet.device.identity_key().unwrap().unwrap();
    tablet.device.approve_device(&tablet.directory, &identity, &request).await.unwrap();
    let mut other = Device::request_approval(&dir.path().join("other.db"), &[4; 32], phone.user_id).unwrap();
    other.device_id = [9; 16];
    assert!(terminal.device.identity_key().unwrap().is_none());

    // A device that isn't in the self group can't be sent it, and nobody but the holder can.
    let stranger =
        sigilo_client::IdentityRequest { device_id: [7; 16], public_key: tls_codec::VLBytes::new(vec![0; 32]) };
    assert!(matches!(phone.device.send_identity_key(&mut phone.connection, &stranger).await, Err(Error::Refused(_))));
    let refused = terminal.device.send_identity_key(&mut terminal.connection, for_tablet).await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_new_backup_access_reaches_the_personal_devices_that_ask_and_no_terminal() {
    use sigilo_client::{new_recovery_key, read_box, recovery_access};
    use sigilo_proto::{
        frames::Status,
        mls::{BoxKeyFor, BoxKeyRequest, SelfMessage, SELF_BOX_KEY, SELF_BOX_REQUEST},
    };
    use tls_codec::VLBytes;

    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    let own = phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let mut tablet = enroll(&services, &mut phone).await;
    let mut stale = enroll(&services, &mut phone).await;
    let mut terminal = enroll(&services, &mut phone).await;
    let old = recovery_access(&new_recovery_key()).unwrap();
    phone.device.create_box(&mut phone.connection, &old).await.unwrap();
    phone.device.back_up(&mut phone.connection).await.unwrap();
    for personal in [&mut tablet, &mut stale] {
        personal.device.keep_identity_key(&personal.identity).unwrap();
        personal.device.join_box(&mut personal.connection, &old, true).await.unwrap();
        personal.device.back_up(&mut personal.connection).await.unwrap();
    }
    terminal.device.join_box(&mut terminal.connection, &old, false).await.unwrap();

    // The tablet has written a few times by now: its counter is up.
    for _ in 0..3 {
        tablet.device.create_group(&mut tablet.connection).await.unwrap();
        tablet.device.back_up(&mut tablet.connection).await.unwrap();
    }
    let before = read_box(&mut phone.connection, &old)
        .await
        .unwrap()
        .iter()
        .filter(|i| i.credential.device_id == tablet.device.device_id())
        .map(|i| i.counter)
        .max()
        .unwrap();
    let new = recovery_access(&new_recovery_key()).unwrap();
    phone.device.change_recovery_key(&mut phone.connection, &new).await.unwrap();
    tablet.device.create_group(&mut tablet.connection).await.unwrap();
    let closed = tablet.device.back_up(&mut tablet.connection).await;
    assert!(matches!(closed, Err(Error::Server(Status::BadSignature))), "{closed:?}");

    // Only a device that holds the identity key can ask. A terminal that writes one anyway, unsigned, is not answered.
    let refused = terminal.device.request_box_key(&mut terminal.connection).await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");
    let forged = BoxKeyRequest {
        device_id: terminal.device.device_id(),
        public_key: VLBytes::new(vec![5; 32]),
        signature: VLBytes::new(vec![0; 64]),
    };
    let message = SelfMessage::encode(SELF_BOX_REQUEST, &forged);
    terminal.device.send(&mut terminal.connection, &own, &message).await.unwrap();
    tablet.device.request_box_key(&mut tablet.connection).await.unwrap();

    // The terminal reads the tablet's request, and answers it as if it were someone who could: sealed to the tablet,
    // with a box of the terminal's own choosing, and without the identity key's signature.
    use openmls_traits::crypto::OpenMlsCrypto;
    use tls_codec::Deserialize;
    let seen = terminal.device.receive(&mut terminal.connection, &own).await.unwrap();
    let request = seen
        .iter()
        .filter_map(|m| SelfMessage::tls_deserialize_exact(&m.content).ok())
        .filter(|m| m.kind == SELF_BOX_REQUEST)
        .filter_map(|m| BoxKeyRequest::tls_deserialize_exact(m.body.as_slice()).ok())
        .find(|r| r.device_id == tablet.device.device_id())
        .expect("the tablet's request");
    let mut mallory = Person::new(&services, "mallory").await;
    let other = recovery_access(&new_recovery_key()).unwrap();
    mallory.device.create_box(&mut mallory.connection, &other).await.unwrap();
    let plain = [other.box_id.as_slice(), &other.hpke_seed, &other.read_seed].concat();
    let info = [b"Sigilo v0 box key".as_slice(), &tablet.user_id, &tablet.device.device_id()].concat();
    let sealed = openmls_libcrux_crypto::CryptoProvider::new()
        .unwrap()
        .hpke_seal(sigilo_client::CIPHERSUITE.hpke_config(), request.public_key.as_slice(), &info, &own, &plain)
        .unwrap();
    let forged = BoxKeyFor {
        device_id: tablet.device.device_id(),
        kem_output: sealed.kem_output,
        ciphertext: sealed.ciphertext,
        signature: VLBytes::new(vec![0; 64]),
    };
    terminal.device.send(&mut terminal.connection, &own, &SelfMessage::encode(SELF_BOX_KEY, &forged)).await.unwrap();

    // A device that never heard of the change answers with the access it has, which no longer opens anything,
    // and the phone with the new one: the tablet takes the one that works.
    let answered = stale.device.answer_other_devices(&stale.directory, &mut stale.connection).await.unwrap();
    assert_eq!(answered.box_keys_sent, 1);
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert_eq!(answered.box_keys_sent, 1);
    let answered = terminal.device.answer_other_devices(&terminal.directory, &mut terminal.connection).await.unwrap();
    assert_eq!((answered.box_keys_sent, answered.box_key_received), (0, false));
    assert!(terminal.device.box_read_access().unwrap().is_none());
    let answered = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert!(answered.box_key_received);
    assert_eq!(tablet.device.box_read_access().unwrap(), Some(new.clone()));

    // The tablet writes to the new box, and what it wrote before is still the newest it said.
    tablet.device.create_group(&mut tablet.connection).await.unwrap();
    assert!(tablet.device.back_up(&mut tablet.connection).await.unwrap() > 0);
    let items = read_box(&mut phone.connection, &new).await.unwrap();
    let mine: Vec<_> = items.iter().filter(|i| i.credential.device_id == tablet.device.device_id()).collect();
    // Its counter went on from where it was: what it says again outranks the copy of what it said before.
    assert!(
        mine.len() > 1 && mine.iter().all(|i| i.counter > before),
        "{:?} after {before}",
        mine.iter().map(|i| i.counter).collect::<Vec<_>>()
    );
    // It doesn't ask again, and asking again after the move gets it nothing new.
    let again = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert!(!again.box_key_received);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_device_two_changes_behind_skips_the_answer_of_one_that_is_one_behind() {
    use sigilo_client::{new_recovery_key, recovery_access};

    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let mut tablet = enroll(&services, &mut phone).await;
    let mut slow = enroll(&services, &mut phone).await;
    let first = recovery_access(&new_recovery_key()).unwrap();
    phone.device.create_box(&mut phone.connection, &first).await.unwrap();
    phone.device.back_up(&mut phone.connection).await.unwrap();
    for personal in [&mut tablet, &mut slow] {
        personal.device.keep_identity_key(&personal.identity).unwrap();
        personal.device.join_box(&mut personal.connection, &first, true).await.unwrap();
    }

    // The key changes, and `slow` gets the second one. Then it changes again.
    let second = recovery_access(&new_recovery_key()).unwrap();
    phone.device.change_recovery_key(&mut phone.connection, &second).await.unwrap();
    slow.device.request_box_key(&mut slow.connection).await.unwrap();
    phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    let answered = slow.device.answer_other_devices(&slow.directory, &mut slow.connection).await.unwrap();
    assert!(answered.box_key_received);
    let third = recovery_access(&new_recovery_key()).unwrap();
    phone.device.change_recovery_key(&mut phone.connection, &third).await.unwrap();

    // The tablet is two behind. `slow` answers it with the second, which is gone, and the phone with the third.
    tablet.device.request_box_key(&mut tablet.connection).await.unwrap();
    slow.device.answer_other_devices(&slow.directory, &mut slow.connection).await.unwrap();
    phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    let answered = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert!(answered.box_key_received);
    assert_eq!(tablet.device.box_read_access().unwrap(), Some(third));
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_terminal_gets_a_place_in_the_new_box_from_a_personal_device_and_from_no_one_else() {
    use sigilo_client::{new_recovery_key, read_box, recovery_access};
    use sigilo_proto::{
        frames::Status,
        mls::{BoxWriteFor, BoxWriterRequest, SelfMessage, SELF_BOX_WRITER, SELF_BOX_WRITER_REQUEST},
    };
    use tls_codec::{Deserialize, VLBytes};

    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    let own = phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let mut tablet = enroll(&services, &mut phone).await;
    let mut terminal = enroll(&services, &mut phone).await;
    let mut other_terminal = enroll(&services, &mut phone).await;
    let old = recovery_access(&new_recovery_key()).unwrap();
    phone.device.create_box(&mut phone.connection, &old).await.unwrap();
    phone.device.back_up(&mut phone.connection).await.unwrap();
    tablet.device.keep_identity_key(&tablet.identity).unwrap();
    tablet.device.join_box(&mut tablet.connection, &old, true).await.unwrap();
    for t in [&mut terminal, &mut other_terminal] {
        t.device.join_box(&mut t.connection, &old, false).await.unwrap();
    }
    terminal.device.create_group(&mut terminal.connection).await.unwrap();
    assert!(terminal.device.back_up(&mut terminal.connection).await.unwrap() > 0);

    // The key changes and the tablet gets the new access; the terminal is shut out.
    let new = recovery_access(&new_recovery_key()).unwrap();
    phone.device.change_recovery_key(&mut phone.connection, &new).await.unwrap();
    tablet.device.request_box_key(&mut tablet.connection).await.unwrap();
    phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert!(
        tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap().box_key_received
    );
    terminal.device.create_group(&mut terminal.connection).await.unwrap();
    let closed = terminal.device.back_up(&mut terminal.connection).await;
    assert!(matches!(closed, Err(Error::Server(Status::BadSignature))), "{closed:?}");

    // A device that holds no read access can't be asked, and the other terminal reads the request.
    terminal.device.request_box_writer(&mut terminal.connection).await.unwrap();
    let seen = other_terminal.device.receive(&mut other_terminal.connection, &own).await.unwrap();
    let request = seen
        .iter()
        .filter_map(|m| SelfMessage::tls_deserialize_exact(&m.content).ok())
        .filter(|m| m.kind == SELF_BOX_WRITER_REQUEST)
        .filter_map(|m| BoxWriterRequest::tls_deserialize_exact(m.body.as_slice()).ok())
        .find(|r| r.device_id == terminal.device.device_id())
        .expect("the terminal's request");
    let answered = other_terminal
        .device
        .answer_other_devices(&other_terminal.directory, &mut other_terminal.connection)
        .await
        .unwrap();
    assert_eq!(answered.box_writers_added, 0);

    // It puts an answer of its own in the personal devices' place: another box, the same writer key, no signature.
    let mut mallory = Person::new(&services, "mallory").await;
    let theirs = recovery_access(&new_recovery_key()).unwrap();
    mallory.device.create_box(&mut mallory.connection, &theirs).await.unwrap();
    let theirs = mallory.device.box_write_access().unwrap().unwrap();
    let forged = BoxWriteFor {
        device_id: terminal.device.device_id(),
        box_id: theirs.box_id,
        box_public_key: theirs.box_public_key.clone(),
        writer_key: request.writer_key.clone(),
        signature: VLBytes::new(vec![0; 64]),
    };
    other_terminal
        .device
        .send(&mut other_terminal.connection, &own, &SelfMessage::encode(SELF_BOX_WRITER, &forged))
        .await
        .unwrap();

    // Two personal devices answer; the terminal takes the one signed by the identity key, once.
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert_eq!(answered.box_writers_added, 1);
    let answered = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert_eq!(answered.box_writers_added, 1);
    let answered = terminal.device.answer_other_devices(&terminal.directory, &mut terminal.connection).await.unwrap();
    assert!(answered.box_writer_received);
    assert!(terminal.device.box_read_access().unwrap().is_none());
    assert_eq!(terminal.device.box_write_access().unwrap().unwrap().box_id, new.box_id);

    // It writes to the new box, which a reader sees, and the box of the one who forged has nothing.
    assert!(terminal.device.back_up(&mut terminal.connection).await.unwrap() > 0);
    let items = read_box(&mut phone.connection, &new).await.unwrap();
    assert!(items.iter().any(|i| i.credential.device_id == terminal.device.device_id()));
    assert!(read_box(&mut mallory.connection, &recovery_access(&new_recovery_key()).unwrap()).await.is_err());
    assert_eq!(
        read_box(&mut mallory.connection, &mallory.device.box_read_access().unwrap().unwrap()).await.unwrap().len(),
        0
    );
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_terminal_cant_ask_for_the_identity_key_in_the_name_of_another_device() {
    use sigilo_proto::mls::{IdentityRequest, SelfMessage, SELF_IDENTITY_REQUEST};
    use tls_codec::VLBytes;

    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let tablet = enroll(&services, &mut phone).await;
    let mut terminal = enroll(&services, &mut phone).await;
    let own = terminal.device.self_group().unwrap().unwrap();

    // Every device of the self group reads every message: the terminal asks as the tablet, with a key of its own,
    // so that the user, shown "the tablet asks", would seal the identity key to the terminal.
    terminal.device.receive(&mut terminal.connection, &own).await.unwrap();
    let forged = IdentityRequest { device_id: tablet.device.device_id(), public_key: VLBytes::new(vec![5; 32]) };
    let message = SelfMessage::encode(SELF_IDENTITY_REQUEST, &forged);
    terminal.device.send(&mut terminal.connection, &own, &message).await.unwrap();
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert!(answered.identity_requests.is_empty(), "{:?}", answered.identity_requests);

    // What each device says for itself still arrives.
    terminal.device.request_identity_key(&mut terminal.connection).await.unwrap();
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert_eq!(answered.identity_requests.len(), 1);
    assert_eq!(answered.identity_requests[0].device_id, terminal.device.device_id());
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_terminal_cant_have_another_device_put_back_in_a_group() {
    use sigilo_proto::mls::{ReAdd, SelfMessage, SELF_READD};
    use tls_codec::VLBytes;

    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let group = phone.device.create_group(&mut phone.connection).await.unwrap();
    let tablet = enroll(&services, &mut phone).await;
    let mut terminal = enroll(&services, &mut phone).await;
    let own = terminal.device.self_group().unwrap().unwrap();

    // The terminal asks in the name of the tablet; both have KeyPackages in the directory, so only the sender stops it.
    terminal.device.receive(&mut terminal.connection, &own).await.unwrap();
    let forged = ReAdd { group_id: VLBytes::new(group.clone()), device_id: tablet.device.device_id() };
    terminal.device.send(&mut terminal.connection, &own, &SelfMessage::encode(SELF_READD, &forged)).await.unwrap();
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert!(answered.readded.is_empty(), "{:?}", answered.readded);
    assert!(answered.stopped.is_none(), "{:?}", answered.stopped);

    // What each device asks for itself still arrives.
    terminal.device.ask_to_be_added_again(&mut terminal.connection, &group).await.unwrap();
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert_eq!(answered.readded, std::slice::from_ref(&group));
    assert_eq!(terminal.join().await, group);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_trusted_device_says_no_and_only_a_trusted_device_can() {
    use sigilo_proto::mls::{IdentityDeclined, SelfMessage, SELF_IDENTITY_DECLINED};
    use tls_codec::{Deserialize as _, VLBytes};

    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let mut tablet = enroll(&services, &mut phone).await;
    let mut terminal = enroll(&services, &mut phone).await;
    let mut laptop = enroll(&services, &mut phone).await;
    laptop.device.keep_identity_key(&phone.identity).unwrap();
    let own = terminal.device.self_group().unwrap().unwrap();
    let tablet_id = tablet.device.device_id();

    tablet.device.request_identity_key(&mut tablet.connection).await.unwrap();
    // The terminal reads the request, and can't say no to it, nor make a no up: the signature is the identity key's.
    let seen = terminal.device.answer_other_devices(&terminal.directory, &mut terminal.connection).await.unwrap();
    let asked = seen.identity_requests[0].clone();
    assert_eq!(asked.device_id, tablet_id);
    let refused = terminal.device.decline_identity_key(&mut terminal.connection, &asked).await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");
    let forged = IdentityDeclined {
        device_id: tablet_id,
        public_key: asked.public_key.clone(),
        signature: VLBytes::new(vec![0; 64]),
    };
    let message = SelfMessage::encode(SELF_IDENTITY_DECLINED, &forged);
    terminal.device.send(&mut terminal.connection, &own, &message).await.unwrap();

    // Another trusted device reads the request, the forged no and the real one in one go, and is left with the no.
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert!(answered.identity_declined.is_empty());
    let for_tablet = answered.identity_requests.iter().find(|r| r.device_id == tablet_id).unwrap().clone();
    phone.device.decline_identity_key(&mut phone.connection, &for_tablet).await.unwrap();
    let answered = laptop.device.answer_other_devices(&laptop.directory, &mut laptop.connection).await.unwrap();
    assert!(answered.identity_requests.iter().all(|r| r.device_id != tablet_id), "{:?}", answered.identity_requests);
    assert_eq!(answered.identity_declined, vec![for_tablet.clone()]);

    // The tablet is told, the forged no first and the real one after it, and keeps it for an application that wasn't
    // listening.
    assert!(!tablet.device.identity_declined().unwrap());
    let answered = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert_eq!(answered.identity_declined, vec![for_tablet.clone()]);
    assert!(tablet.device.identity_declined().unwrap());
    // A yes that comes after the no can't be opened: the tablet forgot the key it was sealed to.
    phone.device.send_identity_key(&mut phone.connection, &for_tablet).await.unwrap();
    let answered = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert!(!answered.identity_key_received);
    assert!(tablet.device.identity_key().unwrap().is_none());

    // The terminal plays the real no again, bytes and all, and the tablet isn't stopped by it, now or after a new ask.
    let read = terminal.device.receive(&mut terminal.connection, &own).await.unwrap();
    let no = read
        .iter()
        .find(|r| {
            r.device_id == phone.device.device_id()
                && SelfMessage::tls_deserialize_exact(&r.content).is_ok_and(|m| m.kind == SELF_IDENTITY_DECLINED)
        })
        .expect("the no the phone sent");
    terminal.device.send(&mut terminal.connection, &own, &no.content).await.unwrap();
    let answered = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert!(answered.identity_declined.is_empty());
    tablet.device.request_identity_key(&mut tablet.connection).await.unwrap();
    assert!(!tablet.device.identity_declined().unwrap(), "asking again takes the no away");
    terminal.device.send(&mut terminal.connection, &own, &no.content).await.unwrap();
    let answered = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert!(answered.identity_declined.is_empty());

    // Nor by the real signature put under the new ask's key: it says no to the old one only.
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    let fresh = answered.identity_requests.iter().find(|r| r.device_id == tablet_id).unwrap().clone();
    assert_ne!(fresh.public_key, for_tablet.public_key);
    let old = IdentityDeclined::tls_deserialize_exact(
        SelfMessage::tls_deserialize_exact(&no.content).unwrap().body.as_slice(),
    )
    .unwrap();
    let moved =
        IdentityDeclined { device_id: tablet_id, public_key: fresh.public_key.clone(), signature: old.signature };
    terminal
        .device
        .send(&mut terminal.connection, &own, &SelfMessage::encode(SELF_IDENTITY_DECLINED, &moved))
        .await
        .unwrap();
    let answered = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert!(answered.identity_declined.is_empty());

    // The new ask is a new question: a yes to it arrives.
    phone.device.send_identity_key(&mut phone.connection, &fresh).await.unwrap();
    let answered = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert!(answered.identity_key_received);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_no_to_one_computer_doesnt_take_the_request_of_another_that_has_the_same_key() {
    use sigilo_proto::mls::{IdentityRequest, SelfMessage, SELF_IDENTITY_REQUEST};

    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let mut tablet = enroll(&services, &mut phone).await;
    let mut terminal = enroll(&services, &mut phone).await;
    let mut laptop = enroll(&services, &mut phone).await;
    laptop.device.keep_identity_key(&phone.identity).unwrap();
    let own = terminal.device.self_group().unwrap().unwrap();

    // The terminal asks for itself with the very key the tablet asked with, which it read in the group.
    tablet.device.request_identity_key(&mut tablet.connection).await.unwrap();
    let seen = terminal.device.answer_other_devices(&terminal.directory, &mut terminal.connection).await.unwrap();
    let tablets = seen.identity_requests[0].clone();
    assert_eq!(tablets.device_id, tablet.device.device_id());
    let copied = IdentityRequest { device_id: terminal.device.device_id(), public_key: tablets.public_key.clone() };
    terminal
        .device
        .send(&mut terminal.connection, &own, &SelfMessage::encode(SELF_IDENTITY_REQUEST, &copied))
        .await
        .unwrap();

    // The user says no to the terminal: the tablet's request, read in the same go, is still there.
    phone.device.decline_identity_key(&mut phone.connection, &copied).await.unwrap();
    let answered = laptop.device.answer_other_devices(&laptop.directory, &mut laptop.connection).await.unwrap();
    assert_eq!(answered.identity_declined.len(), 1);
    assert_eq!(answered.identity_declined[0].device_id, terminal.device.device_id());
    let left: Vec<_> = answered.identity_requests.iter().map(|r| r.device_id).collect();
    assert_eq!(left, vec![tablet.device.device_id()]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_request_for_the_identity_key_waits_in_the_self_group_across_an_epoch_for_a_trusted_device_that_was_off() {
    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let mut tablet = enroll(&services, &mut phone).await;
    let tablet_id = tablet.device.device_id();

    // The tablet asks, then the self group changes (the tablet itself brings a terminal in), then it asks again
    // with a fresher key; the phone, which never read in between, finds both in order.
    tablet.device.request_identity_key(&mut tablet.connection).await.unwrap();
    let _terminal = enroll(&services, &mut tablet).await;
    tablet.device.request_identity_key(&mut tablet.connection).await.unwrap();
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    let asks: Vec<_> = answered.identity_requests.iter().filter(|r| r.device_id == tablet_id).collect();
    assert_eq!(asks.len(), 2);
    phone.device.send_identity_key(&mut phone.connection, asks[1]).await.unwrap();
    let answered = tablet.device.answer_other_devices(&tablet.directory, &mut tablet.connection).await.unwrap();
    assert!(answered.identity_key_received);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn what_the_self_group_says_is_answered_even_if_another_operation_read_it_first() {
    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    let own = phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let mut tablet = enroll(&services, &mut phone).await;
    tablet.device.request_identity_key(&mut tablet.connection).await.unwrap();

    // Operations read the group on their way to something else (adding a device, asking for a key) and don't
    // hand back what they read: the phone reads the request without looking at it, and still answers it.
    phone.device.receive(&mut phone.connection, &own).await.unwrap();
    phone.device.add_user(&phone.directory, &mut phone.connection, &own, phone.user_id).await.unwrap();
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert_eq!(answered.identity_requests.len(), 1);
    assert_eq!(answered.identity_requests[0].device_id, tablet.device.device_id());
    // Once: what was answered isn't answered again.
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert!(answered.identity_requests.is_empty());
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_personal_device_that_is_behind_on_the_backup_does_not_answer_a_terminal_and_a_current_one_does() {
    use sigilo_client::{new_recovery_key, read_box, recovery_access};
    use sigilo_proto::frames::Status;

    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let mut stale = enroll(&services, &mut phone).await;
    let mut terminal = enroll(&services, &mut phone).await;
    let old = recovery_access(&new_recovery_key()).unwrap();
    phone.device.create_box(&mut phone.connection, &old).await.unwrap();
    phone.device.back_up(&mut phone.connection).await.unwrap();
    stale.device.keep_identity_key(&stale.identity).unwrap();
    stale.device.join_box(&mut stale.connection, &old, true).await.unwrap();
    terminal.device.join_box(&mut terminal.connection, &old, false).await.unwrap();

    // The key changes and only the phone hears of it: the old box is gone, `stale` still reads it, and the
    // terminal is shut out.
    let new = recovery_access(&new_recovery_key()).unwrap();
    assert!(phone.device.change_recovery_key(&mut phone.connection, &new).await.unwrap().old_box_deleted);
    assert_eq!(stale.device.box_read_access().unwrap(), Some(old.clone()));
    let gone = read_box(&mut stale.connection, &old).await;
    assert!(matches!(gone, Err(Error::Server(Status::BadSignature))), "{gone:?}");
    terminal.device.create_group(&mut terminal.connection).await.unwrap();
    let closed = terminal.device.back_up(&mut terminal.connection).await;
    assert!(matches!(closed, Err(Error::Server(Status::BadSignature))), "{closed:?}");
    terminal.device.request_box_writer(&mut terminal.connection).await.unwrap();

    // Only the device that is behind reads the request: its box is gone, so it registers nothing and says nothing.
    let answered = stale.device.answer_other_devices(&stale.directory, &mut stale.connection).await.unwrap();
    assert_eq!(answered.box_writers_added, 0);
    let answered = terminal.device.answer_other_devices(&terminal.directory, &mut terminal.connection).await.unwrap();
    assert!(!answered.box_writer_received);
    assert_eq!(terminal.device.box_write_access().unwrap().unwrap().box_id, old.box_id);
    let closed = terminal.device.back_up(&mut terminal.connection).await;
    assert!(matches!(closed, Err(Error::Server(Status::BadSignature))), "{closed:?}");

    // The current device answers, and the terminal writes in the new box.
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert_eq!(answered.box_writers_added, 1);
    let answered = terminal.device.answer_other_devices(&terminal.directory, &mut terminal.connection).await.unwrap();
    assert!(answered.box_writer_received);
    assert!(terminal.device.box_read_access().unwrap().is_none());
    assert_eq!(terminal.device.box_write_access().unwrap().unwrap().box_id, new.box_id);
    assert!(terminal.device.back_up(&mut terminal.connection).await.unwrap() > 0);
    let items = read_box(&mut phone.connection, &new).await.unwrap();
    assert!(items.iter().any(|i| i.credential.device_id == terminal.device.device_id()));
}

/// The writer keys the delivery service holds for a box.
async fn writer_keys_in(box_id: [u8; 16]) -> Vec<Vec<u8>> {
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&database).await.unwrap();
    sqlx::query_scalar("SELECT writer_key FROM box_writers WHERE box_id = $1")
        .bind(&box_id[..])
        .fetch_all(&pool)
        .await
        .unwrap()
}

async fn writers_in(box_id: [u8; 16]) -> usize {
    writer_keys_in(box_id).await.len()
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_terminal_has_three_writer_keys_in_the_box_at_most_and_asks_for_itself_only() {
    use sigilo_client::{new_recovery_key, recovery_access};
    use sigilo_proto::mls::{BoxWriteFor, BoxWriterRequest, SelfMessage, SELF_BOX_WRITER, SELF_BOX_WRITER_REQUEST};
    use tls_codec::{Deserialize, VLBytes};

    let services = services().await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    let own = phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let mut terminal = enroll(&services, &mut phone).await;
    let mut other_terminal = enroll(&services, &mut phone).await;
    let access = recovery_access(&new_recovery_key()).unwrap();
    phone.device.create_box(&mut phone.connection, &access).await.unwrap();
    let box_id = access.box_id;
    let before = writers_in(box_id).await;

    // A terminal that asks again and again, as one that never gets its answer does: every request is answered, and
    // what stays registered for it is the three it can still use, the newest.
    let mut given: Vec<Vec<u8>> = Vec::new();
    for _ in 0..5 {
        terminal.device.request_box_writer(&mut terminal.connection).await.unwrap();
        let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
        assert_eq!(answered.box_writers_added, 1);
        given.extend(
            terminal
                .device
                .receive(&mut terminal.connection, &own)
                .await
                .unwrap()
                .iter()
                .filter_map(|m| SelfMessage::tls_deserialize_exact(&m.content).ok())
                .filter(|m| m.kind == SELF_BOX_WRITER)
                .filter_map(|m| BoxWriteFor::tls_deserialize_exact(m.body.as_slice()).ok())
                .filter(|a| a.device_id == terminal.device.device_id())
                .map(|a| a.writer_key.as_slice().to_vec()),
        );
    }
    assert_eq!(writers_in(box_id).await, before + 3);
    assert_eq!(given.len(), 5);
    let held = writer_keys_in(box_id).await;
    assert_eq!(given.iter().map(|k| held.contains(k)).collect::<Vec<_>>(), [false, false, true, true, true]);

    // A terminal that asks in the name of another device is not answered, and takes no place in the box.
    let forged = BoxWriterRequest {
        device_id: terminal.device.device_id(),
        writer_key: VLBytes::new(SigningKey::from_bytes(&rand::random()).verifying_key().to_bytes().to_vec()),
    };
    other_terminal.device.receive(&mut other_terminal.connection, &own).await.unwrap();
    let message = SelfMessage::encode(SELF_BOX_WRITER_REQUEST, &forged);
    other_terminal.device.send(&mut other_terminal.connection, &own, &message).await.unwrap();
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert_eq!(answered.box_writers_added, 0);
    assert_eq!(writers_in(box_id).await, before + 3);

    // What each device asks for itself is still answered, and the terminal's own three are not touched.
    other_terminal.device.request_box_writer(&mut other_terminal.connection).await.unwrap();
    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert_eq!(answered.box_writers_added, 1);
    assert_eq!(writers_in(box_id).await, before + 4);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_full_box_and_a_bad_key_leave_a_request_unanswered_and_the_rest_of_the_self_group_read() {
    use sigilo_client::{new_recovery_key, recovery_access};
    use sigilo_proto::mls::{BoxWriterRequest, SelfMessage, SELF_BOX_WRITER_REQUEST};
    use tls_codec::VLBytes;

    // The box holds the phone's own key and one more.
    let services = services_with(sigilo_server::Limits { box_writers: 2, ..Default::default() }, None).await;
    let mut phone = Person::new(&services, "ana").await;
    phone.device.keep_identity_key(&phone.identity).unwrap();
    let own = phone.device.create_self_group(&mut phone.connection).await.unwrap();
    let mut terminal = enroll(&services, &mut phone).await;
    let mut other = enroll(&services, &mut phone).await;
    let access = recovery_access(&new_recovery_key()).unwrap();
    phone.device.create_box(&mut phone.connection, &access).await.unwrap();

    terminal.device.request_box_writer(&mut terminal.connection).await.unwrap();
    // Not a point of the curve: the delivery service refuses it as malformed.
    let not_a_key = (0u8..).map(|n| [n; 32]).find(|k| ed25519_dalek::VerifyingKey::from_bytes(k).is_err()).unwrap();
    other.device.receive(&mut other.connection, &own).await.unwrap();
    let junk = BoxWriterRequest { device_id: other.device.device_id(), writer_key: VLBytes::new(not_a_key.to_vec()) };
    other.device.send(&mut other.connection, &own, &SelfMessage::encode(SELF_BOX_WRITER_REQUEST, &junk)).await.unwrap();
    // The box is full now: this one finds no room.
    terminal.device.request_box_writer(&mut terminal.connection).await.unwrap();
    // And behind the three, a request that is answered at any time.
    other.device.request_identity_key(&mut other.connection).await.unwrap();

    let answered = phone.device.answer_other_devices(&phone.directory, &mut phone.connection).await.unwrap();
    assert_eq!(answered.box_writers_added, 1);
    assert_eq!(answered.identity_requests.len(), 1);
}
