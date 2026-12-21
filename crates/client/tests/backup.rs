//! The backup box from the devices' side (spec/09): writing it, reading it with the recovery key, and coming
//! back from it.

mod common;

use common::*;
use sigilo_client::{
    add_box_writer, delete_box, delete_box_entries_of, new_recovery_key, read_box, recovery_access, remove_box_writer,
    BoxEntryType, BoxRestored, Connection, Device, Error,
};
use sigilo_proto::frames::Status;

/// Where a restored device lives: a database of its own.
fn fresh() -> (tempfile::TempDir, std::path::PathBuf, [u8; 32]) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device.db");
    (dir, path, rand::random())
}

async fn restore(
    services: &Services,
    access: &sigilo_client::BoxReadAccess,
    take_over: Option<[u8; 16]>,
) -> (BoxRestored, Connection, tempfile::TempDir) {
    let (dir, path, key) = fresh();
    let mut connection = Connection::connect(&services.delivery).await.unwrap();
    let restored = Device::restore(&path, &key, &mut connection, access, take_over).await.unwrap();
    (restored, connection, dir)
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_lost_phone_comes_back_from_the_recovery_key_and_talks_again() {
    let services = services().await;
    let (mut ana, mut bruno) = (Person::new(&services, "ana").await, Person::new(&services, "bruno").await);
    let own = ana.device.create_self_group(&mut ana.connection).await.unwrap();
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno.user_id).await.unwrap();
    let bruno_group = bruno.join().await;
    ana.send(&group, b"antes de perder el telefono").await;
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), vec![from(ana.user_id, b"antes de perder el telefono")]);

    // The first device makes the box, keeps the identity key in it, and writes what a restore needs.
    ana.device.keep_identity_key(&ana.identity).unwrap();
    let recovery = new_recovery_key();
    let access = recovery_access(&recovery).unwrap();
    assert!(matches!(ana.device.back_up(&mut ana.connection).await, Err(Error::Refused("this device has no box"))));
    ana.device.create_box(&mut ana.connection, &access).await.unwrap();
    assert_eq!(ana.device.box_read_access().unwrap(), Some(access.clone()));
    // The identity key, the device and the two groups.
    assert_eq!(ana.device.back_up(&mut ana.connection).await.unwrap(), 4);
    assert_eq!(ana.device.back_up(&mut ana.connection).await.unwrap(), 0);
    assert_eq!(services.store.count("boxes/"), 4);

    // What the service holds says nothing: the entries are sealed, and the names are made up.
    for bytes in services.store.objects.lock().unwrap().values() {
        assert!(!bytes.windows(16).any(|w| w == ana.user_id || w == ana.device.device_id()));
    }

    // The phone is lost. The recovery key and nothing else brings it back, with its own keys.
    let (restored, mut connection, _dir) = restore(&services, &access, Some(ana.device.device_id())).await;
    let mut device = restored.device;
    assert_eq!(restored.identity.to_bytes(), ana.identity.to_bytes());
    assert!(restored.skipped.is_empty());
    assert_eq!(restored.groups.len(), 2);
    assert_eq!((device.user_id, device.device_id()), (ana.user_id, ana.device.device_id()));
    assert_eq!(device.self_group().unwrap(), Some(own));
    assert!(restored.groups.contains(&group));

    // Bruno sees an ordinary external commit, and they talk as before.
    bruno.receive(&bruno_group).await.unwrap();
    device.send(&mut connection, &group, b"estoy de vuelta").await.unwrap();
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), vec![from(ana.user_id, b"estoy de vuelta")]);
    bruno.send(&bruno_group, b"que bueno").await;
    assert_eq!(device.receive(&mut connection, &group).await.unwrap(), vec![from(bruno.user_id, b"que bueno")]);

    // The restored device is already in the box, and a terminal doesn't keep the read key.
    assert!(device.box_write_access().unwrap().is_some());
    assert!(device.box_read_access().unwrap().is_none());
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_new_device_can_come_back_from_the_box_as_another_device_of_the_user() {
    let services = services().await;
    let (mut ana, mut bruno) = (Person::new(&services, "ana").await, Person::new(&services, "bruno").await);
    ana.device.create_self_group(&mut ana.connection).await.unwrap();
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno.user_id).await.unwrap();
    let bruno_group = bruno.join().await;
    ana.device.keep_identity_key(&ana.identity).unwrap();
    let access = recovery_access(&new_recovery_key()).unwrap();
    ana.device.create_box(&mut ana.connection, &access).await.unwrap();
    ana.device.back_up(&mut ana.connection).await.unwrap();

    let (restored, mut connection, _dir) = restore(&services, &access, None).await;
    let mut device = restored.device;
    assert_eq!(device.user_id, ana.user_id);
    assert_ne!(device.device_id(), ana.device.device_id());
    assert_eq!(restored.groups.len(), 2);
    bruno.receive(&bruno_group).await.unwrap();
    device.send(&mut connection, &group, b"desde un telefono nuevo").await.unwrap();
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), vec![from(ana.user_id, b"desde un telefono nuevo")]);

    // The old phone is still a leaf of the group, until its user takes it out.
    ana.send(&group, b"sigo aca").await;
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), vec![from(ana.user_id, b"sigo aca")]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_terminal_writes_to_the_box_without_being_able_to_read_it() {
    let services = services().await;
    let mut ana = Person::new(&services, "ana").await;
    ana.device.create_self_group(&mut ana.connection).await.unwrap();
    ana.device.keep_identity_key(&ana.identity).unwrap();
    let access = recovery_access(&new_recovery_key()).unwrap();
    ana.device.create_box(&mut ana.connection, &access).await.unwrap();
    ana.device.back_up(&mut ana.connection).await.unwrap();

    // A terminal that was given the recovery key registers its writer key and drops the read key.
    let mut terminal = ana.another_device(&services, "terminal").await;
    assert!(matches!(
        terminal.device.back_up(&mut terminal.connection).await,
        Err(Error::Refused("this device has no box"))
    ));
    terminal.device.join_box(&mut terminal.connection, &access, false).await.unwrap();
    assert!(terminal.device.box_read_access().unwrap().is_none());
    assert_eq!(terminal.device.back_up(&mut terminal.connection).await.unwrap(), 1);

    // The personal device reads what the terminal wrote, signed as the terminal.
    let items = read_box(&mut ana.connection, &access).await.unwrap();
    let theirs: Vec<_> = items.iter().filter(|i| i.credential.device_id == terminal.device.device_id()).collect();
    assert_eq!(theirs.len(), 1);
    assert_eq!(theirs[0].entry_type, BoxEntryType::Device);
    // Ana's identity key, device and self group, and the terminal's device.
    assert_eq!(items.len(), 4);

    // Revoking the terminal: its key goes, and so does what it wrote.
    let writer = terminal.device.box_writer_key().unwrap().unwrap();
    remove_box_writer(&mut ana.connection, &access, &writer).await.unwrap();
    let id = terminal.device.device_id();
    assert_eq!(delete_box_entries_of(&mut ana.connection, &access, id).await.unwrap(), 1);
    assert_eq!(read_box(&mut ana.connection, &access).await.unwrap().len(), 3);
    assert_eq!(services.store.count("boxes/"), 3);
    // Nothing it changes from now on reaches the box.
    terminal.device.create_group(&mut terminal.connection).await.unwrap();
    let refused = terminal.device.back_up(&mut terminal.connection).await;
    assert!(matches!(refused, Err(Error::Server(Status::BadSignature))), "{refused:?}");
    assert_eq!(services.store.count("boxes/"), 3);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn only_what_changed_is_written_again_and_what_it_replaces_is_deleted() {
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
    let (bruno_group, _carla_group) = (bruno.join().await, carla.join().await);
    ana.device.keep_identity_key(&ana.identity).unwrap();
    let access = recovery_access(&new_recovery_key()).unwrap();
    ana.device.create_box(&mut ana.connection, &access).await.unwrap();
    assert_eq!(ana.device.back_up(&mut ana.connection).await.unwrap(), 4);

    // A message changes nothing the box keeps.
    ana.send(&group, b"hola").await;
    assert_eq!(ana.device.back_up(&mut ana.connection).await.unwrap(), 0);

    // Taking Carla out rotates the queue key: the group's entry is written again, and the old one goes.
    ana.device.remove(&mut ana.connection, &group, carla.user_id, None).await.unwrap();
    bruno.receive(&bruno_group).await.unwrap();
    assert_eq!(ana.device.back_up(&mut ana.connection).await.unwrap(), 1);
    assert_eq!(services.store.count("boxes/"), 4);
    assert_eq!(read_box(&mut ana.connection, &access).await.unwrap().len(), 4);

    // A new group is a new entry.
    ana.device.create_group(&mut ana.connection).await.unwrap();
    assert_eq!(ana.device.back_up(&mut ana.connection).await.unwrap(), 1);
    assert_eq!(services.store.count("boxes/"), 5);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_group_whose_secret_moved_on_is_left_for_its_members_to_add_again() {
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
    let (bruno_group, _) = (bruno.join().await, carla.join().await);
    ana.device.keep_identity_key(&ana.identity).unwrap();
    let access = recovery_access(&new_recovery_key()).unwrap();
    ana.device.create_box(&mut ana.connection, &access).await.unwrap();
    ana.device.back_up(&mut ana.connection).await.unwrap();

    // The queue's key rotates and the phone is lost before it writes the new secret.
    let queue = ana.device.queue_id(&group).unwrap();
    ana.device.remove(&mut ana.connection, &group, carla.user_id, None).await.unwrap();
    bruno.receive(&bruno_group).await.unwrap();

    let (restored, _connection, _dir) = restore(&services, &access, Some(ana.device.device_id())).await;
    // The self group comes back; the other one is for a member to add this device to again.
    assert_eq!(restored.groups.len(), 1);
    assert_eq!(restored.skipped.iter().map(|g| g.queue_id).collect::<Vec<_>>(), vec![queue]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_box_vouches_for_the_oldest_identity_and_ignores_what_other_writers_say() {
    let services = services().await;
    let (mut ana, mut mallory) = (Person::new(&services, "ana").await, Person::new(&services, "mallory").await);
    ana.device.create_self_group(&mut ana.connection).await.unwrap();
    ana.device.keep_identity_key(&ana.identity).unwrap();
    let access = recovery_access(&new_recovery_key()).unwrap();
    ana.device.create_box(&mut ana.connection, &access).await.unwrap();
    ana.device.back_up(&mut ana.connection).await.unwrap();

    // Someone with a writer key of the box (a stolen terminal, say) writes an identity entry of their own.
    mallory.device.create_self_group(&mut mallory.connection).await.unwrap();
    mallory.device.keep_identity_key(&mallory.identity).unwrap();
    let write = ana.device.box_write_access().unwrap().unwrap();
    let writer = mallory.device.keep_box_write_access(&write).unwrap();
    add_box_writer(&mut ana.connection, &access, &writer).await.unwrap();
    assert_eq!(mallory.device.back_up(&mut mallory.connection).await.unwrap(), 3);
    assert_eq!(read_box(&mut ana.connection, &access).await.unwrap().len(), 6);

    // A restore takes the first identity the box was given, and only what that identity's devices wrote.
    let (restored, _connection, _dir) = restore(&services, &access, None).await;
    assert_eq!(restored.identity.to_bytes(), ana.identity.to_bytes());
    assert_eq!(restored.device.user_id, ana.user_id);
    assert_eq!(restored.groups.len(), 1);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn only_the_recovery_key_of_a_box_that_exists_opens_it() {
    let services = services().await;
    let mut ana = Person::new(&services, "ana").await;
    let access = recovery_access(&new_recovery_key()).unwrap();
    // No box, and an empty one, are both a refusal: nothing to come back to.
    let refused = read_box(&mut ana.connection, &access).await;
    assert!(matches!(refused, Err(Error::Server(Status::BadSignature))), "{refused:?}");
    ana.device.create_box(&mut ana.connection, &access).await.unwrap();
    let (_dir, path, key) = fresh();
    let mut connection = Connection::connect(&services.delivery).await.unwrap();
    let restored = Device::restore(&path, &key, &mut connection, &access, None).await;
    assert!(matches!(restored, Err(Error::Refused("the box has no identity key"))));

    // The read key deletes the box and what it holds.
    ana.device.keep_identity_key(&ana.identity).unwrap();
    ana.device.back_up(&mut ana.connection).await.unwrap();
    assert_eq!(services.store.count("boxes/"), 2);
    delete_box(&mut ana.connection, &access).await.unwrap();
    assert_eq!(services.store.count("boxes/"), 0);
    let gone = read_box(&mut ana.connection, &access).await;
    assert!(matches!(gone, Err(Error::Server(Status::BadSignature))));
    // And a writer key can be put in only by whoever has the read key.
    let writer = ana.device.box_writer_key().unwrap().unwrap();
    assert!(add_box_writer(&mut ana.connection, &access, &writer).await.is_err());
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn changing_the_recovery_key_moves_the_box_and_shuts_out_the_old_key_and_its_writers() {
    let services = services().await;
    let (mut ana, mut bruno) = (Person::new(&services, "ana").await, Person::new(&services, "bruno").await);
    ana.device.create_self_group(&mut ana.connection).await.unwrap();
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno.user_id).await.unwrap();
    let bruno_group = bruno.join().await;
    ana.device.keep_identity_key(&ana.identity).unwrap();
    let old = recovery_access(&new_recovery_key()).unwrap();
    ana.device.create_box(&mut ana.connection, &old).await.unwrap();
    ana.device.back_up(&mut ana.connection).await.unwrap();

    // A terminal of the user writes to the box, and is lost.
    let mut terminal = ana.another_device(&services, "terminal").await;
    terminal.device.join_box(&mut terminal.connection, &old, false).await.unwrap();
    assert_eq!(terminal.device.back_up(&mut terminal.connection).await.unwrap(), 1);
    let key = terminal.device.box_writer_key().unwrap().unwrap();
    let before = services.store.count("boxes/");

    let new = recovery_access(&new_recovery_key()).unwrap();
    let changed = ana.device.change_recovery_key(&mut ana.connection, &new).await.unwrap();
    assert!(changed.old_box_deleted);
    assert!(changed.copied > 0);
    // Everything is where it was, once: the old box is gone and its entries too.
    assert_eq!(services.store.count("boxes/"), before);
    assert_eq!(ana.device.box_read_access().unwrap(), Some(new.clone()));
    assert_eq!(ana.device.back_up(&mut ana.connection).await.unwrap(), 0);

    // The old key opens nothing, and the lost terminal can neither write nor add itself again.
    let gone = read_box(&mut ana.connection, &old).await;
    assert!(matches!(gone, Err(Error::Server(Status::BadSignature))), "{gone:?}");
    terminal.device.create_group(&mut terminal.connection).await.unwrap();
    terminal.device.back_up(&mut terminal.connection).await.unwrap_err();
    assert!(add_box_writer(&mut ana.connection, &old, &key).await.is_err());
    // The same key can't be put in place of itself.
    let same = ana.device.change_recovery_key(&mut ana.connection, &new).await;
    assert!(matches!(same, Err(Error::Refused("that is the recovery key in use"))));

    // The new key brings the user back, and the user talks as before.
    let (restored, mut connection, _dir) = restore(&services, &new, None).await;
    let mut device = restored.device;
    assert_eq!(restored.identity.to_bytes(), ana.identity.to_bytes());
    assert_eq!(restored.groups.len(), 2);
    bruno.receive(&bruno_group).await.unwrap();
    device.send(&mut connection, &group, b"con la clave nueva").await.unwrap();
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), vec![from(ana.user_id, b"con la clave nueva")]);

    // A device that can't read the box can't change its key.
    let (_dir2, path, key2) = fresh();
    let mut c = Connection::connect(&services.delivery).await.unwrap();
    let mut terminal_again = Device::restore(&path, &key2, &mut c, &new, None).await.unwrap().device;
    let refused = terminal_again.change_recovery_key(&mut c, &recovery_access(&new_recovery_key()).unwrap()).await;
    assert!(matches!(refused, Err(Error::Refused("this device can't read the box"))));
}
