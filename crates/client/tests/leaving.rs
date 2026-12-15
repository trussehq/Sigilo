//! Leaving a group (spec/04 §4.9): a member can't commit its own removal, so it asks, and any other member commits it.

mod common;

use common::*;
use sigilo_client::{Error, Member};

/// Ana (the admin), Bruno and Carla in one group.
struct Scene {
    services: Services,
    ana: Person,
    bruno: Person,
    carla: Person,
    group: Vec<u8>,
    bruno_group: Vec<u8>,
    carla_group: Vec<u8>,
}

async fn scene() -> Scene {
    let services = services().await;
    let (mut ana, mut bruno, mut carla) = (
        Person::new(&services, "ana").await,
        Person::new(&services, "bruno").await,
        Person::new(&services, "carla").await,
    );
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno.user_id).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, carla.user_id).await.unwrap();
    let (bruno_group, carla_group) = (bruno.join().await, carla.join().await);
    bruno.receive(&bruno_group).await.unwrap();
    Scene { services, ana, bruno, carla, group, bruno_group, carla_group }
}

fn users(person: &Person, group: &[u8]) -> Vec<[u8; 16]> {
    let mut users: Vec<_> = person.device.members(group).unwrap().into_iter().map(|m| m.user_id).collect();
    users.sort_unstable();
    users.dedup();
    users
}

fn sorted(mut ids: Vec<[u8; 16]>) -> Vec<[u8; 16]> {
    ids.sort_unstable();
    ids
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_member_leaves_and_any_other_member_commits_it_whatever_the_policy_says() {
    let mut s = scene().await;
    // Bruno isn't an admin: he can't take Carla out, but she can leave and he can commit it.
    let refused = s.bruno.device.remove(&mut s.bruno.connection, &s.bruno_group, s.carla.user_id, None).await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");

    s.carla.device.leave_group(&mut s.carla.connection, &s.carla_group).await.unwrap();
    assert!(s.carla.device.leaving(&s.carla_group).unwrap());
    // She is still in until a commit says so, and she sends nothing meanwhile.
    assert_eq!(users(&s.carla, &s.carla_group).len(), 3);
    let refused = s.carla.device.send(&mut s.carla.connection, &s.carla_group, b"adios").await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");
    let refused = s.carla.device.send_ephemeral(&mut s.carla.connection, &s.carla_group, b"adios").await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");

    // Bruno reads the proposal and commits it.
    assert!(s.bruno.receive(&s.bruno_group).await.unwrap().is_empty());
    let carla = Member { user_id: s.carla.user_id, device_id: s.carla.device.device_id() };
    assert_eq!(s.bruno.device.pending_leaves(&s.bruno_group).unwrap(), [carla]);
    s.bruno.device.commit_leaves(&mut s.bruno.connection, &s.bruno_group).await.unwrap();
    assert_eq!(s.bruno.device.pending_leaves(&s.bruno_group).unwrap(), []);
    assert_eq!(users(&s.bruno, &s.bruno_group), sorted(vec![s.ana.user_id, s.bruno.user_id]));
    // Nothing left to commit: it does nothing.
    assert_eq!(s.bruno.device.commit_leaves(&mut s.bruno.connection, &s.bruno_group).await.unwrap(), []);

    // Carla is out when she reads the commit, and what comes next isn't for her.
    let out = s.carla.receive(&s.carla_group).await;
    assert!(matches!(out, Err(Error::Removed)), "{out:?}");
    assert!(!s.carla.device.leaving(&s.carla_group).unwrap());
    assert!(matches!(s.carla.device.send(&mut s.carla.connection, &s.carla_group, b"x").await, Err(Error::Removed)));
    s.ana.receive(&s.group).await.unwrap();
    s.ana.send(&s.group, b"seguimos sin carla").await;
    assert_eq!(s.bruno.receive(&s.bruno_group).await.unwrap(), [from(s.ana.user_id, b"seguimos sin carla")]);
    assert_eq!(users(&s.ana, &s.group), sorted(vec![s.ana.user_id, s.bruno.user_id]));
    s.bruno.send(&s.bruno_group, b"ok").await;
    assert_eq!(s.ana.receive(&s.group).await.unwrap(), [from(s.bruno.user_id, b"ok")]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_commit_that_isnt_a_leave_doesnt_carry_the_proposal_and_the_leaver_asks_again_in_the_next_epoch() {
    let mut s = scene().await;
    let mut dario = Person::new(&s.services, "dario").await;
    s.carla.device.leave_group(&mut s.carla.connection, &s.carla_group).await.unwrap();

    // Ana has the proposal, and adds Dario anyway: the commit adds him and takes nobody out (an add and a
    // removal in one commit would be invalid, spec/04 §4.5, rule 4).
    s.ana.receive(&s.group).await.unwrap();
    assert_eq!(s.ana.device.pending_leaves(&s.group).unwrap().len(), 1);
    s.ana.device.add_user(&s.ana.directory, &mut s.ana.connection, &s.group, dario.user_id).await.unwrap();
    assert_eq!(users(&s.ana, &s.group).len(), 4);
    dario.join().await;

    // The epoch moved on, so the proposal is void. Carla notices when she reads, and asks again.
    s.bruno.receive(&s.bruno_group).await.unwrap();
    assert_eq!(s.bruno.device.pending_leaves(&s.bruno_group).unwrap(), []);
    assert!(s.carla.receive(&s.carla_group).await.unwrap().is_empty());
    assert!(s.carla.device.leaving(&s.carla_group).unwrap());
    s.bruno.receive(&s.bruno_group).await.unwrap();
    assert_eq!(s.bruno.device.pending_leaves(&s.bruno_group).unwrap().len(), 1);

    s.bruno.device.commit_leaves(&mut s.bruno.connection, &s.bruno_group).await.unwrap();
    assert!(matches!(s.carla.receive(&s.carla_group).await, Err(Error::Removed)));
    assert_eq!(users(&s.bruno, &s.bruno_group).len(), 3);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn two_members_commit_the_same_leave_and_the_first_one_wins() {
    let mut s = scene().await;
    s.carla.device.leave_group(&mut s.carla.connection, &s.carla_group).await.unwrap();
    s.ana.receive(&s.group).await.unwrap();
    s.bruno.receive(&s.bruno_group).await.unwrap();

    s.ana.device.commit_leaves(&mut s.ana.connection, &s.group).await.unwrap();
    // Bruno reads Ana's commit before he commits, so there is nothing left for him to do.
    assert_eq!(s.bruno.device.commit_leaves(&mut s.bruno.connection, &s.bruno_group).await.unwrap(), []);
    assert_eq!(users(&s.bruno, &s.bruno_group), sorted(vec![s.ana.user_id, s.bruno.user_id]));
    s.bruno.send(&s.bruno_group, b"hola").await;
    assert_eq!(s.ana.receive(&s.group).await.unwrap(), [from(s.bruno.user_id, b"hola")]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn leaving_takes_the_users_other_devices_with_it() {
    let mut s = scene().await;
    let mut tablet = s.carla.another_device(&s.services, "tablet").await;
    s.ana.device.add_user(&s.ana.directory, &mut s.ana.connection, &s.group, s.carla.user_id).await.unwrap();
    let tablet_group = tablet.join().await;
    s.carla.receive(&s.carla_group).await.unwrap();
    assert_eq!(s.ana.device.members(&s.group).unwrap().len(), 4);

    // The phone takes the tablet out, and then asks to go itself.
    s.carla.device.leave_group(&mut s.carla.connection, &s.carla_group).await.unwrap();
    assert!(matches!(tablet.receive(&tablet_group).await, Err(Error::Removed)));
    s.ana.receive(&s.group).await.unwrap();
    assert_eq!(s.ana.device.members(&s.group).unwrap().len(), 3);

    s.ana.device.commit_leaves(&mut s.ana.connection, &s.group).await.unwrap();
    assert!(matches!(s.carla.receive(&s.carla_group).await, Err(Error::Removed)));
    assert_eq!(users(&s.ana, &s.group), sorted(vec![s.ana.user_id, s.bruno.user_id]));
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_last_device_just_forgets_the_group_and_nobody_leaves_a_self_group() {
    let services = services().await;
    let mut ana = Person::new(&services, "ana").await;
    let own = ana.device.create_self_group(&mut ana.connection).await.unwrap();
    let refused = ana.device.leave_group(&mut ana.connection, &own).await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");

    let alone = ana.device.create_group(&mut ana.connection).await.unwrap();
    ana.send(&alone, b"nota").await;
    ana.device.leave_group(&mut ana.connection, &alone).await.unwrap();
    assert!(!ana.device.leaving(&alone).unwrap());
    let sent = ana.device.send(&mut ana.connection, &alone, b"mas").await;
    assert!(matches!(sent, Err(Error::Removed)), "{sent:?}");
    // What was said stays in the history; the app decides what to do with it.
    assert_eq!(ana.device.history(&alone).unwrap().len(), 1);
}
