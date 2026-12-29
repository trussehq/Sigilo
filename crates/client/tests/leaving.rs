//! Leaving a group (spec/04 §4.9): a member can't commit its own removal, so it says it leaves, and the next member
//! who sends a message or adds someone takes it out.

mod common;

use common::*;
use sigilo_client::{Error, Event, Member, Received};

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

fn left(user_id: [u8; 16]) -> Received {
    Received { sender: user_id, device_id: [0; 16], content: Vec::new(), event: Event::Left }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn whoever_speaks_next_takes_out_who_left_whatever_the_policy_says() {
    let mut s = scene().await;
    // Bruno isn't an admin: he can't take Carla out, but she can leave and he commits it.
    let refused = s.bruno.device.remove(&mut s.bruno.connection, &s.bruno_group, s.carla.user_id, None).await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");

    s.carla.device.leave_group(&mut s.carla.connection, &s.carla_group).await.unwrap();
    // She forgets the group at once.
    let sent = s.carla.device.send(&mut s.carla.connection, &s.carla_group, b"adios").await;
    assert!(matches!(sent, Err(Error::Removed)), "{sent:?}");

    // Bruno is told, once.
    assert_eq!(s.bruno.receive(&s.bruno_group).await.unwrap(), [left(s.carla.user_id)]);
    assert_eq!(s.bruno.receive(&s.bruno_group).await.unwrap(), []);
    let carla = Member { user_id: s.carla.user_id, device_id: s.carla.device.device_id() };
    assert_eq!(s.bruno.device.pending_leaves(&s.bruno_group).unwrap(), [carla]);
    assert_eq!(users(&s.bruno, &s.bruno_group).len(), 3);

    // Before what he says goes out, she is out.
    s.bruno.send(&s.bruno_group, b"sin carla").await;
    assert_eq!(s.bruno.device.pending_leaves(&s.bruno_group).unwrap(), []);
    assert_eq!(users(&s.bruno, &s.bruno_group), sorted(vec![s.ana.user_id, s.bruno.user_id]));
    assert_eq!(s.ana.receive(&s.group).await.unwrap(), [left(s.carla.user_id), from(s.bruno.user_id, b"sin carla")]);
    assert_eq!(users(&s.ana, &s.group), sorted(vec![s.ana.user_id, s.bruno.user_id]));
    // And what follows works as before.
    s.ana.send(&s.group, b"ok").await;
    assert_eq!(s.bruno.receive(&s.bruno_group).await.unwrap(), [from(s.ana.user_id, b"ok")]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_notice_holds_after_other_commits_and_two_members_can_commit_it() {
    let mut s = scene().await;
    s.carla.device.leave_group(&mut s.carla.connection, &s.carla_group).await.unwrap();
    s.ana.receive(&s.group).await.unwrap();
    // The group moves on by a commit that doesn't touch Carla, before anyone takes her out.
    let mut rules = s.ana.device.rules(&s.group).unwrap();
    rules.add_members = sigilo_client::PolicyActor::Everyone;
    s.ana.device.set_rules(&mut s.ana.connection, &s.group, &rules).await.unwrap();

    assert_eq!(s.bruno.receive(&s.bruno_group).await.unwrap(), [left(s.carla.user_id)]);
    assert_eq!(s.bruno.device.pending_leaves(&s.bruno_group).unwrap().len(), 1);
    s.bruno.device.commit_leaves(&mut s.bruno.connection, &s.bruno_group).await.unwrap();
    // Ana reads Bruno's commit before she would commit, so there is nothing left for her to do.
    assert_eq!(s.ana.device.commit_leaves(&mut s.ana.connection, &s.group).await.unwrap(), []);
    assert_eq!(users(&s.ana, &s.group), sorted(vec![s.ana.user_id, s.bruno.user_id]));
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn an_old_notice_doesnt_take_out_someone_who_came_back() {
    let mut s = scene().await;
    s.carla.device.leave_group(&mut s.carla.connection, &s.carla_group).await.unwrap();
    s.ana.receive(&s.group).await.unwrap();

    // Adding her again takes the old leaf out first.
    s.ana.device.add_user(&s.ana.directory, &mut s.ana.connection, &s.group, s.carla.user_id).await.unwrap();
    let back = s.carla.join().await;
    assert_eq!(back, s.carla_group);
    assert_eq!(s.ana.device.pending_leaves(&s.group).unwrap(), []);

    s.bruno.receive(&s.bruno_group).await.unwrap();
    assert_eq!(s.bruno.device.pending_leaves(&s.bruno_group).unwrap(), []);
    s.bruno.send(&s.bruno_group, b"hola de nuevo").await;
    assert_eq!(s.carla.receive(&back).await.unwrap(), [from(s.bruno.user_id, b"hola de nuevo")]);
    assert_eq!(users(&s.bruno, &s.bruno_group).len(), 3);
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

    // The phone takes the tablet out, and then says it goes.
    s.carla.device.leave_group(&mut s.carla.connection, &s.carla_group).await.unwrap();
    assert!(matches!(tablet.receive(&tablet_group).await, Err(Error::Removed)));
    assert_eq!(s.ana.receive(&s.group).await.unwrap(), [left(s.carla.user_id)]);
    assert_eq!(s.ana.device.members(&s.group).unwrap().len(), 3);

    s.ana.device.commit_leaves(&mut s.ana.connection, &s.group).await.unwrap();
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
    let sent = ana.device.send(&mut ana.connection, &alone, b"mas").await;
    assert!(matches!(sent, Err(Error::Removed)), "{sent:?}");
    // What was said stays in the history; the app decides what to do with it.
    assert_eq!(ana.device.history(&alone).unwrap().len(), 1);
}
