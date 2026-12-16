//! A group's rules (spec/04 §4.3): who may change them, and handing over the admin role before leaving.

mod common;

use common::*;
use sigilo_client::{Error, PolicyActor, Rules};

/// Ana (the admin) and Bruno in one group.
async fn pair(services: &Services) -> (Person, Person, Vec<u8>, Vec<u8>) {
    let (mut ana, mut bruno) = (Person::new(services, "ana").await, Person::new(services, "bruno").await);
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno.user_id).await.unwrap();
    let bruno_group = bruno.join().await;
    (ana, bruno, group, bruno_group)
}

fn only_admins(admins: &[[u8; 16]]) -> Rules {
    let mut admins = admins.to_vec();
    admins.sort_unstable();
    Rules {
        admins,
        add_members: PolicyActor::Admins,
        remove_members: PolicyActor::Admins,
        change_settings: PolicyActor::Admins,
    }
}

fn refused(result: Result<Vec<sigilo_client::Received>, Error>) {
    assert!(matches!(result, Err(Error::Refused(_))), "{result:?}");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn the_admin_role_is_handed_over_and_then_the_old_admin_can_leave() {
    let services = services().await;
    let (mut ana, mut bruno, group, bruno_group) = pair(&services).await;
    assert_eq!(ana.device.rules(&group).unwrap(), only_admins(&[ana.user_id]));
    // Ana is the only admin: leaving would leave nobody who can do what the rules leave to admins.
    let left = ana.device.leave_group(&mut ana.connection, &group).await;
    assert!(matches!(left, Err(Error::Refused(_))), "{left:?}");
    ana.send(&group, b"sigo aca").await;

    ana.device.set_rules(&mut ana.connection, &group, &only_admins(&[ana.user_id, bruno.user_id])).await.unwrap();
    bruno.receive(&bruno_group).await.unwrap();
    assert_eq!(bruno.device.rules(&bruno_group).unwrap(), only_admins(&[ana.user_id, bruno.user_id]));

    ana.device.leave_group(&mut ana.connection, &group).await.unwrap();
    bruno.receive(&bruno_group).await.unwrap();
    bruno.send(&bruno_group, b"soy el admin").await;
    // Now an admin, he can do what admins do.
    let mut carla = Person::new(&services, "carla").await;
    bruno.device.add_user(&bruno.directory, &mut bruno.connection, &bruno_group, carla.user_id).await.unwrap();
    carla.join().await;
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn only_an_admin_changes_the_admins_and_one_of_them_has_to_be_in_the_group() {
    let services = services().await;
    let (mut ana, mut bruno, group, bruno_group) = pair(&services).await;
    let stranger = rand::random::<[u8; 16]>();

    // Bruno isn't an admin, and by default only admins change settings.
    let mine = only_admins(&[ana.user_id, bruno.user_id]);
    refused(bruno.device.set_rules(&mut bruno.connection, &bruno_group, &mine).await);
    // Ana can't leave the group without one among its members.
    refused(ana.device.set_rules(&mut ana.connection, &group, &only_admins(&[])).await);
    refused(ana.device.set_rules(&mut ana.connection, &group, &only_admins(&[stranger])).await);
    assert_eq!(ana.device.rules(&group).unwrap(), only_admins(&[ana.user_id]));

    // With settings open to everyone, Bruno changes them, but still not who the admins are.
    let mut open = only_admins(&[ana.user_id]);
    open.change_settings = PolicyActor::Everyone;
    ana.device.set_rules(&mut ana.connection, &group, &open).await.unwrap();
    bruno.receive(&bruno_group).await.unwrap();
    let mut grab = open.clone();
    grab.admins = only_admins(&[bruno.user_id]).admins;
    refused(bruno.device.set_rules(&mut bruno.connection, &bruno_group, &grab).await);
    let mut looser = open;
    looser.remove_members = PolicyActor::Everyone;
    bruno.device.set_rules(&mut bruno.connection, &bruno_group, &looser).await.unwrap();
    ana.receive(&group).await.unwrap();
    assert_eq!(ana.device.rules(&group).unwrap(), looser);
    ana.send(&group, b"sigo").await;
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), [from(ana.user_id, b"sigo")]);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_self_groups_rules_never_change() {
    let services = services().await;
    let mut ana = Person::new(&services, "ana").await;
    let own = ana.device.create_self_group(&mut ana.connection).await.unwrap();
    let mut rules = ana.device.rules(&own).unwrap();
    rules.add_members = PolicyActor::Everyone;
    refused(ana.device.set_rules(&mut ana.connection, &own, &rules).await);
}
