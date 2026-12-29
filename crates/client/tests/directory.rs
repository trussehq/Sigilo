//! Devices that meet through the directory (spec/06): the host's JWT, identity keys pinned on first contact,
//! KeyPackages claimed from the directory, and revocations and host removals enforced in the groups.

mod common;

use common::*;
use ed25519_dalek::SigningKey;
use sigilo_client::{Connection, Device, Directory, Error, Settings};

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn people_meet_through_the_directory_and_new_devices_get_in() {
    let services = services().await;
    let (mut ana, mut bruno) = (Person::new(&services, "ana").await, Person::new(&services, "bruno").await);

    // Ana looks Bruno up by his host name, claims his KeyPackages and adds him.
    let bruno_id = ana.directory.lookup(&bruno.subject).await.unwrap();
    assert_eq!(bruno_id, bruno.user_id);
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno_id).await.unwrap();
    let bruno_group = bruno.join().await;
    ana.send(&group, b"hola bruno").await;
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), [from(ana.user_id, b"hola bruno")]);

    // Nothing is missing: adding him again does nothing.
    assert_eq!(ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno_id).await.unwrap(), []);

    // Bruno gets a second phone. Ana's device notices it's missing and adds it, and only it.
    let mut bruno2 = bruno.another_device(&services, "tablet").await;
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno_id).await.unwrap();
    let bruno2_group = bruno2.join().await;
    bruno.receive(&bruno_group).await.unwrap();
    bruno2.send(&bruno2_group, b"escribo desde la tablet").await;
    assert_eq!(ana.receive(&group).await.unwrap(), [from(bruno.user_id, b"escribo desde la tablet")]);
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), [from(bruno.user_id, b"escribo desde la tablet")]);

    // The directory's list isn't taken on faith: a user who has no identity key can't be added.
    let stranger = Directory::new(&services.directory, &services.host.token("sin-clave", false));
    let stranger_id = stranger.register().await.unwrap();
    let refused = ana.device.add_user(&ana.directory, &mut ana.connection, &group, stranger_id).await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");
    let _ = (&bruno.path, &bruno.key, &bruno.identity);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_changed_identity_key_is_a_warning_until_the_user_accepts_it() {
    let services = services().await;
    let (mut ana, bruno) = (Person::new(&services, "ana").await, Person::new(&services, "bruno").await);
    let first = ana.device.create_group(&mut ana.connection).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &first, bruno.user_id).await.unwrap();

    // Bruno loses everything and starts again with a new identity key (a login with a second factor).
    let strong = Directory::new(&services.directory, &services.host.token(&bruno.subject, true));
    let new_identity = SigningKey::from_bytes(&rand::random());
    strong.set_identity(&new_identity.verifying_key(), true).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut device = Device::create(&dir.path().join("d.db"), &rand::random(), &new_identity, bruno.user_id).unwrap();
    strong.register_device(&device.registration(), None).await.unwrap();
    let mut connection = Connection::connect(&services.delivery).await.unwrap();
    let mailbox = device.create_mailbox(&mut connection).await.unwrap();
    device.upload_key_packages(&strong, mailbox, 2).await.unwrap();

    // Ana's phone pinned the old key: it refuses, until she says the change is fine.
    let second = ana.device.create_group(&mut ana.connection).await.unwrap();
    let refused = ana.device.add_user(&ana.directory, &mut ana.connection, &second, bruno.user_id).await;
    assert!(matches!(refused, Err(Error::IdentityChanged(id)) if id == bruno.user_id), "{refused:?}");
    ana.device.trust_new_identity(&ana.directory, bruno.user_id).await.unwrap();
    ana.device.add_user(&ana.directory, &mut ana.connection, &second, bruno.user_id).await.unwrap();
    let joined = device.join(&mut connection, mailbox).await.unwrap();
    assert_eq!(joined.len(), 1);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn revoked_and_removed_devices_are_taken_out_of_the_groups() {
    let services = services().await;
    let settings = Settings { host_removal_key: services.host.removal_key.verifying_key().to_bytes().to_vec() };
    let (mut ana, mut bruno, mut carla) = (
        Person::new(&services, "ana").await,
        Person::new(&services, "bruno").await,
        Person::new(&services, "carla").await,
    );
    let group = ana.device.create_group_with(&mut ana.connection, &settings).await.unwrap();
    for user in [bruno.user_id, carla.user_id] {
        ana.device.add_user(&ana.directory, &mut ana.connection, &group, user).await.unwrap();
    }
    let (bruno_group, carla_group) = (bruno.join().await, carla.join().await);
    let mut bruno2 = bruno.another_device(&services, "tablet").await;
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno.user_id).await.unwrap();
    let bruno2_group = bruno2.join().await;
    for (who, group) in [(&mut bruno, &bruno_group), (&mut carla, &carla_group)] {
        who.receive(group).await.unwrap();
    }

    // Bruno revokes his tablet. Ana's phone reads it from the directory and takes the tablet out.
    let listed = |devices: Vec<sigilo_proto::mls::DeviceCredential>| {
        let mut ids: Vec<_> = devices.iter().map(|d| d.device_id).collect();
        ids.sort_unstable();
        ids
    };
    let mut both = vec![bruno.device.device_id(), bruno2.device.device_id()];
    both.sort_unstable();
    assert_eq!(listed(ana.device.devices_of(&ana.directory, bruno.user_id).await.unwrap()), both);
    assert!(!bruno2.device.is_revoked(&bruno2.directory).await.unwrap());
    bruno.directory.revoke(&bruno.identity, bruno.user_id, bruno2.device.device_id(), now()).await.unwrap();
    assert!(bruno2.device.is_revoked(&bruno2.directory).await.unwrap());
    assert!(!bruno.device.is_revoked(&bruno.directory).await.unwrap());
    assert_eq!(listed(ana.device.devices_of(&ana.directory, bruno.user_id).await.unwrap()), [bruno.device.device_id()]);
    ana.device.remove_revoked_devices(&ana.directory, &mut ana.connection, &group).await.unwrap();
    assert!(matches!(bruno2.receive(&bruno2_group).await, Err(Error::Removed)));
    bruno.receive(&bruno_group).await.unwrap();
    ana.send(&group, b"sin la tablet").await;
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), [from(ana.user_id, b"sin la tablet")]);
    // and it's not added again
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno.user_id).await.unwrap();

    carla.receive(&carla_group).await.unwrap();

    // The host removes Carla. Every member that runs it applies the same removal, but only the first commit counts.
    services.host.remove(&services.directory, &carla.subject).await;
    ana.device.enforce_host_removals(&ana.directory, &mut ana.connection).await.unwrap();
    assert!(matches!(carla.receive(&carla_group).await, Err(Error::Removed)));
    bruno.device.enforce_host_removals(&bruno.directory, &mut bruno.connection).await.unwrap();
    ana.send(&group, b"sin carla").await;
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), [from(ana.user_id, b"sin carla")]);
    // Carla isn't added again: the directory doesn't serve her devices, so there is nothing to add.
    let again = ana.device.add_user(&ana.directory, &mut ana.connection, &group, carla.user_id).await;
    assert_eq!(again.unwrap(), []);
}

/// A directory that answers like `real`, except that its first answer waits until `open` is told to go, and says
/// through `arrived` that someone is waiting.
async fn directory_that_waits_once(
    real: &str,
    arrived: std::sync::Arc<tokio::sync::Notify>,
    open: std::sync::Arc<tokio::sync::Notify>,
) -> String {
    use axum::{
        body::Bytes,
        extract::State,
        http::{HeaderMap, Method, StatusCode, Uri},
        routing::any,
        Router,
    };
    use std::sync::{atomic::AtomicBool, atomic::Ordering, Arc};

    struct Proxy {
        real: String,
        arrived: Arc<tokio::sync::Notify>,
        open: Arc<tokio::sync::Notify>,
        waited: AtomicBool,
    }
    async fn forward(
        State(proxy): State<Arc<Proxy>>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> (StatusCode, Bytes) {
        if !proxy.waited.swap(true, Ordering::SeqCst) {
            proxy.arrived.notify_one();
            proxy.open.notified().await;
        }
        let url = format!("{}{}", proxy.real, uri.path_and_query().map_or("", |p| p.as_str()));
        let mut request = reqwest::Client::new()
            .request(reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap(), url)
            .body(body);
        for name in ["authorization", "content-type"] {
            if let Some(value) = headers.get(name) {
                request = request.header(name, value.as_bytes());
            }
        }
        let answer = request.send().await.unwrap();
        (StatusCode::from_u16(answer.status().as_u16()).unwrap(), answer.bytes().await.unwrap())
    }

    let proxy =
        Arc::new(Proxy { real: real.trim_end_matches('/').into(), arrived, open, waited: AtomicBool::new(false) });
    let router = Router::new().fallback(any(forward)).with_state(proxy);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn two_members_that_take_out_the_same_revoked_device_dont_make_the_slower_one_fail() {
    use std::sync::Arc;
    use tokio::sync::Notify;

    let services = services().await;
    let (mut ana, mut bruno, mut carla) = (
        Person::new(&services, "ana").await,
        Person::new(&services, "bruno").await,
        Person::new(&services, "carla").await,
    );
    let group = ana.device.create_group(&mut ana.connection).await.unwrap();
    for user in [bruno.user_id, carla.user_id] {
        ana.device.add_user(&ana.directory, &mut ana.connection, &group, user).await.unwrap();
    }
    let (bruno_group, _) = (bruno.join().await, carla.join().await);
    let mut carla2 = carla.another_device(&services, "tablet").await;
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, carla.user_id).await.unwrap();
    carla2.join().await;
    bruno.receive(&bruno_group).await.unwrap();
    carla.directory.revoke(&carla.identity, carla.user_id, carla2.device.device_id(), now()).await.unwrap();

    // Bruno has read the group and asked the directory what was revoked; before the directory answers, Ana takes
    // the revoked device out. When the answer comes, the leaf Bruno meant to remove isn't there.
    let (arrived, open) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let slow = Directory::new(
        &directory_that_waits_once(&services.directory, arrived.clone(), open.clone()).await,
        &services.host.token(&bruno.subject, false),
    );
    let bruno_removes = bruno.device.remove_revoked_devices(&slow, &mut bruno.connection, &bruno_group);
    let ana_removes = async {
        arrived.notified().await;
        let done = ana.device.remove_revoked_devices(&ana.directory, &mut ana.connection, &group).await;
        open.notify_one();
        done
    };
    let (bruno_done, ana_done) = tokio::join!(bruno_removes, ana_removes);
    ana_done.unwrap();
    // It read Ana's commit, and had nothing left to remove.
    bruno_done.unwrap();
    // The group goes on.
    ana.send(&group, b"sin la tablet").await;
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), [from(ana.user_id, b"sin la tablet")]);
}
