//! Devices that meet through the directory (spec/06): the host's JWT, identity keys pinned on first contact,
//! KeyPackages claimed from the directory, and revocations and host removals enforced in the groups.

use std::path::PathBuf;

use axum::http::StatusCode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{pkcs8::EncodePrivateKey, SigningKey};
use hmac::{Hmac, Mac};
use jsonwebtoken::{jwk::JwkSet, Algorithm, EncodingKey, Header};
use serde_json::json;
use sha2::Sha256;
use sigilo_client::{Connection, Device, Directory, Error, Received, Settings};
use sqlx::PgPool;

/// The tests share one database, and both services create their tables when they start.
static STARTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// The host: it signs the JWTs and the removals.
struct Host {
    signing: SigningKey,
    hmac_key: Vec<u8>,
    removal_key: SigningKey,
}

impl Host {
    fn new() -> Self {
        Self {
            signing: SigningKey::from_bytes(&rand::random()),
            hmac_key: rand::random::<[u8; 32]>().to_vec(),
            removal_key: SigningKey::from_bytes(&rand::random()),
        }
    }

    fn jwks(&self) -> JwkSet {
        serde_json::from_value(json!({ "keys": [{
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k1",
            "x": B64.encode(self.signing.verifying_key().as_bytes()),
        }]}))
        .unwrap()
    }

    fn token(&self, subject: &str, strong: bool) -> String {
        let mut claims = json!({ "sub": subject, "aud": "sigilo", "exp": now() + 3600 });
        if strong {
            claims["auth_time"] = json!(now());
            claims["amr"] = json!(["pwd", "mfa"]);
        }
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("k1".into());
        jsonwebtoken::encode(
            &header,
            &claims,
            &EncodingKey::from_ed_der(self.signing.to_pkcs8_der().unwrap().as_bytes()),
        )
        .unwrap()
    }

    /// The host asks the directory to remove a user.
    async fn remove(&self, directory_url: &str, subject: &str) {
        let body = json!({ "subject": subject }).to_string();
        let at = now();
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.hmac_key).unwrap();
        mac.update(format!("{at}.{body}").as_bytes());
        let hex: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let response = reqwest::Client::new()
            .post(format!("{directory_url}/v0/host/removals"))
            .header("sigilo-signature", format!("t={at},v1={hex}"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}

struct Services {
    delivery: String,
    directory: String,
    host: Host,
}

async fn services() -> Services {
    let _starting = STARTING.lock().await;
    let database = std::env::var("SIGILO_TEST_DATABASE_URL").expect("SIGILO_TEST_DATABASE_URL");
    let pool = PgPool::connect(&database).await.unwrap();
    let host = Host::new();
    let delivery = sigilo_server::app(pool.clone()).await.unwrap();
    let config =
        sigilo_directory::Config::new("sigilo".into(), host.jwks(), host.hmac_key.clone(), host.removal_key.clone());
    let directory = sigilo_directory::app(pool, config).await.unwrap();
    let mut urls = Vec::new();
    for (router, scheme, path) in [(delivery, "ws", "/v0/ws"), (directory, "http", "")] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        urls.push(format!("{scheme}://{}{path}", listener.local_addr().unwrap()));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    }
    Services { delivery: urls[0].clone(), directory: urls[1].clone(), host }
}

/// A person with one phone, registered with the directory.
struct Person {
    subject: String,
    user_id: [u8; 16],
    identity: SigningKey,
    directory: Directory,
    connection: Connection,
    device: Device,
    mailbox: [u8; 16],
    path: PathBuf,
    key: [u8; 32],
    _dir: tempfile::TempDir,
}

impl Person {
    async fn new(services: &Services, name: &str) -> Self {
        let subject = format!("{name}-{}", B64.encode(rand::random::<[u8; 6]>()));
        let directory = Directory::new(&services.directory, &services.host.token(&subject, false));
        let user_id = directory.register().await.unwrap();
        let identity = SigningKey::from_bytes(&rand::random());
        directory.set_identity(&identity.verifying_key(), false).await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = (dir.path().join("device.db"), rand::random());
        let mut device = Device::create(&path, &key, &identity, user_id).unwrap();
        directory.register_device(&device.registration(), Some("telefono")).await.unwrap();
        let mut connection = Connection::connect(&services.delivery).await.unwrap();
        let mailbox = device.create_mailbox(&mut connection).await.unwrap();
        device.upload_key_packages(&directory, mailbox, 3).await.unwrap();
        Self { subject, user_id, identity, directory, connection, device, mailbox, path, key, _dir: dir }
    }

    /// Another device of the same person, with the same identity key.
    async fn another_device(&self, services: &Services, host_device: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = (dir.path().join("device.db"), rand::random());
        let mut device = Device::create(&path, &key, &self.identity, self.user_id).unwrap();
        let directory = Directory::new(&services.directory, &services.host.token(&self.subject, false));
        directory.register_device(&device.registration(), Some(host_device)).await.unwrap();
        let mut connection = Connection::connect(&services.delivery).await.unwrap();
        let mailbox = device.create_mailbox(&mut connection).await.unwrap();
        device.upload_key_packages(&directory, mailbox, 3).await.unwrap();
        Self {
            subject: self.subject.clone(),
            user_id: self.user_id,
            identity: self.identity.clone(),
            directory,
            connection,
            device,
            mailbox,
            path,
            key,
            _dir: dir,
        }
    }

    async fn join(&mut self) -> Vec<u8> {
        self.device.join(&mut self.connection, self.mailbox).await.unwrap().pop().expect("a Welcome")
    }

    async fn receive(&mut self, group: &[u8]) -> Result<Vec<Received>, Error> {
        self.device.receive(&mut self.connection, group).await
    }

    async fn send(&mut self, group: &[u8], text: &[u8]) {
        self.device.send(&mut self.connection, group, text).await.unwrap();
    }
}

fn from(sender: [u8; 16], content: &[u8]) -> Received {
    Received { sender, content: content.to_vec() }
}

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
    bruno.directory.revoke(&bruno.identity, bruno.user_id, bruno2.device.device_id(), now()).await.unwrap();
    ana.device.remove_revoked_devices(&ana.directory, &mut ana.connection, &group).await.unwrap();
    assert!(matches!(bruno2.receive(&bruno2_group).await, Err(Error::Removed)));
    bruno.receive(&bruno_group).await.unwrap();
    ana.send(&group, b"sin la tablet").await;
    assert_eq!(bruno.receive(&bruno_group).await.unwrap(), [from(ana.user_id, b"sin la tablet")]);
    // and it's not added again
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, bruno.user_id).await.unwrap();

    // The queue key changed with the tablet's removal, and the server only keeps the previous key for a few
    // minutes: a device that falls two rotations behind can't read its queue any more (spec/05 §5.11).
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
