//! Checks a running deployment from the client's side: two new users register, get tokens, make a group, talk,
//! and pass an attachment. `deploy/smoke.sh` runs it against the example deployment.
//!
//! - `SIGILO_SMOKE_URL`: the deployment's address, such as `https://sigilo.example.com`;
//! - `SIGILO_SMOKE_JWT_A` and `SIGILO_SMOKE_JWT_B`: your app's JWTs of two test users who never registered;
//! - `SIGILO_SMOKE_ISSUER_NAME` and `SIGILO_SMOKE_ORIGIN_NAME`: what the programs are configured with.

use ed25519_dalek::SigningKey;
use sigilo_client::{attachment_url, Connection, Device, Directory, Issuer};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} isn't set"))
}

struct User {
    directory: Directory,
    connection: Connection,
    device: Device,
    mailbox: [u8; 16],
    _dir: tempfile::TempDir,
}

async fn user(url: &str, delivery: &str, jwt: &str) -> User {
    let directory = Directory::new(&format!("{url}/directory"), jwt);
    let user_id = directory.register().await.expect("the directory registers the user");
    let identity = SigningKey::from_bytes(&rand::random());
    directory.set_identity(&identity.verifying_key(), false).await.expect("the identity key");
    let dir = tempfile::tempdir().expect("a folder for the device");
    let mut device = Device::create(&dir.path().join("device.db"), &rand::random(), &identity, user_id).unwrap();
    directory.register_device(&device.registration(), Some("smoke")).await.expect("the device");
    // The keys come from the directory's mirror, which everyone sees alike (spec/07 §7.5).
    let issuer =
        Issuer::new(&format!("{url}/issuer"), jwt, &env("SIGILO_SMOKE_ISSUER_NAME"), &env("SIGILO_SMOKE_ORIGIN_NAME"))
            .with_key_source(&format!("{url}/directory"));
    device.fetch_tokens(&issuer, 4).await.expect("tokens");
    // A real client lets them wait; this one spends them now.
    device.set_token_min_age(0);
    let mut connection = Connection::connect(delivery).await.expect("the delivery service");
    let mailbox = device.create_mailbox(&mut connection).await.expect("a mailbox");
    device.upload_key_packages(&directory, mailbox, 3).await.expect("key packages");
    User { directory, connection, device, mailbox, _dir: dir }
}

#[tokio::main]
async fn main() {
    let url = env("SIGILO_SMOKE_URL");
    let url = url.trim_end_matches('/');
    let delivery = format!("{}/v0/ws", url.replacen("http", "ws", 1));
    let mut ana = user(url, &delivery, &env("SIGILO_SMOKE_JWT_A")).await;
    let mut bruno = user(url, &delivery, &env("SIGILO_SMOKE_JWT_B")).await;

    let group = ana.device.create_group(&mut ana.connection).await.expect("a group");
    let user_id = bruno.device.user_id;
    ana.device.add_user(&ana.directory, &mut ana.connection, &group, user_id).await.expect("adding the other");
    let joined = bruno.device.join(&mut bruno.connection, bruno.mailbox).await.expect("joining").pop();
    let joined = joined.expect("a Welcome");
    ana.device.send(&mut ana.connection, &group, b"hello").await.expect("sending");
    let got = bruno.device.receive(&mut bruno.connection, &joined).await.expect("receiving");
    assert!(got.iter().any(|m| m.content == b"hello"), "the message didn't arrive");
    println!("ok: a group and a message");

    let file = [7u8; 1024];
    let attachment = ana.device.create_attachment(&mut ana.connection, 1024, 0).await.expect("an attachment");
    let http = reqwest::Client::new();
    let put = http.put(&attachment.upload_url).body(file.to_vec()).send().await.expect("uploading");
    put.error_for_status().expect("the storage takes it");
    let mut reader = Connection::connect(&delivery).await.expect("the delivery service");
    let download = attachment_url(&mut reader, attachment.id).await.expect("a URL to download it");
    let back = http.get(download).send().await.expect("downloading").error_for_status().expect("it is there");
    assert_eq!(back.bytes().await.expect("the content").as_ref(), file);
    println!("ok: an attachment up and down");
}
