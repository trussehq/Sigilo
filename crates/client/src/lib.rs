//! The client SDK: groups, transport and the device's encrypted database.
//!
//! Every operation that changes state does it in one database transaction, so a
//! crash or an error leaves the device as it was before. Not here yet: removals
//! and the rest of the policy, resync, the directory.

mod connection;
mod store;

use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use ::tls_codec::{Deserialize, Serialize, VLBytes};
pub use connection::Connection;
use ed25519_dalek::SigningKey;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::CryptoProvider;
use rusqlite::{params, OptionalExtension};
use sigilo_proto::{
    crypto::queue_auth_key,
    envelope::{self, Kind},
    frames::{self, RequestType, Status},
    mls,
};
use store::Provider;

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;
const DAY: u64 = 86_400;
/// Epochs whose outer secret is kept, the current one included (spec/02 §2.7).
const EPOCHS: u64 = 4;

pub type GroupId = Vec<u8>;

#[derive(Debug)]
pub enum Error {
    /// The delivery service answered with an error.
    Server(Status),
    Transport(String),
    Mls(String),
    Store(String),
    /// This client won't do it: the reason.
    Refused(&'static str),
}

impl Error {
    fn transport(e: impl std::fmt::Display) -> Self {
        Self::Transport(e.to_string())
    }

    fn mls(e: impl std::fmt::Debug) -> Self {
        Self::Mls(format!("{e:?}"))
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Store(e.to_string())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Received {
    pub sender: [u8; 16],
    pub content: Vec<u8>,
}

/// A message in a group's history.
#[derive(Debug, PartialEq, Eq)]
pub struct Stored {
    pub sender: [u8; 16],
    pub content: Vec<u8>,
    /// False for a message of this device that never reached the queue.
    pub sent: bool,
}

/// One device of a user, and its database.
pub struct Device {
    db: rusqlite::Connection,
    crypto: CryptoProvider,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    pub user_id: [u8; 16],
}

struct GroupRow {
    queue: mls::Queue,
    rotation_secret: Vec<u8>,
    cursor: u64,
    pending_commit: Option<Vec<u8>>,
}

enum Applied {
    Skipped,
    Message(Received),
    Commit,
    OwnCommit,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock after 1970").as_secs()
}

fn extension(kind: u16, value: &impl Serialize) -> Extension {
    Extension::Unknown(kind, UnknownExtension(value.tls_serialize_detached().expect("in-memory serialization")))
}

fn capabilities() -> Capabilities {
    let extensions =
        [mls::EXT_MAILBOX, mls::EXT_QUEUE, mls::EXT_POLICY, mls::EXT_ROTATION, mls::EXT_PROFILE, mls::EXT_LAST_SEEN]
            .map(ExtensionType::Unknown);
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&extensions),
        None,
        Some(&[CredentialType::Other(mls::CREDENTIAL_DEVICE)]),
    )
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder().max_past_epochs(EPOCHS as usize - 1).use_ratchet_tree_extension(true).build()
}

fn device_credential(credential: &Credential) -> Option<mls::DeviceCredential> {
    (credential.credential_type() == CredentialType::Other(mls::CREDENTIAL_DEVICE))
        .then(|| mls::DeviceCredential::tls_deserialize_exact(credential.serialized_content()).ok())
        .flatten()
}

/// Checks 1 and 2 of spec/01 §1.3: they depend only on the bytes.
fn valid_leaf(credential: &Credential, signature_key: &[u8]) -> Option<mls::DeviceCredential> {
    device_credential(credential).filter(|c| c.verify(signature_key))
}

fn last_seen() -> Result<Extensions<LeafNode>, Error> {
    Extensions::single(extension(mls::EXT_LAST_SEEN, &mls::LastSeen { at: now() })).map_err(Error::mls)
}

fn array<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::Store("a stored value has the wrong size".into()))
}

/// spec/04 §4.5, for the commits this milestone makes: an admin adding leaves.
/// Anything else is rejected until its rules are implemented.
fn valid_commit(group: &MlsGroup, committer: [u8; 16], staged: &StagedCommit) -> bool {
    let Some(policy) =
        group.extensions().unknown(mls::EXT_POLICY).and_then(|e| mls::Policy::tls_deserialize_exact(&e.0).ok())
    else {
        return false;
    };
    let only_adds = staged.queued_proposals().all(|p| matches!(p.proposal(), Proposal::Add(_)));
    let admin = policy.admins.as_slice().as_chunks::<16>().0.contains(&committer);
    let added = staged.add_proposals().count();
    let fits = policy.max_leaves == 0 || group.members().count() + added <= usize::from(policy.max_leaves);
    let leaf_is_valid = |leaf: &LeafNode| {
        leaf.extensions().unknown(mls::EXT_LAST_SEEN).is_some()
            && valid_leaf(leaf.credential(), leaf.signature_key().as_slice()).is_some_and(|c| {
                group.members().all(|m| {
                    device_credential(&m.credential)
                        .is_none_or(|o| o.user_id != c.user_id || o.identity_key == c.identity_key)
                })
            })
    };
    only_adds
        && (added == 0 || admin)
        && fits
        && staged.add_proposals().all(|a| leaf_is_valid(a.add_proposal().key_package().leaf_node()))
        && staged.update_path_leaf_node().is_none_or(leaf_is_valid)
}

impl Device {
    /// A new device of `user_id`, with a credential signed by the user's identity key.
    pub fn create(path: &Path, key: &[u8; 32], identity: &SigningKey, user_id: [u8; 16]) -> Result<Self, Error> {
        let db = store::open(path, key)?;
        if db.query_row("SELECT count(*) FROM device", [], |r| r.get::<_, i64>(0))? != 0 {
            return Err(Error::Refused("this database already has a device"));
        }
        let crypto = CryptoProvider::new().map_err(Error::mls)?;
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(Error::mls)?;
        let device = mls::DeviceCredential::issue(identity, user_id, rand::random(), signer.public(), now());
        let credential = Credential::new(
            CredentialType::Other(mls::CREDENTIAL_DEVICE),
            device.tls_serialize_detached().map_err(Error::mls)?,
        );
        let tx = db.unchecked_transaction()?;
        signer.store(Provider::new(&crypto, &db).storage()).map_err(Error::mls)?;
        tx.execute(
            "INSERT INTO device VALUES (1, ?, ?, ?)",
            params![user_id, signer.public(), credential.serialized_content()],
        )?;
        tx.execute("INSERT INTO pins VALUES (?, ?)", params![user_id, identity.verifying_key().to_bytes().to_vec()])?;
        tx.commit()?;
        let credential = CredentialWithKey { credential, signature_key: signer.public().into() };
        Ok(Self { db, crypto, signer, credential, user_id })
    }

    /// Opens a device made with [`Device::create`]. A wrong key is refused.
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Self, Error> {
        let db = store::open(path, key)?;
        let (user_id, public, credential): (Vec<u8>, Vec<u8>, Vec<u8>) = db
            .query_row("SELECT user_id, signature_public_key, credential FROM device", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?
            .ok_or(Error::Refused("this database has no device"))?;
        let crypto = CryptoProvider::new().map_err(Error::mls)?;
        let signer =
            SignatureKeyPair::read(Provider::new(&crypto, &db).storage(), &public, CIPHERSUITE.signature_algorithm())
                .ok_or(Error::Store("the signature key is missing".into()))?;
        let credential = CredentialWithKey {
            credential: Credential::new(CredentialType::Other(mls::CREDENTIAL_DEVICE), credential),
            signature_key: public.into(),
        };
        Ok(Self { db, crypto, signer, credential, user_id: array(user_id)? })
    }

    fn provider(&self) -> Provider<'_> {
        Provider::new(&self.crypto, &self.db)
    }

    /// Runs `f` in a transaction: if it fails, nothing it did stays.
    fn atomically<T>(&self, f: impl FnOnce(&Provider<'_>) -> Result<T, Error>) -> Result<T, Error> {
        let tx = self.db.unchecked_transaction()?;
        let out = f(&self.provider())?;
        tx.commit()?;
        Ok(out)
    }

    pub fn groups(&self) -> Result<Vec<GroupId>, Error> {
        let mut statement = self.db.prepare("SELECT group_id FROM groups ORDER BY rowid")?;
        let groups = statement.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        Ok(groups)
    }

    pub fn history(&self, group: &[u8]) -> Result<Vec<Stored>, Error> {
        let mut statement = self.db.prepare(
            "SELECT sender, content, seq IS NOT NULL FROM messages WHERE group_id = ? \
             ORDER BY coalesce(seq, 1 << 62), id",
        )?;
        let rows = statement.query_map([group], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.map(|row| {
            let (sender, content, sent) = row?;
            Ok(Stored { sender: array(sender)?, content, sent })
        })
        .collect()
    }

    fn group_row(&self, group: &[u8]) -> Result<GroupRow, Error> {
        let (queue_id, knock_key, rotation_secret, cursor, pending_commit): (Vec<u8>, Vec<u8>, Vec<u8>, i64, _) = self
            .db
            .query_row(
                "SELECT queue_id, knock_key, rotation_secret, cursor, pending_commit FROM groups WHERE group_id = ?",
                [group],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?
            .ok_or(Error::Refused("unknown group"))?;
        let queue = mls::Queue { queue_id: array(queue_id)?, knock_key: array(knock_key)? };
        Ok(GroupRow { queue, rotation_secret, cursor: cursor as u64, pending_commit })
    }

    fn auth(&self, row: &GroupRow) -> SigningKey {
        queue_auth_key(&self.crypto, &row.rotation_secret, &row.queue.queue_id)
    }

    /// Outer secrets of the kept epochs, newest first.
    fn outer_secrets(&self, group: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        let mut statement =
            self.db.prepare("SELECT secret FROM outer_secrets WHERE group_id = ? ORDER BY epoch DESC")?;
        let secrets = statement.query_map([group], |r| r.get(0))?.collect::<Result<_, _>>()?;
        Ok(secrets)
    }

    fn export(&self, group: &MlsGroup, label: &str, context: &[u8]) -> Result<Vec<u8>, Error> {
        group.export_secret(&self.crypto, label, context, 32).map_err(Error::mls)
    }

    /// Keeps the outer secret of the group's current epoch and drops the old ones.
    fn new_epoch(&self, group: &MlsGroup, queue: &mls::Queue) -> Result<(), Error> {
        let epoch = group.epoch().as_u64() as i64;
        let secret = self.export(group, "Sigilo v0 outer", &queue.queue_id)?;
        let id = group.group_id().as_slice();
        self.db.execute("INSERT OR REPLACE INTO outer_secrets VALUES (?, ?, ?)", params![id, epoch, secret])?;
        self.db.execute(
            "DELETE FROM outer_secrets WHERE group_id = ? AND epoch <= ?",
            params![id, epoch - EPOCHS as i64],
        )?;
        Ok(())
    }

    fn load(&self, provider: &Provider<'_>, group: &[u8]) -> Result<MlsGroup, Error> {
        MlsGroup::load(provider.storage(), &openmls::prelude::GroupId::from_slice(group))
            .map_err(Error::mls)?
            .ok_or(Error::Refused("unknown group"))
    }

    pub async fn create_mailbox(&mut self, connection: &mut Connection) -> Result<[u8; 16], Error> {
        let (id, seed): ([u8; 16], [u8; 32]) = (rand::random(), rand::random());
        let request = frames::CreateMailbox {
            token: VLBytes::new(Vec::new()),
            mailbox_id: id,
            mailbox_public_key: VLBytes::new(SigningKey::from_bytes(&seed).verifying_key().to_bytes().to_vec()),
        };
        connection.request(RequestType::CreateMailbox, &request, None).await?;
        self.db.execute("INSERT INTO mailboxes (mailbox_id, seed) VALUES (?, ?)", params![id, seed])?;
        Ok(id)
    }

    /// A KeyPackage with the lifetime of spec/04 §4.5, for others to add this device.
    pub fn key_package(&mut self, mailbox: [u8; 16]) -> Result<Vec<u8>, Error> {
        let extensions = Extensions::single(extension(mls::EXT_MAILBOX, &mls::Mailbox { mailbox_id: mailbox }))
            .map_err(Error::mls)?;
        self.atomically(|provider| {
            KeyPackage::builder()
                .key_package_lifetime(Lifetime::init(now() - 2 * DAY, now() + 82 * DAY))
                .key_package_extensions(extensions)
                .leaf_node_extensions(last_seen()?)
                .leaf_node_capabilities(capabilities())
                .build(CIPHERSUITE, provider, &self.signer, self.credential.clone())
                .map_err(Error::mls)?
                .key_package()
                .tls_serialize_detached()
                .map_err(Error::mls)
        })
    }

    pub async fn create_group(&mut self, connection: &mut Connection) -> Result<GroupId, Error> {
        let queue = mls::Queue { queue_id: rand::random(), knock_key: rand::random() };
        let required = RequiredCapabilitiesExtension::new(
            &[mls::EXT_QUEUE, mls::EXT_POLICY].map(ExtensionType::Unknown),
            &[],
            &[CredentialType::Other(mls::CREDENTIAL_DEVICE)],
        );
        let policy = mls::Policy {
            policy_version: 0,
            admins: VLBytes::new(self.user_id.to_vec()),
            add_members: mls::PolicyActor::Admins,
            remove_members: mls::PolicyActor::Admins,
            change_settings: mls::PolicyActor::Admins,
            disappearing_seconds: 0,
            self_group: 0,
            only_users: VLBytes::new(Vec::new()),
            host_removal_key: VLBytes::new(Vec::new()),
            max_leaves: mls::DEFAULT_MAX_LEAVES,
        };
        let context = Extensions::from_vec(vec![
            Extension::RequiredCapabilities(required),
            extension(mls::EXT_QUEUE, &queue),
            extension(mls::EXT_POLICY, &policy),
        ])
        .map_err(Error::mls)?;
        let (id, auth) = self.atomically(|provider| {
            let group = MlsGroup::builder()
                .ciphersuite(CIPHERSUITE)
                .with_capabilities(capabilities())
                .with_leaf_node_extensions(last_seen()?)
                .map_err(Error::mls)?
                .with_group_context_extensions(context)
                .max_past_epochs(EPOCHS as usize - 1)
                .use_ratchet_tree_extension(true)
                .build(provider, &self.signer, self.credential.clone())
                .map_err(Error::mls)?;
            let rotation_secret = self.export(&group, "Sigilo v0 rotation", &queue.queue_id)?;
            let id = group.group_id().as_slice().to_vec();
            self.db.execute(
                "INSERT INTO groups (group_id, queue_id, knock_key, rotation_secret) VALUES (?, ?, ?, ?)",
                params![id, queue.queue_id, queue.knock_key, rotation_secret],
            )?;
            self.new_epoch(&group, &queue)?;
            Ok((id, queue_auth_key(&self.crypto, &rotation_secret, &queue.queue_id)))
        })?;
        let request = frames::CreateQueue {
            token: VLBytes::new(Vec::new()),
            queue_id: queue.queue_id,
            auth_public_key: VLBytes::new(auth.verifying_key().to_bytes().to_vec()),
        };
        if let Err(e) = connection.request(RequestType::CreateQueue, &request, None).await {
            // shortcut: a crash right here leaves a group without a queue; a later milestone cleans those up.
            self.atomically(|provider| {
                self.load(provider, &id)?.delete(provider.storage()).map_err(Error::mls)?;
                self.db.execute("DELETE FROM groups WHERE group_id = ?", [&id])?;
                self.db.execute("DELETE FROM outer_secrets WHERE group_id = ?", [&id])?;
                Ok(())
            })?;
            return Err(e);
        }
        Ok(id)
    }

    /// Sends the envelope and returns its sequence number.
    async fn publish(&self, connection: &mut Connection, group: &[u8], message: &[u8]) -> Result<u64, Error> {
        let row = self.group_row(group)?;
        let secret = self.outer_secrets(group)?.into_iter().next().ok_or(Error::Refused("no epoch secret"))?;
        let envelope =
            envelope::seal(&self.crypto, Kind::Message, &secret, &row.queue.queue_id, rand::random(), message)
                .map_err(Error::mls)?;
        let request = frames::Publish { queue_id: row.queue.queue_id, envelope: VLBytes::new(envelope), expires_in: 0 };
        let seq = connection.request(RequestType::Publish, &request, Some(&self.auth(&row))).await?;
        Ok(u64::from_be_bytes(array(seq)?))
    }

    pub async fn send(&mut self, connection: &mut Connection, group: &[u8], content: &[u8]) -> Result<(), Error> {
        // The message is stored before it's sent: if sending fails, history says so.
        let (message, id) = self.atomically(|provider| {
            let mut mls = self.load(provider, group)?;
            let message = mls
                .create_message(provider, &self.signer, content)
                .map_err(Error::mls)?
                .tls_serialize_detached()
                .map_err(Error::mls)?;
            self.db.execute(
                "INSERT INTO messages (group_id, sender, content) VALUES (?, ?, ?)",
                params![group, self.user_id, content],
            )?;
            Ok((message, self.db.last_insert_rowid()))
        })?;
        let seq = self.publish(connection, group, &message).await?;
        self.db.execute("UPDATE messages SET seq = ? WHERE id = ?", params![seq as i64, id])?;
        Ok(())
    }

    /// Reads the queue to its end, applying the valid commits on the way. It also
    /// finishes what an earlier run left half done: a commit not yet published, a
    /// Welcome not yet delivered.
    pub async fn receive(&mut self, connection: &mut Connection, group: &[u8]) -> Result<Vec<Received>, Error> {
        Ok(self.sync(connection, group).await?.0)
    }

    /// Returns what arrived and whether this device's own pending commit won.
    async fn sync(&mut self, connection: &mut Connection, group: &[u8]) -> Result<(Vec<Received>, bool), Error> {
        let (mut received, mut won, mut published) = (Vec::new(), false, false);
        loop {
            let row = self.group_row(group)?;
            let request = frames::Fetch { id: row.queue.queue_id, after_seq: row.cursor, max: 100 };
            let body = connection.request(RequestType::Fetch, &request, Some(&self.auth(&row))).await?;
            let items = frames::Items::tls_deserialize_exact(body).map_err(Error::transport)?.items;
            if items.is_empty() {
                // A commit of ours that the queue doesn't have yet: publish it, then read it back.
                if let (false, Some(commit)) = (published, &row.pending_commit) {
                    self.publish(connection, group, commit).await?;
                    published = true;
                    continue;
                }
                self.deliver_welcome(connection, group).await?;
                return Ok((received, won));
            }
            for item in items {
                match self.apply(group, &item)? {
                    Applied::Message(message) => received.push(message),
                    Applied::OwnCommit => won = true,
                    Applied::Commit | Applied::Skipped => {}
                }
            }
        }
    }

    async fn deliver_welcome(&self, connection: &mut Connection, group: &[u8]) -> Result<(), Error> {
        let pending: Option<(Vec<u8>, Vec<u8>)> = self
            .db
            .query_row(
                "SELECT pending_welcome, pending_mailbox FROM groups \
                 WHERE group_id = ? AND pending_commit IS NULL AND pending_welcome IS NOT NULL",
                [group],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((welcome, mailbox)) = pending else { return Ok(()) };
        let request = frames::PostWelcome {
            mailbox_id: array(mailbox)?,
            envelope: VLBytes::new(envelope::seal_welcome(&welcome).map_err(Error::mls)?),
        };
        // A mailbox that's gone won't come back: don't retry forever.
        match connection.request(RequestType::PostWelcome, &request, None).await {
            Ok(_) | Err(Error::Server(Status::UnknownMailbox)) => {}
            Err(e) => return Err(e),
        }
        self.db
            .execute("UPDATE groups SET pending_welcome = NULL, pending_mailbox = NULL WHERE group_id = ?", [group])?;
        Ok(())
    }

    /// One queue item, in one transaction together with the new cursor. What can't
    /// be applied is skipped, and the cursor moves on (spec/03 §3.4).
    fn apply(&self, group: &[u8], item: &frames::Item) -> Result<Applied, Error> {
        let tx = self.db.unchecked_transaction()?;
        let applied = match self.apply_inner(&self.provider(), group, item) {
            Ok(applied) => applied,
            Err(Failure::Skip) => {
                drop(tx);
                self.db.execute("UPDATE groups SET cursor = ? WHERE group_id = ?", params![item.seq as i64, group])?;
                return Ok(Applied::Skipped);
            }
            Err(Failure::Fatal(e)) => return Err(e),
        };
        self.db.execute("UPDATE groups SET cursor = ? WHERE group_id = ?", params![item.seq as i64, group])?;
        tx.commit()?;
        Ok(applied)
    }

    fn apply_inner(&self, provider: &Provider<'_>, group: &[u8], item: &frames::Item) -> Result<Applied, Failure> {
        let row = self.group_row(group)?;
        // Envelopes this device can't open come from epochs it doesn't have.
        let opened = self.outer_secrets(group)?.iter().find_map(|secret| {
            envelope::open(&self.crypto, secret, &row.queue.queue_id, item.envelope.as_slice()).ok()
        });
        let Some((Kind::Message, message)) = opened else { return Err(Failure::Skip) };
        let mut mls = self.load(provider, group)?;
        // Our own commit is recognized by its bytes, never by what MLS says (spec/04 §4.5).
        if row.pending_commit.as_deref() == Some(message.as_slice()) {
            mls.merge_pending_commit(provider).map_err(Error::mls)?;
            self.new_epoch(&mls, &row.queue)?;
            self.db.execute("UPDATE groups SET pending_commit = NULL WHERE group_id = ?", [group])?;
            return Ok(Applied::OwnCommit);
        }
        let message = MlsMessageIn::tls_deserialize_exact(message).map_err(|_| Failure::Skip)?;
        let message = message.try_into_protocol_message().map_err(|_| Failure::Skip)?;
        let processed = match mls.process_message(provider, message) {
            Ok(processed) => processed,
            Err(ProcessMessageError::StorageError(e)) => return Err(Failure::Fatal(Error::mls(e))),
            // Rejecting only for a lifetime must not look like a stale commit.
            Err(e) if format!("{e:?}").contains("Lifetime") => {
                return Err(Failure::Fatal(Error::Refused(
                    "a KeyPackage is outside its lifetime: check this device's clock",
                )))
            }
            Err(_) => return Err(Failure::Skip),
        };
        let sender = device_credential(processed.credential()).ok_or(Failure::Skip)?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(content) => {
                let content = content.into_bytes();
                self.db.execute(
                    "INSERT INTO messages (group_id, seq, sender, content) VALUES (?, ?, ?, ?)",
                    params![group, item.seq as i64, sender.user_id, content],
                )?;
                Ok(Applied::Message(Received { sender: sender.user_id, content }))
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if !valid_commit(&mls, sender.user_id, &staged) {
                    return Err(Failure::Skip);
                }
                // Another commit won this epoch: ours, and the Welcome that went with it, are void.
                if row.pending_commit.is_some() {
                    mls.clear_pending_commit(provider.storage()).map_err(Error::mls)?;
                    self.db.execute(
                        "UPDATE groups SET pending_commit = NULL, pending_welcome = NULL, pending_mailbox = NULL \
                         WHERE group_id = ?",
                        [group],
                    )?;
                }
                mls.merge_staged_commit(provider, *staged).map_err(Error::mls)?;
                self.new_epoch(&mls, &row.queue)?;
                Ok(Applied::Commit)
            }
            _ => Err(Failure::Skip),
        }
    }

    /// All four checks of spec/01 §1.3, before using something (not for commit validity).
    fn accept(&self, credential: &Credential, signature_key: &[u8]) -> Result<(), Error> {
        let device = valid_leaf(credential, signature_key).ok_or(Error::Refused("invalid device credential"))?;
        self.db.execute(
            "INSERT OR IGNORE INTO pins VALUES (?, ?)",
            params![device.user_id, device.identity_key.as_slice()],
        )?;
        let pinned: Vec<u8> =
            self.db.query_row("SELECT identity_key FROM pins WHERE user_id = ?", [device.user_id], |r| r.get(0))?;
        if pinned != device.identity_key.as_slice() {
            return Err(Error::Refused("the identity key of this user changed"));
        }
        // Revocations and host removals arrive with the directory.
        Ok(())
    }

    /// Adds the device that published `key_package` and sends it the Welcome.
    pub async fn add(
        &mut self,
        connection: &mut Connection,
        group: &[u8],
        key_package: &[u8],
    ) -> Result<Vec<Received>, Error> {
        // First settle whatever an earlier run left pending.
        let mut received = self.sync(connection, group).await?.0;
        let key_package = KeyPackageIn::tls_deserialize_exact(key_package)
            .map_err(Error::mls)?
            .validate(&self.crypto, ProtocolVersion::Mls10)
            .map_err(Error::mls)?;
        let leaf = key_package.leaf_node();
        self.accept(leaf.credential(), leaf.signature_key().as_slice())?;
        let lifetime = key_package.life_time();
        if lifetime.not_before() > now() - DAY || lifetime.not_after() < now() + 31 * DAY {
            return Err(Error::Refused("the KeyPackage is outside the window to use it"));
        }
        let mailbox = key_package
            .extensions()
            .unknown(mls::EXT_MAILBOX)
            .and_then(|e| mls::Mailbox::tls_deserialize_exact(&e.0).ok())
            .ok_or(Error::Refused("the KeyPackage has no mailbox"))?;
        let row = self.group_row(group)?;
        // Adding doesn't rotate, so the secret the new member needs already exists (spec/04 §4.5).
        let rotation = mls::Rotation { rotation_epoch: 0, rotation_secret: VLBytes::new(row.rotation_secret.clone()) };
        // Staged and stored in one step: from here on, a crash is recovered by `sync`.
        self.atomically(|provider| {
            let mut mls = self.load(provider, group)?;
            let bundle = mls
                .commit_builder()
                .propose_adds([key_package])
                .load_psks(provider.storage())
                .map_err(Error::mls)?
                .create_group_info_with_extensions([extension(mls::EXT_ROTATION, &rotation)])
                .map_err(Error::mls)?
                .build(provider.rand(), provider.crypto(), &self.signer, |_| true)
                .map_err(Error::mls)?
                .stage_commit(provider)
                .map_err(Error::mls)?;
            let commit = bundle.commit().tls_serialize_detached().map_err(Error::mls)?;
            let welcome = bundle
                .to_welcome_msg()
                .ok_or(Error::Refused("the commit has no Welcome"))?
                .tls_serialize_detached()
                .map_err(Error::mls)?;
            self.db.execute(
                "UPDATE groups SET pending_commit = ?, pending_welcome = ?, pending_mailbox = ? WHERE group_id = ?",
                params![commit, welcome, mailbox.mailbox_id, group],
            )?;
            Ok(())
        })?;
        let (more, won) = self.sync(connection, group).await?;
        received.extend(more);
        if won {
            Ok(received)
        } else {
            Err(Error::Refused("another commit got there first: try again"))
        }
    }

    /// Joins the groups whose Welcome is waiting in the mailbox.
    pub async fn join(&mut self, connection: &mut Connection, mailbox: [u8; 16]) -> Result<Vec<GroupId>, Error> {
        let (seed, cursor): (Vec<u8>, i64) = self
            .db
            .query_row("SELECT seed, cursor FROM mailboxes WHERE mailbox_id = ?", [mailbox], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?
            .ok_or(Error::Refused("unknown mailbox"))?;
        let key = SigningKey::from_bytes(&array(seed)?);
        let request = frames::Fetch { id: mailbox, after_seq: cursor as u64, max: 100 };
        let body = connection.request(RequestType::FetchMailbox, &request, Some(&key)).await?;
        let mut groups = Vec::new();
        for item in frames::Items::tls_deserialize_exact(body).map_err(Error::transport)?.items {
            // Anyone can post to a mailbox: what doesn't work out is dropped.
            let joined = self.atomically(|provider| {
                let group = self.join_one(provider, item.envelope.as_slice())?;
                self.db.execute(
                    "UPDATE mailboxes SET cursor = ? WHERE mailbox_id = ?",
                    params![item.seq as i64, mailbox],
                )?;
                Ok(group)
            });
            match joined {
                Ok(group) => groups.push(group),
                Err(_) => {
                    self.db.execute(
                        "UPDATE mailboxes SET cursor = ? WHERE mailbox_id = ?",
                        params![item.seq as i64, mailbox],
                    )?;
                }
            }
        }
        Ok(groups)
    }

    fn join_one(&self, provider: &Provider<'_>, envelope: &[u8]) -> Result<GroupId, Error> {
        let message = envelope::open_welcome(envelope).map_err(Error::mls)?;
        let MlsMessageBodyIn::Welcome(welcome) =
            MlsMessageIn::tls_deserialize_exact(message).map_err(Error::mls)?.extract()
        else {
            return Err(Error::Refused("not a Welcome"));
        };
        let processed = ProcessedWelcome::new_from_welcome(provider, &join_config(), welcome).map_err(Error::mls)?;
        let rotation = processed
            .unverified_group_info()
            .extensions()
            .unknown(mls::EXT_ROTATION)
            .and_then(|e| mls::Rotation::tls_deserialize_exact(&e.0).ok())
            .ok_or(Error::Refused("the Welcome has no rotation secret"))?;
        // Leaves already in the tree may be old: no lifetime check (spec/04 §4.5).
        // Building verifies the GroupInfo's signature, and with it `rotation`.
        let group = JoinBuilder::new(provider, processed)
            .skip_lifetime_validation()
            .build()
            .map_err(Error::mls)?
            .into_group(provider)
            .map_err(Error::mls)?;
        for member in group.members() {
            self.accept(&member.credential, &member.signature_key)?;
        }
        let queue = group
            .extensions()
            .unknown(mls::EXT_QUEUE)
            .and_then(|e| mls::Queue::tls_deserialize_exact(&e.0).ok())
            .ok_or(Error::Refused("the group has no queue"))?;
        let id = group.group_id().as_slice().to_vec();
        self.db.execute(
            "INSERT INTO groups (group_id, queue_id, knock_key, rotation_secret) VALUES (?, ?, ?, ?)",
            params![id, queue.queue_id, queue.knock_key, rotation.rotation_secret.as_slice()],
        )?;
        self.new_epoch(&group, &queue)?;
        Ok(id)
    }
}

/// Why one queue item wasn't applied.
enum Failure {
    /// It can't be applied: skip it and move on.
    Skip,
    Fatal(Error),
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Self::Fatal(e)
    }
}

impl From<rusqlite::Error> for Failure {
    fn from(e: rusqlite::Error) -> Self {
        Self::Fatal(e.into())
    }
}
