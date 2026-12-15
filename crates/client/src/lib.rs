//! The client SDK, at its first milestone: create a group, add a device, send and
//! receive. Not here yet: removals and the rest of the policy, resync, the
//! directory, persistence (all state is in memory).

mod connection;

use std::{
    collections::{HashMap, VecDeque},
    time::{SystemTime, UNIX_EPOCH},
};

use ::tls_codec::{Deserialize, Serialize, VLBytes};
pub use connection::Connection;
use ed25519_dalek::SigningKey;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider;
use sigilo_proto::{
    crypto::queue_auth_key,
    envelope::{self, Kind},
    frames::{self, RequestType, Status},
    mls,
};

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;
const DAY: u64 = 86_400;
/// Epochs whose outer secret is kept, the current one included (spec/02 §2.7).
const EPOCHS: usize = 4;

#[derive(Debug)]
pub enum Error {
    /// The delivery service answered with an error.
    Server(Status),
    Transport(String),
    Mls(String),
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

pub struct Mailbox {
    pub id: [u8; 16],
    key: SigningKey,
    cursor: u64,
}

pub struct Group {
    mls: MlsGroup,
    queue: mls::Queue,
    rotation_secret: Vec<u8>,
    auth: SigningKey,
    cursor: u64,
    /// Newest first.
    outer: VecDeque<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Received {
    pub sender: [u8; 16],
    pub content: Vec<u8>,
}

/// One device of a user.
pub struct Device {
    provider: Provider,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    pub user_id: [u8; 16],
    /// Identity keys seen for each user (spec/01 §1.2).
    pins: HashMap<[u8; 16], Vec<u8>>,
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
    MlsGroupJoinConfig::builder().max_past_epochs(EPOCHS - 1).use_ratchet_tree_extension(true).build()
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

impl Device {
    /// A device of `user_id`, with a credential signed by the user's identity key.
    pub fn new(identity: &SigningKey, user_id: [u8; 16]) -> Result<Self, Error> {
        let provider = Provider::new().map_err(Error::mls)?;
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(Error::mls)?;
        signer.store(provider.storage()).map_err(Error::mls)?;
        let device = mls::DeviceCredential::issue(identity, user_id, rand::random(), signer.public(), now());
        let credential = CredentialWithKey {
            credential: Credential::new(
                CredentialType::Other(mls::CREDENTIAL_DEVICE),
                device.tls_serialize_detached().map_err(Error::mls)?,
            ),
            signature_key: signer.public().into(),
        };
        let pins = HashMap::from([(user_id, identity.verifying_key().to_bytes().to_vec())]);
        Ok(Self { provider, signer, credential, user_id, pins })
    }

    fn last_seen() -> Result<Extensions<LeafNode>, Error> {
        Extensions::single(extension(mls::EXT_LAST_SEEN, &mls::LastSeen { at: now() })).map_err(Error::mls)
    }

    pub async fn create_mailbox(&self, connection: &mut Connection) -> Result<Mailbox, Error> {
        let mailbox = Mailbox { id: rand::random(), key: SigningKey::from_bytes(&rand::random()), cursor: 0 };
        let request = frames::CreateMailbox {
            token: VLBytes::new(Vec::new()),
            mailbox_id: mailbox.id,
            mailbox_public_key: VLBytes::new(mailbox.key.verifying_key().to_bytes().to_vec()),
        };
        connection.request(RequestType::CreateMailbox, &request, None).await?;
        Ok(mailbox)
    }

    /// A KeyPackage with the lifetime of spec/04 §4.5, for others to add this device.
    pub fn key_package(&self, mailbox: &Mailbox) -> Result<Vec<u8>, Error> {
        let extensions = Extensions::single(extension(mls::EXT_MAILBOX, &mls::Mailbox { mailbox_id: mailbox.id }))
            .map_err(Error::mls)?;
        KeyPackage::builder()
            .key_package_lifetime(Lifetime::init(now() - 2 * DAY, now() + 82 * DAY))
            .key_package_extensions(extensions)
            .leaf_node_extensions(Self::last_seen()?)
            .leaf_node_capabilities(capabilities())
            .build(CIPHERSUITE, &self.provider, &self.signer, self.credential.clone())
            .map_err(Error::mls)?
            .key_package()
            .tls_serialize_detached()
            .map_err(Error::mls)
    }

    pub async fn create_group(&self, connection: &mut Connection) -> Result<Group, Error> {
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
        let group = MlsGroup::builder()
            .ciphersuite(CIPHERSUITE)
            .with_capabilities(capabilities())
            .with_leaf_node_extensions(Self::last_seen()?)
            .map_err(Error::mls)?
            .with_group_context_extensions(context)
            .max_past_epochs(EPOCHS - 1)
            .use_ratchet_tree_extension(true)
            .build(&self.provider, &self.signer, self.credential.clone())
            .map_err(Error::mls)?;
        let rotation_secret = self.export(&group, "Sigilo v0 rotation", &queue.queue_id)?;
        let group = self.group(group, queue, rotation_secret)?;
        let request = frames::CreateQueue {
            token: VLBytes::new(Vec::new()),
            queue_id: group.queue.queue_id,
            auth_public_key: VLBytes::new(group.auth.verifying_key().to_bytes().to_vec()),
        };
        connection.request(RequestType::CreateQueue, &request, None).await?;
        Ok(group)
    }

    fn export(&self, group: &MlsGroup, label: &str, context: &[u8]) -> Result<Vec<u8>, Error> {
        group.export_secret(self.provider.crypto(), label, context, 32).map_err(Error::mls)
    }

    fn group(&self, mls: MlsGroup, queue: mls::Queue, rotation_secret: Vec<u8>) -> Result<Group, Error> {
        let auth = queue_auth_key(self.provider.crypto(), &rotation_secret, &queue.queue_id);
        let outer = VecDeque::from([self.export(&mls, "Sigilo v0 outer", &queue.queue_id)?]);
        Ok(Group { mls, queue, rotation_secret, auth, cursor: 0, outer })
    }

    fn new_epoch(&self, group: &mut Group) -> Result<(), Error> {
        group.outer.push_front(self.export(&group.mls, "Sigilo v0 outer", &group.queue.queue_id)?);
        group.outer.truncate(EPOCHS);
        Ok(())
    }

    async fn publish(&self, connection: &mut Connection, group: &Group, message: &[u8]) -> Result<(), Error> {
        let secret = group.outer.front().ok_or(Error::Refused("no epoch secret"))?;
        let envelope = envelope::seal(
            self.provider.crypto(),
            Kind::Message,
            secret,
            &group.queue.queue_id,
            rand::random(),
            message,
        )
        .map_err(Error::mls)?;
        let request =
            frames::Publish { queue_id: group.queue.queue_id, envelope: VLBytes::new(envelope), expires_in: 0 };
        connection.request(RequestType::Publish, &request, Some(&group.auth)).await?;
        Ok(())
    }

    pub async fn send(&self, connection: &mut Connection, group: &mut Group, content: &[u8]) -> Result<(), Error> {
        let message = group
            .mls
            .create_message(&self.provider, &self.signer, content)
            .map_err(Error::mls)?
            .tls_serialize_detached()
            .map_err(Error::mls)?;
        self.publish(connection, group, &message).await
    }

    /// Reads the queue to its end, applying the valid commits on the way.
    pub async fn receive(&mut self, connection: &mut Connection, group: &mut Group) -> Result<Vec<Received>, Error> {
        Ok(self.sync(connection, group, None).await?.0)
    }

    /// `pending` is this device's own commit, recognized by its bytes (spec/04 §4.5).
    /// Returns what arrived and whether that commit won.
    async fn sync(
        &mut self,
        connection: &mut Connection,
        group: &mut Group,
        mut pending: Option<&[u8]>,
    ) -> Result<(Vec<Received>, bool), Error> {
        let mut received = Vec::new();
        let mut won = false;
        loop {
            let request = frames::Fetch { id: group.queue.queue_id, after_seq: group.cursor, max: 100 };
            let body = connection.request(RequestType::Fetch, &request, Some(&group.auth)).await?;
            let items = frames::Items::tls_deserialize_exact(body).map_err(Error::transport)?.items;
            if items.is_empty() {
                return Ok((received, won));
            }
            for item in items {
                group.cursor = item.seq;
                // Envelopes this device can't open are skipped (spec/03 §3.4).
                let opened = group.outer.iter().find_map(|secret| {
                    envelope::open(self.provider.crypto(), secret, &group.queue.queue_id, item.envelope.as_slice()).ok()
                });
                let Some((Kind::Message, message)) = opened else { continue };
                if pending == Some(message.as_slice()) {
                    group.mls.merge_pending_commit(&self.provider).map_err(Error::mls)?;
                    self.new_epoch(group)?;
                    pending = None;
                    won = true;
                    continue;
                }
                let Ok(message) = MlsMessageIn::tls_deserialize_exact(message) else { continue };
                let Ok(message) = message.try_into_protocol_message() else { continue };
                let processed = match group.mls.process_message(&self.provider, message) {
                    Ok(processed) => processed,
                    Err(e) => {
                        // Rejecting only for a lifetime must not look like a stale commit.
                        if format!("{e:?}").contains("Lifetime") {
                            return Err(Error::Refused(
                                "a KeyPackage is outside its lifetime: check this device's clock",
                            ));
                        }
                        continue;
                    }
                };
                let Some(sender) = device_credential(processed.credential()) else { continue };
                match processed.into_content() {
                    ProcessedMessageContent::ApplicationMessage(content) => {
                        received.push(Received { sender: sender.user_id, content: content.into_bytes() });
                    }
                    ProcessedMessageContent::StagedCommitMessage(staged) => {
                        if !self.valid_commit(&group.mls, sender.user_id, &staged) {
                            continue;
                        }
                        if pending.take().is_some() {
                            group.mls.clear_pending_commit(self.provider.storage()).map_err(Error::mls)?;
                        }
                        group.mls.merge_staged_commit(&self.provider, *staged).map_err(Error::mls)?;
                        self.new_epoch(group)?;
                    }
                    _ => {}
                }
            }
        }
    }

    /// spec/04 §4.5, for the commits this milestone makes: an admin adding leaves.
    /// Anything else is rejected until its rules are implemented.
    fn valid_commit(&self, group: &MlsGroup, committer: [u8; 16], staged: &StagedCommit) -> bool {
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

    /// All four checks of spec/01 §1.3, before using something (not for commit validity).
    fn accept(&mut self, credential: &Credential, signature_key: &[u8]) -> Result<(), Error> {
        let device = valid_leaf(credential, signature_key).ok_or(Error::Refused("invalid device credential"))?;
        let pinned = self.pins.entry(device.user_id).or_insert_with(|| device.identity_key.as_slice().to_vec());
        if pinned.as_slice() != device.identity_key.as_slice() {
            return Err(Error::Refused("the identity key of this user changed"));
        }
        // Revocations and host removals arrive with the directory.
        Ok(())
    }

    /// Adds the device that published `key_package` and sends it the Welcome.
    pub async fn add(
        &mut self,
        connection: &mut Connection,
        group: &mut Group,
        key_package: &[u8],
    ) -> Result<Vec<Received>, Error> {
        let key_package = KeyPackageIn::tls_deserialize_exact(key_package)
            .map_err(Error::mls)?
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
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
        // Adding doesn't rotate, so the secret the new member needs already exists (spec/04 §4.5).
        let rotation =
            mls::Rotation { rotation_epoch: 0, rotation_secret: VLBytes::new(group.rotation_secret.clone()) };
        let bundle = group
            .mls
            .commit_builder()
            .propose_adds([key_package])
            .load_psks(self.provider.storage())
            .map_err(Error::mls)?
            .create_group_info_with_extensions([extension(mls::EXT_ROTATION, &rotation)])
            .map_err(Error::mls)?
            .build(self.provider.rand(), self.provider.crypto(), &self.signer, |_| true)
            .map_err(Error::mls)?
            .stage_commit(&self.provider)
            .map_err(Error::mls)?;
        let commit = bundle.commit().tls_serialize_detached().map_err(Error::mls)?;
        let welcome = bundle
            .to_welcome_msg()
            .ok_or(Error::Refused("the commit has no Welcome"))?
            .tls_serialize_detached()
            .map_err(Error::mls)?;
        self.publish(connection, group, &commit).await?;
        let (received, won) = self.sync(connection, group, Some(&commit)).await?;
        if !won {
            return Err(Error::Refused("another commit got there first: try again"));
        }
        let envelope = envelope::seal_welcome(&welcome).map_err(Error::mls)?;
        let request = frames::PostWelcome { mailbox_id: mailbox.mailbox_id, envelope: VLBytes::new(envelope) };
        connection.request(RequestType::PostWelcome, &request, None).await?;
        Ok(received)
    }

    /// Joins the groups whose Welcome is waiting in the mailbox.
    pub async fn join(&mut self, connection: &mut Connection, mailbox: &mut Mailbox) -> Result<Vec<Group>, Error> {
        let request = frames::Fetch { id: mailbox.id, after_seq: mailbox.cursor, max: 100 };
        let body = connection.request(RequestType::FetchMailbox, &request, Some(&mailbox.key)).await?;
        let mut groups = Vec::new();
        for item in frames::Items::tls_deserialize_exact(body).map_err(Error::transport)?.items {
            mailbox.cursor = item.seq;
            // Anyone can post to a mailbox: what doesn't work out is dropped.
            if let Ok(group) = self.join_one(item.envelope.as_slice()) {
                groups.push(group);
            }
        }
        Ok(groups)
    }

    fn join_one(&mut self, envelope: &[u8]) -> Result<Group, Error> {
        let message = envelope::open_welcome(envelope).map_err(Error::mls)?;
        let MlsMessageBodyIn::Welcome(welcome) =
            MlsMessageIn::tls_deserialize_exact(message).map_err(Error::mls)?.extract()
        else {
            return Err(Error::Refused("not a Welcome"));
        };
        let processed =
            ProcessedWelcome::new_from_welcome(&self.provider, &join_config(), welcome).map_err(Error::mls)?;
        let rotation = processed
            .unverified_group_info()
            .extensions()
            .unknown(mls::EXT_ROTATION)
            .and_then(|e| mls::Rotation::tls_deserialize_exact(&e.0).ok())
            .ok_or(Error::Refused("the Welcome has no rotation secret"))?;
        // Leaves already in the tree may be old: no lifetime check (spec/04 §4.5).
        // Building verifies the GroupInfo's signature, and with it `rotation`.
        let group = JoinBuilder::new(&self.provider, processed)
            .skip_lifetime_validation()
            .build()
            .map_err(Error::mls)?
            .into_group(&self.provider)
            .map_err(Error::mls)?;
        for member in group.members() {
            self.accept(&member.credential, &member.signature_key)?;
        }
        let queue = group
            .extensions()
            .unknown(mls::EXT_QUEUE)
            .and_then(|e| mls::Queue::tls_deserialize_exact(&e.0).ok())
            .ok_or(Error::Refused("the group has no queue"))?;
        self.group(group, queue, rotation.rotation_secret.as_slice().to_vec())
    }
}
