//! The client SDK: groups, transport and the device's encrypted database.
//!
//! Every operation that changes state does it in one database transaction, so a
//! crash or an error leaves the device as it was before. Not here yet: removals
//! and the rest of the policy, resync, the directory.

mod backup;
mod connection;
pub mod content;
mod directory;
mod issuer;
mod join;
mod store;

use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use ::tls_codec::{Deserialize, Serialize, VLBytes};
pub use backup::{
    add_box_writer, delete_box, delete_box_entries_of, new_recovery_key, read_box, recovery_access, remove_box_writer,
    BoxItem, BoxRestored, ChangedKey, SkippedGroup,
};
pub use connection::{Connection, Pushed};
pub use directory::{Contact, Directory, HostRemoval, Listed};
use ed25519_dalek::SigningKey;
pub use issuer::{Issuer, IssuerKeyInfo};
pub use join::JoinRequestInfo;

/// Room for an attachment in the object storage (spec/05 §5.8).
#[derive(Debug, Clone)]
pub struct Attachment {
    pub id: [u8; 16],
    pub upload_url: String,
    pub download_url: String,
}

/// A new URL to download an attachment with, while it lasts (spec/05 §5.8): each one stops working after a
/// while. It takes no token and no signature, knowing the ID is enough. The delivery service learns that this
/// connection knows the ID, so pass one that isn't subscribed to queues.
pub async fn attachment_url(connection: &mut Connection, id: [u8; 16]) -> Result<String, Error> {
    let request = frames::GetAttachment { attachment_id: id };
    let body = connection.request(RequestType::GetAttachment, &request, None).await?;
    let answer = frames::AttachmentUrl::tls_deserialize_exact(body).map_err(Error::transport)?;
    String::from_utf8(answer.download_url.as_slice().to_vec()).map_err(Error::transport)
}
use std::cell::RefCell;

use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::CryptoProvider;
use openmls_traits::{crypto::OpenMlsCrypto, signatures::Signer as _, types::HpkeCiphertext};
use rusqlite::{params, OptionalExtension};
pub use sigilo_proto::{
    backup::{BoxEntryType, BoxReadAccess, BoxWriteAccess},
    frames::Status,
    mls::{DeviceApprovalRequest, IdentityRequest, PolicyActor, Revocation},
};
use sigilo_proto::{
    crypto::queue_auth_key,
    crypto::{resync_secret, sign_with_label},
    envelope::{self, Kind},
    frames::{self, RequestType},
    mls::{
        self, BoxKeyFor, BoxKeyRequest, BoxWriteFor, BoxWriterRequest, CommitData, IdentityDeclined, IdentityKeyFor,
        ReAdd, RemovalProof, SelfMessage, SELF_BOX_KEY, SELF_BOX_REQUEST, SELF_BOX_WRITER, SELF_BOX_WRITER_REQUEST,
        SELF_IDENTITY_DECLINED, SELF_IDENTITY_KEY, SELF_IDENTITY_REQUEST, SELF_READD,
    },
};
use store::Provider;

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;
const DAY: u64 = 86_400;
const IDENTITY_DECLINED_LABEL: &[u8] = b"Sigilo v0 identity declined";
/// How long a token waits in the wallet before it's spent, so that fetching and spending don't line up in time
/// (spec/07 §7.5).
const TOKEN_MIN_AGE: u64 = 3600;
/// After somebody else's external commit, how many members on average look at the GroupInfo slot later, and put
/// one there if it is still old (spec/04 §4.6). Each one decides by chance, so that the load doesn't grow with the
/// group: `GROUP_INFO_BACKUPS` out of `members`, and every member of a group that small.
const GROUP_INFO_BACKUPS: u32 = 5;
/// Seconds a member waits before it looks, and up to as many more: the device that joined uploads at once.
const GROUP_INFO_WAIT: u64 = 10;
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
    /// The directory answered with this HTTP status and reason.
    Directory(u16, String),
    /// The identity key the directory serves for this user isn't the one pinned: the user's contacts must
    /// be told, and [`Device::trust_new_identity`] accepts it once they have (spec/01 §1.2).
    IdentityChanged([u8; 16]),
    /// This device was removed from the group (spec/04 §4.5): it can't send or read there anymore.
    Removed,
    /// The token issuer answered with this HTTP status and reason.
    Issuer(u16, String),
    /// The delivery service wants an anonymous token and this device has none it may spend yet: fetch some with
    /// [`Device::fetch_tokens`] and wait until they're old enough (spec/07 §7.5).
    NoToken,
    /// The queue's key changed and this device can't get to the new one, for instance after being away longer
    /// than the delivery service keeps old keys: [`Device::ask_to_be_added_again`] asks the user's other devices to
    /// put it back (spec/04 §4.6).
    KeyOutdated,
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

#[derive(Debug, Clone)]
pub struct Received {
    /// The sender's user.
    pub sender: [u8; 16],
    /// The sender's device, as the group authenticates it: what a message says about who sent it isn't to be trusted.
    pub device_id: [u8; 16],
    pub content: Vec<u8>,
    pub event: Event,
}

// What was said and by which user is what callers compare; the device is for those who must tell devices apart.
impl PartialEq for Received {
    fn eq(&self, other: &Self) -> bool {
        (self.sender, &self.content, self.event) == (other.sender, &other.content, other.event)
    }
}
impl Eq for Received {}

/// What a [`Received`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Message,
    /// A signal that was sent to be forgotten (typing, a read receipt): it isn't kept in the history, and a device
    /// that wasn't listening in the next minute never sees it (spec/03 §3.1).
    Ephemeral,
    /// The sender asked to leave the group (spec/04 §4.9). There is no content. Their device is taken out by the
    /// next member who sends a message or adds someone; the app doesn't have to do anything.
    Left,
    /// A device outside the group asked to be added and this device's user may answer (spec/04 §4.8). `sender` and
    /// `device_id` are the ones that ask; there is no content. The request is kept for [`Device::join_requests`], and
    /// the same device can ask again, so the app tells the user once for each device.
    JoinRequest,
}

/// What a group lets its members do (spec/04 §4.3). [`Device::rules`] reads it and [`Device::set_rules`] changes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    /// User IDs.
    pub admins: Vec<[u8; 16]>,
    pub add_members: PolicyActor,
    pub remove_members: PolicyActor,
    pub change_settings: PolicyActor,
}

/// A device in a group: a leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub user_id: [u8; 16],
    pub device_id: [u8; 16],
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
    token_min_age: u64,
    /// Seconds between two knocks on the same group (join.rs).
    knock_every: u64,
    /// Seconds before a member looks at the GroupInfo slot after somebody else's external commit.
    group_info_wait: u64,
    /// How many members, about, look at it (a group of at most this many: all of them).
    group_info_backups: u32,
    /// What was read and not taken yet, for an application that asked with [`Device::keep_received`].
    unread: Option<RefCell<Vec<(GroupId, Received)>>>,
}

struct GroupRow {
    queue: mls::Queue,
    /// The one whose queue key the server has.
    rotation_secret: Vec<u8>,
    /// A newer one, not registered yet.
    next_rotation_secret: Option<Vec<u8>>,
    cursor: u64,
    pending_commit: Option<Vec<u8>>,
    pending_external: Option<Vec<u8>>,
    group_info_stale: bool,
    active: bool,
    /// The queue's sequence number of the commit that began this device's epoch; `None`: not known.
    epoch_seq: Option<u64>,
    /// An external commit of ours whose win isn't confirmed yet (spec/04 §4.6).
    unconfirmed: bool,
}

enum Applied {
    Skipped,
    Message(Received),
    Commit,
    OwnCommit,
    /// The commit that took this device out.
    Removed,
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

/// How far ahead of the last message a device has seen a sender's next one may be. Ephemeral envelopes use up
/// generations of the sender's ratchet that a device that wasn't listening never sees (spec/03 §3.1), so the
/// distance has to be far larger than the library's 1000.
const MAXIMUM_FORWARD_DISTANCE: u32 = 50_000;

fn ratchet() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(5, MAXIMUM_FORWARD_DISTANCE)
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .sender_ratchet_configuration(ratchet())
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(EPOCHS as usize - 1)
        .use_ratchet_tree_extension(true)
        .build()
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

/// The members of `group` that are devices of Sigilo, by leaf index.
fn devices(group: &MlsGroup) -> Vec<(LeafNodeIndex, mls::DeviceCredential)> {
    group.members().filter_map(|m| Some((m.index, device_credential(&m.credential)?))).collect()
}

/// Whether the commit removes a leaf that no leaf in the same commit replaces: a rotation epoch (spec/04 §4.4).
fn rotates(group: &MlsGroup, staged: &StagedCommit) -> bool {
    let devices = devices(group);
    let same =
        |a: &mls::DeviceCredential, b: &mls::DeviceCredential| (a.user_id, a.device_id) == (b.user_id, b.device_id);
    // An external commit puts the new leaf in its update path, not in an Add.
    let added: Vec<_> = staged
        .add_proposals()
        .map(|a| a.add_proposal().key_package().leaf_node().credential().clone())
        .chain(staged.update_path_leaf_node().map(|leaf| leaf.credential().clone()))
        .filter_map(|credential| device_credential(&credential))
        .collect();
    staged.remove_proposals().any(|r| {
        devices
            .iter()
            .find(|(i, _)| *i == r.remove_proposal().removed())
            .is_none_or(|(_, c)| !added.iter().any(|a| same(a, c)))
    })
}

fn policy_of(extensions: &Extensions<GroupContext>) -> Option<mls::Policy> {
    extensions.unknown(mls::EXT_POLICY).and_then(|e| mls::Policy::tls_deserialize_exact(&e.0).ok())
}

fn user_ids(ids: &VLBytes) -> &[[u8; 16]] {
    ids.as_slice().as_chunks::<16>().0
}

/// spec/04 §4.5, rule 3, for a commit that changes the group's extensions: only the policy, and only the parts that
/// can change. `members` are the users with a leaf before the commit.
fn may_change_policy(
    old: &Extensions<GroupContext>,
    new: &Extensions<GroupContext>,
    committer: [u8; 16],
    members: &[[u8; 16]],
) -> bool {
    let rest = |all: &Extensions<GroupContext>| {
        all.iter().filter(|e| !matches!(e, Extension::Unknown(mls::EXT_POLICY, _))).cloned().collect::<Vec<_>>()
    };
    let (Some(before), Some(after)) = (policy_of(old), policy_of(new)) else { return false };
    let admins = user_ids(&before.admins);
    let new_admins = user_ids(&after.admins);
    // Only an admin changes the admins, and one of them has to be somebody who is in the group.
    let admins_ok = before.admins == after.admins
        || (admins.contains(&committer)
            && after.admins.as_slice().len() % 16 == 0
            && new_admins.is_sorted_by(|a, b| a < b)
            && new_admins.iter().any(|a| members.contains(a)));
    rest(old) == rest(new)
        && (before.change_settings == mls::PolicyActor::Everyone || admins.contains(&committer))
        && before.self_group == 0
        && after.self_group == 0
        && after.only_users == before.only_users
        && after.host_removal_key == before.host_removal_key
        && after.policy_version == before.policy_version
        && admins_ok
}

/// spec/04 §4.5, rules 2 to 4, for the commits that add and remove leaves. Anything else is
/// rejected until its rules are implemented. `aad` is the commit's authenticated data.
fn valid_commit(group: &MlsGroup, committer: [u8; 16], staged: &StagedCommit, aad: &[u8], external: bool) -> bool {
    let Some(policy) = policy_of(group.extensions()) else { return false };
    let proofs = if aad.is_empty() { Some(CommitData::default()) } else { CommitData::tls_deserialize_exact(aad).ok() };
    let known = |p: &QueuedProposal| match p.proposal() {
        Proposal::Add(_) | Proposal::Remove(_) => true,
        Proposal::GroupContextExtensions(_) => !external,
        Proposal::ExternalInit(_) => external,
        _ => false,
    };
    let (Some(proofs), true) = (proofs, staged.queued_proposals().all(known)) else {
        return false;
    };
    let admins = policy.admins.as_slice().as_chunks::<16>().0;
    let may = |actor: mls::PolicyActor| actor == mls::PolicyActor::Everyone || admins.contains(&committer);
    let devices = devices(group);
    let users: Vec<[u8; 16]> = devices.iter().map(|(_, c)| c.user_id).collect();

    let leaf_is_valid = |leaf: &LeafNode| {
        leaf.extensions().unknown(mls::EXT_LAST_SEEN).is_some()
            && valid_leaf(leaf.credential(), leaf.signature_key().as_slice()).is_some_and(|c| {
                devices.iter().all(|(_, o)| o.user_id != c.user_id || o.identity_key == c.identity_key)
            })
    };
    let added: Vec<_> = staged
        .queued_proposals()
        .filter_map(|p| match p.proposal() {
            Proposal::Add(a) => Some(a.key_package().leaf_node()),
            _ => None,
        })
        .collect();
    let may_add = |leaf: &LeafNode| {
        let Some(c) = device_credential(leaf.credential()) else { return false };
        (users.contains(&c.user_id) && c.user_id == committer)
            || (may(policy.add_members)
                && (policy.only_users.as_slice().is_empty()
                    || policy.only_users.as_slice().as_chunks::<16>().0.contains(&c.user_id)))
            // A self group takes only its creator's devices (spec/01 §1.5).
            && (policy.self_group == 0 || admins.contains(&c.user_id))
    };
    let removed: Option<Vec<_>> = staged
        .remove_proposals()
        .map(|r| {
            let index = r.remove_proposal().removed();
            devices.iter().find(|(i, _)| *i == index).map(|(i, c)| (i.u32(), c))
        })
        .collect();
    let Some(removed) = removed else { return false };
    let group_id = group.group_id().as_slice();
    let leaves: Vec<_> = group.members().collect();
    let may_remove = |(index, c): &(u32, &mls::DeviceCredential)| {
        c.user_id == committer
            || may(policy.remove_members)
            || proofs.proofs.iter().filter(|p| p.leaf_index == *index).any(|p| {
                p.verify(c, policy.host_removal_key.as_slice())
                    || leaves
                        .iter()
                        .find(|m| m.index.u32() == *index)
                        .is_some_and(|m| p.verify_leave(group_id, &m.signature_key, &m.encryption_key))
            })
    };
    let size = (devices.len() + added.len() + usize::from(external)).saturating_sub(removed.len());
    // Removing someone else's leaf goes in a commit of its own, without any Add (rule 4).
    let rotation_with_add = !added.is_empty() && rotates(group, staged);
    // An external commit adds exactly one leaf, of a user who already has one, and removes nothing
    // or only the same device's old leaf (rule 3).
    let external_ok = !external
        || (added.is_empty()
            && users.contains(&committer)
            && staged.update_path_leaf_node().and_then(|l| device_credential(l.credential())).is_some_and(|new| {
                removed.len() <= 1
                    && removed.iter().all(|(_, c)| (c.user_id, c.device_id) == (new.user_id, new.device_id))
            }));
    // A change of the group's rules goes in a commit of its own.
    let new_extensions = staged.queued_proposals().find_map(|p| match p.proposal() {
        Proposal::GroupContextExtensions(g) => Some(g.extensions()),
        _ => None,
    });
    let rules_ok = new_extensions.is_none_or(|new| {
        staged.queued_proposals().count() == 1 && may_change_policy(group.extensions(), new, committer, &users)
    });
    external_ok
        && rules_ok
        && !rotation_with_add
        && (policy.max_leaves == 0 || size <= usize::from(policy.max_leaves))
        && added.iter().all(|leaf| leaf_is_valid(leaf) && may_add(leaf))
        && removed.iter().all(may_remove)
        && staged.update_path_leaf_node().is_none_or(leaf_is_valid)
        && (!external || staged.update_path_leaf_node().is_some())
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
        Ok(Self {
            db,
            crypto,
            signer,
            credential,
            user_id,
            token_min_age: TOKEN_MIN_AGE,
            knock_every: join::KNOCK_EVERY,
            group_info_wait: GROUP_INFO_WAIT,
            group_info_backups: GROUP_INFO_BACKUPS,
            unread: None,
        })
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
        Ok(Self {
            db,
            crypto,
            signer,
            credential,
            user_id: array(user_id)?,
            token_min_age: TOKEN_MIN_AGE,
            knock_every: join::KNOCK_EVERY,
            group_info_wait: GROUP_INFO_WAIT,
            group_info_backups: GROUP_INFO_BACKUPS,
            unread: None,
        })
    }

    /// This device's ID, the one in its credential.
    pub fn device_id(&self) -> [u8; 16] {
        device_credential(&self.credential.credential).expect("made by this SDK").device_id
    }

    /// This device's credential (spec/01 §1.3) and its signature public key, for the directory.
    pub fn registration(&self) -> (Vec<u8>, Vec<u8>) {
        let credential = device_credential(&self.credential.credential).expect("made by this SDK");
        (
            credential.tls_serialize_detached().expect("in-memory serialization"),
            self.credential.signature_key.as_slice().to_vec(),
        )
    }

    /// The queue of a group, which the delivery service knows it by.
    pub fn queue_id(&self, group: &[u8]) -> Result<[u8; 16], Error> {
        Ok(self.group_row(group)?.queue.queue_id)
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

    /// Whether this device is still in the group: false once it was removed or left.
    pub fn is_active(&self, group: &[u8]) -> Result<bool, Error> {
        Ok(self.group_row(group)?.active)
    }

    /// The mailboxes this device made, the oldest first: an application reads each with [`Device::join`].
    pub fn mailboxes(&self) -> Result<Vec<[u8; 16]>, Error> {
        let mut statement = self.db.prepare("SELECT mailbox_id FROM mailboxes ORDER BY rowid")?;
        let ids = statement.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        Ok(ids)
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
        self.db
            .query_row(
                "SELECT queue_id, knock_key, rotation_secret, next_rotation_secret, cursor, pending_commit, \
                 pending_external, group_info_stale, active, epoch_seq, unconfirmed FROM groups WHERE group_id = ?",
                [group],
                |r| {
                    Ok((
                        (r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?),
                        GroupRow {
                            queue: mls::Queue { queue_id: [0; 16], knock_key: [0; 32] },
                            rotation_secret: r.get(2)?,
                            next_rotation_secret: r.get(3)?,
                            cursor: r.get::<_, i64>(4)? as u64,
                            pending_commit: r.get(5)?,
                            pending_external: r.get(6)?,
                            group_info_stale: r.get(7)?,
                            active: r.get(8)?,
                            epoch_seq: r.get::<_, Option<i64>>(9)?.map(|seq| seq as u64),
                            unconfirmed: r.get(10)?,
                        },
                    ))
                },
            )
            .optional()?
            .ok_or(Error::Refused("unknown group"))
            .and_then(|((queue_id, knock_key), row)| {
                Ok(GroupRow { queue: mls::Queue { queue_id: array(queue_id)?, knock_key: array(knock_key)? }, ..row })
            })
    }

    /// The `resync_secret`s that may be in use: the newest rotation's, and the one the server knows.
    fn resync_secrets(&self, row: &GroupRow) -> Vec<Vec<u8>> {
        row.next_rotation_secret
            .iter()
            .chain([&row.rotation_secret])
            .map(|rotation| resync_secret(&self.crypto, rotation))
            .collect()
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
        for (_, device) in devices(group) {
            self.db.execute("INSERT OR IGNORE INTO group_devices VALUES (?, ?)", params![id, device.device_id])?;
            // A device that is in needs no one to let it in: another member's answer already came.
            self.db.execute(
                "DELETE FROM join_requests WHERE group_id = ? AND device_id = ?",
                params![id, device.device_id],
            )?;
        }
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
        let token = self.next_token()?;
        let request = frames::CreateMailbox {
            token: VLBytes::new(token.clone().unwrap_or_default()),
            mailbox_id: id,
            mailbox_public_key: VLBytes::new(SigningKey::from_bytes(&seed).verifying_key().to_bytes().to_vec()),
        };
        self.settle(token, connection.request(RequestType::CreateMailbox, &request, None).await)?;
        self.db.execute("INSERT INTO mailboxes (mailbox_id, seed) VALUES (?, ?)", params![id, seed])?;
        Ok(id)
    }

    /// Knocks on a group's queue with a `join_request` envelope that someone outside the group sealed
    /// (spec/05 §5.4). It costs a token, and the answer is `Ok` whether or not the queue exists.
    pub async fn knock(
        &mut self,
        connection: &mut Connection,
        queue_id: [u8; 16],
        join_request: &[u8],
    ) -> Result<(), Error> {
        let token = self.next_token()?;
        let request = frames::Knock {
            token: VLBytes::new(token.clone().unwrap_or_default()),
            queue_id,
            envelope: VLBytes::new(join_request.to_vec()),
        };
        self.settle(token, connection.request(RequestType::Knock, &request, None).await)?;
        Ok(())
    }

    /// Asks for room in the object storage for an attachment of `size` bytes, padded to a power of two
    /// (spec/05 §5.8). It costs a token. The caller uploads the encrypted content, exactly `size` bytes, to
    /// `upload_url`, and tells the group the `id`: readers ask for their URL with [`attachment_url`].
    pub async fn create_attachment(
        &mut self,
        connection: &mut Connection,
        size: u64,
        expires_in: u32,
    ) -> Result<Attachment, Error> {
        if !size.is_power_of_two() {
            return Err(Error::Refused("an attachment is padded to a power of two"));
        }
        let id: [u8; 16] = rand::random();
        let token = self.next_token()?;
        let request = frames::CreateAttachment {
            token: VLBytes::new(token.clone().unwrap_or_default()),
            attachment_id: id,
            size,
            expires_in,
        };
        let body = self.settle(token, connection.request(RequestType::CreateAttachment, &request, None).await)?;
        let urls = frames::AttachmentUrls::tls_deserialize_exact(body).map_err(Error::transport)?;
        let text = |bytes: &VLBytes| String::from_utf8(bytes.as_slice().to_vec()).map_err(Error::transport);
        Ok(Attachment { id, upload_url: text(&urls.upload_url)?, download_url: text(&urls.download_url)? })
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
        self.create_group_with(connection, &Settings::default()).await
    }

    pub async fn create_group_with(
        &mut self,
        connection: &mut Connection,
        settings: &Settings,
    ) -> Result<GroupId, Error> {
        self.create_group_inner(connection, settings, false).await
    }

    /// Makes this user's self group (spec/01 §1.5), where only the user's own devices can be.
    pub async fn create_self_group(&mut self, connection: &mut Connection) -> Result<GroupId, Error> {
        if self.self_group()?.is_some() {
            return Err(Error::Refused("this user already has a self group"));
        }
        let id = self.create_group_inner(connection, &Settings::default(), true).await?;
        self.db.execute("INSERT INTO self_group VALUES (1, ?)", [&id])?;
        Ok(id)
    }

    /// The group of this user's own devices, once it exists or this device has joined it.
    pub fn self_group(&self) -> Result<Option<GroupId>, Error> {
        Ok(self.db.query_row("SELECT group_id FROM self_group", [], |r| r.get(0)).optional()?)
    }

    async fn create_group_inner(
        &mut self,
        connection: &mut Connection,
        settings: &Settings,
        self_group: bool,
    ) -> Result<GroupId, Error> {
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
            self_group: u8::from(self_group),
            only_users: VLBytes::new(if self_group { self.user_id.to_vec() } else { Vec::new() }),
            host_removal_key: VLBytes::new(settings.host_removal_key.clone()),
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
                .sender_ratchet_configuration(ratchet())
                // We send PrivateMessages, and accept the PublicMessage of an external commit (spec/03 §3.1).
                .with_wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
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
        let token = self.next_token()?;
        let request = frames::CreateQueue {
            token: VLBytes::new(token.clone().unwrap_or_default()),
            queue_id: queue.queue_id,
            auth_public_key: VLBytes::new(auth.verifying_key().to_bytes().to_vec()),
        };
        let created = connection.request(RequestType::CreateQueue, &request, None).await;
        if let Err(e) = self.settle(token, created) {
            // shortcut: a crash right here leaves a group without a queue; a later milestone cleans those up.
            self.atomically(|provider| {
                self.load(provider, &id)?.delete(provider.storage()).map_err(Error::mls)?;
                self.db.execute("DELETE FROM groups WHERE group_id = ?", [&id])?;
                self.db.execute("DELETE FROM outer_secrets WHERE group_id = ?", [&id])?;
                Ok(())
            })?;
            return Err(e);
        }
        // A failure here leaves the slot stale: the next `sync` uploads it.
        let _ = self.upload_group_info(connection, &id).await;
        Ok(id)
    }

    /// Sends a message of the group's current epoch and returns its sequence number.
    async fn publish(&self, connection: &mut Connection, group: &[u8], message: &[u8]) -> Result<u64, Error> {
        let row = self.group_row(group)?;
        self.publish_kind(connection, group, &row, Kind::Message, message).await
    }

    /// Sends an envelope to the group's queue and returns its sequence number.
    async fn publish_kind(
        &self,
        connection: &mut Connection,
        group: &[u8],
        row: &GroupRow,
        kind: Kind,
        content: &[u8],
    ) -> Result<u64, Error> {
        let secret = match kind {
            Kind::Message | Kind::Ephemeral => self.outer_secrets(group)?.into_iter().next(),
            _ => self.resync_secrets(row).into_iter().next(),
        }
        .ok_or(Error::Refused("no epoch secret"))?;
        let envelope = envelope::seal(&self.crypto, kind, &secret, &row.queue.queue_id, rand::random(), content)
            .map_err(Error::mls)?;
        let request = frames::Publish { queue_id: row.queue.queue_id, envelope: VLBytes::new(envelope), expires_in: 0 };
        let seq = connection.request(RequestType::Publish, &request, Some(&self.auth(row))).await?;
        Ok(u64::from_be_bytes(array(seq)?))
    }

    /// Sends a MIMI content message (spec/10) and returns its ID, by which a reply or an edit names it, with what
    /// [`Device::send`] returns. [`content::read`] reads it on the other side.
    pub async fn send_content(
        &mut self,
        connection: &mut Connection,
        group: &[u8],
        content: &content::Content,
    ) -> Result<(content::MessageId, Vec<Received>), Error> {
        let bytes = content.encode()?;
        let (sender, room) = (content::user_uri(self.user_id), content::room_uri(group));
        let id = content::message_id(&sender, &room, &bytes, &content.salt);
        Ok((id, self.send(connection, group, &bytes).await?))
    }

    /// Sends a message. If someone left the group and is still there, it takes them out first (spec/04 §4.9) and
    /// returns what it read while doing that; otherwise it returns nothing.
    pub async fn send(
        &mut self,
        connection: &mut Connection,
        group: &[u8],
        content: &[u8],
    ) -> Result<Vec<Received>, Error> {
        if !self.group_row(group)?.active {
            return Err(Error::Removed);
        }
        let received = self.flush_leaves(connection, group).await?;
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
        Ok(received)
    }

    /// Sends a signal that is meant to be forgotten at once: typing, a read receipt (spec/03 §3.1). It goes in an
    /// envelope the delivery service keeps for seconds, it isn't stored in the history, and a device that isn't
    /// listening then never sees it. It has to fit the smallest buckets: about 600 bytes.
    pub async fn send_ephemeral(
        &mut self,
        connection: &mut Connection,
        group: &[u8],
        content: &[u8],
    ) -> Result<Vec<Received>, Error> {
        if !self.group_row(group)?.active {
            return Err(Error::Removed);
        }
        let received = self.flush_leaves(connection, group).await?;
        let row = self.group_row(group)?;
        let message = self.atomically(|provider| {
            self.load(provider, group)?
                .create_message(provider, &self.signer, content)
                .map_err(Error::mls)?
                .tls_serialize_detached()
                .map_err(Error::mls)
        })?;
        self.publish_kind(connection, group, &row, Kind::Ephemeral, &message).await?;
        Ok(received)
    }

    /// Reads the queue to its end, applying the valid commits on the way. It also
    /// finishes what an earlier run left half done: a commit not yet published, a
    /// Welcome not yet delivered, a queue key not yet rotated. If a commit takes this
    /// device out of the group, it returns [`Error::Removed`].
    pub async fn receive(&mut self, connection: &mut Connection, group: &[u8]) -> Result<Vec<Received>, Error> {
        Ok(self.sync(connection, group).await?.0)
    }

    /// Reads the group's queue to its end, like [`Device::receive`], and asks the delivery service to push
    /// whatever is stored in it from then on (spec/05 §5.4). The pushes come out of [`Device::next_event`].
    /// Returns what was waiting.
    pub async fn subscribe(&mut self, connection: &mut Connection, group: &[u8]) -> Result<Vec<Received>, Error> {
        let (received, _) = self.sync(connection, group).await?;
        let row = self.group_row(group)?;
        let request = frames::Subscribe { queue_id: row.queue.queue_id, after_seq: row.cursor };
        match connection.request(RequestType::Subscribe, &request, Some(&self.auth(&row))).await {
            Ok(_) => Ok(received),
            // The queue's key changed since the last read: the same answer as a fetch.
            Err(Error::Server(Status::BadSignature)) => Err(Error::KeyOutdated),
            Err(e) => Err(e),
        }
    }

    /// Stops the pushes of a group's queue.
    pub async fn unsubscribe(&mut self, connection: &mut Connection, group: &[u8]) -> Result<(), Error> {
        let row = self.group_row(group)?;
        let request = frames::Subscribe { queue_id: row.queue.queue_id, after_seq: row.cursor };
        connection.request(RequestType::Unsubscribe, &request, Some(&self.auth(&row))).await?;
        // A notice that the subscription ended, still unread, must not bring it back.
        connection.forget_ended(row.queue.queue_id);
        Ok(())
    }

    /// Waits for the next item the delivery service pushes and applies it, as [`Device::receive`] would:
    /// returns the group it belongs to and the messages it brought (a commit brings none). Where a push
    /// doesn't follow the last one this device has, it reads the queue instead. When the queue's key changes,
    /// it subscribes again with the new one. Nothing else can use the connection while this waits, so an
    /// application that also sends puts [`Connection::next_push`] in a `select!` and gives what comes to
    /// [`Device::handle_push`]: dropping this future half way through a push would leave a request unanswered.
    pub async fn next_event(&mut self, connection: &mut Connection) -> Result<(GroupId, Vec<Received>), Error> {
        loop {
            let pushed = connection.next_push().await?;
            if let Some(event) = self.handle_push(connection, pushed).await? {
                return Ok(event);
            }
        }
    }

    /// From now on, keeps everything this device reads for [`Device::take_received`]. Many operations read a group
    /// before they act, and not all of them return what they found: an application that shows messages as they
    /// arrive takes them from there after each operation, and ignores what the operations return.
    pub fn keep_received(&mut self) {
        self.unread.get_or_insert_with(Default::default);
    }

    /// What was read since the last call, in order, each with its group.
    pub fn take_received(&mut self) -> Vec<(GroupId, Received)> {
        self.unread.as_mut().map(|unread| std::mem::take(unread.get_mut())).unwrap_or_default()
    }

    /// Applies one push, as [`Device::next_event`] does. `None` when there is nothing to tell.
    pub async fn handle_push(
        &mut self,
        connection: &mut Connection,
        pushed: Pushed,
    ) -> Result<Option<(GroupId, Vec<Received>)>, Error> {
        let queue_id = match &pushed {
            Pushed::Item(push) => push.queue_id,
            Pushed::Ended(queue_id) => *queue_id,
        };
        // A push for a queue this device doesn't have, or has left: nothing to do.
        let group: Option<Vec<u8>> = self
            .db
            .query_row("SELECT group_id FROM groups WHERE queue_id = ? AND active", [&queue_id[..]], |r| r.get(0))
            .optional()?;
        let Some(group) = group else { return Ok(None) };
        let Pushed::Item(push) = pushed else {
            // Reads up to the new key and subscribes with it; a removed device finds that out here.
            let received = self.subscribe(connection, &group).await?;
            return Ok((!received.is_empty()).then_some((group, received)));
        };
        let row = self.group_row(&group)?;
        let item = &push.item;
        let received = if item.seq <= row.cursor {
            return Ok(None);
        } else if item.seq != row.cursor + 1 {
            // A gap: something earlier didn't come, so read it all.
            self.receive(connection, &group).await?
        } else {
            match self.apply(&group, item)? {
                Applied::Message(message) => vec![message],
                Applied::Removed => return Err(Error::Removed),
                // A commit leaves work: register the rotation, upload the GroupInfo, deliver the Welcomes.
                Applied::Commit | Applied::OwnCommit => self.sync(connection, &group).await?.0,
                Applied::Skipped => Vec::new(),
            }
        };
        Ok(Some((group, received)))
    }

    /// Returns what arrived and whether this device's own pending commit won.
    async fn sync(&mut self, connection: &mut Connection, group: &[u8]) -> Result<(Vec<Received>, bool), Error> {
        let (mut received, mut won, mut published, mut read_any) = (Vec::new(), false, false, false);
        loop {
            if !self.group_row(group)?.active {
                return Err(Error::Removed);
            }
            self.register_rotation(connection, group).await?;
            let row = self.group_row(group)?;
            // An external commit that moved this device on and isn't in the queue yet.
            if let Some(commit) = &row.pending_external {
                let seq = self.publish_kind(connection, group, &row, Kind::ExternalCommit, commit).await?;
                // Its epoch began here. Whether it won isn't known until something another device sent opens in it.
                self.db.execute(
                    "UPDATE groups SET cursor = ?1, pending_external = NULL, epoch_seq = ?1, unconfirmed = 1 \
                     WHERE group_id = ?2",
                    params![seq as i64, group],
                )?;
                continue;
            }
            let request = frames::Fetch { id: row.queue.queue_id, after_seq: row.cursor, max: 100 };
            let body = match connection.request(RequestType::Fetch, &request, Some(&self.auth(&row))).await {
                Ok(body) => body,
                // Away for longer than the queue keeps things: come back with an external commit.
                Err(Error::Server(Status::CursorExpired)) => {
                    self.resync(connection, group).await?;
                    continue;
                }
                // This key has nothing more to give (spec/05 §5.6). The next one, if a commit read with it brought
                // one, does; otherwise the server only knows keys this device doesn't have.
                Err(Error::Server(Status::BadSignature)) => {
                    let next = self.db.execute(
                        "UPDATE groups SET rotation_secret = next_rotation_secret, next_rotation_secret = NULL \
                         WHERE group_id = ? AND next_rotation_secret IS NOT NULL",
                        [group],
                    )?;
                    if next == 0 {
                        return Err(Error::KeyOutdated);
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            let items = frames::Items::tls_deserialize_exact(body).map_err(Error::transport)?.items;
            if items.is_empty() {
                // A commit of ours that the queue doesn't have yet: publish it, then read it back.
                if let (false, Some(commit)) = (published, &row.pending_commit) {
                    self.publish(connection, group, commit).await?;
                    published = true;
                    continue;
                }
                // Something arrived that this device can't open since its external commit: either members that
                // hadn't read the commit yet, or the branch that beat it. The slot tells which (spec/04 §4.6).
                if read_any && row.unconfirmed && self.lost_the_race(connection, &row, group).await? {
                    read_any = false;
                    self.resync(connection, group).await?;
                    continue;
                }
                self.upload_group_info(connection, group).await?;
                self.deliver_welcome(connection, group).await?;
                return Ok((received, won));
            }
            read_any = true;
            for item in items {
                match self.apply(group, &item)? {
                    Applied::Message(message) => received.push(message),
                    // Each rotation is registered before the next item, so that no key in between is lost.
                    Applied::OwnCommit => {
                        won = true;
                        self.register_rotation(connection, group).await?;
                    }
                    Applied::Commit => self.register_rotation(connection, group).await?,
                    Applied::Removed => return Err(Error::Removed),
                    Applied::Skipped => {}
                }
            }
        }
    }

    /// Tells the delivery service the queue's new authorization key, if the last commit changed it
    /// (spec/05 §5.6). Every member can do it, whoever committed. A device that is behind, with later rotations
    /// still to read, leaves it pending: its current key goes on reading up to there.
    async fn register_rotation(&self, connection: &mut Connection, group: &[u8]) -> Result<(), Error> {
        let row = self.group_row(group)?;
        let Some(next) = &row.next_rotation_secret else { return Ok(()) };
        let queue_id = row.queue.queue_id;
        let new_key = queue_auth_key(&self.crypto, next, &queue_id);
        let tbs = frames::RotateQueueKeyTbs {
            queue_id,
            new_auth_public_key: VLBytes::new(new_key.verifying_key().to_bytes().to_vec()),
        };
        let content = tbs.tls_serialize_detached().map_err(Error::transport)?;
        match rotate_key(connection, &tbs, &content, &self.auth(&row)).await {
            Ok(_) => {}
            // Another member got there first, if the server takes the new key. If it takes neither, it has moved on.
            Err(Error::Server(Status::BadSignature)) => match rotate_key(connection, &tbs, &content, &new_key).await {
                Err(Error::Server(Status::BadSignature)) => return Ok(()),
                other => drop(other?),
            },
            Err(e) => return Err(e),
        }
        self.db.execute(
            "UPDATE groups SET rotation_secret = next_rotation_secret, next_rotation_secret = NULL WHERE group_id = ?",
            [group],
        )?;
        Ok(())
    }

    /// Uploads the GroupInfo of the current epoch to the queue's slot if this device's last commit
    /// made the slot stale, or if it was picked to look after somebody else's external commit and the slot is
    /// still old when it does (spec/04 §4.6).
    async fn upload_group_info(&self, connection: &mut Connection, group: &[u8]) -> Result<(), Error> {
        let row = self.group_row(group)?;
        if !row.group_info_stale && !self.slot_is_old(connection, &row, group).await? {
            return Ok(());
        }
        let provider = self.provider();
        let info = self
            .load(&provider, group)?
            .export_group_info(provider.crypto(), &self.signer, true)
            .map_err(Error::mls)?
            .tls_serialize_detached()
            .map_err(Error::mls)?;
        // The sequence number the epoch began at goes in front, 0 if this device doesn't know it (spec/04 §4.6).
        let info = [&row.epoch_seq.unwrap_or(0).to_be_bytes()[..], &info].concat();
        let secret = self.resync_secrets(&row).swap_remove(0);
        let envelope =
            envelope::seal(&self.crypto, Kind::GroupInfo, &secret, &row.queue.queue_id, rand::random(), &info)
                .map_err(Error::mls)?;
        let request = frames::PutGroupInfo { queue_id: row.queue.queue_id, envelope: VLBytes::new(envelope) };
        connection.request(RequestType::PutGroupInfo, &request, Some(&self.auth(&row))).await?;
        self.db.execute(
            "UPDATE groups SET group_info_stale = 0, group_info_check_at = NULL WHERE group_id = ?",
            [group],
        )?;
        Ok(())
    }

    /// Whether the slot holds a GroupInfo of an epoch before this device's. Only when this device was picked to look
    /// and its wait is over, and only once: what it finds, nothing, junk or an older epoch, is old, and
    /// what it can't read is left alone.
    async fn slot_is_old(&self, connection: &mut Connection, row: &GroupRow, group: &[u8]) -> Result<bool, Error> {
        let due: Option<i64> =
            self.db.query_row("SELECT group_info_check_at FROM groups WHERE group_id = ?", [group], |r| r.get(0))?;
        if due.is_none_or(|due| due as u64 > now()) {
            return Ok(false);
        }
        self.db.execute("UPDATE groups SET group_info_check_at = NULL WHERE group_id = ?", [group])?;
        let request = frames::GetGroupInfo { queue_id: row.queue.queue_id };
        let envelope = match connection.request(RequestType::GetGroupInfo, &request, Some(&self.auth(row))).await {
            Ok(envelope) => envelope,
            Err(Error::Server(Status::NotFound)) => return Ok(true),
            // Only the current key reads the slot, and only it writes there.
            Err(Error::Server(Status::BadSignature)) => return Ok(false),
            Err(e) => return Err(e),
        };
        let mine = self.load(&self.provider(), group)?.epoch();
        Ok(match self.slot_of(row, &envelope) {
            None => true,
            Some((began, epoch)) => {
                // An earlier epoch, or this one begun by a commit that came after ours: the branch that lost.
                epoch < mine || (epoch == mine && row.epoch_seq.is_some_and(|ours| began > ours))
            }
        })
    }

    /// The sequence number the slot's epoch began at (0: the device that put it there didn't know) and the epoch.
    /// `None` if nothing opens it or it isn't a GroupInfo.
    fn slot_of(&self, row: &GroupRow, envelope: &[u8]) -> Option<(u64, GroupEpoch)> {
        let (_, content) = self.resync_secrets(row).iter().find_map(|secret| {
            envelope::open(&self.crypto, secret, &row.queue.queue_id, envelope)
                .ok()
                .filter(|(k, _)| *k == Kind::GroupInfo)
        })?;
        let (began, info) = content.split_first_chunk::<8>()?;
        let MlsMessageBodyIn::GroupInfo(info) = MlsMessageIn::tls_deserialize_exact(info).ok()?.extract() else {
            return None;
        };
        Some((u64::from_be_bytes(*began), info.group_context().epoch()))
    }

    /// Whether the slot shows that this device's external commit lost: a GroupInfo of the epoch it is in, begun by a
    /// commit that came earlier in the queue than the device's own. Two branches can't begin the same epoch at the
    /// same place, and the queue's order says which one the group took (spec/04 §4.6).
    async fn lost_the_race(&self, connection: &mut Connection, row: &GroupRow, group: &[u8]) -> Result<bool, Error> {
        let Some(ours) = row.epoch_seq else { return Ok(false) };
        let request = frames::GetGroupInfo { queue_id: row.queue.queue_id };
        let envelope = match connection.request(RequestType::GetGroupInfo, &request, Some(&self.auth(row))).await {
            Ok(envelope) => envelope,
            Err(Error::Server(Status::NotFound | Status::BadSignature)) => return Ok(false),
            Err(e) => return Err(e),
        };
        let Some((began, epoch)) = self.slot_of(row, &envelope) else { return Ok(false) };
        Ok(epoch == self.load(&self.provider(), group)?.epoch() && began != 0 && began < ours)
    }

    /// Comes back to a group after being away for longer than its queue keeps things: takes the
    /// GroupInfo from the slot and sends an external commit that replaces this device's old leaf with
    /// a new one, with the same signature key (spec/04 §4.6). What was said meanwhile isn't recovered.
    ///
    /// The device can't read the commit that may have beaten its own, so `lost_the_race` finds out from the
    /// slot, once it has read something it can't open.
    ///
    /// shortcut: that needs the slot to hold the GroupInfo of the branch that won; if the member that won is offline and
    /// none of the members picked reads the stale commit, the device stays deaf until the next commit puts one there.
    async fn resync(&mut self, connection: &mut Connection, group: &[u8]) -> Result<(), Error> {
        let row = self.group_row(group)?;
        self.external_join(connection, &row).await.map(drop)
    }

    /// What [`Device::resync`] does, for a group this device may not have a row for yet: a restored device
    /// (spec/09 §9.6) comes back the same way, with the queue and the secrets its box kept.
    async fn external_join(&mut self, connection: &mut Connection, row: &GroupRow) -> Result<GroupId, Error> {
        let request = frames::GetGroupInfo { queue_id: row.queue.queue_id };
        let envelope = match connection.request(RequestType::GetGroupInfo, &request, Some(&self.auth(row))).await {
            Ok(envelope) => envelope,
            Err(Error::Server(Status::NotFound)) => {
                return Err(Error::Refused("the group has no GroupInfo to rejoin from"))
            }
            // Only the current key reads the slot.
            Err(Error::Server(Status::BadSignature)) => return Err(Error::KeyOutdated),
            Err(e) => return Err(e),
        };
        // If nothing opens it, someone was removed while this device was away: its secrets are old.
        let opened = self.resync_secrets(row).iter().find_map(|secret| {
            envelope::open(&self.crypto, secret, &row.queue.queue_id, &envelope)
                .ok()
                .filter(|(k, _)| *k == Kind::GroupInfo)
        });
        let (_, info) = opened.ok_or(Error::KeyOutdated)?;
        // After the sequence number the epoch began at, which this device doesn't need.
        let info = info.get(8..).ok_or(Error::Refused("not a GroupInfo"))?;
        let MlsMessageBodyIn::GroupInfo(info) =
            MlsMessageIn::tls_deserialize_exact(info).map_err(Error::mls)?.extract()
        else {
            return Err(Error::Refused("not a GroupInfo"));
        };
        self.atomically(|provider| {
            let parameters =
                LeafNodeParameters::builder().with_capabilities(capabilities()).with_extensions(last_seen()?).build();
            // The old leaf is found by its signature key, and removed in the same commit.
            let (mls, bundle) = MlsGroup::external_commit_builder()
                .with_config(join_config())
                .skip_lifetime_validation()
                .build_group(provider, info, self.credential.clone())
                .map_err(Error::mls)?
                .leaf_node_parameters(parameters)
                .load_psks(provider.storage())
                .map_err(Error::mls)?
                .build(provider.rand(), provider.crypto(), &self.signer, |_| true)
                .map_err(Error::mls)?
                .finalize(provider)
                .map_err(Error::mls)?;
            if mls
                .extensions()
                .unknown(mls::EXT_QUEUE)
                .and_then(|e| mls::Queue::tls_deserialize_exact(&e.0).ok())
                .map(|q| q.queue_id)
                != Some(row.queue.queue_id)
            {
                return Err(Error::Refused("that GroupInfo is of another group"));
            }
            for member in mls.members() {
                self.accept(&member.credential, &member.signature_key)?;
            }
            self.new_epoch(&mls, &row.queue)?;
            let group = mls.group_id().as_slice();
            // A self group is this user's alone (spec/01 §1.5): the commit was valid, but a restored device has to
            // know which group is its own.
            let own = self.user_id.as_slice();
            if mls
                .extensions()
                .unknown(mls::EXT_POLICY)
                .and_then(|e| mls::Policy::tls_deserialize_exact(&e.0).ok())
                .is_some_and(|p| p.self_group == 1 && p.admins.as_slice() == own && p.only_users.as_slice() == own)
                && self.self_group()?.is_none()
            {
                self.db.execute("INSERT INTO self_group VALUES (1, ?)", [group])?;
            }
            self.db.execute(
                "INSERT OR IGNORE INTO groups (group_id, queue_id, knock_key, rotation_secret) VALUES (?, ?, ?, ?)",
                params![group, row.queue.queue_id, row.queue.knock_key, row.rotation_secret],
            )?;
            self.db.execute(
                "UPDATE groups SET pending_external = ?, pending_commit = NULL, pending_welcome = NULL, \
                 pending_mailbox = NULL, group_info_stale = 1 WHERE group_id = ?",
                params![bundle.commit().tls_serialize_detached().map_err(Error::mls)?, group],
            )?;
            Ok(group.to_vec())
        })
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
        let Some((welcome, mailboxes)) = pending else { return Ok(()) };
        let envelope = VLBytes::new(envelope::seal_welcome(&welcome).map_err(Error::mls)?);
        for mailbox in mailboxes.as_chunks::<16>().0 {
            let request = frames::PostWelcome { mailbox_id: *mailbox, envelope: envelope.clone() };
            // A mailbox that's gone won't come back: don't retry forever.
            match connection.request(RequestType::PostWelcome, &request, None).await {
                Ok(_) | Err(Error::Server(Status::UnknownMailbox)) => {}
                Err(e) => return Err(e),
            }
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
            Err(failure @ (Failure::Skip | Failure::StaleExternal)) => {
                drop(tx);
                self.db.execute("UPDATE groups SET cursor = ? WHERE group_id = ?", params![item.seq as i64, group])?;
                if matches!(failure, Failure::StaleExternal) {
                    let members = self.load(&self.provider(), group)?.members().count();
                    self.look_at_slot_later(group, members)?;
                }
                return Ok(Applied::Skipped);
            }
            Err(Failure::Fatal(e)) => return Err(e),
        };
        self.db.execute("UPDATE groups SET cursor = ? WHERE group_id = ?", params![item.seq as i64, group])?;
        if matches!(applied, Applied::Commit | Applied::OwnCommit) {
            self.db.execute("UPDATE groups SET epoch_seq = ? WHERE group_id = ?", params![item.seq as i64, group])?;
        }
        if let Applied::Message(message @ Received { event: Event::Message, .. }) = &applied {
            // Whichever operation reads the self group first, `answer_other_devices` finds what it said.
            self.db.execute(
                "INSERT INTO self_inbox (device_id, content) SELECT ?, ? WHERE ? IN (SELECT group_id FROM self_group)",
                params![&message.device_id[..], message.content, group],
            )?;
        }
        tx.commit()?;
        if let (Some(unread), Applied::Message(message)) = (&self.unread, &applied) {
            unread.borrow_mut().push((group.to_vec(), message.clone()));
        }
        Ok(applied)
    }

    /// The group's next epoch: its outer secret, and its rotation secret if someone was removed.
    fn merged(&self, mls: &MlsGroup, queue: &mls::Queue, rotation: bool) -> Result<(), Error> {
        self.new_epoch(mls, queue)?;
        if rotation {
            let secret = self.export(mls, "Sigilo v0 rotation", &queue.queue_id)?;
            self.db.execute(
                "UPDATE groups SET next_rotation_secret = ? WHERE group_id = ?",
                params![secret, mls.group_id().as_slice()],
            )?;
        }
        Ok(())
    }

    /// This device is out: nothing of the group's state stays on it (spec/04 §4.5), only the history.
    fn leave(&self, provider: &Provider<'_>, mls: &mut MlsGroup) -> Result<(), Error> {
        let id = mls.group_id().as_slice().to_vec();
        mls.delete(provider.storage()).map_err(Error::mls)?;
        self.db.execute("DELETE FROM outer_secrets WHERE group_id = ?", [&id])?;
        self.db.execute("DELETE FROM leave_notices WHERE group_id = ?", [&id])?;
        self.db.execute(
            "UPDATE groups SET active = 0, next_rotation_secret = NULL, pending_commit = NULL, \
             pending_welcome = NULL, pending_mailbox = NULL WHERE group_id = ?",
            [&id],
        )?;
        Ok(())
    }

    fn apply_inner(&self, provider: &Provider<'_>, group: &[u8], item: &frames::Item) -> Result<Applied, Failure> {
        let row = self.group_row(group)?;
        // Envelopes this device can't open come from epochs it doesn't have.
        let secrets = [self.outer_secrets(group)?, self.resync_secrets(&row)].concat();
        let opened = secrets.iter().find_map(|secret| {
            envelope::open(&self.crypto, secret, &row.queue.queue_id, item.envelope.as_slice()).ok()
        });
        let (message, kind) = match opened {
            Some((kind @ (Kind::Message | Kind::ExternalCommit | Kind::Ephemeral), message)) => (message, kind),
            Some(_) => return Err(Failure::Skip),
            // Nobody in the group sealed it: a device outside knocked (spec/04 §4.8). It is kept for the user to
            // answer, or ignored, and either way the cursor moves on.
            None => {
                let knock =
                    envelope::open(&self.crypto, &row.queue.knock_key, &row.queue.queue_id, item.envelope.as_slice());
                let Ok((Kind::JoinRequest, request)) = knock else { return Err(Failure::Skip) };
                let asking = self.stash_join_request(group, &self.load(provider, group)?, &request)?;
                return Ok(asking.map_or(Applied::Skipped, |device| {
                    Applied::Message(Received {
                        sender: device.user_id,
                        device_id: device.device_id,
                        content: Vec::new(),
                        event: Event::JoinRequest,
                    })
                }));
            }
        };
        let ephemeral = kind == Kind::Ephemeral;
        let mut mls = self.load(provider, group)?;
        // Not an MLS message but a device saying it leaves: it starts with MLS's reserved version (spec/03 §3.1).
        if !ephemeral && message.starts_with(&[0, 0]) {
            return self.note_leave(group, &mls, &message);
        }
        // Our own commit is recognized by its bytes, never by what MLS says (spec/04 §4.5).
        if row.pending_commit.as_deref() == Some(message.as_slice()) {
            let rotation = mls.pending_commit().is_some_and(|staged| rotates(&mls, staged));
            mls.merge_pending_commit(provider).map_err(Error::mls)?;
            self.merged(&mls, &row.queue, rotation)?;
            self.db
                .execute("UPDATE groups SET pending_commit = NULL, group_info_stale = 1 WHERE group_id = ?", [group])?;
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
            Err(_) if kind == Kind::ExternalCommit => return Err(Failure::StaleExternal),
            Err(_) => return Err(Failure::Skip),
        };
        let sender = device_credential(processed.credential()).ok_or(Failure::Skip)?;
        // What another device sent opened with this epoch's secrets, so it is in the epoch this device is in: if this
        // device's external commit began it, the commit won (spec/04 §4.6).
        if sender.device_id != self.device_id() {
            self.db.execute("UPDATE groups SET unconfirmed = 0 WHERE group_id = ?", [group])?;
        }
        let aad = processed.aad().to_vec();
        let external = matches!(processed.sender(), Sender::NewMemberCommit);
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(content) if ephemeral => {
                // Nothing is kept: a device that didn't hear it never will.
                let content = content.into_bytes();
                Ok(Applied::Message(Received {
                    sender: sender.user_id,
                    device_id: sender.device_id,
                    content,
                    event: Event::Ephemeral,
                }))
            }
            ProcessedMessageContent::ApplicationMessage(content) => {
                let content = content.into_bytes();
                self.db.execute(
                    "INSERT INTO messages (group_id, seq, sender, content) VALUES (?, ?, ?, ?)",
                    params![group, item.seq as i64, sender.user_id, content],
                )?;
                Ok(Applied::Message(Received {
                    sender: sender.user_id,
                    device_id: sender.device_id,
                    content,
                    event: Event::Message,
                }))
            }
            // A commit that expires would reach some members and not others: it only goes in lasting envelopes.
            ProcessedMessageContent::StagedCommitMessage(_) if ephemeral => Err(Failure::Skip),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if !valid_commit(&mls, sender.user_id, &staged, &aad, external) {
                    return Err(Failure::Skip);
                }
                // Someone else took this device's place with its signature key: this device is out
                // and its user must know (spec/04 §4.6).
                let replaced = external
                    && staged.remove_proposals().any(|r| r.remove_proposal().removed() == mls.own_leaf_index());
                if replaced {
                    self.leave(provider, &mut mls)?;
                    return Ok(Applied::Removed);
                }
                let (removed, rotation) = (staged.self_removed(), rotates(&mls, &staged));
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
                if removed {
                    self.leave(provider, &mut mls)?;
                    return Ok(Applied::Removed);
                }
                // The device that joined uploads the new GroupInfo, and if it dies before it does, nobody else
                // would: a few members, by chance, look at the slot later and fill it if it is still old (spec/04
                // §4.6).
                //
                // shortcut: if the device that joined dies and none of the members picked reads the commit, the
                // slot stays old until the next commit (about one time in 150 with five). Upgrade by taking the
                // members in turn.
                if external {
                    self.look_at_slot_later(group, mls.members().count())?;
                }
                self.merged(&mls, &row.queue, rotation)?;
                Ok(Applied::Commit)
            }
            _ => Err(Failure::Skip),
        }
    }

    /// Picks this device, by chance, to look at the slot a few seconds from now (spec/04 §4.6): about
    /// `group_info_backups` of the group's `members` do, all of a group that small.
    fn look_at_slot_later(&self, group: &[u8], members: usize) -> Result<(), Error> {
        if rand::random::<u32>() % (members as u32) < self.group_info_backups {
            let due = now() + self.group_info_wait + rand::random::<u64>() % (self.group_info_wait + 1);
            self.db
                .execute("UPDATE groups SET group_info_check_at = ? WHERE group_id = ?", params![due as i64, group])?;
        }
        Ok(())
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

    /// Stages a commit and keeps it, so that a crash from here on is recovered by `sync`. Then
    /// publishes it and reads the queue to see whether it won.
    async fn change(
        &mut self,
        connection: &mut Connection,
        group: &[u8],
        stage: impl FnOnce(&Self, &Provider<'_>, &mut MlsGroup, &GroupRow) -> Result<Staged, Error>,
    ) -> Result<Vec<Received>, Error> {
        // First settle whatever an earlier run left pending.
        let mut received = self.sync(connection, group).await?.0;
        self.atomically(|provider| {
            let mut mls = self.load(provider, group)?;
            let row = self.group_row(group)?;
            let staged = stage(self, provider, &mut mls, &row)?;
            // Our own commit has to pass the rules everyone else applies to it.
            if !mls.pending_commit().is_some_and(|c| valid_commit(&mls, self.user_id, c, &staged.aad, false)) {
                return Err(Error::Refused("the group's rules don't allow this"));
            }
            self.db.execute(
                "UPDATE groups SET pending_commit = ?, pending_welcome = ?, pending_mailbox = ? WHERE group_id = ?",
                params![staged.commit, staged.welcome, staged.mailboxes, group],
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

    fn staged(bundle: &CommitMessageBundle, aad: Vec<u8>, mailboxes: Vec<u8>) -> Result<Staged, Error> {
        Ok(Staged {
            commit: bundle.commit().tls_serialize_detached().map_err(Error::mls)?,
            welcome: bundle.to_welcome_msg().map(|w| w.tls_serialize_detached().map_err(Error::mls)).transpose()?,
            mailboxes,
            aad,
        })
    }

    /// Adds the device that published `key_package` and sends it the Welcome.
    pub async fn add(
        &mut self,
        connection: &mut Connection,
        group: &[u8],
        key_package: &[u8],
    ) -> Result<Vec<Received>, Error> {
        self.add_many(connection, group, &[key_package.to_vec()]).await
    }

    /// Adds the devices that published these KeyPackages in one commit. The Welcome is the same for all
    /// of them and goes to each one's mailbox.
    pub async fn add_many(
        &mut self,
        connection: &mut Connection,
        group: &[u8],
        key_packages: &[Vec<u8>],
    ) -> Result<Vec<Received>, Error> {
        let (mut packages, mut mailboxes) = (Vec::new(), Vec::new());
        for bytes in key_packages {
            let key_package = KeyPackageIn::tls_deserialize_exact(bytes)
                .map_err(Error::mls)?
                .validate(&self.crypto, ProtocolVersion::Mls10)
                .map_err(Error::mls)?;
            let leaf = key_package.leaf_node();
            if !mls::xwing_keys_ok(key_package.hpke_init_key(), leaf.encryption_key()) {
                return Err(Error::Refused("the KeyPackage's keys have the wrong length"));
            }
            self.accept(leaf.credential(), leaf.signature_key().as_slice())?;
            let lifetime = key_package.life_time();
            if lifetime.not_before() > now() - DAY || lifetime.not_after() < now() + 31 * DAY {
                return Err(Error::Refused("the KeyPackage is outside the window to use it"));
            }
            let mailbox = key_package
                .extensions()
                .unknown(mls::EXT_MAILBOX)
                .and_then(|e| mls::Mailbox::tls_deserialize_exact(&e.0).ok())
                .ok_or(Error::Refused("the KeyPackage has no mailbox"))?
                .mailbox_id;
            mailboxes.extend(mailbox);
            packages.push(key_package);
        }
        let mut received = self.flush_leaves(connection, group).await?;
        let added = self.change(connection, group, |this, provider, mls, row| {
            // Adding doesn't rotate, so the secret the new members need already exists (spec/04 §4.5).
            let rotation =
                mls::Rotation { rotation_epoch: 0, rotation_secret: VLBytes::new(row.rotation_secret.clone()) };
            // A device that is already in the group gets its new leaf in the place of the old one (spec/04 §4.6).
            let wanted: Vec<_> =
                packages.iter().filter_map(|p| device_credential(p.leaf_node().credential())).collect();
            let replaced: Vec<LeafNodeIndex> = devices(mls)
                .into_iter()
                .filter(|(_, c)| wanted.iter().any(|w| (w.user_id, w.device_id) == (c.user_id, c.device_id)))
                .map(|(i, _)| i)
                .collect();
            let builder = mls.commit_builder();
            let builder = if replaced.is_empty() { builder } else { builder.propose_removals(replaced) };
            let bundle = builder
                .propose_adds(packages)
                .load_psks(provider.storage())
                .map_err(Error::mls)?
                .create_group_info_with_extensions([extension(mls::EXT_ROTATION, &rotation)])
                .map_err(Error::mls)?
                .build(provider.rand(), provider.crypto(), &this.signer, |_| true)
                .map_err(Error::mls)?
                .stage_commit(provider)
                .map_err(Error::mls)?;
            Self::staged(&bundle, Vec::new(), mailboxes)
        });
        received.extend(added.await?);
        Ok(received)
    }

    /// Removes the devices of `user_id` (only `device_id`, if given) from the group, as the policy
    /// allows. The commit rotates the queue key, so whoever was removed can't read what comes next.
    pub async fn remove(
        &mut self,
        connection: &mut Connection,
        group: &[u8],
        user_id: [u8; 16],
        device_id: Option<[u8; 16]>,
    ) -> Result<Vec<Received>, Error> {
        self.change(connection, group, |this, provider, mls, _| {
            let own = mls.own_leaf_index();
            let leaves: Vec<_> = devices(mls)
                .into_iter()
                .filter(|(i, c)| *i != own && c.user_id == user_id && device_id.is_none_or(|d| c.device_id == d))
                .map(|(i, _)| i)
                .collect();
            if leaves.is_empty() {
                return Err(Error::Refused("there is nobody to remove"));
            }
            this.stage_removal(provider, mls, leaves, Vec::new())
        })
        .await
    }

    /// Removes a device its user revoked, with the revocation as proof: any member may, whatever the
    /// policy says (spec/01 §1.6).
    pub async fn remove_revoked(
        &mut self,
        connection: &mut Connection,
        group: &[u8],
        revocation: &Revocation,
    ) -> Result<Vec<Received>, Error> {
        let received = self
            .change(connection, group, |this, provider, mls, _| {
                let (leaf, _) = devices(mls)
                    .into_iter()
                    .find(|(_, c)| (c.user_id, c.device_id) == (revocation.user_id, revocation.device_id))
                    .ok_or(Error::Refused("that device isn't in the group"))?;
                let proof = RemovalProof::revocation(leaf.u32(), revocation);
                let aad = CommitData { proofs: vec![proof] }.tls_serialize_detached().map_err(Error::mls)?;
                this.stage_removal(provider, mls, vec![leaf], aad)
            })
            .await?;
        self.note_emptied(group, &[revocation.user_id])?;
        Ok(received)
    }

    fn stage_removal(
        &self,
        provider: &Provider<'_>,
        mls: &mut MlsGroup,
        leaves: Vec<LeafNodeIndex>,
        aad: Vec<u8>,
    ) -> Result<Staged, Error> {
        mls.set_aad(aad.clone());
        let bundle = mls
            .commit_builder()
            .propose_removals(leaves)
            .load_psks(provider.storage())
            .map_err(Error::mls)?
            .build(provider.rand(), provider.crypto(), &self.signer, |_| true)
            .map_err(Error::mls)?
            .stage_commit(provider)
            .map_err(Error::mls)?;
        Self::staged(&bundle, aad, Vec::new())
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
        let staged = JoinBuilder::new(provider, processed)
            .skip_lifetime_validation()
            .replace_old_group()
            .build()
            .map_err(Error::mls)?;
        let id = staged.group_context().group_id().as_slice().to_vec();
        let extension = |kind| staged.group_context().extensions().unknown(kind).map(|e| e.0.clone());
        let queue = extension(mls::EXT_QUEUE)
            .and_then(|e| mls::Queue::tls_deserialize_exact(&e).ok())
            .ok_or(Error::Refused("the group has no queue"))?;
        let policy = extension(mls::EXT_POLICY)
            .and_then(|e| mls::Policy::tls_deserialize_exact(&e).ok())
            .ok_or(Error::Refused("the group has no policy"))?;
        // A group this device is in already is only taken over by a Welcome from the same user's other
        // devices, and it's the same queue (spec/04 §4.6). One it is out of, anyone who may add it brings it back to.
        let known: Option<(Vec<u8>, bool)> = self
            .db
            .query_row("SELECT queue_id, active FROM groups WHERE group_id = ?", [&id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        if let Some((known_queue, active)) = &known {
            let from_user = || {
                staged
                    .welcome_sender()
                    .ok()
                    .and_then(|leaf| valid_leaf(leaf.credential(), leaf.signature_key().as_slice()))
                    .is_some_and(|sender| sender.user_id == self.user_id)
            };
            if known_queue.as_slice() != queue.queue_id || (*active && !from_user()) {
                return Err(Error::Refused("a Welcome for a group this device is in, not from its user"));
            }
        }
        let pinned =
            self.db.query_row("SELECT count(*) FROM pins WHERE user_id = ?", [self.user_id], |r| r.get::<_, i64>(0))?
                != 0;
        if policy.self_group == 1 {
            // A self group is this user's alone (spec/01 §1.5).
            let own = self.user_id.as_slice();
            let alone = policy.admins.as_slice() == own
                && policy.only_users.as_slice() == own
                && staged
                    .members()
                    .all(|m| device_credential(&m.credential).is_some_and(|c| c.user_id == self.user_id));
            if !alone || self.self_group()?.is_some_and(|g| g != id) {
                return Err(Error::Refused("that isn't this user's self group"));
            }
            // The identity key to pin is the one in this device's own leaf, which came from a device of the user
            // and not from the directory (spec/01 §1.4).
            if !pinned {
                let leaf = staged
                    .own_leaf_node()
                    .and_then(|l| valid_leaf(l.credential(), l.signature_key().as_slice()))
                    .ok_or(Error::Refused("invalid device credential"))?;
                self.db
                    .execute("INSERT INTO pins VALUES (?, ?)", params![self.user_id, leaf.identity_key.as_slice()])?;
            }
            self.db.execute("INSERT OR REPLACE INTO self_group VALUES (1, ?)", [&id])?;
        } else if !pinned {
            // Until the self group says who this user is, a Welcome could pin anything. The user's other devices
            // add this one again when it has joined (spec/01 §1.7).
            return Err(Error::Refused("this device hasn't joined its user's self group yet"));
        }
        if let Some((_, active)) = known {
            // A group this device is out of has no state left to delete.
            if active {
                self.load(provider, &id)?.delete(provider.storage()).map_err(Error::mls)?;
            }
            self.db.execute("DELETE FROM outer_secrets WHERE group_id = ?", [&id])?;
            self.db.execute("DELETE FROM groups WHERE group_id = ?", [&id])?;
        }
        let group = staged.into_group(provider).map_err(Error::mls)?;
        for member in group.members() {
            self.accept(&member.credential, &member.signature_key)?;
        }
        self.db.execute(
            "INSERT INTO groups (group_id, queue_id, knock_key, rotation_secret) VALUES (?, ?, ?, ?)",
            params![id, queue.queue_id, queue.knock_key, rotation.rotation_secret.as_slice()],
        )?;
        self.new_epoch(&group, &queue)?;
        Ok(id)
    }
}

async fn rotate_key(
    connection: &mut Connection,
    tbs: &frames::RotateQueueKeyTbs,
    content: &[u8],
    key: &SigningKey,
) -> Result<Vec<u8>, Error> {
    let request = frames::RotateQueueKey {
        tbs: tbs.clone(),
        rotation_signature: VLBytes::new(sign_with_label(key, "queue key rotation", content)),
    };
    connection.request(RequestType::RotateQueueKey, &request, Some(key)).await
}

/// What a group's creator chooses (spec/04 §4.3).
#[derive(Debug, Default, Clone)]
pub struct Settings {
    /// The directory's host removal key: with it, the host can take people out (spec/06 §6.8). Empty: it can't.
    pub host_removal_key: Vec<u8>,
}

/// A commit of ours, staged but not yet published.
struct Staged {
    commit: Vec<u8>,
    welcome: Option<Vec<u8>>,
    /// The mailboxes of the devices it adds, one after the other, 16 bytes each.
    mailboxes: Vec<u8>,
    /// The authenticated data the commit carries (removal proofs).
    aad: Vec<u8>,
}

/// Why one queue item wasn't applied.
enum Failure {
    /// It can't be applied: skip it and move on.
    Skip,
    /// An external commit that can't be applied, most likely one that lost: skip it, and look at the slot, where its
    /// device may have put a GroupInfo of a branch that didn't win (spec/04 §4.6).
    StaleExternal,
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

/// A message of the self group that this device hasn't answered: the sender's device and what it said.
type SelfMail = ([u8; 16], Vec<u8>);

/// What [`Device::answer_other_devices`] did and what it leaves to the application.
#[derive(Debug, Default)]
pub struct Answered {
    /// The groups where it put a device of the user back.
    pub readded: Vec<GroupId>,
    /// Devices asking for the identity key: the application asks the user whether to answer each with
    /// [`Device::send_identity_key`].
    pub identity_requests: Vec<IdentityRequest>,
    /// This device got the identity key it asked for.
    pub identity_key_received: bool,
    /// Requests for the identity key that a trusted device of the user said no to (spec/01 §1.5). One of this
    /// device's own, when it held that key: it stops asking. Of another device's, the application drops the prompt.
    pub identity_declined: Vec<IdentityRequest>,
    /// How many devices of the user it sent the backup's new access to, because they asked (09 §9.6).
    pub box_keys_sent: usize,
    /// This device got the new access to the backup it asked for, and writes to that box now.
    pub box_key_received: bool,
    /// How many devices it registered a writer key for in the box it reads, because they asked (09 §9.6).
    pub box_writers_added: usize,
    /// This device got a place in the new box, and writes to it now.
    pub box_writer_received: bool,
    /// What stopped it, if it did (the directory didn't answer, the connection closed): the rest of the fields are
    /// what it did before that. The message that failed is out of the inbox, and the ones after it wait there.
    pub stopped: Option<Error>,
}

/// What [`Device::remove_with_proofs`] finds when the leaves it was to remove are gone already.
const ALREADY_OUT: &str = "the leaves to remove are gone already";

/// A group's leaves, this device's own among them, and the host removal key in its policy.
struct View {
    members: Vec<(LeafNodeIndex, mls::DeviceCredential)>,
    own: LeafNodeIndex,
    host_removal_key: Vec<u8>,
}

/// What the directory lets a device do (spec/06): meet people, keep their devices in the groups and take
/// out those who were revoked or removed.
impl Device {
    /// Makes `one_time` KeyPackages and a last resort, and uploads them for this device (spec/06 §6.5).
    pub async fn upload_key_packages(
        &mut self,
        directory: &Directory,
        mailbox: [u8; 16],
        one_time: usize,
    ) -> Result<(), Error> {
        let packages = (0..one_time).map(|_| self.key_package(mailbox)).collect::<Result<Vec<_>, _>>()?;
        let last_resort = self.key_package(mailbox)?;
        directory.put_key_packages(self.device_id(), &packages, &last_resort).await
    }

    /// The devices the directory lists for `user_id`, checked as [`Device::verified_contact`] does: the ones whose
    /// credential verifies under the identity key pinned for the user, without the revoked ones.
    pub async fn devices_of(
        &self,
        directory: &Directory,
        user_id: [u8; 16],
    ) -> Result<Vec<mls::DeviceCredential>, Error> {
        Ok(self.verified_contact(directory, user_id).await?.0)
    }

    /// Whether the user took this device out of their devices (a revocation signed with their identity key).
    pub async fn is_revoked(&self, directory: &Directory) -> Result<bool, Error> {
        let me = self.device_id();
        Ok(self.verified_contact(directory, self.user_id).await?.1.iter().any(|r| r.device_id == me))
    }

    /// What the directory says about `user_id`, checked: the devices whose credential verifies under the
    /// identity key pinned for the user and aren't revoked, and the revocations that verify. The first
    /// identity key seen is pinned; a different one later is an [`Error::IdentityChanged`] (spec/01 §1.3).
    async fn verified_contact(
        &self,
        directory: &Directory,
        user_id: [u8; 16],
    ) -> Result<(Vec<mls::DeviceCredential>, Vec<Revocation>), Error> {
        let contact = directory.contact(user_id).await?;
        let key = contact.identity_key.ok_or(Error::Refused("that user has no identity key yet"))?;
        self.db.execute("INSERT OR IGNORE INTO pins VALUES (?, ?)", params![user_id, key])?;
        let pinned: Vec<u8> =
            self.db.query_row("SELECT identity_key FROM pins WHERE user_id = ?", [user_id], |r| r.get(0))?;
        if pinned != key {
            return Err(Error::IdentityChanged(user_id));
        }
        let revocations: Vec<Revocation> = contact
            .revocations
            .into_iter()
            .filter(|(tbs, signature)| tbs.user_id == user_id && tbs.verify(&pinned, signature))
            .map(|(tbs, signature)| Revocation {
                user_id,
                device_id: tbs.device_id,
                revoked_at: tbs.revoked_at,
                signature: VLBytes::new(signature),
            })
            .collect();
        for revocation in &revocations {
            self.db.execute(
                "INSERT OR IGNORE INTO revoked_devices VALUES (?, ?)",
                params![user_id, revocation.device_id],
            )?;
        }
        let devices = contact
            .devices
            .into_iter()
            .filter(|d| {
                d.credential.user_id == user_id
                    && d.credential.identity_key.as_slice() == pinned
                    && d.credential.verify(&d.signature_key)
                    && !revocations.iter().any(|r| r.device_id == d.credential.device_id)
            })
            .map(|d| d.credential)
            .collect();
        Ok((devices, revocations))
    }

    /// The user accepted that `user_id` has a new identity key (spec/01 §1.2): pin the one the directory serves.
    pub async fn trust_new_identity(&self, directory: &Directory, user_id: [u8; 16]) -> Result<(), Error> {
        let key =
            directory.contact(user_id).await?.identity_key.ok_or(Error::Refused("that user has no identity key"))?;
        self.db.execute("INSERT OR REPLACE INTO pins VALUES (?, ?)", params![user_id, key])?;
        Ok(())
    }

    fn view(&self, group: &[u8]) -> Result<View, Error> {
        let provider = self.provider();
        let mls = self.load(&provider, group)?;
        let host_removal_key =
            policy_of(mls.extensions()).map(|p| p.host_removal_key.as_slice().to_vec()).unwrap_or_default();
        Ok(View { members: devices(&mls), own: mls.own_leaf_index(), host_removal_key })
    }

    fn device_of(&self, key_package: &[u8]) -> Option<[u8; 16]> {
        let key_package = KeyPackageIn::tls_deserialize_exact(key_package)
            .ok()?
            .validate(&self.crypto, ProtocolVersion::Mls10)
            .ok()?;
        Some(device_credential(key_package.leaf_node().credential())?.device_id)
    }

    /// Adds the devices of `user_id` that aren't in the group yet: all of them for someone new, the missing
    /// ones for a user who is already there, as with a new device of one's own (spec/01 §1.7). It claims
    /// the KeyPackages from the directory and checks them against the user's pinned identity key. Returns
    /// without doing anything if every device is already in.
    pub async fn add_user(
        &mut self,
        directory: &Directory,
        connection: &mut Connection,
        group: &[u8],
        user_id: [u8; 16],
    ) -> Result<Vec<Received>, Error> {
        self.add_missing(directory, connection, group, user_id, None).await
    }

    /// [`Device::add_user`], limited to the devices in `only` if given.
    async fn add_missing(
        &mut self,
        directory: &Directory,
        connection: &mut Connection,
        group: &[u8],
        user_id: [u8; 16],
        only: Option<&[[u8; 16]]>,
    ) -> Result<Vec<Received>, Error> {
        self.sync(connection, group).await?;
        // Someone who left and is still there would look like they need nothing.
        self.flush_leaves(connection, group).await?;
        let (listed, _) = self.verified_contact(directory, user_id).await?;
        let view = self.view(group)?;
        let missing: Vec<[u8; 16]> = listed
            .iter()
            .map(|c| c.device_id)
            .filter(|id| only.is_none_or(|only| only.contains(id)))
            .filter(|id| !view.members.iter().any(|(_, m)| m.user_id == user_id && m.device_id == *id))
            .collect();
        if missing.is_empty() {
            return Ok(Vec::new());
        }
        // The directory hands out one per device; keep those of the devices that are missing.
        // shortcut: this spends a one-time KeyPackage of each device already in the group.
        let claimed = directory.claim(user_id).await?;
        let usable: Vec<Vec<u8>> =
            claimed.into_iter().filter(|kp| self.device_of(kp).is_some_and(|id| missing.contains(&id))).collect();
        if usable.is_empty() {
            return Err(Error::Refused("no usable KeyPackage for the devices that are missing: try again later"));
        }
        self.add_many(connection, group, &usable).await
    }

    /// Removes the leaves in one commit, each with the proof that lets any member do it (spec/04 §4.5).
    async fn remove_with_proofs(
        &mut self,
        connection: &mut Connection,
        group: &[u8],
        proofs: Vec<(LeafNodeIndex, RemovalProof)>,
    ) -> Result<Vec<Received>, Error> {
        if proofs.is_empty() {
            return Ok(Vec::new());
        }
        // The users a revocation takes a leaf from; a host removal doesn't count (spec/04 §4.8).
        let members = self.view(group)?.members;
        let mut revoked: Vec<[u8; 16]> = proofs
            .iter()
            .filter(|(_, proof)| proof.kind == mls::RemovalProofType::Revocation)
            .filter_map(|(leaf, _)| members.iter().find(|(i, _)| i == leaf).map(|(_, c)| c.user_id))
            .collect();
        revoked.dedup();
        let received = self
            .change(connection, group, |this, provider, mls, _| {
                // `change` read the group first: another member may have taken some of these out since they were
                // chosen, and a removal of a leaf that is gone isn't a commit.
                let present: Vec<_> = devices(mls).into_iter().map(|(leaf, _)| leaf).collect();
                let (leaves, proofs): (Vec<_>, Vec<_>) =
                    proofs.into_iter().filter(|(l, _)| present.contains(l)).unzip();
                if leaves.is_empty() {
                    return Err(Error::Refused(ALREADY_OUT));
                }
                let data = CommitData { proofs };
                this.stage_removal(provider, mls, leaves, data.tls_serialize_detached().map_err(Error::mls)?)
            })
            .await;
        let received = match received {
            Err(Error::Refused(ALREADY_OUT)) => return Ok(Vec::new()),
            other => other?,
        };
        self.note_emptied(group, &revoked)?;
        Ok(received)
    }

    /// Remembers the users who no longer have a leaf in `group` after this device removed their devices for being
    /// revoked: their other devices may ask to come back (spec/04 §4.8, check 2).
    fn note_emptied(&self, group: &[u8], users: &[[u8; 16]]) -> Result<(), Error> {
        let members = self.view(group)?.members;
        for user in users.iter().filter(|u| members.iter().all(|(_, c)| c.user_id != **u)) {
            self.db.execute("INSERT OR IGNORE INTO emptied_by_revocation VALUES (?, ?)", params![group, user])?;
        }
        Ok(())
    }

    /// Asks the directory for the revocations of every user in the group and removes the revoked devices
    /// that are still there (spec/01 §1.6).
    ///
    /// shortcut: a revoked device can still receive messages until this runs; spec/01 §1.6 asks the client to
    /// stop sending to the group meanwhile.
    pub async fn remove_revoked_devices(
        &mut self,
        directory: &Directory,
        connection: &mut Connection,
        group: &[u8],
    ) -> Result<Vec<Received>, Error> {
        self.sync(connection, group).await?;
        let view = self.view(group)?;
        let mut users: Vec<[u8; 16]> = view.members.iter().map(|(_, c)| c.user_id).collect();
        users.sort_unstable();
        users.dedup();
        let mut proofs = Vec::new();
        for user in users {
            let (_, revocations) = self.verified_contact(directory, user).await?;
            for revocation in revocations {
                let leaf = view.members.iter().find(|(i, c)| {
                    *i != view.own && (c.user_id, c.device_id) == (revocation.user_id, revocation.device_id)
                });
                proofs.extend(leaf.map(|(i, _)| (*i, RemovalProof::revocation(i.u32(), &revocation))));
            }
        }
        self.remove_with_proofs(connection, group, proofs).await
    }

    /// Reads the host's removals the device hasn't seen and takes the removed devices out of every group
    /// whose policy trusts the directory's key (spec/06 §6.8). Where the commit fails, it stays for the next run.
    pub async fn enforce_host_removals(
        &mut self,
        directory: &Directory,
        connection: &mut Connection,
    ) -> Result<(), Error> {
        let after: i64 = self
            .db
            .query_row("SELECT value FROM settings WHERE name = 'removals_cursor'", [], |r| r.get(0))
            .optional()?
            .unwrap_or(0);
        let removals = directory.removals(after as u64).await?;
        let Some(last) = removals.last().map(|r| r.n) else { return Ok(()) };
        for group in self.groups()? {
            if !self.group_row(&group)?.active {
                continue;
            }
            self.sync(connection, &group).await?;
            let view = self.view(&group)?;
            if view.host_removal_key.is_empty() {
                continue;
            }
            let mut proofs: Vec<(LeafNodeIndex, RemovalProof)> = Vec::new();
            for removal in removals.iter().filter(|r| r.removal.verify(&view.host_removal_key, &r.signature)) {
                let tbs = &removal.removal;
                for (i, c) in &view.members {
                    let covered = c.user_id == tbs.user_id
                        && (tbs.device_id == [0; 16] || c.device_id == tbs.device_id)
                        && c.issued_at <= tbs.removed_at;
                    if *i != view.own && covered && !proofs.iter().any(|(j, _)| j == i) {
                        proofs.push((*i, RemovalProof::host(i.u32(), tbs, removal.signature.clone())));
                    }
                }
            }
            self.remove_with_proofs(connection, &group, proofs).await?;
        }
        self.db.execute("INSERT OR REPLACE INTO settings VALUES ('removals_cursor', ?)", [last as i64])?;
        Ok(())
    }
}

/// The group's members and rules.
impl Device {
    /// The devices in the group.
    pub fn members(&self, group: &[u8]) -> Result<Vec<Member>, Error> {
        Ok(self
            .view(group)?
            .members
            .into_iter()
            .map(|(_, c)| Member { user_id: c.user_id, device_id: c.device_id })
            .collect())
    }

    pub fn rules(&self, group: &[u8]) -> Result<Rules, Error> {
        let mls = self.load(&self.provider(), group)?;
        let policy = policy_of(mls.extensions()).ok_or(Error::Refused("the group has no policy"))?;
        Ok(Rules {
            admins: user_ids(&policy.admins).to_vec(),
            add_members: policy.add_members,
            remove_members: policy.remove_members,
            change_settings: policy.change_settings,
        })
    }

    /// Changes the group's rules, in a commit of its own, if this device's user may (spec/04 §4.3 and §4.5): the
    /// `change_settings` actor, and an admin to change `admins`, one of whom has to be in the group. A self group's
    /// rules never change. Read them with [`Device::rules`], change what you need and send all of it back.
    pub async fn set_rules(
        &mut self,
        connection: &mut Connection,
        group: &[u8],
        rules: &Rules,
    ) -> Result<Vec<Received>, Error> {
        let mut admins = rules.admins.clone();
        admins.sort_unstable();
        admins.dedup();
        self.change(connection, group, |this, provider, mls, _| {
            let mut policy = policy_of(mls.extensions()).ok_or(Error::Refused("the group has no policy"))?;
            policy.admins = VLBytes::new(admins.concat());
            policy.add_members = rules.add_members;
            policy.remove_members = rules.remove_members;
            policy.change_settings = rules.change_settings;
            let extensions = mls
                .extensions()
                .iter()
                .map(|e| match e {
                    Extension::Unknown(mls::EXT_POLICY, _) => extension(mls::EXT_POLICY, &policy),
                    other => other.clone(),
                })
                .collect();
            let bundle = mls
                .commit_builder()
                .propose_group_context_extensions(Extensions::from_vec(extensions).map_err(Error::mls)?)
                .map_err(Error::mls)?
                .load_psks(provider.storage())
                .map_err(Error::mls)?
                .build(provider.rand(), provider.crypto(), &this.signer, |_| true)
                .map_err(Error::mls)?
                .stage_commit(provider)
                .map_err(Error::mls)?;
            Self::staged(&bundle, Vec::new(), Vec::new())
        })
        .await
    }
}

/// Leaving a group (spec/04 §4.9).
impl Device {
    /// Leaves the group. A device can't commit its own removal (RFC 9420, section 12.4), so this takes the user's
    /// other devices out in a commit of their own, sends the group a signed notice that this one is leaving, and
    /// forgets the group at once. The next member who sends a message or adds someone takes the leaf out first.
    ///
    /// If nobody else is in the group, the device just forgets it. It refuses if the user is the only admin among
    /// the members and the rules leave something to admins: make someone else an admin first ([`Device::set_rules`]).
    pub async fn leave_group(&mut self, connection: &mut Connection, group: &[u8]) -> Result<(), Error> {
        if self.self_group()?.is_some_and(|own| own == group) {
            return Err(Error::Refused("a device can't leave its self group"));
        }
        self.sync(connection, group).await?;
        let departing: Vec<Member> = self.pending_leaves(group)?;
        let others: Vec<[u8; 16]> = self
            .members(group)?
            .into_iter()
            .filter(|m| m.user_id != self.user_id && !departing.contains(m))
            .map(|m| m.user_id)
            .collect();
        let rules = self.rules(group)?;
        let admins_matter =
            [rules.add_members, rules.remove_members, rules.change_settings].contains(&PolicyActor::Admins);
        if !others.is_empty()
            && admins_matter
            && rules.admins.contains(&self.user_id)
            && !others.iter().any(|u| rules.admins.contains(u))
        {
            return Err(Error::Refused("make someone else an admin before leaving"));
        }
        let view = self.view(group)?;
        if view.members.iter().any(|(i, c)| *i != view.own && c.user_id == self.user_id) {
            self.remove(connection, group, self.user_id, None).await?;
        }
        if self.view(group)?.members.len() > 1 {
            let notice = self.leave_notice(group)?;
            self.publish(connection, group, &notice).await?;
        }
        self.atomically(|provider| {
            let mut mls = self.load(provider, group)?;
            self.leave(provider, &mut mls)
        })
    }

    /// This device's signed word that it leaves (spec/04 §4.9).
    fn leave_notice(&self, group: &[u8]) -> Result<Vec<u8>, Error> {
        let mls = self.load(&self.provider(), group)?;
        let own = mls.own_leaf_index();
        let leaf = mls.members().find(|m| m.index == own).ok_or(Error::Refused("this device isn't in the group"))?;
        let signature = self.signer.sign(&mls::leave_content(group, &leaf.encryption_key)).map_err(Error::mls)?;
        mls::LeaveNotice { version: 0, leaf_index: own.u32(), signature: VLBytes::new(signature) }
            .tls_serialize_detached()
            .map_err(Error::mls)
    }

    /// Keeps another device's notice, if its signature is that leaf's, so that any member can commit it later.
    fn note_leave(&self, group: &[u8], mls: &MlsGroup, message: &[u8]) -> Result<Applied, Failure> {
        let notice = mls::LeaveNotice::tls_deserialize_exact(message).map_err(|_| Failure::Skip)?;
        let leaf = mls
            .members()
            .find(|m| m.index.u32() == notice.leaf_index && m.index != mls.own_leaf_index())
            .ok_or(Failure::Skip)?;
        let credential = device_credential(&leaf.credential).ok_or(Failure::Skip)?;
        let proof = RemovalProof::leave(notice.leaf_index, notice.signature.as_slice().to_vec());
        if !proof.verify_leave(group, &leaf.signature_key, &leaf.encryption_key) {
            return Err(Failure::Skip);
        }
        let new = self.db.execute(
            "INSERT OR IGNORE INTO leave_notices VALUES (?, ?, ?)",
            params![group, leaf.encryption_key, notice.signature.as_slice()],
        )?;
        Ok(if new == 0 {
            Applied::Skipped
        } else {
            Applied::Message(Received {
                sender: credential.user_id,
                device_id: credential.device_id,
                content: Vec::new(),
                event: Event::Left,
            })
        })
    }

    /// The leaves whose devices asked to go, with their signed words. A notice for a leaf that is gone, or that
    /// came back with new keys, matches none.
    fn departing(&self, group: &[u8]) -> Result<Vec<(RemovalProof, Member)>, Error> {
        let mls = self.load(&self.provider(), group)?;
        let mut departing = Vec::new();
        for leaf in mls.members() {
            let signature: Option<Vec<u8>> = self
                .db
                .query_row(
                    "SELECT signature FROM leave_notices WHERE group_id = ? AND encryption_key = ?",
                    params![group, leaf.encryption_key],
                    |r| r.get(0),
                )
                .optional()?;
            let (Some(signature), Some(c)) = (signature, device_credential(&leaf.credential)) else { continue };
            departing.push((
                RemovalProof::leave(leaf.index.u32(), signature),
                Member { user_id: c.user_id, device_id: c.device_id },
            ));
        }
        Ok(departing)
    }

    /// The devices that asked to leave and that no commit has taken out yet.
    pub fn pending_leaves(&self, group: &[u8]) -> Result<Vec<Member>, Error> {
        Ok(self.departing(group)?.into_iter().map(|(_, member)| member).collect())
    }

    /// Takes out the devices that asked to leave, whatever the group's rules say: whoever leaves, leaves. It does
    /// nothing if there are none. An app doesn't have to call it: [`Device::send`], [`Device::send_ephemeral`] and
    /// adding members do it first.
    pub async fn commit_leaves(&mut self, connection: &mut Connection, group: &[u8]) -> Result<Vec<Received>, Error> {
        let mut received = self.sync(connection, group).await?.0;
        let departing = self.departing(group)?;
        let proofs = departing.into_iter().map(|(proof, _)| (LeafNodeIndex::new(proof.leaf_index), proof)).collect();
        received.extend(self.remove_with_proofs(connection, group, proofs).await?);
        Ok(received)
    }

    /// Nothing is said to, and nobody is added to, a group that still holds someone who left (spec/04 §4.9).
    async fn flush_leaves(&mut self, connection: &mut Connection, group: &[u8]) -> Result<Vec<Received>, Error> {
        let mut received = Vec::new();
        for _ in 0..3 {
            if self.departing(group)?.is_empty() {
                break;
            }
            match self.commit_leaves(connection, group).await {
                Ok(more) => received.extend(more),
                // Another member's commit got there first: the next round reads it and looks again.
                Err(Error::Refused(_)) => {}
                Err(e) => return Err(e),
            }
        }
        match self.departing(group)?.is_empty() {
            true => Ok(received),
            false => Err(Error::Refused("couldn't take out who left the group: try again")),
        }
    }
}

/// A user's own devices (spec/01 §1.4, §1.5 and §1.7).
impl Device {
    /// A new device of `user_id`, with no credential yet: makes its signature key and returns what it shows
    /// as a QR code for one of the user's other devices to scan (spec/01 §1.4). Asking again returns the same
    /// request, so a restart in the middle doesn't lose it.
    pub fn request_approval(path: &Path, key: &[u8; 32], user_id: [u8; 16]) -> Result<DeviceApprovalRequest, Error> {
        let db = store::open(path, key)?;
        if db.query_row("SELECT count(*) FROM device", [], |r| r.get::<_, i64>(0))? != 0 {
            return Err(Error::Refused("this database already has a device"));
        }
        let waiting: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = db
            .query_row("SELECT user_id, device_id, signature_public_key FROM enrollment", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let (device_id, public) = match waiting {
            Some((user, device, public)) if user == user_id => (array(device)?, public),
            Some(_) => return Err(Error::Refused("this database is waiting to be approved by another user")),
            None => {
                let crypto = CryptoProvider::new().map_err(Error::mls)?;
                let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(Error::mls)?;
                let device_id: [u8; 16] = rand::random();
                let tx = db.unchecked_transaction()?;
                signer.store(Provider::new(&crypto, &db).storage()).map_err(Error::mls)?;
                tx.execute("INSERT INTO enrollment VALUES (1, ?, ?, ?)", params![user_id, device_id, signer.public()])?;
                tx.commit()?;
                (device_id, signer.public().to_vec())
            }
        };
        Ok(DeviceApprovalRequest { version: 0, user_id, device_id, device_signature_key: VLBytes::new(public) })
    }

    /// Approves the device that showed `request`: signs its credential with the user's identity key and gives it
    /// to the directory (spec/01 §1.4 step 3). The user confirmed on this device that it's theirs.
    pub async fn approve_device(
        &self,
        directory: &Directory,
        identity: &SigningKey,
        request: &DeviceApprovalRequest,
    ) -> Result<(), Error> {
        if request.version != 0 || request.user_id != self.user_id {
            return Err(Error::Refused("that device is of another user"));
        }
        let pinned: Vec<u8> =
            self.db.query_row("SELECT identity_key FROM pins WHERE user_id = ?", [self.user_id], |r| r.get(0))?;
        if pinned != identity.verifying_key().to_bytes() {
            return Err(Error::Refused("that isn't this user's identity key"));
        }
        let key = request.device_signature_key.as_slice();
        let credential = mls::DeviceCredential::issue(identity, request.user_id, request.device_id, key, now());
        let bytes = credential.tls_serialize_detached().map_err(Error::mls)?;
        directory.register_device(&(bytes, key.to_vec()), None).await
    }

    /// The device that showed a request gets its credential from the directory and becomes a device (spec/01
    /// §1.4 step 4). It pins no identity key yet: that comes from the self group's Welcome.
    pub async fn finish_enrollment(path: &Path, key: &[u8; 32], directory: &Directory) -> Result<Self, Error> {
        let db = store::open(path, key)?;
        let (user_id, device_id, public): (Vec<u8>, Vec<u8>, Vec<u8>) = db
            .query_row("SELECT user_id, device_id, signature_public_key FROM enrollment", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?
            .ok_or(Error::Refused("this database hasn't asked to be approved"))?;
        let (user_id, device_id) = (array::<16>(user_id)?, array::<16>(device_id)?);
        let listed = directory
            .contact(user_id)
            .await?
            .devices
            .into_iter()
            .find(|d| d.credential.device_id == device_id)
            .ok_or(Error::Refused("this device hasn't been approved yet"))?;
        if listed.credential.user_id != user_id || listed.signature_key != public || !listed.credential.verify(&public)
        {
            return Err(Error::Refused("the credential doesn't match this device"));
        }
        let credential = listed.credential.tls_serialize_detached().map_err(Error::mls)?;
        let tx = db.unchecked_transaction()?;
        tx.execute("INSERT INTO device VALUES (1, ?, ?, ?)", params![user_id, public, credential])?;
        tx.execute("DELETE FROM enrollment", [])?;
        tx.commit()?;
        drop(db);
        Self::open(path, key)
    }

    /// Puts the user's devices that are in the self group and missing from a group back into it: a new device,
    /// or one that was off when its Welcome expired (spec/01 §1.7). Returns the groups where it couldn't yet,
    /// for want of a KeyPackage or because another commit won; try again later.
    pub async fn add_own_devices(
        &mut self,
        directory: &Directory,
        connection: &mut Connection,
    ) -> Result<Vec<GroupId>, Error> {
        let own = self.self_group()?.ok_or(Error::Refused("this device has no self group"))?;
        self.sync(connection, &own).await?;
        let wanted: Vec<[u8; 16]> = self.view(&own)?.members.iter().map(|(_, c)| c.device_id).collect();
        let (mut pending, user) = (Vec::new(), self.user_id);
        for group in self.groups()? {
            if group == own || !self.group_row(&group)?.active {
                continue;
            }
            match self.add_missing(directory, connection, &group, user, Some(&wanted)).await {
                Ok(_) | Err(Error::Removed) => {}
                Err(Error::Refused(_)) => pending.push(group),
                Err(e) => return Err(e),
            }
        }
        Ok(pending)
    }

    /// This device can't read `group` (it got [`Error::KeyOutdated`]): asks the user's other devices, through
    /// the self group, to put it back (spec/04 §4.6). Its KeyPackages in the directory have to be fresh.
    pub async fn ask_to_be_added_again(&mut self, connection: &mut Connection, group: &[u8]) -> Result<(), Error> {
        let own = self.self_group()?.ok_or(Error::Refused("this device has no self group"))?;
        let message = ReAdd { group_id: VLBytes::new(group.to_vec()), device_id: self.device_id() };
        self.send(connection, &own, &message.message()).await.map(drop)
    }

    /// Reads the self group and does what the user's other devices ask of this one. Putting a device that
    /// lost a group back in it is done here; what needs the user's say-so, an identity key to hand out, is
    /// returned for the application to ask about (spec/01 §1.5).
    ///
    /// shortcut: a request this device can't do right now (no KeyPackage, a commit that lost) is read once and
    /// dropped; the device that asked asks again when it still can't read. Two devices answering the same
    /// request make two commits, and the second Welcome replaces the first.
    pub async fn answer_other_devices(
        &mut self,
        directory: &Directory,
        connection: &mut Connection,
    ) -> Result<Answered, Error> {
        let own = self.self_group()?.ok_or(Error::Refused("this device has no self group"))?;
        let mut answered = Answered::default();
        self.receive(connection, &own).await?;
        // What was answered before one that fails stays answered: the application is told of it all the same.
        answered.stopped = self.answer_inbox(directory, connection, &own, &mut answered).await.err();
        Ok(answered)
    }

    /// The inbox of the self group, one message at a time, each out of the inbox before it is answered: one that
    /// fails isn't tried again forever, and the ones after it wait for the next call.
    async fn answer_inbox(
        &mut self,
        directory: &Directory,
        connection: &mut Connection,
        own: &[u8],
        answered: &mut Answered,
    ) -> Result<(), Error> {
        while let Some((from, content)) = self.next_self_message()? {
            let Some(message) = SelfMessage::tls_deserialize_exact(&content).ok() else { continue };
            match message.kind {
                SELF_READD => {
                    let Ok(readd) = ReAdd::tls_deserialize_exact(message.body.as_slice()) else { continue };
                    // A device asks for itself: any device of the self group, a shared terminal too, can write
                    // anything, and a device put back in a group loses the state it had there.
                    if readd.device_id != from {
                        continue;
                    }
                    match self.re_add(directory, connection, readd.group_id.as_slice(), readd.device_id, own).await {
                        Ok(()) => answered.readded.push(readd.group_id.as_slice().to_vec()),
                        // This device can't read that group either: the one that asks asks again, or another answers.
                        Err(Error::Refused(_) | Error::Removed | Error::KeyOutdated) => {}
                        Err(e) => return Err(e),
                    }
                }
                SELF_IDENTITY_REQUEST => {
                    let Ok(request) = IdentityRequest::tls_deserialize_exact(message.body.as_slice()) else { continue };
                    // A device asks for itself: the group says who sent this, `device_id` is only what the sender
                    // says, and every device of the self group, a shared terminal too, can write anything.
                    if request.device_id != self.device_id() && request.device_id == from {
                        answered.identity_requests.push(request);
                    }
                }
                SELF_IDENTITY_DECLINED => {
                    let Ok(declined) = IdentityDeclined::tls_deserialize_exact(message.body.as_slice()) else {
                        continue;
                    };
                    if let Some(request) = self.take_identity_decline(&declined)? {
                        // A request read in this same pass, before the no.
                        answered
                            .identity_requests
                            .retain(|r| !(r.device_id == request.device_id && r.public_key == request.public_key));
                        answered.identity_declined.push(request);
                    }
                }
                SELF_IDENTITY_KEY => {
                    let Ok(sealed) = IdentityKeyFor::tls_deserialize_exact(message.body.as_slice()) else { continue };
                    answered.identity_key_received |=
                        sealed.device_id == self.device_id() && self.take_identity_key(own, &sealed)?;
                }
                SELF_BOX_REQUEST => {
                    let Ok(request) = BoxKeyRequest::tls_deserialize_exact(message.body.as_slice()) else { continue };
                    answered.box_keys_sent += usize::from(self.answer_box_request(connection, own, &request).await?);
                }
                SELF_BOX_KEY => {
                    let Ok(sealed) = BoxKeyFor::tls_deserialize_exact(message.body.as_slice()) else { continue };
                    if sealed.device_id == self.device_id() {
                        answered.box_key_received |= self.take_box_key(connection, own, &sealed).await?;
                    }
                }
                SELF_BOX_WRITER_REQUEST => {
                    let Ok(request) = BoxWriterRequest::tls_deserialize_exact(message.body.as_slice()) else {
                        continue;
                    };
                    answered.box_writers_added +=
                        usize::from(self.answer_box_writer(connection, own, from, &request).await?);
                }
                SELF_BOX_WRITER => {
                    let Ok(answer) = BoxWriteFor::tls_deserialize_exact(message.body.as_slice()) else { continue };
                    if answer.device_id == self.device_id() {
                        answered.box_writer_received |= self.take_box_writer(&answer)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The oldest thing the self group said that this device hasn't looked at, and forgets it.
    fn next_self_message(&self) -> Result<Option<SelfMail>, Error> {
        let found: Option<(i64, Vec<u8>, Vec<u8>)> = self
            .db
            .query_row("SELECT id, device_id, content FROM self_inbox ORDER BY id LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let Some((id, from, content)) = found else { return Ok(None) };
        self.db.execute("DELETE FROM self_inbox WHERE id = ?", [id])?;
        Ok(Some((array(from)?, content)))
    }

    /// This device wants the user's identity key, because the user said it's a personal device and not a shared
    /// terminal (spec/01 §1.5). It sends a fresh public key through the self group; a trusted device's
    /// application asks its user and answers with [`Device::send_identity_key`].
    pub async fn request_identity_key(&mut self, connection: &mut Connection) -> Result<(), Error> {
        let own = self.self_group()?.ok_or(Error::Refused("this device has no self group"))?;
        // The others read it in the epoch the group is in now.
        self.sync(connection, &own).await?;
        self.db.execute("DELETE FROM settings WHERE name = 'identity_declined'", [])?;
        let pair = self
            .crypto
            .derive_hpke_keypair(CIPHERSUITE.hpke_config(), &rand::random::<[u8; 32]>())
            .map_err(Error::mls)?;
        self.db.execute("INSERT INTO identity_requests VALUES (?, ?)", params![pair.public, &*pair.private])?;
        // Old requests that never got an answer don't pile up.
        self.db.execute(
            "DELETE FROM identity_requests WHERE rowid NOT IN (SELECT rowid FROM identity_requests ORDER BY rowid DESC LIMIT 3)",
            [],
        )?;
        let request = IdentityRequest { device_id: self.device_id(), public_key: VLBytes::new(pair.public) };
        self.send(connection, &own, &SelfMessage::encode(SELF_IDENTITY_REQUEST, &request)).await.map(drop)
    }

    /// Whether a trusted device of the user said no to this device's last request for the identity key, and this
    /// device hasn't asked since and doesn't hold the key. [`Answered::identity_declined`] tells it once; this stays
    /// true until the device asks again, so that an application that wasn't listening when the no came finds out.
    pub fn identity_declined(&self) -> Result<bool, Error> {
        let flag: Option<i64> = self
            .db
            .query_row("SELECT value FROM settings WHERE name = 'identity_declined'", [], |r| r.get(0))
            .optional()?;
        Ok(flag.is_some() && self.identity_key()?.is_none())
    }

    /// The user said no to the device that made `request`: tells it, and the user's other trusted devices, through
    /// the self group. Only a device that holds the identity key can (spec/01 §1.5).
    pub async fn decline_identity_key(
        &mut self,
        connection: &mut Connection,
        request: &IdentityRequest,
    ) -> Result<(), Error> {
        use ed25519_dalek::Signer as _;
        let own = self.self_group()?.ok_or(Error::Refused("this device has no self group"))?;
        let identity = self.identity_key()?.ok_or(Error::Refused("this device doesn't hold the identity key"))?;
        let text = self.box_key_text(IDENTITY_DECLINED_LABEL, &request.device_id, &[request.public_key.as_slice()]);
        let body = IdentityDeclined {
            device_id: request.device_id,
            public_key: request.public_key.clone(),
            signature: VLBytes::new(identity.sign(&text).to_bytes().to_vec()),
        };
        self.send(connection, &own, &SelfMessage::encode(SELF_IDENTITY_DECLINED, &body)).await.map(drop)
    }

    /// Checks a no that came through the self group. A no for another device's request is returned as it is. A no
    /// for this device's own is returned only if this device still holds the key it names, and then it forgets
    /// every key it asked with: it is not asking any more, and the same no, played again, finds nothing.
    fn take_identity_decline(&self, declined: &IdentityDeclined) -> Result<Option<IdentityRequest>, Error> {
        use ed25519_dalek::Verifier as _;
        let text = self.box_key_text(IDENTITY_DECLINED_LABEL, &declined.device_id, &[declined.public_key.as_slice()]);
        let signed = ed25519_dalek::Signature::from_slice(declined.signature.as_slice())
            .is_ok_and(|s| self.pinned_identity().is_ok_and(|key| key.verify(&text, &s).is_ok()));
        if !signed {
            return Ok(None);
        }
        if declined.device_id == self.device_id() {
            let held: i64 = self.db.query_row(
                "SELECT COUNT(*) FROM identity_requests WHERE public_key = ?",
                [declined.public_key.as_slice()],
                |r| r.get(0),
            )?;
            if held == 0 {
                return Ok(None);
            }
            self.db.execute("DELETE FROM identity_requests", [])?;
            // Kept until it asks again, for an application that wasn't listening when the no came.
            self.db.execute("INSERT OR REPLACE INTO settings VALUES ('identity_declined', 1)", [])?;
        }
        Ok(Some(IdentityRequest { device_id: declined.device_id, public_key: declined.public_key.clone() }))
    }

    /// Gives the identity key to the device that made `request`, sealed to the key in it, so that no other
    /// device of the self group can read it. The application checks with the user first that the device is a
    /// personal one.
    pub async fn send_identity_key(
        &mut self,
        connection: &mut Connection,
        request: &IdentityRequest,
    ) -> Result<(), Error> {
        let own = self.self_group()?.ok_or(Error::Refused("this device has no self group"))?;
        let identity = self.identity_key()?.ok_or(Error::Refused("this device doesn't hold the identity key"))?;
        if request.device_id == self.device_id()
            || !self.view(&own)?.members.iter().any(|(_, c)| c.device_id == request.device_id)
        {
            return Err(Error::Refused("that isn't another device of this user"));
        }
        let info = [b"Sigilo v0 identity key".as_slice(), &self.user_id, &request.device_id].concat();
        let sealed = self
            .crypto
            .hpke_seal(CIPHERSUITE.hpke_config(), request.public_key.as_slice(), &info, &own, &identity.to_bytes())
            .map_err(Error::mls)?;
        let body = IdentityKeyFor {
            device_id: request.device_id,
            kem_output: sealed.kem_output,
            ciphertext: sealed.ciphertext,
        };
        self.send(connection, &own, &SelfMessage::encode(SELF_IDENTITY_KEY, &body)).await.map(drop)
    }

    /// Opens an identity key sent to this device. A key that isn't the one pinned for this user is dropped.
    fn take_identity_key(&self, own: &[u8], sealed: &IdentityKeyFor) -> Result<bool, Error> {
        let info = [b"Sigilo v0 identity key".as_slice(), &self.user_id, &sealed.device_id].concat();
        let ciphertext =
            HpkeCiphertext { kem_output: sealed.kem_output.clone(), ciphertext: sealed.ciphertext.clone() };
        let mut statement = self.db.prepare("SELECT secret FROM identity_requests ORDER BY rowid DESC")?;
        let secrets: Vec<Vec<u8>> = statement.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        for secret in secrets {
            let Ok(plain) = self.crypto.hpke_open(CIPHERSUITE.hpke_config(), &ciphertext, &secret, &info, own) else {
                continue;
            };
            let Ok(seed) = <[u8; 32]>::try_from(plain) else { return Ok(false) };
            let identity = SigningKey::from_bytes(&seed);
            if self.keep_identity_key(&identity).is_err() {
                return Ok(false);
            }
            self.db.execute("DELETE FROM identity_requests", [])?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Keeps the identity key on this device, so it can approve other devices. It has to be the one pinned for
    /// this user. A shared terminal never keeps it.
    pub fn keep_identity_key(&self, identity: &SigningKey) -> Result<(), Error> {
        let pinned: Vec<u8> =
            self.db.query_row("SELECT identity_key FROM pins WHERE user_id = ?", [self.user_id], |r| r.get(0))?;
        if pinned != identity.verifying_key().to_bytes() {
            return Err(Error::Refused("that isn't this user's identity key"));
        }
        self.db.execute("INSERT OR REPLACE INTO identity_key VALUES (1, ?)", [identity.to_bytes().as_slice()])?;
        Ok(())
    }

    /// The identity key, if this device holds it.
    pub fn identity_key(&self) -> Result<Option<SigningKey>, Error> {
        let seed: Option<Vec<u8>> = self.db.query_row("SELECT key FROM identity_key", [], |r| r.get(0)).optional()?;
        seed.map(|seed| Ok(SigningKey::from_bytes(&array(seed)?))).transpose()
    }

    /// Wipes the identity key from this device, as a terminal does once its credential is signed.
    pub fn forget_identity_key(&self) -> Result<(), Error> {
        self.db.execute("DELETE FROM identity_key", [])?;
        Ok(())
    }

    async fn re_add(
        &mut self,
        directory: &Directory,
        connection: &mut Connection,
        group: &[u8],
        device_id: [u8; 16],
        own: &[u8],
    ) -> Result<(), Error> {
        if group == own || device_id == self.device_id() {
            return Err(Error::Refused("that isn't a group to put a device back in"));
        }
        self.sync(connection, group).await?;
        // The device has to be one of the user's, in the self group and not revoked.
        let (listed, _) = self.verified_contact(directory, self.user_id).await?;
        if !self.view(own)?.members.iter().any(|(_, c)| c.device_id == device_id)
            || !listed.iter().any(|c| c.device_id == device_id)
        {
            return Err(Error::Refused("that isn't a device of this user"));
        }
        // shortcut: claiming spends a one-time KeyPackage of each of the user's devices.
        let package = directory
            .claim(self.user_id)
            .await?
            .into_iter()
            .find(|kp| self.device_of(kp) == Some(device_id))
            .ok_or(Error::Refused("no usable KeyPackage for that device"))?;
        self.add_many(connection, group, &[package]).await.map(drop)
    }
}

/// The wallet of anonymous tokens (spec/07).
impl Device {
    /// How long a token stays in the wallet before this device spends it. The default is an hour.
    pub fn set_token_min_age(&mut self, seconds: u64) {
        self.token_min_age = seconds;
    }

    /// How long this device waits before it knocks again on a group it was left out of. The default is five days.
    pub fn set_knock_every(&mut self, seconds: u64) {
        self.knock_every = seconds;
    }

    /// How long this device waits before it looks at the GroupInfo slot after somebody else's external commit, and
    /// puts one there if it is still old. The default is ten seconds, and up to as many more.
    pub fn set_group_info_wait(&mut self, seconds: u64) {
        self.group_info_wait = seconds;
    }

    /// How many members, about, look at the GroupInfo slot after somebody else's external commit: each decides by
    /// chance, `count` out of the group's members, and all of them in a group of `count` or fewer. The default is five;
    /// 0 is a device that never looks.
    pub fn set_group_info_backups(&mut self, count: u32) {
        self.group_info_backups = count;
    }

    /// How many tokens are in the wallet, old enough or not.
    pub fn tokens(&self) -> Result<usize, Error> {
        Ok(self.db.query_row("SELECT count(*) FROM tokens", [], |r| r.get::<_, i64>(0))? as usize)
    }

    /// Gets `count` tokens from the issuer, in requests of at most 32, with the newest key it signs with now.
    /// The tokens wait in the wallet until they're old enough to spend (spec/07 §7.5).
    pub async fn fetch_tokens(&mut self, issuer: &Issuer, count: usize) -> Result<(), Error> {
        let at = now();
        let key = issuer
            .keys()
            .await?
            .into_iter()
            .filter(|k| k.not_before <= at && at <= k.not_after)
            .max_by_key(|k| k.not_before)
            .ok_or(Error::Refused("the issuer has no key it signs with now"))?;
        let mut left = count;
        while left > 0 {
            let batch = left.min(32);
            let made = (0..batch)
                .map(|_| key.key.request(issuer.challenge_digest()).map_err(|e| Error::transport(e.0)))
                .collect::<Result<Vec<_>, _>>()?;
            let (requests, pending): (Vec<_>, Vec<_>) = made.into_iter().unzip();
            let responses = issuer.issue(&requests).await?;
            let tx = self.db.unchecked_transaction()?;
            for (pending, response) in pending.into_iter().zip(responses) {
                let token = pending.finalize(&key.key, &response).map_err(|e| Error::transport(e.0))?;
                tx.execute("INSERT INTO tokens VALUES (?, ?)", params![token.to_bytes(), at as i64])?;
            }
            tx.commit()?;
            left -= batch;
        }
        Ok(())
    }

    /// The oldest token that has waited long enough, if there is one.
    fn next_token(&self) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .db
            .query_row(
                "SELECT token FROM tokens WHERE fetched_at <= ? ORDER BY fetched_at, rowid LIMIT 1",
                [now().saturating_sub(self.token_min_age) as i64],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// What came of a request that carried `token` (or none): a token that worked, or that the delivery service
    /// refused, is gone from the wallet. An answer of "bad token" to a request with none means it wanted one.
    fn settle(&self, token: Option<Vec<u8>>, result: Result<Vec<u8>, Error>) -> Result<Vec<u8>, Error> {
        match (&token, &result) {
            (Some(token), Ok(_) | Err(Error::Server(Status::BadToken))) => {
                self.db.execute("DELETE FROM tokens WHERE token = ?", [token])?;
            }
            (None, Err(Error::Server(Status::BadToken))) => return Err(Error::NoToken),
            _ => {}
        }
        result
    }
}
