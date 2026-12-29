//! spec/01 §1.3 and spec/04: Sigilo's credential and MLS extensions.

use crate::crypto::{sign_content, sign_with_label, verify_with_label};
use ed25519_dalek::SigningKey;
use tls_codec::{Serialize, TlsDeserialize, TlsDeserializeBytes, TlsSerialize, TlsSize, VLBytes};

pub const CREDENTIAL_DEVICE: u16 = 0xF5A0;
pub const EXT_MAILBOX: u16 = 0xF5A1;
pub const EXT_QUEUE: u16 = 0xF5A2;
pub const EXT_POLICY: u16 = 0xF5A3;
pub const EXT_ROTATION: u16 = 0xF5A4;
pub const EXT_PROFILE: u16 = 0xF5A5;
pub const EXT_LAST_SEEN: u16 = 0xF5A6;

pub const DEFAULT_MAX_LEAVES: u16 = 500;

/// Length of an X-Wing public key: ML-KEM-768 (1184) + X25519 (32).
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;

/// libcrux-kem 0.0.9 panics (RUSTSEC-2026-0330/0331) when it encapsulates to a shorter X-Wing key, so a
/// KeyPackage whose keys have the wrong length is refused before anyone encrypts to it (spec/06 §6.5).
pub fn xwing_keys_ok(init_key: &impl Serialize, encryption_key: &impl Serialize) -> bool {
    // OpenMLS keeps the key bytes private, but both keys serialize as a length-prefixed byte string.
    let right = |key: &dyn Fn() -> Result<Vec<u8>, tls_codec::Error>| {
        key()
            .ok()
            .and_then(|b| <VLBytes as tls_codec::Deserialize>::tls_deserialize_exact(b).ok())
            .is_some_and(|b| b.as_slice().len() == XWING_PUBLIC_KEY_LEN)
    };
    right(&|| init_key.tls_serialize_detached()) && right(&|| encryption_key.tls_serialize_detached())
}

#[derive(Debug, Clone, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct DeviceCredential {
    pub user_id: [u8; 16],
    pub device_id: [u8; 16],
    pub identity_key: VLBytes,
    pub issued_at: u64,
    pub signature: VLBytes,
}

#[derive(TlsSize, TlsSerialize)]
struct DeviceCredentialTbs {
    user_id: [u8; 16],
    device_id: [u8; 16],
    identity_key: VLBytes,
    device_signature_key: VLBytes,
    issued_at: u64,
}

impl DeviceCredential {
    fn tbs(&self, device_signature_key: &[u8]) -> Vec<u8> {
        DeviceCredentialTbs {
            user_id: self.user_id,
            device_id: self.device_id,
            identity_key: self.identity_key.clone(),
            device_signature_key: VLBytes::new(device_signature_key.to_vec()),
            issued_at: self.issued_at,
        }
        .tls_serialize_detached()
        .expect("in-memory serialization")
    }

    pub fn issue(
        identity: &SigningKey,
        user_id: [u8; 16],
        device_id: [u8; 16],
        device_signature_key: &[u8],
        issued_at: u64,
    ) -> Self {
        let mut credential = Self {
            user_id,
            device_id,
            identity_key: VLBytes::new(identity.verifying_key().to_bytes().to_vec()),
            issued_at,
            signature: VLBytes::new(Vec::new()),
        };
        let tbs = credential.tbs(device_signature_key);
        credential.signature = VLBytes::new(sign_with_label(identity, "device credential", &tbs));
        credential
    }

    /// Check 2 of spec/01 §1.3: it depends only on the bytes.
    #[must_use]
    pub fn verify(&self, device_signature_key: &[u8]) -> bool {
        let tbs = self.tbs(device_signature_key);
        verify_with_label(self.identity_key.as_slice(), "device credential", &tbs, self.signature.as_slice())
    }
}

/// What a new device shows as a QR code, for another device of the same user to approve it (spec/01 §1.4).
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct DeviceApprovalRequest {
    pub version: u8,
    pub user_id: [u8; 16],
    pub device_id: [u8; 16],
    pub device_signature_key: VLBytes,
}

impl DeviceApprovalRequest {
    /// The bytes of the QR code.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.tls_serialize_detached().expect("in-memory serialization")
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        use tls_codec::Deserialize;
        Self::tls_deserialize_exact(bytes).ok()
    }
}

/// An application message of the self group (spec/01 §1.5): what it is, and its body.
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct SelfMessage {
    pub kind: u8,
    pub body: VLBytes,
}

/// [`SelfMessage::kind`] of a [`ReAdd`].
pub const SELF_READD: u8 = 1;

/// `device_id` can't read the group any more, because the queue's key changed while it was away: another
/// device of the user, one that is up to date in the group, puts it back with a new leaf (spec/04 §4.6).
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct ReAdd {
    pub group_id: VLBytes,
    pub device_id: [u8; 16],
}

/// [`SelfMessage::kind`] of an [`IdentityRequest`].
pub const SELF_IDENTITY_REQUEST: u8 = 2;

/// [`SelfMessage::kind`] of an [`IdentityKeyFor`].
pub const SELF_IDENTITY_KEY: u8 = 3;

/// A device asks the user's trusted devices for the identity key, and says which public key to seal it to: a
/// fresh one that only this device holds the private half of, so that a shared terminal in the same self
/// group, which reads every message of it, can't open the answer (spec/01 §1.5).
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct IdentityRequest {
    pub device_id: [u8; 16],
    pub public_key: VLBytes,
}

/// The answer: the identity key, sealed with HPKE to the `public_key` of an [`IdentityRequest`] of `device_id`.
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct IdentityKeyFor {
    pub device_id: [u8; 16],
    pub kem_output: VLBytes,
    pub ciphertext: VLBytes,
}

/// [`SelfMessage::kind`] of an [`IdentityDeclined`].
pub const SELF_IDENTITY_DECLINED: u8 = 8;

/// A trusted device tells the one that asked for the identity key that the user said no (spec/01 §1.5), and the
/// other trusted devices that there is nothing left to ask. Signed with the identity key, so that a shared
/// terminal, which reads the self group, can't silence a request, and naming the `public_key` of the request it
/// declines, so that an old no can't be played against a new ask.
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct IdentityDeclined {
    pub device_id: [u8; 16],
    pub public_key: VLBytes,
    pub signature: VLBytes,
}

/// [`SelfMessage::kind`] of a [`BoxKeyRequest`].
pub const SELF_BOX_REQUEST: u8 = 4;

/// [`SelfMessage::kind`] of a [`BoxKeyFor`].
pub const SELF_BOX_KEY: u8 = 5;

/// A personal device that can't write to the backup any more (the recovery key was changed) asks for the new
/// access, and says which public key to seal it to. Signed with the identity key, so that only a device that
/// holds it can ask: a shared terminal sees the self group and can't (spec/09 §9.6).
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxKeyRequest {
    pub device_id: [u8; 16],
    pub public_key: VLBytes,
    pub signature: VLBytes,
}

/// The answer: the box's `BoxReadAccess` (`box_id`, `hpke_seed`, `read_seed`), sealed with HPKE to the
/// `public_key` of a [`BoxKeyRequest`] of `device_id` and signed with the identity key, so that nobody else of the
/// self group can read it or put another box in its place.
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxKeyFor {
    pub device_id: [u8; 16],
    pub kem_output: VLBytes,
    pub ciphertext: VLBytes,
    pub signature: VLBytes,
}

/// [`SelfMessage::kind`] of a [`BoxWriterRequest`].
pub const SELF_BOX_WRITER_REQUEST: u8 = 6;

/// [`SelfMessage::kind`] of a [`BoxWriteFor`].
pub const SELF_BOX_WRITER: u8 = 7;

/// A device that can't read the backup (a shared terminal) and can't write to it any more, because the recovery
/// key changed, asks a personal device to register a writer key it just made in the new box (spec/09 §9.6).
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxWriterRequest {
    pub device_id: [u8; 16],
    pub writer_key: VLBytes,
}

/// The answer: the new box's `BoxWriteAccess`, and the writer key of the request, registered there. Signed with
/// the identity key, so that nobody else of the self group can put another box in its place.
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxWriteFor {
    pub device_id: [u8; 16],
    pub box_id: [u8; 16],
    pub box_public_key: VLBytes,
    pub writer_key: VLBytes,
    pub signature: VLBytes,
}

impl SelfMessage {
    pub fn encode(kind: u8, body: &impl Serialize) -> Vec<u8> {
        let body = VLBytes::new(body.tls_serialize_detached().expect("in-memory serialization"));
        Self { kind, body }.tls_serialize_detached().expect("in-memory serialization")
    }
}

impl ReAdd {
    pub fn message(&self) -> Vec<u8> {
        SelfMessage::encode(SELF_READD, self)
    }
}

#[derive(Debug, Clone, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Queue {
    pub queue_id: [u8; 16],
    pub knock_key: [u8; 32],
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Mailbox {
    pub mailbox_id: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
#[repr(u8)]
pub enum PolicyActor {
    Everyone = 0,
    Admins = 1,
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Policy {
    pub policy_version: u16,
    /// Sorted user IDs, 16 bytes each.
    pub admins: VLBytes,
    pub add_members: PolicyActor,
    pub remove_members: PolicyActor,
    pub change_settings: PolicyActor,
    pub disappearing_seconds: u32,
    pub self_group: u8,
    pub only_users: VLBytes,
    pub host_removal_key: VLBytes,
    pub max_leaves: u16,
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Rotation {
    pub rotation_epoch: u64,
    pub rotation_secret: VLBytes,
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct LastSeen {
    pub at: u64,
}

/// spec/01 §1.6: what an identity key signs to revoke one of the user's devices.
#[derive(Debug, Clone, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct DeviceRevocationTbs {
    pub user_id: [u8; 16],
    pub device_id: [u8; 16],
    pub revoked_at: u64,
}

impl DeviceRevocationTbs {
    #[must_use]
    pub fn verify(&self, identity_key: &[u8], signature: &[u8]) -> bool {
        verify_with_label(identity_key, "device revocation", &tbs(self), signature)
    }
}

/// spec/01 §1.6: what the directory's host removal key signs. An all-zero `device_id` means every device.
#[derive(Debug, Clone, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct HostRemovalTbs {
    pub user_id: [u8; 16],
    pub device_id: [u8; 16],
    pub removed_at: u64,
}

impl HostRemovalTbs {
    pub fn sign(&self, host_removal_key: &SigningKey) -> Vec<u8> {
        sign_with_label(host_removal_key, "host removal", &tbs(self))
    }

    #[must_use]
    pub fn verify(&self, host_removal_key: &[u8], signature: &[u8]) -> bool {
        verify_with_label(host_removal_key, "host removal", &tbs(self), signature)
    }
}

fn tbs(value: &impl Serialize) -> Vec<u8> {
    value.tls_serialize_detached().expect("in-memory serialization")
}

/// A device revocation, signed by the user's identity key (spec/04 §4.8's `SignedDeviceRevocation`).
#[derive(Debug, Clone, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Revocation {
    pub user_id: [u8; 16],
    pub device_id: [u8; 16],
    pub revoked_at: u64,
    pub signature: VLBytes,
}

impl Revocation {
    pub fn sign(identity: &SigningKey, user_id: [u8; 16], device_id: [u8; 16], revoked_at: u64) -> Self {
        let signature = sign_with_label(
            identity,
            "device revocation",
            &tbs(&DeviceRevocationTbs { user_id, device_id, revoked_at }),
        );
        Self { user_id, device_id, revoked_at, signature: VLBytes::new(signature) }
    }
}

/// spec/04 §4.9: the content a device signs with its leaf's signature key to leave a group. It names the leaf by its
/// encryption key, so the same words don't take the device out again if it comes back with a new leaf.
#[must_use]
pub fn leave_content(group_id: &[u8], encryption_key: &[u8]) -> Vec<u8> {
    let tbs = tbs(&LeaveTbs {
        group_id: VLBytes::new(group_id.to_vec()),
        encryption_key: VLBytes::new(encryption_key.to_vec()),
    });
    sign_content("leave", &tbs)
}

#[derive(TlsSize, TlsSerialize)]
struct LeaveTbs {
    group_id: VLBytes,
    encryption_key: VLBytes,
}

/// spec/04 §4.9: what a device says to leave a group, in a `message` envelope in the place of an MLS message. It
/// starts with MLS's reserved protocol version, zero, so it can't be taken for one, and the delivery service can't
/// tell it from any other message.
#[derive(Debug, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct LeaveNotice {
    pub version: u16,
    pub leaf_index: u32,
    /// Over [`leave_content`].
    pub signature: VLBytes,
}

/// What a removal proof proves (spec/04 §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
#[repr(u8)]
pub enum RemovalProofType {
    Revocation = 1,
    HostRemoval = 2,
    /// The leaf itself asked to go (spec/04 §4.9).
    Leave = 3,
}

#[derive(Debug, Clone, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct RemovalProof {
    /// In the tree before the commit.
    pub leaf_index: u32,
    pub kind: RemovalProofType,
    pub at: u64,
    pub signature: VLBytes,
}

/// The `authenticated_data` of a commit that removes leaves with proofs.
#[derive(Debug, Default, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct CommitData {
    pub proofs: Vec<RemovalProof>,
}

impl RemovalProof {
    pub fn revocation(leaf_index: u32, revocation: &Revocation) -> Self {
        Self {
            leaf_index,
            kind: RemovalProofType::Revocation,
            at: revocation.revoked_at,
            signature: revocation.signature.clone(),
        }
    }

    /// A host removal the directory signed, as the proof for the leaf at `leaf_index`.
    pub fn host(leaf_index: u32, removal: &HostRemovalTbs, signature: Vec<u8>) -> Self {
        Self {
            leaf_index,
            kind: RemovalProofType::HostRemoval,
            at: removal.removed_at,
            signature: VLBytes::new(signature),
        }
    }

    /// The proof that the leaf at `leaf_index` asked to go: the signature of its own [`LeaveNotice`].
    pub fn leave(leaf_index: u32, signature: Vec<u8>) -> Self {
        Self { leaf_index, kind: RemovalProofType::Leave, at: 0, signature: VLBytes::new(signature) }
    }

    /// Whether a [`RemovalProofType::Leave`] holds: it takes the leaf's keys, which [`RemovalProof::verify`] doesn't get.
    #[must_use]
    pub fn verify_leave(&self, group_id: &[u8], signature_key: &[u8], encryption_key: &[u8]) -> bool {
        self.kind == RemovalProofType::Leave
            && verify_with_label(
                signature_key,
                "leave",
                &tbs(&LeaveTbs {
                    group_id: VLBytes::new(group_id.to_vec()),
                    encryption_key: VLBytes::new(encryption_key.to_vec()),
                }),
                self.signature.as_slice(),
            )
    }

    /// Whether this proves that `leaf` may go (spec/04 §4.5): it depends only on the proof and the group.
    /// A [`RemovalProofType::Leave`] is checked with [`RemovalProof::verify_leave`].
    #[must_use]
    pub fn verify(&self, leaf: &DeviceCredential, host_removal_key: &[u8]) -> bool {
        let (user_id, device_id) = (leaf.user_id, leaf.device_id);
        match self.kind {
            RemovalProofType::Leave => false,
            RemovalProofType::Revocation => verify_with_label(
                leaf.identity_key.as_slice(),
                "device revocation",
                &tbs(&DeviceRevocationTbs { user_id, device_id, revoked_at: self.at }),
                self.signature.as_slice(),
            ),
            // A removal of every device of the user has an all-zero device ID. It covers only
            // the devices issued before it, so a user who comes back isn't removed again.
            RemovalProofType::HostRemoval => {
                leaf.issued_at <= self.at
                    && [device_id, [0; 16]].into_iter().any(|device_id| {
                        let content = tbs(&HostRemovalTbs { user_id, device_id, removed_at: self.at });
                        verify_with_label(host_removal_key, "host removal", &content, self.signature.as_slice())
                    })
            }
        }
    }

    /// For tests and for the directory: a host removal signed by `key`.
    pub fn host_removal(
        key: &SigningKey,
        leaf_index: u32,
        user_id: [u8; 16],
        device_id: [u8; 16],
        removed_at: u64,
    ) -> Self {
        let content = tbs(&HostRemovalTbs { user_id, device_id, removed_at });
        Self {
            leaf_index,
            kind: RemovalProofType::HostRemoval,
            at: removed_at,
            signature: VLBytes::new(sign_with_label(key, "host removal", &content)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_messages_and_approval_requests_round_trip() {
        use tls_codec::Deserialize;
        let readd = ReAdd { group_id: VLBytes::new(vec![1, 2, 3]), device_id: [4; 16] };
        let message = SelfMessage::tls_deserialize_exact(readd.message()).unwrap();
        assert_eq!(message.kind, SELF_READD);
        assert_eq!(ReAdd::tls_deserialize_exact(message.body.as_slice()).unwrap(), readd);
        assert!(SelfMessage::tls_deserialize_exact([9u8]).is_err());
        let declined = IdentityDeclined {
            device_id: [5; 16],
            public_key: VLBytes::new(vec![6; 32]),
            signature: VLBytes::new(vec![7; 64]),
        };
        let message =
            SelfMessage::tls_deserialize_exact(SelfMessage::encode(SELF_IDENTITY_DECLINED, &declined)).unwrap();
        assert_eq!(message.kind, SELF_IDENTITY_DECLINED);
        assert_eq!(IdentityDeclined::tls_deserialize_exact(message.body.as_slice()).unwrap(), declined);
        let request = DeviceApprovalRequest {
            version: 0,
            user_id: [1; 16],
            device_id: [2; 16],
            device_signature_key: VLBytes::new(vec![3; 32]),
        };
        let bytes = request.tls_serialize_detached().unwrap();
        assert_eq!(DeviceApprovalRequest::tls_deserialize_exact(&bytes).unwrap(), request);
    }

    #[test]
    fn a_leave_holds_only_for_its_group_its_leaf_and_the_key_that_signed_it() {
        use ed25519_dalek::Signer;
        let device = SigningKey::from_bytes(&[5; 32]);
        let public = device.verifying_key().to_bytes();
        let signature = device.sign(&leave_content(b"group", b"leaf key")).to_bytes().to_vec();
        let proof = RemovalProof::leave(1, signature);
        assert!(proof.verify_leave(b"group", &public, b"leaf key"));
        // Another group, the leaf the device has after coming back, and somebody else's key.
        assert!(!proof.verify_leave(b"other", &public, b"leaf key"));
        assert!(!proof.verify_leave(b"group", &public, b"new leaf key"));
        let other = SigningKey::from_bytes(&[6; 32]).verifying_key().to_bytes();
        assert!(!proof.verify_leave(b"group", &other, b"leaf key"));
        // It isn't a revocation or a host removal.
        let leaf = DeviceCredential::issue(&device, [7; 16], [8; 16], b"signature key", 100);
        assert!(!proof.verify(&leaf, &public));
    }

    #[test]
    fn proofs_verify_only_for_their_leaf_and_key() {
        let (identity, host) = (SigningKey::from_bytes(&[1; 32]), SigningKey::from_bytes(&[2; 32]));
        let leaf = DeviceCredential::issue(&identity, [7; 16], [8; 16], b"signature key", 100);
        let host_key = host.verifying_key().to_bytes();

        let revocation = Revocation::sign(&identity, [7; 16], [8; 16], 200);
        let proof = RemovalProof::revocation(3, &revocation);
        assert!(proof.verify(&leaf, &host_key));
        let other_device = DeviceCredential::issue(&identity, [7; 16], [9; 16], b"signature key", 100);
        assert!(!proof.verify(&other_device, &host_key));
        let other_identity = DeviceCredential::issue(&host, [7; 16], [8; 16], b"signature key", 100);
        assert!(!proof.verify(&other_identity, &host_key));

        for device in [[8; 16], [0; 16]] {
            assert!(RemovalProof::host_removal(&host, 3, [7; 16], device, 200).verify(&leaf, &host_key));
        }
        assert!(!RemovalProof::host_removal(&host, 3, [7; 16], [9; 16], 200).verify(&leaf, &host_key));
        // issued after the removal: not covered
        assert!(!RemovalProof::host_removal(&host, 3, [7; 16], [0; 16], 99).verify(&leaf, &host_key));
        assert!(!RemovalProof::host_removal(&identity, 3, [7; 16], [0; 16], 200).verify(&leaf, &host_key));
        assert!(!RemovalProof::host_removal(&host, 3, [7; 16], [0; 16], 200).verify(&leaf, &[]));
    }

    #[test]
    fn only_full_length_xwing_keys_pass() {
        let key = |n: usize| VLBytes::new(vec![1; n]);
        assert!(xwing_keys_ok(&key(1216), &key(1216)));
        for wrong in [0, 1, 1183, 1215, 1217, 2000] {
            assert!(!xwing_keys_ok(&key(wrong), &key(1216)));
            assert!(!xwing_keys_ok(&key(1216), &key(wrong)));
        }
    }
}
