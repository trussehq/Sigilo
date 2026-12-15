//! spec/01 §1.3 and spec/04: Sigilo's credential and MLS extensions.

use crate::crypto::{sign_with_label, verify_with_label};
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
