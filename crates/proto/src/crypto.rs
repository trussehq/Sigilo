//! spec/02: Sigilo's KDF label and its signatures outside MLS.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use openmls_traits::{crypto::OpenMlsCrypto, types::HashType};
use tls_codec::{Serialize, TlsSerialize, TlsSize, VLBytes};

#[derive(TlsSize, TlsSerialize)]
struct KdfLabel {
    length: u16,
    label: VLBytes,
    context: VLBytes,
}

#[derive(TlsSize, TlsSerialize)]
struct SignContent {
    label: VLBytes,
    content: VLBytes,
}

fn prefixed(label: &str) -> VLBytes {
    VLBytes::new(format!("Sigilo v0 {label}").into_bytes())
}

/// spec/02 §2.2, with HKDF-SHA256 (the hash of the X-Wing suite).
pub fn expand_with_label(
    crypto: &impl OpenMlsCrypto,
    secret: &[u8],
    label: &str,
    context: &[u8],
    length: u16,
) -> Vec<u8> {
    let info = KdfLabel { length, label: prefixed(label), context: VLBytes::new(context.to_vec()) }
        .tls_serialize_detached()
        .expect("in-memory serialization");
    crypto
        .hkdf_expand(HashType::Sha2_256, secret, &info, usize::from(length))
        .expect("HKDF output shorter than the limit")
        .as_slice()
        .to_vec()
}

/// What `SignWithLabel` signs (spec/02 §2.5), for a key this crate doesn't hold, like a device's MLS signature key.
#[must_use]
pub fn sign_content(label: &str, content: &[u8]) -> Vec<u8> {
    SignContent { label: prefixed(label), content: VLBytes::new(content.to_vec()) }
        .tls_serialize_detached()
        .expect("in-memory serialization")
}

/// spec/02 §2.5.
pub fn sign_with_label(key: &SigningKey, label: &str, content: &[u8]) -> Vec<u8> {
    key.sign(&sign_content(label, content)).to_bytes().to_vec()
}

#[must_use]
pub fn verify_with_label(public_key: &[u8], label: &str, content: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = <[u8; 32]>::try_from(public_key).map(|k| VerifyingKey::from_bytes(&k)) else {
        return false;
    };
    let (Ok(key), Ok(signature)) = (key, Signature::from_slice(signature)) else {
        return false;
    };
    key.verify_strict(&sign_content(label, content), &signature).is_ok()
}

/// spec/02 §2.3 and §2.6: the queue's authorization key, from the rotation secret.
pub fn queue_auth_key(crypto: &impl OpenMlsCrypto, rotation_secret: &[u8], queue_id: &[u8]) -> SigningKey {
    let seed = expand_with_label(crypto, rotation_secret, "queue auth", queue_id, 32);
    SigningKey::from_bytes(&seed.try_into().expect("32 bytes"))
}

/// spec/02 §2.3: the outer secret of `external_commit` and `group_info` envelopes.
pub fn resync_secret(crypto: &impl OpenMlsCrypto, rotation_secret: &[u8]) -> Vec<u8> {
    expand_with_label(crypto, rotation_secret, "resync", &[], 32)
}
