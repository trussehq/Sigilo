//! spec/09: the recovery key, the box keys derived from it, and the entries sealed to the box.

use ed25519_dalek::SigningKey;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    types::{HpkeCiphertext, HpkeConfig},
};
use tls_codec::{Deserialize, Serialize, TlsDeserialize, TlsDeserializeBytes, TlsSerialize, TlsSize, VLBytes};

use crate::{
    crypto::{expand_with_label, sign_with_label, verify_with_label},
    envelope::{pad, unpad},
    mls::DeviceCredential,
};

/// Version byte of a sealed entry.
const VERSION: u8 = 0;
/// The length of the HPKE encapsulation of the X-Wing suite, and of the AEAD tag.
const ENC: usize = 1120;
const TAG: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    WrongKey,
}

/// What every device that writes gets (spec/09 §9.1).
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxWriteAccess {
    pub box_id: [u8; 16],
    pub box_public_key: VLBytes,
}

/// What a personal device gets, and never a shared terminal (spec/09 §9.1).
#[derive(Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxReadAccess {
    pub box_id: [u8; 16],
    pub hpke_seed: [u8; 32],
    pub read_seed: [u8; 32],
}

impl std::fmt::Debug for BoxReadAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxReadAccess").field("box_id", &self.box_id).finish_non_exhaustive()
    }
}

impl BoxReadAccess {
    /// Everything comes from the recovery key (spec/09 §9.1).
    pub fn from_recovery_key(crypto: &impl OpenMlsCrypto, recovery_key: &[u8; 32]) -> Self {
        let derive = |label| expand_with_label(crypto, recovery_key, label, b"", 32);
        Self {
            box_id: expand_with_label(crypto, recovery_key, "box id", b"", 16).try_into().expect("16 bytes"),
            hpke_seed: derive("box hpke").try_into().expect("32 bytes"),
            read_seed: derive("box read").try_into().expect("32 bytes"),
        }
    }

    /// The Ed25519 key whose public part the delivery service stores.
    pub fn read_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.read_seed)
    }

    /// The box key pair, `DeriveKeyPair(hpke_seed)` with `config`: the public key and the private one.
    pub fn box_keys(&self, crypto: &impl OpenMlsCrypto, config: HpkeConfig) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let pair = crypto.derive_hpke_keypair(config, &self.hpke_seed).map_err(|_| Error::WrongKey)?;
        Ok((pair.public, pair.private.as_ref().to_vec()))
    }

    pub fn write_access(&self, crypto: &impl OpenMlsCrypto, config: HpkeConfig) -> Result<BoxWriteAccess, Error> {
        Ok(BoxWriteAccess { box_id: self.box_id, box_public_key: VLBytes::new(self.box_keys(crypto, config)?.0) })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
#[repr(u8)]
pub enum BoxEntryType {
    Identity = 1,
    Device = 2,
    Group = 3,
    History = 4,
    File = 5,
    Settings = 6,
}

/// What the writer signs (spec/09 §9.2).
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxEntryTbs {
    pub entry_type: BoxEntryType,
    /// What the entry stands for: zeros, or a queue ID, or a chunk or attachment ID.
    pub slot: [u8; 16],
    pub device_id: [u8; 16],
    /// Grows with each entry this device writes.
    pub counter: u64,
    pub body: VLBytes,
}

#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxEntry {
    pub tbs: BoxEntryTbs,
    /// The writer's `SigiloDeviceCredential`, serialized.
    pub credential: VLBytes,
    pub device_signature_key: VLBytes,
    pub signature: VLBytes,
}

impl BoxEntry {
    /// Signs `tbs` as the device whose credential and signature key are given.
    pub fn sign(tbs: BoxEntryTbs, credential: &DeviceCredential, device_key: &SigningKey) -> Result<Self, Error> {
        let content = tbs.tls_serialize_detached().map_err(|_| Error::Malformed)?;
        Ok(Self {
            signature: VLBytes::new(sign_with_label(device_key, "box entry", &content)),
            credential: VLBytes::new(credential.tls_serialize_detached().map_err(|_| Error::Malformed)?),
            device_signature_key: VLBytes::new(device_key.verifying_key().to_bytes().to_vec()),
            tbs,
        })
    }

    /// A reader checks the credential under its own identity key and the signature under the device's key, and
    /// ignores an entry that fails either (spec/09 §9.2). Returns the credential. Whether that identity key is
    /// the user's is for the caller to compare.
    pub fn verify(&self) -> Option<DeviceCredential> {
        let credential = DeviceCredential::tls_deserialize_exact(self.credential.as_slice()).ok()?;
        let content = self.tbs.tls_serialize_detached().ok()?;
        let signed =
            verify_with_label(self.device_signature_key.as_slice(), "box entry", &content, self.signature.as_slice());
        (signed
            && credential.verify(self.device_signature_key.as_slice())
            && credential.device_id == self.tbs.device_id)
            .then_some(credential)
    }
}

/// The body of a `device` entry (spec/09 §9.3): what a device needs to be itself again.
#[derive(Clone, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxDeviceBody {
    pub device_id: [u8; 16],
    /// The serialized [`DeviceCredential`].
    pub credential: VLBytes,
    pub signature_private_key: VLBytes,
}

/// The body of a `group` entry (spec/09 §9.3): what a device needs to come back to a group (spec/04 §4.6).
#[derive(Clone, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxGroupBody {
    pub queue_id: [u8; 16],
    pub knock_key: [u8; 32],
    pub rotation_epoch: u64,
    pub rotation_secret: VLBytes,
}

/// The size of the Padmé scheme (Nikitin et al.) for `length`: at most 12 % more, and it reveals only the
/// length's leading bits.
pub fn padme(length: usize) -> usize {
    if length < 2 {
        return length;
    }
    let e = usize::BITS - 1 - length.leading_zeros();
    let s = (u32::BITS - 1 - e.leading_zeros()) + 1;
    let mask = (1usize << (e - s)) - 1;
    (length + mask) & !mask
}

fn info(box_id: &[u8; 16]) -> Vec<u8> {
    [b"Sigilo v0 box entry".as_slice(), box_id].concat()
}

/// `version || enc || ct`, padded to a Padmé size (spec/09 §9.2). `entry_id` is 16 random bytes the writer chooses.
pub fn seal_entry(
    crypto: &impl OpenMlsCrypto,
    config: HpkeConfig,
    access: &BoxWriteAccess,
    entry_id: &[u8; 16],
    entry: &BoxEntry,
) -> Result<Vec<u8>, Error> {
    let content = entry.tls_serialize_detached().map_err(|_| Error::Malformed)?;
    let total = padme(1 + ENC + 4 + content.len() + TAG);
    let padded = pad(&content, total - 1 - ENC - TAG);
    let sealed = crypto
        .hpke_seal(config, access.box_public_key.as_slice(), &info(&access.box_id), entry_id, &padded)
        .map_err(|_| Error::WrongKey)?;
    let blob = [&[VERSION][..], sealed.kem_output.as_slice(), sealed.ciphertext.as_slice()].concat();
    if blob.len() == total {
        Ok(blob)
    } else {
        Err(Error::Malformed)
    }
}

/// Opens an entry with the box's private key. It doesn't check the writer's signature: that is
/// [`BoxEntry::verify`].
pub fn open_entry(
    crypto: &impl OpenMlsCrypto,
    config: HpkeConfig,
    box_id: &[u8; 16],
    box_private_key: &[u8],
    entry_id: &[u8; 16],
    blob: &[u8],
) -> Result<BoxEntry, Error> {
    let [VERSION, rest @ ..] = blob else { return Err(Error::Malformed) };
    let (kem_output, ciphertext) = rest.split_at_checked(ENC).ok_or(Error::Malformed)?;
    let sealed = HpkeCiphertext { kem_output: kem_output.to_vec().into(), ciphertext: ciphertext.to_vec().into() };
    let padded =
        crypto.hpke_open(config, &sealed, box_private_key, &info(box_id), entry_id).map_err(|_| Error::WrongKey)?;
    let content = unpad(&padded).map_err(|_| Error::Malformed)?;
    BoxEntry::tls_deserialize_exact(content).map_err(|_| Error::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls_libcrux_crypto::CryptoProvider;
    use openmls_traits::types::{HpkeAeadType, HpkeKdfType, HpkeKemType};

    const CONFIG: HpkeConfig =
        HpkeConfig(HpkeKemType::XWingKemDraft6, HpkeKdfType::HkdfSha256, HpkeAeadType::ChaCha20Poly1305);

    fn entry(identity: &SigningKey, body: &[u8]) -> (BoxEntry, SigningKey) {
        let device = SigningKey::from_bytes(&rand::random());
        let credential = DeviceCredential::issue(identity, [1; 16], [2; 16], &device.verifying_key().to_bytes(), 100);
        let tbs = BoxEntryTbs {
            entry_type: BoxEntryType::Group,
            slot: [3; 16],
            device_id: [2; 16],
            counter: 7,
            body: VLBytes::new(body.to_vec()),
        };
        (BoxEntry::sign(tbs, &credential, &device).unwrap(), device)
    }

    #[test]
    fn padme_wastes_at_most_an_eighth_and_only_rounds_up() {
        assert_eq!([0, 1, 2, 9, 10, 100, 1000].map(padme), [0, 1, 2, 10, 10, 104, 1024]);
        for length in (2..100_000).step_by(37) {
            let padded = padme(length);
            assert!(padded >= length && padded * 100 <= length * 112 + 100, "{length} -> {padded}");
        }
    }

    #[test]
    fn the_keys_come_from_the_recovery_key_and_an_entry_opens_only_with_its_box() {
        let crypto = CryptoProvider::new().unwrap();
        let read = BoxReadAccess::from_recovery_key(&crypto, &[5; 32]);
        assert_eq!(read, BoxReadAccess::from_recovery_key(&crypto, &[5; 32]));
        let other = BoxReadAccess::from_recovery_key(&crypto, &[6; 32]);
        assert_ne!((read.box_id, read.hpke_seed, read.read_seed), (other.box_id, other.hpke_seed, other.read_seed));

        let identity = SigningKey::from_bytes(&rand::random());
        let (entry, _) = entry(&identity, b"a rotation secret");
        let write = read.write_access(&crypto, CONFIG).unwrap();
        let entry_id: [u8; 16] = rand::random();
        let blob = seal_entry(&crypto, CONFIG, &write, &entry_id, &entry).unwrap();
        assert_eq!(blob.len(), padme(blob.len()));
        assert_eq!(blob[0], 0);

        let (_, private) = read.box_keys(&crypto, CONFIG).unwrap();
        let opened = open_entry(&crypto, CONFIG, &read.box_id, &private, &entry_id, &blob).unwrap();
        assert_eq!(opened, entry);
        let credential = opened.verify().expect("signed by a device of the identity");
        assert_eq!(credential.identity_key.as_slice(), identity.verifying_key().to_bytes());

        // Another box's key, another entry ID (it's the AAD) or another box ID don't open it.
        let (_, wrong) = other.box_keys(&crypto, CONFIG).unwrap();
        assert!(open_entry(&crypto, CONFIG, &read.box_id, &wrong, &entry_id, &blob).is_err());
        assert!(open_entry(&crypto, CONFIG, &read.box_id, &private, &[9; 16], &blob).is_err());
        assert!(open_entry(&crypto, CONFIG, &other.box_id, &private, &entry_id, &blob).is_err());
        let mut flipped = blob.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(open_entry(&crypto, CONFIG, &read.box_id, &private, &entry_id, &flipped).is_err());
        assert!(open_entry(&crypto, CONFIG, &read.box_id, &private, &entry_id, &blob[..100]).is_err());
    }

    #[test]
    fn a_reader_ignores_an_entry_whose_signature_or_credential_is_wrong() {
        let identity = SigningKey::from_bytes(&rand::random());
        let (good, device) = entry(&identity, b"body");
        assert!(good.verify().is_some());

        let mut altered = good.clone();
        altered.tbs.counter += 1;
        assert!(altered.verify().is_none());
        let mut other_device = good.clone();
        other_device.tbs.device_id = [9; 16];
        assert!(other_device.verify().is_none());
        // A device key the credential doesn't name.
        let stranger = SigningKey::from_bytes(&rand::random());
        let credential = DeviceCredential::tls_deserialize_exact(good.credential.as_slice()).unwrap();
        assert!(BoxEntry::sign(good.tbs.clone(), &credential, &stranger).unwrap().verify().is_none());
        assert!(BoxEntry::sign(good.tbs, &credential, &device).unwrap().verify().is_some());
    }
}
