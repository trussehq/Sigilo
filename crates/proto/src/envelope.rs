//! spec/03: the outer encryption and padding.

use crate::crypto::expand_with_label;
use openmls_traits::{crypto::OpenMlsCrypto, types::AeadType};

pub const VERSION: u8 = 0;
const HEADER: usize = 2 + 32; // version, kind, salt
const TAG: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Message = 1,
    Ephemeral = 2,
    ExternalCommit = 3,
    GroupInfo = 4,
    Welcome = 5,
    JoinRequest = 6,
}

impl Kind {
    fn from_u8(value: u8) -> Option<Self> {
        [Self::Message, Self::Ephemeral, Self::ExternalCommit, Self::GroupInfo, Self::Welcome, Self::JoinRequest]
            .into_iter()
            .find(|k| *k as u8 == value)
    }

    /// The size buckets, as exponents of two (spec/03 §3.1).
    fn buckets(self) -> std::ops::RangeInclusive<u32> {
        match self {
            Self::Message | Self::ExternalCommit => 8..=20,
            Self::Ephemeral => 8..=10,
            Self::GroupInfo => 12..=24,
            Self::Welcome => 8..=24,
            Self::JoinRequest => 12..=16,
        }
    }

    fn bucket_for(self, length: usize) -> Option<usize> {
        self.buckets().map(|e| 1usize << e).find(|b| *b >= length)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    TooLarge,
    WrongKey,
}

/// What the delivery service checks (spec/03 §3.5): version, kind and size.
pub fn inspect(envelope: &[u8]) -> Result<Kind, Error> {
    let [VERSION, kind, ..] = envelope else { return Err(Error::Malformed) };
    let kind = Kind::from_u8(*kind).ok_or(Error::Malformed)?;
    if kind.bucket_for(envelope.len()) == Some(envelope.len()) {
        Ok(kind)
    } else {
        Err(Error::Malformed)
    }
}

pub(crate) fn pad(content: &[u8], total: usize) -> Vec<u8> {
    let mut padded = Vec::with_capacity(total);
    padded.extend_from_slice(&u32::try_from(content.len()).expect("bucketed").to_be_bytes());
    padded.extend_from_slice(content);
    padded.resize(total, 0);
    padded
}

pub(crate) fn unpad(padded: &[u8]) -> Result<Vec<u8>, Error> {
    let (length, rest) = padded.split_first_chunk::<4>().ok_or(Error::Malformed)?;
    let length = u32::from_be_bytes(*length) as usize;
    let content = rest.get(..length).ok_or(Error::Malformed)?;
    if rest[length..].iter().any(|b| *b != 0) {
        return Err(Error::Malformed);
    }
    Ok(content.to_vec())
}

fn key_and_nonce(crypto: &impl OpenMlsCrypto, secret: &[u8], salt: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (
        expand_with_label(crypto, secret, "envelope key", salt, 32),
        expand_with_label(crypto, secret, "envelope nonce", salt, 12),
    )
}

fn aad(kind: Kind, queue_id: &[u8; 16]) -> Vec<u8> {
    [&[VERSION, kind as u8][..], queue_id].concat()
}

/// An encrypted envelope for a queue (spec/03 §3.2). `salt` MUST be fresh random bytes.
pub fn seal(
    crypto: &impl OpenMlsCrypto,
    kind: Kind,
    secret: &[u8],
    queue_id: &[u8; 16],
    salt: [u8; 32],
    content: &[u8],
) -> Result<Vec<u8>, Error> {
    let total = kind.bucket_for(HEADER + 4 + content.len() + TAG).ok_or(Error::TooLarge)?;
    let (key, nonce) = key_and_nonce(crypto, secret, &salt);
    let padded = pad(content, total - HEADER - TAG);
    let ciphertext = crypto
        .aead_encrypt(AeadType::ChaCha20Poly1305, &key, &padded, &nonce, &aad(kind, queue_id))
        .map_err(|_| Error::WrongKey)?;
    Ok([&[VERSION, kind as u8][..], &salt, &ciphertext].concat())
}

pub fn open(
    crypto: &impl OpenMlsCrypto,
    secret: &[u8],
    queue_id: &[u8; 16],
    envelope: &[u8],
) -> Result<(Kind, Vec<u8>), Error> {
    let kind = inspect(envelope)?;
    let (salt, ciphertext) = envelope.get(2..).and_then(|r| r.split_at_checked(32)).ok_or(Error::Malformed)?;
    let (key, nonce) = key_and_nonce(crypto, secret, salt);
    let padded = crypto
        .aead_decrypt(AeadType::ChaCha20Poly1305, &key, ciphertext, &nonce, &aad(kind, queue_id))
        .map_err(|_| Error::WrongKey)?;
    Ok((kind, unpad(&padded)?))
}

/// A Welcome has no outer layer: it's only padded (spec/03 §3.3).
pub fn seal_welcome(content: &[u8]) -> Result<Vec<u8>, Error> {
    let total = Kind::Welcome.bucket_for(2 + 4 + content.len()).ok_or(Error::TooLarge)?;
    Ok([&[VERSION, Kind::Welcome as u8][..], &pad(content, total - 2)].concat())
}

pub fn open_welcome(envelope: &[u8]) -> Result<Vec<u8>, Error> {
    match inspect(envelope)? {
        Kind::Welcome => unpad(&envelope[2..]),
        _ => Err(Error::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls_libcrux_crypto::CryptoProvider;

    #[test]
    fn sizes_are_buckets_and_only_the_right_key_and_queue_open() {
        let crypto = CryptoProvider::new().unwrap();
        let (secret, queue) = ([1; 32], [2; 16]);
        for length in [0, 1, 205, 206, 207, 70_000] {
            let content = vec![7; length];
            let envelope = seal(&crypto, Kind::Message, &secret, &queue, [3; 32], &content).unwrap();
            assert!(envelope.len().is_power_of_two() && envelope.len() >= 256, "{}", envelope.len());
            assert_eq!(open(&crypto, &secret, &queue, &envelope).unwrap(), (Kind::Message, content));
            assert_eq!(open(&crypto, &[9; 32], &queue, &envelope), Err(Error::WrongKey));
            assert_eq!(open(&crypto, &secret, &[9; 16], &envelope), Err(Error::WrongKey));
            assert_eq!(inspect(&envelope[1..]), Err(Error::Malformed));
        }
        let welcome = seal_welcome(b"welcome").unwrap();
        assert_eq!((welcome.len(), open_welcome(&welcome).unwrap()), (256, b"welcome".to_vec()));
        assert_eq!(seal(&crypto, Kind::Message, &secret, &queue, [3; 32], &vec![0; 1 << 20]), Err(Error::TooLarge));
    }
}
