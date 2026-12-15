//! spec/07: Privacy Pass tokens of type 0x0002 (RFC 9578, blind RSA with a 2048-bit key, publicly verifiable).
//!
//! The signing is RFC 9474's RSABSSA-SHA384-PSS-Deterministic, from the `blind-rsa-signatures` crate. The
//! rest is here: the key ID, the challenge digest and the three messages.

use blind_rsa_signatures::{
    BlindMessage, BlindSignature, BlindingResult, DefaultRng, KeyPairSha384PSSDeterministic,
    PublicKeySha384PSSDeterministic, SecretKeySha384PSSDeterministic, Signature,
};
use sha2::{Digest, Sha256};
use tls_codec::{Serialize, TlsDeserialize, TlsDeserializeBytes, TlsSerialize, TlsSize};

pub const TOKEN_TYPE: u16 = 0x0002;
/// The size of the modulus, of the blinded message, the blind signature and the authenticator.
pub const NK: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub struct TokenError(pub &'static str);

type Result<T> = std::result::Result<T, TokenError>;

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// RFC 9577 §2.1, with an empty redemption context (spec/07 §7.2), and its SHA-256.
pub fn challenge_digest(issuer_name: &str, origin_name: &str) -> [u8; 32] {
    let mut challenge = TOKEN_TYPE.to_be_bytes().to_vec();
    challenge.extend((issuer_name.len() as u16).to_be_bytes());
    challenge.extend(issuer_name.as_bytes());
    challenge.push(0);
    challenge.extend((origin_name.len() as u16).to_be_bytes());
    challenge.extend(origin_name.as_bytes());
    sha256(&challenge)
}

#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct TokenRequest {
    pub token_type: u16,
    pub truncated_token_key_id: u8,
    pub blinded_msg: [u8; NK],
}

#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct TokenResponse {
    pub blind_sig: [u8; NK],
}

/// What a client spends (RFC 9577 §2.2).
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Token {
    pub token_type: u16,
    pub nonce: [u8; 32],
    pub challenge_digest: [u8; 32],
    pub token_key_id: [u8; 32],
    pub authenticator: [u8; NK],
}

impl Token {
    fn input(&self) -> Vec<u8> {
        authenticator_input(&self.nonce, &self.challenge_digest, &self.token_key_id)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.tls_serialize_detached().expect("in-memory serialization")
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        use tls_codec::Deserialize;
        Self::tls_deserialize_exact(bytes).ok()
    }
}

fn authenticator_input(nonce: &[u8; 32], challenge_digest: &[u8; 32], key_id: &[u8; 32]) -> Vec<u8> {
    [TOKEN_TYPE.to_be_bytes().as_slice(), nonce, challenge_digest, key_id].concat()
}

// ---- the public key, with the encoding RFC 9578 §6.5 gives the key ID

/// SEQUENCE { OID id-RSASSA-PSS, SEQUENCE { [0] SHA-384, [1] MGF1 with SHA-384, [2] salt length 48 } }
const PSS_ALGORITHM: [u8; 63] = [
    0x30, 0x3d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x30, 0xa0, 0x0d, 0x30, 0x0b,
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0xa1, 0x1a, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
    0x02, 0xa2, 0x03, 0x02, 0x01, 0x30,
];

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(body);
    out
}

/// One DER element: its tag, its content and what follows it.
fn der_read(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = match first {
        n if n < 0x80 => (usize::from(n), rest),
        0x81 => (usize::from(*rest.first()?), rest.get(1..)?),
        0x82 => (usize::from(u16::from_be_bytes([*rest.first()?, *rest.get(1)?])), rest.get(2..)?),
        _ => return None,
    };
    Some((tag, rest.get(..len)?, rest.get(len..)?))
}

fn der_integer(big_endian: &[u8]) -> Vec<u8> {
    let start = big_endian.iter().position(|&b| b != 0).unwrap_or(big_endian.len() - 1);
    let mut body = big_endian[start..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    der(0x02, &body)
}

/// A public key the origin and the clients verify tokens with.
#[derive(Clone)]
pub struct TokenKey {
    public: PublicKeySha384PSSDeterministic,
    spki: Vec<u8>,
    key_id: [u8; 32],
}

impl TokenKey {
    fn new(public: PublicKeySha384PSSDeterministic) -> Result<Self> {
        let parts = public.components();
        let n = parts.n();
        if n.len() != NK {
            return Err(TokenError("the key isn't 2048 bits"));
        }
        let pkcs1 = der(0x30, &[der_integer(&n), der_integer(&parts.e())].concat());
        let spki = der(0x30, &[PSS_ALGORITHM.to_vec(), der(0x03, &[&[0], pkcs1.as_slice()].concat())].concat());
        Ok(Self { public, key_id: sha256(&spki), spki })
    }

    /// Reads the DER SubjectPublicKeyInfo of RFC 9578 §6.5. Only that exact encoding is accepted, so the key
    /// ID is the same for everyone who sees the key.
    pub fn from_spki(spki: &[u8]) -> Result<Self> {
        let malformed = TokenError("not a token key");
        let (tag, body, rest) = der_read(spki).ok_or(TokenError("not a token key"))?;
        let key = body.strip_prefix(&PSS_ALGORITHM[..]).filter(|_| tag == 0x30 && rest.is_empty()).ok_or(malformed)?;
        let (tag, bits, _) = der_read(key).ok_or(TokenError("not a token key"))?;
        let pkcs1 = bits.strip_prefix(&[0]).filter(|_| tag == 0x03).ok_or(TokenError("not a token key"))?;
        let public = PublicKeySha384PSSDeterministic::from_der(pkcs1).map_err(|_| TokenError("not a token key"))?;
        let key = Self::new(public)?;
        if key.spki != spki {
            return Err(TokenError("not the canonical encoding"));
        }
        Ok(key)
    }

    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// `token_key_id`: the SHA-256 of the SubjectPublicKeyInfo.
    pub fn key_id(&self) -> [u8; 32] {
        self.key_id
    }

    /// Checks a token's signature. Whether the key is current and the nonce unspent is up to the origin.
    pub fn verify(&self, token: &Token) -> bool {
        token.token_type == TOKEN_TYPE
            && token.token_key_id == self.key_id
            && self.public.verify(&Signature(token.authenticator.to_vec()), None, token.input()).is_ok()
    }

    /// RFC 9578 §6.1: a request for one token, and what the client keeps to finish it.
    pub fn request(&self, challenge_digest: [u8; 32]) -> Result<(TokenRequest, Pending)> {
        let nonce: [u8; 32] = rand::random();
        let input = authenticator_input(&nonce, &challenge_digest, &self.key_id);
        let blinding = self.public.blind(&mut DefaultRng, &input).map_err(|_| TokenError("couldn't blind"))?;
        let blinded_msg = blinding.blind_message.0.as_slice().try_into().map_err(|_| TokenError("wrong size"))?;
        let request = TokenRequest { token_type: TOKEN_TYPE, truncated_token_key_id: self.key_id[31], blinded_msg };
        Ok((request, Pending { blinding, input, nonce, challenge_digest, key_id: self.key_id }))
    }
}

/// A request that hasn't got its answer yet.
pub struct Pending {
    blinding: BlindingResult,
    input: Vec<u8>,
    nonce: [u8; 32],
    challenge_digest: [u8; 32],
    key_id: [u8; 32],
}

impl Pending {
    /// RFC 9578 §6.3. It fails if the issuer's answer isn't a signature of what was asked.
    pub fn finalize(self, key: &TokenKey, response: &TokenResponse) -> Result<Token> {
        if key.key_id != self.key_id {
            return Err(TokenError("that isn't the key it was asked of"));
        }
        let blind_sig = BlindSignature(response.blind_sig.to_vec());
        let signature = key
            .public
            .finalize(&blind_sig, &self.blinding, &self.input)
            .map_err(|_| TokenError("the issuer's answer is wrong"))?;
        let authenticator = signature.0.as_slice().try_into().map_err(|_| TokenError("wrong size"))?;
        Ok(Token {
            token_type: TOKEN_TYPE,
            nonce: self.nonce,
            challenge_digest: self.challenge_digest,
            token_key_id: self.key_id,
            authenticator,
        })
    }
}

// ---- the issuer's key

pub struct IssuerKey {
    secret: SecretKeySha384PSSDeterministic,
    public: TokenKey,
}

impl IssuerKey {
    pub fn generate() -> Result<Self> {
        let pair = KeyPairSha384PSSDeterministic::generate(&mut DefaultRng, 2048)
            .map_err(|_| TokenError("couldn't make a key"))?;
        Self::new(pair.sk)
    }

    fn new(secret: SecretKeySha384PSSDeterministic) -> Result<Self> {
        let public = TokenKey::new(secret.public_key().map_err(|_| TokenError("no public key"))?)?;
        Ok(Self { secret, public })
    }

    pub fn from_pem(pem: &str) -> Result<Self> {
        Self::new(SecretKeySha384PSSDeterministic::from_pem(pem).map_err(|_| TokenError("not a private key"))?)
    }

    pub fn to_pem(&self) -> Result<String> {
        self.secret.to_pem().map_err(|_| TokenError("couldn't encode the key"))
    }

    pub fn public(&self) -> &TokenKey {
        &self.public
    }

    /// RFC 9578 §6.2.
    pub fn sign(&self, request: &TokenRequest) -> Result<TokenResponse> {
        if request.token_type != TOKEN_TYPE || request.truncated_token_key_id != self.public.key_id[31] {
            return Err(TokenError("not a request for this key"));
        }
        let blind_sig = self
            .secret
            .blind_sign(BlindMessage(request.blinded_msg.to_vec()))
            .map_err(|_| TokenError("couldn't sign"))?;
        Ok(TokenResponse { blind_sig: blind_sig.0.as_slice().try_into().map_err(|_| TokenError("wrong size"))? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_made_blind_and_verifies_only_under_its_key() {
        let (issuer, other) = (IssuerKey::generate().unwrap(), IssuerKey::generate().unwrap());
        let digest = challenge_digest("issuer.example", "delivery.example");
        let (request, pending) = issuer.public().request(digest).unwrap();
        // The issuer sees a blinded message: asking again for the same nonce would look different, and the
        // request says nothing of the token's nonce.
        let response = issuer.sign(&request).unwrap();
        let token = pending.finalize(issuer.public(), &response).unwrap();
        assert!(issuer.public().verify(&token));
        assert!(!other.public().verify(&token));
        assert_eq!(Token::from_bytes(&token.to_bytes()), Some(token.clone()));

        // A changed nonce or challenge is another message.
        for tamper in [|t: &mut Token| t.nonce[0] ^= 1, |t: &mut Token| t.challenge_digest[0] ^= 1] {
            let mut forged = token.clone();
            tamper(&mut forged);
            assert!(!issuer.public().verify(&forged));
        }
        // A request for another key is refused, and so is a response that isn't a signature of the request.
        let mut wrong_key = request.clone();
        wrong_key.truncated_token_key_id ^= 1;
        assert!(issuer.sign(&wrong_key).is_err());
        let (_, pending) = issuer.public().request(digest).unwrap();
        assert!(pending.finalize(issuer.public(), &response).is_err());
    }

    #[test]
    fn the_key_travels_in_the_one_encoding_that_gives_it_its_id() {
        let issuer = IssuerKey::generate().unwrap();
        let spki = issuer.public().spki().to_vec();
        assert_eq!(spki.len(), 342);
        let again = TokenKey::from_spki(&spki).unwrap();
        assert_eq!(again.key_id(), issuer.public().key_id());
        assert_eq!(again.key_id(), sha256(&spki));
        let mut longer = spki.clone();
        longer.push(0);
        assert!(TokenKey::from_spki(&longer).is_err());
        assert!(TokenKey::from_spki(&spki[..spki.len() - 1]).is_err());
        assert!(TokenKey::from_spki(&[]).is_err());
        let pem = issuer.to_pem().unwrap();
        assert_eq!(IssuerKey::from_pem(&pem).unwrap().public().key_id(), issuer.public().key_id());
    }
}
