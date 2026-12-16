//! What an application message says: the MIMI content format (spec/10, `draft-ietf-mimi-content-10`). It's the
//! content of an MLS application message, so only the group reads it.
//!
//! An edit or a delete is a message whose [`Content::replaces`] names another one. Apply it only if it comes from
//! the sender of the message it replaces: the SDK doesn't keep the list of messages that rule needs.

pub use ciborium::Value;
use sha2::{Digest, Sha256};

use crate::Error;

/// How a message is named by another one: a reply, an edit, a reaction.
pub type MessageId = [u8; 32];

/// What a part is for. A receiver shows one it doesn't know as [`disposition::RENDER`].
pub mod disposition {
    pub const UNSPECIFIED: u8 = 0;
    pub const RENDER: u8 = 1;
    pub const REACTION: u8 = 2;
    pub const PROFILE: u8 = 3;
    pub const INLINE: u8 = 4;
    pub const ICON: u8 = 5;
    pub const ATTACHMENT: u8 = 6;
    pub const SESSION: u8 = 7;
    pub const PREVIEW: u8 = 8;
}

const MAX_DEPTH: usize = 4;
const MAX_PARTS: usize = 1024;
const MAX_TOPIC: usize = 4096;
/// The extensions that say who sent the message and in which room.
const SENDER_URI: u8 = 1;
const ROOM_URI: u8 = 2;

#[derive(Debug, Clone, PartialEq)]
pub struct Content {
    /// Random, so that two messages that say the same have different IDs.
    pub salt: [u8; 16],
    /// The message this one edits, or deletes if its body is [`Body::Null`].
    pub replaces: Option<MessageId>,
    /// Empty: no topic.
    pub topic_id: Vec<u8>,
    /// When the sender wants it gone. The SDK carries it and doesn't act on it.
    pub expires: Option<Expiration>,
    pub in_reply_to: Option<MessageId>,
    /// Keys are integers or text.
    pub extensions: Vec<(Value, Value)>,
    pub part: Part,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expiration {
    /// `time` is seconds after reading it; otherwise a Unix time.
    pub relative: bool,
    pub time: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub disposition: u8,
    /// Comma-separated RFC 5646 tags; empty if it doesn't say.
    pub language: String,
    pub body: Body,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Nothing: what a delete says, or the withdrawal of a reaction.
    Null,
    Single {
        content_type: String,
        content: Vec<u8>,
    },
    External(Box<External>),
    /// Two parts or more.
    Multi {
        semantics: Semantics,
        parts: Vec<Part>,
    },
}

/// What to do with the parts of a [`Body::Multi`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Semantics {
    /// Show one of them.
    ChooseOne = 0,
    /// Show all of them as one thing.
    SingleUnit = 1,
    /// Take each on its own.
    ProcessAll = 2,
}

/// Content kept elsewhere, such as an attachment. The SDK doesn't fetch, encrypt or decrypt it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct External {
    pub content_type: String,
    pub url: String,
    /// Unix time after which `url` may not answer; 0: never.
    pub expires: u32,
    /// 0 if unknown.
    pub size: u64,
    /// IANA AEAD number; 0: not encrypted, 1: AES-128-GCM.
    pub enc_alg: u16,
    pub key: Vec<u8>,
    pub nonce: Vec<u8>,
    pub aad: Vec<u8>,
    /// IANA Named Information hash number; 1: SHA-256.
    pub hash_alg: u8,
    /// Of what is stored: the ciphertext, if encrypted.
    pub content_hash: Vec<u8>,
    pub description: String,
    pub filename: String,
}

impl Part {
    /// Plain text to show.
    pub fn text(text: &str) -> Self {
        let body = Body::Single { content_type: "text/plain;charset=utf-8".into(), content: text.into() };
        Self { disposition: disposition::RENDER, language: String::new(), body }
    }
}

/// Who sent a message, as the format names them: it has no host's name in it, so every client gets the same.
pub fn user_uri(user_id: [u8; 16]) -> String {
    format!("mimi://sigilo.invalid/u/{}", hex(&user_id))
}

/// A group, as the format names it.
pub fn room_uri(group: &[u8]) -> String {
    format!("mimi://sigilo.invalid/r/{}", hex(group))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Reads a message that `sender` sent to `group` (a [`crate::Received`] or a [`crate::Stored`]): its ID and what
/// it says. A message that claims another sender or another room is refused.
pub fn read(bytes: &[u8], sender: [u8; 16], group: &[u8]) -> Result<(MessageId, Content), Error> {
    let content = Content::decode(bytes)?;
    let (sender, room) = (user_uri(sender), room_uri(group));
    for (key, value) in &content.extensions {
        let claims = |number: u8, uri: &str| *key == number.into() && value.as_text() != Some(uri);
        if claims(SENDER_URI, &sender) || claims(ROOM_URI, &room) {
            return Err(refused("it claims another sender or room"));
        }
    }
    Ok((message_id(&sender, &room, bytes, &content.salt), content))
}

/// SHA-256 of who, where and what, with the salt again at the end; the first byte says which hash.
pub(crate) fn message_id(sender_uri: &str, room_uri: &str, encoded: &[u8], salt: &[u8; 16]) -> MessageId {
    let mut hash = Sha256::new();
    for uri in [sender_uri, room_uri] {
        hash.update((uri.len() as u16).to_be_bytes());
        hash.update(uri);
    }
    hash.update(encoded);
    hash.update(salt);
    let mut id = [1; 32];
    id[1..].copy_from_slice(&hash.finalize()[..31]);
    id
}

impl Content {
    /// A message with a new salt and nothing but `part`.
    pub fn new(part: Part) -> Self {
        Self {
            salt: rand::random(),
            replaces: None,
            topic_id: Vec::new(),
            expires: None,
            in_reply_to: None,
            extensions: Vec::new(),
            part,
        }
    }

    /// The bytes to send. It fails on what a receiver would refuse.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut extensions = self.extensions.clone();
        extensions.sort_by_cached_key(|(key, _)| write(key));
        let id = |id: &Option<MessageId>| id.map_or(Value::Null, |id| Value::Bytes(id.to_vec()));
        let expires = self.expires.map_or(Value::Null, |e| Value::Array(vec![e.relative.into(), e.time.into()]));
        let bytes = write(&Value::Array(vec![
            Value::Bytes(self.salt.to_vec()),
            id(&self.replaces),
            Value::Bytes(self.topic_id.clone()),
            expires,
            id(&self.in_reply_to),
            Value::Map(extensions),
            self.part.value(),
        ]));
        Self::decode(&bytes)?;
        Ok(bytes)
    }

    /// Reads the format and nothing more: use [`read`] for a message somebody sent.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let value: Value = ciborium::from_reader(bytes).map_err(|_| refused("not CBOR"))?;
        // Definite lengths, shortest integers and nothing after it: writing it again gives the same bytes.
        if write(&value) != bytes {
            return Err(refused("not in deterministic CBOR"));
        }
        let mut fields = Fields::of(value)?;
        let salt = fields.bytes()?.try_into().map_err(|_| refused("the salt isn't 16 bytes"))?;
        let replaces = message_reference(fields.next()?)?;
        let topic_id = fields.bytes()?;
        if topic_id.len() > MAX_TOPIC {
            return Err(refused("the topic is too long"));
        }
        let expires = match fields.next()? {
            Value::Null => None,
            value => {
                let mut fields = Fields::of(value)?;
                let relative = fields.next()?.into_bool().map_err(|_| refused("not a boolean"))?;
                let expiration = Expiration { relative, time: fields.number()? };
                fields.end()?;
                Some(expiration)
            }
        };
        let in_reply_to = message_reference(fields.next()?)?;
        let map = fields.next()?;
        check_nesting(&map, 1)?;
        let extensions = map.into_map().map_err(|_| refused("the extensions aren't a map"))?;
        let names = |key: &Value| key.is_integer() || key.as_text().is_some_and(|k| (1..=255).contains(&k.len()));
        if !extensions.iter().all(|(key, _)| names(key)) {
            return Err(refused("an extension's key isn't a number or a short text"));
        }
        let part = Part::parse(fields.next()?, 1, &mut 0)?;
        fields.end()?;
        Ok(Self { salt, replaces, topic_id, expires, in_reply_to, extensions, part })
    }
}

impl Part {
    fn value(&self) -> Value {
        let mut fields = vec![self.disposition.into(), Value::Text(self.language.clone())];
        match &self.body {
            Body::Null => fields.push(0.into()),
            Body::Single { content_type, content } => {
                fields.extend([1.into(), Value::Text(content_type.clone()), Value::Bytes(content.clone())]);
            }
            Body::External(e) => fields.extend([
                2.into(),
                Value::Text(e.content_type.clone()),
                Value::Text(e.url.clone()),
                e.expires.into(),
                e.size.into(),
                e.enc_alg.into(),
                Value::Bytes(e.key.clone()),
                Value::Bytes(e.nonce.clone()),
                Value::Bytes(e.aad.clone()),
                e.hash_alg.into(),
                Value::Bytes(e.content_hash.clone()),
                Value::Text(e.description.clone()),
                Value::Text(e.filename.clone()),
            ]),
            Body::Multi { semantics, parts } => fields.extend([
                3.into(),
                (*semantics as u8).into(),
                Value::Array(parts.iter().map(Part::value).collect()),
            ]),
        }
        Value::Array(fields)
    }

    fn parse(value: Value, depth: usize, count: &mut usize) -> Result<Self, Error> {
        *count += 1;
        if depth > MAX_DEPTH || *count > MAX_PARTS {
            return Err(refused("too many parts, or too deep"));
        }
        let mut fields = Fields::of(value)?;
        let disposition = fields.number()?;
        let language = fields.text()?;
        let body = match fields.number::<u8>()? {
            0 => Body::Null,
            1 => Body::Single { content_type: fields.text()?, content: fields.bytes()? },
            2 => Body::External(Box::new(External {
                content_type: fields.text()?,
                url: fields.text()?,
                expires: fields.number()?,
                size: fields.number()?,
                enc_alg: fields.number()?,
                key: fields.bytes()?,
                nonce: fields.bytes()?,
                aad: fields.bytes()?,
                hash_alg: fields.number()?,
                content_hash: fields.bytes()?,
                description: fields.text()?,
                filename: fields.text()?,
            })),
            3 => {
                let semantics = match fields.number::<u8>()? {
                    0 => Semantics::ChooseOne,
                    1 => Semantics::SingleUnit,
                    2 => Semantics::ProcessAll,
                    _ => return Err(refused("unknown part semantics")),
                };
                let parts = fields.next()?.into_array().map_err(|_| refused("not a list of parts"))?;
                if parts.len() < 2 {
                    return Err(refused("a multipart has two parts or more"));
                }
                let parts = parts.into_iter().map(|p| Part::parse(p, depth + 1, count)).collect::<Result<_, _>>()?;
                Body::Multi { semantics, parts }
            }
            _ => return Err(refused("unknown kind of part")),
        };
        fields.end()?;
        Ok(Self { disposition, language, body })
    }
}

/// The fields of an array, taken in order.
struct Fields(std::vec::IntoIter<Value>);

impl Fields {
    fn of(value: Value) -> Result<Self, Error> {
        Ok(Self(value.into_array().map_err(|_| refused("not an array"))?.into_iter()))
    }

    fn next(&mut self) -> Result<Value, Error> {
        self.0.next().ok_or_else(|| refused("a field is missing"))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, Error> {
        self.next()?.into_bytes().map_err(|_| refused("not bytes"))
    }

    fn text(&mut self) -> Result<String, Error> {
        self.next()?.into_text().map_err(|_| refused("not a text"))
    }

    fn number<T: TryFrom<ciborium::value::Integer>>(&mut self) -> Result<T, Error> {
        let number = self.next()?.into_integer().map_err(|_| refused("not a number"))?;
        T::try_from(number).map_err(|_| refused("a number out of range"))
    }

    fn end(mut self) -> Result<(), Error> {
        self.0.next().map_or(Ok(()), |_| Err(refused("a field too many")))
    }
}

fn message_reference(value: Value) -> Result<Option<MessageId>, Error> {
    match value {
        Value::Null => Ok(None),
        Value::Bytes(id) => id.try_into().map(Some).map_err(|_| refused("a message ID isn't 32 bytes")),
        _ => Err(refused("not a message ID")),
    }
}

/// An extension's value can be anything, but not nested without end, and a map's keys go in order and once.
fn check_nesting(value: &Value, depth: usize) -> Result<(), Error> {
    let inside: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        Value::Map(entries) => {
            if !entries.windows(2).all(|pair| write(&pair[0].0) < write(&pair[1].0)) {
                return Err(refused("a map's keys are repeated or out of order"));
            }
            entries.iter().map(|(_, value)| value).collect()
        }
        Value::Tag(_, inner) => vec![inner],
        _ => return Ok(()),
    };
    if depth > MAX_DEPTH {
        return Err(refused("an extension is nested too deep"));
    }
    inside.into_iter().try_for_each(|value| check_nesting(value, depth + 1))
}

fn write(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("writing to memory doesn't fail");
    bytes
}

fn refused(why: &'static str) -> Error {
    Error::Refused(why)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: &str = "mimi://example.com/r/engineering_team";
    const ALICE: &str = "mimi://example.com/u/alice-smith";
    const BOB: &str = "mimi://example.com/u/bob-jones";
    const CATHY: &str = "mimi://example.com/u/cathy-washington";

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    fn array<const N: usize>(value: &str) -> [u8; N] {
        bytes(value).try_into().unwrap()
    }

    /// An example of the draft's section 5: its sender and salt, and what else it says.
    fn example(sender: &str, salt: &str, part: Part) -> Content {
        let mut content = Content::new(part);
        content.salt = array(salt);
        content.extensions = vec![(SENDER_URI.into(), sender.into()), (ROOM_URI.into(), ROOM.into())];
        content
    }

    fn markdown(text: &str) -> Part {
        let body = Body::Single { content_type: "text/markdown;variant=GFM-MIMI".into(), content: text.into() };
        Part { body, ..Part::text("") }
    }

    /// The message ID is a hash of the whole encoding: getting the draft's one means getting its bytes.
    fn check(content: &Content, sender: &str, length: usize, id: &str) {
        let encoded = content.encode().unwrap();
        assert_eq!(encoded.len(), length);
        assert_eq!(message_id(sender, ROOM, &encoded, &content.salt), array::<32>(id), "{}", hex(&encoded));
        assert_eq!(&Content::decode(&encoded).unwrap(), content);
    }

    const ORIGINAL: &str = "017ce54837404c3696e0c747b985cb172716d0ed0a3d249ca63ace7d82a096f4";
    const REPLY: &str = "015354973c2b65ca937bf1e035ae53a5ab80e947afa43d46920d4202e5cc0b27";

    #[test]
    fn the_drafts_examples_get_the_drafts_message_ids() {
        let original = example(
            ALICE,
            "5eed9406c2545547ab6f09f20a18b003",
            markdown("Hi everyone, we just shipped release 2.0. __Good  work__!"),
        );
        check(&original, ALICE, 193, ORIGINAL);

        let mut reply = example(BOB, "11a458c73b8dd2cf404db4b378b8fe4d", markdown("Right on! _Congratulations_ 'all!"));
        reply.in_reply_to = Some(array(ORIGINAL));
        check(&reply, BOB, 200, REPLY);

        let mut heart = Part::text("\u{2764}");
        heart.disposition = disposition::REACTION;
        let mut reaction = example(CATHY, "d37bc0e6a8b4f04e9e6382375f587bf6", heart);
        reaction.in_reply_to = Some(array(ORIGINAL));
        check(&reaction, CATHY, 170, "0158c4288911e50a8f6be3f47746b6682f10fd91bc8c05557aa589a3157aff68");

        let mut edit = example(BOB, "b8c2e6d8800ecf45df39be6c45f4c042", markdown("Right on! _Congratulations_ y'all!"));
        (edit.replaces, edit.in_reply_to) = (Some(array(REPLY)), Some(array(ORIGINAL)));
        check(&edit, BOB, 234, "014028c0deddbdea56bec26172f6ede953d11024cb82b8192b5e2aea62d7fb47");

        let nothing = Part { body: Body::Null, ..Part::text("") };
        let mut delete = example(BOB, "0a590d73b2c7761c39168be5ebf7f2e6", nothing);
        (delete.replaces, delete.in_reply_to) = (Some(array(REPLY)), Some(array(ORIGINAL)));
        check(&delete, BOB, 166, "011d9efc78d04d4dcf4d82b07d5199bbef37011c1f0c7e004b6111c6dda504b4");

        let video = External {
            content_type: "video/mp4".into(),
            url: "https://example.com/storage/8ksB4bSrrRE.mp4".into(),
            expires: 0,
            size: 708_234_961,
            enc_alg: 1,
            key: bytes("21399320958a6f4c745dde670d95e0d8"),
            nonce: bytes("c86cf2c33f21527d1dd76f5b"),
            aad: Vec::new(),
            hash_alg: 1,
            content_hash: bytes("9ab17a8cf0890baaae7ee016c7312fcc080ba46498389458ee44f0276e783163"),
            description: "2 hours of key signing video".into(),
            filename: "bigfile.mp4".into(),
        };
        let part =
            Part { disposition: disposition::ATTACHMENT, language: "en".into(), body: Body::External(Box::new(video)) };
        let attachment = example(BOB, "18fac6371e4e53f1aeaf8a013155c166", part);
        check(&attachment, BOB, 272, "0176180c7d19a925021fe446d241134d05c38e0d999cdc0f39c391d2377ed9d1");
    }

    fn nested(levels: usize) -> Part {
        let part = Part::text("x");
        match levels {
            1 => part,
            _ => Part {
                body: Body::Multi { semantics: Semantics::ProcessAll, parts: vec![nested(levels - 1), part.clone()] },
                ..part
            },
        }
    }

    #[test]
    fn what_a_receiver_cant_trust_is_refused() {
        let content = Content::new(Part::text("hola"));
        let good = content.encode().unwrap();
        let refused = |bytes: &[u8]| assert!(matches!(Content::decode(bytes), Err(Error::Refused(_))), "{bytes:?}");

        // Something after it, something missing, and the same array with its length left open.
        refused(&[&good[..], &[0]].concat());
        refused(&good[..good.len() - 1]);
        refused(&[&[0x9f][..], &good[1..], &[0xff]].concat());
        // A field too many.
        refused(&[&[0x88][..], &good[1..], &[0]].concat());
        // Four levels of parts and no more.
        assert!(Content::new(nested(4)).encode().is_ok());
        assert!(Content::new(nested(5)).encode().is_err());
        // An extension's key twice, and one that is neither a number nor a text.
        let mut twice = content.clone();
        twice.extensions = vec![(7.into(), 1.into()), (7.into(), 2.into())];
        assert!(twice.encode().is_err());
        twice.extensions = vec![(Value::Bytes(vec![1]), 1.into())];
        assert!(twice.encode().is_err());
        // Keys are written in order whatever order they're given in.
        let mut unordered = content.clone();
        unordered.extensions = vec![("z".into(), 1.into()), (9.into(), 2.into())];
        let decoded = Content::decode(&unordered.encode().unwrap()).unwrap();
        assert_eq!(decoded.extensions[0].0, 9.into());
    }

    #[test]
    fn a_message_says_who_sent_it_or_nothing() {
        let group = [7; 16];
        let mut content = Content::new(Part::text("hola"));
        let unsigned = read(&content.encode().unwrap(), [1; 16], &group).unwrap().0;
        assert_ne!(unsigned, read(&content.encode().unwrap(), [2; 16], &group).unwrap().0);

        content.extensions = vec![(SENDER_URI.into(), user_uri([1; 16]).into())];
        let claimed = content.encode().unwrap();
        assert!(read(&claimed, [1; 16], &group).is_ok());
        assert!(read(&claimed, [2; 16], &group).is_err());
        content.extensions = vec![(ROOM_URI.into(), room_uri(&[8; 16]).into())];
        assert!(read(&content.encode().unwrap(), [1; 16], &group).is_err());
    }
}
