//! spec/05: the delivery service's frames and requests.

use tls_codec::{TlsDeserialize, TlsDeserializeBytes, TlsSerialize, TlsSize, VLBytes};

pub const MAX_FRAME: u32 = (1 << 24) + 1024;

#[derive(Debug, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Hello {
    pub version: u8,
    pub nonce: [u8; 32],
    pub max_frame_size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
#[repr(u8)]
pub enum RequestType {
    CreateQueue = 1,
    Publish = 2,
    Fetch = 3,
    Subscribe = 4,
    Unsubscribe = 5,
    PutGroupInfo = 6,
    GetGroupInfo = 7,
    RotateQueueKey = 8,
    CreateMailbox = 9,
    PostWelcome = 10,
    FetchMailbox = 11,
    CreateAttachment = 13,
    Knock = 14,
    CreateBox = 15,
    AddBoxWriter = 16,
    RemoveBoxWriter = 17,
    PutBoxEntry = 18,
    DeleteBoxEntry = 19,
    ListBox = 20,
    GetBoxEntry = 21,
    DeleteBox = 22,
    GetAttachment = 23,
}

#[derive(Debug, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct ClientFrame {
    pub request_id: u64,
    pub request_type: RequestType,
    pub body: VLBytes,
    pub signature: VLBytes,
}

#[derive(TlsSize, TlsSerialize)]
pub struct SignedRequestTbs {
    pub nonce: [u8; 32],
    pub request_id: u64,
    pub request_type: RequestType,
    pub body: VLBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
#[repr(u8)]
pub enum Status {
    Ok = 0,
    Malformed = 1,
    BadSignature = 2,
    UnknownMailbox = 4,
    BadToken = 5,
    IdTaken = 7,
    EnvelopeRejected = 8,
    /// The device's cursor is older than what the queue keeps (spec/05 §5.4).
    CursorExpired = 9,
    NotFound = 10,
    /// Too many envelopes in the window (spec/05 §5.9).
    RateLimited = 11,
    /// The queue or mailbox has no room left (spec/05 §5.9).
    QuotaExceeded = 12,
    Internal = 254,
}

#[derive(Debug, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Response {
    pub request_id: u64,
    pub status: Status,
    pub body: VLBytes,
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct CreateQueue {
    pub token: VLBytes,
    pub queue_id: [u8; 16],
    pub auth_public_key: VLBytes,
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Publish {
    pub queue_id: [u8; 16],
    pub envelope: VLBytes,
    pub expires_in: u32,
}

/// Also the body of `FetchMailbox`, with the mailbox ID as `id`.
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Fetch {
    pub id: [u8; 16],
    pub after_seq: u64,
    pub max: u16,
}

#[derive(Debug, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Item {
    pub seq: u64,
    pub received_at: u64,
    pub envelope: VLBytes,
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Items {
    pub items: Vec<Item>,
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct CreateMailbox {
    pub token: VLBytes,
    pub mailbox_id: [u8; 16],
    pub mailbox_public_key: VLBytes,
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct PostWelcome {
    pub mailbox_id: [u8; 16],
    pub envelope: VLBytes,
}

#[derive(Clone, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct RotateQueueKeyTbs {
    pub queue_id: [u8; 16],
    pub new_auth_public_key: VLBytes,
}

/// Signed as a request with the current key, and `rotation_signature` too (spec/05 §5.6).
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct RotateQueueKey {
    pub tbs: RotateQueueKeyTbs,
    pub rotation_signature: VLBytes,
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct PutGroupInfo {
    pub queue_id: [u8; 16],
    pub envelope: VLBytes,
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct GetGroupInfo {
    pub queue_id: [u8; 16],
}

/// Not signed: the token pays (spec/05 §5.4). The envelope is a `join_request`.
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Knock {
    pub token: VLBytes,
    pub queue_id: [u8; 16],
    pub envelope: VLBytes,
}

/// `size` is the padded size, a power of two (spec/05 §5.8).
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct CreateAttachment {
    pub token: VLBytes,
    pub attachment_id: [u8; 16],
    pub size: u64,
    pub expires_in: u32,
}

/// The answer to `CreateAttachment`: URLs pre-signed for the object storage.
#[derive(Debug, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct AttachmentUrls {
    pub upload_url: VLBytes,
    pub download_url: VLBytes,
}

/// Not signed and free: knowing the ID gives the right to read (spec/05 §5.8).
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct GetAttachment {
    pub attachment_id: [u8; 16],
}

/// The answer to `GetAttachment`.
#[derive(Debug, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct AttachmentUrl {
    pub download_url: VLBytes,
}

/// Signed with the queue key. `Unsubscribe` has the same body (spec/05 §5.4).
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Subscribe {
    pub queue_id: [u8; 16],
    pub after_seq: u64,
}

/// What the server sends on its own to a subscriber: a `Response` with `request_id = 0` and this as its body.
#[derive(Debug, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct Push {
    pub queue_id: [u8; 16],
    pub item: Item,
}

/// Not signed: the token pays (spec/09 §9.5).
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct CreateBox {
    pub token: VLBytes,
    pub box_id: [u8; 16],
    pub read_public_key: VLBytes,
}

/// `AddBoxWriter` and `RemoveBoxWriter`, signed with the read key.
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxWriter {
    pub box_id: [u8; 16],
    pub writer: VLBytes,
}

/// Signed with a writer key. The answer is a [`BoxUrl`] to upload the entry to.
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct PutBoxEntry {
    pub box_id: [u8; 16],
    pub entry_id: [u8; 16],
    /// The padded size of the blob.
    pub size: u64,
}

/// `DeleteBoxEntry` (the writer that wrote it, or the read key) and `GetBoxEntry` (the read key).
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxEntryRef {
    pub box_id: [u8; 16],
    pub entry_id: [u8; 16],
}

/// Signed with the read key. The answer is [`BoxListings`].
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct ListBox {
    pub box_id: [u8; 16],
    pub after_seq: u64,
    pub max: u16,
}

/// Signed with the read key.
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct DeleteBox {
    pub box_id: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxListing {
    pub seq: u64,
    pub entry_id: [u8; 16],
    pub size: u64,
}

#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxListings {
    pub entries: Vec<BoxListing>,
}

/// The answer to `PutBoxEntry` (an upload URL) and to `GetBoxEntry` (a download URL).
#[derive(TlsSize, TlsSerialize, TlsDeserialize, TlsDeserializeBytes)]
pub struct BoxUrl {
    pub url: VLBytes,
}
