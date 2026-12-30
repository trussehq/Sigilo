# 3. Envelope

Everything the delivery service stores or forwards is an **envelope**: an MLS message encrypted a second time and padded to a fixed size. The delivery service sees the envelope's kind, its size bucket, when it arrives and which queue or mailbox it goes to. It doesn't see the group ID, the epoch, the sender or the MLS content type.

## 3.1 Kinds

```
enum {
  reserved(0),
  message(1),          // MLS PrivateMessage (application or commit), or a LeaveNotice (04, section 4.9)
  ephemeral(2),        // MLS PrivateMessage with short-lived application content
  external_commit(3),  // MLS PublicMessage carrying an external commit
  group_info(4),       // MLS GroupInfo with the ratchet_tree extension
  welcome(5),          // MLS Welcome
  join_request(6),     // JoinRequest (04, section 4.8)
  (255)
} EnvelopeKind;
```

| Kind | Outer secret (02) | Where it goes | Size buckets |
| --- | --- | --- | --- |
| `message` | `epoch_outer_secret` of the sender's epoch | A queue | 2^8 to 2^20 bytes |
| `ephemeral` | `epoch_outer_secret` of the sender's epoch | A queue, kept for seconds (05, section 5.4) | 2^8 to 2^10 bytes |
| `external_commit` | `resync_secret` | A queue | 2^8 to 2^20 bytes |
| `group_info` | `resync_secret` | The queue's GroupInfo slot, never the queue itself | 2^12 to 2^24 bytes |
| `welcome` | None (section 3.3) | A mailbox | 2^8 to 2^24 bytes |
| `join_request` | The queue's `knock_key` (04, section 4.2) | A queue, with `knock` | 2^12 to 2^16 bytes |

What a `message` envelope carries is an `MLSMessage`, or a `LeaveNotice` (04, section 4.9). The second starts with two zero octets, which is MLS's reserved protocol version and so no `MLSMessage`, and the delivery service sees no difference between them.

An `ephemeral` envelope carries an application message and nothing else: a commit, a proposal or a notice in one is ignored, because an envelope that expires would reach some members and not others. Each one uses up a generation of the sender's message ratchet, and a device that wasn't listening in the next minute never sees it, so the next message it does read from that sender can be many generations ahead. A client MUST accept a forward distance of at least 50 000 generations (the library's default is 1000), and SHOULD NOT keep ephemeral content: not in the history, not in a backup.

The buckets are powers of two. A sender uses the smallest bucket that fits. Application content above 48 KiB SHOULD go as an attachment, so ordinary messages stay in the small buckets; the larger buckets exist for commits and Welcomes of large groups, where post-quantum keys and ciphertexts add about 1.2 KB per node. A Welcome carries the whole ratchet tree, about 2.6 KB per leaf: it passes 1 MiB at about 400 leaves. A group has at most the policy's `max_leaves` (04, section 4.3). With 500 leaves, a Welcome is about 1.3 MB and a commit with a mostly blank tree stays under 1 MiB.

## 3.2 Encrypted envelopes

The envelope header has a fixed layout, so the sender can make the total size exactly a bucket:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | `version`, `0` |
| 1 | 1 | `kind` |
| 2 | 32 | `salt`, random |
| 34 | the rest | `ciphertext`, to the end of the frame |

The transport frames each envelope (05, section 5.2), so the ciphertext's length is the frame length minus 34.

```
struct {
  uint32 content_length;
  opaque content[content_length];
  opaque zeros[...];       // zero bytes up to the end
} PaddedContent;

aad        = version || kind || queue_id          // 1 + 1 + 16 bytes
ciphertext = AEAD.Seal(key, nonce, aad, PaddedContent)
```

- `key` and `nonce` come from the kind's outer secret and the envelope's `salt` (02, section 2.4).
- `content` is the TLS encoding of the `MLSMessage`, or of the `JoinRequest` for `join_request`. For `group_info`, it's the 8-byte, big-endian sequence number of the queue item that began the epoch (04, section 4.6; 0 if the sender doesn't know it) followed by an `MLSMessage` with a `GroupInfo` that MUST include the `ratchet_tree` extension.
- The zero padding makes `34 + |PaddedContent| + AEAD tag length` equal to the chosen bucket.
- `queue_id` in the `aad` binds the envelope to its queue, so the delivery service can't move it to another queue unnoticed.

A receiver MUST reject an envelope whose padding isn't all zeros or whose `content_length` points past the end of `PaddedContent`.

## 3.3 Welcome envelopes

A Welcome goes to the mailbox of a device that isn't in the group yet, so there's no shared secret for an outer layer. The MLS Welcome is already encrypted to the recipient's KeyPackage; the envelope only pads it:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | `version`, `0` |
| 1 | 1 | `kind`, `welcome` |
| 2 | the rest | `PaddedContent` with the `MLSMessage` carrying the Welcome |

The delivery service can see the `KeyPackageRef`s in the Welcome. On its own it can't link them to a device: only the directory knows which device published which KeyPackage, and the two services don't share data (architecture, section 4).

## 3.4 Receiving

- **`message` and `ephemeral`.** A client tries the `epoch_outer_secret` of its current epoch first, then those of the up to 3 previous epochs it keeps (02, section 2.7). An envelope that none of them opens comes from an epoch the device doesn't have: a branch that lost (04, section 4.5) or something too old. The client skips it and moves its cursor forward.
- **No future epochs.** A client MUST NOT send anything in epoch `n + 1` until it has read its own commit back from the queue and checked that it won (04, section 4.5). Since the queue has a total order, every envelope of epoch `n + 1` then comes after the commit that created it, and receivers never need a key they don't have yet.
- **`external_commit`.** Opened with the current `resync_secret`. An external commit that targets an older epoch is stale and is ignored like any losing commit.

## 3.5 What the delivery service checks

The delivery service can't decrypt envelopes. It MUST reject one whose `version` it doesn't know, whose `kind` isn't allowed for the operation (05), or whose total size isn't a bucket of its kind.

## 3.6 Open questions

1. `kind` is visible to the delivery service, which then knows when a group sends typing indicators or read receipts (`ephemeral`). The server needs some signal to expire them quickly. One alternative is a coarse TTL class on every envelope, with typing indicators sent rarely.
2. Whether 48 KiB is the right threshold for attachments (section 3.1).
3. Whether a Welcome should get an outer layer anyway, by HPKE to a key in the mailbox extension (04, section 4.2), to hide the `KeyPackageRef`s from the delivery service.
