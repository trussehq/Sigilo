# 9. Backup

Each user has one **box**: a backup that devices add to and that only the recovery key, or a personal device, can read. A shared terminal backs up what it holds without being able to read the box, not even its own entries. The delivery service stores the box without knowing whose it is.

## 9.1 Keys

The **recovery key** is 32 random bytes, made on the user's first device and shown once, as words. Everything else comes from it, with `SigiloExpandWithLabel` (02, section 2.2) over HKDF-SHA256:

```
box_id    = SigiloExpandWithLabel(recovery_key, "box id",   "", 16)
hpke_seed = SigiloExpandWithLabel(recovery_key, "box hpke", "", 32)
read_seed = SigiloExpandWithLabel(recovery_key, "box read", "", 32)
```

- The **box key pair** is `DeriveKeyPair(hpke_seed)` with the HPKE configuration of the groups' X-Wing ciphersuite (02, section 2.1). Backups last years, so they're post-quantum too.
- The **read key** is the Ed25519 key pair whose private key is `read_seed` (RFC 8032, section 5.1.5). The delivery service stores only its public part.
- Every device that writes also has its own **writer key**, a random Ed25519 key pair used only for this box.

What each device gets (01, section 1.5; how a personal device gets a new one when the recovery key changes is in 9.6):

```
struct {
  opaque box_id[16];
  HPKEPublicKey box_public_key;
} BoxWriteAccess;                 // every device

struct {
  opaque box_id[16];
  opaque hpke_seed[32];
  opaque read_seed[32];
} BoxReadAccess;                  // personal devices only, never a shared terminal
```

A device that has `BoxReadAccess` registers writer keys, its own and those of the shared terminals it approves (01, section 1.4). A shared terminal set up by typing the recovery key derives the read key, registers its own writer key and then wipes both (01, section 1.5).

## 9.2 Entries

Every entry is sealed to the box key pair, so only a reader can open it:

```
enum {
  reserved(0), identity(1), device(2), group(3), history(4), file(5), settings(6),
  (255)
} BoxEntryType;

struct {
  BoxEntryType type;
  opaque slot[16];                 // what the entry stands for (section 9.3)
  opaque device_id[16];            // the writer
  uint64 counter;                  // grows with each entry this device writes
  opaque body<V>;
} BoxEntryTBS;

struct {
  BoxEntryTBS tbs;
  SigiloDeviceCredential credential;          // the writer's (01, section 1.3)
  SignaturePublicKey device_signature_key;
  opaque signature<V>;             // SigiloSignWithLabel(device signature key, "box entry", tbs)
} BoxEntry;
```

```
info       = "Sigilo v0 box entry" || box_id
aad        = entry_id                                   // 16 random bytes, chosen by the writer
(enc, ct)  = HPKE.Seal(box_public_key, info, aad, PaddedContent(BoxEntry))
blob       = version (0) || enc || ct
```

- `PaddedContent` is the one of 03, section 3.2. The blob is padded to a size of the **Padmé** scheme (at most 12 % larger), so the delivery service learns roughly how big an entry is but not its type.
- A reader verifies the credential under the identity key, the signature under `device_signature_key`, and ignores an entry that fails either.
- For each `(device_id, type, slot)`, the entry with the highest `counter` wins. A writer deletes the entries it replaced (section 9.5).

## 9.3 What goes in

| Type | Written by | `slot` | `body` | When |
| --- | --- | --- | --- | --- |
| `identity` | Personal devices | zeros | The identity private key. Valid only if it matches the `identity_key` of the credentials | When it changes |
| `device` | Each device, about itself | zeros | `device_id`, credential, signature private key | When it changes |
| `group` | Each device in the group | `queue_id` | `queue_id`, `knock_key`, `rotation_epoch`, `rotation_secret` (04) | At once, after every rotation epoch or queue move |
| `history` | The group's history writer (below) | First 16 bytes of `SHA-256("Sigilo v0 history" \|\| queue_id \|\| chunk number)` | Messages of the group: `message_id`, sender `user_id`, `sent_at`, content | The open chunk at most every 5 minutes while it changes, and when the app closes. A chunk closes at 256 KiB |
| `file` | Whoever writes the history of that message | The attachment ID | The decrypted attachment, its type and name | When it's sent or received |
| `settings` | Any device | Chosen by the host | Opaque to Sigilo | When they change |

- **Not in the box:** MLS epoch secrets, ratchets and HPKE private keys of leaves (architecture, section 10). Attachments larger than 20 MiB; their messages say the file wasn't backed up.
- **History writer.** One device per user and group writes its history, chosen in the self group: a personal device if the user has one. If it writes nothing for a day while another device of the user keeps receiving, the other takes over with the next chunk number it knows. Readers merge chunks by `message_id`, so overlaps cost space but lose nothing.
- **Stolen devices.** A device can write until its writer key is removed (section 9.5). Each history chunk says which device wrote it, and a reader shows chunks from a revoked device as such.

## 9.4 The quota

The host sets a quota per box (1 GiB by default), counted in padded bytes. The delivery service refuses a write that would exceed it.

- When the box passes 80 % of the quota, the client warns its user.
- To make room, a device deletes the **oldest `file` entries** first. History, keys and settings are never deleted to make room.
- A personal device can delete any entry. A shared terminal can delete only its own (section 9.5), so if it can't make room, it stops backing up files and tells its user.

A text message takes about 150 bytes in a chunk, so 1 GiB holds about 7 million. Files are what fill a box.

## 9.5 Delivery service API

Boxes live in the delivery service (05), next to queues and mailboxes. Requests are signed as in 05, section 5.3, with the key named below. Entries are objects in the host's object storage, reached through pre-signed URLs, as attachments are (05, section 5.8).

```
struct { opaque token<V>; opaque box_id[16]; SignaturePublicKey read_public_key; } CreateBox;   // not signed: the token pays
struct { opaque box_id[16]; SignaturePublicKey writer; } AddBoxWriter;                           // read key
struct { opaque box_id[16]; SignaturePublicKey writer; } RemoveBoxWriter;                        // read key; deletes nothing
struct { opaque box_id[16]; opaque entry_id[16]; uint64 size; } PutBoxEntry;                     // a writer key; returns an upload URL
struct { opaque box_id[16]; opaque entry_id[16]; } DeleteBoxEntry;                               // the writer key that wrote it, or the read key
struct { opaque box_id[16]; uint64 after_seq; uint16 max; } ListBox;                             // read key; returns (seq, entry_id, size)
struct { opaque box_id[16]; opaque entry_id[16]; } GetBoxEntry;                                  // read key; returns a download URL
struct { opaque box_id[16]; } DeleteBox;                                                          // read key; deletes everything
```

- A box that doesn't exist and a request signed with a key the box doesn't know both answer `bad_signature` (05, section 5.9). A writer key can only `PutBoxEntry` and delete what it wrote: `ListBox`, `GetBoxEntry`, `AddBoxWriter`, `RemoveBoxWriter` and `DeleteBox` take the read key only, and the read key doesn't write, so a device that holds only a writer key can add entries and nothing more.
- `PutBoxEntry` takes the room and the sequence number in one step. It answers `quota_exceeded` when the padded size would pass the quota, `malformed` when the entry is empty or larger than the entry limit (32 MiB by default), and `id_taken` for an `entry_id` the box has, or one deleted less than two days ago (05, section 5.8, "Deleting"). `AddBoxWriter` answers `quota_exceeded` when the box has its limit of writer keys (64 by default); adding one it has is not an error. A box takes 600 signed requests a minute.
- A writer that dies between `PutBoxEntry` and the upload leaves an entry whose object isn't there. A reader skips an entry whose download answers `404`, and fails the read on any other answer of the storage: a read that skipped what it couldn't fetch would hand back a box with entries missing, and a change of recovery key that copied it would lose them. A device that changes the recovery key (section 9.6) and fails before the new box is the user's deletes it, and doesn't leave it for `box_idle_expiry`.
- The delivery service knows which writer key wrote each entry, so it can enforce `DeleteBoxEntry`. It learns how many devices write to a box, not which ones.
- It keeps no time with entries, only the order (`seq`). A box with no write for `box_idle_expiry` (365 days by default) is deleted, so a user who stops using every device doesn't leave a backup forever. Every device that backs up keeps the box alive.
- Revoking a device (01, section 1.6): a reader removes its writer key and deletes its `device` and `group` entries.
- The rules of 05, section 5.10 apply: no box ID or writer key in any log, metric or trace.

## 9.6 Restoring and changing the recovery key

- **Restoring.** With the recovery key, a client derives the read key, lists and opens every entry, takes the identity key and the device and group entries, and rejoins its groups (04, section 4.6). For each group it tries the `rotation_secret` of every device's entry, newest `rotation_epoch` first: the one that opens the slot is current. A group none of them opens, because its queue key rotated after the last entry, is left for another member of the group to add the device to again.
- **Whose entries count.** A device with a writer key can write any entry, its own `identity` entry among them. A restore takes the first `identity` entry the box was given (the lowest `seq`) whose key matches the identity key of its credential, and then only the entries whose credentials carry that identity key and that user. It restores either a device named in a `device` entry, with the same keys, so that its old leaf in each group is replaced, or a new device of the user.
- **Changing the recovery key.** A personal device makes a new key and a new box, copies into it every entry the other devices wrote (entries keep their signatures; only the sealing changes), registers its own writer key there, writes its own entries again, and deletes the old box. Its counter goes on from where it was, so that what it writes outranks what it copied. Whoever had the old key can no longer read anything new, and a writer key of the old box (a lost device's) writes nowhere.
- **The other personal devices.** They keep writing to the old box, which is gone: the delivery service answers `BadSignature`. A personal device that gets that answer asks for the new access through the self group, as the identity key is asked for (01, section 1.5), with two more `SelfMessage`s:
  1. Kind 4, `BoxKeyRequest { device_id, public_key, signature }`: a fresh HPKE key pair as there, and an Ed25519 signature, with the identity key, over `"Sigilo v0 box key request" || user_id || device_id || len(public_key) || public_key` (lengths as 4 bytes, big-endian). Only a device that holds the identity key can sign it, so a shared terminal can't ask.
  2. Kind 5, `BoxKeyFor { device_id, kem_output, ciphertext, signature }`, from any personal device that reads the box and sees a request signed by the identity key from a device of the self group: `box_id || hpke_seed || read_seed` sealed to `public_key` (`info = "Sigilo v0 box key" || user_id || device_id`, the self group's ID as `aad`), signed with the identity key over `"Sigilo v0 box key" || user_id || device_id || len(kem_output) || kem_output || len(ciphertext) || ciphertext`. No one is asked: the identity key already says it is the user's.
  The device opens it with the private key it kept, checks the signature against the identity key pinned for its user, checks that the box answers to the read key (a device that is itself out of date answers with an access that is gone), registers its writer key and goes on in that box. An answer that fails any of these is dropped and the request stays.
- **Shared terminals.** A terminal can't read the box, so it can't get the access above, and its writer key isn't in the new box. When it gets `BadSignature` it makes a fresh writer key, keeps its private half (at most the last three) and sends `SelfMessage` kind 6, `BoxWriterRequest { device_id, writer_key }`. A personal device that reads the new box and sees `device_id` in the self group, and is the device the group authenticates as the sender of the request (a device asks for itself and for no other: any device of the self group can write anything in it), registers `writer_key` there and answers with kind 7, `BoxWriteFor { device_id, box_id, box_public_key, writer_key, signature }`, signed with the identity key over `"Sigilo v0 box writer" || user_id || device_id || len(box_id) || box_id || len(box_public_key) || box_public_key || len(writer_key) || writer_key` (lengths as 4 bytes, big-endian). The terminal checks the signature against the identity key pinned for its user and that `writer_key` is one of its own requests, goes on in that box with that key, and deletes the private keys of its requests. Nothing is sealed: a `BoxWriteAccess` is not secret, and the signature is what keeps another device of the self group from sending the terminal to a box of its own. A personal device that reads a box that is gone fails to register the key and doesn't answer. A terminal may write there from then on, and still can't read.
- **A user deleted by the host** (01, section 1.6): a device that sees its own user removed deletes the box if it has the read key. Otherwise the box expires with `box_idle_expiry`: nobody else can find it.

## 9.7 What this costs

- Whoever has the recovery key, or a personal device with `BoxReadAccess`, reads the whole history in the box, including what other devices wrote. A stolen personal device is that much worse than a stolen terminal; revoking it doesn't undo what it already read, and changing the recovery key protects only what comes next.
- Whoever has the recovery key can also add devices to the user's groups (04, section 4.6); the members see it.
- A personal device keeps at most the last three writer keys it registered for one device in a box (the number a terminal keeps of its requests) and takes older ones out with `RemoveBoxWriter`; a request it can't register (`quota_exceeded`, the box has its limit of writer keys; `malformed`, not a key) isn't answered, and the rest of the self group is read all the same. A compromised shared terminal can then hold three writer keys in the box until they are removed, and write to it with them, as any terminal can; it can't fill the box's writer slots so that the user's own devices find no place. The box doesn't say whose a writer key is: a personal device knows only the ones it registered itself.

## 9.8 Open questions

1. Padmé versus powers of two for entry sizes: Padmé wastes less of the quota and leaks a little more about size.
2. Whether `box_idle_expiry` should be shorter, given that the host can't find a deleted user's box.
3. The history writer handover (section 9.3), and whether a terminal's chunks should be merged into the personal device's later to save space.
