# 4. Group state and commit rules

The delivery service doesn't read MLS, so every rule about a group lives in the group itself and every client enforces it the same way.

## 4.1 Sigilo's MLS extensions

Values from the private-use range of the MLS Extension Types registry **[open]** register them:

| Value | Name | Where it goes | Content |
| --- | --- | --- | --- |
| `0xF5A1` | `sigilo_mailbox` | KeyPackage | `SigiloMailbox` (section 4.2) |
| `0xF5A2` | `sigilo_queue` | GroupContext | `SigiloQueue` (section 4.2) |
| `0xF5A3` | `sigilo_policy` | GroupContext | `SigiloPolicy` (section 4.3) |
| `0xF5A4` | `sigilo_rotation` | GroupInfo, only inside a Welcome | `SigiloRotation` (section 4.4) |

Every leaf MUST list these in its capabilities, and every group MUST require `sigilo_queue` and `sigilo_policy` with the `required_capabilities` extension.

## 4.2 Queue and mailbox

```
struct {
  opaque queue_id[16];
  opaque knock_key[32];   // random, chosen with the queue (section 4.8)
} SigiloQueue;
struct { opaque mailbox_id[16]; } SigiloMailbox;
```

- Every group has a `sigilo_queue` extension from epoch 0. Its `queue_id` names the queue where the group's envelopes go (05). Its `knock_key` doesn't change when members are removed, unlike everything in [02](02-key-derivation.md), so that a device with an out-of-date backup can still reach the group. Former members keep it: it hides join requests from the delivery service, it doesn't authenticate them.
- Every KeyPackage has a `sigilo_mailbox` extension with the mailbox of the device that published it. Whoever adds that device posts the Welcome there. The KeyPackage is signed by the device, so the directory can't redirect a Welcome to another mailbox.

## 4.3 Policy

```
enum { everyone(0), admins(1), (255) } PolicyActor;

struct {
  uint16      policy_version;        // 0 in this draft
  opaque      admins<V>;             // user_ids, 16 bytes each, sorted, no repeats
  PolicyActor add_members;
  PolicyActor remove_members;
  PolicyActor change_settings;
  uint32      disappearing_seconds;  // 0: messages don't disappear
  uint8       self_group;            // 1: a self group (01, section 1.5)
} SigiloPolicy;
```

A client that doesn't know `policy_version` MUST stop processing the group and ask the user to update, instead of guessing. Group names, avatars and other metadata travel inside the group as application messages; they aren't part of the policy.

## 4.4 Rotation epochs

An epoch is a **rotation epoch** if it is:

1. epoch 0, when the group is created;
2. created by a commit that removes a leaf, unless the same commit adds a leaf with the same `user_id` and `device_id` (a device replacing its own leaf); or
3. created by a commit that changes `sigilo_queue`.

At a rotation epoch, every member computes a new `rotation_secret`, and from it the new `resync_secret` and queue authorization key (02, section 2.3). The new key is registered with the delivery service as described in 05, section 5.6.

New members can't compute the `rotation_secret` of an epoch before they joined. Whoever adds a member MUST put it in the GroupInfo inside the Welcome:

```
struct {
  uint64 rotation_epoch;
  opaque rotation_secret<V>;
} SigiloRotation;
```

The GroupInfo uploaded to the queue's slot (section 4.6) MUST NOT include it. A new member can't check `rotation_secret` against anything. A wrong value from a malicious adder only keeps the new member from signing requests and resyncing, which the adder could cause anyway by not adding them.

## 4.5 Which commit wins

Clients process the queue in order. For each envelope that opens to a commit, a PrivateMessage commit or an external commit, against the client's current epoch `n`:

- the first **valid** commit for epoch `n` is applied, and the client moves to `n + 1`;
- any later commit for epoch `n` is stale and ignored.

A commit is valid if, and only if, all of these hold:

1. It is valid under RFC 9420, section 12.4.
2. Every leaf it adds or updates passes the credential checks of 01, section 1.3.
3. It respects the policy in force at epoch `n`, before the commit:
   - **Adding a user who isn't in the group:** allowed to `add_members`. With `admins`, the committer's `user_id` must be in `admins`.
   - **Adding a device of a user who is already in the group:** allowed if the committer is that same user (own devices add own devices, 01, section 1.7); otherwise as above.
   - **Removing a leaf:** allowed if the committer has the leaf's `user_id` (leaving, or removing one's own device); otherwise allowed to `remove_members`.
   - **Changing `sigilo_policy` or `sigilo_queue`:** allowed to `change_settings`. Only an admin may change `admins`, and the change can't leave `admins` empty while the group has members.
   - **Self group:** every leaf has the `user_id` of the group's creator.
   - **External commit:** valid only if it removes exactly one leaf and adds one leaf with that same `user_id` and `device_id`, that is, a device rejoining (section 4.6). Any other external commit is invalid.
   - **ReInit:** only an admin, and only to change the ciphersuite.
4. It doesn't both add a leaf and start a rotation epoch (section 4.4). Removing someone else's leaf, or changing `sigilo_queue`, goes in a commit of its own, without any `Add`. Otherwise the adder can't fill in `SigiloRotation`: the new epoch's exporter doesn't exist until the commit is built, and the Welcome with its GroupInfo is sealed in that same step.
5. It doesn't depend on anything outside the group: not the local clock, not local settings, not the directory. Every client must reach the same verdict from the same bytes **[open]** how to keep that true across SDK versions; `policy_version` is the start.

**Sending a commit.** After publishing a commit for epoch `n`, the client reads the queue up to the sequence number it got back (05, section 5.4). If no earlier valid commit for epoch `n` appears, its commit won: it merges the pending commit. Otherwise it discards the commit and retries on the new epoch, proposing again what is still needed. A client MUST recognize its own commit by the bytes it published, not by anything the MLS library reports about an incoming message: for a PrivateMessage, "this one is yours" rests on a sender index that any member can fake. It MUST NOT send anything in epoch `n + 1` before it knows its commit won (03, section 3.4).

## 4.6 Resync

- **Uploading the GroupInfo.** The committer of a winning commit uploads a GroupInfo for the new epoch, as a `group_info` envelope, to the queue's slot (05, section 5.5). Another member MAY upload one if it has processed the queue to its end and the slot looks older than its epoch. The slot keeps only the latest upload.
- **Rejoining.** A device whose cursor is older than the queue's retention (05 returns `cursor_expired`) downloads the slot, opens it with its `resync_secret` and sends an external commit that removes its old leaf and adds a fresh one (RFC 9420, section 12.4.3.2). The new leaf has a new encryption key and **the same signature key** and credential: the signature key is how the old leaf is recognized as the joiner's own.
- **When that fails.** If the slot doesn't open, a rotation happened while the device was away: someone was removed. The device asks the user's other devices, through the self group, to add it again with a Welcome. If none can, it sends a join request (section 4.8).
- MLS secret state is never restored from a backup (architecture, section 10). A restored device always rejoins with a fresh leaf.
- **Restoring a device.** The backup holds, for each device, its `device_id`, credential and signature key, and for each group its queue ID, knock key and rotation secret (architecture, section 10). The signature key is a long-term key, not epoch state. A restored client takes over one **lost** device and replaces its leaves with the external commit above. It MUST NOT take over a device that was stolen or is still in use: that one is revoked (01, section 1.6), and the restored client registers as a new device, which another of the user's devices adds, or a join request (section 4.8).
- A device that sees its own leaf removed by an external commit it didn't send MUST warn the user and stop using that group: someone else holds its signature key.

## 4.7 Moving to a new queue

A member who rotates the authorization key maliciously can lock the others out of the queue (05, section 5.6), and then they can't send the commit that would move them. In v0 the recovery is to create a new group with a new queue and add everyone again; the history stays on the devices. **[open]** a recovery that keeps the group.

## 4.8 Join requests

A join request asks a group to add a device that can't get back in by itself: its user has no other device in the group, and it can't take over the old leaf (the device was stolen, or the group rotated after the last backup entry). The new device needs the group's `queue_id` and `knock_key`, which it has from the backup, and an anonymous token.

```
struct {
  opaque user_id[16];
  opaque device_id[16];
  uint64 revoked_at;
  opaque signature<V>;                        // 01, section 1.6
} SignedDeviceRevocation;

struct {
  KeyPackage key_package;                     // a new device_id, credential signed by the user identity key
  SignedDeviceRevocation revocations<V>;      // the devices it replaces, if any
} JoinRequest;
```

It goes to the group's queue as a `join_request` envelope (03) with `knock` (05, section 5.4). A member that may add users under the policy (and remove them, when there are leaves to remove), and processes it, checks that all of these hold, and otherwise ignores it:

1. The KeyPackage passes 01, section 1.3, with the identity key this client **already pinned** for that `user_id`. Never a key it sees for the first time.
2. The `user_id` has a leaf in the group, or this client removed the user's last leaf **only because that device was revoked**, not to take the user out of the group.
3. The `device_id` isn't revoked and, as far as this client knows, was never in the group.

If they hold, the client shows its user who is asking and which devices the request replaces, and keeps the request until the user answers. **It MUST NOT add a device without that answer**: whoever holds a user's recovery key can send a join request. If the user declines, the request is dropped. If they accept, the client checks again, removes the leaves named in `revocations` (each signature verifies under the same identity key) in a commit of their own (section 4.5, rule 4), then adds the device, and shows the group that the user added a device. If another member got there first, the device is already in and the request is dropped.

## 4.9 Open questions

1. Deterministic validation across SDK versions (section 4.5).
2. Insider lockout and its recovery (section 4.7, and architecture section 8).
3. Whether a GroupInfo extension inside the Welcome is the right channel for `SigiloRotation`, or an application message after the Welcome. OpenMLS 0.9.2 supports the extension.
4. Last-writer-wins on the GroupInfo slot: a member that falls behind and uploads anyway leaves a stale GroupInfo until the next commit. Harmless for safety (an external commit against it is stale), but it delays resync.
