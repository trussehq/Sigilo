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
| `0xF5A5` | `sigilo_profile` | GroupContext, optional | `SigiloProfile` (section 4.3) |
| `0xF5A6` | `sigilo_last_seen` | LeafNode | `SigiloLastSeen` (section 4.5) |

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
  opaque      only_users<V>;         // user_ids, 16 bytes each, sorted; if not empty, no other user can join
  opaque      host_removal_key<V>;   // the directory's (06, section 6.8); empty: the host can't remove anyone
  uint16      max_leaves;            // 0: no limit; hosts SHOULD use 500 or less (03, section 3.1)
} SigiloPolicy;

struct {
  opaque name<V>;                    // UTF-8
  opaque avatar<V>;                  // an attachment reference (05, section 5.8); empty: none
} SigiloProfile;
```

- A client that doesn't know `policy_version` MUST stop processing the group and ask the user to update, instead of guessing.
- A one-to-one conversation is a group whose `only_users` holds its two users, so neither can add a third. `only_users` is set at epoch 0 and never changes.
- The group's name and picture are in `sigilo_profile`, in the GroupContext, so a member who joins later, by Welcome or by external commit, has them. Other metadata travels as application messages.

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
2. Every leaf it adds or updates carries `sigilo_last_seen`, passes checks 1 and 2 of 01, section 1.3, and its `identity_key` is the one in the group's other leaves of the same `user_id`, if there are any. Checks 3 and 4 aren't part of validity: they depend on what each client has seen (01, section 1.3).
3. It respects the policy in force at epoch `n`, before the commit:
   - **Adding a user who isn't in the group:** allowed to `add_members`. With `admins`, the committer's `user_id` must be in `admins`. With `only_users`, only those users.
   - **Size:** after the commit, the group has at most `max_leaves` leaves, if set.
   - **Adding a device of a user who is already in the group:** allowed if the committer is that same user (own devices add own devices, 01, section 1.7); otherwise as above.
   - **Removing a leaf:** allowed if the committer has the leaf's `user_id` (removing one's own device), or if the commit carries a proof for that leaf (below), one of which is the leaf's own word that it leaves (section 4.9); otherwise allowed to `remove_members`.
   - **Changing `sigilo_policy`, `sigilo_queue` or `sigilo_profile`:** allowed to `change_settings`, in a commit that carries the one `GroupContextExtensions` proposal and nothing else. Only an admin may change `admins`; the new list is sorted, without repeats, and names at least one user who has a leaf before the commit. `only_users`, `self_group`, `host_removal_key` and `policy_version` can't change, and nothing in a self group's policy can. Until queue moves (section 4.7) and profiles are implemented, a commit that changes anything but `sigilo_policy` is invalid.
   - **Self group:** every leaf has the `user_id` of the group's creator.
   - **External commit:** valid only if it adds exactly one leaf, the group already has a leaf of that `user_id` (with the same `identity_key`, rule 2), and it removes either nothing (a user adding a device, section 4.6) or the one leaf with the same `user_id` and `device_id` (a device rejoining, section 4.6). Any other external commit is invalid.
   - **ReInit:** only an admin, and only to change the ciphersuite.
4. It doesn't both add a leaf and start a rotation epoch (section 4.4). Removing someone else's leaf, or changing `sigilo_queue`, goes in a commit of its own, without any `Add`. Otherwise the adder can't fill in `SigiloRotation`: the new epoch's exporter doesn't exist until the commit is built, and the Welcome with its GroupInfo is sealed in that same step.
5. It doesn't depend on anything outside the group: not local settings, not the directory, not what this client has seen, and the local clock only within the bound below. Every client must reach the same verdict from the same bytes **[open]** how to keep that true across SDK versions; `policy_version` is the start.

**Removal proofs.** A commit that removes leaves under rule 3 without `remove_members` carries, as its `authenticated_data`:

```
enum { reserved(0), revocation(1), host_removal(2), leave(3), (255) } RemovalProofType;

struct {
  uint32           leaf_index;     // in the tree before the commit
  RemovalProofType type;
  uint64           at;             // revoked_at or removed_at
  opaque           signature<V>;
} RemovalProof;

struct { RemovalProof proofs<V>; } SigiloCommitData;
```

A `revocation` verifies as a `DeviceRevocationTBS` (01, section 1.6) built from the leaf's `user_id` and `device_id` and `at`, under the `identity_key` in the leaf's credential. A `host_removal` verifies as a `HostRemovalTBS` with the leaf's `user_id`, its `device_id` or all zeros, and `at`, under the policy's `host_removal_key`, and the leaf's credential has `issued_at` not after `at`. A `leave` is the signature of the leaf's `LeaveNotice` (section 4.9), with `at` zero. All three depend only on the commit and the group.

**Unused devices.** Every leaf carries the time its device last updated it:

```
struct { uint64 at; } SigiloLastSeen;   // seconds since the Unix epoch, by the device's clock
```

- A device refreshes it with an update commit at least every 7 days while it runs, which also renews its leaf keys.
- Any member MAY remove a leaf whose `at` is more than 365 days behind its own clock. Receivers accept that removal if `at` is more than 364 days behind theirs: the same one-day bound as below.
- The removed device's user sees it. If the device comes back, the user's other devices or the recovery key add it again (01, section 1.7; section 4.6).

**The clock.** RFC 9420 has every receiver check the lifetime of each KeyPackage a commit adds against its own clock, and OpenMLS does. The same commit can then be valid for the adder and invalid for a member who processes it days later or whose clock is ahead, and the group splits. Sigilo bounds that instead of removing the check:

- KeyPackages have a lifetime of 84 days, from 2 days before they're made to 82 days after. (OpenMLS's default starts 1 hour before, which under the next rule would leave a new KeyPackage unusable for most of its first day.)
- An adder MUST NOT use a KeyPackage whose `not_before` is less than one day behind its clock, or whose `not_after` is less than 31 days ahead (queue retention plus one day). The directory doesn't hand out one outside that window (06, section 6.6).
- So every member whose clock is within one day of the adder's, processing the commit before it leaves the queue, reaches the same verdict.
- A client that rejects a commit **only** for a lifetime MUST NOT treat it as stale: it stops processing that group, keeps its cursor and tells its user to fix the device's clock.
- When joining from a Welcome or a GroupInfo, a client skips the lifetime check of the leaves already in the tree (RFC 9420, section 7.3): a leaf added long ago keeps its KeyPackage's lifetime until it commits.

**Sending a commit.** After publishing a commit for epoch `n`, the client reads the queue up to the sequence number it got back (05, section 5.4). If no earlier valid commit for epoch `n` appears, its commit won: it merges the pending commit. Otherwise it discards the commit and retries on the new epoch, proposing again what is still needed. A client MUST recognize its own commit by the bytes it published, not by anything the MLS library reports about an incoming message: for a PrivateMessage, "this one is yours" rests on a sender index that any member can fake. It MUST NOT send anything in epoch `n + 1` before it knows its commit won (03, section 3.4).

## 4.6 Resync

- **Uploading the GroupInfo.** The committer of a winning commit uploads a GroupInfo for the new epoch, as a `group_info` envelope, to the queue's slot (05, section 5.5). Another member MAY upload one if it has processed the queue to its end and the slot looks older than its epoch. A few of the members that apply someone else's external commit SHOULD look at the slot a little later and upload one if the slot holds nothing, something that doesn't open, or a GroupInfo of an epoch before theirs: the device that joined may fail before it uploads, and the next external commit would be built on a GroupInfo of the epoch before and lose. The device that joined uploads at once, so a member that looks waits some seconds first. Each member decides for itself, by chance and without telling the others, so that about five look however large the group is (every member of a group of five or fewer): uploading from every member would write the same GroupInfo, which grows with the group, once for each member. The slot keeps only the latest upload. A `group_info` envelope starts with the sequence number of the queue item that began its epoch (03, section 3.1): the commit that was merged for a member, and the device's own external commit for the device that joined. A client keeps that number for its epoch (0 on the wire if it doesn't know it: a device that joined with a Welcome and has read no commit since). Two GroupInfos of the same epoch with different numbers are of different branches, and the queue's order says which one the group took: the smaller. A member that reads an external commit it can't apply, which is stale, treats it like the other external commits above: it looks at the slot a little later, and the slot is old for it if it holds a GroupInfo of its own epoch with a larger number.
- **Rejoining.** A device whose cursor is older than the queue's retention (05 returns `cursor_expired`) downloads the slot, opens it with its `resync_secret` and sends an external commit that removes its old leaf and adds a fresh one (RFC 9420, section 12.4.3.2). The new leaf has a new encryption key and **the same signature key** and credential: the signature key is how the old leaf is recognized as the joiner's own.
- **Knowing the external commit won.** The device can't read the commit that may have beaten its own (it is under the outer secret of an epoch the device doesn't have), so it can't check that it won the way section 4.5 asks. Until something another device sent opens with the device's epoch secrets, which proves that device is in the same epoch, the device keeps its commit as unconfirmed. If it reads something it can't open in that time, it downloads the slot: a GroupInfo of its own epoch whose number is smaller than the number of its own commit is of the branch that won, and the device rejoins from it, with a new external commit. The check runs when the device has read something it couldn't open, not before it sends: a message it sends in an epoch that lost is lost, and so is whatever the device sends before it has read anything.
- **When that fails.** A device that missed a rotation reads its way to the new queue key with the old one (05, section 5.6). If it can't, because the delivery service no longer takes its key, or because it is past retention and the slot doesn't open, someone was removed while it was away for too long. The device sends a `ReAdd` message to the user's self group (01, section 1.5) and its other devices, which are up to date in the group, put it back: one commit that removes the device's old leaf and adds a new one for the same `user_id` and `device_id`, from a KeyPackage of the device that it claims from the directory. That commit isn't a rotation: the old leaf is replaced by a leaf of the same device (section 4.4). The Welcome goes to the device's mailbox. A device that already has the group accepts a Welcome for it only if the Welcome's sender is a device of its own user and the queue is the same, and then drops the old state of the group; its history stays. If no other device of the user can, it sends a join request (section 4.8).
- MLS secret state is never restored from a backup (architecture, section 10). A restored device always rejoins with a fresh leaf.
- **Restoring a device.** The backup holds, for each device, its `device_id`, credential and signature key, and for each group its queue ID, knock key and rotation secret (architecture, section 10). The signature key is a long-term key, not epoch state. A restored client takes over one **lost** device and replaces its leaves with the external commit above. It MUST NOT take over a device that was stolen or is still in use: that one is revoked (01, section 1.6), and the restored client joins as a new device, as below.
- **Adding a device with the recovery key.** A new device of a user who has the recovery key and no other device at hand opens each group's slot with the `resync_secret` from the backup and sends an external commit that only adds its own leaf. It's valid while the user still has a leaf in the group (section 4.5). If the user's other device was stolen, the new one then removes that leaf with its revocation as proof. Members see that the user added a device. A shared terminal set up this way wipes the recovery key afterwards (01, section 1.5).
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
2. The `user_id` has a leaf in the group, or this client removed the user's last leaf **only because that device was revoked**, not to take the user out of the group or because the host removed the user.
3. The `device_id` isn't revoked and, as far as this client knows, was never in the group. What a client knows is every device it has seen as a leaf of the group, and every device named by a revocation it verified.

If they hold, the client shows its user who is asking and which devices the request replaces, and keeps the request until the user answers. **It MUST NOT add a device without that answer**: whoever holds a user's recovery key can send a join request. If the user declines, the request is dropped, and so is any later request of the same device for that group: the device can't tell a no from silence, and asks again. If they accept, the client checks again, removes the leaves named in `revocations` (each signature verifies under the same identity key) in a commit of their own (section 4.5, rule 4), then adds the device, and shows the group that the user added a device. If another member got there first, the device is already in and the request is dropped.

## 4.9 Leaving a group

A member can't commit its own removal (RFC 9420, section 12.4), so it says it leaves and another member commits. The policy has no say in it: whoever wants to leave, leaves. A `Remove` proposal would be the MLS way to say it, but a proposal is only good for the epoch it was made in, and a device that leaves isn't there to make it again. So the device signs a statement of its own, which stays good while its leaf does:

```
struct {
  opaque group_id<V>;
  opaque encryption_key<V>;          // of the leaf that leaves
} LeaveTBS;

struct {
  uint16 version = 0;                // MLS's reserved version: not an MLSMessage (03, section 3.1)
  uint32 leaf_index;
  opaque signature<V>;               // SignWithLabel(leaf signature key, "leave", LeaveTBS)
} LeaveNotice;
```

The statement names the leaf by its encryption key, so it can't take the same device out again after it comes back with a new leaf.

A device that leaves:

1. Refuses if its user is the only admin among the members, other users remain and some action is left to admins: someone else has to be made an admin first (section 4.5, rule 3).
2. Takes the user's other devices out of the group, in an ordinary commit (the committer has the leaves' `user_id`). A user leaves with all their devices, and each of those sees its leaf removed and stops using the group.
3. If it is now the only leaf, it deletes the group's state and is done: there is nobody to tell.
4. Otherwise it sends the group a `LeaveNotice` in a `message` envelope, and once the queue has it, deletes the group's state: it sends and reads nothing more. The history is the app's to keep or drop.

A member that reads a notice checks the signature against the leaf at `leaf_index`, keeps it, and tells the user. It keeps it through later epochs, for as long as a leaf with that encryption key is in the tree. **A member MUST NOT send a message to the group, or add anyone to it, while such a leaf is there: it commits the removal first**, with the notice's signature as the proof (section 4.5). Any member MAY also commit it at any other time. So nothing said after a member has read the notice can be read by the device that left, nobody has to decide who commits, and nobody has to watch for it. Two members who commit at once race like any two commits (section 4.5), and the one that loses reads that there is nothing left to do.

Until some member commits it, the leaf stays in the tree and the queue's key doesn't rotate; the device that left has already deleted its secrets. A notice lives in the queue for its retention (05, section 5.4). If no member reads it in that time, the leaf stays until someone with the right removes it, or as an unused device (section 4.5, "Unused devices").

A device can't leave its self group (01, section 1.5). The user's `user_id` stays in `admins` after the user leaves; whoever hands over the role can take it off the list in the same change.

## 4.10 Open questions

1. Deterministic validation across SDK versions (section 4.5), and whether the one-day clock bound is enough.
2. Insider lockout and its recovery (section 4.7, and architecture section 8).
3. Whether a GroupInfo extension inside the Welcome is the right channel for `SigiloRotation`, or an application message after the Welcome. OpenMLS 0.9.2 supports the extension.
4. Last-writer-wins on the GroupInfo slot: a member that falls behind and uploads anyway leaves a stale GroupInfo until the next commit. Harmless for safety (an external commit against it is stale), but it delays resync.
5. A leave that no member reads within the queue's retention leaves a leaf nobody will take out on its own (section 4.9). Keeping the notice somewhere that doesn't expire, such as next to the GroupInfo slot, would close that.
6. How a device that sent an external commit knows it won, without reading the commit that may have beaten it (it is under an outer secret the device can't derive). The check in section 4.6 needs the slot to hold the GroupInfo of the branch that won: if the member that committed is offline and none of the members picked to look reads the stale commit, the slot keeps the device's own, and the device finds out the next time a commit of the group puts a GroupInfo there. A member can make a device rejoin for nothing by putting a GroupInfo with a smaller number in the slot (see item 2). A device that can't be sure sends its first message before the check, and that message is lost if the device lost.

