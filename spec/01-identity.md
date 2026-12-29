# 1. Identity and device credentials

Sigilo's identities are signed by the user, not vouched for by the server. The directory stores identity keys and credentials, but it can't produce a valid one: it doesn't hold any user's identity key.

## 1.1 Identifiers

| Identifier | Size | Chosen by | Known to |
| --- | --- | --- | --- |
| `user_id` | 16 bytes, random | The directory, when the host user first registers | The directory, and the members of the user's groups (it's in the credential) |
| `device_id` | 16 bytes, random | The device | Same as `user_id` |
| Host subject (the `sub` of the host's JWT) | Whatever the host uses | The host | The directory only. It never appears in MLS or in the delivery service |

The directory keeps the mapping between the host subject and `user_id`. No other component stores it.

## 1.2 User identity key

- Each user has one **identity key**, an Ed25519 key pair (the signature scheme of the group's ciphersuite).
- The private key lives on the user's trusted devices (section 1.5) and in their encrypted backup. It never reaches a server.
- The public key is published in the directory (06, section 6.3), next to the `user_id`.
- Clients **pin** a contact's identity key the first time they see it. A change is shown to the user as a security warning, like a changed safety number. Users can compare a contact's identity key in person, as a QR code or as a 60-digit safety number **[open]**: the exact safety-number derivation, probably the one of Signal's fingerprint format applied to the identity key and `user_id`.

## 1.3 Device credential

Each MLS leaf carries a credential of the type `sigilo_device` (value `0xF5A0`, from the private-use range of the MLS Credential Types registry **[open]** register a value with IANA):

```
struct {
  opaque user_id[16];
  opaque device_id[16];
  SignaturePublicKey identity_key;
  uint64 issued_at;          // seconds since the Unix epoch
  opaque signature<V>;
} SigiloDeviceCredential;

struct {
  opaque user_id[16];
  opaque device_id[16];
  SignaturePublicKey identity_key;
  SignaturePublicKey device_signature_key;
  uint64 issued_at;
} DeviceCredentialTBS;
```

- `signature = SigiloSignWithLabel(identity_key, "device credential", DeviceCredentialTBS)` (02, section 2.5).
- `device_signature_key` is the `signature_key` of the `LeafNode` that carries the credential. It isn't repeated in the credential: the verifier takes it from the leaf, so a credential can't be moved to another leaf.

A client MUST reject a leaf, a KeyPackage or a GroupInfo signer whose credential fails any of these checks:

1. `credential_type` is `sigilo_device`.
2. `signature` verifies under `identity_key` over a `DeviceCredentialTBS` built from the credential's fields and the leaf's `signature_key`.
3. `identity_key` is the one the client has pinned for `user_id`, or, the first time, the one the directory returned for `user_id` (it's pinned from then on).
4. The device isn't revoked or removed (section 1.6).

Checks 1 and 2 depend only on the bytes. Checks 3 and 4 depend on what this client has seen, so two members can disagree on them:

- **Before using a KeyPackage or joining a group**, a client applies all four. It's its own decision.
- **When processing a commit**, only checks 1 and 2 decide whether it's valid (04, section 4.5); otherwise members could split the group. If a leaf that a commit adds fails check 3, the client applies the commit, warns its user that the contact's identity key changed, and sends nothing more to that group until the user accepts the new key. If it fails check 4, the client applies the commit and removes the leaf (section 1.6). A `user_id` seen for the first time in a commit is pinned with the identity key of its leaf.

Every leaf MUST list `sigilo_device` in its capabilities, and every group MUST require it with the `required_capabilities` extension, so a member with another credential type can't be added.

## 1.4 Approving a new device

A new device `N` of a user who already has a device `A`:

1. `N` signs in to the host, registers with the directory (06, section 6.2) and learns its `user_id`. It generates its MLS signature key pair and a `device_id`.
2. `N` shows a QR code with:

   ```
   struct {
     uint8 version;             // 0
     opaque user_id[16];
     opaque device_id[16];
     SignaturePublicKey device_signature_key;
   } DeviceApprovalRequest;
   ```

3. `A` scans it and checks that `user_id` is its own. The user confirms on `A`. `A` builds and signs `N`'s `SigiloDeviceCredential` and uploads it to the directory.
4. `N` downloads its credential, generates KeyPackages with it and uploads them (06, section 6.5).
5. `A` adds `N` to the user's self group (section 1.5), and then to every other group the user is in (section 1.7).

`N` MUST take the identity key to pin from **its own leaf in the self group's Welcome**, not from the directory. The Welcome comes end to end from `A`, so a directory that returned a forged identity key to `N` can't make `N` accept it: `A` would never add a leaf whose credential isn't signed by the real identity key.

If the user has no device left, the recovery key opens the backup, which holds the identity private key and the signature keys of the user's devices. The restored client takes over a lost device (04, section 4.6). If that device was stolen, or the user is setting up one more device, it generates new keys, signs its own new credential and adds itself to each group by external commit (04, section 4.6); the members see it. Where that isn't possible, it sends a join request (04, section 4.8). The backup is defined in [09](09-backup.md).

## 1.5 Self group

- Each user's devices form a **self group**: an ordinary Sigilo group (with its own queue) whose policy allows only leaves with the creator's `user_id` (04, section 4.3). A client MUST reject a commit to its self group that adds a leaf with another `user_id`.
- A device joins the self group only from a Welcome whose group says `self_group = 1`, whose only admin and only user is its own `user_id`, and whose leaves are all of that user. A device has one self group; it refuses a second. A Welcome for any other group is refused until the device has joined the self group, because until then it has no identity key pinned for its own user (section 1.4); the user's other devices add it to those groups afterwards (section 1.7).
- It carries device approvals, settings, read state and, later, history transfer. Its application messages are

  ```
  struct {
    uint8 kind;
    opaque body<V>;
  } SelfMessage;
  ```

  with `kind` 1 = `ReAdd`, whose body is

  ```
  struct {
    opaque group_id<V>;
    opaque device_id[16];
  } ReAdd;
  ```

  A device that can't read `group_id` any more (04, section 4.6) sends it, for itself: a device that gets one ignores it unless `device_id` is the device the group authenticates as its sender (the MLS credential of the message, not the field), because every device of the self group can write every message in it and a device that is put back in a group loses the state it had there. Any other device of the user that is in `group_id` and sees `device_id` in the self group, not revoked, answers it. Two answers make two commits, and the device keeps the later Welcome. A request that can't be answered at once (no KeyPackage, a lost commit) isn't kept: the device asks again.
- **Trusted devices.** When approving `N`, the user says whether `N` is a personal device or a shared terminal. Only to a personal device MAY another device send the identity private key, in a self-group application message. A shared terminal keeps only its own credential, so it can't approve devices. It adds to the backup but can't read it (09): it receives the box ID and public key, never the recovery key. A terminal that is set up by typing the recovery key, because the user has no other device, MUST wipe it and the identity key once its credential is signed. A compromised terminal could capture both at that moment, so approving it from another device (section 1.4) is preferred. The identity key can't just be a self-group message: every device in the self group reads every message of it, shared terminals included. So the device that wants it asks first, and the answer is sealed to a key only that device holds:

  1. The device makes a fresh HPKE key pair (the group's ciphersuite) and sends `SelfMessage` kind 2, `IdentityRequest { device_id, public_key }`, to the self group. It keeps the private key until it gets an answer, and keeps at most the last three. A device asks for itself: every device of the self group reads and can write every message in it, shared terminals included, so a device that gets a request ignores it unless `device_id` is the device the group authenticates as its sender (the MLS credential of the message, not the field).
  2. A trusted device shows the user that device `device_id` asks for the identity key. If the user says it's a personal device, the trusted device seals the 32-byte seed of the identity key with HPKE (single-shot, base mode) to `public_key`, with `info = "Sigilo v0 identity key" || user_id || device_id` and the self group's ID as `aad`, and sends `SelfMessage` kind 3, `IdentityKeyFor { device_id, kem_output, ciphertext }`.
  3. The device opens it with the private key it kept. It keeps the key only if it's the one pinned for its user, and then deletes the private keys of its requests. Every other device of the self group sees the request and the ciphertext and can open nothing.
  4. If the user says no, the trusted device sends `SelfMessage` kind 8, `IdentityDeclined { device_id, public_key, signature }`, with the `public_key` of the request it declines and `signature` an Ed25519 signature, by the identity key, over `"Sigilo v0 identity declined" || user_id || device_id ||` the 4-byte big-endian length of `public_key` `|| public_key`. A device that gets one whose signature doesn't verify under the identity key pinned for its user drops it: a shared terminal reads the self group and can't silence a request. The other trusted devices stop showing that request. The device `device_id` drops it, and the private keys of all its requests, only if it holds the private key of `public_key` (so that a no played again, or put under another key, stops nothing), and stops asking. A device that asks again later asks with a new key, and that is a new request.

  A device that gets no answer asks again, and each time waits twice as long as the time before (it MAY give up at some point and tell its user): a request stays in the self group's queue for the queue's retention, so a trusted device that is off for a few days still hears it, and asking at a fixed pace would only fill every device's database. The request a trusted device hasn't answered is in its memory only: one that restarts before its user answers hears the next asks. A request sent while the no was on its way MAY be ignored for a short time after it.

  A trusted device holds the identity key in its encrypted database so it can approve other devices (section 1.4). A shared terminal never asks, and never keeps it.

## 1.6 Revoking a device and removing a user

A trusted device revokes another by publishing to the directory:

```
struct {
  opaque user_id[16];
  opaque device_id[16];
  uint64 revoked_at;
} DeviceRevocationTBS;
```

signed with `SigiloSignWithLabel(identity_key, "device revocation", DeviceRevocationTBS)`. The directory serves the revocations with the device list (06, section 6.4).

The host can also remove a user, or one device of a user, when its own rules say so: an employee who leaves, a terminal taken out of service. The directory signs the removal with its **host removal key** and publishes it (06, section 6.8):

```
struct {
  opaque user_id[16];
  opaque device_id[16];   // all zeros: every device of the user
  uint64 removed_at;
} HostRemovalTBS;
```

signed with `SigiloSignWithLabel(host_removal_key, "host removal", HostRemovalTBS)`. It covers the devices whose credential has `issued_at` not after `removed_at`, so a user who comes back with new devices isn't removed again.

A client that learns of a revocation or a host removal that covers a leaf in one of its groups:

1. MUST NOT send application messages to that group until the leaf is gone;
2. removes the leaf in a commit of its own, with the revocation or removal as proof (04, section 4.5), unless another member's commit removes it first; any member may, whatever the policy says;
3. MUST NOT add that device again.

The host can only remove this way: it can't add anyone or read anything. A directory that misuses the key can take people out of their groups, and they see it. **[open]** how fast clients learn revocations of their contacts' devices: today, when they fetch the device list; key transparency (later) makes it auditable.

## 1.7 Own devices add own devices

When a user gets a new device, one of their existing devices adds it to each of their groups with an ordinary `Add` commit. Each device also compares, from time to time, the user's devices in the self group with the user's leaves in each group, and adds any device that is missing and not revoked: one that was off when a Welcome expired, for example. An adder that finds no usable KeyPackage for a device (04, section 4.5) keeps the add pending and tries again later. Other members never fetch that user's new KeyPackages, so the directory doesn't learn who shares groups with that user. The other members' clients accept the `Add` because the new leaf's credential chains to the identity key they already pinned for that `user_id`.

## 1.8 Open questions

1. Safety-number derivation (section 1.2).
2. Registering `sigilo_device` and the extension types of 04 with IANA, or keeping them in the private-use range.
3. Whether a trusted device may also hand the key on without asking the user each time (a setting such as "my personal devices are always trusted"); today every transfer needs the user's yes (section 1.5).
4. Propagation of revocations to contacts before key transparency exists (section 1.6).
