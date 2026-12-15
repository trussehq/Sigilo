# 2. Key derivation

Every secret Sigilo needs beyond MLS itself is derived from the group with the MLS exporter, or from a secret the exporter produced. Nothing is negotiated with a server, and the delivery service only ever sees public keys.

## 2.1 Primitives

- Inside a group, `KDF`, `Hash`, `AEAD` and the signature scheme are those of the group's ciphersuite. Sigilo groups use a hybrid post-quantum ciphersuite: X-Wing (ML-KEM-768 + X25519) with Ed25519 signatures, from `draft-ietf-mls-pq-ciphersuites` **[open]** the exact suite and its code point, which the draft may still change.
- Outside a group (identity keys, request signatures, queue authorization keys), the signature scheme is Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html), pure).

## 2.2 Sigilo's KDF label

```
struct {
  uint16 length;
  opaque label<V>;     // "Sigilo v0 " + Label
  opaque context<V>;
} SigiloKDFLabel;

SigiloExpandWithLabel(Secret, Label, Context, Length) =
    KDF.Expand(Secret, SigiloKDFLabel, Length)
```

It mirrors `ExpandWithLabel` of RFC 9420, section 8, with another prefix, so no Sigilo derivation can produce the same input as one inside MLS.

## 2.3 Secrets exported from a group

`queue_id` is the group's current queue (04, section 4.2).

| Secret | Derivation | Changes | Used for |
| --- | --- | --- | --- |
| `epoch_outer_secret` | `MLS-Exporter("Sigilo v0 outer", queue_id, KDF.Nh)` | Every epoch | The outer encryption of `message` and `ephemeral` envelopes (03) |
| `rotation_secret` | `MLS-Exporter("Sigilo v0 rotation", queue_id, KDF.Nh)`, taken at the group's latest **rotation epoch** | At each rotation epoch (04, section 4.4) | The two secrets below |
| `resync_secret` | `SigiloExpandWithLabel(rotation_secret, "resync", "", KDF.Nh)` | With `rotation_secret` | The outer encryption of `external_commit` and `group_info` envelopes (03) |
| `queue_auth_seed` | `SigiloExpandWithLabel(rotation_secret, "queue auth", queue_id, 32)` | With `rotation_secret` | The seed of the queue's authorization key (section 2.6) |
| Call secrets | See [08](08-calls.md) | Every epoch | Media keys |

`epoch_outer_secret` follows the epoch, so a member removed in epoch `n` can't read the outer layer of anything sent in a later epoch. `rotation_secret` survives across epochs on purpose: a device that fell behind past the queue's retention still needs it to find and rejoin its group (04, section 4.6). It changes only when someone is removed.

## 2.4 Per-envelope keys

Every envelope carries a random 32-byte `salt` (03). With the envelope's secret `S` (`epoch_outer_secret`, `resync_secret` or the queue's `knock_key`):

```
key   = SigiloExpandWithLabel(S, "envelope key",   salt, AEAD.Nk)
nonce = SigiloExpandWithLabel(S, "envelope nonce", salt, AEAD.Nn)
```

Every device of the group encrypts under the same `S` without coordinating. A fresh key per envelope removes the limits that random nonces under one key would impose. A salt collision has probability below 2^-128 for 2^64 envelopes.

## 2.5 Signatures outside MLS

```
struct {
  opaque label<V>;     // "Sigilo v0 " + Label
  opaque content<V>;
} SigiloSignContent;

SigiloSignWithLabel(SignatureKey, Label, Content) =
    Signature.Sign(SignatureKey, SigiloSignContent)
SigiloVerifyWithLabel(VerificationKey, Label, Content, SignatureValue) =
    Signature.Verify(VerificationKey, SigiloSignContent, SignatureValue)
```

| Label | Signed with | Over | Defined in |
| --- | --- | --- | --- |
| `device credential` | The user identity key | `DeviceCredentialTBS` | 01, section 1.3 |
| `device revocation` | The user identity key | `DeviceRevocationTBS` | 01, section 1.6 |
| `host removal` | The directory's host removal key | `HostRemovalTBS` | 01, section 1.6 |
| `box entry` | A device signature key | `BoxEntryTBS` | 09, section 9.2 |
| `request` | A queue or mailbox authorization key | `SignedRequestTBS` | 05, section 5.3 |
| `queue key rotation` | The current queue authorization key | `RotateQueueKeyTBS` | 05, section 5.6 |

## 2.6 Queue authorization key

The queue authorization key is the Ed25519 key pair whose private key is `queue_auth_seed`, used as the 32-byte seed of RFC 8032, section 5.1.5. Every member can compute it; the delivery service stores only the public key. Signing a request proves membership in the current rotation of the group, not who the member is.

## 2.7 What clients keep

- The `epoch_outer_secret` of the last **4** epochs, to decrypt envelopes that other members sent before they saw a commit (03, section 3.4). Older ones MUST be deleted.
- The current `rotation_secret`, and the previous one until the new authorization key is registered (05, section 5.6).
- Secrets are kept in the SDK's encrypted local database and wiped from memory after use (`zeroize`).

## 2.8 Open questions

1. Whether to use the component-scoped exporter of `draft-ietf-mls-extensions` instead of raw labels, once it's stable.
2. The window of 4 epochs (section 2.7): enough for concurrent senders, small enough to limit how long a removed member's outer key stays useful.
3. Whether the outer layer should also hide the envelope `kind` from the delivery service (03, section 3.6).
