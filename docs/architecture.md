# Sigilo architecture

Status: design draft, December 2026. Nothing here is implemented yet. Items marked **[open]** still need to be checked or decided.

## 1. Goals

- End-to-end encrypted one-to-one and group messaging with MLS ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html)), several devices per user.
- A delivery service that doesn't learn who talks to whom: not in its database, not in its backups, not in its logs.
- Easy to put inside another product: the host app keeps its own identity provider, its own rules and its own UI.
- One container to run the server side, with Postgres and NATS next to it.

## 2. Non-goals

- Hiding traffic patterns from a global network observer (mixnets, cover traffic).
- Browser clients. If the server sends the client code on every page load, it can send a malicious version. Sigilo targets native clients.
- Federation between providers.

## 3. Threat model

| Adversary | What Sigilo protects |
| --- | --- |
| Someone who steals the database or a backup, or makes a data request | Message content, and who talks to whom. They find encrypted messages in queues with opaque IDs |
| The operator of the delivery service, reading what it stores | Same as above |
| The operator watching the delivery service while it runs | Content. Account identity, once anonymous tokens are in (roadmap step 3). Not IP addresses or timing: correlating connections in real time is possible |
| The directory operator | Content and conversations, except the first contact (section 6). It could try to add a device that the user doesn't own: key transparency and device approval exist to catch that (section 7) |
| Another member of a group | Nothing beyond what MLS gives: members see what is sent to the group |
| A stolen device | Its local database is encrypted with a key that the host app protects (section 8). Once the device is removed, MLS forward secrecy and post-compromise security apply |

## 4. Components

| Component | Knows | Storage |
| --- | --- | --- |
| **Directory** | Users (from the host's identity provider), their devices and KeyPackages. Later, the key transparency log | Postgres |
| **Token issuer** | Who asked for anonymous tokens, not where they are spent | Postgres (issuance counters only) |
| **Delivery service** | Queues with opaque IDs, hashes of per-epoch capabilities, encrypted messages | NATS JetStream |
| **Client SDK** | Everything, on the device | Local database, encrypted |

The three server roles can run as one binary, with the role chosen by configuration. **The directory and the delivery service never share a database or logs**, and the delivery service never receives an identity.

## 5. How messages travel

### First contact

1. Alice's device asks the directory for Bob's devices and their KeyPackages. The directory asks the host's policy webhook whether Alice may contact Bob.
2. Alice's device creates an MLS group. From the group's secret it derives the queue ID and the capability for the current epoch.
3. Alice's device sends an MLS Welcome to the mailbox of each of Bob's devices. Mailbox IDs are opaque too.

### Each message

The device encrypts the message with MLS and publishes it to the group's queue, presenting the capability for the current epoch. The delivery service stores only a hash of each capability. NATS JetStream gives the message a sequence number and pushes it over WebSocket to the connected devices. The message is deleted once every device has fetched it, or after a retention period. History lives on the devices and in the encrypted backup.

### Membership changes

Adding or removing a member or a device is an MLS commit:

- **One commit per epoch.** The delivery service accepts only one commit per epoch. NATS JetStream's `Nats-Expected-Last-Subject-Sequence` header rejects a publish if someone wrote first. The losing device processes the winner and redoes its own change. **[open]** Confirm this works as expected with the Rust NATS client.
- **Access moves with the epoch.** The commit carries the hash of the next epoch's capability, so a removed member loses access to the queue when the epoch changes.

### A device that falls behind

A device that was off for weeks may miss commits and stop understanding the group. It rejoins on its own with an MLS external commit (RFC 9420, section 12.4.3.2). This is the hardest part to get right, so it gets a chaos test suite from the start: devices that go offline, messages out of order, commits that collide.

### Removing a user

The host app tells an admin's device to remove the user from the groups. The capabilities for the current epoch and the user's anonymous tokens are invalidated.

### Calls

The SDK exposes the MLS exporter. The host derives the media encryption key from it and uses its own SFU (for example, LiveKit's end-to-end encryption). The room name is derived from the exporter too, and the call invitation travels as an MLS message. The SFU access token can be requested with an anonymous token. [Discord's DAVE protocol](https://daveprotocol.com/) solves the same problem, and Sigilo will follow its lead. **[open]** Check whether DAVE's design fits LiveKit.

## 6. What still leaks

- **First contact.** The directory learns, once, that Alice fetched Bob's keys. That is the price of letting the host apply rules such as "employees of company X can only message each other". Without that step, the host couldn't apply any rule.
- **Groups created by the host.** If the host keeps a server-side list of group members (for example "Downtown branch"), the host knows it. The alternative is that only an admin's client manages the group.
- **Live traffic.** While the delivery service runs, it sees connections, IP addresses, timing and volume. The guarantee is that none of this is stored.
- **Rules inside a group are enforced by clients.** The server can't stop a member from doing something inside a group, because it doesn't know who the members are. It controls who can get keys, and nobody can be added without keys. A modified client could still break an in-group rule such as "only admins start calls".

## 7. Devices and trust

- Each user can have several devices, and clients show the list of a contact's devices.
- A new device is approved by another device of the same user (QR code) or with the user's recovery key. The server alone can't add a device.
- **Key transparency (roadmap step 4):** the directory publishes devices in an auditable log ([AKD](https://github.com/facebook/akd)). Each client checks inclusion proofs and monitors its own user's history. To avoid "split views", the log's roots are published somewhere external. **[open]** Where to publish them.

## 8. Keys on the device and backup

- The SDK's local database is encrypted with a key that the **host app provides**. Sigilo doesn't decide how that key is protected. A shared terminal can wrap it with a PIN plus a secret held by the host's server. A personal device can use the OS keychain.
- **Backup:** encrypted with a recovery key that only the user has. Without that key and without any surviving device, history is lost. That's on purpose.

## 9. Anonymous tokens

The token issuer gives authenticated users anonymous tokens ([Privacy Pass, RFC 9576-9578](https://www.rfc-editor.org/rfc/rfc9578.html)). The delivery service accepts them without being able to link them to whoever asked for them. Tokens are used to open connections, to rate-limit, and to request call access. **[open]** Check the state of the Rust `privacypass` crate.

## 10. Extension points

| Extension point | What the host provides |
| --- | --- |
| Identity | An OIDC provider. The directory and the token issuer check its JWTs against its JWKS |
| Policy | A webhook: "may A fetch B's keys?", "may A create groups?". Without one, everyone may contact everyone |
| Key storage on the device | The key for the SDK's local database |
| Storage | Postgres, NATS JetStream, any S3-compatible object store for encrypted attachments |
| Calls | The SFU. The SDK provides the key material |

## 11. Building blocks

| Piece | License | Role |
| --- | --- | --- |
| [OpenMLS](https://github.com/openmls/openmls) | MIT | MLS, on the client and for parsing headers on the server |
| [NATS JetStream](https://docs.nats.io/nats-concepts/jetstream) | Apache-2.0 | Queues, ordering, WebSocket, retention |
| [AKD](https://github.com/facebook/akd) | MIT or Apache-2.0 | Key transparency |
| Privacy Pass | IETF standard | Anonymous tokens |

Every dependency has to be compatible with Sigilo's dual license (AGPL-3.0 and commercial). Permissive licenses are.

## 12. Prior art

- **[Air](https://github.com/phnx-im/air)** by Phoenix R&D, the authors of OpenMLS: an MLS messenger whose server keeps pseudonymous queues. It's the closest design. Sigilo takes ideas from it, not code: Air is AGPL and its copyright belongs to Phoenix R&D.
- **[DAVE](https://daveprotocol.com/)** by Discord: MLS for call keys, audited by Trail of Bits.
- **[Marmot](https://github.com/marmot-protocol/marmot)**: MLS over Nostr relays.
- **[SimpleX](https://github.com/simplex-chat/simplexmq)**: the strongest metadata protection among open messengers, without MLS.

## 13. Planned layout

```
spec/            wire protocol and API, versioned (CC BY 4.0)
crates/
  server/        directory + token issuer + delivery service (one binary, roles by config)
  client/        Rust SDK on OpenMLS
  client-tauri/  Tauri plugin
  client-ffi/    Kotlin and Swift bindings (uniffi), later
  proto/         shared types
deploy/          Dockerfile and an example compose file
tests/           chaos tests
```

The container image will be minimal (distroless), built for amd64 and arm64, signed with cosign and shipped with an SBOM.
