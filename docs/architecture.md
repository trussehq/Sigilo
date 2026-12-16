# Sigilo architecture

Status: design draft v0.2, December 2026. Nothing here is implemented yet. Items marked **[open]** still need to be checked or decided (section 18). The wire protocol is specified in [spec/](../spec/README.md) (v0); where the two differ, the spec is newer.

Changes from v0.1 are summarized in section 21.

## 1. Goals

- End-to-end encrypted one-to-one and group messaging with MLS ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html)), with several devices per user.
- A delivery service that doesn't learn who talks to whom. Not in its database, backups or logs, and as little as possible while it runs.
- Easy to put inside another product: the host app keeps its own identity provider, its own rules and its own UI.
- Simple to run: one container plus Postgres.

## 2. Non-goals

- Hiding traffic patterns from a global network observer (mixnets, cover traffic). An optional hardened mode reduces what the operator sees live (section 13).
- Browser clients. If the server sends the client code on every page load, it can send a malicious version. Sigilo targets native clients.
- Federation between providers.

## 3. Threat model

| Adversary | What Sigilo protects | What it doesn't |
| --- | --- | --- |
| Someone who steals the database or a backup, or makes a data request | Message content, who talks to whom, which device is in which group | How many queues exist and how much traffic each one had (sizes are padded) |
| The operator reading what the delivery service stores | Same as above | Same as above |
| The operator watching the delivery service live | Content. Identity: the delivery service never receives an account or device ID | IP addresses, timing, and **which connection reads which queues**. One connection's set of queues is a stable pseudonym, and two connections reading the same queue are in the same group (section 13) |
| The directory operator | Content, and the groups people are in | Each time someone fetches another user's keys (section 14). It can't add a device to a user: devices are signed by the user's identity key (section 5) |
| A member of a group | Nothing beyond MLS: members see what is sent to the group | A member can disrupt their own group (section 7) |
| A stolen device | Its local database is encrypted with a key the host app protects (section 10). After the device is removed, MLS forward secrecy and post-compromise security apply | Whatever the device could already read |

## 4. Components

| Component | Knows | Storage |
| --- | --- | --- |
| **Directory** | Users (from the host's identity provider), their identity keys, devices and KeyPackages. Later, the key transparency log | Postgres database A |
| **Token issuer** | Who asked for anonymous tokens, not where they are spent | Postgres database A (counters only) |
| **Delivery service** | Queues and mailboxes with opaque IDs, one public authorization key per queue, opaque envelopes, the latest encrypted GroupInfo per queue | Postgres database B (NATS JetStream later, section 16) |
| **Client SDK** | Everything, on the device | Local SQLite, encrypted |

The three server roles can run as one binary, with the role chosen by configuration. **The directory and the delivery service never share a database, credentials or logs.** The delivery service has no notion of users: it doesn't accept the host's JWTs at all.

## 5. Identity and devices

- **User identity key.** Each user has an Ed25519 identity key. It signs the credential of each of the user's devices, and it lives only on the user's trusted devices and in their encrypted backup. Clients pin a contact's identity key the first time they see it, and can compare it in person (QR or safety number). Key transparency comes later (section 17), but the credential format includes what it will need from the start.
- **Device credentials.** Each MLS leaf carries a device credential: an opaque user ID, a device ID and the device's signature key, signed by the user identity key. Clients reject leaves whose chain doesn't verify. **The directory can't add a device to anyone**, because it doesn't have the user's identity key.
- **Approving a new device.** An existing device signs the new device's credential after a QR code exchange. Without another device at hand, the recovery key restores the identity key from the backup (section 10), and the new device adds itself to the user's groups by external commit. The members see that the user added a device.
- **Self group.** Each user's devices form a private MLS group. It carries device approvals, settings, read state, and history transfer to a new device (section 10).
- **Own devices add own devices.** When a user gets a new device, one of their existing devices adds it to every group they're in. Other members never fetch that user's new KeyPackages, so the directory doesn't learn who shares groups with that user.

## 6. Transport envelope

Everything the delivery service carries is an opaque envelope (exact layout in [spec/03](../spec/03-envelope.md)):

```
struct {
  uint8  version;
  uint8  kind;            // message, ephemeral, groupinfo
  opaque ciphertext<V>;   // AEAD-encrypted MLSMessage, padded
} Envelope;
```

- **Outer encryption.** The MLS message is encrypted again with a key exported from the group, so the delivery service doesn't see the MLS header (group ID, epoch, content type). Without it, the server would see how often membership changes. External commits, which MLS sends unencrypted, use the group's resync key instead (section 7).
- **Padding.** Envelopes are padded to fixed sizes, powers of two from 256 bytes. Application content above 48 KiB goes as an attachment; the larger buckets, up to 1 MiB, exist for commits and Welcomes of large groups, where post-quantum keys add about 1.2 KB per node.
- **Encoding.** TLS presentation language (`tls_codec`), the same as MLS. Versioned, with GREASE values so that parsers stay tolerant of future fields.
- **No compression before encryption.** Compressed sizes leak content.

## 7. Queues and ordering

- **One queue per group**, with a random opaque ID. The delivery service gives each envelope a sequence number in that queue. That total order is the only consistency guarantee it provides.
- **The first valid commit wins.** The delivery service doesn't look at commits, since it can't read them. Every client processes the queue in order and applies the first commit that is valid for its current epoch. Later commits for the same epoch are stale, and every honest client ignores them the same way. A device that sent a losing commit sees it lose and retries on the new epoch. This keeps the server simple, and invalid commits from a buggy or malicious member don't break the group. Membership rules, such as "only admins add members", live in the group's MLS application data, and every client checks them on each commit. Validation depends only on the commit and the group, never on what one client has seen, and on the clock only within a bound ([spec/04](../spec/04-group-state.md), section 4.5); it must also stay deterministic across SDK versions **[open]**.
- **Cursors live on the client.** A device keeps the last sequence number it processed for each queue and asks for everything after it. The delivery service keeps no state per reader: no consumers, acknowledgments or read receipts. Otherwise it would store which devices read which queue.
- **Retention is time-based only.** Envelopes expire after a configurable age (30 days by default), or sooner with a per-envelope TTL (section 12). "Delete when every device has fetched it" is out: it needs per-device state.
- **Resync.** After each commit, the committer uploads the group's GroupInfo and ratchet tree, encrypted with the group's **resync key**. The delivery service keeps only the latest one per queue. A device that fell behind past retention downloads it and rejoins with an external commit (RFC 9420, section 12.4.3.2). The resync key comes from the group's **rotation secret**, which the members export at each epoch that removes someone, and which new members receive inside their Welcome ([spec/02](../spec/02-key-derivation.md), [spec/04](../spec/04-group-state.md)). So it rotates when someone is removed, and removed members can't rejoin. A device that missed that rotation catches up with its old queue key, for as long as the queue keeps things; past that, another member has to add it back.

## 8. Queue authorization

- Each queue has an Ed25519 **authorization key** derived from the group with the MLS exporter. The delivery service stores only the public key. Each publish or read request is signed over the request and a server-provided nonce. The server never sees a secret, so a database dump gives no access.
- **Rotation.** When a commit removes a member, the committer registers the next authorization key, signed with the current one. The server keeps the previous key for a short grace period, and for the queue's retention it still reads what was published before it was replaced, so a device that was off catches up and a removed member reads nothing new.
- **The trade-off.** The server can't tell a valid commit from an invalid one, so a malicious member could rotate the key and lock the others out. The lockout is visible, and the group recovers by moving to a new queue. **[open]** Look for a scheme without this weakness during the design review (for example, accepting a rotation only together with a proof bound to the new epoch).

## 9. KeyPackages and mailboxes

- Each device uploads a batch of one-time KeyPackages plus one last-resort KeyPackage. The directory hands each one-time KeyPackage out once and asks the device to refill when the stock runs low.
- **Exhaustion attacks.** The directory rate-limits fetches per requester, who is authenticated there. Once the stock is gone, it serves the last-resort KeyPackage.
- **Welcome messages** go to a per-device mailbox with an opaque ID. Creating a mailbox or a queue costs an anonymous token (section 13).

## 10. Keys on the device, backup and history

- **Local database.** OpenMLS state and history live in SQLite (`openmls_sqlite_storage`), encrypted with a key the **host app provides**. A shared terminal can wrap it with a PIN plus a secret the host's server holds. A personal device can use the OS keychain.
- **Backup.** It holds message history, attachments up to 20 MiB within a per-user quota, the user identity key, settings, each device's signature key, ID and credential, and for each group its queue ID, knock key and **rotation secret** (the resync key and the queue's authorization key both come from it, [spec/02](../spec/02-key-derivation.md)). It is encrypted to a public key, chunked, padded and stored in object storage.
- **The drop box.** The backup is a box that devices can only add to. A **256-bit random recovery key**, shown as words, yields three things: a box ID, an HPKE key pair and a read key. A device that backs up is given only the box ID and the HPKE **public** key. It encrypts every entry to that key and signs it, so a later entry replaces an earlier one and a stranger's is ignored. Listing, reading and deleting need the read key. A shared terminal can therefore back up its history and keys without being able to read the backup, not even its own entries. Personal devices can read it; shared terminals never. Format, quota and API: [spec/09](../spec/09-backup.md).
- **MLS secret state is never backed up or restored.** Restoring old epoch secrets could reuse keys and nonces. A restored device always starts with fresh leaves and joins its groups again: by external commit when it takes over a lost device and the backup's rotation secret is still current, otherwise through another member.
- **Join requests.** A device that can't get back in by itself, because it was its user's only one and was stolen, or the backup is out of date, knocks on the group's queue with a key that removals don't change. A member's app checks the signature against the identity key it pinned, and the device is added only after the member accepts ([spec/04](../spec/04-group-state.md), section 4.8).
- **What this costs.** It lets a restored device replace its own leaf ([spec/04](../spec/04-group-state.md), section 4.6). Whoever steals the backup and its recovery key can do the same: act in the group's queue, including rotating its key, and take a device's place without contacts seeing a new key. The replaced device does notice, and warns its user. The same backup already holds the identity key, which can sign any device.
- **History transfer.** A new device approved by an existing one receives the history directly through the self group (section 5), without the backup.
- **New members** don't see earlier history, which is the MLS default. Sharing it isn't in v1.

## 11. Calls

The SDK derives the media key from the MLS exporter, and the host's SFU (for example LiveKit with end-to-end encryption) carries the media. The key changes with every epoch, so someone who leaves stops hearing and someone who joins can't decrypt earlier media. Discord's [DAVE](https://daveprotocol.com/) does the same with MLS, and its design is the reference. The room name is derived from the exporter too, and the call invitation travels as an MLS message. Rotation works with LiveKit without cutting media if receivers get the key before senders use it ([spec/08](../spec/08-calls.md), section 8.3).

## 12. Ephemeral data

- **Ephemeral signals** (typing, read receipts, presence) are MLS application messages sent with a short TTL (`kind = ephemeral`). The delivery service drops them after seconds. Clients don't store them.
- **Disappearing messages** are a per-group setting kept in the group's application data. Clients delete expired messages, and the envelopes carry the same TTL on the server.

## 13. Abuse control and live linkability

- **Anonymous tokens** ([Privacy Pass](https://www.rfc-editor.org/rfc/rfc9578.html); the Rust `privacypass` crate exists) pay for creating resources: queues, mailboxes and attachment uploads. Everything else is limited per queue: rate, envelope size, total stored bytes. The delivery service needs no account to apply any of this.
- **What anonymous tokens don't fix.** One device reads all its queues over one connection, so the set of queues it reads is a stable pseudonym, and the IP address identifies it anyway. Tokens on connections would add little, which is why they cost a resource instead.
- **Hardened mode (optional).** One connection per queue, through a relay that hides the IP address ([Oblivious HTTP, RFC 9458](https://www.rfc-editor.org/rfc/rfc9458.html), or Tor), with batched polling instead of push. It costs latency, battery and connections. It's off by default, for deployments that consider the live operator a threat.

## 14. What still leaks

- **Key fetches.** Every time Alice fetches Bob's KeyPackages, the directory learns "Alice → Bob": at first contact and each time she adds him to a group, but not which group. The host's policy needs that request to be authenticated. New devices don't add to this (section 5).
- **Groups the host manages.** If the host keeps a server-side member list (for example "Downtown branch"), the host knows it. The alternative is that only an admin's client manages the group.
- **Live traffic** (section 13).
- **Sizes and counts.** Padded sizes, number of envelopes per queue and when they arrive.

## 15. Extension points

| Extension point | What the host provides |
| --- | --- |
| Identity | An OIDC provider. The directory and the token issuer check its JWTs against its JWKS |
| Policy | A webhook: "may A fetch B's keys?" and "how many tokens does A get?". Without one, everyone may contact everyone. Rules inside a group, such as who adds members, live in the group and every client enforces them |
| Removals | The host asks the directory to remove a user or a device; every client removes them from its groups and stops sending to them ([spec/01](../spec/01-identity.md), section 1.6) |
| Key storage on the device | The key for the SDK's local database |
| Storage | Postgres. Object storage that speaks S3 for attachments and backups |
| Calls | The SFU. The SDK provides the key material |

## 16. Storage backends

- **Postgres first.**
  - A per-queue counter, incremented in the same transaction as the insert, gives the order.
  - `LISTEN`/`NOTIFY` wakes the gateways.
  - Envelopes go in daily partitions, so retention is dropping old partitions.
  - It's one dependency that every host already knows how to run and back up.
- **NATS JetStream later**, behind the same storage trait, for deployments that outgrow Postgres. It already has per-message TTL, scheduling and atomic batches. Clients wouldn't talk to NATS directly: the gateway sits in front, so NATS never sees client addresses.
- The **gateway** (Rust: axum + tokio) terminates WebSocket. It checks envelope format, signatures and limits, and keeps no per-client state beyond the open connection.

## 17. Cryptography choices

| Choice | Decision | Why |
| --- | --- | --- |
| MLS ciphersuite | A hybrid post-quantum ciphersuite: X-Wing (ML-KEM-768 + X25519) with Ed25519 signatures, from `draft-ietf-mls-pq-ciphersuites` (supported by OpenMLS behind a feature flag) | Messages recorded today can't be decrypted by a future quantum computer. The ciphersuite is hard to change once groups exist. Signatures stay classical: they can't be broken retroactively, and ML-DSA keys are large. **[open]** The draft's code points may still change |
| Message content | The MIMI content format (`draft-ietf-mimi-content`, [spec/10](../spec/10-content.md)) | A standard body format costs nothing now and keeps interoperability possible later **[open]** stability of the draft |
| Key transparency | Follow the IETF KEYTRANS protocol (`draft-ietf-keytrans-protocol`). If it isn't stable in time, use AKD | A standard over one company's format |
| Hashes and AEADs | Those of the ciphersuite, through `openmls_libcrux_crypto` (libcrux, with formally verified primitives) | One crypto stack |

## 18. Open questions

1. Queue key rotation without the insider lockout (section 8).
2. Deterministic commit validation across SDK versions, with policy semantics versioned in the group context (section 7).
3. Stability of the PQ ciphersuite code points, and the migration path (MLS ReInit) when the RFC is published.
4. Stability of the MIMI content format.
5. Call key rotation: the transition before a sender switches keys (section 11).

## 19. Security invariants

Each one becomes an automated test or a CI check:

1. The delivery service's API has no field for a user or device identity.
2. Nothing the delivery service stores links two queues or two mailboxes: no per-reader state, no identity, no shared keys.
3. No log line, metric label or trace attribute contains a queue ID, mailbox ID, IP address or token. Test: run the integration suite with canary IDs and search every output for them.
4. The directory and the delivery service use different databases and credentials.
5. Epoch secrets, ratchets and MLS HPKE private keys are never written to the backup.
6. A leaf whose device credential isn't signed by the user identity key is rejected.
7. After a removal, the removed device can neither read nor write the queue.
8. Every envelope size is one of the padding sizes.
9. Every parser that touches network input is fuzzed.
10. Dependencies only use licenses from the allowlist. Copyleft dependencies would block the commercial license.
11. A device that was given only the drop box can't decrypt anything in the backup, its own entries included, and once its writer key is removed it can't add to it.
12. A join request is accepted only if it's signed under the identity key the member already pinned, and a person accepts it. A client never adds it on its own.
13. Two clients given the same group state and the same commit reach the same verdict, whatever each one pinned or learned about revocations, and with clocks up to a day apart. Test: replay one queue through clients with different local state.

## 20. Engineering practices

- **Code:** `#![forbid(unsafe_code)]` in Sigilo's crates; secrets in `zeroize`/`secrecy` types; constant-time comparisons; `clippy -D warnings`; pinned toolchain and a stated MSRV.
- **Tests:**
  - unit and property tests (`proptest`) for the client state machine;
  - **deterministic simulation** of devices, network and server with `turmoil`, to reproduce reordering, partitions, devices that sleep for weeks and colliding commits;
  - MLS interoperability test vectors;
  - fuzzing (`cargo-fuzz`) of every network parser;
  - integration tests against real Postgres;
  - benchmarks of commit cost per group size.
- **Formal models** before the external review: TLA+ for ordering and resync; ProVerif or Tamarin for queue authorization and token unlinkability.
- **Supply chain:** `cargo-deny` (licenses, advisories, duplicate versions), `cargo-vet`, Renovate. Signed tags. The container image is signed with cosign, carries SLSA provenance and an SBOM, and aims at reproducible builds.
- **Observability without metadata:** counters and histograms with no ID labels; logs with an allowlist of fields; no IP addresses, including in the reverse proxy.
- **Decisions** are recorded as short ADRs in `docs/adr/`.

## 21. Roadmap

0. **Specification v0 and design review.** Write the envelope, API and key derivations in `spec/`, and have an external cryptographer review this design. The review runs alongside the first code, and nothing is released before it.
1. **Core.**
   - First a walking skeleton: two devices, one group, Postgres, end to end.
   - Then the formats that are hard to change later: envelope, user identity key and device credentials, PQ ciphersuite, content format.
   - Directory with the policy webhook; first-valid-commit ordering; resync; self group.
   - Simulation, fuzzing and canary tests from the start.
2. **Devices and media:** host-provided key storage, backup and history transfer, attachments, calls, ephemeral signals and disappearing messages.
3. **Abuse control without identity:** anonymous tokens for creating resources, per-queue limits, optional hardened mode.
4. **Verifiable:** key transparency, reproducible builds, the formal models.
5. **Code audit**, then 1.0.

Optional later: the NATS JetStream backend, the Kotlin/Swift bindings.

**What changed from v0.1:**
- The delivery service no longer uses NATS consumers or deletes messages "once every device fetched them". Both would store which devices read which queue.
- It no longer enforces one commit per epoch, so it doesn't need to see the epoch.
- Device approval is now cryptographic, through the user identity key, instead of a promise.
- New since v0.1: outer encryption and padding; Postgres first; the post-quantum ciphersuite; ephemeral TTLs; the security invariants.
- Anonymous tokens moved from "every connection" to "creating resources", because one connection's set of queues already identifies it.

## 22. Building blocks

| Piece | License | Role |
| --- | --- | --- |
| [OpenMLS](https://github.com/openmls/openmls) (with `openmls_libcrux_crypto`, `openmls_sqlite_storage`) | MIT | MLS on the client |
| Postgres | PostgreSQL license | Directory and queues |
| [NATS JetStream](https://docs.nats.io/nats-concepts/jetstream) (later) | Apache-2.0 | Queues at scale |
| [`privacypass`](https://crates.io/crates/privacypass) | MIT | Anonymous tokens |
| [AKD](https://github.com/facebook/akd) or a KEYTRANS implementation | MIT or Apache-2.0 | Key transparency |
| [`turmoil`](https://crates.io/crates/turmoil) | MIT | Deterministic simulation |

## 23. Prior art

- **[Air](https://github.com/phnx-im/air)** by Phoenix R&D, the authors of OpenMLS: an MLS messenger whose server keeps pseudonymous queues and splits what the delivery and queuing services know. It's the closest design. Sigilo takes ideas from it, not code: Air is AGPL and its copyright belongs to Phoenix R&D.
- **[DAVE](https://daveprotocol.com/)** by Discord: MLS for call keys, audited by Trail of Bits.
- **[Marmot](https://github.com/marmot-protocol/marmot)**: MLS over Nostr relays.
- **[SimpleX](https://github.com/simplex-chat/simplexmq)**: the strongest metadata protection among open messengers, without MLS.
- **The MLS architecture ([RFC 9750](https://www.rfc-editor.org/rfc/rfc9750.html))** on delivery services and ordering.

## 24. Planned layout

```
spec/            wire protocol and API, versioned (CC BY 4.0)
crates/
  server/        directory + token issuer + gateway + delivery (one binary, roles by config)
  client/        Rust SDK on OpenMLS
  client-tauri/  Tauri plugin
  client-ffi/    Kotlin and Swift bindings (uniffi), later
  proto/         envelope and shared types
deploy/          Dockerfile and an example compose file
sim/             deterministic simulation (turmoil)
fuzz/            fuzz targets
docs/adr/        architecture decision records
```
