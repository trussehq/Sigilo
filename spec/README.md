# Sigilo protocol specification

**Version:** v0, draft for the external design review. December 2026. Nothing here is implemented yet, and any part may change after the review.

This folder defines Sigilo's wire protocol: the message formats, the keys derived from each MLS group, the WebSocket and HTTP APIs, and how anonymous tokens are issued and redeemed. The goal is that someone can write a compatible client or server without reading Sigilo's code.

The design and its reasons are in [../docs/architecture.md](../docs/architecture.md). This folder says *what goes on the wire*; the architecture says *why*. Where they disagree, this folder is newer.

Everything in this folder is licensed under [CC BY 4.0](LICENSE), not under the AGPL, so anyone can implement it under any license.

## Documents

| # | Document | What it defines |
| --- | --- | --- |
| 1 | [Identity and device credentials](01-identity.md) | The user identity key, the device credential, approving a device, the self group |
| 2 | [Key derivation](02-key-derivation.md) | Every secret Sigilo derives from an MLS group, and the labels for signatures |
| 3 | [Envelope](03-envelope.md) | The outer encryption and padding of everything the delivery service carries |
| 4 | [Group state and commit rules](04-group-state.md) | Sigilo's MLS extensions, the rotation secret, which commits are valid, resync, join requests |
| 5 | [Delivery service API](05-delivery-api.md) | Queues, mailboxes, GroupInfo slots and attachments over WebSocket |
| 6 | [Directory API](06-directory-api.md) | Users, devices and KeyPackages over HTTP, and the policy webhook |
| 7 | [Anonymous tokens](07-anonymous-tokens.md) | Issuing and redeeming Privacy Pass tokens |
| 8 | [Calls](08-calls.md) | Call invitations, room names and media keys |
| 9 | [Backup](09-backup.md) | The box: keys from the recovery key, entries, quota and its API |
| 10 | [Message content](10-content.md) | What an application message says: MIMI content, its IDs and URIs |

Not in v0: history transfer between devices, attachments' content encryption by the SDK, ephemeral signals' content, key transparency. They come with the deliveries that use them.

## Conventions

- The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in [BCP 14](https://www.rfc-editor.org/info/bcp14) (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.
- Structures use the TLS presentation language with MLS's variable-length vectors (`<V>`, a QUIC-style varint length prefix), exactly as in [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html) section 2.1. The one exception is the envelope header ([03](03-envelope.md)), which has a fixed layout so its total size can be exact.
- `MLS-Exporter`, `ExpandWithLabel`, `SignWithLabel`, `KDF.Nh`, `AEAD.Nk` and `AEAD.Nn` are those of RFC 9420 for the group's ciphersuite.
- "Client" means one device running the Sigilo SDK. "Host" means the application that embeds Sigilo and runs its identity provider (for example ADAPTA).
- All identifiers that the delivery service sees are random, 16 bytes, chosen by clients, and never derived from an identity.
- Integers are big-endian.
- **[open]** marks a point for the design review. Section 18 of the architecture lists the main ones; each document lists its own at the end.

## Versioning

Every label below starts with `Sigilo v0`. A wire-incompatible change moves the whole protocol to the next version and changes every label, so a secret derived under one version can never be confused with one from another. Fields named `version` carry `0` for this draft.

Receivers MUST ignore unknown values in fields marked as extensible, and senders SHOULD include values from the GREASE set of RFC 9420 section 13.5 in those fields, so that parsers stay tolerant of future values.
