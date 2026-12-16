# Sigilo

**End-to-end encrypted messaging where your own server can't tell who is talking to whom.**

Sigilo is a delivery service plus a client SDK for group messaging over [MLS (RFC 9420)](https://www.rfc-editor.org/rfc/rfc9420.html), built on [OpenMLS](https://github.com/openmls/openmls). It is built to go inside other products. You run the server next to your app, your app talks to it through the SDK, and the server delivers encrypted messages without learning who is in each conversation.

> **Status: early development. Do not use in production.** There's a first skeleton: devices create a group, add each other and exchange messages through the delivery service. What is implemented and what isn't is in [docs/implementation-status.md](docs/implementation-status.md). It hasn't had its external security review, which we will publish before the first release we consider usable.

## Trying it

```
cargo test -- --include-ignored   # SIGILO_TEST_DATABASE_URL: an empty Postgres database; SIGILO_TEST_S3_*: scripts/test-store.sh
```

The end-to-end test is in [crates/client/tests](crates/client/tests/end_to_end.rs). The server has no anonymous tokens yet, so it only starts with `SIGILO_DEV_NO_TOKENS=1`.

## Why

Most self-hosted chat servers record who is in each conversation and who sent each message, and when, even when the content is end-to-end encrypted. That social graph ends up in the database, the backups and the logs. A stolen backup or a data request exposes it. Sigilo's delivery service never learns it.

## What the server knows

| Part | Knows | Doesn't know |
| --- | --- | --- |
| Delivery service: stored data, backups, logs | Padded, encrypted envelopes in queues with opaque IDs | Who owns each queue, who talks to whom, which device reads which queue |
| Delivery service: while running | Connections, IP addresses, timing, and which connection reads which queues | Account or device identity: it never receives one |
| Directory | Users, their devices and public keys, and when someone fetches someone else's keys | Messages, groups, whether a conversation continues |

The directory learns when Alice fetches Bob's public keys: when she starts talking to him, and when she adds him to a group, but not which group. That's also where your application applies its own rules about who may contact whom. The full list of what still leaks is in [docs/architecture.md](docs/architecture.md#14-what-still-leaks).

## Pieces

- **Directory:** users, their identity keys, devices and MLS KeyPackages. Each device is signed by its user's identity key, so the directory can't add one. Later it also keeps a key transparency log.
- **Token issuer:** anonymous tokens ([Privacy Pass](https://www.rfc-editor.org/rfc/rfc9578.html)) that pay for creating queues, mailboxes and uploads, so abuse can be limited without knowing who is behind a request.
- **Delivery service:** a total order of opaque envelopes per queue, on Postgres. It never parses MLS: clients apply the first valid commit, and devices that fall behind rejoin from an encrypted GroupInfo.
- **Client SDK (Rust):** groups, transport, recovery, a post-quantum hybrid ciphersuite, and history through backup or device-to-device transfer.

All three server roles can run as one binary in one container. The directory and the delivery service never share a database or logs.

## How it fits into your system

| Extension point | What your system decides |
| --- | --- |
| Identity | Who the user is. Any OIDC provider works: the directory checks its JWTs against the provider's JWKS |
| Policy | A webhook that answers "may A fetch B's keys?" and "how many tokens does A get?" |
| Removals | Who leaves: your system asks the directory to remove a user or a device, and every client takes them out of its groups |
| Key storage on the device | How the SDK's local database key is protected, for example with a PIN plus a secret your server holds |
| Storage | Postgres (two databases: directory and delivery), any S3-compatible store for attachments and backups |
| Calls | Your own SFU (for example LiveKit) carries the media; the room name and the media keys come from the group ([spec/08](spec/08-calls.md), not implemented yet) |

The full design is in [docs/architecture.md](docs/architecture.md).

## Roadmap

0. **Specification and design review:** an external cryptographer reviews the design while the first code is written. Nothing is released before that review.
1. **Core:** delivery service, client SDK, directory, one-to-one and group chat, user identity keys, a post-quantum ciphersuite. Nothing stored reveals who talks to whom.
2. **Devices and media:** key storage provided by the host app, backup and history transfer, attachments, calls, disappearing messages.
3. **Abuse control without identity:** anonymous tokens, per-queue limits, an optional hardened mode.
4. **Verifiable:** key transparency, reproducible builds, formal models.
5. **Code audit**, then 1.0.

## Out of scope

- Hiding traffic patterns from someone who watches the network (mixnets, cover traffic).
- A browser client. A server that sends the code on every page load can send a malicious version, so Sigilo targets native clients.
- Federation between providers. The IETF's MIMI work needs a hub that knows each room's participants, which is what Sigilo avoids.

## License

Sigilo is dual-licensed:

- **[AGPL-3.0](LICENSE), for everyone.** You can use, modify and run it for free, commercial use included, as long as you follow the AGPL. If you distribute software that includes Sigilo, or let people use a modified Sigilo over a network, you must offer them the complete source code under the AGPL.
- **A commercial license** if you want to ship Sigilo inside closed-source software. See [COMMERCIAL.md](COMMERCIAL.md).

The protocol specification in [spec/](spec/) is licensed under [CC BY 4.0](spec/LICENSE), so anyone can write a compatible implementation under any license.

This summary isn't legal advice. The license texts are what count.

Copyright (C) 2026 Trussé.

## Contributing

Issues are welcome, and reviews of the design help the most right now. Code contributions need a Contributor License Agreement that isn't published yet, so we can't merge outside pull requests for now. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

---

Sigilo is a project by [Trussé](https://trusse.com.ar).

## En español

Sigilo es un servicio de entrega y un SDK para mensajería con cifrado de extremo a extremo sobre MLS (RFC 9420). Está pensado para usarse dentro de otros sistemas: el servidor entrega los mensajes cifrados sin saber quién habla con quién. **Está en desarrollo inicial: hay un primer esqueleto que manda mensajes de punta a punta, falta gran parte de la especificación y no se debe usar en producción.** Tiene licencia doble: AGPL-3.0 para todos, y una licencia comercial para usarlo dentro de software cerrado ([COMMERCIAL.md](COMMERCIAL.md)). Es un proyecto de [Trussé](https://trusse.com.ar).
