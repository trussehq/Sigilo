# Sigilo

**End-to-end encrypted messaging where your own server can't tell who is talking to whom.**

Sigilo is a delivery service plus a client SDK for group messaging over [MLS (RFC 9420)](https://www.rfc-editor.org/rfc/rfc9420.html), built on [OpenMLS](https://github.com/openmls/openmls). It is built to go inside other products. You run the server next to your app, your app talks to it through the SDK, and the server delivers encrypted messages without learning who is in each conversation.

> **Status: design stage. Do not use in production.** There is no code yet. The design is public so it can be reviewed early. We will publish an external security review before the first release we consider usable.

## Why

Most self-hosted chat servers record who is in each conversation and who sent each message, and when, even when the content is end-to-end encrypted. That social graph ends up in the database, the backups and the logs. A stolen backup or a data request exposes it. Sigilo's delivery service never learns it.

## What the server knows

| Part | Knows | Doesn't know |
| --- | --- | --- |
| Delivery service: stored data, backups, logs | Encrypted messages in queues with opaque IDs | Who owns each queue, who talks to whom |
| Delivery service: while running | Connections, IP addresses, timing, volume | Which account is behind each connection, once anonymous tokens are in (roadmap step 3) |
| Directory | Users, their devices and public keys | Messages, groups, whether a conversation continues |

The directory learns one fact about conversations: when Alice first fetches Bob's public keys to start talking to him. That's also where your application applies its own rules about who may contact whom.

## Pieces

- **Directory:** users, devices and their MLS KeyPackages. Later it also keeps a key transparency log, so clients can detect a device that nobody approved.
- **Token issuer:** anonymous tokens ([Privacy Pass](https://www.rfc-editor.org/rfc/rfc9578.html)). Clients use them to connect to the delivery service without saying who they are.
- **Delivery service:** queues with opaque IDs on [NATS JetStream](https://docs.nats.io/nats-concepts/jetstream), access by per-epoch capability, one MLS commit per epoch, and per-device mailboxes for MLS Welcome messages.
- **Client SDK (Rust):** groups, transport, recovery when a device falls behind, and encrypted backup with a recovery key.

All three server roles can run as one binary in one container. The directory and the delivery service never share a database or logs.

## How it fits into your system

| Extension point | What your system decides |
| --- | --- |
| Identity | Who the user is. Any OIDC provider works: the directory checks its JWTs against the provider's JWKS |
| Policy | A webhook that answers "may A fetch B's keys?" and "may A create groups?" |
| Key storage on the device | How the SDK's local database key is protected, for example with a PIN plus a secret your server holds |
| Storage | Postgres for the directory, NATS JetStream for the queues, any S3-compatible store for attachments |
| Calls | The SDK exposes the MLS exporter, so you can derive media keys for your own SFU (for example LiveKit) |

The full design is in [docs/architecture.md](docs/architecture.md).

## Roadmap

1. **Core:** delivery service, client SDK, directory, one-to-one and group chat. Nothing stored reveals who talks to whom.
2. **Devices:** key storage provided by the host app, encrypted backup, calls.
3. **Anonymity while running:** anonymous tokens for connections and for call access.
4. **Verifiable:** key transparency and reproducible builds.
5. **External security review**, then the first release.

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

Sigilo es un servicio de entrega y un SDK para mensajería con cifrado de extremo a extremo sobre MLS (RFC 9420). Está pensado para usarse dentro de otros sistemas: el servidor entrega los mensajes cifrados sin saber quién habla con quién. **Está en etapa de diseño: todavía no hay código y no se debe usar en producción.** Tiene licencia doble: AGPL-3.0 para todos, y una licencia comercial para usarlo dentro de software cerrado ([COMMERCIAL.md](COMMERCIAL.md)). Es un proyecto de [Trussé](https://trusse.com.ar).
