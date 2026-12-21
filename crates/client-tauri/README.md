# tauri-plugin-sigilo

Sigilo in a Tauri 2 application: end-to-end encrypted group chat for the webview, with the keys and the database on the Rust side.

## In Rust

```rust
use tauri_plugin_sigilo::Config;

let config = Config::new("wss://chat.example/v0/ws", "https://directory.example", |user_id| {
    // 32 bytes that lock this user's database, the same every time. Keep them in the operating system's key store.
    my_key_store(user_id)
});
tauri::Builder::default().plugin(tauri_plugin_sigilo::init(config));
```

`Config` also takes the token issuer (`issuer`), the directory's host removal key (`host_removal_key`) and where the databases go (`data_dir`, by default the application's data folder, one file per user).

Grant `sigilo:default` in the window's capability. `sigilo:allow-approve-device`, `sigilo:allow-trust-new-identity` and `sigilo:allow-create-recovery-key` are apart: give them only to a screen that asks the user first.

## In the webview

```js
import { invoke, Channel } from "@tauri-apps/api/core";

const events = new Channel();
events.onmessage = (event) => { /* see below */ };
const status = await invoke("plugin:sigilo|connect", { token: hostJwt, onEvent: events });
// On a computer the user lost the only device of: { token, recoveryKey, onEvent: events }
```

`status` is `{ state: "ready", userId, deviceId }`, or `{ state: "needsApproval", userId, request }`: the user already has another device, which approves this one with `approve_device` (show it `request`, as a QR code), and then `connect` is called again.

| Command | Arguments | Gives |
| --- | --- | --- |
| `connect` | `token`, `onEvent`, `recoveryKey?` | the status above |
| `disconnect` | | |
| `set_token` | `token`, when the host's token is renewed | |
| `lookup` | `subject`: one of the host's users | their `userId` |
| `create_group` | | the group's ID |
| `add_user`, `remove_user` | `group`, `userId` | |
| `leave_group` | `group` | |
| `groups` | | `[{ id, active, members: [{ userId, deviceId }] }]` |
| `history` | `group` | messages, each with `sent` |
| `send` | `group`, `message` | the message's ID |
| `create_recovery_key` | | the recovery key, as 64 hexadecimal digits, **once** |
| `approve_device` | `request` | |
| `trust_new_identity` | `userId` | |

## If the user loses their only device

The user has to have made the backup before: call `create_recovery_key` once, on their first device, and show the key to them (the plugin doesn't keep it, and it can't be shown again). From then on the plugin keeps the backup up to date with the groups the user makes, joins and leaves, and any group the user is in when the key is made goes into it at once.

On a new computer, `connect` with the host's token and the key the user types in: `{ token, recoveryKey, onEvent }`. It is used only on a computer that has no database yet and whose user already has other devices (otherwise `connect` says `needsApproval`, as before). It answers `{ state: "ready", ..., restored: { groups, skipped } }`: `groups` is how many groups the user is back in, and `skipped` how many the backup couldn't take them back to (the plugin has no join requests yet: someone of the group has to add them again). A key that opens no backup is the error `recoveryKey`.

The computer that comes back is a **new device**, and a personal one: it can approve other computers and it goes on writing to the same backup. The lost one stays among the user's devices, and in every group, until it is revoked (the plugin has no command for that yet). If it was stolen and not only lost, that is not safe to leave.

A message to send is `{ text, contentType?, disposition?, inReplyTo?, replaces? }`. A reaction is `{ text: "👍", disposition: 2, inReplyTo }`, an edit `{ text, replaces }`, a delete `{ replaces }`.

A message received is `{ sender, kind, id, contentType, text, disposition, inReplyTo, replaces }`, where `kind` is `message`, `left` (the sender left the group), `ephemeral`, `unsupported` (an attachment or several parts) or `invalid`.

**Apply an edit or a delete only if its `sender` is the one of the message it `replaces`.** Any member can send one that names someone else's message.

If the window reloads, the session in Rust keeps going but its channel is gone: call `connect` again with a new channel (the one before is closed for good, and what it would have heard is in `history`).

Events: `messages` (`group`, `messages`), `joined`, `removed`, `outdated` (the user's other devices are asked to put this one back), each with `group`; `online`, `offline`; `error` (`group?`, `error`). Until `online`, there is no connection. The same message can't be counted on to come only once across restarts: key what you show by `id`.

A command that fails gives `{ code, message, userId? }`: `code` is `notConnected`, `offline`, `removed`, `noToken` (wait and try again), `identityChanged` (tell the user; `trust_new_identity` accepts it), `keyOutdated`, `directory`, `server`, `transport`, `issuer`, `refused`, `mls`, `store`, `key` or `recoveryKey` (the key is not 64 hexadecimal digits, or opens no backup).
