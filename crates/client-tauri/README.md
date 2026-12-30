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

Grant `sigilo:default` in the window's capability. `sigilo:allow-approve-device`, `sigilo:allow-trust-new-identity`, `sigilo:allow-create-recovery-key`, `sigilo:allow-change-recovery-key`, `sigilo:allow-use-recovery-key`, `sigilo:allow-send-identity-key`, `sigilo:allow-accept-join-request` and `sigilo:allow-revoke-device` are apart: give them only to a screen that asks the user first.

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
| `change_recovery_key` | | `{ key, oldBackupDeleted }`: a new recovery key (64 hexadecimal digits, **once**); the old one stops working |
| `use_recovery_key` | `key` | |
| `devices` | | `[{ deviceId, issuedAt, current }]`: the user's devices, oldest first; `current` is the one in use |
| `revoke_device` | `deviceId` | |
| `request_identity_key` | | |
| `send_identity_key` | `deviceId` | |
| `decline_identity_key` | `deviceId` | |
| `accept_join_request`, `decline_join_request` | `group`, `deviceId` | |
| `approve_device` | `request` | |
| `trust_new_identity` | `userId` | |

## If the user loses their only device

The user has to have made the backup before: call `create_recovery_key` once, on their first device, and show the key to them (the plugin doesn't keep it, and it can't be shown again). From then on the plugin keeps the backup up to date with the groups the user makes, joins and leaves, and any group the user is in when the key is made goes into it at once.

On a new computer, `connect` with the host's token and the key the user types in: `{ token, recoveryKey, onEvent }`. It is used only on a computer that has no database yet and whose user already has other devices (otherwise `connect` says `needsApproval`, as before). It answers `{ state: "ready", ..., restored: { groups, skipped } }`: `groups` is how many groups the user is back in, and `skipped` how many the backup couldn't take them back to (the group moved on to a key the backup doesn't have): for each, the plugin asks the group's members to add the computer, on its own, as soon as it has a mailbox and a token (spec/04 §4.8), and keeps what it needs for that, restarts included, until it is in the group or has given up. See below. A key that opens no backup is the error `recoveryKey`. A restore that fails halfway (the link goes down, the service doesn't answer in time, the app is killed) leaves no database: the next `connect` with the key starts again, and brings back every group. The computer that failed stays in the groups it had joined as a device nobody ever sees, until devices that are never seen are taken out (not done yet).

The computer that comes back is a **new device**, and a personal one: it can approve other computers and it goes on writing to the same backup. The lost one stays among the user's devices, and in every group, until it is revoked: `devices` lists them (the directory doesn't say which is which: the app keeps its own names for the `deviceId`s, the one `connect` gave and the others it saw, and `current` marks the computer in use) and `revoke_device` takes one out of the list and out of every group. It can only be called on a device that holds the identity key (the first one, or one that came back from the backup), never on the computer in use. The members who are online take the revoked device out as soon as they read it from the directory (the user's own computer at once, the others at their next upkeep, five minutes by default), and it hears `removed` for each group. At its next upkeep (five minutes by default) it also hears `{ type: "revoked" }`, once, and stops keeping anything up (the two can come in either order); and `connect` on it fails with the error `revoked` from then on. The plugin doesn't wipe its data: that is the app's to decide. A computer that was off when it was revoked hears neither `removed` nor `revoked`: its next `connect` fails with `revoked` before it reaches the delivery service, and its database goes on showing its groups as active, with the history it had, until the app deletes it.

Revoking doesn't close the backup by itself: a revoked device that had read access to it (a personal one) still can, and it can still write to it. `change_recovery_key` closes it: it makes a new key, copies the backup to a new box that only the new key opens, and deletes the old one, with whatever the old key and the lost computer could still do. It is called on a device that holds the identity key and reads the backup (a personal one). If the computer was stolen and not only lost, change the key.

The user's other computers keep writing to the old backup, which is gone. The first time one of them tries, it hears `{ type: "backupClosed" }` (once): the backup doesn't take it any more, either because the key was changed or because it was taken out of the backup. A computer that holds the identity key then asks the user's other computers for the new access, through the user's own group of devices (spec/09 §9.6), and the first one that has it answers: the computer hears `{ type: "backupReopened" }` and goes on writing to the new backup, and nobody typed anything. That works while one of the other personal computers is on; if none is (or the computer holds no identity key, as an approved one doesn't), the request waits and the app asks the user for the key and calls `use_recovery_key` with it. A wrong key is the error `recoveryKey`.

A member that may add users under the group's policy hears `{ type: "joinRequested", group, userId, deviceId, replaces }`, once and as soon as the computer reads the request, for each computer that asks to be added (`replaces` is the user's computers it asks to take out, each with a revocation the user signed). **Nothing is added until the user says so**: the app shows who asks, in which group, and calls `accept_join_request` (`refused` if the request is gone or no longer holds) or `decline_join_request`. Whoever holds a user's recovery key can ask, so the app shows `userId` too. The computer hears `joined` when it is in. A request stays seven days in the group's queue, so a member who is off for a few days still gets it. The computer asks again every five days, six times in all; a member that said no isn't asked again by that computer (it can't tell a no from silence, so the no is kept per group and computer, and a mistaken one is mended by adding the user by hand), and the app is told only once whatever the number of knocks. If nobody has let the computer in after about a month, the app hears `{ type: "joinUnanswered", queue }` (the group's queue ID, which is all a restore knows of it; once in each session, so again each time `connect` is called, until the computer is in the group) and the user has to be added by hand or ask an admin of the group. A request waiting when the app restarts is told again.

A computer that was approved holds no identity key: it can't revoke a device, change the recovery key or approve another computer. To make it a personal computer, the app asks the user and calls `request_identity_key` on it (the error `refused` if it holds the key already). The user's other computers, through their own group of devices (spec/01 §1.5), hear `{ type: "identityRequested", deviceId }` once for each computer that asks; the app on one that holds the key shows the user which computer asks, and only if the user says it is a personal one calls `send_identity_key` with the `deviceId` (`refused` if no such computer asked). The user can say no with `decline_identity_key` and the `deviceId`: the asking computer hears `{ type: "identityDeclined" }` and stops asking (a window that was closed when the no came hears it when `connect` is called again, and every time after that, until the computer asks anew), and the user's other trusted computers drop the request (`refused` if no such computer asked; their applications get no event, so one that is still showing the request gets `refused` when the user answers there). A request that was already on its way when the no is sent is ignored, one time and for up to an upkeep, and a computer that is asked for again afterwards (the user changed their mind) is shown again. Not answering isn't declining: the asking computer asks again after five minutes (an upkeep), then after ten, twenty... up to six hours, so the app should show it only once; a request waits in the group for a trusted computer that is off, and is shown when that computer is back on, even if the asking one is off by then. A trusted computer that restarts before its user answers forgets the request, and shows it again when the asking computer asks again. The asking computer hears `{ type: "identityKeyReceived" }` and holds the key from then on, sealed so that no other computer of the user can read it. It is asked again until it comes, while one of the other personal computers is on.

A message to send is `{ text, contentType?, disposition?, inReplyTo?, replaces? }`. A reaction is `{ text: "👍", disposition: 2, inReplyTo }`, an edit `{ text, replaces }`, a delete `{ replaces }`.

A message received is `{ sender, kind, id, contentType, text, disposition, inReplyTo, replaces }`, where `kind` is `message`, `left` (the sender left the group), `ephemeral`, `unsupported` (an attachment or several parts) or `invalid`.

**Apply an edit or a delete only if its `sender` is the one of the message it `replaces`.** Any member can send one that names someone else's message.

If the window reloads, the session in Rust keeps going but its channel is gone: call `connect` again with a new channel (the one before is closed for good, and what it would have heard is in `history`).

Events: `messages` (`group`, `messages`), `joined`, `removed`, `outdated` (the user's other devices are asked to put this one back), each with `group`; `online`, `offline`; `revoked`, `backupClosed`, `backupReopened`, `identityKeyReceived` and `identityDeclined` (no fields; see above); `identityRequested` (`deviceId`); `joinRequested` (see above); `joinUnanswered` (`queue`, see above); `error` (`group?`, `error`). Until `online`, there is no connection. The same message can't be counted on to come only once across restarts: key what you show by `id`.

A command that fails gives `{ code, message, userId? }`: `code` is `notConnected`, `offline`, `removed`, `noToken` (wait and try again), `identityChanged` (tell the user; `trust_new_identity` accepts it), `keyOutdated`, `directory`, `server`, `transport`, `issuer`, `refused`, `mls`, `store`, `key`, `revoked` (`connect` only: the user took this computer out of their devices) or `recoveryKey` (the key is not 64 hexadecimal digits, or opens no backup).
