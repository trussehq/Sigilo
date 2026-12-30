# Implementation status

What the code does today against the specification, and what it leaves for later. The specification describes the finished design; this page says how far the repository is from it. Items marked *shortcut* also carry a `shortcut:` comment in the code, next to the line that takes it.

## Done

| Area | Spec | Notes |
| --- | --- | --- |
| Groups, commits, validity rules, resync by external commit | 04 | OpenMLS 0.9.2, X-Wing suite |
| Queues, GroupInfo slot, queue key rotation, mailboxes, Welcomes | 05 | Postgres |
| Subscribe and push | 05 | Postgres `LISTEN/NOTIFY` between instances |
| Limits per queue and mailbox | 05 §5.9 | Sliding window; reads and subscribers counted per instance |
| Directory, revocations, host removals, key mirror | 06 | |
| Own devices: approval, self group, identity key transfer, re-adding | 01 | |
| Anonymous tokens, issuer, wallet | 07 | Privacy Pass type 0x0002 |
| Policy webhook | 06, 07 | HMAC-signed |
| Attachments: pre-signed URLs, asking for a new one, expiry | 05 §5.8 | |
| Message content: MIMI format, message IDs, sending and reading | 10 | Draft -10; its examples are tests |
| S3-compatible object storage | 05 §5.8 | Path-style buckets; tested against Garage |
| Image of the three programs and an example deployment | | `deploy/`: Docker Compose with TLS in front; built and tried by hand, not in CI |
| Backup box: server, entries, restore, revocation of writers | 09 | |
| Join requests: knock, check, ask the user, remove and add | 04 §4.8 | |
| Leaving a group: the user's other devices out, a signed notice that stays good across epochs, the next member who speaks or adds commits it | 04 §4.9 | The app is told with a `Left` event and doesn't have to do anything |
| Changing a group's rules: admins and who may add, remove and change settings | 04 §4.3, §4.5 | |
| Tauri 2 plugin: sign in, approve a second computer, groups, text messages, history, reconnection and the upkeep the SDK leaves to the application | | `crates/client-tauri`; its sessions are tested against the services. `examples/tauri-app` runs it in real windows on Linux (WebKitGTK, under xvfb): permissions, events, restart, window reload, a dropped connection, a second computer. An earlier version of the self-test (without the steps for the recovery key, the join requests and a lost computer's groups) passed twice on Windows 10 LTSC 2021 (WebView2, x64, in a virtual machine); the whole of it is not tried there, nor on Windows 11, ARM64, a machine that never had WebView2, or the OS key store |
| Tauri plugin: the recovery key and getting back in on a new computer when the user's only device is lost | 01, 09 | `create_recovery_key`, `change_recovery_key` (the other computers get the new key on their own, or the user types it with `use_recovery_key`); `connect` with `recoveryKey` restores as a new personal device; the plugin keeps the backup up to date. The lost device stays until it is revoked |
| Tauri plugin: list the user's devices and revoke one, out of every group | 01 §1.6 | `devices`, `revoke_device`; the SDK's `Device::devices_of` lists them checked against the pinned identity key |
| Tauri plugin: an approved computer asks for the identity key, and a trusted one gives it once the user says it is personal, or says no | 01 §1.5 | `request_identity_key` (asked again, slower each time, until it comes), `send_identity_key` (outside `sigilo:default`), `decline_identity_key` (signed `SelfMessage` kind 8), events `identityRequested`, `identityKeyReceived` and `identityDeclined`. What the self group says is kept in `self_inbox` until `answer_other_devices` looks at it, so an operation that reads the group first can't lose it. A request a trusted computer hasn't answered is in memory only |
| Tauri plugin: a group a restore couldn't rejoin is asked for again every five days, six times at most, and a member's user answers | 04 §4.8 | `accept_join_request` (outside `sigilo:default`), `decline_join_request`, event `joinRequested`; the SDK keeps the groups to ask in `Device::pending_join_requests` |
| Ephemeral envelopes: send, receive, short life, an allowance of their own | 03 §3.1, 05 §5.4 | The SDK sends and receives bytes; what a signal says (typing, a read receipt) is the app's |

## Not done yet

**Not started**
- Calls (08): no invitation, room name or media keys. The SDK doesn't expose the MLS exporter.
- Disappearing messages: the policy has the field and nothing reads it.
- Attachment content: the SDK gets the URLs and writes the part that describes the file; the app encrypts, uploads and downloads it.
- What one message says about another (10 §10.4): applying edits, deletions and reactions is the app's.
- A way into a mobile app: the Kotlin and Swift bindings (architecture §24).
- In the Tauri plugin: attachments, reading the history while the directory is unreachable, sending ephemeral signals and changing a group's rules. The SDK does most of these; the plugin has no command for them.
- A window that was gone when the plugin told something once doesn't hear it again. `identityDeclined` (until the computer asks again or holds the key) and `joinUnanswered` (until it is in the group) are told again by each session, so a window that reloads and calls `connect` gets them; `identityKeyReceived` and `backupReopened` are told only when they happen. *shortcut*
- Running it in production: published images, more than one node, monitoring. The example in `deploy/` is one machine.
- Simulation, fuzzing and canary tests, key transparency, reproducible builds, formal models and the hardened mode (architecture §13 and §21).

**Backup (09)**
- The recovery key as words, and reading it back: the SDK hands over 32 bytes and the app shows them (09 §9.1).
- Changing the recovery key (09 §9.6): the new access reaches the user's personal devices through the self group (kinds 4 and 5), and a shared terminal gets its writer key registered in the new box (kinds 6 and 7). The SDK doesn't ask on its own: the application calls `request_box_key` (personal) or `request_box_writer` (terminal); the plugin does the first, and has no terminal with a backup.
- `history`, `file` and `settings` entries, and the handover of the history writer (09 §9.3). *shortcut*
- Which writer key belongs to which device is the app's to know: the box doesn't say (`delete_box_entries_of` takes a device ID, `remove_box_writer` a key). A personal device remembers, locally, the (at most three) keys it registered per terminal, to keep the box to that; no API exposes them yet, so revoking a terminal doesn't take its keys out by itself.
- `Device::restore` takes over the device it is told to. Whether that device is lost, and not stolen or in use, is for the app to decide (04 §4.6).
- A restore that fails halfway leaves, in each group it had joined, a leaf of a device that never appears in the directory, and in the box one writer key nobody can remove (it can't tell which one was its own after the database is deleted), which counts against the box's 64. The next try is a new device and works. *shortcut*; the plugin deletes the half-made database, and one that a kill or a timeout leaves is deleted at the next `connect` (`<database>.restoring`).
- A group whose queue key rotated after the last entry isn't rejoined by a restore: it is left in `skipped` and the device asks with a join request. The same for one whose GroupInfo can't be read (any member can publish one that doesn't): the others are rejoined.
- Reading a box takes a request for each entry, and a box counts 600 requests a minute (05 §5.9): the read waits two seconds and asks again when it is rate limited, for up to about a minute and a bit for each request. A box of a few thousand entries takes minutes to read, and there is no progress to show the app. *shortcut*
- After somebody else's external commit, about five members (all of a group of five or fewer) look at the GroupInfo slot ten to twenty seconds later and fill it if it is older than their epoch (04 §4.6); the device that joined fills it at once. If it dies first and none of those members reads the commit, the slot stays old until the next commit (about one time in 150). *shortcut*
- `Device::answer_other_devices` doesn't lose what it answered when a later request fails: the error is in `Answered::stopped`, the failed message is out of the inbox and the rest wait there for the next call.

**Join requests (04 §4.8)**
- A request that arrives is kept when `receive` reads it, and `receive` (and `next_event`, `take_received`) returns it as an `Event::JoinRequest` with the asking device's user and device ID and no content; `join_requests()` lists what waits. The same device asks up to six times, and each knock that is kept is told, so the app tells its user once for each device. The Tauri plugin does: `joinRequested` comes when the computer reads the request, not at the next upkeep.
- Check 3 ("never in the group") is as far as this client knows: the devices it has seen as leaves, and the revocations it has verified.

**Delivery service**
- Read and subscription limits are per instance, so they grow with the number of instances.
- An upload that is still running two days after its attachment or entry was deleted stays in the storage (05 §5.8); a lifecycle rule covers attachments, nothing covers backup entries.

**Tokens (07)**
- Nothing proves the issuer gives everyone the same key if the issuer and the directory both lie. It needs a party neither controls, such as a transparency log (07 §7.4).

**Groups (04)**
- A device that sent an external commit finds out it lost from the GroupInfo slot, not by reading the commit that beat it (04 §4.6, §4.10 item 6): the slot has to hold a GroupInfo of the winning branch. If the member that won is offline and none of the members picked to look reads the stale commit, the device stays deaf until the next commit puts one there; and what it sends before it has read anything is lost if it lost. *shortcut*
- Of a group's policy, the SDK changes `admins`, `add_members`, `remove_members` and `change_settings`; not `max_leaves` or `disappearing_seconds`, and it doesn't move a group to a new queue or change a profile (04 §4.5, §4.7).
- A leave that no member reads within the queue's retention stays as a leaf until someone removes it, and nothing removes unused devices yet (04 §4.9, §4.5).
- A queue keeps at most its 100 newest old keys (05 §5.6). *shortcut*
- A revoked device keeps receiving until a member runs `remove_revoked_devices`. *shortcut*

**Dependencies**
- Seven advisories are ignored in `deny.toml`, each with its reason. The two in `libcrux-kem` are mitigated by checking key lengths; a real fix needs OpenMLS 0.10 and its crypto provider 0.5, both release candidates today.

**Outside the code**
- External review of the design and the code, before any release meant for production.
- The licence holder, the contributor agreement and the trademark.
