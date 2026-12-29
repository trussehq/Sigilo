# Example Tauri app

A minimal Tauri 2 app that uses `tauri-plugin-sigilo`, and a self-test that runs it in real windows. It is for
trying the plugin, **not a model of a real app**: the login is a throwaway (`dev_services`, which hands a token to
anyone who asks) and the database key is a file next to the database. A real app signs its user in with its own
login and keeps the key in the operating system's key store.

It is not part of the workspace (it has its own `Cargo.lock`) and CI doesn't build it.

## What is in it

- `src/main.rs`: the plugin's configuration in Rust (where the services are, the key of each database), and a few
  `example_*` commands that only the self-test uses. The webview can't read the key or change the services.
- `capabilities/`: the `main` window has `sigilo:default`; the `trusted` window also has `approve-device`,
  `trust-new-identity`, `create-recovery-key`, `change-recovery-key`, `use-recovery-key`, `send-identity-key`,
  `accept-join-request` and `revoke-device`, as an app would give them to a screen that asks the user first.
- `ui/`: plain JavaScript, no bundler. `app.js` is the screen for using it by hand; `selftest.js` is the script.
- `../../crates/client-tauri/examples/dev_services.rs`: Postgres-backed delivery service, directory and login.

## The self-test on Linux

```
./selftest.sh        # needs Docker; about a minute once compiled
```

It starts Postgres and the services, then four copies of the app under a virtual screen (xvfb): **Ana**, **Bruno**
(on the `trusted` window), **Bruno's second computer** and a third one that comes back from his backup. Halfway the services are removed and brought back.
Each role reports `PASS`/`FAIL` per step; any `FAIL` fails the run.

| Step | What it shows |
| --- | --- |
| a | `connect` gives `ready`, and the channel hears `online` |
| b | lookup, a group, a user added, messages as events, reply, reaction, edit and delete (applied only if from the sender) |
| c | `sigilo:default` is enough to chat; `approve_device`, `trust_new_identity` and `accept_join_request` are refused by Tauri to the `main` window and allowed in `trusted` |
| d | a second computer: `needsApproval`, approved by the first, then it gets the group and what is said after |
| e | the connection drops: `offline`, a send is refused with a code, `online` again and nothing is lost |
| f | a restart of the application keeps the history; a reload of the window needs `connect` again, and a message arrives once |
| h | the `trusted` window makes the recovery key (once; the `main` window is refused); a new computer comes back with it alone, into the same group, and what it says arrives; a group whose key moved on since the backup is left out as `skipped` |
| k | a group the backup can't bring back: the computer asks to be let in on its own, the `trusted` window (signed in as another user, the group's only admin, for a while) is told once and lets it in, what is said there arrives both ways, and on the window that was away |
| i | the `trusted` window lists the user's computers and revokes one (`main` is refused), and the list shrinks |
| j | the `trusted` window changes the recovery key (`main` is refused): a new key, the old backup gone, the old key opens nothing |
| g | extra arguments to `connect` can't redirect it, and there is no command that reads the key or the services |

Not covered: the OS key store, a real network cut (the services are removed, not the network), and anything about
looks: the window is only there to run the JavaScript.

## By hand

`./services.sh` starts the services on ports 18081 to 18083 (`PORT=n` to change them); then run the app with
`SIGILO_EXAMPLE_NAME=ana` and, in another folder, `SIGILO_EXAMPLE_NAME=bruno SIGILO_EXAMPLE_DATA=...`, with
`SIGILO_EXAMPLE_DELIVERY`, `SIGILO_EXAMPLE_DIRECTORY` and `SIGILO_EXAMPLE_LOGIN` pointing at them. The variables
are listed at the top of `src/main.rs`.

## Windows

See [WINDOWS.md](WINDOWS.md).
