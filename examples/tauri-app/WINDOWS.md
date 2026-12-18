# Trying it on Windows

Never done yet: nothing in Sigilo had been compiled for Windows before this. Report what you find.
The services stay on a Linux machine (`./services.sh`); Windows only runs the app, which talks to them over the network.

## On the Linux machine

```
./examples/tauri-app/services.sh      # ports 18081-18083, on every address
```

Let those ports through its firewall, and find its address as the Windows machine sees it.

## On Windows 10 1809+ or 11

Install, in this order:

1. **Microsoft C++ Build Tools** (Visual Studio Build Tools 2022, "Desktop development with C++": the MSVC compiler and a Windows SDK).
2. **Rust** (`rustup`, the default `x86_64-pc-windows-msvc` toolchain). Use the version in `rust-toolchain.toml`.
3. **Perl** (Strawberry Perl) and **NASM**, on `PATH`: the database encryption builds OpenSSL from source, and that
   usually needs them with MSVC. Unverified: if the build says they are not needed, drop this line.
4. **Git**, then `git clone https://github.com/trussehq/Sigilo`.
5. **The WebView2 runtime.** Windows 11 and recent Windows 10 have it; Windows 10 LTSC 1809 / 2021 probably doesn't:
   the app then fails to open a window. Install the "Evergreen Standalone Installer" from Microsoft. Seeing what happens
   without it is part of the test.

Build, from `examples\tauri-app` (the first time takes a while):

```
cargo build --locked
```

Write down which step failed, with its message, if any does.

## Run the self-test

All three roles run on this machine. In a PowerShell opened **as administrator** (so it can cut the network to the services by itself):

```
cd examples\tauri-app
.\selftest.ps1 -Services <the Linux machine's address>
```

Not as administrator: it asks you to disconnect and reconnect the VM's network by hand when it says so. It ends with `SELFTEST PASSED`, or
with the first `FAIL`. The roles' output files (`ana.out`, `ana.err`, ...) are in the folder it names.

## What to watch for besides the pass/fail

- Does a window open on the LTSC without WebView2, and what does the user see?
- `a1`/`a2` failing: the webview can't reach the login (`http://tauri.localhost` calling an address on the local network) or the plugin can't reach the services.
- The three copies share one WebView2 data folder (same identifier); that may or may not matter.
- `c1`/`c2`: the text of Tauri's refusal on Windows is the same as on Linux (the test looks for "not allowed").
- Windows Defender, SmartScreen or the firewall asking about the unsigned `.exe`.
