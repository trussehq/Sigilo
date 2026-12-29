# Trying it on Windows

Tried once, on Windows 10 Enterprise LTSC 2021 (21H2, x64) in a virtual machine: it builds, and the self-test
passed twice in a row (about 25 s each), before the steps for the recovery key, the join requests and the lost computer's groups were added: those were run on Linux only. Not tried: Windows 11, ARM64, a machine that never had the WebView2
runtime, and the system key store (the example keeps the key in a file).

The services stay on a Linux machine (`./services.sh`); Windows only runs the app, which talks to them over the network.

## On the Linux machine

```
PUBLIC=<the address the Windows machine reaches this one by> ./examples/tauri-app/services.sh   # ports 18081-18084
```

`PUBLIC` is what the backup's URLs are made with (the app downloads and uploads its backup there): with the wrong one,
`create_recovery_key` and the recovery fail. Let the four ports through the firewall.

## On Windows 10 1809+ or 11

Install, in this order (about 11 GB of free disk in all, build included):

1. **Microsoft C++ Build Tools** (Visual Studio Build Tools 2022), the "Desktop development with C++" workload: the MSVC v143
   x64 tools and a Windows SDK (10.0.19041 worked). About 5.5 GB; needs an administrator.
2. **Rust** (`rustup`, the default `x86_64-pc-windows-msvc` toolchain), the version in `rust-toolchain.toml`. No administrator needed.
3. **Perl**, required: the database encryption builds OpenSSL from source, and without Perl the build stops with
   `Command 'perl' not found`. Strawberry Perl's portable `.zip` is enough; put only its `perl\bin` on `PATH`.
   **NASM is not needed**: OpenSSL is configured with `no-asm`.
4. **Git**, to get the code. Use a short folder (for example `C:\work\Sigilo`): the build paths are long.
5. **The WebView2 runtime.** Windows 11 comes with it, and the Windows 10 LTSC 2021 machine tried already had it. Check
   `HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`; if the key is missing,
   install the "Evergreen Standalone Installer" from Microsoft.

Build, from `examples\tauri-app`:

```
cargo build --locked
```

The first build took about 10 minutes in all with `--jobs 4`, on a machine with 4 GB of memory (2 minutes until it
stopped for lack of Perl, then 7.5 minutes reusing what was already compiled), and leaves 3.5 GB in `target`. The linker prints `LNK4099` warnings about a missing `ossl_static.pdb`: they change nothing.

Check the clock before the self-test. The directory refuses a device credential dated more than 5 minutes in the
future, so a machine whose clock or time zone is off (a virtual machine with the wrong zone can be hours ahead) fails
the first step with `Directory (400, "issued_at is in the future")`.

## Run the self-test

All three roles run on this machine. In a PowerShell opened **as administrator** (so it can cut the network to the
services with a firewall rule called `sigilo-cut`, and remove it when it ends):

```
cd examples\tauri-app
powershell -ExecutionPolicy Bypass -File .\selftest.ps1 -Services <the Linux machine's address>
```

(The default execution policy of Windows 10 LTSC blocks scripts; `-ExecutionPolicy Bypass` applies to that process only.)
Not as administrator: it asks you to disconnect and reconnect the VM's network by hand when it says so. It ends with
`SELFTEST PASSED`, or with the first `FAIL`. The roles' output files (`ana.out`, `ana.err`, ...) are in the folder it
names. If a run is killed halfway, remove the rule with `netsh advfirewall firewall delete rule name=sigilo-cut`.

## What to watch for besides the pass/fail

- Without the WebView2 runtime the app ends at once, with no window and no message; a debug build prints
  `Could not find the webview runtime, make sure it is installed` on its console. (Seen only by pointing
  `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` at an empty folder, which is not the same as a machine that never had it.)
- `a1`/`a2` failing: the webview can't reach the login (`http://tauri.localhost` calling an address on the local network),
  the plugin can't reach the services, or the clock is off (see above). On the machine tried, the login worked from the webview.
- The three copies share one WebView2 data folder (same identifier); it did not matter.
- `c1`/`c2`: the text of Tauri's refusal on Windows is the same as on Linux ("not allowed").
- Windows Defender, SmartScreen or the firewall asking about the unsigned `.exe`.
