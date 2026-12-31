# Windows x86 (32-bit)

Use the x86 files for a 32-bit Windows 10 installation with an SSE2 processor
and [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/).
On a 64-bit PC, prefer the existing x64 files. Check **Settings → System → About
→ System type** if you are unsure.

| Package | Windows x86 | Windows x64 |
| --- | --- | --- |
| Per-user installer | `Veloce-windows-x86-setup.exe` | `Veloce-windows-setup.exe` |
| Portable ZIP | `Veloce-windows-x86-portable.zip` | `Veloce-windows-portable.zip` |

Extract the entire portable ZIP to a writable directory and start `Veloce.exe`.
Keep the `resources`, `licenses`, `portable.flag` and any supplied WebView2 loader
together. Installed x86 files go into `%LOCALAPPDATA%\Programs\Veloce (x86)`.
Separate shortcuts and uninstall keys protect the x64 installation. The installed
editions share user data. Close Veloce before switching editions or upgrading.
Use different directories for the two portable copies.

The x86 build has **no NaiveProxy support**. The revision of cronet-go pinned
by Hiddify v6.2.1 lacks a Windows x86 library. Win32 uses Hiddify's upstream
`NAIVE=0` build tags. Other platforms retain their existing core selection.
A source-built core also lacks any publisher-only embedded keys or private
service configurations. Veloce's Aether and Psiphon executables are bundled.

## Release workflow

Dispatch **Veloce desktop** with **publish** off to test. The workflow collects
four Windows files, four Linux files and two macOS files, then writes
`SHA256SUMS.txt`. Intermediate Go binaries are kept outside the release assets.
Each Windows job builds and tests the requested target explicitly. The launcher
uses the GUI subsystem so Tor has no console window.

| Component | Origin and target |
| --- | --- |
| Veloce and veloce-tor | `i686-pc-windows-msvc` with static CRT in CI |
| Hiddify v6.2.1 | [Pinned commit and submodules](https://github.com/hiddify/hiddify-core/tree/bb574df75ae6f703420e1748657eecc2e9fff9ce), `windows/386`, CGO c-shared with the x86 Wintun resource |
| Aether v2.5.0 | [Pinned source](https://github.com/CluvexStudio/Aether/tree/88393a60b4976f334446ce59f125fa7426fa4ec7), Cargo lockfile, `tor` feature, i686 |
| Psiphon | [Aether's pinned ConsoleClient](https://github.com/CluvexStudio/psiphon-tunnel-core/tree/83aa73b9b982e7421e00117f5b0c5aceb5dda452), `windows/386`, vendored dependencies |
| Tor and Lyrebird | [Expert Bundle 16.0.4, Windows i686](https://archive.torproject.org/tor-package-archive/torbrowser/16.0.4/sha256sums-signed-build.txt), SHA-256 verified before extraction |

The Linux Go job verifies the exported `parseCli` symbol and sends the digest of
the source-built DLL and a separate digest of its artifact manifest to the
Windows builder. `win32_cores.py` checks the intermediate files against these
values. Cargo embeds `VELOCE_X86_CORE_SHA256` in the x86 executable. The worker
checks the DLL before loading it. This value is a **build-time** input. The
installed client does not read it from the user's environment or a sidecar.
The x64 and Linux pins are unchanged. Extra versioned software is downloaded
during the build, so the source archive does not include build caches.

## Linux cross-build

For a standalone build, use a 64-bit Debian or Ubuntu host with Rust stable,
Go 1.27.5, Python 3.11+, Node 24, Git, Make, Perl, curl, unzip, CMake, Clang,
libclang, pkg-config, MinGW-w64 i686 GCC/G++ (POSIX variant), NASM, NSIS and
7-Zip with NSIS support. Run from the repository root in a fresh checkout.

```bash
bash scripts/build-win32-linux.sh
```

This uses `i686-pc-windows-gnu`. Its binaries may differ from MSVC builds.
The default downloads the official Tor archive. To use a local copy, set
`VELOCE_TOR_ARCHIVE` to its path. To compile Tor and Lyrebird entirely from
source instead, use the following command.

```bash
TOR_FROM_SOURCE=1 bash scripts/build-win32-linux.sh
```

The optional Tor build checks the source archive hashes in
`scripts/build-win32-tor.sh`. It links Tor 0.4.9.18 against static OpenSSL
3.5.10, libevent 2.1.13 and zlib 1.3.2, and uses Aether's Lyrebird revision
`fc105a03c0e0`. Both build paths ship the license texts and GeoIP files.
Build output goes to `out/`. The Linux build checks the Windows binaries
and installer layout without executing Windows programs.

## Verification

Run the offline checks from the repository root.

```bash
python3 -m unittest discover -s tests -p 'test_windows*.py' -v
```

The PE checks enforce the selected machine, optional-header width, DLL flag
and GUI subsystem. They cover every EXE and DLL including the WebView2 loader
when present. NSIS uses a 32-bit bootstrap for either installer. Verification
extracts the actual NSIS contents with 7-Zip, compares each staged file to
its portable counterpart, and rejects an installed `portable.flag`.

Windows CI runs the x86 program under WOW64. It parses a sample profile and
exercises the proxy over loopback, starts the version commands for Aether,
Psiphon, Tor and the Tor launcher, then runs the same checks after a silent
installation and checks removal. No VPN credentials are required.

Before certifying a release, also test the following on native 32-bit Windows 10.

- Verify both package hashes, install, launch the UI and check WebView2.
- Import a local profile. Connect and disconnect in system proxy and TUN
  modes and verify proxy and route cleanup.
- Upgrade and uninstall. Verify shortcuts, retained profiles, portable data
  isolation and the absence of leftover helper processes.
- On a separate 64-bit Windows machine, also check an x64 installation before
  and after installing and removing x86.
