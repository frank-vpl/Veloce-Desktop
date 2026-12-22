<div align="center">
<img src="public/veloce.svg" width="88" alt="Veloce">

# Veloce

Rust · Tauri 2 · React · Hiddify Core 6.1.1

[راهنمای فارسی](README.fa.md) · [Android](https://github.com/frank-vpl/Veloce) · [Desktop releases](https://github.com/frank-vpl/Veloce-Desktop/releases)
</div>

## Developer quick start

Install Rust stable with rustfmt, Node.js 24, Python 3.11+ and the [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) for the host. On Windows use the MSVC Rust toolchain, Visual Studio C++ Build Tools, WebView2 Runtime and Python on PATH. On macOS install Xcode. On Ubuntu 22.04 the native packages are listed in the workflow.

```sh
npm ci
python3 scripts/core.py
npm run tauri dev
```

On Windows use `python scripts/core.py`. The bootstrap downloads Hiddify's matching shared library and checks the published archive digest before extracting only the expected files. For an offline build supply the original tarball as VELOCE_CORE_TAR. The Rust worker loads the shared library in a dedicated process. Veloce does not need a separate Hiddify installation. Running Vite alone does not provide the native bridge.

```sh
npm test
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo test --manifest-path src-tauri/Cargo.toml --locked
cargo build --manifest-path src-tauri/Cargo.toml --release --features custom-protocol --locked
python3 scripts/smoke.py src-tauri/target/release/veloce
```

The smoke test creates a short-lived loopback HTTP target, checks the authenticated controller and requests HTTP 204 through the local proxy. It needs a regular network namespace. The optional command `node scripts/preview.mjs` produces a standalone interface preview with simulated traffic and sample servers. Never enter private credentials into the preview.

## Using the application

1. Add your own trusted subscription or import links, a local text file, QR image or sing-box JSON. Ctrl/Cmd+N opens the import dialog. The form covers 15 outbound and 7 endpoint types from Android. Support for individual options depends on Hiddify and the host.
2. Select a server. Run URL, TCP or ICMP tests from Servers. URL tests use separate temporary Hiddify processes. Stopping a batch cancels queued tests and ignores late replies. In-flight requests can continue until their timeout.
3. Choose System Proxy or TUN Mode, then press the power button. Set the mode before connecting. Changing servers reconnects. The active status means that the local core and controller are ready. Use a URL test to check the remote server.
4. Configure region routing, LAN bypass, per-process include/exclude and password-protected sharing under Routing. DNS, FakeDNS, MTU, stack, multiplexing, TLS fragmentation, startup, appearance and update checks are under Settings. Network edits take effect on reconnect. Check updates reads the stable release tag in frank-vpl/Veloce-Desktop and opens its official release page.
5. The local event log tracks user operations. It does not record packets or forward raw core logs.

## Platform details and limitations

- System Proxy uses WinINET settings, GNOME-compatible GSettings or the active macOS network service. Programs can ignore system proxy settings. A proxy snapshot enables restoration on normal shutdown and next startup. Disable existing PAC scripts before using this mode. A desktop that ignores GSettings needs TUN or a manually configured local proxy.
- TUN requires administrator permission via UAC, polkit or macOS authorization. Approve only a build in a trusted directory. Linux requires /dev/net/tun and pkexec. If a FUSE mount is inaccessible to the elevated process, use the installed package or extracted archive. Split tunneling uses executable names in TUN mode. Platform process identification can vary.
- Strict routing applies while the TUN interface is up. Keeping the local proxy configured on failure affects proxy-aware apps only. There is no persistent, system-wide firewall kill switch after a core crash. Verify routing, leak behavior and DNS before relying on this build. Direct routes reveal the local network address to their destinations.
- Import uses Hiddify's parser. The application rebuilds routing from the selected node and its supported dependencies. It ignores supplied inbounds and provider routing. No arbitrary commands or custom file paths are supported. Some endpoints need credentials or functionality unavailable on a given operating system.
- The regional files come from hiddify/hiddify-geo, branch rule-set, country/. All seven regions include GeoIP. Iran, China and Russia include their domain lists. Afghanistan and Brazil had the same upstream GeoSite blob as Iran. Indonesia and Turkey shared one blob. Only country suffixes are used for domain bypass in these four regions.
- Profiles are stored in an AES-GCM vault. By default the local key is in the same data directory. Set a separate vault password in Settings → Security for Argon2id-based protection, especially in portable mode. Keep a backup. Hiddify's parser requires a short-lived plaintext input file on disk. A process crash can leave a temporary file. Only share exported links or QR images privately.
- English, Persian, Arabic, Chinese, Russian, German and Turkish are selectable. The Android dictionary is reused. Some desktop-only labels and errors remain in English. Persian and Arabic use RTL layout. Use the actual region and service name when reviewing connection settings.
- Windows packages require WebView2. Linux packages depend on WebKitGTK 4.1 and GTK 3 on the host. The local Debian 13 build needs glibc 2.39 or newer. The release workflow targets Ubuntu 22.04. A portable.flag beside the binary or Veloce.portable next to Veloce.app selects Veloce-Data. A matching .portable file next to the AppImage selects portable storage. These switches apply to Veloce data, not OS-managed WebView caches.

## Releases

Dispatch **Veloce desktop** in Actions with a version and leave publish disabled for a test build. The workflow preserves existing tags, builds on Windows, Ubuntu and macOS, validates packages, adds the versioned source ZIP and creates SHA256SUMS.txt. Only an explicit publish run can create a release. Windows is unsigned. macOS is ad-hoc signed and not notarized. The workflow has not yet been run in the target repository.

| Platform | Packages |
| --- | --- |
| Windows x64 | Veloce-windows-setup.exe, Veloce-windows-portable.zip |
| Linux x86_64 | Veloce-linux-x86_64.deb, Veloce-linux-x86_64.rpm, Veloce-linux-x86_64.AppImage, Veloce-linux.tar.gz |
| macOS Intel + Apple Silicon | Veloce-macos-universal.dmg, Veloce-macos-universal.zip |

The source archive excludes generated build trees, credentials, downloaded libraries and node_modules. Hiddify archives are pinned in scripts/core.py. The optional AppImage runtime is also hash-checked. If the upstream continuous build changes, review its replacement before updating the checksum.

## Source and credits

The original Android logo, typography, translations, flag artwork and manual protocol schema come from [Veloce Android](https://github.com/frank-vpl/Veloce) by Hossein Pira. Distribution conventions follow [CCloud-GUI](https://github.com/frank-vpl/CCloud-GUI). See [Hiddify Core v6.1.1](https://github.com/hiddify/hiddify-core/tree/v6.1.1), [Hiddify Geo](https://github.com/hiddify/hiddify-geo/tree/rule-set), [Natural Earth](https://www.naturalearthdata.com/), [flag-icons](https://github.com/lipis/flag-icons) and the licenses directory. This project is GPL-3.0-only.
