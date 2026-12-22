# Building

## Requirements

- Rust stable 1.88+ with rustfmt (MSVC toolchain on Windows)
- Node.js 24
- Python 3.11+
- [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) for the host:
  Visual Studio C++ Build Tools + WebView2 on Windows, Xcode on macOS, and on Ubuntu 22.04 the
  packages listed in `.github/workflows/build.yaml` (WebKitGTK 4.1, appindicator, librsvg, …)

## Develop

```sh
npm ci
python3 scripts/core.py   # Windows: python scripts/core.py
npm run tauri dev
```

`scripts/core.py` downloads Hiddify Core v6.1.1's matching shared library from the official
release, checks the published archive digest, and extracts only the expected files. For an
offline build, supply the original tarball as `VELOCE_CORE_TAR`. The Rust worker loads the
shared library in a dedicated process; no separate Hiddify installation is needed. Running Vite
alone (`npm run dev`) does not provide the native bridge; `node scripts/preview.mjs` produces a
standalone interface preview with simulated traffic — never enter private credentials into it.

## Release build

```sh
npm run build
cargo build --manifest-path src-tauri/Cargo.toml --release --features custom-protocol --locked
```

## CI and releases

Dispatch **Veloce desktop** in GitHub Actions with a version. Leave **publish** disabled for a
test build: the workflow builds on Windows, Ubuntu 22.04 and macOS (universal), validates the
eight packages, adds the versioned source ZIP and `SHA256SUMS.txt`, and preserves existing tags.
Only an explicit publish run creates a release. Windows is unsigned; macOS is ad-hoc signed and
not notarized. The workflow has not yet been run in the target repository.

Project layout: `src/` React interface, `src-tauri/` Rust backend, `scripts/` core bootstrap and
packaging, `packaging/` NSIS installer, RPM spec and `.desktop` file.

## Windows application manifest

The Windows executable embeds `src-tauri/app.manifest` (wired in
`src-tauri/build.rs` through tauri-build `WindowsAttributes::app_manifest`).
It declares Windows 10/11 support, PerMonitorV2 DPI awareness, long-path
awareness, the UTF-8 active code page and Common Controls v6 visual styles.

The requested execution level is `asInvoker`: the main application never
requires administrator rights. TUN mode elevates only the separate core
helper process through ShellExecuteW `runas`. The helper stays alive for
the whole app session and receives connect/disconnect/server-switch
commands over an authenticated loopback connection, so the UAC prompt
appears only for the first TUN connect (or if the helper died).
