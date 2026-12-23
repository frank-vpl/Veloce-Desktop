# Testing

## Automated checks

```sh
npm test
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo test --manifest-path src-tauri/Cargo.toml --locked
cargo build --manifest-path src-tauri/Cargo.toml --release --features custom-protocol --locked
python3 scripts/smoke.py src-tauri/target/release/veloce
```

The smoke test creates a short-lived loopback HTTP target, checks the authenticated controller
and requests HTTP 204 through the local proxy. It needs a regular network namespace. CI runs the
interface tests, Rust format check and Rust tests on every build, and the smoke test on Linux.

## Manual checklist

- Import a subscription, share links, a QR image and files of every format
  (WireGuard `.conf`, OpenVPN `.ovpn`, `.txt`, sing-box JSON, Clash YAML, Base64, SIP008),
  including a file whose extension lies about its contents
- On Profiles, the button reads only **New subscription**; **Local** opens
  the local-subscription creation flow and **External link** opens Add
  profile preset to the URL type, in every interface language
- Create a local subscription, add configs into it one by one and as a list,
  and add a local config choosing it (or a new one) as the destination
- Add WireGuard, OpenConnect, OpenVPN and IKEv2 profiles with the manual
  forms (the Manual Protocol list's VPN section starts with WireGuard,
  like Add profile → VPN); connect, cancel while connecting, disconnect;
  check none of the four has a Test button in any delay mode and Test
  all skips them
- Edit a VLESS and a WireGuard server with the pencil; check the selection,
  favorite and group survive, and the new settings connect
- Run URL, TCP and ICMP tests, single and all; stop a batch mid-run
- Connect in System Proxy and TUN mode; switch servers while connected
- Region routing Off / Automatic / Custom with GeoSite and GeoIP toggles
- Per-process Exclude/Only in TUN mode; LAN sharing with password
- Vault password set/remove; portable mode; autostart; tray; update check
- Every interface language, including RTL Persian and Arabic

## Release checklist

1. Dispatch **Veloce desktop** with the version and publish **disabled**; verify all eight
   packages and `SHA256SUMS.txt` (no source ZIP asset — GitHub provides tag archives).
2. Install each package on a clean machine/VM for its platform.
3. Only then dispatch again with publish enabled. Existing tags are never overwritten.
