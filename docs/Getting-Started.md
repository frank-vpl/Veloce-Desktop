# Getting Started

## Install

Download a package for your platform from
[GitHub Releases](https://github.com/frank-vpl/Veloce-Desktop/releases) when a release is
published, and verify it against `SHA256SUMS.txt`.

| Platform | Package | Requirements |
| --- | --- | --- |
| Windows x64 | `Veloce-windows-setup.exe` or portable ZIP | WebView2 Runtime; build is unsigned |
| Linux x86_64 | DEB, RPM, AppImage or tar.gz | WebKitGTK 4.1, GTK 3; workflow targets Ubuntu 22.04 |
| macOS universal | DMG or ZIP (Intel + Apple Silicon) | macOS 11.0+; ad-hoc signed, not notarized |

Portable mode: a `portable.flag` beside the binary, `Veloce.portable` next to `Veloce.app`, or a
matching `.portable` file next to the AppImage selects a `Veloce-Data` folder. This applies to
Veloce data, not OS-managed WebView caches.

## First connection

1. Press `Ctrl/Cmd+N` and add your own trusted subscription, import share links or a file
   (WireGuard `.conf`, OpenVPN `.ovpn`, `.txt`, sing-box JSON, Clash YAML, Base64 and SIP008 are
   detected from the contents), create a local subscription, or add a WireGuard/OpenConnect/
   OpenVPN/IKEv2 profile manually in the VPN tab. See [Profiles](Profiles.md).
2. Select a server. Optionally run a delay test from **Servers** — URL test (default, real request
   through the server), TCP or ICMP; the type is selectable in **Settings**. WireGuard,
   OpenConnect, OpenVPN and IKEv2 have no delay test in any mode: their rows have no Test
   button and Test all skips them.
3. Choose the mode **before** connecting:
   - **System Proxy** (default) — sets WinINET (Windows), GNOME-compatible GSettings (Linux) or the
     active macOS network service. Programs that ignore system proxy settings are not covered.
     Disable existing PAC scripts first. A snapshot enables restoration on normal shutdown and
     next startup.
   - **TUN Mode** — captures traffic through a virtual interface and needs administrator
     permission (UAC, polkit or macOS authorization), asked once per app session:
     disconnecting or switching servers does not prompt again. Linux requires
     `/dev/net/tun` and `pkexec`.
     Approve only a build in a trusted directory.
4. Press the power button. Changing servers while connected reconnects automatically.
   The active status means the local core and controller are ready; use a URL test to check the
   remote server.

## Honest limitations

- Strict routing applies while the TUN interface is up. There is **no persistent, system-wide
  firewall kill switch** after a core crash. Keeping the local proxy configured on failure affects
  proxy-aware apps only.
- Direct routes reveal your local network address to their destinations.
- Verify routing, leak behavior and DNS before relying on this build.

Network edits in Settings/Routing take effect on reconnect.
