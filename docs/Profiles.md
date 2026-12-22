# Profiles and Subscriptions

## Import formats

Press `Ctrl/Cmd+N` to open the import dialog. Veloce Desktop accepts:

- **Subscription URL** — fetched and parsed; changing the URL keeps saved servers until refresh
- **Share links** — pasted links for the supported protocols
- **Local text file** — a file containing links or a subscription body
- **QR image** — decoded locally in the app
- **sing-box JSON** — outbound/endpoint configuration
- **WireGuard .conf** — a wg-quick file (Add profile → WireGuard, the File tab, or pasted text); `[Interface]`/`[Peer]` are converted to a sing-box WireGuard endpoint, including DNS, MTU, preshared key, AllowedIPs and PersistentKeepalive. Script hooks such as `PostUp` are ignored and never executed
- **Manual form** — full inputs for 15 outbound and 7 endpoint types
- **Aether** — Add profile → Aether: a named Cloudflare WARP profile with no server,
  link or config file (see below)

WireGuard .conf files are converted locally; other formats use Hiddify's parser. The application rebuilds routing from the selected node and its
supported dependencies; it ignores supplied inbounds and provider routing. No arbitrary commands
or custom file paths are supported. Some endpoints need credentials or functionality unavailable
on a given operating system. Import limits: 4 MiB per feed, 3,000 servers total.

## Aether (Cloudflare WARP)

An Aether profile needs nothing from a provider. Veloce bundles the
[Aether core](https://github.com/CluvexStudio/Aether) v2.5.0 (AGPL-3.0, unmodified,
SHA-256-verified at build time) and runs it as a separate, unelevated child process:
it registers a free WARP identity, scans for a reachable Cloudflare gateway, and
serves SOCKS5 on a random loopback port that sing-box then dials as the selected
outbound. The first connection can take a while — the status line says Aether is
scanning — and a thorough/ironclad scan on a filtered network can take minutes.

The form (Add profile → Aether, and the pencil button on the Aether server row to
edit it later with everything prefilled) covers: protocol — MASQUE (recommended),
WireGuard, Gool (WireGuard in MASQUE), Gool classic (WireGuard in WireGuard) or
MASQUE-in-MASQUE; gateway scan mode (turbo / balanced / thorough / verified /
ironclad); IP version; MASQUE transport HTTP/3 or HTTP/2; noize obfuscation profile;
ECH; ClientHello fragmentation; a manual peer (`ip:port`, or `outer,inner` for the
nested modes — empty scans automatically); exit location (`DE,SE` to allow only
those countries, `!IR` to block); NAT64 for Gool (`auto`, `off`, a country list, or
your own `/96` prefix); tunnel DNS resolvers; and WireGuard keepalive. Changes apply
on reconnect; editing the connected profile asks you to disconnect first, like other
profiles. Delay tests for Aether always run the URL test through the tunnel, since
there is no fixed server to ping.

The form also has two tools, like PattNG's Aether editor. **Scan endpoint** runs
the core with the form's current settings, lets it scan for and validate a
gateway, and fills the manual peer with the endpoint it selected — save the
profile to keep it, and later connections skip the scan. **Generate WARP keys**
registers fresh WARP identities (WireGuard/MASQUE keys, per protocol or all
five) through the core's `--register` run; registration happens in a scratch
folder and the new identity files replace the old ones only once it succeeds,
so a failed or cancelled run leaves the keys in use untouched. Both tools are
cancellable and refuse to run while an Aether session is connected. Connecting
itself is cancellable too: while a connection is in flight the power button
stays clickable, and tapping it again stops the attempt.

In TUN mode sing-box routes the `aether` process itself direct, before sniffing and
DNS hijack, so Aether's gateway traffic never loops into its own tunnel; in System
Proxy mode Aether starts before the proxy is set, with a cleaned proxy environment.
It is killed on disconnect, server switch and app exit (job object on Windows,
process group + watchdog on Linux/macOS). The WARP identity Aether registers is
stored in the app data directory (`aether/` beside the profile vault), so it
survives updates; use Generate WARP keys in the form to register fresh identities. Aether is not
affiliated with Cloudflare, and WARP use is subject to Cloudflare's terms.

## Protocols

| Category | Supported |
| --- | --- |
| Proxy outbounds | VLESS · VMess · Trojan · Shadowsocks · Hysteria · Hysteria2 · TUIC · AnyTLS · ShadowTLS · SOCKS · HTTP · SSH · Snell · Naive · Tailcat |
| VPN endpoints | WireGuard · Tailscale · OpenConnect · OpenVPN · IKEv2 · SSTP · MASQUE |
| Bundled core | Aether (Cloudflare WARP: MASQUE · WireGuard · Gool · Gool classic · MASQUE-in-MASQUE) |
| Transports | TCP · WebSocket · HTTP · HTTPUpgrade · gRPC · QUIC |
| Security | TLS · REALITY · uTLS fingerprinting |

Support for individual options depends on Hiddify Core v6.1.1, the Aether core v2.5.0 and the host.

## Storage and sharing

Profiles are stored in an AES-GCM vault. By default the local key sits in the same data
directory; set a separate vault password in **Settings → Security** for Argon2id-based protection,
especially in portable mode, and keep a backup. Hiddify's parser requires a short-lived plaintext
input file on disk; a process crash can leave a temporary file. Only share exported links or QR
images privately — a subscription link contains its token, and other apps may read the clipboard.
