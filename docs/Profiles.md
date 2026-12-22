# Profiles and Subscriptions

## Import formats

Press `Ctrl/Cmd+N` to open the import dialog. Veloce Desktop accepts:

- **Subscription URL** — fetched and parsed; changing the URL keeps saved servers until refresh
- **Share links** — pasted links for the supported protocols
- **Local text file** — a file containing links or a subscription body
- **QR image** — decoded locally in the app
- **sing-box JSON** — outbound/endpoint configuration
- **Manual form** — full inputs for 15 outbound and 7 endpoint types

Import uses Hiddify's parser. The application rebuilds routing from the selected node and its
supported dependencies; it ignores supplied inbounds and provider routing. No arbitrary commands
or custom file paths are supported. Some endpoints need credentials or functionality unavailable
on a given operating system. Import limits: 4 MiB per feed, 3,000 servers total.

## Protocols

| Category | Supported |
| --- | --- |
| Proxy outbounds | VLESS · VMess · Trojan · Shadowsocks · Hysteria · Hysteria2 · TUIC · AnyTLS · ShadowTLS · SOCKS · HTTP · SSH · Snell · Naive · Tailcat |
| VPN endpoints | WireGuard · Tailscale · OpenConnect · OpenVPN · IKEv2 · SSTP · MASQUE |
| Transports | TCP · WebSocket · HTTP · HTTPUpgrade · gRPC · QUIC |
| Security | TLS · REALITY · uTLS fingerprinting |

Support for individual options depends on Hiddify Core v6.1.1 and the host.

## Storage and sharing

Profiles are stored in an AES-GCM vault. By default the local key sits in the same data
directory; set a separate vault password in **Settings → Security** for Argon2id-based protection,
especially in portable mode, and keep a backup. Hiddify's parser requires a short-lived plaintext
input file on disk; a process crash can leave a temporary file. Only share exported links or QR
images privately — a subscription link contains its token, and other apps may read the clipboard.
