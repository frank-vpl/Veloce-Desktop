# DNS

DNS settings live under **Settings** → **Network** and take effect on reconnect.

| Setting | Default | Notes |
| --- | --- | --- |
| Remote DNS | `tcp://8.8.8.8` | Always uses the selected outbound |
| Bootstrap DNS | `1.1.1.1` | Resolves infrastructure hostnames, including proxy/resolver hosts before the tunnel is usable |
| IP strategy | `prefer_ipv6` | IPv6 preferred; can be changed in Settings |
| FakeDNS | Off | Native fake-IP mappings in TUN mode |
| Direct DNS | Off | Use a separate configured resolver for direct-domain routes and direct outbound resolution |
| Direct DNS address | Blank | IP, DNS URL or `local`; when enabled and blank, use the configured remote resolver address as the separate direct resolver |
| No cache | Off | Disables ordinary DNS caching |

Remote queries remain on the selected outbound even when Direct DNS is enabled.
WireGuard/AmneziaWG/OpenVPN DNS from the profile remains on the tunnel and is
never used as the separate direct resolver. With Direct DNS disabled, direct routes
use the bootstrap IP. Domain-only custom rules are mirrored to DNS (direct,
proxy or reject), and regional domain rules use direct DNS. Rules requiring
ports, IP addresses, networks or process identities cannot be evaluated reliably
against a desktop OS DNS query; the connection routing rules still apply.

FakeDNS uses the native Hiddify Core v6.2.1 fake-IP server and its legacy DNS
fallback action: ordinary address queries receive mapped IPv4/IPv6 addresses;
non-address queries fall through to real remote DNS. Direct-domain queries
precede FakeDNS. The fake ranges are excluded from LAN bypass, and resolution for
GeoIP routing uses real remote DNS. Fake mappings are in-memory only, with
short (30-second) DNS TTLs to reduce stale OS cache entries on reconnect.
This is not a copy of the full Hiddify multi-resolver selection algorithm.

Also configurable: MTU (default 9000), TUN stack (default `mixed`), multiplexing, TLS
fragmentation and its delay, and the delay-test URL (default
`http://captive.apple.com/hotspot-detect.html`, the same default as the Android app; a
stored copy of the previous `https://www.gstatic.com/generate_204` default is migrated
automatically, while a custom URL you typed is kept).

In System Proxy/Proxy mode, apps or OS DNS clients that never use the proxy are
not captured. TUN is required for system-wide DNS interception and FakeDNS.
If sites do not load, check DNS, MTU, multiplexing, fragment delay, the test URL
and per-process selection. Verify using your own DNS leak test on each platform
before relying on the connection.

## Smart DNS (`dns://`)

Subscriptions and manual profiles support **Smart DNS** (`dns://`) entries:

```text
dns://dns.example.com:8443?type=https&path=%2Fq%2F<id>%2F<token>#DNS%20(DoH)
dns://81.12.80.6?type=udp#DNS%20(UDP)
```

Supported transports are `https` (DoH), `h3` (DoH3), `tls` (DoT), `quic` (DoQ),
`tcp` and `udp`. `path` is URL-decoded and accepted only for `https` and `h3`.
When a subscription includes both `type=https` and `type=udp`, `type=https` is
ordered first so authenticated DoH is preferred.

- **Auto-IP registration vs manual verification:** Authenticated DoH
  (`type=https` with a personal `path`) lets the provider learn and update your
  source IP automatically on incoming DNS queries — Veloce makes no client-side
  IP-registration or public-IP lookup request. Plain DNS (`udp`/`tcp`/`tls`/
  `quic`) carries no account credentials, so you may need to verify or register
  your current public IP on the provider's website whenever your network or IP
  changes.
- **DNS-only TUN mode:** Smart DNS profiles have no proxy outbound
  (`isDnsOnly: true`). Connecting starts a minimal `sing-box` TUN session with
  `hijack-dns`, `strategy: "ipv4_only"`, a `direct` outbound, and reject rules
  for raw TCP `:53` probes and well-known public DoH/DoT endpoints on ports
  `853`/`443`. When `server` is a hostname, Bootstrap DNS (`local-dns`, default
  `1.1.1.1`) resolves only that hostname via `domain_resolver` and a DNS rule.
  Smart DNS profiles cannot be chained, added as Bond legs, or used with LAN
  sharing, and the WebRTC firewall guard stays off so normal direct UDP traffic
  works.
- **macOS resolver note:** On macOS, on-link LAN/router DNS resolvers can bypass
  the TUN default route; Veloce temporarily points the primary network service
  to `1.1.1.1` and `1.0.0.1` while connected and restores the previous settings
  on disconnect or exit.
- **Latency testing:** Smart DNS entries are excluded from the shared proxy
  probe core, bulk **Test all** proxy runs, and top-of-list delay sorting.
  Clicking **Test** on a single Smart DNS row measures a direct DNS round trip
  against the resolver (`udp`, `tcp`, DoH `application/dns-message` POST for
  `https`/`h3`, or TCP connect for `tls`).
- **Credential privacy:** Treat a DoH `path` (`/q/<id>/<token>`) as a secret
  credential. Veloce masks it in the manual form, never includes it in logs or
  error messages, and strips it from shared JSON/QR exports.
