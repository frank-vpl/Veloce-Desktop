# DNS

DNS settings live under **Settings** and take effect on reconnect.

| Setting | Default | Notes |
| --- | --- | --- |
| Remote DNS | `tcp://8.8.8.8` | Resolved through the tunnel |
| Bootstrap DNS | `1.1.1.1` | Resolves the server's own hostname before connecting |
| IP strategy | `prefer_ipv6` | IPv6 preferred; can be changed in Settings |
| FakeDNS | Off | Optional fake-IP mapping |
| Direct DNS | Off | Optional local resolver for direct/regional domains |
| No cache | Off | Disables DNS caching |

Also configurable: MTU (default 9000), TUN stack (default `mixed`), multiplexing, TLS
fragmentation and its delay, and the delay-test URL (default
`http://captive.apple.com/hotspot-detect.html`, the same default as the Android app; a
stored copy of the previous `https://www.gstatic.com/generate_204` default is migrated
automatically, while a custom URL you typed is kept).

If sites do not load while the tunnel is up, check DNS, MTU, multiplexing, fragment delay, the
test URL and per-process selection first. Verify for DNS leaks with your own test before relying
on the connection.
