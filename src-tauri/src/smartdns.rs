/*!
 * Smart DNS (`dns://`) subscription parsing, DNS-only sing-box config
 * generation, and direct DNS round-trip latency probing.
 *
 * Security note: authenticated DoH/DoH3 paths (e.g. `/q/<id>/<token>`)
 * act as per-subscription credentials. Never log, print, or include
 * `path` values in error messages.
 */
use crate::{config::Request, err, Result};
use base64::Engine;
use rand::Rng;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::{IpAddr, TcpStream, ToSocketAddrs, UdpSocket},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const SUPPORTED_TRANSPORTS: &[&str] = &["https", "h3", "tls", "quic", "tcp", "udp"];

const ANTI_BYPASS_CIDRS: &[&str] = &[
    "8.8.8.8/32",
    "8.8.4.4/32",
    "2001:4860:4860::8888/128",
    "2001:4860:4860::8844/128",
    "1.1.1.1/32",
    "1.0.0.1/32",
    "1.1.1.2/32",
    "1.0.0.2/32",
    "2606:4700:4700::1111/128",
    "2606:4700:4700::1001/128",
    "2606:4700:4700::1112/128",
    "2606:4700:4700::1002/128",
    "9.9.9.9/32",
    "149.112.112.112/32",
    "9.9.9.11/32",
    "149.112.112.11/32",
    "2620:fe::fe/128",
    "2620:fe::9/128",
    "94.140.14.14/32",
    "94.140.15.15/32",
    "2a10:50c0::ad1:ff/128",
    "2a10:50c0::ad2:ff/128",
    "208.67.222.222/32",
    "208.67.220.220/32",
];

fn transport_rank(transport: &str) -> u8 {
    match transport {
        "https" => 0,
        "h3" => 1,
        "tls" => 2,
        "quic" => 3,
        "tcp" => 4,
        "udp" => 5,
        _ => 9,
    }
}

/// True when a node represents a DNS-only Smart DNS profile.
pub fn is_smart_dns(node: &Value) -> bool {
    node["isDnsOnly"] == true || node["raw"]["type"] == "smartdns"
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn sanitize_tag(input: &str) -> String {
    input
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect::<String>()
        .trim()
        .chars()
        .take(60)
        .collect()
}

fn decode_b64_once(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty()
        || !compact
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
    {
        return None;
    }
    let normalized = compact.replace('-', "+").replace('_', "/");
    let pad = (4 - normalized.len() % 4) % 4;
    let mut padded = normalized;
    for _ in 0..pad {
        padded.push('=');
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(padded)
        .ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let trimmed = decoded.trim().to_owned();
    if trimmed.is_empty() || trimmed == input.trim() {
        None
    } else {
        Some(trimmed)
    }
}

/// Peel up to 3 Base64 / URL-safe Base64 layers (matching model.ts decodeLayers).
pub fn decode_layers(raw: &str) -> String {
    let mut text = raw.trim().to_owned();
    for _ in 0..3 {
        match decode_b64_once(&text) {
            Some(next) => text = next,
            None => break,
        }
    }
    text
}

/// Parse a single `dns://` Smart DNS URI into a `smartdns` profile object.
///
/// Format:
/// `dns://<host>[:<port>]?type=<https|h3|tls|quic|udp|tcp>[&path=<path>][#<remark>]`
pub fn parse_dns_uri(line: &str) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.len() < 7 || !trimmed[..6].eq_ignore_ascii_case("dns://") {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    let url = url::Url::parse(trimmed).ok()?;
    if url.scheme() != "dns" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?.trim_matches(['[', ']']).to_owned();
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return None;
    }
    let port = match url.port() {
        Some(0) => return None,
        other => other,
    };

    let mut transport: Option<String> = None;
    let mut path: Option<String> = None;
    if let Some(query) = url.query() {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            match k.to_ascii_lowercase().as_str() {
                "type" => {
                    let t = percent_decode(v).trim().to_ascii_lowercase();
                    if !SUPPORTED_TRANSPORTS.contains(&t.as_str()) {
                        return None;
                    }
                    transport = Some(t);
                }
                "path" => {
                    let decoded = percent_decode(v);
                    if !decoded.is_empty() {
                        path = Some(decoded);
                    }
                }
                _ => {}
            }
        }
    }
    let transport = transport?;

    let fragment = url
        .fragment()
        .map(percent_decode)
        .map(|s| sanitize_tag(&s))
        .filter(|s| !s.is_empty());
    let tag = fragment.unwrap_or_else(|| sanitize_tag(&host));

    let mut obj = json!({
        "type": "smartdns",
        "tag": if tag.is_empty() { host.clone() } else { tag },
        "server": host,
        "transport": transport,
    });
    if let Some(p) = port {
        obj["server_port"] = json!(p);
    }
    // Path is allowed ONLY for `https` and `h3`.
    if matches!(transport.as_str(), "https" | "h3") {
        if let Some(raw_path) = path {
            let normalized = if raw_path.starts_with('/') {
                raw_path
            } else {
                format!("/{raw_path}")
            };
            if normalized.chars().any(char::is_control) {
                return None;
            }
            obj["path"] = json!(normalized);
        }
    }
    Some(obj)
}

/// Separate `dns://` Smart DNS entries from the rest of a subscription body.
///
/// If no `dns://` lines are present, returns the original input untouched.
/// Extracted entries are sorted with `https` (DoH) first so auto-IP
/// registration resolvers are preferred over plain UDP.
pub fn split_subscription(input: &str) -> (String, Vec<Value>) {
    let decoded = decode_layers(input);
    let mut dns_entries = Vec::new();
    let mut other_lines = Vec::new();
    let mut saw_dns_scheme = false;

    for raw_line in decoded.lines() {
        let trimmed = raw_line.trim();
        if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("dns://") {
            saw_dns_scheme = true;
            if let Some(entry) = parse_dns_uri(trimmed) {
                dns_entries.push(entry);
            }
            continue;
        }
        other_lines.push(raw_line);
    }

    if !saw_dns_scheme {
        return (input.to_owned(), Vec::new());
    }

    dns_entries.sort_by_key(|entry| transport_rank(entry["transport"].as_str().unwrap_or("udp")));
    let rest = other_lines
        .into_iter()
        .filter(|l| !l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    (rest, dns_entries)
}

/// Validate a `smartdns` raw node object and extract its fields.
fn validate_node(raw: &Value) -> Result<(String, Option<u16>, String, Option<String>)> {
    let host = raw["server"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_whitespace))
        .ok_or("Missing Smart DNS server")?
        .trim_matches(['[', ']'])
        .to_owned();
    let transport = raw["transport"]
        .as_str()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| SUPPORTED_TRANSPORTS.contains(&s.as_str()))
        .ok_or("Invalid Smart DNS transport")?;
    let port = match raw.get("server_port") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let p = v
                .as_u64()
                .filter(|p| (1..=65535).contains(p))
                .ok_or("Invalid Smart DNS port")?;
            Some(p as u16)
        }
    };
    let path = if matches!(transport.as_str(), "https" | "h3") {
        match raw.get("path").and_then(Value::as_str) {
            Some(p) if !p.is_empty() => {
                if !p.starts_with('/') || p.chars().any(char::is_control) {
                    // Never echo `path` back — it is a secret credential.
                    return Err("Invalid Smart DNS path".into());
                }
                Some(p.to_owned())
            }
            _ => None,
        }
    } else {
        None
    };
    Ok((host, port, transport, path))
}

/// Build the minimal sing-box DNS-only TUN configuration for a Smart DNS node.
///
/// Matches the Smart DNS specification while omitting fields rejected by
/// Hiddify Core v6.2.1 (such as deprecated `dns.independent_cache` and
/// unknown `log.disable_color`).
pub fn build_config(req: &Request, api: u16, secret: &str) -> Result<Value> {
    let (host, port, transport, path) = validate_node(&req.node["raw"])?;
    let s = &req.settings;
    let is_ip = host.parse::<IpAddr>().is_ok();

    let bootstrap = s["bootstrap"]
        .as_str()
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "1.1.1.1".to_owned());

    let mut proxy_dns = json!({
        "tag": "proxy-dns",
        "type": transport,
        "server": host,
    });
    if let Some(p) = port {
        proxy_dns["server_port"] = json!(p);
    }
    if let Some(p) = path {
        proxy_dns["path"] = json!(p);
    }
    if !is_ip {
        proxy_dns["domain_resolver"] = json!("local-dns");
    }

    let local_dns = json!({
        "tag": "local-dns",
        "type": "udp",
        "server": bootstrap,
    });

    let dns_rules = if !is_ip {
        json!([
            {
                "domain": [host],
                "server": "local-dns"
            }
        ])
    } else {
        json!([])
    };

    let log_level = match s["log"].as_str() {
        Some(level @ ("trace" | "debug" | "info" | "warn" | "error" | "fatal" | "panic")) => level,
        Some("off") => "fatal",
        _ => "warn",
    };

    Ok(json!({
        "log": {
            "level": log_level,
            "disabled": s["log"] == "off",
            "timestamp": true
        },
        "dns": {
            "servers": [proxy_dns, local_dns],
            "rules": dns_rules,
            "final": "proxy-dns",
            "strategy": "ipv4_only"
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "auto_route": true,
                "strict_route": false,
                "stack": "gvisor"
            }
        ],
        "outbounds": [
            {
                "type": "direct",
                "tag": "direct"
            }
        ],
        "endpoints": [],
        "route": {
            "rules": [
                {
                    "action": "sniff"
                },
                {
                    "protocol": "dns",
                    "action": "hijack-dns"
                },
                {
                    "network": ["tcp"],
                    "port": [53],
                    "action": "reject"
                },
                {
                    "ip_cidr": ANTI_BYPASS_CIDRS,
                    "port": [853, 443],
                    "action": "reject",
                    "method": "default"
                }
            ],
            "final": "direct",
            "auto_detect_interface": true,
            "default_domain_resolver": {
                "server": "local-dns"
            }
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{api}"),
                "secret": secret
            }
        }
    }))
}

/// Build a minimal RFC 1035 DNS A query packet for `example.com`.
fn build_dns_query(txid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in ["example", "com"] {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    pkt
}

fn valid_dns_response(resp: &[u8], expected_txid: u16) -> bool {
    resp.len() >= 12
        && u16::from_be_bytes([resp[0], resp[1]]) == expected_txid
        && (resp[2] & 0x80) != 0
}

fn default_port(transport: &str) -> u16 {
    match transport {
        "https" | "h3" => 443,
        "tls" | "quic" => 853,
        _ => 53,
    }
}

/// Measure a single DNS round trip directly against the Smart DNS resolver
/// (never proxying through an outbound). Error strings never contain `path`.
pub fn measure_dns_latency(node: &Value, timeout: Duration, cancel: &AtomicBool) -> Result<u64> {
    if cancel.load(Ordering::SeqCst) {
        return Err(crate::delay::STOPPED.into());
    }
    let (host, port, transport, path) = validate_node(&node["raw"])?;
    let port = port.unwrap_or_else(|| default_port(&transport));
    let txid: u16 = rand::thread_rng().gen();
    let query = build_dns_query(txid);
    let ms = |t: Instant| t.elapsed().as_millis().max(1) as u64;

    match transport.as_str() {
        "udp" => {
            let addr = (host.as_str(), port)
                .to_socket_addrs()
                .map_err(|_| "DNS resolver address lookup failed")?
                .next()
                .ok_or("DNS resolver address not found")?;
            let bind_addr = if addr.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let sock = UdpSocket::bind(bind_addr).map_err(err)?;
            sock.set_read_timeout(Some(timeout)).map_err(err)?;
            sock.set_write_timeout(Some(timeout)).map_err(err)?;
            if cancel.load(Ordering::SeqCst) {
                return Err(crate::delay::STOPPED.into());
            }
            let start = Instant::now();
            sock.send_to(&query, addr)
                .map_err(|_| "DNS UDP send failed")?;
            let mut buf = [0u8; 512];
            let (n, _) = sock
                .recv_from(&mut buf)
                .map_err(|_| "DNS UDP query timed out or failed")?;
            if !valid_dns_response(&buf[..n], txid) {
                return Err("Invalid DNS response".into());
            }
            Ok(ms(start))
        }
        "tcp" => {
            let addr = (host.as_str(), port)
                .to_socket_addrs()
                .map_err(|_| "DNS resolver address lookup failed")?
                .next()
                .ok_or("DNS resolver address not found")?;
            if cancel.load(Ordering::SeqCst) {
                return Err(crate::delay::STOPPED.into());
            }
            let start = Instant::now();
            let mut stream =
                TcpStream::connect_timeout(&addr, timeout).map_err(|_| "DNS TCP connect failed")?;
            stream.set_read_timeout(Some(timeout)).map_err(err)?;
            stream.set_write_timeout(Some(timeout)).map_err(err)?;
            let len = (query.len() as u16).to_be_bytes();
            stream
                .write_all(&len)
                .and_then(|()| stream.write_all(&query))
                .map_err(|_| "DNS TCP send failed")?;
            let mut rlen = [0u8; 2];
            stream
                .read_exact(&mut rlen)
                .map_err(|_| "DNS TCP query timed out or failed")?;
            let size = u16::from_be_bytes(rlen) as usize;
            if !(12..=4096).contains(&size) {
                return Err("Invalid DNS response".into());
            }
            let mut buf = vec![0u8; size];
            stream
                .read_exact(&mut buf)
                .map_err(|_| "DNS TCP read failed")?;
            if !valid_dns_response(&buf, txid) {
                return Err("Invalid DNS response".into());
            }
            Ok(ms(start))
        }
        "https" | "h3" => {
            let host_fmt = if host.contains(':') {
                format!("[{host}]")
            } else {
                host
            };
            let endpoint_path = path.unwrap_or_else(|| "/dns-query".to_owned());
            let url = format!("https://{host_fmt}:{port}{endpoint_path}");
            let client = reqwest::blocking::Client::builder()
                .no_proxy()
                .timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|_| "DoH client initialization failed")?;
            if cancel.load(Ordering::SeqCst) {
                return Err(crate::delay::STOPPED.into());
            }
            let start = Instant::now();
            let res = client
                .post(&url)
                .header("Content-Type", "application/dns-message")
                .header("Accept", "application/dns-message")
                .body(query)
                .send()
                .map_err(|e| {
                    // Never include the URL (contains secret DoH path).
                    if e.is_timeout() {
                        "DoH query timed out".to_owned()
                    } else {
                        "DoH query failed".to_owned()
                    }
                })?;
            if !res.status().is_success() {
                return Err(format!(
                    "DoH server returned HTTP {}",
                    res.status().as_u16()
                ));
            }
            let body = res.bytes().map_err(|_| "DoH response read failed")?;
            if !valid_dns_response(&body, txid) {
                return Err("Invalid DNS response".into());
            }
            Ok(ms(start))
        }
        "tls" => {
            let addr = (host.as_str(), port)
                .to_socket_addrs()
                .map_err(|_| "DNS resolver address lookup failed")?
                .next()
                .ok_or("DNS resolver address not found")?;
            if cancel.load(Ordering::SeqCst) {
                return Err(crate::delay::STOPPED.into());
            }
            let start = Instant::now();
            let _ = TcpStream::connect_timeout(&addr, timeout).map_err(|_| "DoT connect failed")?;
            Ok(ms(start))
        }
        _ => Err("DNS latency test is not supported for this transport".into()),
    }
}

/// Temporarily point the primary macOS network service to off-link DNS
/// resolvers so LAN/router DNS queries do not bypass TUN `hijack-dns`.
/// Restores the original DNS configuration when dropped.
#[cfg(target_os = "macos")]
pub struct MacDnsGuard {
    service: String,
    previous: Vec<String>,
}

#[cfg(target_os = "macos")]
impl MacDnsGuard {
    fn run(args: &[&str]) -> Result<String> {
        let out = std::process::Command::new("/usr/sbin/networksetup")
            .env("LC_ALL", "C")
            .args(args)
            .output()
            .map_err(err)?;
        if !out.status.success() {
            return Err("macOS DNS update failed".into());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    pub fn install() -> Result<Option<Self>> {
        let route = std::process::Command::new("/sbin/route")
            .env("LC_ALL", "C")
            .args(["-n", "get", "default"])
            .output()
            .map_err(err)?;
        if !route.status.success() {
            return Ok(None);
        }
        let route_text = String::from_utf8_lossy(&route.stdout);
        let Some(dev) = route_text
            .lines()
            .find_map(|x| x.trim().strip_prefix("interface: "))
        else {
            return Ok(None);
        };
        let list = Self::run(&["-listnetworkserviceorder"])?;
        let Some(pair) = list
            .lines()
            .collect::<Vec<_>>()
            .windows(2)
            .find(|p| p[1].contains(&format!("Device: {dev})")))
            .map(|p| p[0].to_owned())
        else {
            return Ok(None);
        };
        let Some((_, service)) = pair.split_once(") ") else {
            return Ok(None);
        };
        let current = Self::run(&["-getdnsservers", service])?;
        let previous: Vec<String> = if current.contains("There aren't any DNS Servers") {
            Vec::new()
        } else {
            current
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect()
        };
        Self::run(&["-setdnsservers", service, "1.1.1.1", "1.0.0.1"])?;
        Ok(Some(Self {
            service: service.to_owned(),
            previous,
        }))
    }
}

#[cfg(target_os = "macos")]
impl Drop for MacDnsGuard {
    fn drop(&mut self) {
        let mut args = vec!["-setdnsservers", self.service.as_str()];
        if self.previous.is_empty() {
            args.push("Empty");
        } else {
            for s in &self.previous {
                args.push(s.as_str());
            }
        }
        let _ = Self::run(&args);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_supported_dns_uris() {
        let doh = parse_dns_uri(
            "dns://dns.example.com:8443?type=https&path=%2Fq%2Fabc%2Fsecret#%F0%9F%94%92%20DNS%20(AI%20%2B%20Gaming)",
        )
        .unwrap();
        assert_eq!(doh["type"], "smartdns");
        assert_eq!(doh["server"], "dns.example.com");
        assert_eq!(doh["server_port"], 8443);
        assert_eq!(doh["transport"], "https");
        assert_eq!(doh["path"], "/q/abc/secret");
        assert_eq!(doh["tag"], "🔒 DNS (AI + Gaming)");

        let udp = parse_dns_uri("dns://81.12.80.6?type=udp&path=%2Fignored#Plain%20DNS").unwrap();
        assert_eq!(udp["server"], "81.12.80.6");
        assert!(udp.get("server_port").is_none());
        assert_eq!(udp["transport"], "udp");
        // Path is allowed ONLY for https and h3.
        assert!(udp.get("path").is_none());
        assert_eq!(udp["tag"], "Plain DNS");

        for (t, keep_path) in [
            ("https", true),
            ("h3", true),
            ("tls", false),
            ("quic", false),
            ("tcp", false),
            ("udp", false),
        ] {
            let uri = format!("dns://dns.example.com?type={t}&path=%2Fq%2F1%2F2");
            let parsed = parse_dns_uri(&uri).unwrap();
            assert_eq!(parsed["transport"], t);
            assert_eq!(parsed.get("path").is_some(), keep_path);
        }

        // Invalid URIs are rejected.
        for bad in [
            "https://dns.example.com?type=https",
            "dns://dns.example.com",
            "dns://dns.example.com?type=bogus",
            "dns://user:pass@dns.example.com?type=https",
            "dns://dns.example.com:0?type=udp",
            "dns://?type=udp",
        ] {
            assert!(parse_dns_uri(bad).is_none(), "expected None for {bad}");
        }
    }

    #[test]
    fn splits_base64_subscription_and_prefers_https() {
        let raw_lines = [
            "vless://uuid@example.com:443?encryption=none#Normal",
            "dns://81.12.80.6?type=udp#DNS%20UDP",
            "dns://dns.example.com:8443?type=https&path=%2Fq%2Fid%2Ftok#DNS%20DoH",
        ]
        .join("\n");
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw_lines);
        let (rest, dns) = split_subscription(&b64);
        assert_eq!(rest, "vless://uuid@example.com:443?encryption=none#Normal");
        assert_eq!(dns.len(), 2);
        // `https` must be ordered before `udp`.
        assert_eq!(dns[0]["transport"], "https");
        assert_eq!(dns[1]["transport"], "udp");

        // Subscription without dns:// lines passes through untouched.
        let (untouched, none) = split_subscription("vless://uuid@example.com:443#Only");
        assert_eq!(untouched, "vless://uuid@example.com:443#Only");
        assert!(none.is_empty());
    }

    #[test]
    fn builds_dns_only_tun_config_for_domain_and_ip() {
        let req_domain = Request {
            node: json!({
                "isDnsOnly": true,
                "raw": {
                    "type": "smartdns",
                    "tag": "Smart DoH",
                    "server": "dns.example.com",
                    "server_port": 8443,
                    "transport": "https",
                    "path": "/q/id/secret"
                }
            }),
            settings: json!({"mode":"proxy","bootstrap":"1.1.1.1","log":"warn"}),
            chain_node: None,
            aether_port: None,
            chain_port: None,
            data_dir: None,
        };
        let cfg = build_config(&req_domain, 19090, "sec").unwrap();
        assert_eq!(cfg["dns"]["strategy"], "ipv4_only");
        assert_eq!(cfg["dns"]["final"], "proxy-dns");
        assert!(cfg["dns"].get("independent_cache").is_none());
        assert!(cfg["log"].get("disable_color").is_none());
        assert_eq!(cfg["dns"]["servers"][0]["tag"], "proxy-dns");
        assert_eq!(cfg["dns"]["servers"][0]["type"], "https");
        assert_eq!(cfg["dns"]["servers"][0]["server"], "dns.example.com");
        assert_eq!(cfg["dns"]["servers"][0]["server_port"], 8443);
        assert_eq!(cfg["dns"]["servers"][0]["path"], "/q/id/secret");
        assert_eq!(cfg["dns"]["servers"][0]["domain_resolver"], "local-dns");
        assert_eq!(cfg["dns"]["servers"][1]["tag"], "local-dns");
        assert_eq!(cfg["dns"]["servers"][1]["server"], "1.1.1.1");
        assert_eq!(
            cfg["dns"]["rules"][0],
            json!({"domain": ["dns.example.com"], "server": "local-dns"})
        );
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["inbounds"][0]["type"], "tun");
        assert_eq!(cfg["inbounds"][0]["strict_route"], false);
        assert_eq!(cfg["inbounds"][0]["stack"], "gvisor");
        assert_eq!(
            cfg["outbounds"],
            json!([{"type": "direct", "tag": "direct"}])
        );
        assert_eq!(cfg["route"]["final"], "direct");
        assert_eq!(cfg["route"]["auto_detect_interface"], true);
        assert_eq!(
            cfg["route"]["default_domain_resolver"],
            json!({"server": "local-dns"})
        );
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["protocol"], "dns");
        assert_eq!(rules[1]["action"], "hijack-dns");
        assert!(rules
            .iter()
            .any(|r| r["port"] == json!([853, 443]) && r["action"] == "reject"));

        // IP-literal server omits domain_resolver and bootstrap rule.
        let mut req_ip = req_domain.clone();
        req_ip.node["raw"] = json!({
            "type": "smartdns",
            "tag": "Smart UDP",
            "server": "81.12.80.6",
            "transport": "udp"
        });
        let ip_cfg = build_config(&req_ip, 19090, "sec").unwrap();
        assert!(ip_cfg["dns"]["servers"][0].get("domain_resolver").is_none());
        assert!(ip_cfg["dns"]["rules"].as_array().unwrap().is_empty());

        // Invalid path error must never leak the secret path.
        let mut req_bad = req_domain;
        req_bad.node["raw"]["path"] = json!("secret-token-no-slash");
        let err_msg = build_config(&req_bad, 19090, "sec").unwrap_err();
        assert!(!err_msg.contains("secret-token-no-slash"));
    }

    #[test]
    fn dns_query_packet_and_response_check() {
        let q = build_dns_query(0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[4..6], &[0x00, 0x01]); // QDCOUNT = 1
        let mut resp = q.clone();
        resp[2] |= 0x80; // QR = 1
        assert!(valid_dns_response(&resp, 0x1234));
        assert!(!valid_dns_response(&resp, 0x5678));
        assert!(!valid_dns_response(&q, 0x1234));
    }

    #[test]
    fn smartdns_integrates_with_config_guard_and_chain() {
        let dns_node = json!({
            "id": "d1",
            "isDnsOnly": true,
            "raw": {
                "type": "smartdns",
                "tag": "Smart DoH",
                "server": "dns.example.com",
                "server_port": 8443,
                "transport": "https",
                "path": "/q/id/tok"
            }
        });
        let req = Request {
            node: dns_node.clone(),
            settings: json!({"mode":"tun","webrtc":"proxy","bootstrap":"1.1.1.1"}),
            chain_node: None,
            aether_port: None,
            chain_port: None,
            data_dir: None,
        };
        let cfg = crate::config::build(
            &req,
            std::path::Path::new("resources"),
            12334,
            12335,
            "s",
            false,
        )
        .unwrap();
        assert_eq!(cfg["inbounds"][0]["type"], "tun");
        assert_eq!(cfg["outbounds"][0]["type"], "direct");
        assert_eq!(crate::guard::plan(&req, false), crate::guard::Plan::Off);

        let mut chained = req;
        chained.node["chain"] = json!({"mode":"after","partnerId":"p1","partnerName":"P"});
        chained.chain_node = Some(json!({"id":"p1","raw":{"type":"vless","tag":"P"}}));
        assert!(crate::config::chain_info(&chained).is_err());

        let proxy_with_dns_partner = Request {
            node: json!({"id":"p1","raw":{"type":"vless","tag":"P"},"chain":{"mode":"after","partnerId":"d1","partnerName":"D"}}),
            settings: json!({"mode":"tun"}),
            chain_node: Some(dns_node),
            aether_port: None,
            chain_port: None,
            data_dir: None,
        };
        assert!(crate::config::chain_info(&proxy_with_dns_partner).is_err());
    }
}
