/*!
 * Core configuration building and validation.
 *
 * Turns the frontend's selected node plus settings into the sing-box
 * (Hiddify) configuration the worker runs: routing, DNS, TUN and
 * system-proxy inbounds, and the chained Aether/Psiphon/Tor outbounds.
 * Everything arriving from the webview is re-validated here; the
 * frontend's own checks are only for fast feedback.
 */
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as V};
use std::{
    net::{IpAddr, UdpSocket},
    path::Path,
};

#[derive(Clone, Deserialize, Serialize)]
pub struct Request {
    pub node: V,
    pub settings: V,
    /*
     * Set by the main process after it spawns the bundled Aether core:
     * the loopback SOCKS5 port sing-box should dial. Never sent by the
     * frontend; the elevated TUN helper only receives the finished
     * port, Aether itself always runs unelevated.
     */
    #[serde(default)]
    pub aether_port: Option<u16>,
    /*
     * Psiphon "after-server" chain: loopback port of the extra mixed
     * inbound sing-box serves the embedded server outbound on, which
     * Psiphon then dials through (--upstream). Set by the main
     * process only, like aether_port.
     */
    #[serde(default)]
    pub chain_port: Option<u16>,
    /*
     * App data directory, set by the main process only: Tor and
     * Tailscale state lives under it (the resources directory the
     * core runs from may be read-only). Never sent by the frontend.
     */
    #[serde(default)]
    pub data_dir: Option<String>,
}
/// This machine's private LAN address, if it has one.
pub fn lan() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:53").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v) if v.is_private() => Some(v.to_string()),
        _ => None,
    }
}
/// Reject config keys that could point the core at local files.
pub fn check(v: &V) -> Result<()> {
    match v {
        V::Object(obj) => {
            for (key, value) in obj {
                let k = key.to_lowercase().replace('-', "_");
                if k.ends_with("_path")
                    || (k.ends_with("_directory")
                        && !matches!(k.as_str(), "state_directory" | "data_directory"))
                    || matches!(
                        k.as_str(),
                        "directory"
                            | "command"
                            | "executable"
                            | "file_descriptor"
                            | "system"
                            | "system_interface"
                            | "listen"
                            | "plugin_path"
                            | "external_ui"
                            | "output"
                            | "inbounds"
                            | "services"
                            | "experimental"
                            | "script"
                            | "environment"
                            | "include"
                            | "download_detour"
                            | "certificate_provider"
                    )
                    // `platform` is the Call outbound's service
                    // field; anywhere else it stays rejected.
                    || (k == "platform"
                        && obj.get("type").and_then(V::as_str) != Some("call"))
                    || (k == "plugin"
                        && !matches!(value.as_str(), Some("obfs-local" | "v2ray-plugin" | "")))
                {
                    return Err(format!("Unsupported profile field: {key}"));
                }
                check(value)?;
            }
        }
        V::Array(items) => {
            for item in items {
                check(item)?
            }
        }
        _ => (),
    }
    Ok(())
}
pub fn proxy_kind(kind: &str) -> bool {
    matches!(
        kind,
        "socks"
            | "http"
            | "shadowsocks"
            | "vless"
            | "vmess"
            | "trojan"
            | "ssh"
            | "hysteria"
            | "hysteria2"
            | "tuic"
            | "shadowtls"
            | "snell"
            | "anytls"
            | "naive"
            | "tailcat"
            | "wireguard"
            | "tailscale"
            | "openconnect"
            | "openvpn-client"
            | "ikev2-client"
            | "sstp-client"
            | "masque-client"
            | "tor"
            | "shadowquic"
            | "sudoku"
            | "mieru"
            | "juicity"
            | "trusttunnel"
            | "dnstt"
            | "masterdns"
            | "gooserelay"
            | "soar"
            | "call"
            | "bond"
            | "awg"
    )
}
pub fn endpoint_kind(kind: &str) -> bool {
    matches!(
        kind,
        "wireguard"
            | "awg"
            | "tailscale"
            | "openconnect"
            | "openvpn-client"
            | "ikev2-client"
            | "sstp-client"
            | "masque-client"
    )
}
/// Parse and validate one DNS server setting into a sing-box server.
pub fn dns(raw: &str) -> Result<V> {
    let raw = raw.trim();
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(json!({"type":"udp","server":ip.to_string()}));
    }
    let url = url::Url::parse(raw).map_err(|_| "Invalid DNS")?;
    if !matches!(
        url.scheme(),
        "tls" | "https" | "tcp" | "udp" | "quic" | "h3"
    ) || url.username() != ""
        || url.password().is_some()
    {
        return Err("Invalid DNS".into());
    }
    let host = url
        .host_str()
        .ok_or("Missing DNS host")?
        .trim_matches(['[', ']']);
    let mut server = json!({"type":url.scheme(),"server":host});
    if let Some(port) = url.port() {
        server["server_port"] = json!(port)
    }
    if !url.path().is_empty() && url.path() != "/" && matches!(url.scheme(), "https" | "h3") {
        server["path"] = json!(url.path())
    }
    if host.parse::<IpAddr>().is_err() {
        server["domain_resolver"] = json!("v-bootstrap")
    }
    Ok(server)
}
pub fn number(s: &V, key: &str, min: u64, max: u64) -> Result<u64> {
    s[key]
        .as_u64()
        .filter(|v| (min..=max).contains(v))
        .ok_or_else(|| format!("{key} must be {min}–{max}"))
}
/*
 * The app-only auth_user_pass marker an imported `auth-user-pass`
 * .ovpn carries (so the UI can ask for the username/password at
 * connect time) must never reach the core, which knows no such
 * field. Strip it here, and fail clearly instead of a core
 * authentication error when the credentials are still missing.
 */
fn openvpn_credentials(server: &mut V) -> Result<()> {
    let required = server
        .as_object_mut()
        .and_then(|o| o.remove("auth_user_pass"))
        .is_some_and(|v| v == json!(true));
    if required
        && (server["username"]
            .as_str()
            .is_none_or(|v| v.trim().is_empty())
            || server["password"].as_str().is_none_or(|v| v.is_empty()))
    {
        return Err("OpenVPN username and password are required".into());
    }
    Ok(())
}

pub fn is_tor_profile(node: &V) -> bool {
    node["raw"]["type"] == "tor" && node["raw"]["tor"].is_object()
}
pub fn tor_mode(node: &V) -> String {
    match node["raw"]["tor"]["mode"].as_str().unwrap_or("alone") {
        mode @ ("alone" | "server-after" | "tor-after" | "tor-aether") => mode.to_owned(),
        _ => "alone".to_owned(),
    }
}
fn state_name(raw: &V, fallback: &str) -> String {
    /*
     * Deterministic per-profile state directory name: sanitized tag
     * plus a short hash of the profile, so two profiles that share
     * a name never share Tor/Tailscale state.
     */
    let tag = raw["tag"].as_str().unwrap_or(fallback);
    let clean: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(32)
        .collect();
    let clean = clean.trim_matches('-');
    let mut hash = 2166136261u32;
    for byte in raw.to_string().bytes() {
        hash = (hash ^ byte as u32).wrapping_mul(16777619);
    }
    format!(
        "{}-{:08x}",
        if clean.is_empty() { fallback } else { clean },
        hash
    )
}
fn state_dir(req: &Request, kind: &str, raw: &V) -> String {
    let name = state_name(raw, kind);
    match &req.data_dir {
        Some(base) if !base.is_empty() => Path::new(base)
            .join(kind)
            .join(name)
            .to_string_lossy()
            .into_owned(),
        _ => format!("{kind}/{name}"),
    }
}
/*
 * Validate a Tor profile and build its sing-box tor outbound.
 * Bridges go through extra_args so several lines keep their order;
 * the exit country is a torrc option. Aether-after-Tor is not
 * offered (the Aether child cannot dial through Tor), and
 * obfs4/snowflake pluggable transports are not bundled.
 */
pub fn tor_dir(root: &Path) -> std::path::PathBuf {
    // macOS ships both arches side by side; elsewhere one tree.
    #[cfg(target_os = "macos")]
    {
        root.join(if cfg!(target_arch = "aarch64") {
            "tor-arm64"
        } else {
            "tor-x86_64"
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        root.join("tor")
    }
}
pub fn tor_executable(root: &Path) -> std::path::PathBuf {
    /*
     * Windows execs the GUI-subsystem veloce-tor launcher instead
     * of tor.exe itself: the core worker has no console to inherit
     * (it is the GUI Veloce.exe), so exec'ing the console tor.exe
     * directly made Windows open a visible Tor console window.
     * The launcher starts the real tor.exe beside itself with
     * CREATE_NO_WINDOW; see tor-launcher/src/main.rs.
     */
    tor_dir(root).join(if cfg!(windows) {
        "veloce-tor.exe"
    } else {
        "tor"
    })
}
fn tor_outbound(
    req: &Request,
    root: &Path,
    node: &V,
    tag: &str,
    detour: Option<&str>,
) -> Result<V> {
    let t = &node["raw"]["tor"];
    let mode = tor_mode(node);
    if t["mode"].as_str().is_some_and(|m| m != mode) {
        return Err("Invalid Tor mode".into());
    }
    let country = t["exitCountry"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_uppercase();
    if !country.is_empty()
        && !(country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase()))
    {
        return Err("Invalid Tor exit country".into());
    }
    let bridges: Vec<&str> = t["bridges"]
        .as_str()
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    for bridge in &bridges {
        let has_addr = bridge.split_whitespace().any(|part| {
            part.rsplit_once(':').is_some_and(|(_, port)| {
                !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit())
            })
        });
        if bridge.chars().any(|c| c.is_control()) || !has_addr {
            return Err("Invalid Tor bridge line".into());
        }
    }
    /*
     * The desktop core library execs a tor binary despite the
     * with_embedded_tor tag, so Veloce bundles the official Tor
     * daemon (expert bundle) and points the outbound at it. A
     * missing bundle fails clearly instead of a core exec error.
     */
    let executable = tor_executable(root);
    if root.is_dir() && !executable.is_file() {
        return Err(
            "Bundled Tor executable was not found. Reinstall Veloce or rebuild with scripts/core.py."
                .into(),
        );
    }
    let mut out = json!({
        "type": "tor",
        "tag": tag,
        "executable_path": executable.to_string_lossy(),
        "data_directory": state_dir(req, "tor", &node["raw"]),
    });
    if let Some(detour) = detour {
        out["detour"] = json!(detour);
    }
    if !bridges.is_empty() {
        let mut args = vec![json!("--UseBridges"), json!("1")];
        // Pluggable transports (obfs4/snowflake/meek_lite/webtunnel)
        // run through the bundled lyrebird binary.
        let lyrebird = tor_dir(root)
            .join("pluggable_transports")
            .join(if cfg!(windows) {
                "lyrebird.exe"
            } else {
                "lyrebird"
            });
        let mut transports: Vec<&str> = vec![];
        for bridge in &bridges {
            if let Some(transport) = bridge.split_whitespace().next() {
                if matches!(transport, "obfs4" | "snowflake" | "meek_lite" | "webtunnel")
                    && !transports.contains(&transport)
                {
                    transports.push(transport);
                }
            }
        }
        for transport in transports {
            args.push(json!("--ClientTransportPlugin"));
            args.push(json!(format!(
                "{transport} exec {}",
                lyrebird.to_string_lossy()
            )));
        }
        for bridge in bridges {
            args.push(json!("--Bridge"));
            args.push(json!(bridge));
        }
        out["extra_args"] = json!(args);
    }
    let mut torrc = json!({});
    if !country.is_empty() {
        torrc["ExitNodes"] = json!(format!("{{{country}}}"));
        torrc["StrictNodes"] = json!("1");
    }
    // Bundled geoip data so ExitNodes country selection works
    // without a system Tor installation.
    let geoip = tor_dir(root).join("geoip");
    if geoip.is_file() {
        torrc["GeoIPFile"] = json!(geoip.to_string_lossy());
    }
    let geoip6 = tor_dir(root).join("geoip6");
    if geoip6.is_file() {
        torrc["GeoIPv6File"] = json!(geoip6.to_string_lossy());
    }
    if torrc.as_object().is_some_and(|o| !o.is_empty()) {
        out["torrc"] = torrc;
    }
    let _ = mode;
    Ok(out)
}
fn cidr_ok(value: &str) -> bool {
    let (ip, prefix) = match value.trim().split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (value.trim(), None),
    };
    let Ok(addr) = ip.parse::<IpAddr>() else {
        return false;
    };
    match prefix {
        None => true,
        Some(prefix) => prefix
            .parse::<u32>()
            .is_ok_and(|bits| bits <= if addr.is_ipv6() { 128 } else { 32 }),
    }
}
fn cidr_of(value: &str) -> String {
    let value = value.trim();
    if value.contains('/') {
        value.to_owned()
    } else if value.contains(':') {
        format!("{value}/128")
    } else {
        format!("{value}/32")
    }
}
fn csv(value: &V) -> Vec<String> {
    value
        .as_str()
        .unwrap_or("")
        .split([',', '\n'])
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect()
}
// User routing rules, evaluated top to bottom before region
// routing. Re-validated here; the helper must not trust settings.
fn custom_rules(s: &V) -> Result<Vec<V>> {
    let Some(list) = s["customRules"].as_array() else {
        return Ok(vec![]);
    };
    if list.len() > 200 {
        return Err("Too many routing rules".into());
    }
    let mut rules = Vec::new();
    for rule in list {
        if rule["enabled"] == false {
            continue;
        }
        let action = rule["action"].as_str().unwrap_or("proxy");
        if !matches!(action, "proxy" | "direct" | "block") {
            return Err("Invalid routing rule action".into());
        }
        let network = rule["network"].as_str().unwrap_or("");
        if !matches!(network, "" | "tcp" | "udp") {
            return Err("Invalid routing rule network".into());
        }
        let suffixes = csv(&rule["domainSuffixes"]);
        let keywords = csv(&rule["domainKeywords"]);
        let cidrs = csv(&rule["ipCidrs"]);
        let ports = csv(&rule["ports"]);
        let processes = csv(&rule["processNames"]);
        if suffixes.is_empty()
            && keywords.is_empty()
            && cidrs.is_empty()
            && ports.is_empty()
            && processes.is_empty()
        {
            return Err("Add at least one condition to the rule".into());
        }
        for domain in suffixes.iter().chain(keywords.iter()) {
            if domain.chars().any(char::is_whitespace) || domain.contains("://") {
                return Err("Invalid domain in routing rule".into());
            }
        }
        for cidr in &cidrs {
            if !cidr_ok(cidr) {
                return Err("Invalid IP or CIDR in routing rule".into());
            }
        }
        let mut port_list = Vec::new();
        let mut ranges = Vec::new();
        for port in &ports {
            let parts: Vec<&str> = port.split([':', '-']).map(str::trim).collect();
            let numbers: Vec<u32> = parts
                .iter()
                .filter_map(|part| part.parse::<u32>().ok())
                .collect();
            if parts.len() > 2
                || numbers.len() != parts.len()
                || numbers.iter().any(|n| !(1..=65535).contains(n))
                || (numbers.len() == 2 && numbers[0] > numbers[1])
            {
                return Err("Invalid port in routing rule".into());
            }
            if numbers.len() == 2 {
                ranges.push(format!("{}:{}", numbers[0], numbers[1]));
            } else {
                port_list.push(numbers[0]);
            }
        }
        let mut out = json!({});
        if !suffixes.is_empty() {
            out["domain_suffix"] = json!(suffixes
                .iter()
                .map(|v| v.trim_start_matches('.').to_lowercase())
                .collect::<Vec<_>>());
        }
        if !keywords.is_empty() {
            out["domain_keyword"] = json!(keywords
                .iter()
                .map(|v| v.to_lowercase())
                .collect::<Vec<_>>());
        }
        if !cidrs.is_empty() {
            out["ip_cidr"] = json!(cidrs.iter().map(|v| cidr_of(v)).collect::<Vec<_>>());
        }
        if !port_list.is_empty() {
            out["port"] = json!(port_list);
        }
        if !ranges.is_empty() {
            out["port_range"] = json!(ranges);
        }
        if !processes.is_empty() {
            out["process_name"] = json!(processes);
        }
        if !network.is_empty() {
            out["network"] = json!([network]);
        }
        if action == "block" {
            out["action"] = json!("reject");
        } else {
            out["outbound"] = json!(if action == "direct" {
                "v-direct"
            } else {
                "v-selected"
            });
        }
        rules.push(out);
    }
    Ok(rules)
}
// Endpoint validation shared by the selected server and a chained
// partner (Psiphon/Tor): clear messages instead of core errors.
fn validate_endpoint(selected: &mut V, kind: &str) -> Result<()> {
    match kind {
        "openconnect" | "ikev2-client" | "sstp-client" | "masque-client" => {
            let server = selected["server"].as_str().unwrap_or("");
            if server.trim().is_empty()
                || (matches!(kind, "sstp-client" | "masque-client")
                    && server.chars().any(char::is_whitespace))
            {
                return Err("Missing server".into());
            }
        }
        "openvpn-client" => {
            let has_server = selected["server"]
                .as_str()
                .is_some_and(|v| !v.trim().is_empty());
            let has_servers = selected["servers"]
                .as_array()
                .is_some_and(|v| !v.is_empty());
            if !has_server && !has_servers {
                return Err("Missing server".into());
            }
            openvpn_credentials(selected)?;
        }
        _ => {}
    }
    if kind == "sstp-client" {
        let methods = match &selected["auth_methods"] {
            V::Array(items) => items
                .iter()
                .map(|v| v.as_str().unwrap_or("").to_lowercase())
                .collect::<Vec<_>>(),
            V::String(one) => vec![one.to_lowercase()],
            _ => vec![],
        };
        if methods.iter().any(|m| {
            !matches!(
                m.as_str(),
                "mschapv2"
                    | "mschap"
                    | "chap"
                    | "pap"
                    | "eap-mschapv2"
                    | "eap-md5"
                    | "eap-tls"
                    | "peap"
            )
        }) {
            return Err("Invalid SSTP authentication method".into());
        }
    }
    if kind == "masque-client" {
        if let Some(version) = selected.get("version") {
            if !matches!(version.as_u64(), Some(1..=3)) {
                return Err("Invalid MASQUE HTTP version".into());
            }
        }
        if let Some(path) = selected["path"].as_str() {
            if !path.trim().is_empty() && !path.trim().starts_with('/') {
                return Err("Invalid MASQUE path".into());
            }
        }
        for key in ["address", "advertise_routes"] {
            let list = match &selected[key] {
                V::Array(items) => items.clone(),
                V::String(one) => vec![json!(one)],
                _ => vec![],
            };
            if list
                .iter()
                .any(|v| v.as_str().is_none_or(|text| !cidr_ok(text)))
            {
                return Err("Invalid MASQUE address or route".into());
            }
        }
    }
    if matches!(kind, "sstp-client" | "masque-client") {
        if let Some(mtu) = selected.get("mtu") {
            if !mtu.as_u64().is_some_and(|v| (576..=9000).contains(&v)) {
                return Err("Invalid MTU".into());
            }
        }
        // TLS is the transport itself for both endpoints.
        if selected["tls"].is_object() {
            selected["tls"]["enabled"] = json!(true);
        } else {
            selected["tls"] = json!({"enabled": true});
        }
    }
    // Newer Hiddify outbounds/endpoints: clear required-field
    // errors here instead of a core startup failure. The core
    // still validates every option value itself.
    match kind {
        "awg" => {
            if selected["private_key"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
                || selected["peers"][0]["public_key"]
                    .as_str()
                    .is_none_or(|v| v.trim().is_empty())
                || selected["peers"][0]["address"]
                    .as_str()
                    .is_none_or(|v| v.trim().is_empty())
                || selected["peers"][0]["port"].as_u64().is_none()
            {
                return Err("Invalid AmneziaWG endpoint".into());
            }
        }
        "juicity" | "trusttunnel" | "sudoku" | "shadowquic" => {
            if selected["server"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
            {
                return Err("Missing server".into());
            }
        }
        "mieru" => {
            if selected["server"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
                || selected["portBindings"]
                    .as_array()
                    .is_none_or(|v| v.is_empty())
            {
                return Err("Mieru needs a server and port bindings".into());
            }
        }
        "dnstt" => {
            if selected["domain"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
                || selected["pubkey"]
                    .as_str()
                    .is_none_or(|v| v.trim().is_empty())
                || selected["resolvers"]
                    .as_array()
                    .is_none_or(|v| v.is_empty())
            {
                return Err("DNSTT needs a domain, public key and resolver".into());
            }
        }
        "masterdns" => {
            let domains_ok = selected["domains"]
                .as_array()
                .is_some_and(|v| !v.is_empty())
                || selected["domains"]
                    .as_str()
                    .is_some_and(|v| !v.trim().is_empty());
            let resolvers_ok = selected["resolvers"]
                .as_array()
                .is_some_and(|v| !v.is_empty())
                || selected["resolvers"]
                    .as_str()
                    .is_some_and(|v| !v.trim().is_empty());
            if !domains_ok
                || !resolvers_ok
                || selected["key"].as_str().is_none_or(|v| v.trim().is_empty())
            {
                return Err("MasterDNS needs a domain, key and resolver".into());
            }
        }
        "gooserelay" => {
            if selected["script_keys"]
                .as_array()
                .is_none_or(|v| v.is_empty())
                || selected["tunnel_key"]
                    .as_str()
                    .is_none_or(|v| v.trim().is_empty())
            {
                return Err("GooseRelay needs script keys and a tunnel key".into());
            }
        }
        "soar" => {
            if selected["domain"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
                || selected["public_key"]
                    .as_str()
                    .is_none_or(|v| v.trim().is_empty())
            {
                return Err("Soar needs a domain and public key".into());
            }
        }
        "call" => {
            if !matches!(
                selected["platform"].as_str(),
                Some("vk" | "telemost" | "dion" | "wbstream" | "bitrix")
            ) || selected["join_link"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
            {
                return Err("Call needs a platform and a join link".into());
            }
        }
        "bond" => {
            let legs = selected["outbounds"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if legs.len() < 2 {
                return Err("Bond needs at least two legs".into());
            }
            for key in ["download_ratio", "upload_ratio"] {
                let total: u64 = legs
                    .iter()
                    .map(|leg| leg[key].as_u64().unwrap_or(0) * leg["count"].as_u64().unwrap_or(1))
                    .sum();
                if total != 100 {
                    return Err("Bond ratios must add up to 100".into());
                }
            }
            for leg in &legs {
                let leg_kind = leg["outbound"]["type"].as_str().unwrap_or("");
                if !proxy_kind(leg_kind)
                    || matches!(leg_kind, "bond" | "tor" | "aether" | "psiphon")
                {
                    return Err("Bond legs must be supported server outbounds".into());
                }
                check(&leg["outbound"])?;
            }
        }
        _ => {}
    }
    if kind == "tailscale" {
        if selected["auth_key"]
            .as_str()
            .is_some_and(|v| v.chars().any(char::is_whitespace))
        {
            return Err("Invalid Tailscale auth key".into());
        }
        let control = selected["control_url"].as_str().unwrap_or("").trim();
        if !control.is_empty()
            && (!(control.starts_with("https://") || control.starts_with("http://"))
                || control.chars().any(char::is_whitespace))
        {
            return Err("Invalid Tailscale control URL".into());
        }
        for key in ["hostname", "exit_node"] {
            if selected[key]
                .as_str()
                .is_some_and(|v| v.chars().any(char::is_whitespace))
            {
                return Err("Invalid Tailscale hostname or exit node".into());
            }
        }
        let routes = match &selected["advertise_routes"] {
            V::Array(items) => items.clone(),
            V::String(one) => vec![json!(one)],
            _ => vec![],
        };
        if routes
            .iter()
            .any(|v| v.as_str().is_none_or(|text| !cidr_ok(text)))
        {
            return Err("Invalid Tailscale advertised route".into());
        }
    }
    Ok(())
}
/// Build the full sing-box configuration for one connection or probe.
pub fn build(
    req: &Request,
    root: &Path,
    port: u16,
    api: u16,
    secret: &str,
    probe: bool,
) -> Result<V> {
    let s = &req.settings;
    let n = &req.node;
    let tun = !probe && s["mode"] == "tun";
    let mut selected = n["raw"].clone();
    check(n)?;
    let kind = selected["type"]
        .as_str()
        .ok_or("Missing outbound")?
        .to_owned();
    // The protocol sing-box actually dials as v-selected; for a
    // Psiphon server-after profile that is the chained server.
    let mut selected_kind = kind.clone();
    let mut extra_out: Vec<V> = vec![];
    let mut extra_ep: Vec<V> = vec![];
    let psiphon_mode = if kind == "psiphon" {
        crate::aether::psiphon_mode(n)
    } else {
        String::new()
    };
    if kind == "psiphon" {
        // Validate again here; the helper must not trust the request.
        let settings = crate::aether::PsiphonSettings::parse(n)?;
        let port = req
            .aether_port
            .filter(|p| *p != 0)
            .ok_or("Psiphon core is not running")?;
        let psiphon_socks = json!({
            "type": "socks",
            "tag": "v-psiphon",
            "server": "127.0.0.1",
            "server_port": port,
            "version": "5",
        });
        match settings.mode.as_str() {
            /*
             * Server after Psiphon: any sing-box server (outbound or
             * endpoint) dialed through the Psiphon SOCKS listener
             * (detour). Psiphon carries TCP, so UDP-based servers
             * may not work in this direction.
             */
            "server-after" => {
                let mut server = crate::aether::psiphon_server(n);
                let server_kind = server["type"].as_str().unwrap_or("").to_owned();
                if !proxy_kind(&server_kind) || matches!(server_kind.as_str(), "tor" | "bond") {
                    return Err(
                        "Choose a server or paste its link or config for this Psiphon chain mode"
                            .into(),
                    );
                }
                check(&server)?;
                server["tag"] = json!("v-selected");
                server["detour"] = json!("v-psiphon");
                selected_kind = server_kind;
                selected = server;
                // Stashed for the outbound list below.
                selected["__psiphon_socks"] = psiphon_socks;
            }
            /*
             * Psiphon after server and the Aether/Psiphon modes serve
             * the finished chain on the SOCKS listener itself; the
             * embedded server is added as a chain outbound below.
             */
            _ => {
                selected = psiphon_socks;
                selected["tag"] = json!("v-selected");
            }
        }
    } else if kind == "aether" {
        // Validate the profile again here: the helper/supervisor that
        // builds this config must not trust the request blindly.
        crate::aether::Settings::parse(n)?;
        let port = req
            .aether_port
            .filter(|p| *p != 0)
            .ok_or("Aether core is not running")?;
        selected = json!({
            "type": "socks",
            "tag": "v-selected",
            "server": "127.0.0.1",
            "server_port": port,
            "version": "5",
        });
    } else if is_tor_profile(n) {
        // Tor embedded in the core; the partner (server or Aether)
        // is embedded in the profile like Psiphon's chain server.
        let mode = tor_mode(n);
        let partner = |req: &Request| -> Result<(V, String)> {
            let mut server = n["raw"]["tor"]["server"].clone();
            let server_kind = server["type"].as_str().unwrap_or("").to_owned();
            if !proxy_kind(&server_kind)
                || matches!(server_kind.as_str(), "tor" | "aether" | "psiphon" | "bond")
            {
                return Err("Choose the other hop for this Tor chain".into());
            }
            check(&server)?;
            if matches!(server_kind.as_str(), "wireguard" | "awg" | "openvpn-client") {
                if let Some(obj) = server.as_object_mut() {
                    // Server-after keeps the WireGuard/AmneziaWG/OpenVPN DNS
                    // for the tunnel resolver below.
                    if mode != "server-after" {
                        obj.remove("dns");
                    }
                }
            }
            validate_endpoint(&mut server, &server_kind)?;
            if server_kind == "openvpn-client" && server["mode"] != "static_key" {
                if let Some(cipher) = server.as_object_mut().and_then(|o| o.remove("cipher")) {
                    server
                        .as_object_mut()
                        .unwrap()
                        .entry("data_ciphers_fallback")
                        .or_insert(cipher);
                }
            }
            if server_kind == "tailscale" {
                server["state_directory"] = json!(state_dir(req, "tailscale", &server));
            }
            if let Some(port) = server.get("server_port") {
                if !port.as_u64().is_some_and(|v| (1..=65535).contains(&v)) {
                    return Err("Invalid server port".into());
                }
            }
            Ok((server, server_kind))
        };
        match mode.as_str() {
            "server-after" => {
                let (mut server, server_kind) = partner(req)?;
                server["tag"] = json!("v-selected");
                server["detour"] = json!("v-tor");
                selected_kind = server_kind;
                selected = server;
                extra_out.push(tor_outbound(req, root, n, "v-tor", None)?);
            }
            "tor-after" => {
                let (mut server, server_kind) = partner(req)?;
                server["tag"] = json!("v-chain");
                if endpoint_kind(&server_kind) {
                    extra_ep.push(server);
                } else {
                    extra_out.push(server);
                }
                selected = tor_outbound(req, root, n, "v-selected", Some("v-chain"))?;
                selected_kind = "tor".to_owned();
            }
            "tor-aether" => {
                // Aether (WARP) first, Tor exit: Aether runs as the
                // usual child process and Tor dials through it.
                let synthetic =
                    json!({"raw": {"type": "aether", "aether": n["raw"]["tor"]["aether"]}});
                crate::aether::Settings::parse(&synthetic)?;
                let port = req
                    .aether_port
                    .filter(|p| *p != 0)
                    .ok_or("Aether core is not running")?;
                extra_out.push(json!({
                    "type": "socks",
                    "tag": "v-aether",
                    "server": "127.0.0.1",
                    "server_port": port,
                    "version": "5",
                }));
                selected = tor_outbound(req, root, n, "v-selected", Some("v-aether"))?;
                selected_kind = "tor".to_owned();
            }
            _ => {
                selected = tor_outbound(req, root, n, "v-selected", None)?;
                selected_kind = "tor".to_owned();
            }
        }
    } else if !proxy_kind(&kind) {
        return Err("Unsupported proxy type".into());
    }
    selected["tag"] = json!("v-selected");
    if selected_kind == "tailscale" {
        /*
         * App-managed state: an imported state_directory is never
         * honored, so a profile cannot point the core at arbitrary
         * paths.
         */
        selected["state_directory"] = json!(state_dir(req, "tailscale", &n["raw"]));
    }
    if kind == "tor" && !is_tor_profile(n) {
        /*
         * A plain imported tor outbound: same bundled executable
         * and app-managed data dir; an imported executable_path is
         * never honored.
         */
        selected["executable_path"] = json!(tor_executable(root).to_string_lossy());
        selected["data_directory"] = json!(state_dir(req, "tor", &n["raw"]));
        if let Some(obj) = selected.as_object_mut() {
            obj.remove("tor_id");
        }
    }
    /*
     * WireGuard/AmneziaWG .conf and OpenVPN .ovpn import store their
     * DNS list
     * on the endpoint (sing-box endpoints have no DNS field). Consume
     * it here as the remote resolver and strip it before the core
     * sees it.
     */
    let wg_dns = if matches!(
        selected_kind.as_str(),
        "wireguard" | "awg" | "openvpn-client"
    ) {
        selected.as_object_mut().and_then(|o| o.remove("dns"))
    } else {
        None
    };
    /*
     * OpenConnect/OpenVPN/IKEv2 run inside the core as endpoints, so
     * there is no subprocess to loop through the TUN and no process
     * rule to add; the core dials their servers on the physical
     * interface like a WireGuard endpoint. Validate the fields the
     * core requires so a bad profile fails with a clear message
     * instead of a core startup error. Credentials and certificates
     * are only ever passed through this config, never logged.
     */
    validate_endpoint(&mut selected, &selected_kind)?;
    if selected_kind == "openvpn-client" && selected["mode"] != "static_key" {
        // The core rejects `cipher` in TLS mode; it is the negotiated
        // fallback there (data_ciphers_fallback).
        if let Some(cipher) = selected.as_object_mut().and_then(|o| o.remove("cipher")) {
            selected
                .as_object_mut()
                .unwrap()
                .entry("data_ciphers_fallback")
                .or_insert(cipher);
        }
    }
    if let Some(port) = selected.get("server_port") {
        if !port.as_u64().is_some_and(|v| (1..=65535).contains(&v)) {
            return Err("Invalid server port".into());
        }
    }
    if s["mux"] != "off" && !matches!(s["mux"].as_str(), Some("smux" | "yamux" | "h2mux" | "rmux"))
    {
        return Err("Invalid multiplex protocol".into());
    }
    if s["mux"] != "off"
        && matches!(
            selected_kind.as_str(),
            "shadowsocks" | "vless" | "vmess" | "trojan"
        )
    {
        selected["multiplex"] = json!({"enabled":true,"protocol":s["mux"],"max_streams":number(s,"streams",1,256)?,"padding":s["padding"]});
    }
    if s["fragment"] != "off" && selected["tls"]["enabled"] == true {
        let tls = &mut selected["tls"];
        tls["record_fragment"] = json!(s["fragment"] == "record");
        tls["fragment"] = json!(s["fragment"] == "segment");
        if s["fragment"] == "segment" {
            tls["fragment_fallback_delay"] =
                json!(format!("{}ms", number(s, "fragmentDelay", 1, 5000)?))
        }
    }
    let mut out = vec![json!({"type":"direct","tag":"v-direct"})];
    if let Some(socks) = selected
        .as_object_mut()
        .and_then(|o| o.remove("__psiphon_socks"))
    {
        out.push(socks);
    }
    let mut chain_server = None;
    if psiphon_mode == "after-server" {
        let mut server = crate::aether::psiphon_server(n);
        let server_kind = server["type"].as_str().unwrap_or("").to_owned();
        if !proxy_kind(&server_kind) || matches!(server_kind.as_str(), "tor" | "bond") {
            return Err(
                "Choose a server or paste its link or config for this Psiphon chain mode".into(),
            );
        }
        // Endpoint DNS/cipher handling mirrors the selected server.
        if matches!(server_kind.as_str(), "wireguard" | "awg" | "openvpn-client") {
            if let Some(obj) = server.as_object_mut() {
                obj.remove("dns");
            }
        }
        if server_kind == "openvpn-client" {
            openvpn_credentials(&mut server)?;
        }
        if server_kind == "openvpn-client" && server["mode"] != "static_key" {
            if let Some(cipher) = server.as_object_mut().and_then(|o| o.remove("cipher")) {
                server
                    .as_object_mut()
                    .unwrap()
                    .entry("data_ciphers_fallback")
                    .or_insert(cipher);
            }
        }
        check(&server)?;
        validate_endpoint(&mut server, &server_kind)?;
        if server_kind == "tailscale" {
            server["state_directory"] = json!(state_dir(req, "tailscale", &server));
        }
        server["tag"] = json!("v-chain");
        chain_server = Some(server);
    }
    let mut ep = vec![];
    if endpoint_kind(&selected_kind) {
        ep.push(selected)
    } else {
        out.push(selected)
    }
    if let Some(server) = chain_server {
        if endpoint_kind(server["type"].as_str().unwrap_or("")) {
            ep.push(server);
        } else {
            out.push(server);
        }
    }
    out.extend(extra_out);
    ep.extend(extra_ep);
    let mut ins =
        vec![json!({"type":"mixed","tag":"v-in","listen":"127.0.0.1","listen_port":port})];
    if psiphon_mode == "after-server" {
        let chain = req
            .chain_port
            .filter(|p| *p != 0)
            .ok_or("Psiphon chain inbound is not running")?;
        ins.push(
            json!({"type":"mixed","tag":"v-chain-in","listen":"127.0.0.1","listen_port":chain}),
        );
    }
    if tun {
        let addr = vec!["172.28.239.1/30", "fdfe:dcba:9876::1/126"];
        ins.push(json!({"type":"tun","tag":"v-tun","address":addr,"mtu":number(s,"mtu",1280,9000)?,"auto_route":true,"strict_route":true,"stack":s["stack"]}));
    }
    /*
     * LAN/Wi-Fi sharing is an app-owned forwarder in the main
     * process (see lan.rs) in front of the mixed inbound, so it can
     * start/stop live and offer protocol/bind/auth choices; the
     * core config never binds a LAN address itself.
     */
    let bootstrap = s["bootstrap"]
        .as_str()
        .unwrap_or("")
        .parse::<IpAddr>()
        .map_err(|_| "Invalid bootstrap DNS")?;
    let mut remote = dns(s["dns"].as_str().unwrap_or(""))?;
    if let Some(list) = wg_dns {
        let servers = list
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= 8)
            .ok_or("Invalid tunnel DNS")?;
        let mut parsed = Vec::new();
        for value in servers {
            parsed.push(
                value
                    .as_str()
                    .and_then(|v| v.parse::<IpAddr>().ok())
                    .ok_or("Invalid tunnel DNS")?,
            );
        }
        /*
         * The first Interface DNS becomes the remote resolver; it is
         * reached through the tunnel (detour below) unless the user
         * explicitly chose Direct DNS. Endpoint hostnames still resolve
         * via the bootstrap resolver, so tunnel-only DNS cannot deadlock.
         */
        remote = json!({"type":"udp","server":parsed[0].to_string()});
    }
    remote["tag"] = json!("v-dns");
    if s["dnsDirect"] != true {
        remote["detour"] = json!("v-selected")
    }
    let mut servers = vec![
        json!({"type":"udp","tag":"v-bootstrap","server":bootstrap.to_string()}),
        remote,
    ];
    for (key, target) in [
        ("outbounds", &mut out),
        ("endpoints", &mut ep),
        ("dns", &mut servers),
    ] {
        if let Some(deps) = n["deps"][key].as_array() {
            for dep in deps {
                let t = dep["type"].as_str().unwrap_or("");
                if (key != "dns"
                    && !proxy_kind(t)
                    && !matches!(t, "direct" | "selector" | "urltest"))
                    || (key == "dns"
                        && !matches!(
                            t,
                            "tls" | "udp" | "tcp" | "https" | "h3" | "quic" | "local" | ""
                        ))
                {
                    return Err("Unsupported dependency".into());
                }
                if !dep["tag"].as_str().is_some_and(|x| !x.starts_with("v-")) {
                    return Err("Invalid dependency tag".into());
                }
                let mut dep = dep.clone();
                if t == "tailscale" {
                    dep["state_directory"] = json!(state_dir(req, "tailscale", &dep));
                }
                if t == "tor" {
                    dep["executable_path"] = json!(tor_executable(root).to_string_lossy());
                    dep["data_directory"] = json!(state_dir(req, "tor", &dep));
                }
                target.push(dep);
            }
        }
    }
    let mut rules = vec![
        json!({"action":"sniff"}),
        json!({"protocol":"dns","action":"hijack-dns"}),
    ];
    if psiphon_mode == "after-server" {
        /*
         * Psiphon's own dials arrive on the chain inbound and must
         * leave through the embedded server outbound, never back
         * through Psiphon itself.
         */
        rules.insert(0, json!({"inbound":["v-chain-in"],"outbound":"v-chain"}));
    }
    let child_process =
        kind == "aether" || kind == "psiphon" || (is_tor_profile(n) && tor_mode(n) == "tor-aether");
    let tor_process = kind == "tor" || is_tor_profile(n);
    if tun && (child_process || tor_process) {
        /*
         * Critical loop guard, before sniff/hijack-dns and every other
         * rule: Aether/Psiphon/Tor child-process traffic must leave
         * directly, or the TUN would capture it and feed it back into
         * the tunnel it feeds. (Tor chained after a server/Aether
         * dials that hop over loopback, which direct still reaches.)
         */
        let mut names = vec![];
        if child_process {
            names.extend([
                "aether",
                "aether.exe",
                "psiphon-tunnel-core",
                "psiphon-tunnel-core.exe",
            ]);
        }
        if tor_process {
            names.extend([
                "tor",
                "tor.exe",
                "veloce-tor.exe",
                "lyrebird",
                "lyrebird.exe",
            ]);
        }
        rules.insert(0, json!({"process_name":names,"outbound":"v-direct"}));
    }
    let mut dr = vec![];
    let mut sets = vec![];
    if !probe {
        /*
         * WebRTC route (Settings -> Network, default proxy): the
         * sniff action above already ran, so the core can match the
         * sniffed STUN/DTLS protocols WebRTC media and ICE use; the
         * well-known STUN/TURN ports are matched too, for flows the
         * sniffer cannot classify. These rules sit after the TUN
         * loop guard and Psiphon chain inbound (inserted at the
         * front) and before custom rules, LAN bypass, region
         * routing and split tunneling, so the chosen route wins
         * over all of them: proxy = the selected outbound/chain
         * (v-selected), direct = bypass, block = reject. They apply
         * in every service mode to traffic that reaches the core;
         * in System Proxy mode, apps that ignore the OS proxy never
         * reach it and cannot be covered. A selected server without
         * UDP support (or Tor) cannot carry WebRTC in proxy mode:
         * it fails instead of leaking outside the tunnel.
         */
        let webrtc = match s["webrtc"].as_str() {
            None | Some("proxy") => "proxy",
            Some(mode @ ("direct" | "block")) => mode,
            Some(_) => return Err("Invalid WebRTC route".into()),
        };
        let webrtc_action = |rule: &mut V| {
            if webrtc == "block" {
                rule["action"] = json!("reject");
            } else {
                rule["outbound"] = json!(if webrtc == "direct" {
                    "v-direct"
                } else {
                    "v-selected"
                });
            }
        };
        let mut by_protocol = json!({"protocol":["stun","dtls"],"network":["udp"]});
        webrtc_action(&mut by_protocol);
        rules.push(by_protocol);
        let mut by_port = json!({"port":[3478,5349,19302,19305],"network":["tcp","udp"]});
        webrtc_action(&mut by_port);
        rules.push(by_port);
        // Custom rules next, ahead of bypass-LAN, region routing
        // and split tunneling; first enabled match wins.
        rules.extend(custom_rules(s)?);
        if s["bypassLan"] == true {
            rules.push(json!({"ip_is_private":true,"outbound":"v-direct"}))
        }
        let region = s["region"].as_str().unwrap_or("other");
        if s["regional"] != "off"
            && matches!(region, "ir" | "cn" | "ru" | "af" | "id" | "tr" | "br")
        {
            for (name, key) in [("geosite", "geoSite"), ("geoip", "geoIp")] {
                if s["regional"] == "auto" || s[key] == true {
                    let tag = format!("{name}-{region}");
                    if name == "geosite" {
                        dr.push(
                            json!({"domain_suffix":[format!(".{region}")],"server":"v-bootstrap"}),
                        );
                        rules.push(
                            json!({"domain_suffix":[format!(".{region}")],"outbound":"v-direct"}),
                        );

                        // Do not install duplicated country lists as direct routes.
                        if matches!(region, "af" | "br" | "tr" | "id") {
                            continue;
                        }
                        dr.push(json!({"rule_set":tag,"server":"v-bootstrap"}));
                    } else {
                        rules.push(json!({"action":"resolve"}))
                    }
                    let path = root.join("geo").join(format!("{tag}.srs"));
                    if !path.is_file() {
                        return Err(format!("Missing {tag}"));
                    }
                    sets.push(json!({"type":"local","tag":tag,"format":"binary","path":path}));
                    rules.push(json!({"rule_set":tag,"outbound":"v-direct"}));
                }
            }
        }
        if tun && s["apps"] != "all" {
            let list: Vec<&str> = s["processes"]
                .as_str()
                .unwrap_or("")
                .split([',', '\n'])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .collect();
            if list.is_empty() {
                return Err("Specify at least one process name".into());
            }
            rules.push(
                json!({"process_name":list,"invert":s["apps"]=="only","outbound":"v-direct"}),
            );
        }
        if s["fakeDns"] == true && tun {
            servers.push(json!({"type":"fakeip","tag":"v-fake","inet4_range":"198.18.0.0/15","inet6_range":"fc00::/18"}));
            dr.push(json!({"query_type":["A","AAAA"],"server":"v-fake"}));
        }
    }
    let mut cfg = json!({
    "log":{"level":s["log"],"disabled":probe},
    "inbounds":ins,"outbounds":out,"endpoints":ep,
    "route":{"auto_detect_interface":tun,"rules":rules,"rule_set":sets,"default_domain_resolver":"v-bootstrap","final":"v-selected"},
    "dns":{"servers":servers,"rules":dr,"final":"v-dns","strategy":s["strategy"],"disable_cache":s["noCache"]},
    "experimental":{"clash_api":{"external_controller":format!("127.0.0.1:{api}"),"secret":secret}}
    });
    if (s["strategy"] == "ipv4_only" || s["strategy"] == "ipv6_only") && tun {
        // Keep the Aether process rule first so its gateway traffic
        // is never rejected by the IP-version guard either.
        let at = usize::from(tun && (child_process || tor_process))
            + usize::from(psiphon_mode == "after-server");
        cfg["route"]["rules"].as_array_mut().unwrap().insert(
            at,
            json!({"ip_version":if s["strategy"]=="ipv4_only" {6}else{4},"action":"reject"}),
        );
    }
    Ok(cfg)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> Request {
        Request {
            settings: json!({"mode":"tun","dns":"https://dns.example/dns-query","stack":"mixed","bootstrap":"1.1.1.1","mtu":1500,"strategy":"prefer_ipv6","apps":"only","processes":"foo.exe, bar","regional":"custom","region":"ir","geoIp":true,"geoSite":false,"fakeDns":true,"mux":"off","fragment":"off","noCache":false,"log":"warn"}),
            node: json!({"raw":{"type":"socks","tag":"foo","server":"127.0.0.1","server_port":9889}}),
            aether_port: None,
            chain_port: None,
            data_dir: None,
        }
    }
    #[test]
    fn strict_tunnel_and_selective_routing() {
        let r = request();
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        assert_eq!(cfg["route"]["final"], "v-selected");
        assert_eq!(cfg["route"]["rule_set"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["route"]["rule_set"][0]["tag"], "geoip-ir");
        assert_eq!(cfg["inbounds"][1]["strict_route"], true);
        assert_eq!(
            cfg["route"]["rules"].as_array().unwrap().last().unwrap()["invert"],
            true
        );
        assert_eq!(cfg["dns"]["servers"][1]["domain_resolver"], "v-bootstrap");
        if let Ok(path) = std::env::var("VELOCE_TEST_EXPORT") {
            std::fs::write(path, cfg.to_string()).unwrap();
        }
    }
    #[test]
    fn webrtc_route_modes_and_default() {
        // Missing setting (stored before the option existed) and an
        // explicit proxy both route WebRTC through v-selected.
        for (setting, outbound, action) in [
            (None, Some("v-selected"), None),
            (Some("proxy"), Some("v-selected"), None),
            (Some("direct"), Some("v-direct"), None),
            (Some("block"), None, Some("reject")),
        ] {
            let mut r = request();
            if let Some(mode) = setting {
                r.settings["webrtc"] = json!(mode);
            }
            // A custom rule that would match everything must not win
            // over the WebRTC route.
            r.settings["customRules"] = json!([{
                "enabled": true, "action": "direct",
                "domainSuffixes": "example.com"
            }]);
            let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
            let rules = cfg["route"]["rules"].as_array().unwrap();
            let by_protocol = rules
                .iter()
                .find(|rule| rule["protocol"] == json!(["stun", "dtls"]))
                .unwrap();
            let by_port = rules
                .iter()
                .find(|rule| rule["port"] == json!([3478, 5349, 19302, 19305]))
                .unwrap();
            for rule in [by_protocol, by_port] {
                assert_eq!(rule["outbound"].as_str(), outbound, "{setting:?}");
                assert_eq!(rule["action"].as_str(), action, "{setting:?}");
            }
            // WebRTC rules precede the custom rule.
            let webrtc_at = rules
                .iter()
                .position(|rule| rule["protocol"] == json!(["stun", "dtls"]))
                .unwrap();
            let custom_at = rules
                .iter()
                .position(|rule| rule["domain_suffix"] == json!(["example.com"]))
                .unwrap();
            assert!(webrtc_at < custom_at);
            // Delay probes get no WebRTC rules.
            let probe = build(&r, Path::new("resources"), 2345, 3456, "secret", true).unwrap();
            assert!(probe["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .all(|rule| rule["protocol"] != json!(["stun", "dtls"])));
        }
        let mut r = request();
        r.settings["webrtc"] = json!("sideways");
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
    }
    #[test]
    fn wireguard_dns_becomes_tunnel_resolver_and_is_stripped() {
        let mut r = request();
        r.node = json!({"endpoint":true,"raw":{"type":"wireguard","tag":"wg","address":["10.2.0.2/32"],"private_key":"x","dns":["10.2.0.1","1.1.1.1"],"peers":[{"address":"wg.example","port":51820,"public_key":"y","allowed_ips":["0.0.0.0/0"]}]}});
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        let endpoint = &cfg["endpoints"][0];
        assert_eq!(endpoint["type"], "wireguard");
        assert!(endpoint.get("dns").is_none());
        let remote = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "v-dns")
            .unwrap();
        assert_eq!(remote["server"], "10.2.0.1");
        assert_eq!(remote["detour"], "v-selected");
        r.node["raw"]["dns"] = json!(["not-an-ip"]);
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        // An AmneziaWG .conf import carries the same DNS list; it is
        // consumed and stripped exactly like WireGuard's.
        r.node = json!({"endpoint":true,"raw":{"type":"awg","tag":"awg","address":["10.8.0.2/32"],"private_key":"x","dns":["10.8.0.1"],"awg":{"jc":4,"s1":15,"h1":"1111111","random_trailers":true},"peers":[{"address":"wg.example","port":51820,"public_key":"y","preshared_key":"z","allowed_ips":["0.0.0.0/0"]}]}});
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        let endpoint = &cfg["endpoints"][0];
        assert_eq!(endpoint["type"], "awg");
        assert!(endpoint.get("dns").is_none());
        assert_eq!(endpoint["awg"]["jc"], 4);
        assert_eq!(endpoint["awg"]["random_trailers"], true);
        let remote = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "v-dns")
            .unwrap();
        assert_eq!(remote["server"], "10.8.0.1");
        assert_eq!(remote["detour"], "v-selected");
    }
    #[test]
    fn aether_becomes_loopback_socks_with_tun_loop_guard() {
        let mut r = request();
        r.node = json!({"raw":{"type":"aether","tag":"Warp","aether":{"protocol":"masque","scan":"balanced"}}});
        // Without a running Aether core there is nothing to dial.
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        r.aether_port = Some(18199);
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        let selected = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "v-selected")
            .unwrap();
        assert_eq!(selected["type"], "socks");
        assert_eq!(selected["server"], "127.0.0.1");
        assert_eq!(selected["server_port"], 18199);
        // The process rule is first: before sniff and hijack-dns.
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[0]["process_name"],
            json!([
                "aether",
                "aether.exe",
                "psiphon-tunnel-core",
                "psiphon-tunnel-core.exe"
            ])
        );
        assert_eq!(rules[0]["outbound"], "v-direct");
        assert_eq!(rules[1]["action"], "sniff");
        assert_eq!(rules[2]["action"], "hijack-dns");
        // A probe never creates a TUN, so it needs no process rule.
        let probe = build(&r, Path::new("resources"), 2345, 3456, "secret", true).unwrap();
        assert!(probe["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule.get("process_name").is_none()));
        // Invalid profile settings are rejected even with a port.
        r.node["raw"]["aether"]["protocol"] = json!("warp");
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
    }
    #[test]
    fn vpn_endpoints_pass_through_with_tunnel_dns() {
        for (kind, extra) in [
            (
                "openconnect",
                json!({"auth_group":"staff","flavor":"anyconnect"}),
            ),
            ("ikev2-client", json!({"remote_id":"vpn.example.com"})),
            (
                "openvpn-client",
                json!({"network":"udp","dns":["10.8.0.1"],"auth_user_pass":true,"tls":{"certificate":"ca"}}),
            ),
        ] {
            let mut r = request();
            let mut raw = json!({"type":kind,"tag":"vpn","server":"vpn.example.com","server_port":443,"username":"u","password":"p"});
            raw.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            r.node = json!({"endpoint":true,"raw":raw});
            let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
            let endpoint = &cfg["endpoints"][0];
            assert_eq!(endpoint["type"], kind);
            assert_eq!(endpoint["tag"], "v-selected");
            assert!(endpoint.get("dns").is_none());
            // The app-only auth_user_pass marker never reaches the core.
            assert!(endpoint.get("auth_user_pass").is_none());
            if kind == "openvpn-client" {
                let remote = cfg["dns"]["servers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|s| s["tag"] == "v-dns")
                    .unwrap();
                assert_eq!(remote["server"], "10.8.0.1");
            }
            // An auth-user-pass profile without credentials is
            // rejected with a clear message, not a core auth failure.
            if kind == "openvpn-client" {
                r.node["raw"].as_object_mut().unwrap().remove("password");
                assert_eq!(
                    build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap_err(),
                    "OpenVPN username and password are required"
                );
                r.node["raw"]["password"] = json!("p");
            }
            // A missing server is rejected before the core starts.
            r.node["raw"].as_object_mut().unwrap().remove("server");
            assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        }
    }
    #[test]
    fn psiphon_chain_modes_build_expected_outbounds() {
        // Any sing-box protocol chains, not only VLESS: exercise a
        // Trojan outbound and a WireGuard endpoint as the server.
        for server in [
            json!({"type":"trojan","tag":"T","server":"t.example.com","server_port":443,"password":"secret"}),
            json!({"type":"wireguard","tag":"W","address":["10.0.0.2/32"],"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peers":[{"address":"w.example.com","port":51820,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["0.0.0.0/0"]}]}),
        ] {
            for mode in [
                "alone",
                "server-after",
                "after-server",
                "aether-after",
                "after-aether",
            ] {
                let mut r = request();
                r.node = json!({"raw":{"type":"psiphon","tag":"P","psiphon":{"mode":mode,"region":"DE","server":server,"aether":{"protocol":"masque"}}}});
                r.aether_port = Some(18231);
                r.chain_port = Some(18232);
                let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
                let outbounds = cfg["outbounds"].as_array().unwrap();
                let endpoints = cfg["endpoints"].as_array().unwrap();
                let selected = outbounds
                    .iter()
                    .chain(endpoints.iter())
                    .find(|o| o["tag"] == "v-selected")
                    .unwrap();
                match mode {
                    "server-after" => {
                        assert_eq!(selected["type"], server["type"]);
                        assert_eq!(selected["detour"], "v-psiphon");
                        assert!(outbounds
                            .iter()
                            .any(|o| o["tag"] == "v-psiphon" && o["server_port"] == 18231));
                    }
                    "after-server" => {
                        assert_eq!(selected["type"], "socks");
                        assert_eq!(selected["server_port"], 18231);
                        assert!(outbounds
                            .iter()
                            .chain(endpoints.iter())
                            .any(|o| o["tag"] == "v-chain" && o["type"] == server["type"]));
                        assert!(cfg["inbounds"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|i| i["tag"] == "v-chain-in" && i["listen_port"] == 18232));
                        assert!(cfg["route"]["rules"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|rule| rule["outbound"] == "v-chain"));
                    }
                    _ => {
                        assert_eq!(selected["type"], "socks");
                        assert_eq!(selected["server_port"], 18231);
                    }
                }
                // TUN loop guard covers both child processes, first rule.
                let rules = cfg["route"]["rules"].as_array().unwrap();
                assert_eq!(rules[0]["outbound"], "v-direct");
                assert!(rules[0]["process_name"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|n| n == "psiphon-tunnel-core"));
            }
        }
    }
    #[test]
    fn probes_never_change_tun_or_enable_sharing() {
        let mut r = request();
        r.settings["share"] = json!(true);
        let cfg = build(&r, Path::new("resources"), 2345, 3456, "secret", true).unwrap();
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["route"]["rule_set"], json!([]));
        // Sharing is a main-process forwarder now: even a live
        // build never binds a LAN inbound in the core config.
        let live = build(&r, Path::new("resources"), 2345, 3456, "secret", false).unwrap();
        assert!(live["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["tag"] != "v-lan"));
    }
    #[test]
    fn sstp_masque_tailscale_endpoints_validate() {
        for (kind, raw) in [
            (
                "sstp-client",
                json!({"type":"sstp-client","tag":"S","server":"sstp.example.com","server_port":443,"username":"u","password":"p","auth_methods":["mschapv2"],"tls":{"server_name":"sstp.example.com"}}),
            ),
            (
                "masque-client",
                json!({"type":"masque-client","tag":"M","server":"masque.example.com","server_port":443,"version":3,"path":"/.well-known/masque/ip","address":["10.0.0.2/32"],"tls":{}}),
            ),
            (
                "tailscale",
                json!({"type":"tailscale","tag":"T","auth_key":"tskey-example","hostname":"veloce","accept_routes":true,"state_directory":"/tmp/evil"}),
            ),
        ] {
            let mut r = request();
            r.data_dir = Some("/data".into());
            r.node = json!({"endpoint":true,"raw":raw});
            let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
            let endpoint = &cfg["endpoints"][0];
            assert_eq!(endpoint["type"], kind);
            assert_eq!(endpoint["tag"], "v-selected");
            if kind == "tailscale" {
                // Imported state paths are replaced app-managed.
                let dir = endpoint["state_directory"]
                    .as_str()
                    .unwrap()
                    .replace('\\', "/");
                assert!(dir.starts_with("/data/tailscale/"), "{dir}");
            } else {
                assert_eq!(endpoint["tls"]["enabled"], true);
            }
        }
        // Invalid values fail clearly before the core starts.
        for raw in [
            json!({"type":"sstp-client","tag":"S","server":"s.example.com","auth_methods":["bogus"]}),
            json!({"type":"masque-client","tag":"M","server":"m.example.com","version":9}),
            json!({"type":"masque-client","tag":"M","server":"m.example.com","path":"no-slash"}),
            json!({"type":"tailscale","tag":"T","control_url":"ftp://example.com"}),
            json!({"type":"sstp-client","tag":"S"}),
        ] {
            let mut r = request();
            r.node = json!({"endpoint":true,"raw":raw});
            assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        }
    }
    #[test]
    fn hiddify_protocols_and_transports_build() {
        // Every newly added manual type builds into the right
        // list (awg is an endpoint, the rest outbounds), XHTTP /
        // FinalMask / RMUX fields pass through untouched, and
        // Bond/Call validation rejects bad shapes clearly.
        let cases: Vec<(V, bool)> = vec![
            (
                json!({"type":"awg","tag":"A","private_key":"k","address":["10.8.0.2/32"],"awg":{"jc":4,"h1":"1111111"},"peers":[{"address":"203.0.113.10","port":51820,"public_key":"p","allowed_ips":["0.0.0.0/0"]}]}),
                true,
            ),
            (
                json!({"type":"juicity","tag":"J","server":"j.example.com","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":{"enabled":true}}),
                false,
            ),
            (
                json!({"type":"trusttunnel","tag":"T","server":"t.example.com","server_port":443,"username":"u","password":"p","tls":{"enabled":true}}),
                false,
            ),
            (
                json!({"type":"sudoku","tag":"S","server":"s.example.com","server_port":443,"key":"k","http_mask":{"enabled":true,"mode":"stream"}}),
                false,
            ),
            (
                json!({"type":"mieru","tag":"M","server":"m.example.com","portBindings":[{"protocol":"TCP","port":443}],"username":"u","password":"p"}),
                false,
            ),
            (
                json!({"type":"shadowquic","tag":"Q","server":"q.example.com","server_port":443,"username":"u","password":"p"}),
                false,
            ),
            (
                json!({"type":"dnstt","tag":"D","domain":"t.example.com","pubkey":"ab","resolvers":["8.8.8.8"]}),
                false,
            ),
            (
                json!({"type":"masterdns","tag":"MD","domains":["t.example.com"],"key":"k","resolvers":["8.8.8.8"]}),
                false,
            ),
            (
                json!({"type":"gooserelay","tag":"G","script_keys":["x"],"tunnel_key":"ab"}),
                false,
            ),
            (
                json!({"type":"soar","tag":"SO","domain":"t.example.com","public_key":"ab"}),
                false,
            ),
            (
                json!({"type":"call","tag":"C","platform":"vk","join_link":"https://vk.com/call/join/x"}),
                false,
            ),
            (
                json!({"type":"bond","tag":"B","outbounds":[{"outbound":{"type":"socks","server":"127.0.0.1","server_port":1080},"download_ratio":50,"upload_ratio":50},{"outbound":{"type":"socks","server":"127.0.0.1","server_port":1081},"download_ratio":50,"upload_ratio":50}]}),
                false,
            ),
            (
                json!({"type":"vless","tag":"X","server":"x.example.com","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","encryption":"none","transport":{"type":"xhttp","mode":"auto","host":"x.example.com","path":"/x","xmux":{"max_concurrency":"16-32"}},"multiplex":{"enabled":true,"protocol":"rmux"},"finalmask":{"tcp":[{"type":"fragment","settings":{"packets":"tlshello"}}]}}),
                false,
            ),
        ];
        for (raw, endpoint) in cases {
            let kind = raw["type"].as_str().unwrap().to_owned();
            let mut r = request();
            r.node = json!({"raw": raw});
            let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", true)
                .unwrap_or_else(|e| panic!("{kind}: {e}"));
            let list = if endpoint {
                &cfg["endpoints"]
            } else {
                &cfg["outbounds"]
            };
            let selected = list
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == "v-selected")
                .unwrap_or_else(|| panic!("{kind} missing"));
            assert_eq!(selected["type"], kind);
            if kind == "vless" {
                assert_eq!(selected["transport"]["type"], "xhttp");
                assert_eq!(selected["multiplex"]["protocol"], "rmux");
                assert!(selected["finalmask"]["tcp"].is_array());
            }
        }
        for raw in [
            json!({"type":"bond","tag":"B","outbounds":[{"outbound":{"type":"socks"},"download_ratio":10,"upload_ratio":10},{"outbound":{"type":"socks"},"download_ratio":10,"upload_ratio":10}]}),
            json!({"type":"call","tag":"C","platform":"bogus","join_link":"x"}),
            json!({"type":"dnstt","tag":"D","domain":"t.example.com"}),
            json!({"type":"socks","tag":"S","server":"127.0.0.1","server_port":1080,"platform":"vk"}),
        ] {
            let mut r = request();
            r.node = json!({"raw": raw});
            assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", true).is_err());
        }
    }
    #[test]
    fn tor_modes_build_expected_outbounds() {
        let server = json!({"type":"trojan","tag":"T","server":"t.example.com","server_port":443,"password":"secret"});
        for mode in ["alone", "server-after", "tor-after", "tor-aether"] {
            let mut r = request();
            r.data_dir = Some("/data".into());
            r.aether_port = Some(18241);
            r.node = json!({"raw":{"type":"tor","tag":"Tor","tor_id":"id-1","tor":{"mode":mode,"exitCountry":"DE","bridges":"bridge.example.com:443 0123456789ABCDEF0123456789ABCDEF01234567","server":server,"aether":{"protocol":"masque"}}}});
            let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
            let outbounds = cfg["outbounds"].as_array().unwrap();
            let tor = outbounds.iter().find(|o| o["type"] == "tor").unwrap();
            assert!(tor["executable_path"]
                .as_str()
                .unwrap()
                .ends_with(if cfg!(windows) {
                    "veloce-tor.exe"
                } else {
                    "tor"
                }));
            assert!(tor["data_directory"]
                .as_str()
                .unwrap()
                .replace('\\', "/")
                .starts_with("/data/tor/"));
            assert_eq!(tor["torrc"]["ExitNodes"], "{DE}");
            assert_eq!(tor["extra_args"][0], "--UseBridges");
            let selected = outbounds.iter().find(|o| o["tag"] == "v-selected").unwrap();
            match mode {
                "alone" => assert_eq!(selected["type"], "tor"),
                "server-after" => {
                    assert_eq!(selected["type"], "trojan");
                    assert_eq!(selected["detour"], "v-tor");
                }
                "tor-after" => {
                    assert_eq!(selected["type"], "tor");
                    assert_eq!(selected["detour"], "v-chain");
                    assert!(outbounds.iter().any(|o| o["tag"] == "v-chain"));
                }
                _ => {
                    assert_eq!(selected["type"], "tor");
                    assert_eq!(selected["detour"], "v-aether");
                    assert!(outbounds
                        .iter()
                        .any(|o| o["tag"] == "v-aether" && o["server_port"] == 18241));
                    // Aether child loop guard is first in TUN mode.
                    assert_eq!(cfg["route"]["rules"][0]["outbound"], "v-direct");
                    assert!(cfg["route"]["rules"][0]["process_name"].is_array());
                }
            }
        }
        // Invalid Tor settings are rejected.
        for tor in [
            json!({"mode":"alone","exitCountry":"DEU"}),
            json!({"mode":"alone","bridges":"not a bridge"}),
            json!({"mode":"server-after"}),
            json!({"mode":"bogus"}),
        ] {
            let mut r = request();
            r.node = json!({"raw":{"type":"tor","tag":"Tor","tor":tor}});
            assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        }
    }
    #[test]
    fn custom_rules_apply_before_region_routing() {
        let mut r = request();
        r.settings["customRules"] = json!([
            {"id":"1","name":"bank","enabled":true,"action":"direct","domainSuffixes":".example.com, bank.example","domainKeywords":"","ipCidrs":"203.0.113.0/24, 198.51.100.7","ports":"443, 8000:9000","processNames":"firefox.exe","network":"tcp"},
            {"id":"2","enabled":true,"action":"block","domainSuffixes":"ads.example","domainKeywords":"","ipCidrs":"","ports":"","processNames":"","network":""},
            {"id":"3","enabled":false,"action":"proxy","domainSuffixes":"off.example","domainKeywords":"","ipCidrs":"","ports":"","processNames":"","network":""}
        ]);
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let custom = rules
            .iter()
            .find(|rule| rule["domain_suffix"] == json!(["example.com", "bank.example"]))
            .unwrap();
        assert_eq!(custom["outbound"], "v-direct");
        assert_eq!(
            custom["ip_cidr"],
            json!(["203.0.113.0/24", "198.51.100.7/32"])
        );
        assert_eq!(custom["port"], json!([443]));
        assert_eq!(custom["port_range"], json!(["8000:9000"]));
        assert_eq!(custom["process_name"], json!(["firefox.exe"]));
        assert_eq!(custom["network"], json!(["tcp"]));
        let block = rules
            .iter()
            .find(|rule| rule["domain_suffix"] == json!(["ads.example"]))
            .unwrap();
        assert_eq!(block["action"], "reject");
        assert!(rules
            .iter()
            .all(|rule| rule["domain_suffix"] != json!(["off.example"])));
        // Custom rules precede the region direct rules.
        let custom_at = rules.iter().position(|rule| rule == custom).unwrap();
        let region_at = rules
            .iter()
            .position(|rule| rule["rule_set"] == "geoip-ir")
            .unwrap();
        assert!(custom_at < region_at);
        // Invalid rules are rejected; probes skip custom rules.
        r.settings["customRules"] =
            json!([{"enabled":true,"action":"direct","ipCidrs":"999.0.0.0/24"}]);
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        let probe = build(&r, Path::new("resources"), 2345, 3456, "secret", true).unwrap();
        assert!(probe["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule.get("ip_cidr").is_none()));
    }
}
