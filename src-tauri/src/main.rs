#![cfg_attr(all(not(debug_assertions), windows), windows_subsystem = "windows")]
/*!
 * Veloce Desktop backend: Tauri commands and application lifecycle.
 *
 * The thin command layer the webview talks to. It owns the shared app
 * state (vault, live session, cancellation flags), validates URLs and
 * imports, and delegates the real work: config building to config.rs,
 * the tunnel to worker.rs, bundled Aether/Psiphon to aether.rs, the
 * system proxy to proxy.rs and LAN sharing to lan.rs.
 */
mod aether;
mod config;
mod delay;
mod guard;
mod lan;
mod proxy;
mod vault;
mod worker;
use config::Request;
use proxy::Proxy;
use serde_json::{json, Value};
use std::{
    io::Read,
    net::{TcpStream, ToSocketAddrs},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, TryLockError,
    },
    time::{Duration, Instant},
};
use tauri::{Emitter, Manager, State};
use vault::Vault;
use worker::Session;
type Result<T> = std::result::Result<T, String>;
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
struct App {
    vault: Vault,
    session: Mutex<Option<Session>>,
    portable: bool,
    /*
     * Set by disconnect while a connect is still in flight (Aether's
     * gateway scan can take minutes): the connect loop sees it, kills
     * the core and unwinds, so the power button can cancel connecting
     * instead of staying disabled until the scan ends.
     */
    cancel: Arc<AtomicBool>,
    // Same idea for the Aether editor's endpoint scan / key generation.
    op_cancel: Arc<AtomicBool>,
    probes: delay::Manager,
}
type Shared = Arc<App>;
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(err)?
}
/// Load (and if needed unlock) the vault for the frontend.
#[tauri::command]
async fn load(state: State<'_, Shared>, pass: Option<String>) -> Result<Value> {
    let app = state.inner().clone();
    blocking(move || {
        let mut v = app.vault.load(pass)?;
        v["portable"] = json!(app.portable);
        v["version"] = json!(env!("CARGO_PKG_VERSION"));
        v["platform"] = json!(std::env::consts::OS);
        v["arch"] = json!(std::env::consts::ARCH);
        v["link"] = json!(std::env::args()
            .skip(1)
            .find(|a| a.starts_with("veloce://")));
        v["lan"] = json!(config::lan());
        v["core"] = json!(worker::root().is_ok());
        v["aetherVersion"] = json!(aether::VERSION);
        v["aether"] = json!(worker::root()
            .map(|r| r.join(aether::BIN).is_file())
            .unwrap_or(false));
        Ok(v)
    })
    .await
}
/// Persist the store, optionally setting or clearing its password.
#[tauri::command]
async fn save(state: State<'_, Shared>, data: Value, new_pass: Option<String>) -> Result<()> {
    let app = state.inner().clone();
    blocking(move || app.vault.save(data, new_pass)).await
}
fn checked_url(text: &str, allow_http: bool) -> Result<url::Url> {
    if text.len() > 8192 || text.contains('\\') || text.chars().any(|c| c.is_control()) {
        return Err("Invalid URL".into());
    }
    let u = url::Url::parse(text).map_err(err)?;
    if !(u.scheme() == "https" || (u.scheme() == "http" && allow_http))
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || u.port() == Some(0)
    {
        return Err("Check URL or allow HTTP".into());
    }
    Ok(u)
}
fn fetch(text: &str, allow: bool) -> Result<String> {
    let url = checked_url(text, allow)?;
    let client = reqwest::blocking::Client::builder()
        .user_agent(concat!("Veloce/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(22))
        .redirect(reqwest::redirect::Policy::custom(move |a| {
            if a.previous().len() >= 5 || checked_url(a.url().as_str(), allow).is_err() {
                a.stop()
            } else {
                a.follow()
            }
        }))
        .build()
        .map_err(err)?;
    let res = client
        .get(url)
        .send()
        .map_err(|e| e.without_url().to_string())?;
    if !res.status().is_success() {
        return Err(format!("HTTP {}", res.status()));
    }
    let mut buf = vec![];
    res.take(4194305).read_to_end(&mut buf).map_err(err)?;
    if buf.len() > 4194304 {
        return Err("Maximum size is 4 MiB".into());
    }
    String::from_utf8(buf).map_err(|_| "Not a UTF-8 document".into())
}
/// Parse imported text or a subscription URL into server nodes.
#[tauri::command]
async fn import_profiles(text: String, url: bool, allow_http: bool) -> Result<Value> {
    blocking(move || worker::parse(if url { fetch(&text, allow_http)? } else { text })).await
}
fn valid_bridge_line(line: &str, transport: &str) -> bool {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if line.len() > 1024 || parts.is_empty() {
        return false;
    }
    let at = match transport {
        "vanilla" => 0,
        "obfs4" | "webtunnel" => {
            if parts[0] != transport {
                return false;
            }
            1
        }
        _ => return false,
    };
    let Some(address) = parts.get(at) else {
        return false;
    };
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    let host_ok = if host.starts_with('[') && host.ends_with(']') {
        host[1..host.len() - 1]
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':')
    } else {
        !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    };
    let port_ok = port
        .parse::<u32>()
        .map(|p| (1..=65535).contains(&p))
        .unwrap_or(false);
    if !host_ok || !port_ok {
        return false;
    }
    // A fingerprint right after the address is 40 hex characters.
    if let Some(next) = parts.get(at + 1) {
        if next.chars().all(|c| c.is_ascii_hexdigit()) && next.len() != 40 {
            return false;
        }
    }
    parts[at + 1..]
        .iter()
        .all(|p| !p.contains(['<', '>', '"', '\'']))
}
fn parse_bridgelines(html: &str, transport: &str) -> Vec<String> {
    // BridgeDB puts the issued lines in <div id="bridgelines">.
    let Some(start) = html.find("bridgelines") else {
        return vec![];
    };
    let section = &html[start..];
    // Skip the rest of the opening <div ...> tag itself.
    let section = section
        .split_once('>')
        .map(|(_, rest)| rest)
        .unwrap_or(section);
    let section = section.split("</div>").next().unwrap_or(section);
    let mut text = String::new();
    let mut tag = String::new();
    let mut in_tag = false;
    for c in section.chars() {
        match c {
            '<' => {
                in_tag = true;
                tag.clear();
            }
            '>' => {
                in_tag = false;
                if tag.trim_start_matches('/').starts_with("br") {
                    text.push('\n');
                }
            }
            _ if in_tag => tag.push(c),
            _ => text.push(c),
        }
    }
    let text = text
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    let mut out: Vec<String> = vec![];
    for raw in text.lines() {
        let line = raw.trim().trim_start_matches("Bridge ").trim();
        if valid_bridge_line(line, transport)
            && !out.iter().any(|l: &String| l.eq_ignore_ascii_case(line))
        {
            out.push(line.to_string());
        }
        if out.len() >= 10 {
            break;
        }
    }
    out
}
#[tauri::command]
async fn tor_bridges(transport: String, ipv6: bool) -> Result<Vec<String>> {
    blocking(move || {
        if !["vanilla", "obfs4", "webtunnel"].contains(&transport.as_str()) {
            return Err("Invalid bridge type".into());
        }
        /*
         * Same request the BridgeDB options form makes. BridgeDB
         * sometimes answers with a captcha instead of bridges;
         * Veloce never bypasses it and tells the user to solve it
         * on the BridgeDB page and paste the lines instead.
         */
        let url = format!(
            "https://bridges.torproject.org/bridges?transport={}{}",
            transport,
            if ipv6 { "&ipv6=yes" } else { "" }
        );
        let html = fetch(&url, false)?;
        let lines = parse_bridgelines(&html, &transport);
        if lines.is_empty() {
            return Err("BridgeDB returned no bridges; it may require a captcha".into());
        }
        Ok(lines)
    })
    .await
}
#[tauri::command]
async fn update() -> Result<Value> {
    blocking(||{
 let data:Value=serde_json::from_str(&fetch("https://api.github.com/repos/frank-vpl/Veloce-Desktop/releases/latest",false)?).map_err(err)?;
 let latest=semver::Version::parse(data["tag_name"].as_str().ok_or("Missing tag")?.trim_start_matches('v')).map_err(err)?;
 Ok(json!({"new":latest>semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),"version":latest.to_string()}))
 }).await
}
fn stop(app: &App) -> Result<()> {
    lan::stop();
    let mut lock = app.session.lock().map_err(err)?;
    let result = Proxy::restore(&app.vault.base);
    *lock = None;
    result
}
#[tauri::command]
fn quit(app: tauri::AppHandle) {
    app.exit(0);
}
// Tray menu items kept so their labels can follow the connection state
// and the selected language.
struct TrayItems {
    open: tauri::menu::MenuItem<tauri::Wry>,
    toggle: tauri::menu::MenuItem<tauri::Wry>,
    quit: tauri::menu::MenuItem<tauri::Wry>,
}
#[tauri::command]
fn tray_labels(items: State<'_, TrayItems>, open: String, toggle: String, exit: String) {
    let _ = items.open.set_text(open);
    let _ = items.toggle.set_text(toggle);
    let _ = items.quit.set_text(exit);
}
/*
 * Status icon variants: the app icon with a colored dot in the
 * corner — green for VPN (TUN), sky for System Proxy, violet for
 * Proxy — so the connection state and mode are visible at a glance
 * in the notification area / menu bar and on the taskbar.
 */
fn status_icon_bytes(mode: &str) -> Option<&'static [u8]> {
    // Raw 128x128 RGBA (the app icon plus the mode dot), embedded
    // so no PNG decoder feature is needed.
    match mode {
        "tun" => Some(include_bytes!("../icons/status-tun.rgba")),
        "system" => Some(include_bytes!("../icons/status-system.rgba")),
        "proxy" => Some(include_bytes!("../icons/status-proxy.rgba")),
        _ => None,
    }
}
#[tauri::command]
fn status_icon(app: tauri::AppHandle, mode: String, tooltip: String) {
    let icon = match status_icon_bytes(&mode) {
        Some(bytes) => tauri::image::Image::new_owned(bytes.to_vec(), 128, 128),
        // Disconnected (or unknown): back to the plain app icon.
        None => match app.default_window_icon() {
            Some(icon) => icon.clone(),
            None => return,
        },
    };
    if let Some(tray) = app.tray_by_id("main") {
        let _ = tray.set_icon(Some(icon.clone()));
        let _ = tray.set_tooltip(Some(tooltip));
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.set_icon(icon);
    }
}
/// Disconnect, cancelling a connection attempt still in flight.
#[tauri::command]
async fn disconnect(state: State<'_, Shared>) -> Result<()> {
    let app = state.inner().clone();
    // Flag first, synchronously: a connect still scanning holds the
    // session lock, and stop() below only proceeds once it unwinds.
    app.cancel.store(true, Ordering::SeqCst);
    blocking(move || stop(&app)).await
}
/// Connect to the selected node, replacing any live session.
#[tauri::command]
async fn connect(state: State<'_, Shared>, request: Request) -> Result<()> {
    let app = state.inner().clone();
    app.cancel.store(false, Ordering::SeqCst);
    blocking(move || {
        let mut lock = app.session.lock().map_err(err)?;
        Proxy::restore(&app.vault.base)?;
        *lock = None;
        let session = Session::start(&request, false, &app.vault.base, &app.cancel)?;
        if session.proxy {
            Proxy::start(&app.vault.base, session.port)?;
        }
        if request.settings["share"] == true {
            /*
             * LAN sharing starts with the connection; a bind
             * failure fails the connect clearly instead of silently
             * claiming sharing is on.
             */
            if let Err(e) = lan::Policy::parse(&request.settings)
                .and_then(|policy| lan::start(policy, session.port))
            {
                let _ = Proxy::restore(&app.vault.base);
                return Err(e);
            }
        }
        *lock = Some(session);
        Ok(())
    })
    .await
}
/*
 * Endpoint scan and WARP key generation run the bundled Aether core
 * beside the app; they must not disturb a live Aether session (same
 * identity files) or a connect still in flight (session lock held).
 */
fn guard_aether_op(app: &App) -> Result<()> {
    match app.session.try_lock() {
        Ok(lock) if lock.as_ref().is_some_and(|s| s.is_aether()) => {
            Err("Disconnect Aether before scanning or generating keys.".into())
        }
        Ok(_) => Ok(()),
        Err(TryLockError::WouldBlock) => Err("Please disconnect first".into()),
        Err(TryLockError::Poisoned(e)) => Err(err(e)),
    }
}
#[tauri::command]
async fn aether_scan(state: State<'_, Shared>, node: Value) -> Result<String> {
    let app = state.inner().clone();
    app.op_cancel.store(false, Ordering::SeqCst);
    blocking(move || {
        guard_aether_op(&app)?;
        aether::scan(&worker::root()?, &app.vault.base, &node, &app.op_cancel)
    })
    .await
}
#[tauri::command]
async fn aether_keys(
    state: State<'_, Shared>,
    kind: String,
    fragment: bool,
    ech: bool,
) -> Result<()> {
    let app = state.inner().clone();
    app.op_cancel.store(false, Ordering::SeqCst);
    blocking(move || {
        guard_aether_op(&app)?;
        aether::register_keys(
            &worker::root()?,
            &app.vault.base,
            &kind,
            fragment,
            ech,
            &app.op_cancel,
        )
    })
    .await
}
#[tauri::command]
fn aether_cancel(state: State<'_, Shared>) {
    state.inner().op_cancel.store(true, Ordering::SeqCst);
}

#[tauri::command]
async fn lan_start(state: State<'_, Shared>, settings: Value) -> Result<Value> {
    let app = state.inner().clone();
    blocking(move || {
        let lock = app.session.lock().map_err(err)?;
        let session = lock
            .as_ref()
            .filter(|session| session.alive())
            .ok_or("Connect first to start LAN sharing")?;
        lan::start(lan::Policy::parse(&settings)?, session.port)
    })
    .await
}
#[tauri::command]
fn lan_stop() -> Value {
    lan::stop();
    lan::status()
}
#[tauri::command]
fn lan_status() -> Value {
    lan::status()
}
/*
 * Exit location of the live connection, queried through the core's
 * mixed inbound (the app's own traffic stays outside the TUN):
 * ipwho.is first, freeipapi.com as fallback. The frontend retries
 * (first try 2s after connect, up to 5 tries) and shows only the
 * globe icon when nothing answers.
 */
fn parse_ipwho(j: &Value) -> Option<Value> {
    if j["success"] != true {
        return None;
    }
    let code = j["country_code"].as_str()?.trim().to_uppercase();
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    Some(json!({
        "ip": j["ip"].as_str().unwrap_or(""),
        "country": j["country"].as_str().unwrap_or(""),
        "countryCode": code,
        "city": j["city"].as_str().unwrap_or(""),
        "region": j["region"].as_str().unwrap_or(""),
    }))
}
fn parse_freeipapi(j: &Value) -> Option<Value> {
    let code = j["countryCode"].as_str()?.trim().to_uppercase();
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    Some(json!({
        "ip": j["ipAddress"].as_str().unwrap_or(""),
        "country": j["countryName"].as_str().unwrap_or(""),
        "countryCode": code,
        "city": j["cityName"].as_str().unwrap_or(""),
        "region": j["regionName"].as_str().unwrap_or(""),
    }))
}
fn fetch_exit(port: u16) -> Option<Value> {
    /*
     * SOCKS5 with remote DNS (socks5h), like the Android app: the
     * domain is resolved by the core/Tor exit, never locally, and no
     * HTTP CONNECT is involved. The timeout must cover a cold Tor
     * stream plus the TLS handshake, which routinely takes longer
     * than a few seconds from filtered networks; the old 8-second
     * total cap made every try fail over Tor even though the same
     * sites opened fine in the browser. A browser-like user agent
     * is sent because the lookup services reject bare clients.
     */
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}")).ok()?)
        .user_agent(concat!("Veloce/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(20))
        .build()
        .ok()?;
    for (url, parse) in [
        (
            "https://ipwho.is/",
            parse_ipwho as fn(&Value) -> Option<Value>,
        ),
        (
            "https://freeipapi.com/api/json",
            parse_freeipapi as fn(&Value) -> Option<Value>,
        ),
    ] {
        if let Ok(response) = client.get(url).header("Accept", "application/json").send() {
            if response.status().is_success() {
                if let Ok(body) = response.json::<Value>() {
                    if let Some(found) = parse(&body) {
                        return Some(found);
                    }
                }
            }
        }
    }
    None
}
/// Look up the tunnel's exit country through the local proxy.
#[tauri::command]
async fn exit_location(state: State<'_, Shared>) -> Result<Value> {
    let app = state.inner().clone();
    blocking(move || {
        let port = {
            let lock = app.session.lock().map_err(err)?;
            match lock.as_ref().filter(|session| session.alive()) {
                Some(session) => session.port,
                None => return Ok(Value::Null),
            }
        };
        Ok(fetch_exit(port).unwrap_or(Value::Null))
    })
    .await
}
#[tauri::command]
async fn stats(state: State<'_, Shared>) -> Result<Value> {
    let app = state.inner().clone();
    blocking(move || {
        let mut lock = app.session.lock().map_err(err)?;
        if let Some(session) = lock.as_ref() {
            if session.alive() {
                return Ok(session.stats().unwrap_or(
                    json!({"active":true,"seconds":session.started.elapsed().as_secs()}),
                ));
            }
            let held = session.hold;
            if !held {
                Proxy::restore(&app.vault.base)?;
                *lock = None;
            }
            return Ok(json!({"active":false,"held":held,"crashed":true}));
        }
        Ok(json!({"active":false}))
    })
    .await
}
fn measure(
    req: Request,
    base: &std::path::Path,
    manager: &delay::Manager,
    lease: &delay::Lease,
) -> Result<u64> {
    let cancel = &lease.cancel;
    if cancel.load(Ordering::SeqCst) {
        return Err(delay::STOPPED.into());
    }
    let s = &req.settings;
    let timeout = Duration::from_secs(config::number(s, "timeout", 2, 30)?);
    let raw = &req.node["raw"];
    let host = raw["server"]
        .as_str()
        .or_else(|| raw["peers"][0]["address"].as_str())
        .unwrap_or("");
    let port = raw["server_port"]
        .as_u64()
        .or_else(|| raw["peers"][0]["port"].as_u64())
        .unwrap_or(0);
    let ms = |t: Instant| t.elapsed().as_millis().max(1) as u64;
    /*
     * WireGuard, OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE and
     * Tailscale are endpoints in the sing-box (Hiddify) core, not
     * urltest outbounds, and their delay test does not work in any
     * mode (URL, TCP or ICMP), so no delay test is offered for
     * them at all. Tor has no delay test either, in any mode or
     * chain. The frontend hides the Test button and Test all
     * skips their rows, and this guard keeps the probe honest for
     * any other caller, including a Psiphon profile chained with
     * one of them.
     */
    let no_delay = |kind: &Value| {
        matches!(
            kind.as_str(),
            Some(
                "wireguard"
                    | "awg"
                    | "openconnect"
                    | "openvpn-client"
                    | "ikev2-client"
                    | "sstp-client"
                    | "masque-client"
                    | "tailscale"
                    | "tor"
            )
        )
    };
    if no_delay(&raw["type"])
        || no_delay(&raw["psiphon"]["server"]["type"])
        || no_delay(&raw["psiphon"]["vless"]["type"])
        || no_delay(&raw["tor"]["server"]["type"])
    {
        return Err("Delay test is not supported for this VPN protocol".into());
    }
    /*
     * Aether and Psiphon have no fixed server to ping: their
     * delay test is always a real URL request through the tunnel,
     * whatever test type is selected in Settings.
     */
    /*
     * Bond, Call, DNSTT, MasterDNS, GooseRelay and Soar have no
     * single server host to TCP/ICMP-probe either; their delay
     * test is always the real URL request through the tunnel.
     */
    let url_only = matches!(
        raw["type"].as_str(),
        Some("bond" | "call" | "dnstt" | "masterdns" | "gooserelay" | "soar")
    );
    let test_kind = if aether::is_aether(&req.node) || aether::is_psiphon(&req.node) || url_only {
        "url"
    } else {
        s["test"].as_str().unwrap_or("url")
    };
    match test_kind {
        "tcp" | "icmp" => {
            let addr = (host, port as u16)
                .to_socket_addrs()
                .map_err(err)?
                .next()
                .ok_or("Invalid host")?;
            let start = Instant::now();
            if s["test"] == "tcp" {
                TcpStream::connect_timeout(&addr, timeout).map_err(err)?;
            } else {
                let mut ping = std::process::Command::new("ping");
                if cfg!(windows) {
                    ping.args(["-n", "1", "-w", &timeout.as_millis().to_string()]);
                } else {
                    ping.args([
                        "-n",
                        "-c",
                        "1",
                        "-W",
                        &if cfg!(target_os = "macos") {
                            timeout.as_millis().to_string()
                        } else {
                            timeout.as_secs().to_string()
                        },
                    ]);
                }
                if !worker::quiet(ping.arg(addr.ip().to_string()))
                    .output()
                    .map_err(err)?
                    .status
                    .success()
                {
                    return Err("No echo".into());
                }
            }
            Ok(ms(start))
        }
        _ => {
            /*
             * Same default delay-test URL as Android. The frontend
             * migrates a stored legacy default on load; map it (and
             * an empty value) here too so a probe never falls back
             * to the old target. A custom URL is used as typed.
             */
            let target = match s["target"].as_str().unwrap_or("").trim() {
                "" | "https://www.gstatic.com/generate_204" => {
                    "http://captive.apple.com/hotspot-detect.html"
                }
                custom => custom,
            };
            let url = checked_url(target, true)?;
            // The common case uses a prepared, isolated route. Only
            // special/unsupported profiles need a separate cold core.
            let _permit;
            let _session;
            let proxy = if let Some(route) = &lease.route {
                reqwest::Proxy::all(format!("http://127.0.0.1:{}", route.port))
                    .map_err(err)?
                    .basic_auth("veloce-probe", &route.password)
            } else {
                _permit = manager.legacy_permit(cancel)?;
                _session = Session::start(&req, true, base, cancel)?;
                reqwest::Proxy::all(format!("http://127.0.0.1:{}", _session.port)).map_err(err)?
            };
            let client = reqwest::blocking::Client::builder()
                .no_proxy()
                .proxy(proxy)
                .timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(err)?;
            /*
             * Real delay exactly like Android: a HEAD request
             * through the server. Warm (the default) sends it
             * twice on the same connection and reports only
             * the second — one round trip, the unified delay
             * Hiddify shows — and either request failing fails
             * the test. Cold reports the single request
             * including the connect. The shared core only
             * removes startup overhead; per-profile measurement
             * semantics and the selected test URL are unchanged.
             */
            let measure = || -> Result<u64> {
                if cancel.load(Ordering::SeqCst) {
                    return Err(delay::STOPPED.into());
                }
                let start = Instant::now();
                let response = client
                    .head(url.clone())
                    .send()
                    .map_err(|e| e.without_url().to_string())?;
                if !response.status().is_success() {
                    return Err("Test target failed".into());
                }
                Ok(ms(start))
            };
            if s["warm"] == true {
                measure()?;
                measure()
            } else {
                measure()
            }
        }
    }
}
#[tauri::command]
async fn prepare_probes(
    state: State<'_, Shared>,
    batch_id: u64,
    nodes: Vec<Value>,
    settings: Value,
) -> Result<()> {
    let manager = state.probes.clone();
    blocking(move || manager.prepare(batch_id, nodes, settings)).await
}

#[tauri::command]
async fn cancel_probes(state: State<'_, Shared>, batch_id: u64) -> Result<()> {
    let manager = state.probes.clone();
    blocking(move || manager.cancel(batch_id)).await
}

#[tauri::command]
async fn probe(state: State<'_, Shared>, request: Request, batch_id: u64) -> Result<u64> {
    let app = state.inner().clone();
    blocking(move || {
        let lease = app.probes.lease(batch_id, &request)?;
        let result = measure(request, &app.vault.base, &app.probes, &lease);
        if lease.cancel.load(Ordering::SeqCst) {
            return Err(delay::STOPPED.into());
        }
        result
    })
    .await
}
fn location(handle: &tauri::AppHandle) -> Result<(PathBuf, bool)> {
    let exe = std::env::current_exe().map_err(err)?;
    let mut dir = exe.parent().unwrap().to_path_buf();
    if cfg!(target_os = "macos") {
        dir = dir.join("../../..");
    }
    if dir.join("portable.flag").is_file() || dir.join("Veloce.portable").is_file() {
        return Ok((dir.join("Veloce-Data"), true));
    }
    if let Some(path) = std::env::var_os("APPIMAGE").map(PathBuf::from) {
        if path.with_extension("portable").is_file() {
            return Ok((path.parent().unwrap().join("Veloce-Data"), true));
        }
    }
    Ok((handle.path().app_local_data_dir().map_err(err)?, false))
}
fn show(app: &tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}
/// Application entry: worker dispatch first, then the Tauri app.
fn main() {
    worker::dispatch();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _| {
            show(app);
            if let Some(uri) = args.iter().find(|x| x.starts_with("veloce://")) {
                let _ = app.emit("import-link", uri);
            }
        }))
        .plugin(tauri_plugin_autostart::Builder::new().build())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let (base, portable) = location(app.handle())?;
            let vault = Vault::new(base)?;
            let _ = Proxy::restore(&vault.base);
            app.manage(Arc::new(App {
                session: Mutex::new(None),
                cancel: Arc::new(AtomicBool::new(false)),
                op_cancel: Arc::new(AtomicBool::new(false)),
                probes: delay::Manager::default(),
                vault,
                portable,
            }));
            use tauri::{
                menu::{MenuBuilder, MenuItemBuilder},
                tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
            };
            let items = TrayItems {
                open: MenuItemBuilder::with_id("open", "Open").build(app)?,
                // Starts disconnected; the frontend switches this label to
                // Disconnect while connected (see tray_labels).
                toggle: MenuItemBuilder::with_id("toggle", "Connect").build(app)?,
                quit: MenuItemBuilder::with_id("quit", "Exit").build(app)?,
            };
            let menu = MenuBuilder::new(app)
                .item(&items.open)
                .item(&items.toggle)
                .separator()
                .item(&items.quit)
                .build()?;
            app.manage(items);
            let _tray = TrayIconBuilder::with_id("main")
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip("Veloce")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show(tray.app_handle());
                    }
                })
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => show(app),
                    "toggle" => {
                        let _ = app.emit("toggle", ());
                    }
                    "quit" => app.exit(0),
                    _ => (),
                })
                .build(app);
            Ok(())
        })
        .on_window_event(|window, event| {
            /*
             * Closing the window only hides it to the system tray; the app
             * and any active connection keep running in the background.
             * Real exit happens from the tray menu or the sidebar Exit.
             */
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            quit,
            tray_labels,
            status_icon,
            load,
            save,
            connect,
            disconnect,
            aether_scan,
            aether_keys,
            aether_cancel,
            stats,
            lan_start,
            lan_stop,
            lan_status,
            exit_location,
            prepare_probes,
            cancel_probes,
            probe,
            update,
            import_profiles,
            tor_bridges
        ])
        .build(tauri::generate_context!())
        .expect("Veloce startup failed");
    app.run(|handle, event| {
        if matches!(event, tauri::RunEvent::Exit) {
            let _ = handle.state::<Shared>().probes.cancel(u64::MAX);
            let _ = stop(&handle.state::<Shared>());
            // Real exit also ends the persistent elevated TUN helper;
            // disconnects and server switches keep it for reuse.
            worker::shutdown_helper();
        }
    });
}
#[test]
fn exit_location_parsers() {
    let who = parse_ipwho(&json!({"success":true,"ip":"203.0.113.7","country":"Germany","country_code":"de","city":"Frankfurt","region":"Hesse"})).unwrap();
    assert_eq!(who["countryCode"], "DE");
    assert_eq!(who["city"], "Frankfurt");
    assert!(parse_ipwho(&json!({"success":false,"country_code":"DE"})).is_none());
    assert!(parse_ipwho(&json!({"success":true,"country_code":"DEU"})).is_none());
    let free = parse_freeipapi(&json!({"ipAddress":"198.51.100.3","countryName":"Netherlands","countryCode":"NL","cityName":"Amsterdam","regionName":"North Holland"})).unwrap();
    assert_eq!(free["countryCode"], "NL");
    assert_eq!(free["country"], "Netherlands");
    assert!(parse_freeipapi(&json!({"countryCode":""})).is_none());
}
#[test]
fn rejects_bad_urls_and_paths() {
    assert!(checked_url("https://example.net/sub?x=abc", false).is_ok());
    for u in [
        "http://example.net",
        "file:///tmp/test",
        "https://u:p@example.net",
        "https://example.net/#id",
    ] {
        assert!(checked_url(u, false).is_err())
    }
    assert!(config::check(&json!({"tls":{"certificate_path":"a"}})).is_err());
    assert!(config::check(&json!({"plugin":"arbitrary"})).is_err());
}

#[test]
fn parses_bridgedb_lines() {
    let fp = "0123456789ABCDEF0123456789ABCDEF01234567";
    let html = format!(
        "<div id=\"bridgelines\">obfs4 203.0.113.1:443 {fp} cert=abc iat-mode=0<br>obfs4 203.0.113.1:443 {fp} cert=abc iat-mode=0<br>junk line<br>obfs4 [2001:db8::1]:8443 {fp} cert=def iat-mode=0</div>"
    );
    let lines = parse_bridgelines(&html, "obfs4");
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("obfs4 203.0.113.1:443"));
    assert!(parse_bridgelines("<p>captcha</p>", "obfs4").is_empty());
    assert!(parse_bridgelines(&html, "webtunnel").is_empty());
    let vanilla = format!("<div id=\"bridgelines\">198.51.100.2:9001 {fp}</div>");
    assert_eq!(parse_bridgelines(&vanilla, "vanilla").len(), 1);
}

#[test]
fn status_icons_exist_per_mode() {
    for mode in ["tun", "system", "proxy"] {
        let bytes = status_icon_bytes(mode).unwrap();
        assert_eq!(bytes.len(), 128 * 128 * 4);
        // The dot center is opaque and colored per mode.
        let dot = ((99 * 128) + 99) * 4;
        assert_eq!(bytes[dot + 3], 255);
        let expected = match mode {
            "tun" => [34, 197, 94],
            "system" => [56, 189, 248],
            _ => [167, 139, 250],
        };
        assert_eq!(&bytes[dot..dot + 3], &expected);
    }
    assert!(status_icon_bytes("off").is_none());
    assert!(status_icon_bytes("bogus").is_none());
}
