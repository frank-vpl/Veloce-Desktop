/*!
 * Bundled Aether core (CluvexStudio/Aether v2.5.0, AGPL-3.0): a
 * Cloudflare WARP client that registers a free identity, scans for a
 * reachable gateway and serves SOCKS5 on loopback.
 *
 * Aether always runs as a child of the main (unelevated) process —
 * never inside the elevated TUN helper. In TUN mode sing-box routes
 * the `aether`/`aether.exe` process itself direct (see config.rs), so
 * its gateway traffic cannot loop back into the tunnel it feeds. In
 * system-proxy mode it is started before the proxy is set and with a
 * cleaned proxy environment, for the same reason.
 */
use crate::{err, Result};
use serde_json::Value;
use std::{
    collections::VecDeque,
    env,
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub const VERSION: &str = "2.5.0";
#[cfg(windows)]
pub const BIN: &str = "aether.exe";
#[cfg(not(windows))]
pub const BIN: &str = "aether";
// A thorough/ironclad scan on a filtered network legitimately takes
// minutes; the UI shows a scanning status for the whole wait.
const READY_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub protocol: String,
    pub scan: String,
    pub ip: String,
    pub transport: String,
    pub noize: String,
    pub ech: bool,
    pub fragment: bool,
    pub peer: String,
    pub exit_loc: String,
    pub nat64: String,
    pub dns: String,
    pub keepalive: u64,
}

fn text(a: &Value, key: &str, default: &str) -> String {
    a[key].as_str().unwrap_or(default).trim().to_owned()
}

/// Whether a stored node is a bundled-Aether profile.
pub fn is_aether(node: &Value) -> bool {
    node["raw"]["type"] == "aether"
}

impl Settings {
    /*
     * Parse + strictly validate the profile settings. Nothing reaches
     * the command line unless it matches the upstream CLI's own value
     * sets (aether/src/cli.rs at v2.5.0); arguments are passed as an
     * argv array, never through a shell.
     */
    pub fn parse(node: &Value) -> Result<Self> {
        let a = &node["raw"]["aether"];
        if !a.is_object() {
            return Err("Invalid Aether profile".into());
        }
        let s = Self {
            protocol: text(a, "protocol", "masque"),
            scan: text(a, "scan", "balanced"),
            ip: text(a, "ip", "v4"),
            transport: text(a, "transport", "h3"),
            noize: text(a, "noize", ""),
            ech: a["ech"] == true,
            fragment: a["fragment"] == true,
            peer: text(a, "peer", ""),
            exit_loc: text(a, "exitLoc", "").to_uppercase(),
            nat64: text(a, "nat64", "auto"),
            dns: text(a, "dns", ""),
            keepalive: a["keepalive"].as_u64().unwrap_or(5),
        };
        s.validate()?;
        Ok(s)
    }

    fn validate(&self) -> Result<()> {
        let one = |v: &str, allowed: &[&str], what: &str| -> Result<()> {
            if allowed.contains(&v) {
                Ok(())
            } else {
                Err(format!("Invalid Aether {what}"))
            }
        };
        one(
            &self.protocol,
            &["masque", "wg", "gool", "gool-classic", "mim"],
            "protocol",
        )?;
        one(
            &self.scan,
            &["turbo", "balanced", "thorough", "verified", "ironclad"],
            "scan mode",
        )?;
        one(&self.ip, &["v4", "v6", "both"], "IP version")?;
        one(&self.transport, &["h3", "h2"], "transport")?;
        one(
            &self.noize,
            &[
                "",
                "off",
                "light",
                "firewall",
                "balanced",
                "gfw",
                "aggressive",
            ],
            "obfuscation",
        )?;
        if !self.peer.is_empty() {
            let hops: Vec<&str> = self.peer.split(',').map(str::trim).collect();
            let pair = matches!(self.protocol.as_str(), "gool-classic" | "mim");
            if hops.len() > if pair { 2 } else { 1 } {
                return Err("Invalid Aether peer".into());
            }
            for hop in &hops {
                peer(hop)?;
            }
            if hops.len() == 2 && hops[0] == hops[1] {
                return Err("Invalid Aether peer".into());
            }
        }
        if !self.exit_loc.is_empty() {
            let body = self.exit_loc.strip_prefix('!').unwrap_or(&self.exit_loc);
            if body.is_empty()
                || !body
                    .split(',')
                    .all(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
            {
                return Err("Invalid Aether exit location".into());
            }
        }
        let nat = self.nat64.to_lowercase();
        if !(nat.is_empty()
            || nat == "auto"
            || nat == "off"
            || nat
                .split(',')
                .all(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()))
            || nat
                .strip_suffix("/96")
                .is_some_and(|p| p.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6())))
        {
            return Err("Invalid Aether NAT64".into());
        }
        if !self.dns.is_empty()
            && !self
                .dns
                .split(',')
                .all(|v| v.trim().parse::<IpAddr>().is_ok())
        {
            return Err("Invalid Aether DNS".into());
        }
        if self.keepalive > 3600 {
            return Err("Invalid Aether keepalive".into());
        }
        Ok(())
    }

    /*
     * Upstream flag mapping (verified against cli.rs at v2.5.0):
     * --protocol takes masque|wg|gool|mim only; classic gool is the
     * separate --gool-classic flag. --ech needs a value (auto|base64).
     * A manual peer is --peer for masque/wg, --gool-peer for modern
     * gool, and the pair flags --wiw-peers/--mim-peers (outer[,inner])
     * for the nested modes. Protocol, scan and IP are always passed so
     * Aether never drops into its interactive prompts.
     */
    pub fn args(&self, port: u16, config: &Path) -> Vec<String> {
        let mut args = vec![
            "--bind".into(),
            format!("127.0.0.1:{port}"),
            "--config".into(),
            config.to_string_lossy().into_owned(),
            "--scan".into(),
            self.scan.clone(),
            "--ip".into(),
            self.ip.clone(),
        ];
        match self.protocol.as_str() {
            "gool-classic" => args.push("--gool-classic".into()),
            other => {
                args.push("--protocol".into());
                args.push(other.into());
            }
        }
        if matches!(self.protocol.as_str(), "masque" | "gool" | "mim") {
            args.push(if self.transport == "h2" {
                "--h2".into()
            } else {
                "--h3".into()
            });
        }
        if !self.noize.is_empty() {
            args.push("--noize".into());
            args.push(self.noize.clone());
        }
        if self.ech {
            args.push("--ech".into());
            args.push("auto".into());
        }
        if self.fragment {
            args.push("--fragment".into());
        }
        if !self.peer.is_empty() {
            let flag = match self.protocol.as_str() {
                "gool" => "--gool-peer",
                "gool-classic" => "--wiw-peers",
                "mim" => "--mim-peers",
                _ => "--peer",
            };
            args.push(flag.into());
            args.push(self.peer.clone());
        }
        if !self.exit_loc.is_empty() {
            args.push("--exit-loc".into());
            args.push(self.exit_loc.clone());
        }
        if self.protocol == "gool" && !self.nat64.is_empty() {
            args.push("--nat64".into());
            args.push(self.nat64.clone());
        }
        if !self.dns.is_empty() {
            args.push("--dns".into());
            args.push(self.dns.clone());
        }
        args.push("--keepalive".into());
        args.push(self.keepalive.to_string());
        args
    }
}

fn peer(value: &str) -> Result<()> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, rest) = rest.split_once(']').ok_or("Invalid Aether peer")?;
        (host, rest.strip_prefix(':').ok_or("Invalid Aether peer")?)
    } else {
        value.rsplit_once(':').ok_or("Invalid Aether peer")?
    };
    if host.parse::<IpAddr>().is_err() || port.parse::<u16>().map_or(true, |p| p == 0) {
        return Err("Invalid Aether peer".into());
    }
    Ok(())
}

/// Locate the bundled Aether executable beside the app resources.
pub fn binary(root: &Path) -> Result<PathBuf> {
    let path = root.join(BIN);
    if path.is_file() {
        Ok(path)
    } else {
        Err(
            "Bundled Aether core was not found. Reinstall Veloce or rebuild with scripts/core.py."
                .into(),
        )
    }
}

type LogTail = Arc<Mutex<VecDeque<String>>>;

fn drain(stream: impl Read + Send + 'static, tail: LogTail) {
    thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
            let Ok(line) = line else { break };
            if let Ok(mut tail) = tail.lock() {
                if tail.len() >= 100 {
                    tail.pop_front();
                }
                tail.push_back(line.chars().take(300).collect());
            }
        }
    });
}

pub struct Aether {
    child: Mutex<Child>,
    pub port: u16,
    tail: LogTail,
    // Ephemeral identity copy used by delay-test probes; removed on drop.
    probe_dir: Option<PathBuf>,
    #[cfg(windows)]
    _job: Job,
}

impl Aether {
    /// Process id, so the Linux/macOS WebRTC guard can exempt
    /// this process tree's already-open sockets.
    pub fn pid(&self) -> Option<u32> {
        self.child.lock().ok().map(|child| child.id())
    }

    pub fn alive(&self) -> bool {
        self.child
            .lock()
            .map(|mut c| matches!(c.try_wait(), Ok(None)))
            .unwrap_or(false)
    }

    fn lines(&self) -> Vec<String> {
        self.tail
            .lock()
            .map(|t| t.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn last_log(&self) -> String {
        self.tail
            .lock()
            .map(|t| {
                t.iter()
                    .rev()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join(" · ")
            })
            .unwrap_or_default()
    }
}

impl Drop for Aether {
    fn drop(&mut self) {
        if let Ok(mut child) = self.child.lock() {
            stop_child(&mut child);
        }
        if let Some(dir) = &self.probe_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
        // Windows: dropping the job handle closes it, and
        // KILL_ON_JOB_CLOSE reaps anything still in the job.
    }
}

fn stop_child(child: &mut Child) {
    #[cfg(unix)]
    {
        if matches!(child.try_wait(), Ok(None)) {
            // The child leads its own process group (setsid below), so
            // this also reaches anything Aether itself spawned.
            unsafe {
                libc::killpg(child.id() as i32, libc::SIGTERM);
            }
            for _ in 0..25 {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return;
                }
                thread::sleep(Duration::from_millis(40));
            }
            unsafe {
                libc::killpg(child.id() as i32, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/*
 * Identity/state lives in the vault data directory (<base>/aether/),
 * never beside the executable or in the resources folder: the WARP
 * identity files Aether writes there must survive updates and stay
 * private. Delay-test probes get an ephemeral copy so a probe can run
 * beside a live Aether session (and beside other probes) without two
 * processes writing the same identity files.
 */
fn state_dir(base: &Path, probe: bool) -> Result<(PathBuf, Option<PathBuf>)> {
    let dir = base.join("aether");
    std::fs::create_dir_all(&dir).map_err(err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    if !probe {
        return Ok((dir, None));
    }
    let copy = base.join(format!(
        "aether-probe-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&copy).map_err(err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o700));
    }
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                let _ = std::fs::copy(&path, copy.join(entry.file_name()));
            }
        }
    }
    Ok((copy.clone(), Some(copy)))
}

/*
 * A clean environment for every Aether run: no inherited system-proxy
 * variables (our own proxy may already be set when probing) and no
 * AETHER_* overrides that could silently change the profile's settings.
 */
fn prepare(cmd: &mut Command) {
    for (key, _) in env::vars_os() {
        let name = key.to_string_lossy().to_uppercase();
        if name.starts_with("AETHER_")
            || matches!(
                name.as_str(),
                "HTTP_PROXY"
                    | "HTTPS_PROXY"
                    | "ALL_PROXY"
                    | "SOCKS_PROXY"
                    | "NO_PROXY"
                    | "RUST_LOG"
            )
        {
            cmd.env_remove(&key);
        }
    }
    crate::worker::quiet(cmd);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
}

pub const CANCELLED: &str = "Connection cancelled";

/// Start Aether (scan, register if needed) and wait for its SOCKS5 port.
pub fn start(
    root: &Path,
    base: &Path,
    node: &Value,
    probe: bool,
    cancel: &AtomicBool,
) -> Result<Aether> {
    let settings = Settings::parse(node)?;
    let (dir, probe_dir) = state_dir(base, probe)?;
    let port = free_port()?;
    let args = settings.args(port, &dir.join("aether.toml"));
    spawn_and_wait(root, &dir, probe_dir, args, port, cancel, "Aether")
}

fn free_port() -> Result<u16> {
    Ok(TcpListener::bind(("127.0.0.1", 0))
        .map_err(err)?
        .local_addr()
        .map_err(err)?
        .port())
}

/*
 * Spawn the bundled Aether binary with the given arguments and wait
 * until the SOCKS5 listener on `port` answers a greeting, which for
 * every mode (WARP, Psiphon, chained) only happens once the tunnel
 * is validated end to end.
 */
fn spawn_and_wait(
    root: &Path,
    dir: &Path,
    probe_dir: Option<PathBuf>,
    args: Vec<String>,
    port: u16,
    cancel: &AtomicBool,
    label: &str,
) -> Result<Aether> {
    let bin = binary(root)?;
    let mut cmd = Command::new(&bin);
    cmd.args(&args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    prepare(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| {
        format!("Aether core could not start ({e}). Check that the bundled binary is present and executable.")
    })?;
    let tail: LogTail = Arc::new(Mutex::new(VecDeque::new()));
    if let Some(out) = child.stdout.take() {
        drain(out, tail.clone());
    }
    if let Some(out) = child.stderr.take() {
        drain(out, tail.clone());
    }
    #[cfg(windows)]
    let job = Job::attach(&child);
    #[cfg(unix)]
    watch(child.id());
    let mut aether = Aether {
        child: Mutex::new(child),
        port,
        tail,
        probe_dir,
        #[cfg(windows)]
        _job: job,
    };
    let started = Instant::now();
    loop {
        if cancel.load(Ordering::SeqCst) {
            stop_child(aether.child.get_mut().map_err(err)?);
            return Err(CANCELLED.into());
        }
        if !aether.alive() {
            let log = aether.last_log();
            return Err(if log.is_empty() {
                format!("{label} stopped during startup. Check the network and profile settings.")
            } else {
                format!("{label} stopped during startup: {log}")
            });
        }
        if socks_ready(port) {
            return Ok(aether);
        }
        if started.elapsed() > READY_TIMEOUT {
            let log = aether.last_log();
            stop_child(aether.child.get_mut().map_err(err)?);
            return Err(format!(
                "{label} did not connect in time. Try another protocol, scan mode or region.{}",
                if log.is_empty() {
                    String::new()
                } else {
                    format!(" Last log: {log}")
                }
            ));
        }
        thread::sleep(Duration::from_millis(250));
    }
}

/*
 * ---- Psiphon (official psiphon-tunnel-core, driven by Aether) ----
 * The Aether archive bundles the official Psiphon tunnel core
 * (github.com/psiphon-labs/psiphon-tunnel-core, GPL-3.0) under pt/;
 * scripts/core.py installs it beside the Aether binary and Aether
 * runs it as its pluggable transport. Modes mirror the profile form:
 * alone, server-after (any sing-box server dialed through Psiphon),
 * after-server (Psiphon dialed through that server via --upstream),
 * aether-after (WARP
 * dialed through Psiphon, --psiphon-reverse) and after-aether
 * (Psiphon carried inside WARP, --psiphon).
 */
#[cfg(windows)]
pub const PSIPHON_BIN: &str = "psiphon-tunnel-core.exe";
#[cfg(not(windows))]
pub const PSIPHON_BIN: &str = "psiphon-tunnel-core";

/// Whether a stored node is a Psiphon profile.
pub fn is_psiphon(node: &Value) -> bool {
    node["raw"]["type"] == "psiphon"
}

/// The chain mode of a Psiphon profile, defaulting to standalone.
pub fn psiphon_mode(node: &Value) -> String {
    // Early builds saved VLESS-specific mode names; normalize them.
    match node["raw"]["psiphon"]["mode"].as_str().unwrap_or("alone") {
        "vless-after" => "server-after".to_owned(),
        "after-vless" => "after-server".to_owned(),
        mode => mode.to_owned(),
    }
}

/*
 * The sing-box server chained with Psiphon (any protocol except
 * Aether/Psiphon themselves), from the profile. Early builds stored
 * it under "vless".
 */
pub fn psiphon_server(node: &Value) -> Value {
    let p = &node["raw"]["psiphon"];
    if p["server"].is_object() {
        p["server"].clone()
    } else {
        p["vless"].clone()
    }
}

pub struct PsiphonSettings {
    pub mode: String,
    pub region: String,
}

impl PsiphonSettings {
    pub fn parse(node: &Value) -> Result<Self> {
        let p = &node["raw"]["psiphon"];
        if !p.is_object() {
            return Err("Invalid Psiphon profile".into());
        }
        let s = Self {
            mode: psiphon_mode(node),
            region: text(p, "region", "").to_uppercase(),
        };
        if !matches!(
            s.mode.as_str(),
            "alone" | "server-after" | "after-server" | "aether-after" | "after-aether"
        ) {
            return Err("Invalid Psiphon mode".into());
        }
        if !s.region.is_empty()
            && !(s.region.len() == 2 && s.region.bytes().all(|b| b.is_ascii_uppercase()))
        {
            return Err("Invalid Psiphon region".into());
        }
        if matches!(s.mode.as_str(), "server-after" | "after-server") {
            let server = psiphon_server(node);
            let kind = server["type"].as_str().unwrap_or("");
            if !crate::config::proxy_kind(kind) {
                return Err(
                    "Choose a server or paste its link or config for this Psiphon chain mode"
                        .into(),
                );
            }
        }
        Ok(s)
    }
}

fn psiphon_binary(root: &Path) -> Result<PathBuf> {
    let path = root.join("pt").join(PSIPHON_BIN);
    if path.is_file() {
        Ok(path)
    } else {
        Err(
            "Bundled Psiphon tunnel core was not found. Reinstall Veloce or rebuild with scripts/core.py."
                .into(),
        )
    }
}

/*
 * Start a Psiphon profile. `upstream` is the loopback chain-inbound
 * port sing-box serves the embedded server outbound on (after-server
 * only; sing-box must already be running then). The returned port is
 * the SOCKS5 listener sing-box should dial.
 */
pub fn start_psiphon(
    root: &Path,
    base: &Path,
    node: &Value,
    probe: bool,
    cancel: &AtomicBool,
    upstream: Option<u16>,
    socks_port: Option<u16>,
) -> Result<Aether> {
    let settings = PsiphonSettings::parse(node)?;
    let psiphon_bin = psiphon_binary(root)?;
    let (dir, probe_dir) = state_dir(base, probe)?;
    let config = dir.join("aether.toml");
    let mut common = vec![
        "--psiphon-bin".into(),
        psiphon_bin.to_string_lossy().into_owned(),
        "--psiphon-dir".into(),
        dir.join("psiphon").to_string_lossy().into_owned(),
    ];
    if !settings.region.is_empty() {
        common.push("--psiphon-region".into());
        common.push(settings.region.clone());
    }
    let (args, port) = match settings.mode.as_str() {
        "alone" | "server-after" | "after-server" => {
            let port = match socks_port {
                Some(port) => port,
                None => free_port()?,
            };
            let mut args = vec![
                "--psiphon-only".into(),
                "--bind".into(),
                format!("127.0.0.1:{port}"),
                "--config".into(),
                config.to_string_lossy().into_owned(),
            ];
            if settings.mode == "after-server" {
                let upstream = upstream.ok_or("Psiphon chain inbound is not running")?;
                args.push("--upstream".into());
                args.push(format!("socks5://127.0.0.1:{upstream}"));
            }
            args.extend(common);
            (args, port)
        }
        "aether-after" | "after-aether" => {
            // Reuse the full Aether settings validation/flags.
            let mut aether_node = node.clone();
            aether_node["raw"]["aether"] = node["raw"]["psiphon"]["aether"].clone();
            let mut aether = Settings::parse(&aether_node)?;
            if settings.mode == "aether-after" {
                if matches!(aether.protocol.as_str(), "wg" | "gool-classic") {
                    return Err(
                        "Aether after Psiphon needs MASQUE, Gool or MASQUE-in-MASQUE; WireGuard cannot ride Psiphon"
                            .into(),
                    );
                }
                // Psiphon carries TCP only: MASQUE must use HTTP/2.
                aether.transport = "h2".into();
            }
            let bind_port = free_port()?;
            let psiphon_port = free_port()?;
            let mut args = aether.args(bind_port, &config);
            args.push(
                if settings.mode == "aether-after" {
                    "--psiphon-reverse"
                } else {
                    "--psiphon"
                }
                .into(),
            );
            args.push("--psiphon-bind".into());
            args.push(format!("127.0.0.1:{psiphon_port}"));
            args.extend(common);
            // after-aether serves the chain on the Psiphon listener;
            // aether-after serves it on the WARP listener.
            let port = if settings.mode == "after-aether" {
                psiphon_port
            } else {
                bind_port
            };
            (args, port)
        }
        _ => unreachable!(),
    };
    spawn_and_wait(root, &dir, probe_dir, args, port, cancel, "Psiphon")
}

/*
 * Endpoint scan, like PattNG's Aether editor: run the core with the
 * profile's own settings and no manual peer, let it scan for and
 * validate a gateway (SOCKS5 only opens once traffic flows), read the
 * endpoint it selected from its log, then stop it. The caller fills
 * the manual-peer field with the result, so later connections skip
 * the scan. Cancellable through the same flag as a connection.
 */
pub fn scan(root: &Path, base: &Path, node: &Value, cancel: &AtomicBool) -> Result<String> {
    let settings = Settings::parse(node)?;
    let mut scanned = node.clone();
    scanned["raw"]["aether"]["peer"] = Value::String(String::new());
    let aether = start(root, base, &scanned, false, cancel)?;
    let lines = aether.lines();
    drop(aether);
    scanned_endpoint(&settings.protocol, &lines)
        .ok_or_else(|| "Aether scan did not report an endpoint".into())
}

fn endpoint_token(text: &str) -> Option<String> {
    let token = text
        .split_whitespace()
        .next()?
        .trim_matches(|c| matches!(c, '(' | ')' | ',' | ';'));
    peer(token).ok()?;
    Some(token.to_owned())
}

/*
 * The endpoint lines the bundled core logs per protocol (upstream
 * modes/{masque,wireguard,gool,mim}.rs at v2.5.0). The last matching
 * line wins: with an exit-location rule the core can name an endpoint,
 * reject its exit and scan again.
 */
fn scanned_endpoint(protocol: &str, lines: &[String]) -> Option<String> {
    let mut found = None;
    for line in lines {
        let hit = match protocol {
            "masque" => line
                .split_once("selected MASQUE gateway ")
                .and_then(|(_, rest)| endpoint_token(rest))
                .or_else(|| {
                    line.split_once("using cloudflare edge ")
                        .and_then(|(_, rest)| endpoint_token(rest))
                }),
            "wg" => line
                .split_once("selected WireGuard endpoint ")
                .and_then(|(_, rest)| endpoint_token(rest))
                .or_else(|| {
                    line.split_once("using cloudflare edge ")
                        .and_then(|(_, rest)| endpoint_token(rest))
                }),
            // The manual peer of gool is the inner WireGuard endpoint
            // (--gool-peer); the MASQUE gateway is scanned each time.
            "gool" => line
                .split_once("gool ready: masque ")
                .and_then(|(_, rest)| rest.split_once(" carries wireguard "))
                .and_then(|(_, rest)| endpoint_token(rest)),
            "gool-classic" => line
                .split_once("using cloudflare edge ")
                .and_then(|(_, rest)| rest.split_once(" (outer) and "))
                .and_then(|(outer, rest)| {
                    Some(format!(
                        "{},{}",
                        endpoint_token(outer)?,
                        endpoint_token(rest)?
                    ))
                }),
            "mim" => line
                .split_once("masque-in-masque ready: ")
                .and_then(|(_, rest)| rest.split_once(" (outer) and "))
                .and_then(|(outer, rest)| {
                    Some(format!(
                        "{},{}",
                        endpoint_token(outer)?,
                        endpoint_token(rest)?
                    ))
                }),
            _ => None,
        };
        if hit.is_some() {
            found = hit;
        }
    }
    found
}

// Identity files each --register kind writes beside aether.toml
// (upstream provision.rs at v2.5.0).
fn key_files(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "wg" => &["aether.toml"],
        "masque" => &["aether-masque.toml"],
        "gool" => &["aether-masque.toml", "aether-masque-gool.toml"],
        "gool-classic" => &["aether.toml", "aether-secondary.toml"],
        "mim" => &["aether-masque.toml", "aether-masque-secondary.toml"],
        "all" => &[
            "aether.toml",
            "aether-secondary.toml",
            "aether-masque.toml",
            "aether-masque-secondary.toml",
            "aether-masque-gool.toml",
        ],
        _ => return None,
    })
}

/*
 * Generate/renew WARP keys, like PattNG's WARP keys page: the core's
 * --register run registers fresh identities and exits without a scan
 * or tunnel. It never replaces an existing identity file, so the run
 * happens in a scratch directory and the new files are moved over the
 * old ones only once registration has fully succeeded — a failed or
 * cancelled run leaves the keys in use untouched.
 */
pub fn register_keys(
    root: &Path,
    base: &Path,
    kind: &str,
    fragment: bool,
    ech: bool,
    cancel: &AtomicBool,
) -> Result<()> {
    let files = key_files(kind).ok_or("Invalid Aether key kind")?;
    let bin = binary(root)?;
    let (dir, _) = state_dir(base, false)?;
    let scratch = base.join(format!(
        "aether-keys-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&scratch).map_err(err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o700));
    }
    let outcome = register_into(&bin, &scratch, kind, fragment, ech, cancel);
    let result = outcome.and_then(|()| {
        for file in files {
            if !scratch.join(file).is_file() {
                return Err("WARP key generation did not produce every identity".into());
            }
        }
        for file in files {
            let target = dir.join(file);
            // rename replaces on Unix; Windows refuses over an
            // existing file, so clear the target first there.
            #[cfg(windows)]
            let _ = std::fs::remove_file(&target);
            std::fs::rename(scratch.join(file), &target).map_err(err)?;
        }
        Ok(())
    });
    let _ = std::fs::remove_dir_all(&scratch);
    result
}

fn register_into(
    bin: &Path,
    scratch: &Path,
    kind: &str,
    fragment: bool,
    ech: bool,
    cancel: &AtomicBool,
) -> Result<()> {
    let mut cmd = Command::new(bin);
    cmd.args(["--register", kind, "--config"])
        .arg(scratch.join("aether.toml"));
    if fragment {
        cmd.arg("--fragment");
    }
    if ech {
        cmd.args(["--ech", "auto"]);
    }
    cmd.current_dir(scratch)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    prepare(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| {
        format!("Aether core could not start ({e}). Check that the bundled binary is present and executable.")
    })?;
    let tail: LogTail = Arc::new(Mutex::new(VecDeque::new()));
    if let Some(out) = child.stdout.take() {
        drain(out, tail.clone());
    }
    if let Some(out) = child.stderr.take() {
        drain(out, tail);
    }
    #[cfg(windows)]
    let _job = Job::attach(&child);
    #[cfg(unix)]
    watch(child.id());
    let started = Instant::now();
    loop {
        if cancel.load(Ordering::SeqCst) {
            stop_child(&mut child);
            return Err(CANCELLED.into());
        }
        if let Some(status) = child.try_wait().map_err(err)? {
            return if status.success() {
                Ok(())
            } else {
                Err("WARP key generation failed. Check the network and try again.".into())
            };
        }
        if started.elapsed() > READY_TIMEOUT {
            stop_child(&mut child);
            return Err("WARP key generation timed out".into());
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn socks_ready(port: u16) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
    if stream.write_all(&[5, 1, 0]).is_err() {
        return false;
    }
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).is_ok() && reply == [5, 0]
}

/*
 * Unix orphan guard: a tiny watchdog (this same executable) that kills
 * Aether's process group if the main app dies without dropping the
 * session (crash, SIGKILL). It exits as soon as Aether is gone, which
 * covers every normal disconnect/switch/exit path.
 */
#[cfg(unix)]
fn watch(pid: u32) {
    if let Ok(exe) = env::current_exe() {
        let _ = Command::new(exe)
            .args([
                "--aether-watch",
                &pid.to_string(),
                &std::process::id().to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

/// Unix watchdog entry: kill the core when the parent app disappears.
#[cfg(unix)]
pub fn watchdog(args: &[String]) -> bool {
    if args.first().map(String::as_str) != Some("--aether-watch") || args.len() != 3 {
        return false;
    }
    let (Ok(aether), Ok(parent)) = (args[1].parse::<i32>(), args[2].parse::<i32>()) else {
        return true;
    };
    loop {
        let aether_alive = unsafe { libc::kill(aether, 0) } == 0;
        if !aether_alive {
            return true;
        }
        if unsafe { libc::kill(parent, 0) } != 0 {
            unsafe {
                libc::killpg(aether, libc::SIGTERM);
            }
            thread::sleep(Duration::from_secs(1));
            unsafe {
                libc::killpg(aether, libc::SIGKILL);
            }
            return true;
        }
        thread::sleep(Duration::from_millis(500));
    }
}

/*
 * Windows orphan guard: a job object with KILL_ON_JOB_CLOSE. The
 * handle lives in the session; if the app exits or crashes, Windows
 * closes it and terminates Aether with it.
 */
#[cfg(windows)]
pub(crate) struct Job(isize);

#[cfg(windows)]
impl Job {
    pub(crate) fn attach(child: &Child) -> Self {
        use std::os::windows::io::AsRawHandle;
        Self::attach_handle(child.as_raw_handle() as isize)
    }

    pub(crate) fn attach_handle(handle: isize) -> Self {
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return Self(0);
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            AssignProcessToJobObject(job, handle as _);
            Self(job as isize)
        }
    }
}

#[cfg(windows)]
impl Drop for Job {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0 as _);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn node(aether: Value) -> Value {
        json!({"raw": {"type": "aether", "tag": "A", "aether": aether}})
    }

    #[test]
    fn args_match_upstream_cli() {
        let s = Settings::parse(&node(json!({
            "protocol": "masque", "scan": "turbo", "ip": "both",
            "transport": "h2", "noize": "gfw", "ech": true,
            "fragment": true, "peer": "162.159.198.1:443",
            "exitLoc": "!ir", "dns": "1.1.1.1, 9.9.9.9", "keepalive": 25
        })))
        .unwrap();
        let args = s.args(1819, Path::new("/data/aether/aether.toml"));
        assert_eq!(
            args,
            [
                "--bind",
                "127.0.0.1:1819",
                "--config",
                "/data/aether/aether.toml",
                "--scan",
                "turbo",
                "--ip",
                "both",
                "--protocol",
                "masque",
                "--h2",
                "--noize",
                "gfw",
                "--ech",
                "auto",
                "--fragment",
                "--peer",
                "162.159.198.1:443",
                "--exit-loc",
                "!IR",
                "--dns",
                "1.1.1.1, 9.9.9.9",
                "--keepalive",
                "25",
            ]
        );
    }

    #[test]
    fn nested_protocols_use_their_own_flags() {
        let classic = Settings::parse(&node(json!({
            "protocol": "gool-classic", "peer": "162.159.192.1:2408,188.114.96.1:2408"
        })))
        .unwrap();
        let args = classic.args(1, Path::new("c.toml"));
        assert!(args.contains(&"--gool-classic".to_string()));
        assert!(!args.contains(&"--protocol".to_string()));
        assert!(args.contains(&"--wiw-peers".to_string()));
        // MASQUE transport flags do not apply to classic gool.
        assert!(!args.contains(&"--h3".to_string()));

        let gool = Settings::parse(&node(json!({
            "protocol": "gool", "peer": "188.114.96.1:2408", "nat64": "NL,GB"
        })))
        .unwrap();
        let args = gool.args(1, Path::new("c.toml"));
        assert!(args.contains(&"--gool-peer".to_string()));
        assert!(args.contains(&"--nat64".to_string()));
        assert!(args.contains(&"NL,GB".to_string()));

        let mim = Settings::parse(&node(json!({"protocol": "mim"}))).unwrap();
        let args = mim.args(1, Path::new("c.toml"));
        assert!(args.windows(2).any(|w| w == ["--protocol", "mim"]));
    }

    #[test]
    fn rejects_values_outside_the_upstream_sets() {
        for bad in [
            json!({"protocol": "warp"}),
            json!({"scan": "fast"}),
            json!({"ip": "v5"}),
            json!({"noize": "loud"}),
            json!({"peer": "example.com:443"}),
            json!({"peer": "1.2.3.4:0"}),
            json!({"peer": "1.2.3.4:443,5.6.7.8:443"}),
            json!({"protocol": "mim", "peer": "1.2.3.4:443,1.2.3.4:443"}),
            json!({"exitLoc": "IRAN"}),
            json!({"exitLoc": "!"}),
            json!({"protocol": "gool", "nat64": "example.com"}),
            json!({"dns": "dns.example"}),
            json!({"keepalive": 99999}),
        ] {
            assert!(Settings::parse(&node(bad.clone())).is_err(), "{bad}");
        }
        assert!(Settings::parse(&node(json!({}))).is_ok());
        assert!(Settings::parse(&json!({"raw": {"type": "aether"}})).is_err());
    }
    #[test]
    fn scan_reads_the_selected_endpoint_per_protocol() {
        let lines = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            scanned_endpoint(
                "masque",
                &lines(&["[+] selected MASQUE gateway 162.159.198.1:443 (rtt 40ms)"])
            )
            .as_deref(),
            Some("162.159.198.1:443")
        );
        assert_eq!(
            scanned_endpoint(
                "wg",
                &lines(&["[+] selected WireGuard endpoint 162.159.192.1:2408 (rtt 40ms)"])
            )
            .as_deref(),
            Some("162.159.192.1:2408")
        );
        assert_eq!(
            scanned_endpoint(
                "gool",
                &lines(&["[+] gool ready: masque 162.159.198.1:443 carries wireguard 188.114.96.1:2408 through the NAT64 2a00::/96"])
            )
            .as_deref(),
            Some("188.114.96.1:2408")
        );
        assert_eq!(
            scanned_endpoint(
                "gool-classic",
                &lines(&["[+] using cloudflare edge 162.159.192.1:2408 (outer) and 188.114.96.1:2408 (inner)"])
            )
            .as_deref(),
            Some("162.159.192.1:2408,188.114.96.1:2408")
        );
        assert_eq!(
            scanned_endpoint(
                "mim",
                &lines(&["[+] masque-in-masque ready: 162.159.198.1:443 (outer) and 188.114.97.1:443 (inner)"])
            )
            .as_deref(),
            Some("162.159.198.1:443,188.114.97.1:443")
        );
        // A later selection wins over an exit-rejected earlier one.
        assert_eq!(
            scanned_endpoint(
                "wg",
                &lines(&[
                    "[+] selected WireGuard endpoint 162.159.192.1:2408 (rtt 40ms)",
                    "[-] exit location IR rejected (block IR)",
                    "[+] selected WireGuard endpoint 162.159.195.1:500 (rtt 55ms)",
                ])
            )
            .as_deref(),
            Some("162.159.195.1:500")
        );
        assert!(scanned_endpoint("wg", &lines(&["[*] scanning"])).is_none());
    }

    #[test]
    fn key_files_match_register_kinds() {
        assert_eq!(key_files("wg"), Some(&["aether.toml"][..]));
        assert_eq!(key_files("all").map(|f| f.len()), Some(5));
        assert!(key_files("everything").is_none());
    }
}
