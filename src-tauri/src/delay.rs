/*!
 * Reusable, probe-only Hiddify sessions.
 *
 * Normal URL probes share one core, but every profile has its
 * own authenticated inbound/outbound route through it.
 */
use crate::{config, err, worker, Request, Result, Session};
use rand::Rng;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const MAX_GROUP: usize = 256;
const IDLE: Duration = Duration::from_secs(180);
const LEGACY_LIMIT: usize = 8;
pub const STOPPED: &str = "Delay test stopped";

#[derive(Clone)]
pub struct Route {
    pub port: u16,
    pub password: String,
    node: Value,
}

struct Prepared {
    id: u64,
    cancel: Arc<AtomicBool>,
    core: Option<Session>,
    routes: HashMap<String, Route>,
    settings: Value,
    ready: bool,
    touched: Instant,
    active: Arc<AtomicUsize>,
}

#[derive(Default)]
struct Slot {
    stopped: u64,
    group: Option<Prepared>,
}

#[derive(Clone, Default)]
pub struct Manager {
    slot: Arc<Mutex<Slot>>,
    legacy: Arc<(Mutex<usize>, Condvar)>,
}

pub struct Lease {
    pub cancel: Arc<AtomicBool>,
    pub route: Option<Route>,
    active: Arc<AtomicUsize>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct LegacyPermit(Arc<(Mutex<usize>, Condvar)>);
impl Drop for LegacyPermit {
    fn drop(&mut self) {
        let (lock, wake) = &*self.0;
        if let Ok(mut count) = lock.lock() {
            *count -= 1;
            wake.notify_one();
        }
    }
}

fn socket() -> Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", 0)).map_err(err)
}

fn ordinary(node: &Value) -> bool {
    // DNS-only Smart DNS profiles have no proxy outbound and never join
    // the shared proxy probe core.
    if config::is_smart_dns(node) {
        return false;
    }
    // A universally chained profile needs its partner hop too, so
    // it never joins the shared probe core; it uses the legacy
    // per-profile probe (Session::start) like Aether/Psiphon.
    if config::chain_mode(node) != "alone" {
        return false;
    }
    let raw = &node["raw"];
    matches!(
        raw["type"].as_str(),
        Some(
            "vless"
                | "vmess"
                | "trojan"
                | "shadowsocks"
                | "socks"
                | "http"
                | "ssh"
                | "hysteria"
                | "hysteria2"
                | "tuic"
                | "anytls"
        )
    ) && node["deps"].as_object().is_none_or(|deps| {
        deps.values()
            .all(|v| v.as_array().is_some_and(|a| a.is_empty()))
    }) && (raw["detour"].is_null() || raw["detour"] == "")
        && (raw["domain_resolver"].is_null()
            || raw["domain_resolver"] == "v-bootstrap"
            || raw["domain_resolver"]["server"] == "v-bootstrap")
}

// Only share configs already validated by the existing single-profile
// builder. Keep the remote resolver tied to its own outbound as well.
fn add_route(
    group: &mut Value,
    single: &Value,
    index: usize,
    port: u16,
    password: &str,
) -> Option<()> {
    let out = single["outbounds"].as_array()?;
    if out.len() != 2 || !single["endpoints"].as_array()?.is_empty() {
        return None;
    }
    let mut selected = out.iter().find(|o| o["tag"] == "v-selected")?.clone();
    let mut dns = single["dns"]["servers"]
        .as_array()?
        .iter()
        .find(|o| o["tag"] == "v-dns")?
        .clone();
    let inbound = format!("v-in-{index}");
    let outbound = format!("v-probe-{index}");
    let resolver = format!("v-dns-{index}");
    selected["tag"] = json!(outbound);
    dns["tag"] = json!(resolver);
    if dns["detour"] == "v-selected" {
        dns["detour"] = json!(outbound);
    }
    group["inbounds"].as_array_mut()?.push(json!({
        "type":"mixed","tag":inbound,"listen":"127.0.0.1","listen_port":port,
        "users":[{"username":"veloce-probe","password":password}]
    }));
    group["outbounds"].as_array_mut()?.push(selected);
    group["route"]["rules"]
        .as_array_mut()?
        .push(json!({"inbound":[inbound],"outbound":outbound}));
    group["dns"]["servers"].as_array_mut()?.push(dns);
    group["dns"]["rules"]
        .as_array_mut()?
        .push(json!({"inbound":[inbound],"server":resolver}));
    Some(())
}

fn blank_group(single: &Value) -> Value {
    let mut group = single.clone();
    group["inbounds"] = json!([]);
    group["outbounds"] = json!([{"type":"direct","tag":"v-direct"}]);
    group["route"]["rules"] = json!([]);
    group["route"]["final"] = json!("v-direct");
    group["dns"]["servers"] = json!([single["dns"]["servers"][0]]);
    group["dns"]["rules"] = json!([]);
    group["dns"]["final"] = json!("v-bootstrap");
    // Prevent DNS cache entries from a different profile being reused.
    group["dns"]["disable_cache"] = json!(true);
    group
}

fn build_group(
    nodes: Vec<Value>,
    settings: &Value,
    cancel: &AtomicBool,
) -> Result<(Option<Session>, HashMap<String, Route>)> {
    if settings["test"].as_str().unwrap_or("url") != "url" {
        return Ok((None, HashMap::new()));
    }
    let root = worker::root()?;
    let api_socket = socket()?;
    let api = api_socket.local_addr().map_err(err)?.port();
    let secret = format!("{:032x}", rand::thread_rng().gen::<u128>());
    let mut group = None;
    let mut routes = HashMap::new();
    let mut sockets = Vec::new();
    let mut ports = Vec::new();
    for node in nodes {
        if cancel.load(Ordering::SeqCst) {
            return Err(STOPPED.into());
        }
        if routes.len() >= MAX_GROUP {
            break;
        }
        if !ordinary(&node) {
            continue;
        }
        let Some(id) = node["id"].as_str().map(str::to_owned) else {
            continue;
        };
        if routes.contains_key(&id) {
            continue;
        }
        let listener = socket()?;
        let port = listener.local_addr().map_err(err)?.port();
        let password = format!("{:032x}", rand::thread_rng().gen::<u128>());
        let req = Request {
            node: node.clone(),
            settings: settings.clone(),
            aether_port: None,
            chain_port: None,
            data_dir: None,
            chain_node: None,
        };
        let Ok(single) = config::build(&req, &root, port, api, &secret, true) else {
            continue;
        };
        let cfg = group.get_or_insert_with(|| blank_group(&single));
        if add_route(cfg, &single, routes.len(), port, &password).is_none() {
            continue;
        }
        routes.insert(
            id,
            Route {
                port,
                password,
                node,
            },
        );
        sockets.push(listener);
        ports.push(port);
    }
    let Some(mut cfg) = group.filter(|_| !routes.is_empty()) else {
        return Ok((None, routes));
    };
    // No unmatched traffic can fall through to a direct connection.
    cfg["route"]["rules"]
        .as_array_mut()
        .unwrap()
        .push(json!({"network":["tcp","udp"],"action":"reject"}));
    drop(sockets);
    drop(api_socket);
    let core = Session::start_probe_group(&cfg, &ports, api, secret, cancel)?;
    Ok((Some(core), routes))
}

impl Manager {
    pub fn prepare(&self, id: u64, nodes: Vec<Value>, settings: Value) -> Result<()> {
        let token = Arc::new(AtomicBool::new(false));
        let previous = {
            let mut slot = self.slot.lock().map_err(err)?;
            if id <= slot.stopped || slot.group.as_ref().is_some_and(|g| g.id > id) {
                return Err(STOPPED.into());
            }
            if let Some(group) = slot.group.as_mut().filter(|g| g.id == id) {
                if group.ready && group.core.as_ref().is_none_or(Session::alive) {
                    group.touched = Instant::now();
                    return Ok(());
                }
            }
            let previous = slot.group.take();
            if let Some(g) = &previous {
                g.cancel.store(true, Ordering::SeqCst);
            }
            slot.group = Some(Prepared {
                id,
                cancel: token.clone(),
                core: None,
                routes: HashMap::new(),
                settings: settings.clone(),
                ready: false,
                touched: Instant::now(),
                active: Arc::new(AtomicUsize::new(0)),
            });
            previous
        };
        drop(previous);
        // If a core rejects a malformed/unsupported outbound, preserve
        // existing per-profile testing rather than fail the entire group.
        let (core, routes) = build_group(nodes, &settings, &token).unwrap_or_default();
        {
            let mut slot = self.slot.lock().map_err(err)?;
            let group = slot
                .group
                .as_mut()
                .filter(|g| Arc::ptr_eq(&g.cancel, &token));
            let Some(group) = group else {
                return Err(STOPPED.into());
            };
            if token.load(Ordering::SeqCst) {
                return Err(STOPPED.into());
            }
            group.core = core;
            group.routes = routes;
            group.ready = true;
            group.touched = Instant::now();
        }
        // Clean up hidden/minimized windows too, without depending on
        // webview timers. Do not expire a group while a probe is active.
        let weak = Arc::downgrade(&self.slot);
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(15));
            if token.load(Ordering::SeqCst) {
                break;
            }
            let Some(slot) = weak.upgrade() else {
                break;
            };
            let Ok(mut slot) = slot.lock() else {
                break;
            };
            let Some(group) = slot
                .group
                .as_ref()
                .filter(|g| Arc::ptr_eq(&g.cancel, &token))
            else {
                break;
            };
            if group.active.load(Ordering::SeqCst) == 0 && group.touched.elapsed() >= IDLE {
                let retired = slot.group.take();
                drop(slot);
                drop(retired);
                break;
            }
        });
        Ok(())
    }

    pub fn cancel(&self, id: u64) -> Result<()> {
        let retired = {
            let mut slot = self.slot.lock().map_err(err)?;
            slot.stopped = slot.stopped.max(id);
            if slot.group.as_ref().is_some_and(|g| g.id <= id) {
                let retiring = slot.group.take();
                if let Some(group) = &retiring {
                    group.cancel.store(true, Ordering::SeqCst);
                }
                retiring
            } else {
                None
            }
        };
        drop(retired);
        Ok(())
    }

    pub fn lease(&self, id: u64, req: &Request) -> Result<Lease> {
        let mut slot = self.slot.lock().map_err(err)?;
        let group = slot
            .group
            .as_mut()
            .filter(|g| g.id == id && g.ready && !g.cancel.load(Ordering::SeqCst))
            .ok_or(STOPPED)?;
        let route = req.node["id"]
            .as_str()
            .and_then(|id| group.routes.get(id))
            .filter(|r| r.node == req.node && group.settings == req.settings)
            .cloned();
        group.touched = Instant::now();
        group.active.fetch_add(1, Ordering::SeqCst);
        Ok(Lease {
            cancel: group.cancel.clone(),
            route,
            active: group.active.clone(),
        })
    }

    // The few protocols that need their own processes retain the original
    // path, with a separate cap to avoid a storm of expensive core starts.
    pub fn legacy_permit(&self, cancel: &AtomicBool) -> Result<LegacyPermit> {
        let (lock, wake) = &*self.legacy;
        let mut count = lock.lock().map_err(err)?;
        while *count >= LEGACY_LIMIT {
            if cancel.load(Ordering::SeqCst) {
                return Err(STOPPED.into());
            }
            count = wake
                .wait_timeout(count, Duration::from_millis(50))
                .map_err(err)?
                .0;
        }
        if cancel.load(Ordering::SeqCst) {
            return Err(STOPPED.into());
        }
        *count += 1;
        Ok(LegacyPermit(self.legacy.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_inbounds_outbounds_and_dns() {
        let single = json!({
            "inbounds":[], "outbounds":[{"type":"direct","tag":"v-direct"},
              {"type":"vless","tag":"v-selected","server":"example.com"}],
            "endpoints":[], "route":{"rules":[],"final":"v-selected"},
            "dns":{"servers":[{"type":"udp","tag":"v-bootstrap"},
              {"type":"https","tag":"v-dns","detour":"v-selected"}],"rules":[]}
        });
        let mut group = blank_group(&single);
        add_route(&mut group, &single, 0, 23456, "first").unwrap();
        add_route(&mut group, &single, 1, 23457, "second").unwrap();
        assert_eq!(group["inbounds"][0]["users"][0]["password"], "first");
        assert_eq!(group["inbounds"][1]["listen_port"], 23457);
        assert_eq!(group["route"]["rules"][0]["outbound"], "v-probe-0");
        assert_eq!(group["route"]["rules"][1]["inbound"][0], "v-in-1");
        assert_eq!(group["dns"]["servers"][2]["detour"], "v-probe-1");
        assert_eq!(group["dns"]["rules"][1]["server"], "v-dns-1");
        assert!(ordinary(&json!({"raw":{"type":"vless"}})));
        assert!(!ordinary(&json!({"raw":{"type":"psiphon"}})));
        assert!(!ordinary(&json!({"raw":{"type":"vless","detour":"chain"}})));
    }

    #[test]
    fn stopped_batch_cannot_resurrect() {
        let manager = Manager::default();
        manager.cancel(10).unwrap();
        assert!(manager.prepare(10, vec![], json!({"test":"tcp"})).is_err());
        assert!(manager.prepare(11, vec![], json!({"test":"tcp"})).is_ok());
        manager.cancel(10).unwrap();
        let req = Request {
            node: json!({}),
            settings: json!({"test":"tcp"}),
            aether_port: None,
            chain_port: None,
            data_dir: None,
            chain_node: None,
        };
        let lease = manager.lease(11, &req).unwrap();
        assert!(!lease.cancel.load(Ordering::SeqCst));
        manager.cancel(11).unwrap();
        assert!(lease.cancel.load(Ordering::SeqCst));
    }
}
