//! Location comes only from the exit lookup for a specific live tunnel.
//! Profiles supply neither coordinates nor commands.
mod browser;
#[cfg(target_os = "linux")]
mod geoclue;
mod nmea;
mod pipe;
use browser::{Browser, Health};
use nmea::Feed;
use serde_json::{json, Value};
use std::{collections::VecDeque, path::PathBuf};

#[derive(Debug, Copy, Clone, PartialEq)]
pub struct Point {
    latitude: f64,
    longitude: f64,
}
impl Point {
    fn new(latitude: f64, longitude: f64) -> Option<Self> {
        if (-90.0..=90.0).contains(&latitude) && (-180.0..=180.0).contains(&longitude) {
            Some(Self {
                latitude,
                longitude,
            })
        } else {
            None
        }
    }
    pub fn parse(data: &Value) -> Option<Self> {
        fn number(v: &Value) -> Option<f64> {
            v.as_f64().or_else(|| v.as_str()?.trim().parse().ok())
        }
        Self::new(number(&data["latitude"])?, number(&data["longitude"])?)
    }
    pub fn attach(data: &Value, mut label: Value) -> Value {
        if let Some(p) = Self::parse(data) {
            label["latitude"] = json!(p.latitude);
            label["longitude"] = json!(p.longitude);
        }
        label
    }
}
/// Nominal accuracy reported to the GPS browser. The coordinates are
/// still the approximate IP-exit position, but a small radius makes
/// Maps zoom to the point itself instead of a city-sized circle,
/// matching how the Android mock location presents on the map.
pub const ACCURACY_METERS: f64 = 25.0;
pub fn consent(store: &Value) -> bool {
    store["settings"]["gpsSpoofing"].as_bool() == Some(true)
}

#[derive(Default)]
pub struct Controller {
    enabled: bool,
    connected: bool,
    tunnel_port: Option<u16>,
    generation: u64,
    tries: u8,
    missing: bool,
    point: Option<Point>,
    feed: Option<Feed>,
    #[cfg(target_os = "linux")]
    geoclue: Option<std::io::Result<geoclue::Source>>,
    browser: Option<Browser>,
    browser_port: Option<u16>,
    browser_wanted: bool,
    browser_state: &'static str,
    browser_name: &'static str,
    alternatives: VecDeque<PathBuf>,
    browser_lang: String,
    retry_ticks: u8,
}
impl Controller {
    pub fn enable(&mut self, enabled: bool) {
        if self.enabled == enabled {
            return;
        }
        self.enabled = enabled;
        if enabled {
            self.start_feed();
        } else {
            self.browser_wanted = false;
            self.stop_outputs();
        }
    }
    fn stop_outputs(&mut self) {
        self.feed = None;
        #[cfg(target_os = "linux")]
        {
            self.geoclue = None;
        }
        self.close_browser();
        self.retry_ticks = 0;
    }
    pub fn disconnect(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.connected = false;
        self.tunnel_port = None;
        self.point = None;
        self.tries = 0;
        self.missing = false;
        self.browser_wanted = false;
        self.stop_outputs();
    }
    /// A reconnect/server switch is starting: drop the stale fix at
    /// once so the old exit is never served for the new tunnel, but
    /// keep the NMEA feed and GPS browser alive so they can follow
    /// the new exit without the user reopening anything.
    pub fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.connected = false;
        self.tunnel_port = None;
        self.point = None;
        self.tries = 0;
        self.missing = false;
        if let Some(browser) = &self.browser {
            browser.clear_point();
        }
    }
    pub fn connect(&mut self, tun: bool, port: u16) {
        self.invalidate();
        self.connected = true;
        self.tunnel_port = tun.then_some(port);
        if !tun {
            self.browser_wanted = false;
            self.stop_outputs();
        } else if self.browser.is_some() && self.browser_port != Some(port) {
            // The open window proxies through the old mixed port;
            // reopen it on the new port once the new fix lands.
            self.close_browser();
        }
    }
    // Covers reconnects on the same host/port as well as overlapping lookups.
    pub fn begin_lookup(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        if self.missing {
            self.tries = 0;
        }
        self.missing = false;
        self.generation
    }
    pub fn finish_lookup(&mut self, generation: u64, exit: &Value) -> bool {
        if generation != self.generation || !self.connected {
            return false;
        }
        if self.tunnel_port.is_none() {
            return true;
        }
        self.tries = self.tries.saturating_add(1);
        let point = Point::parse(exit);
        self.missing = point.is_none() && (!exit.is_null() || self.tries >= 5);
        if point != self.point {
            self.point = point;
            if let Some(browser) = &self.browser {
                match point {
                    Some(p) => browser.set_point(p),
                    None => browser.clear_point(),
                }
            }
        }
        if point.is_none() {
            // No coordinates for this tunnel: stop serving readers
            // rather than holding them on a dead feed. The browser
            // stays open with a cleared override and follows a
            // later successful retry.
            self.feed = None;
            #[cfg(target_os = "linux")]
            {
                self.geoclue = None;
            }
        }
        self.start_feed();
        if point.is_some()
            && self.browser_wanted
            && self.browser.is_none()
            && self.target().is_some()
        {
            self.alternatives = browser::installed();
            self.try_next("unavailable");
            if self.browser.is_none() {
                self.browser_wanted = false;
            }
        }
        true
    }
    fn target(&self) -> Option<(Point, u16)> {
        self.enabled.then_some((self.point?, self.tunnel_port?))
    }
    fn start_feed(&mut self) {
        if self.target().is_some() && self.feed.is_none() {
            self.feed = Feed::bind().ok();
        }
        #[cfg(target_os = "linux")]
        if self.target().is_some() && self.geoclue.is_none() {
            self.geoclue = geoclue::Source::configured().transpose();
        }
    }
    pub fn needs_tick(&self) -> bool {
        self.target().is_some()
    }
    pub fn tick(&mut self) {
        let Some((point, _)) = self.target() else {
            return;
        };
        if let Some(feed) = &mut self.feed {
            if feed.publish(point).is_err() {
                self.feed = None;
            }
        } else {
            self.retry_ticks += 1;
            if self.retry_ticks >= 10 {
                self.retry_ticks = 0;
                self.start_feed();
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(Ok(source)) = &mut self.geoclue {
            if let Err(e) = source.publish(point) {
                self.geoclue = Some(Err(e));
            }
        }
        if let Some(browser) = &mut self.browser {
            let health = browser.poll();
            // The very first success ends fallback, even if a tab has
            // already closed or another has been opened between ticks.
            if browser.confirmed() {
                self.alternatives.clear();
            }
            match health {
                Health::Starting => self.browser_state = "starting",
                Health::Ready => self.browser_state = "ready",
                Health::Closed => {
                    self.browser_wanted = false;
                    self.close_browser();
                }
                Health::Failed(reason) => {
                    self.browser = None;
                    self.browser_port = None;
                    self.try_next(reason);
                    if self.browser.is_none() {
                        self.browser_wanted = false;
                    }
                }
            }
        }
    }
    fn close_browser(&mut self) {
        self.alternatives.clear();
        self.browser = None;
        self.browser_port = None;
        self.browser_name = "";
        self.browser_state = "idle";
    }
    fn try_next(&mut self, reason: &'static str) {
        let Some((point, port)) = self.target() else {
            self.close_browser();
            return;
        };
        self.browser_state = reason;
        while let Some(path) = self.alternatives.pop_front() {
            self.browser_name = browser::label(&path);
            match Browser::open(&path, point, port, &self.browser_lang) {
                Ok(browser) => {
                    self.browser = Some(browser);
                    self.browser_port = Some(port);
                    self.browser_state = "starting";
                    break;
                }
                Err(_) => self.browser_state = "launch",
            }
        }
    }
    pub fn browser(&mut self, open: bool, lang: &str) {
        if !open {
            self.browser_wanted = false;
            self.close_browser();
        } else if self.target().is_some() && self.browser.is_none() {
            self.browser_wanted = true;
            self.browser_name = "";
            self.browser_lang = lang.chars().take(8).collect();
            self.alternatives = browser::installed();
            self.try_next("unavailable");
        }
    }
    pub fn status(&self) -> Value {
        let state = if !self.enabled {
            "off"
        } else if !self.connected {
            "disconnected"
        } else if self.tunnel_port.is_none() {
            "proxy"
        } else if self.missing {
            "missing"
        } else if self.point.is_none() {
            "waiting"
        } else {
            "located"
        };
        let mut status = json!({"state":state});
        if let Some((p, _)) = self.target() {
            status["latitude"] = json!(p.latitude);
            status["longitude"] = json!(p.longitude);
            status["browser"] = json!(self.browser_state);
            if !self.browser_name.is_empty() {
                status["browserName"] = json!(self.browser_name);
            }
            #[cfg(target_os = "linux")]
            if let Some(source) = &self.geoclue {
                status["geoClue"] = json!(match source {
                    Ok(s) if s.reading() => "streaming",
                    Ok(_) => "listening",
                    Err(_) => "failed",
                });
            }
            if let Some(feed) = &self.feed {
                status["port"] = json!(feed.port);
                status["clients"] = json!(feed.clients());
            }
        }
        status
    }
}
#[cfg(test)]
mod tests;
