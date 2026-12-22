//! Live and archived page viewer from `CrawlWatch`.
//! Supports both local frame selection and loopback Chrome DevTools Protocol (CDP) inspection.
use crate::core::http_service::HttpService;
use crate::spider::cdp::{Cdp, fetch_devtools_targets, is_loopback_ws_url};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use image::{ImageFormat, ImageReader, Limits, RgbImage};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Cursor,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

pub const DWELL_MS: i64 = 2500;
pub const EVERY_MS: i64 = 600;
pub const PORT_ARG: &str = "--remote-debugging-port=0";
pub const WINDOW_ARG: &str = "--window-size=1366,768";
pub const SCALE_ARG: &str = "--force-device-scale-factor=2";
const UNWATCHED_EVERY: u8 = 5;

#[derive(Clone, Debug)]
pub struct Page {
    pub id: String,
    pub url: String,
    pub title: String,
}

pub struct Frame {
    pub image: RgbImage,
    pub url: String,
    pub title: String,
    pub pages: usize,
    pub css_width: u32,
    pub jpeg: Arc<[u8]>,
}

pub fn site_of(url: &str) -> Option<String> {
    let (scheme, _) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    url.parse::<HttpService>().ok().map(|svc| svc.url())
}

/// Builds a JavaScript snippet that seeds missing `localStorage` and `sessionStorage`
/// entries in a page and reloads once if any key was added.
pub fn seed_script(items: &BTreeMap<String, String>) -> String {
    let mut local = serde_json::Map::new();
    let mut session = serde_json::Map::new();
    for (k, v) in items {
        if let Some(name) = k.strip_prefix("session:") {
            session.insert(name.to_owned(), Value::String(v.clone()));
        } else {
            let name = k.split_once(':').map_or(k.as_str(), |(_, n)| n);
            local.insert(name.to_owned(), Value::String(v.clone()));
        }
    }
    let l_json = Value::Object(local).to_string();
    let s_json = Value::Object(session).to_string();
    format!(
        "(function(l,s){{var n=0;try{{for(var k in l){{if(localStorage.getItem(k)===null){{localStorage.setItem(k,l[k]);n++;}}}}for(var j in s){{if(sessionStorage.getItem(j)===null){{sessionStorage.setItem(j,s[j]);n++;}}}}}}catch(e){{}}if(n>0)location.reload();return n;}})({l_json},{s_json})"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugPage {
    pub id: String,
    pub url: String,
    pub title: String,
    pub socket: String,
}

#[derive(Clone, Debug)]
pub struct CapturedScreenshot {
    pub png: Vec<u8>,
    pub url: String,
    pub title: String,
    pub pages: usize,
    pub css_width: u32,
}

/// Reads the loopback DevTools port written by Chromium to `<profile_dir>/DevToolsActivePort`.
pub fn port_of_profile(profile_dir: &Path) -> Option<u16> {
    let raw = std::fs::read_to_string(profile_dir.join("DevToolsActivePort")).ok()?;
    let port: u16 = raw.lines().next()?.trim().parse().ok()?;
    (port > 0).then_some(port)
}

/// Parses `--remote-debugging-port=0` and `--user-data-dir=<dir>` from a browser command line.
/// Helper subprocesses (`--type=`) are ignored.
pub fn port_of(command_line: &str) -> Option<u16> {
    if !command_line.contains(PORT_ARG) || command_line.contains("--type=") {
        return None;
    }
    let (_, after) = command_line.split_once("--user-data-dir=")?;
    let dir = if let Some(quoted) = after.strip_prefix('"') {
        quoted.split('"').next()?
    } else {
        after.split_whitespace().next()?
    };
    if dir.trim().is_empty() {
        return None;
    }
    port_of_profile(&PathBuf::from(dir))
}

/// Parses `/json/list` targets that expose a loopback `webSocketDebuggerUrl`.
pub fn debug_pages_in(json: &str) -> Vec<DebugPage> {
    extract_pages(json, true)
        .into_iter()
        .filter_map(|(id, url, title, socket)| {
            socket.map(|socket| DebugPage {
                id,
                url,
                title,
                socket,
            })
        })
        .collect()
}

/// Read saved page descriptors. Do not retain browser debugging endpoints.
pub fn pages_in(json: &str) -> Vec<Page> {
    extract_pages(json, false)
        .into_iter()
        .map(|(id, url, title, _)| Page { id, url, title })
        .collect()
}

fn extract_pages(
    json: &str,
    require_socket: bool,
) -> Vec<(String, String, String, Option<String>)> {
    let Ok(Value::Array(rows)) = serde_json::from_str(json) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    rows.iter()
        .filter_map(|row| {
            if row.get("type")?.as_str()? != "page" {
                return None;
            }
            let url = row.get("url")?.as_str()?;
            site_of(url)?;
            let id = row.get("id")?.as_str()?;
            if id.is_empty() || !seen.insert(id) {
                return None;
            }
            let socket = row
                .get("webSocketDebuggerUrl")
                .and_then(Value::as_str)
                .filter(|s| is_loopback_ws_url(s))
                .map(str::to_owned);
            if require_socket && socket.is_none() {
                return None;
            }
            Some((
                id.to_owned(),
                url.to_owned(),
                row.get("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                socket,
            ))
        })
        .collect()
}

pub fn choose<'a>(
    shown: Option<&str>,
    since: i64,
    now: i64,
    pages: &'a [Page],
    moved_at: &HashMap<String, i64>,
) -> Option<&'a Page> {
    if now.saturating_sub(since) < DWELL_MS {
        if let Some(page) = pages.iter().find(|p| Some(p.id.as_str()) == shown) {
            return Some(page);
        }
    }
    let mut newest = None;
    let mut at = i64::MIN;
    for page in pages {
        let moved = moved_at.get(&page.id).copied().unwrap_or_default();
        if newest.is_none() || moved > at || (moved == at && Some(page.id.as_str()) == shown) {
            newest = Some(page);
            at = moved;
        }
    }
    newest
}

#[derive(Default)]
pub struct CrawlWatch {
    last_url: HashMap<String, String>,
    moved_at: HashMap<String, i64>,
    shown: Option<String>,
    shown_since: i64,
    tick: u8,
    stopped: bool,
}

impl CrawlWatch {
    /// Called at the viewer's 600 ms cadence. Hidden windows only update every fifth tick.
    pub fn due(&mut self, running: bool, watched: bool) -> bool {
        if self.stopped {
            return false;
        }
        let due = watched || self.tick == 0;
        self.tick = (self.tick + 1) % UNWATCHED_EVERY;
        if !running {
            self.clear();
        }
        running && due
    }

    pub fn select<'a>(&mut self, pages: &'a [Page], now: i64) -> Option<&'a Page> {
        if self.stopped {
            return None;
        }
        let present: HashSet<_> = pages.iter().map(|p| p.id.as_str()).collect();
        self.moved_at.retain(|id, _| present.contains(id.as_str()));
        self.last_url.retain(|id, _| present.contains(id.as_str()));
        for page in pages {
            if self.last_url.get(&page.id) != Some(&page.url) {
                self.last_url.insert(page.id.clone(), page.url.clone());
                self.moved_at.insert(page.id.clone(), now);
            }
        }
        let page = choose(
            self.shown.as_deref(),
            self.shown_since,
            now,
            pages,
            &self.moved_at,
        );
        if self.shown.as_deref() != page.map(|p| p.id.as_str()) {
            self.shown = page.map(|p| p.id.clone());
            self.shown_since = now;
        }
        page
    }

    pub fn frame(
        &mut self,
        pages: &[Page],
        now: i64,
        mut saved: impl FnMut(&str) -> Option<(Arc<[u8]>, Option<u32>)>,
    ) -> Option<Frame> {
        let page = self.select(pages, now)?;
        let (jpeg, width) = saved(&page.id)?;
        if jpeg.len() > 64 << 20 {
            return None;
        }
        let mut reader = ImageReader::with_format(Cursor::new(jpeg.as_ref()), ImageFormat::Jpeg);
        let mut limits = Limits::default();
        limits.max_image_width = Some(8192);
        limits.max_image_height = Some(8192);
        limits.max_alloc = Some(128 << 20);
        reader.limits(limits);
        let image = reader.decode().ok()?.into_rgb8();
        let css_width = width.filter(|w| *w > 0).unwrap_or(image.width());
        Some(Frame {
            image,
            url: page.url.clone(),
            title: page.title.clone(),
            pages: pages.len(),
            css_width,
            jpeg,
        })
    }

    pub fn clear(&mut self) {
        self.last_url.clear();
        self.moved_at.clear();
        self.shown = None;
        self.shown_since = 0;
    }
    pub fn stop(&mut self) {
        self.stopped = true;
        self.clear();
    }
}

/// Persistent loopback DevTools watcher holding live [`Cdp`] connections to browser pages.
#[derive(Default)]
pub struct LiveBrowserWatch {
    selector: CrawlWatch,
    last_preview: Option<std::time::Instant>,
    open: HashMap<String, Arc<Cdp>>,
    css_widths: HashMap<String, u32>,
    seeded: HashSet<String>,
    seed_items: BTreeMap<String, BTreeMap<String, String>>,
}

impl LiveBrowserWatch {
    pub fn seed_storage(&mut self, site: &str, items: BTreeMap<String, String>) {
        if let Some(origin) = site_of(site) {
            if items.is_empty() {
                self.seed_items.remove(&origin);
            } else {
                self.seed_items.insert(origin, items);
            }
        }
    }

    /// Queries each local DevTools debugging port, selects a live page via `CrawlWatch`,
    /// and captures a PNG screenshot directly from Chromium via CDP.
    pub fn look_ports(&mut self, ports: &[u16], now: i64) -> Option<CapturedScreenshot> {
        self.look_matching(ports, now, None)
    }

    pub fn look_ports_for_site(
        &mut self,
        ports: &[u16],
        now: i64,
        site: &str,
    ) -> Option<CapturedScreenshot> {
        let origin = site_of(site)?;
        self.look_matching(ports, now, Some(&origin))
    }

    fn look_matching(
        &mut self,
        ports: &[u16],
        now: i64,
        origin: Option<&str>,
    ) -> Option<CapturedScreenshot> {
        if self.last_preview.is_some_and(|at| {
            at.elapsed() < Duration::from_millis(crate::dashboard::crawl_graph::HOLD_MS)
        }) {
            return None;
        }
        let timeout = Duration::from_secs(3);
        let mut debug_pages = Vec::new();
        for &port in ports {
            if let Ok(body) = fetch_devtools_targets(port, timeout) {
                debug_pages.extend(debug_pages_in(&body).into_iter().filter(|page| {
                    page_port(page) == Some(port)
                        && origin.is_none_or(|expected| matches_origin(&page.url, expected))
                }));
            }
        }
        let live_sockets: HashSet<&str> = debug_pages.iter().map(|p| p.socket.as_str()).collect();
        self.open.retain(|sock, cdp| {
            let keep = live_sockets.contains(sock.as_str()) && !cdp.is_closed();
            if !keep {
                cdp.close();
            }
            keep
        });
        self.css_widths
            .retain(|sock, _| live_sockets.contains(sock.as_str()));

        let summary_pages: Vec<Page> = debug_pages
            .iter()
            .map(|p| Page {
                id: p.socket.clone(),
                url: p.url.clone(),
                title: p.title.clone(),
            })
            .collect();
        let chosen = self.selector.select(&summary_pages, now)?.clone();
        let pick = debug_pages.iter().find(|p| p.socket == chosen.id)?;
        let pages_len = debug_pages.len();

        let cdp = match self.ensure_cdp(&pick.socket) {
            Ok(c) => c,
            Err(_) => return None,
        };
        self.maybe_seed_page(pick, &cdp);
        let shot = self.capture_verified(&cdp, pick, pages_len)?;
        self.last_preview = Some(std::time::Instant::now());
        Some(shot)
    }

    /// Navigates the first available DevTools page target on `port` to `url` and captures a PNG screenshot.
    pub fn navigate_and_capture(
        &mut self,
        port: u16,
        url: &str,
        settle_wait: Duration,
    ) -> Option<CapturedScreenshot> {
        let expected = site_of(url)?;
        let targets_json = fetch_devtools_targets(port, Duration::from_secs(3)).ok()?;
        let pick = first_page_target(&targets_json)?;
        if page_port(&pick) != Some(port) {
            return None;
        }
        let cdp = self.ensure_cdp(&pick.socket).ok()?;
        let _ = cdp.send_with_timeout("Page.enable", json!({}), Duration::from_secs(2));
        let nav = cdp.send_with_timeout(
            "Page.navigate",
            json!({ "url": url }),
            Duration::from_secs(5),
        );
        if nav.as_ref().map_or(true, |v| {
            v.get("errorText").is_some() || v.get("isDownload") == Some(&Value::Bool(true))
        }) {
            self.drop_socket(&pick.socket);
            return None;
        }
        if !settle_wait.is_zero() {
            std::thread::sleep(settle_wait);
        }
        // Do not label another origin's pixels with the pre-redirect URL.
        let page = current_page(&pick)?;
        if !matches_origin(&page.url, &expected) {
            return None;
        }
        self.maybe_seed_page(&page, &cdp);
        self.capture_verified(&cdp, &page, 1)
    }

    fn capture_verified(
        &mut self,
        cdp: &Arc<Cdp>,
        page: &DebugPage,
        pages: usize,
    ) -> Option<CapturedScreenshot> {
        let shot = self.capture_target(cdp, &page.socket, &page.url, &page.title, pages)?;
        // A navigation can race the screenshot even on an already selected tab.
        (current_page(page)?.url == page.url).then_some(shot)
    }

    pub fn close_all(&mut self) {
        for cdp in self.open.values() {
            cdp.close();
        }
        self.open.clear();
        self.css_widths.clear();
        self.seeded.clear();
        self.selector.clear();
        self.last_preview = None;
    }

    fn ensure_cdp(&mut self, socket: &str) -> Result<Arc<Cdp>, String> {
        if let Some(existing) = self.open.get(socket)
            && !existing.is_closed()
        {
            return Ok(Arc::clone(existing));
        }
        let cdp = Cdp::connect(socket, Duration::from_secs(5))?;
        self.open.insert(socket.to_owned(), Arc::clone(&cdp));
        Ok(cdp)
    }

    fn drop_socket(&mut self, socket: &str) {
        if let Some(old) = self.open.remove(socket) {
            old.close();
        }
        self.css_widths.remove(socket);
    }

    fn maybe_seed_page(&mut self, page: &DebugPage, cdp: &Arc<Cdp>) {
        self.maybe_seed_url(&page.id, &page.url, cdp);
    }

    fn maybe_seed_url(&mut self, page_id: &str, url: &str, cdp: &Arc<Cdp>) {
        let Some(site) = site_of(url) else {
            return;
        };
        let Some(items) = self.seed_items.get(&site) else {
            return;
        };
        let key = format!("{page_id}\n{site}");
        if !self.seeded.insert(key.clone()) {
            return;
        }
        let origin = url::Url::parse(url)
            .ok()
            .map(|url| url.origin().ascii_serialization());
        let Some(origin) = origin else { return };
        let script = format!(
            "location.origin === {} && {}",
            json!(origin),
            seed_script(items)
        );
        if cdp
            .send_with_timeout(
                "Runtime.evaluate",
                json!({ "expression": script }),
                Duration::from_secs(2),
            )
            .is_err()
        {
            self.seeded.remove(&key);
        }
    }

    fn capture_target(
        &mut self,
        cdp: &Arc<Cdp>,
        socket: &str,
        url: &str,
        title: &str,
        pages: usize,
    ) -> Option<CapturedScreenshot> {
        let resp = match cdp.send_with_timeout(
            "Page.captureScreenshot",
            json!({ "format": "png" }),
            Duration::from_secs(3),
        ) {
            Ok(v) => v,
            Err(_) => {
                self.drop_socket(socket);
                return None;
            }
        };
        let data = resp.get("data").and_then(Value::as_str)?;
        let png = BASE64.decode(data).ok()?;
        let css_width = if let Some(&cached) = self.css_widths.get(socket) {
            cached
        } else {
            let detected = cdp
                .send_with_timeout("Page.getLayoutMetrics", json!({}), Duration::from_secs(1))
                .ok()
                .and_then(|v| {
                    v.pointer("/cssLayoutViewport/clientWidth")
                        .and_then(Value::as_u64)
                })
                .and_then(|w| u32::try_from(w).ok())
                .filter(|&w| w > 0)
                .unwrap_or(1366);
            self.css_widths.insert(socket.to_owned(), detected);
            detected
        };
        Some(CapturedScreenshot {
            png,
            url: url.to_owned(),
            title: title.to_owned(),
            pages: pages.max(1),
            css_width,
        })
    }
}

impl Drop for LiveBrowserWatch {
    fn drop(&mut self) {
        self.close_all();
    }
}

fn matches_origin(url: &str, expected: &str) -> bool {
    site_of(url).is_some_and(|origin| origin.eq_ignore_ascii_case(expected))
}

fn page_port(page: &DebugPage) -> Option<u16> {
    let socket = url::Url::parse(&page.socket).ok()?;
    if !socket.username().is_empty()
        || socket.password().is_some()
        || socket.path().strip_prefix("/devtools/page/") != Some(page.id.as_str())
    {
        return None;
    }
    socket.port()
}

fn current_page(previous: &DebugPage) -> Option<DebugPage> {
    let list = fetch_devtools_targets(page_port(previous)?, Duration::from_secs(3)).ok()?;
    debug_pages_in(&list)
        .into_iter()
        .find(|p| p.id == previous.id && p.socket == previous.socket)
}

fn first_page_target(json: &str) -> Option<DebugPage> {
    let Ok(Value::Array(rows)) = serde_json::from_str(json) else {
        return None;
    };
    rows.iter().find_map(|row| {
        if row.get("type")?.as_str()? != "page" {
            return None;
        }
        let id = row.get("id")?.as_str()?;
        let socket = row
            .get("webSocketDebuggerUrl")
            .and_then(Value::as_str)
            .filter(|s| is_loopback_ws_url(s))?;
        Some(DebugPage {
            id: id.to_owned(),
            url: row
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            title: row
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            socket: socket.to_owned(),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crawl_watch_filters_pages_handles_dwell_ties_and_rejects_invalid_jpegs() {
        let json = r#"[
            {"type":"page","id":"p1","url":"https://app.test/a","title":"A"},
            {"type":"page","id":"p1","url":"https://app.test/dup","title":"Dup"},
            {"type":"worker","id":"w1","url":"https://app.test/w"},
            {"type":"page","id":"p2","url":"chrome://settings","title":"Ignore"},
            {"type":"page","id":"p3","url":"http://app.test/b","title":"B"}
        ]"#;
        let pages = pages_in(json);
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0].id, "p1");
        assert_eq!(pages[1].id, "p3");

        let mut watch = CrawlWatch::default();
        let chosen = watch.select(&pages, 1000).unwrap();
        assert_eq!(chosen.id, "p1");

        // Invalid JPEG returns None cleanly without panicking
        let frame = watch.frame(&pages, 1500, |_| {
            Some((Arc::from(&b"not-a-jpeg"[..]), Some(0)))
        });
        assert!(frame.is_none());
    }

    #[test]
    fn seed_script_quotes_local_and_session_storage_and_site_of_normalizes_ports() {
        let mut items = BTreeMap::new();
        items.insert("local:token".to_string(), "a\"b".to_string());
        items.insert("session:bid".to_string(), "7".to_string());
        let js = seed_script(&items);
        assert!(js.contains(r#"{"token":"a\"b"}"#), "{js}");
        assert!(js.contains(r#"{"bid":"7"}"#), "{js}");
        assert!(js.contains("getItem(k)===null") && js.contains("location.reload()"));
        assert_eq!(
            site_of("http://127.0.0.1:8396/a?b").as_deref(),
            Some("http://127.0.0.1:8396")
        );
        assert_eq!(
            site_of("https://app.example/x").as_deref(),
            Some("https://app.example")
        );
    }

    #[test]
    fn live_browser_watch_captures_png_and_reads_profile_port() {
        use sha1::{Digest, Sha1};
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("DevToolsActivePort"),
            format!("{port}\n/devtools/browser/test\n"),
        )
        .unwrap();
        assert_eq!(port_of_profile(dir.path()), Some(port));
        let cmd = format!(
            "chrome --headless=new {PORT_ARG} --user-data-dir={}",
            dir.path().display()
        );
        assert_eq!(port_of(&cmd), Some(port));
        assert_eq!(port_of(&format!("chrome --type=renderer {cmd}")), None);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req = String::new();
                    if reader.read_line(&mut req).is_err() {
                        return;
                    }
                    let mut ws_key = String::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("sec-websocket-key")
                        {
                            ws_key = v.trim().to_owned();
                        }
                    }
                    if req.starts_with("GET /json/list") {
                        let body = format!(
                            r#"[{{"id":"p1","type":"page","url":"http://shop.test/home","title":"Home","webSocketDebuggerUrl":"ws://127.0.0.1:{port}/devtools/page/p1"}}]"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        return;
                    }
                    let mut h = Sha1::new();
                    h.update(ws_key.as_bytes());
                    h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                    let accept = BASE64.encode(h.finalize());
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                        )
                        .as_bytes(),
                    );
                    loop {
                        let mut head = [0u8; 2];
                        if reader.read_exact(&mut head).is_err() {
                            break;
                        }
                        let op = head[0] & 0x0f;
                        if op == 8 {
                            break;
                        }
                        let masked = head[1] & 0x80 != 0;
                        let mut len = usize::from(head[1] & 0x7f);
                        if len == 126 {
                            let mut ext = [0u8; 2];
                            let _ = reader.read_exact(&mut ext);
                            len = usize::from(u16::from_be_bytes(ext));
                        }
                        let mut mask = [0u8; 4];
                        if masked {
                            let _ = reader.read_exact(&mut mask);
                        }
                        let mut payload = vec![0u8; len];
                        if reader.read_exact(&mut payload).is_err() {
                            break;
                        }
                        if masked {
                            for (i, b) in payload.iter_mut().enumerate() {
                                *b ^= mask[i % 4];
                            }
                        }
                        let cmd: Value = serde_json::from_slice(&payload).unwrap();
                        let id = cmd["id"].as_u64().unwrap();
                        let method = cmd["method"].as_str().unwrap();
                        let result = match method {
                            "Page.captureScreenshot" => json!({
                                "data": BASE64.encode(include_bytes!("../../assets/kibo_16.png"))
                            }),
                            "Page.getLayoutMetrics" => json!({
                                "cssLayoutViewport": { "clientWidth": 1366 }
                            }),
                            _ => json!({}),
                        };
                        let reply = json!({ "id": id, "result": result }).to_string();
                        let bytes = reply.as_bytes();
                        let mut frame = vec![0x81u8];
                        if bytes.len() < 126 {
                            frame.push(bytes.len() as u8);
                        } else {
                            frame.push(126);
                            frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                        }
                        frame.extend_from_slice(bytes);
                        if stream.write_all(&frame).is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let mut watch = LiveBrowserWatch::default();
        assert!(
            watch
                .look_ports_for_site(&[port], 1000, "http://other.test")
                .is_none()
        );
        assert!(
            watch
                .look_ports_for_site(&[port], 1000, "https://shop.test")
                .is_none()
        );
        assert!(
            watch
                .look_ports_for_site(&[port], 1000, "http://shop.test:8080")
                .is_none()
        );
        let shot = watch
            .look_ports_for_site(&[port], 1000, "http://shop.test:80/")
            .unwrap();
        assert!(watch.look_ports(&[port], 1001).is_none());
        assert_eq!(shot.url, "http://shop.test/home");
        assert_eq!(shot.title, "Home");
        assert_eq!(shot.css_width, 1366);
        assert_eq!(shot.png, include_bytes!("../../assets/kibo_16.png"));
        watch.close_all();
        stop.store(true, Ordering::Release);
        drop(srv.join());
    }
}
