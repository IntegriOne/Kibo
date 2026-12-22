//! Ordered, opt-in file logging from core.TrafficLog.
use super::{
    http_message::HttpMessage,
    http_service::HttpService,
    log_entry::{LogEntry, lock},
    message_store::{Entry, Listener},
    project_options::AUDIT_TOOL,
    settings::Settings,
};
use chrono::{DateTime, Local};
use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::{self, Write},
    path::PathBuf,
    sync::{
        Arc, Mutex, Weak,
        mpsc::{self, SyncSender},
    },
    thread::JoinHandle,
    time::SystemTime,
};

pub const TOOLS: [&str; 6] = [
    "all-tools",
    "proxy",
    "scanner",
    "intruder",
    "repeater",
    "sequencer",
];
const RULE: &str = "======================================================\r\n";

pub fn key(tool: &str, response: bool) -> String {
    let side = if response { "responses" } else { "requests" };
    format!("logging.{tool}.{side}")
}
pub fn file_key(tool: &str, response: bool) -> String {
    format!("{}.file", key(tool, response))
}
pub fn tool_of(tool: &str) -> &str {
    match tool {
        AUDIT_TOOL => "scanner",
        other => other,
    }
}

pub fn block(
    service: Option<&HttpService>,
    time: SystemTime,
    ip: &str,
    message: &HttpMessage,
) -> Vec<u8> {
    let when = DateTime::<Local>::from(time);
    let mut head = format!(
        "{RULE}{}  {}",
        when.format("%-I:%M:%S %p"),
        service.map(HttpService::url).unwrap_or_default()
    );
    if !ip.is_empty() {
        head.push_str("  [");
        head.push_str(ip);
        head.push(']');
    }
    head.push_str("\r\n");
    head.push_str(RULE);
    let mut data = head.into_bytes();
    data.extend_from_slice(message.raw());
    data.extend_from_slice(b"\r\n");
    data.extend_from_slice(RULE.as_bytes());
    data.extend_from_slice(b"\r\n\r\n");
    data
}

enum WriteTask {
    Append(PathBuf, Arc<[u8]>),
    Flush(mpsc::Sender<io::Result<()>>),
    Stop,
}

fn append(path: PathBuf, data: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(data)
}

struct Seen {
    entry: Weak<Mutex<LogEntry>>,
    request: bool,
    response: bool,
}

pub struct TrafficLog {
    settings: Arc<Settings>,
    seen: Mutex<HashMap<usize, Seen>>,
    queue: SyncSender<WriteTask>,
    writer: Option<JoinHandle<()>>,
    report: Arc<dyn Fn(&str) + Send + Sync>,
}

impl TrafficLog {
    pub fn new(
        settings: Arc<Settings>,
        report: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> io::Result<Self> {
        let (queue, rx) = mpsc::sync_channel(64);
        let on_error = Arc::clone(&report);
        let writer = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Service,
            "traffic-log",
            move || {
                let mut last = String::new();
                let mut status = Ok(());
                while let Ok(task) = rx.recv() {
                    match task {
                        WriteTask::Append(path, data) => {
                            if let Err(e) = append(path.clone(), &data) {
                                let message = format!(
                                    "could not write the traffic log {}: {e}",
                                    path.display()
                                );
                                if message != last {
                                    on_error(&message);
                                    last = message;
                                }
                                status = Err(e);
                            }
                        }
                        WriteTask::Flush(reply) => {
                            let _ = reply.send(std::mem::replace(&mut status, Ok(())));
                        }
                        WriteTask::Stop => break,
                    }
                }
            })?;
        Ok(Self {
            settings,
            seen: Mutex::new(HashMap::new()),
            queue,
            writer: Some(writer),
            report,
        })
    }
    fn enabled(&self, tool: &str, response: bool) -> bool {
        self.settings.get(&key(tool, response), "false") == "true"
    }
    fn any_on(&self) -> bool {
        TOOLS
            .iter()
            .any(|tool| self.enabled(tool, false) || self.enabled(tool, true))
    }
    fn send(&self, task: WriteTask) -> io::Result<()> {
        self.queue
            .send(task)
            .map_err(|_| io::Error::other("traffic log writer stopped"))
    }
    fn write(
        &self,
        tool: &str,
        response: bool,
        service: Option<&HttpService>,
        when: SystemTime,
        ip: &str,
        message: &HttpMessage,
    ) -> io::Result<()> {
        let mut data: Option<Arc<[u8]>> = None;
        for name in ["all-tools", tool] {
            if !self.enabled(name, response) {
                continue;
            }
            let path = self.settings.get(&file_key(name, response), "");
            if path.trim().is_empty() {
                continue;
            }
            let bytes = data.get_or_insert_with(|| block(service, when, ip, message).into());
            self.send(WriteTask::Append(path.into(), Arc::clone(bytes)))?;
        }
        Ok(())
    }
    pub fn record(
        &self,
        tool: &str,
        service: Option<&HttpService>,
        request: Option<&HttpMessage>,
        response: Option<&HttpMessage>,
    ) -> io::Result<()> {
        if !self.any_on() {
            return Ok(());
        }
        let now = SystemTime::now();
        if let Some(req) = request {
            self.write(tool, false, service, now, "", req)?;
        }
        if let Some(resp) = response {
            self.write(tool, true, service, now, "", resp)?;
        }
        Ok(())
    }

    fn log(&self, entry: &Entry) -> io::Result<()> {
        if !self.any_on() {
            return Ok(());
        }
        let item = lock(entry)?;
        let id = Arc::as_ptr(entry) as usize;
        let mut seen = lock(&self.seen)?;
        // Weak references prevent pointer reuse without retaining message data.
        if seen.len() >= seen.capacity() {
            seen.retain(|_, old| old.entry.strong_count() > 0);
        }
        let flags = seen.entry(id).or_insert_with(|| Seen {
            entry: Arc::downgrade(entry),
            request: false,
            response: false,
        });
        let meta = &item.meta;
        let tool = tool_of(&meta.tool);
        if !flags.request {
            if let Some(message) = item.request()? {
                self.write(
                    tool,
                    false,
                    Some(&meta.service),
                    meta.time,
                    &meta.remote_ip,
                    &message,
                )?;
            }
            flags.request = true;
        }
        if !flags.response && item.has_response() && item.response_len() > 0 {
            if let Some(message) = item.response()? {
                self.write(
                    tool,
                    true,
                    Some(&meta.service),
                    SystemTime::now(),
                    &meta.remote_ip,
                    &message,
                )?;
                flags.response = true;
            }
        }
        Ok(())
    }

    pub fn flush(&self) -> io::Result<()> {
        let (tx, rx) = mpsc::channel();
        self.send(WriteTask::Flush(tx))?;
        rx.recv()
            .map_err(|_| io::Error::other("traffic log writer stopped"))?
    }
}

impl Listener for TrafficLog {
    fn entry_added(&self, entry: &Entry) {
        if let Err(error) = self.log(entry) {
            (self.report)(&error.to_string());
        }
    }
    fn entry_updated(&self, entry: &Entry) {
        self.entry_added(entry);
    }
}

impl Drop for TrafficLog {
    fn drop(&mut self) {
        let _ = self.send(WriteTask::Stop);
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::message_store::MessageStore;
    use std::fs;
    use std::path::Path;
    use tempfile::tempdir;

    fn read_if_exists(path: &Path) -> String {
        if path.exists() {
            fs::read_to_string(path).unwrap()
        } else {
            String::new()
        }
    }

    #[test]
    fn each_box_logs_its_own_tool_and_kind_and_all_tools_logs_everything() {
        let dir = tempdir().unwrap();
        let proxy_req = dir.path().join("proxy-req.log");
        let all_resp = dir.path().join("all-resp.log");
        let off = dir.path().join("off.log");

        let settings = Arc::new(Settings::default());
        settings.set(&key("proxy", false), "true").unwrap();
        settings
            .set(&file_key("proxy", false), proxy_req.to_str().unwrap())
            .unwrap();
        settings.set(&key("all-tools", true), "true").unwrap();
        settings
            .set(&file_key("all-tools", true), all_resp.to_str().unwrap())
            .unwrap();
        settings
            .set(&file_key("repeater", false), off.to_str().unwrap())
            .unwrap();

        let log = TrafficLog::new(settings, Arc::new(|_| {})).unwrap();
        let svc = HttpService::new("example.test", 443, true);
        let via_proxy = Arc::new(Mutex::new(LogEntry::new(
            "proxy",
            svc.clone(),
            Some(HttpMessage::new(
                b"GET /p HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(),
            )),
        )));
        log.entry_added(&via_proxy);
        lock(&via_proxy)
            .unwrap()
            .set_response(Some(HttpMessage::new(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\npp".to_vec(),
            )));
        log.entry_updated(&via_proxy);
        log.entry_updated(&via_proxy);

        let mut via_repeater = LogEntry::new(
            "repeater",
            svc,
            Some(HttpMessage::new(
                b"GET /r HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(),
            )),
        );
        via_repeater.set_response(Some(HttpMessage::new(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
        )));
        log.entry_added(&Arc::new(Mutex::new(via_repeater)));
        log.flush().unwrap();

        let pr = read_if_exists(&proxy_req);
        let ar = read_if_exists(&all_resp);
        assert!(pr.contains("GET /p HTTP/1.1") && pr.contains("https://example.test"));
        assert!(!pr.contains("GET /r") && !pr.contains("200 OK"));
        assert!(ar.contains("200 OK") && ar.contains("404 Not Found"));
        assert_eq!(ar.find("200 OK"), ar.rfind("200 OK"));
        assert!(!off.exists());
    }

    #[test]
    fn message_store_upsert_merges_by_id_without_duplicating_rows_or_log_writes() {
        let dir = tempdir().unwrap();
        let all_resp = dir.path().join("all-resp.log");
        let settings = Arc::new(Settings::default());
        settings.set(&key("all-tools", true), "true").unwrap();
        settings
            .set(&file_key("all-tools", true), all_resp.to_str().unwrap())
            .unwrap();
        let log = Arc::new(TrafficLog::new(settings, Arc::new(|_| {})).unwrap());

        let mut store = MessageStore::default();
        store.add_listener(Arc::clone(&log) as Arc<dyn Listener>);

        let svc = HttpService::new("logger.invalid", 443, true);
        let initial = LogEntry::new(
            "repeater",
            svc.clone(),
            Some(HttpMessage::new(
                b"GET /tx-l HTTP/1.1\r\nHost: logger.invalid\r\n\r\n".to_vec(),
            )),
        );
        let id = initial.meta.number;
        let (added, _) = store.upsert(initial).unwrap();
        assert!(added);
        assert_eq!(store.len(), 1);

        let mut completion = LogEntry::new("repeater", svc, None);
        completion.meta.number = id;
        completion.meta.duration_millis = 12;
        completion.set_response(Some(HttpMessage::new(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone".to_vec(),
        )));
        let (added_second, entry) = store.upsert(completion).unwrap();
        assert!(!added_second);
        assert_eq!(store.len(), 1);
        assert_eq!(lock(&entry).unwrap().response_info().status, 200);

        log.flush().unwrap();
        let ar = read_if_exists(&all_resp);
        assert_eq!(ar.matches("HTTP/1.1 200 OK").count(), 1);
    }
}
