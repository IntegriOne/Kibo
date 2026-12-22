//! HTTP/2 single-packet batch sender (from `race.SinglePacketH2`).

use crate::core::{PermissiveTlsVerifier, http_client, http_service::HttpService};
use crate::race::{
    batch_sender::BatchSender,
    h2::h2_race::{self, H2RaceError, TcpWire, Wire},
    outcome::Outcome,
    race_request::{HttpMode, RaceRequest},
    round::Round,
};
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio_rustls::rustls::{ClientConfig, ClientConnection, StreamOwned, pki_types::ServerName};

/// How long the server is given to open every stream before the final DATA frames are flushed.
pub const SETTLE_MILLIS: u64 = 100;

/// Backend opener that negotiates an HTTP/2 `Wire` (e.g. TLS+ALPN `h2` or cleartext `h2c`).
pub trait H2WireOpener: Send + Sync {
    fn open(
        &self,
        service: &HttpService,
        connect_timeout_ms: u64,
        read_timeout_ms: u64,
        require_alpn_h2: bool,
    ) -> Result<Box<dyn Wire>, String>;
}

/// Live `H2WireOpener` supporting both cleartext (`h2c` via `TcpWire`) and TLS+ALPN `h2`.
#[derive(Debug, Default)]
pub struct LiveH2WireOpener;

struct RustlsH2Wire {
    tls: StreamOwned<ClientConnection, TcpStream>,
    remote: String,
}

impl Wire for RustlsH2Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tls.read(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.tls.write_all(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tls.flush()
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.tls.sock.set_read_timeout(timeout)
    }

    fn remote_ip(&self) -> String {
        self.remote.clone()
    }

    fn close(&mut self) {
        self.tls.conn.send_close_notify();
        // ignore: best-effort TLS close_notify / socket shutdown
        let _ = self.tls.flush();
        let _ = self.tls.sock.shutdown(std::net::Shutdown::Both);
    }
}

impl H2WireOpener for LiveH2WireOpener {
    fn open(
        &self,
        service: &HttpService,
        connect_timeout_ms: u64,
        read_timeout_ms: u64,
        require_alpn_h2: bool,
    ) -> Result<Box<dyn Wire>, String> {
        let clean_host = service
            .host()
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let addr_str = if clean_host.contains(':') {
            format!("[{clean_host}]:{}", service.port())
        } else {
            format!("{clean_host}:{}", service.port())
        };
        let addr = addr_str
            .to_socket_addrs()
            .map_err(|e| format!("resolve {addr_str}: {e}"))?
            .next()
            .ok_or_else(|| format!("no address for {addr_str}"))?;
        let stream = if connect_timeout_ms > 0 {
            TcpStream::connect_timeout(&addr, Duration::from_millis(connect_timeout_ms))
        } else {
            TcpStream::connect(addr)
        }
        .map_err(|e| format!("connect {addr_str}: {e}"))?;
        // ignore: TCP_NODELAY optimization is best-effort
        let _ = stream.set_nodelay(true);
        if read_timeout_ms > 0 {
            // ignore: initial read timeout is reset before reading responses
            let _ = stream.set_read_timeout(Some(Duration::from_millis(read_timeout_ms)));
        }

        if !service.is_secure() {
            return Ok(Box::new(TcpWire::new(stream)));
        }

        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol config failed: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PermissiveTlsVerifier))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let server_name = if let Ok(ip) = clean_host.parse::<IpAddr>() {
            ServerName::from(ip)
        } else {
            ServerName::try_from(clean_host.to_string())
                .map_err(|e| format!("invalid TLS server name: {e}"))?
        };
        let mut conn = ClientConnection::new(Arc::new(cfg), server_name)
            .map_err(|e| format!("TLS init failed: {e}"))?;
        let mut tls = StreamOwned::new(conn, stream);
        while tls.conn.is_handshaking() {
            tls.conn
                .complete_io(&mut tls.sock)
                .map_err(|e| format!("TLS handshake failed: {e}"))?;
        }
        if require_alpn_h2 && tls.conn.alpn_protocol() != Some(b"h2") {
            return Err("the server did not negotiate HTTP/2 via ALPN".to_string());
        }
        let remote = tls
            .sock
            .peer_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        conn = tls.conn;
        let sock = tls.sock;
        Ok(Box::new(RustlsH2Wire {
            tls: StreamOwned::new(conn, sock),
            remote,
        }))
    }
}

/// Sends a group of HTTP/2 requests on one connection, holding back the final DATA frame
/// of each stream and releasing all final frames together in one write.
pub struct SinglePacketH2 {
    opener: Arc<dyn H2WireOpener>,
    cancelled: Arc<AtomicBool>,
    allow_upstream_override: bool,
    unpack_responses: bool,
    max_unpack_bytes: usize,
    refusal: Mutex<String>,
}

impl SinglePacketH2 {
    pub fn new(opener: Arc<dyn H2WireOpener>) -> Self {
        Self {
            opener,
            cancelled: Arc::new(AtomicBool::new(false)),
            allow_upstream_override: false,
            unpack_responses: false,
            max_unpack_bytes: 64 << 20,
            refusal: Mutex::new(String::new()),
        }
    }

    pub fn with_cancel(mut self, cancelled: Arc<AtomicBool>) -> Self {
        self.cancelled = cancelled;
        self
    }

    pub fn with_upstream_support(mut self, allow: bool) -> Self {
        self.allow_upstream_override = allow;
        self
    }

    pub fn with_unpack(mut self, unpack: bool, max_bytes: usize) -> Self {
        self.unpack_responses = unpack;
        self.max_unpack_bytes = max_bytes;
        self
    }

    fn set_refusal(&self, reason: &str) {
        if let Ok(mut guard) = self.refusal.lock() {
            *guard = reason.to_string();
        }
    }
}

impl BatchSender for SinglePacketH2 {
    fn refusal(&self) -> String {
        self.refusal.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    fn send(
        &self,
        round_number: i32,
        requests: &[RaceRequest],
        answer_millis: u64,
    ) -> Option<Round> {
        self.set_refusal("");
        if requests.is_empty() {
            return None;
        }
        if self.cancelled.load(Ordering::Acquire) {
            return Some(failed_round(round_number, requests, "cancelled"));
        }

        let service = &requests[0].service;
        for rq in requests {
            if let Some(why) = cannot_send(rq, service, self.allow_upstream_override) {
                self.set_refusal(why);
                return None;
            }
            if let Some(gate) = rq.options.gate.as_ref() {
                if let Err(err) = gate() {
                    self.set_refusal(&err);
                    return None;
                }
            }
        }

        let first_opts = &requests[0].options;
        let require_alpn = requests.iter().any(|rq| rq.options.mode == HttpMode::Http2);
        let mut wire = match self.opener.open(
            service,
            first_opts.connect_timeout_ms,
            first_opts.read_timeout_ms,
            require_alpn,
        ) {
            Ok(w) => w,
            Err(err) => {
                self.set_refusal(&err);
                return None;
            }
        };

        if self.cancelled.load(Ordering::Acquire) {
            wire.close();
            return Some(failed_round(round_number, requests, "cancelled"));
        }

        let raw: Vec<_> = requests.iter().map(|rq| rq.request.clone()).collect();
        let batch_res = h2_race::send_all_cancellable(
            wire.as_mut(),
            service,
            &raw,
            None,
            SETTLE_MILLIS,
            answer_millis,
            Some(&self.cancelled),
        );
        wire.close();

        match batch_res {
            Ok(mut batch) => {
                if self.unpack_responses {
                    for sent in &mut batch.sent {
                        if let Some(res) = sent.result.as_mut()
                            && let Some(resp) = res.response.as_mut()
                            && let Err(err) = http_client::unpack(resp, self.max_unpack_bytes)
                        {
                            let msg = format!("Could not unpack response: {err:?}");
                            if res.note.is_empty() {
                                res.note = msg;
                            } else {
                                res.note.push(' ');
                                res.note.push_str(&msg);
                            }
                        }
                    }
                }
                Some(build_round(round_number, requests, batch))
            }
            Err(H2RaceError::NothingSent(reason) | H2RaceError::Refused(reason)) => {
                self.set_refusal(&reason);
                None
            }
            Err(H2RaceError::Io(reason)) => {
                let msg = if self.cancelled.load(Ordering::Acquire) {
                    "cancelled".to_string()
                } else {
                    format!("the HTTP/2 batch failed: {reason}")
                };
                Some(failed_round(round_number, requests, &msg))
            }
        }
    }
}

fn cannot_send(
    rq: &RaceRequest,
    service: &HttpService,
    allow_upstream_override: bool,
) -> Option<&'static str> {
    if &rq.service != service {
        return Some("the tabs do not all target one server");
    }
    if !matches!(rq.options.mode, HttpMode::Http2 | HttpMode::Http2IgnoreAlpn) {
        return Some("not every tab is set to HTTP/2");
    }
    if rq.options.has_upstream_override && !allow_upstream_override {
        return Some("a tab is sent through an override upstream");
    }
    let raw = String::from_utf8_lossy(rq.request.raw());
    let req_line = raw.lines().next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method.is_empty() || method.eq_ignore_ascii_case("CONNECT") {
        return Some("a tab has no method a stream can carry");
    }
    if target.is_empty() {
        return Some("a tab has no path");
    }
    None
}

fn build_round(round_number: i32, requests: &[RaceRequest], batch: h2_race::Batch) -> Round {
    let n = requests.len();
    let mut by_end: Vec<usize> = (0..n).collect();
    by_end.sort_by_key(|&i| {
        let ended = batch.sent.get(i).map_or(0, |s| s.ended_nanos);
        if ended == 0 { u128::MAX } else { ended }
    });

    let mut order = vec![0i32; n];
    let mut rank = 0i32;
    for i in by_end {
        if let Some(sent) = batch.sent.get(i) {
            if sent.ended_nanos != 0 && sent.result.as_ref().is_some_and(|r| r.ok()) {
                rank += 1;
                order[i] = rank;
            }
        }
    }

    let mut outcomes = Vec::with_capacity(n);
    for (i, rq) in requests.iter().enumerate() {
        if let Some(sent) = batch.sent.get(i) {
            let error = if !sent.error.is_empty() {
                sent.error.clone()
            } else if let Some(ref res) = sent.result {
                if !res.ok() {
                    res.error.clone()
                } else {
                    String::new()
                }
            } else {
                String::new()
            };
            outcomes.push(Outcome {
                round: round_number,
                index: i as i32,
                label: rq.label.clone(),
                result: sent.result.clone(),
                error,
                order: order[i],
                millis: sent.millis,
            });
        }
    }

    Round {
        number: round_number,
        outcomes,
        timed_out: false,
        spread_nanos: batch.spread_nanos,
    }
}

fn failed_round(round_number: i32, requests: &[RaceRequest], error: &str) -> Round {
    let outcomes = requests
        .iter()
        .enumerate()
        .map(|(i, rq)| Outcome {
            round: round_number,
            index: i as i32,
            label: rq.label.clone(),
            result: None,
            error: error.to_string(),
            order: 0,
            millis: 0,
        })
        .collect();
    Round {
        number: round_number,
        outcomes,
        timed_out: false,
        spread_nanos: -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::http_message::HttpMessage;
    use crate::race::race_request::RaceSendOptions;
    use std::net::TcpListener;
    use std::thread;

    fn read_h2_frame(stream: &mut TcpStream) -> io::Result<(u8, u8, u32, Vec<u8>)> {
        let mut head = [0u8; 9];
        stream.read_exact(&mut head)?;
        let len = ((head[0] as usize) << 16) | ((head[1] as usize) << 8) | (head[2] as usize);
        let mut payload = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut payload)?;
        }
        let sid = u32::from_be_bytes([head[5] & 0x7f, head[6], head[7], head[8]]);
        Ok((head[3], head[4], sid, payload))
    }

    fn write_h2_frame(stream: &mut TcpStream, kind: u8, flags: u8, sid: u32, payload: &[u8]) {
        let len = payload.len();
        let mut out = Vec::with_capacity(9 + len);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
        out.push(kind);
        out.push(flags);
        out.extend_from_slice(&(sid & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(payload);
        drop(stream.write_all(&out));
        drop(stream.flush());
    }

    #[test]
    fn single_packet_h2_completes_h2c_round_via_live_opener() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind h2c");
        let port = listener.local_addr().expect("addr").port();

        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut preface = [0u8; 24];
            conn.read_exact(&mut preface).expect("preface");
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

            // Send server SETTINGS + ACK client SETTINGS once received
            write_h2_frame(&mut conn, 4, 0, 0, &[]);
            let mut ended_streams = Vec::new();
            while ended_streams.len() < 2 {
                let (kind, flags, sid, _) = read_h2_frame(&mut conn).expect("frame");
                if kind == 4 && (flags & 0x1) == 0 {
                    write_h2_frame(&mut conn, 4, 1, 0, &[]);
                } else if (kind == 1 || kind == 0) && (flags & 0x1) != 0 {
                    ended_streams.push(sid);
                }
            }
            for sid in ended_streams {
                // HPACK indexed :status: 200 (0x88) with END_HEADERS (0x4) | END_STREAM (0x1)
                write_h2_frame(&mut conn, 1, 0x5, sid, &[0x88]);
            }
        });

        let service = HttpService::new("127.0.0.1", port, false);
        let req = HttpMessage::new(b"POST /race HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nx=1".to_vec());
        let opts = RaceSendOptions {
            mode: HttpMode::Http2IgnoreAlpn,
            connect_timeout_ms: 2000,
            read_timeout_ms: 2000,
            ..Default::default()
        };
        let requests = vec![
            RaceRequest {
                label: "r1".into(),
                service: service.clone(),
                request: req.clone(),
                options: opts.clone(),
            },
            RaceRequest {
                label: "r2".into(),
                service,
                request: req,
                options: opts,
            },
        ];

        let batch = SinglePacketH2::new(Arc::new(LiveH2WireOpener));
        let round = batch.send(1, &requests, 2000).expect("round");
        assert_eq!(round.outcomes.len(), 2);
        assert!(round.outcomes.iter().all(|o| o.error.is_empty()));
        drop(srv.join());
    }
}
