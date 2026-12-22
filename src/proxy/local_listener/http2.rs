//! HTTPS loopback connections that negotiated h2. Stream completion, body
//! sizes and timeouts belong to each request, not the shared TLS socket.
use super::*;
use hyper::body::{Frame, SizeHint};
use hyper_util::rt::TokioExecutor;
use std::{
    pin::Pin,
    task::{Context, Poll},
};

struct Active(watch::Sender<usize>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

struct ResponseBody {
    body: Either<Full<Bytes>, upstream::Events>,
    _active: Active,
    log: Option<(History, history::Capture)>,
    idle: Option<(Duration, Pin<Box<tokio::time::Sleep>>)>,
}

impl ResponseBody {
    fn finish(&mut self) {
        if let Some((history, mut capture)) = self.log.take() {
            let tx_id = capture.tx_id.take();
            let entry = capture.finish();
            match tx_id {
                Some(id) => {
                    history.finish_transaction(id, entry);
                }
                None => {
                    history.push(entry);
                }
            }
        }
    }

    fn finish_with_status(&mut self, status: u16) {
        if let Some((history, mut capture)) = self.log.take() {
            let tx_id = capture.tx_id.take();
            let mut entry = capture.finish();
            if entry.status == 0 {
                entry.status = status;
            }
            match tx_id {
                Some(id) => {
                    history.finish_transaction(id, entry);
                }
                None => {
                    history.push(entry);
                }
            }
        }
    }
}

impl Drop for ResponseBody {
    fn drop(&mut self) {
        if self.log.is_some() {
            self.finish_with_status(499);
        }
    }
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>>>> {
        match Pin::new(&mut self.body).poll_frame(cx) {
            Poll::Pending => {
                if let Some((_, timer)) = &mut self.idle
                    && timer.as_mut().poll(cx).is_ready()
                {
                    self.finish_with_status(504);
                    return Poll::Ready(Some(Err("Local event stream timed out".into())));
                }
                Poll::Pending
            }
            Poll::Ready(Some(Ok(frame))) => {
                if let Some((_, capture)) = &mut self.log
                    && let Some(data) = frame.data_ref()
                {
                    let count = capture.entry.response_bytes.get_or_insert(0);
                    *count = count.saturating_add(data.len());
                }
                if let Some((interval, timer)) = &mut self.idle {
                    timer.as_mut().reset(Instant::now() + *interval);
                }
                if self.is_end_stream() {
                    self.finish();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                self.finish();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                self.finish_with_status(502);
                Poll::Ready(Some(Err(error)))
            }
        }
    }
}

pub(super) async fn serve(
    io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    route: Route,
    history: History,
    mut config: watch::Receiver<(Route, History)>,
) {
    let (active, mut activity) = watch::channel(0usize);
    let service = service_fn(move |req: Request<Incoming>| {
        active.send_modify(|n| *n += 1);
        let guard = Active(active.clone());
        let route = route.clone();
        let history = history.clone();
        async move {
            let snapshot = history
                .begin_transaction()
                .map(|tx_id| route.snapshot(&req, Some(tx_id)));
            let head = req.method() == Method::HEAD;
            let deadline = Instant::now() + CONNECTION_TIMEOUT;
            let mut reply = route.handle(req, deadline, &Default::default()).await;
            *reply.version_mut() = Version::HTTP_2;
            reply.headers_mut().remove(header::CONNECTION);
            reply.headers_mut().remove(header::TRANSFER_ENCODING);
            reply.headers_mut().remove(header::UPGRADE);
            reply.headers_mut().remove("keep-alive");
            reply.headers_mut().remove("proxy-connection");
            if head {
                if let Some(size) = reply.body().size_hint().exact() {
                    reply
                        .headers_mut()
                        .entry(header::CONTENT_LENGTH)
                        .or_insert(size.into());
                }
                *reply.body_mut() = Either::Left(Full::default());
            }
            let log = snapshot.map(|snapshot| {
                let mut capture = snapshot(&reply);
                capture.entry.response_bytes = Some(0);
                (history, capture)
            });
            let seconds = route.http.timeouts.normal;
            let idle = (seconds != 0 && matches!(reply.body(), Either::Right(_))).then(|| {
                let interval = Duration::from_secs(seconds.into());
                (interval, Box::pin(tokio::time::sleep(interval)))
            });
            Ok::<_, Infallible>(reply.map(|body| {
                let mut response = ResponseBody {
                    body,
                    _active: guard,
                    log,
                    idle,
                };
                if response.is_end_stream() {
                    response.finish();
                }
                response
            }))
        }
    });
    let connection = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .max_concurrent_streams(8)
        .max_header_list_size(64 * 1024)
        .serve_connection(TokioIo::new(io), service);
    tokio::pin!(connection);
    loop {
        let idle = *activity.borrow_and_update() == 0;
        tokio::select! {
            biased;
            _ = config.changed() => {
                connection.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(CONNECTION_TIMEOUT, connection).await;
                return;
            }
            _ = &mut connection => return,
            changed = activity.changed() => if changed.is_err() { return; },
            _ = tokio::time::sleep(CONNECTION_TIMEOUT), if idle => return,
        }
    }
}
