//! Count the HTTP bytes written before TLS framing, without retaining payloads.
use super::history::{Capture, History, SocketLog};
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, mpsc},
};

pub(super) struct Measured<'a, T> {
    pub io: T,
    pub log: Option<SocketLog>,
    pub progress: &'a Notify,
    pub streaming: &'a std::sync::atomic::AtomicBool,
    pub history: &'a History,
    pub responses: mpsc::Receiver<Capture>,
    pub bytes: usize,
}

impl<T: AsyncRead + Unpin> AsyncRead for Measured<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Measured<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let n = std::task::ready!(Pin::new(&mut self.io).poll_write(cx, buf))?;
        if n > 0 && self.streaming.load(std::sync::atomic::Ordering::Relaxed) {
            self.progress.notify_one();
        }
        self.bytes = self.bytes.saturating_add(n);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.io).poll_flush(cx))?;
        // Each event can flush separately. Count the whole HTTP response
        // and release just one history entry after the stream's final flush.
        if self.streaming.load(std::sync::atomic::Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        // Hyper flushes each Full response separately with pipeline_flush off.
        // A provisional 100 Continue has no completed entry.
        if self.bytes != 0 {
            let bytes = std::mem::take(&mut self.bytes);
            if let Ok(mut capture) = self.responses.try_recv() {
                let tx_id = capture.tx_id.take();
                let mut entry = capture.finish();
                entry.response_bytes = Some(bytes);
                self.log = match tx_id {
                    Some(id) => self.history.finish_transaction(id, entry),
                    None => self.history.push(entry),
                };
            }
            self.progress.notify_one();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
