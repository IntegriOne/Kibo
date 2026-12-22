//! HTTP/1 last-byte synchronization strategy (from `race.LastByteRelease`).

use crate::race::{
    hold::{Hold, RequestWriter},
    race_request::HttpMode,
    release_strategy::ReleaseStrategy,
    rendezvous::Rendezvous,
};
use std::io::{Error, ErrorKind};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

const HELD_BYTES: usize = 1;

/// Sends all but the final byte of each HTTP/1 request, parks at `Rendezvous`,
/// then triggers each parked worker via a bounded `sync_channel` to flush its
/// final byte. Note: because `&mut dyn Write` is not `Send`, safe Rust wakes
/// each worker thread rather than writing all tails from a single OS thread, so
/// `Rendezvous::released_at()` measures wake-signal spread rather than kernel
/// write completion spread.
#[derive(Debug, Clone, Copy, Default)]
pub struct LastByteRelease;

impl ReleaseStrategy for LastByteRelease {
    fn id(&self) -> &'static str {
        "last-byte"
    }

    fn title(&self) -> &'static str {
        "Last byte"
    }

    fn help(&self) -> &'static str {
        "Opens every connection first, sends all but the last byte of each request, then sends the last bytes together. HTTP/1 only."
    }

    fn supports(&self, mode: HttpMode) -> bool {
        mode == HttpMode::Http1
    }

    fn hold(&self, rendezvous: Arc<Rendezvous>, index: usize) -> Hold {
        let used = Arc::new(AtomicBool::new(false));
        let writer: RequestWriter = Arc::new(move |out, request| {
            if request.len() <= HELD_BYTES || used.swap(true, Ordering::AcqRel) {
                rendezvous.withdraw(index);
                out.write_all(request)?;
                return out.flush();
            }

            let cut = request.len() - HELD_BYTES;
            out.write_all(&request[..cut])?;
            out.flush()?;

            let tail = request[cut..].to_vec();
            let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
            let park_res = rendezvous.park(
                index,
                Box::new(move || {
                    // ignore: worker may already have timed out or been cancelled
                    let _ = tx.send(());
                }),
            );

            match park_res {
                Ok(()) => {
                    if rx.recv().is_ok() {
                        out.write_all(&tail)?;
                        out.flush()?;
                    }
                    Ok(())
                }
                Err(_) => Err(Error::new(
                    ErrorKind::TimedOut,
                    "the group was not sent: the others did not get ready in time, or it was cancelled",
                )),
            }
        });

        Hold {
            writer: Some(writer),
            gate: None,
        }
    }
}
