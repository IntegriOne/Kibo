//! Session-local dashboard events, including local listener lifecycle changes.

use crate::proxy::intercept_exclusion::Kind;
use crate::proxy::local_listener::{CaptureOutcome, ListenerEvent};
use std::{collections::VecDeque, fmt, time::SystemTime};

const MAX_EVENTS: usize = 200;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Activity {
    ProjectCreated,
    ProjectOpened,
    ProjectSaved,
    TrafficImported(usize),
    FindingsImported(usize),
    InteractionsImported(usize),
    IntruderResultsOpened(usize),
    HeaderReview {
        reviewed: usize,
        observations: usize,
    },
    AutoScan {
        urls: usize,
        issues: usize,
    },
    AutoScanFailed,
    Listener(ListenerEvent),
    InterceptQueueFull(usize),
    ResponseCapture {
        request_id: u64,
        outcome: CaptureOutcome,
    },
    InterceptTimeout {
        messages: usize,
        edited: usize,
    },
    InterceptCancelled {
        messages: usize,
        edited: usize,
    },
    InterceptEditsSkipped(usize),
    InterceptExclusion(Kind),
    ResponseSecurityHeaders {
        stripped: bool,
    },
    FileActionFailed,
}

impl Activity {
    pub fn is_error(self) -> bool {
        matches!(
            self,
            Self::FileActionFailed
                | Self::AutoScanFailed
                | Self::Listener(ListenerEvent::Failed(_))
                | Self::InterceptTimeout { .. }
                | Self::InterceptCancelled { edited: 1.., .. }
                | Self::InterceptQueueFull(_)
                | Self::ResponseCapture {
                    outcome: CaptureOutcome::TimedOut
                        | CaptureOutcome::TooLarge
                        | CaptureOutcome::Unavailable
                        | CaptureOutcome::QueueFull,
                    ..
                }
        )
    }
}

impl fmt::Display for Activity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProjectCreated => f.write_str("Created a project"),
            Self::ProjectOpened => f.write_str("Opened a project"),
            Self::ProjectSaved => f.write_str("Saved a project"),
            Self::TrafficImported(count) => write!(f, "Imported {count} exchanges"),
            Self::FindingsImported(count) => write!(f, "Imported {count} findings"),
            Self::InteractionsImported(count) => write!(f, "Imported {count} saved interactions"),
            Self::IntruderResultsOpened(count) => {
                write!(f, "Opened {count} saved Intruder results")
            }
            Self::HeaderReview {
                reviewed,
                observations,
            } => {
                write!(
                    f,
                    "Reviewed {reviewed} saved responses; {observations} observations"
                )
            }
            Self::ResponseCapture { request_id, outcome } => {
                write!(f, "Request #{request_id} · ")?;
                match outcome {
                    CaptureOutcome::Held(id) => write!(f, "Response #{id} reached Intercept."),
                    CaptureOutcome::Disabled => f.write_str("Stopped waiting for the response when Intercept was turned off."),
                    CaptureOutcome::ProjectChanged => f.write_str("Stopped waiting for the response when the project changed."),
                    CaptureOutcome::QueueFull => f.write_str("Response rejected because the Intercept queue was full."),
                    CaptureOutcome::TimedOut => f.write_str("Timed out waiting for the server response."),
                    CaptureOutcome::TooLarge => f.write_str("Response exceeded the proxy size limit."),
                    CaptureOutcome::Unavailable => f.write_str("Proxy could not retrieve a server response."),
                    CaptureOutcome::Cancelled => f.write_str("Connection closed before response capture completed."),
                }
            }
            Self::InterceptQueueFull(count) => {
                let suffix = if *count == 1 { "" } else { "s" };
                write!(f, "Intercept queue full. Rejected {count} incoming message{suffix}.")
            }
            Self::InterceptTimeout { messages, edited }
            | Self::InterceptCancelled { messages, edited } => {
                let suffix = if *messages == 1 { "" } else { "s" };
                if matches!(self, Self::InterceptTimeout { .. }) {
                    write!(f, "{messages} intercepted message{suffix} timed out.")?;
                } else {
                    write!(f, "Intercept cancelled for {messages} pending message{suffix}.")?;
                }
                match edited {
                    0 => Ok(()),
                    1 => f.write_str(" One edited draft was not sent."),
                    count => write!(f, " {count} edited drafts were not sent."),
                }
            }
            Self::InterceptEditsSkipped(1) => {
                f.write_str("Intercept released one original message without its pending edits.")
            }
            Self::InterceptEditsSkipped(count) => {
                write!(f, "Intercept released {count} original messages without their pending edits.")
            }
            Self::InterceptExclusion(kind) => {
                let field = match kind {
                    Kind::Host => "host",
                    Kind::Extension => "file extension",
                    Kind::Directory => "directory",
                };
                write!(f, "Added a request interception exclusion by {field}")
            }
            Self::ResponseSecurityHeaders { stripped: true } => f.write_str(
                "Stripping response security headers for the browser; original responses stay intact.",
            ),
            Self::ResponseSecurityHeaders { stripped: false } => {
                f.write_str("No longer stripping response security headers.")
            }
            Self::Listener(event) => match event {
                ListenerEvent::Started { requested, address } if *requested != address.port() => {
                    write!(
                        f,
                        "Port {requested} was busy. Started proxy listener on {address}"
                    )
                }
                ListenerEvent::Started { address, .. } => {
                    write!(f, "Started proxy listener on {address}")
                }
                ListenerEvent::Updated(address) => write!(f, "Updated proxy listener on {address}"),
                ListenerEvent::Stopped(address) => write!(f, "Stopped proxy listener on {address}"),
                ListenerEvent::Failed(port) => {
                    write!(f, "Could not start or update proxy listener on port {port}")
                }
            },
            Self::FileActionFailed => f.write_str("A local file operation failed"),
            Self::AutoScan { urls, issues } => {
                write!(
                    f,
                    "Automated scan finished: {urls} URL(s) crawled, {issues} issue(s)"
                )
            }
            Self::AutoScanFailed => f.write_str("Automated crawl or active scan failed"),
        }
    }
}

#[derive(Default)]
pub struct EventLog(VecDeque<(SystemTime, Activity)>);

impl EventLog {
    pub fn record(&mut self, activity: Activity) {
        if self.0.len() == MAX_EVENTS {
            self.0.pop_front();
        }
        self.0.push_back((SystemTime::now(), activity));
    }

    pub fn newest(&self) -> impl ExactSizeIterator<Item = (SystemTime, Activity)> + '_ {
        self.0.iter().rev().copied()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}
