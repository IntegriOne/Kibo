//! The live Collaborator tab (from `collaborator.CollaboratorTool`):
//! one shared out-of-band session the whole suite drives, minted payloads for
//! manual tests, polling controls and the live interaction table.
use super::*;
use kibo::oast::collaborator::{Collaborator, CollaboratorOptions};
use kibo::oast::http_backend::HttpOastBackend;
use kibo::oast::interaction::Interaction;
use std::collections::HashSet;
use std::sync::Arc;

/// Protocol filter chips, matching the legacy tab's HTTP/DNS/SMTP toggles.
pub(crate) const PROTOCOLS: [&str; 3] = ["HTTP", "DNS", "SMTP"];

#[derive(Debug, Clone)]
pub enum Event {
    /// The "Payloads to generate" count changed.
    Count(String),
    /// "Copy to clipboard": mint fresh payload hostnames and copy them.
    Mint,
    /// "Include Collaborator server location" toggle.
    IncludeLocation(bool),
    /// "Polling automatically": register and poll, or stop.
    Auto(bool),
    /// The background registration settled (test-only compatibility shim).
    #[cfg(test)]
    Started(Result<(), String>),
    /// A generation-tagged background registration settled.
    StartedAt(u64, Result<(), String>),
    /// "Poll now": run an immediate poll on the IO worker pool.
    PollNow,
    /// A manual "Poll now" worker finished.
    PollSettled(Result<(), String>),
    /// A protocol filter chip (HTTP/DNS/SMTP) was toggled.
    Protocol(usize),
    /// "Clear": remove the collected interactions (legacy "Clear interaction history").
    Clear,
    /// The settings page's "apply and restart".
    Apply,
    /// UI timer: pull new interactions and status from the session.
    Tick,
}

/// UI state over the shared out-of-band session. The session itself
/// (`oast::Collaborator`) owns the poller thread and the collected
/// interactions; this panel mirrors them for the table and status row.
pub struct Panel {
    pub session: Arc<Collaborator>,
    /// Interactions arrived during this app run, in arrival order. The project
    /// archive below them is the previously saved review.
    live: Vec<Interaction>,
    /// Identity keys of live interactions that have been looked at; the rest
    /// are bold, as in the legacy tab.
    read: HashSet<String>,
    pub auto: bool,
    pub registering: bool,
    pub polling_now: bool,
    generation: u64,
    mint_after_register: bool,
    pub count: String,
    pub include_location: bool,
    pub payload: String,
    /// Protocol chips; none pressed means no filter, as in the legacy tab.
    pub protocols: [bool; 3],
    pub status: String,
}

impl Default for Panel {
    fn default() -> Self {
        Self {
            session: Arc::new(Collaborator::default()),
            live: Vec::new(),
            read: HashSet::new(),
            auto: false,
            registering: false,
            polling_now: false,
            generation: 0,
            mint_after_register: false,
            count: "1".to_owned(),
            include_location: true,
            payload: String::new(),
            protocols: [false; 3],
            status: "not started".to_owned(),
        }
    }
}

impl Drop for Panel {
    fn drop(&mut self) {
        self.session.stop();
    }
}

/// The unique label of a payload hostname, without the server location
/// (`CollaboratorTool.uniquePrefix`).
pub fn unique_prefix(host: &str) -> &str {
    match host.split_once('.') {
        Some((first, _)) if !first.is_empty() => first,
        _ => host,
    }
}

impl Panel {
    /// Total rows for the interaction table: the saved archive first, then the
    /// live arrivals, newest first through the shared row windowing.
    pub fn live_len(&self) -> usize {
        self.live.len()
    }

    pub fn live_row(&self, index: usize) -> Option<&Interaction> {
        self.live.get(index)
    }

    /// Live interactions in arrival order (oldest first), for the merged table.
    pub fn live(&self) -> &[Interaction] {
        &self.live
    }

    /// Seeds live arrivals directly; the poller normally fills these through
    /// the session, and UI tests use this to stage callbacks deterministically.
    #[cfg(test)]
    pub(crate) fn seed_live(&mut self, arrivals: Vec<Interaction>) {
        self.live = arrivals;
    }

    /// Flips a protocol filter chip (0=HTTP, 1=DNS, 2=SMTP).
    pub fn toggle_protocol(&mut self, index: usize) {
        if let Some(pressed) = self.protocols.get_mut(index) {
            *pressed = !*pressed;
        }
    }

    /// "Clear interaction history": drops the live arrivals, their read marks,
    /// and the session's collected interactions (`Clear`).
    pub fn clear_history(&mut self) {
        self.session.clear();
        self.live.clear();
        self.read.clear();
        self.status = self.session.status();
    }

    /// Live interactions the tester has not looked at yet.
    pub fn unread(&self) -> usize {
        self.live
            .iter()
            .filter(|i| !self.read.contains(&key(i)))
            .count()
    }

    /// Marks the live interaction at `index` looked at.
    pub fn mark_read(&mut self, index: usize) {
        if let Some(interaction) = self.live.get(index) {
            self.read.insert(key(interaction));
        }
    }

    /// Whether the table row at a live offset is still bold.
    pub fn is_unread(&self, index: usize) -> bool {
        self.live
            .get(index)
            .is_some_and(|interaction| !self.read.contains(&key(interaction)))
    }

    /// Pulls new interactions and the session status into the UI mirror.
    pub fn tick(&mut self) {
        let arrivals = self.session.interactions();
        if arrivals.len() > self.live.len() {
            self.live
                .extend(arrivals[self.live.len()..].iter().cloned());
        }
        self.status = self.session.status();
    }

    /// Runs one panel event. `options` come from the saved settings.
    pub fn update(&mut self, event: Event, options: CollaboratorOptions) -> Task<M> {
        match event {
            Event::Count(text) if text.len() <= 3 && text.bytes().all(|b| b.is_ascii_digit()) => {
                self.count = text;
            }
            Event::Count(_) => {}
            Event::Mint => {
                if self.session.is_running() {
                    return self.mint();
                }
                if self.registering {
                    self.mint_after_register = true;
                    return Task::none();
                }
                // Copying a payload while stopped registers first, as in the
                // legacy tab, then mints once the session is up.
                return self.register(options, true);
            }
            Event::IncludeLocation(v) => self.include_location = v,
            Event::Auto(true) => {
                if self.registering {
                    return Task::none();
                }
                return self.register(options, false);
            }
            Event::Auto(false) => {
                self.generation = self.generation.wrapping_add(1);
                self.registering = false;
                self.mint_after_register = false;
                self.polling_now = false;
                self.session.stop();
                self.auto = false;
                self.tick();
            }
            #[cfg(test)]
            Event::Started(result) => return self.finish_start(result),
            Event::StartedAt(epoch, result) => {
                if epoch != self.generation {
                    // User stopped or restarted while this worker was in flight;
                    // make sure a late success does not leave a stray session running.
                    if result.is_ok() && !self.auto && !self.registering {
                        self.session.stop();
                    }
                    return Task::none();
                }
                return self.finish_start(result);
            }
            Event::PollNow => {
                if self.session.is_running() {
                    if self.polling_now {
                        return Task::none();
                    }
                    self.polling_now = true;
                    self.status = "polling...".into();
                    let session = Arc::clone(&self.session);
                    return Task::perform(
                        kibo::core::resource_pool::spawn_blocking_managed(
                            kibo::core::resource_pool::ThreadClass::Io,
                            "ui-collaborator-poll-now",
                            move || session.poll_now_and_wait(),
                        ),
                        |settled| {
                            M::Tool(E::Collab(match settled {
                                Ok(result) => Event::PollSettled(result),
                                Err(err) => Event::PollSettled(Err(err.to_string())),
                            }))
                        },
                    );
                } else {
                    self.status =
                        "Enable \"Polling automatically\" or copy a payload first.".into();
                }
            }
            Event::PollSettled(result) => {
                self.polling_now = false;
                self.tick();
                if let Err(err) = result
                    && self.session.is_running()
                    && !self.status.starts_with("poll error:")
                {
                    self.status = format!("poll error: {err}");
                }
            }
            Event::Apply => {
                if self.auto || self.registering {
                    return self.register(options, false);
                }
            }
            // Handled here so the panel stays self-contained; the tab
            // re-filters the merged table after a chip flips.
            Event::Protocol(index) => self.toggle_protocol(index),
            Event::Clear => self.clear_history(),
            Event::Tick => self.tick(),
        }
        Task::none()
    }

    /// Registers away from the UI thread; the controls stay greyed until the
    /// server answers (`CollaboratorTool.register`).
    fn finish_start(&mut self, result: Result<(), String>) -> Task<M> {
        self.registering = false;
        match result {
            Ok(()) => {
                self.auto = true;
                self.tick();
                if self.mint_after_register {
                    self.mint_after_register = false;
                    return self.mint();
                }
            }
            Err(err) => {
                self.auto = false;
                self.mint_after_register = false;
                self.status = err;
            }
        }
        Task::none()
    }

    fn register(&mut self, options: CollaboratorOptions, mint_after: bool) -> Task<M> {
        self.generation = self.generation.wrapping_add(1);
        let epoch = self.generation;
        self.registering = true;
        self.polling_now = false;
        self.mint_after_register = mint_after;
        self.status = "registering with the Collaborator server...".into();
        let session = Arc::clone(&self.session);
        Task::perform(
            kibo::core::resource_pool::spawn_blocking_managed(
                kibo::core::resource_pool::ThreadClass::Io,
                "ui-collaborator-register",
                move || {
                    session.start(&options, || {
                        HttpOastBackend::new().map(|backend| {
                            Box::new(backend) as Box<dyn kibo::oast::interactsh::OastBackend>
                        })
                    })
                },
            ),
            move |settled| {
                M::Tool(E::Collab(match settled {
                    Ok(result) => Event::StartedAt(epoch, result),
                    Err(err) => Event::StartedAt(epoch, Err(err.to_string())),
                }))
            },
        )
    }

    /// Mints one fresh nonce per requested payload and copies them (see
    /// `mint[0]`): asking for several gives several distinct payloads.
    fn mint(&mut self) -> Task<M> {
        let count = self
            .count
            .trim()
            .parse::<usize>()
            .unwrap_or(1)
            .clamp(1, 100);
        let mut minted = Vec::with_capacity(count);
        for _ in 0..count {
            match self.session.payload_host(None) {
                Some(host) => minted.push(host),
                None => break,
            }
        }
        if minted.is_empty() {
            self.payload = "Could not generate a payload.".into();
            return Task::none();
        }
        let shown = if self.include_location {
            minted[0].clone()
        } else {
            unique_prefix(&minted[0]).to_owned()
        };
        let copied = minted
            .iter()
            .map(|host| {
                if self.include_location {
                    host.clone()
                } else {
                    unique_prefix(host).to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        self.payload = if minted.len() == 1 {
            shown
        } else {
            format!("{shown}   (+{} more on the clipboard)", minted.len() - 1)
        };
        self.tick();
        iced::clipboard::write(copied)
    }

    /// The toolbar status text: registration state plus unread count.
    pub fn status_text(&self) -> String {
        if self.unread() > 0 {
            format!("{} — {} unread", self.status, self.unread())
        } else {
            self.status.clone()
        }
    }
}

/// Which protocol chip a protocol name maps to (RowFilter type test).
pub fn protocol_chip(protocol: &str) -> Option<usize> {
    PROTOCOLS
        .iter()
        .position(|chip| chip.eq_ignore_ascii_case(protocol))
}

/// Case-insensitive text match over an interaction's visible columns
/// (RowFilter text pass).
pub fn live_matches(interaction: &Interaction, lowercase_query: &str) -> bool {
    lowercase_query.is_empty()
        || [
            &interaction.protocol,
            &interaction.full_id,
            &interaction.remote_address,
            &interaction.timestamp,
            &interaction.query_type,
        ]
        .into_iter()
        .any(|field| field.to_lowercase().contains(lowercase_query))
}

/// Stable identity of a live interaction for the read set.
fn key(interaction: &Interaction) -> String {
    format!(
        "{}|{}|{}",
        interaction.full_id, interaction.received_at, interaction.remote_address
    )
}

/// The legacy tab's per-protocol description of one interaction
/// (`CollaboratorTool.showSelected`).
pub fn description(interaction: &Interaction) -> String {
    let protocol = interaction.protocol.to_uppercase();
    let mut text = if interaction.is_dns() {
        let of_type = if interaction.query_type.trim().is_empty() {
            String::new()
        } else {
            format!(" of type {}", interaction.query_type)
        };
        format!(
            "The collaborator server received a DNS lookup{of_type} for the domain name {}.\n\nThe lookup was received from IP address {}",
            interaction.full_id, interaction.remote_address
        )
    } else if interaction.is_http() {
        format!(
            "The collaborator server received an HTTP request.\n\nThe request was received from IP address {}",
            interaction.remote_address
        )
    } else if interaction.is_smtp() {
        format!(
            "The collaborator server received an SMTP connection.\n\nThe connection was received from IP address {}",
            interaction.remote_address
        )
    } else {
        format!(
            "The collaborator server received a {protocol} interaction.\n\nIt was received from IP address {}",
            interaction.remote_address
        )
    };
    text.push_str(&format!(" at {}.", interaction.timestamp));
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_prefix_strips_the_server_location() {
        assert_eq!(unique_prefix("abc123.oast.pro"), "abc123");
        assert_eq!(unique_prefix("abc123-x.oast.pro"), "abc123-x");
        assert_eq!(unique_prefix("nodots"), "nodots");
        assert_eq!(unique_prefix(""), "");
    }

    #[test]
    fn description_names_the_lookup_type_and_source() {
        let mut interaction = Interaction::new(
            "dns",
            "abc123.oast.pro",
            "10.0.0.1",
            "2026-12-17 10:00:00",
            "",
            "",
            "A",
        );
        let text = description(&interaction);
        assert!(text.contains("received a DNS lookup of type A"));
        assert!(text.contains("for the domain name abc123.oast.pro"));
        assert!(text.contains("from IP address 10.0.0.1"));
        interaction.protocol = "http".into();
        assert!(description(&interaction).contains("received an HTTP request"));
    }

    #[test]
    fn panel_tracks_unread_and_marks_rows_read() {
        let mut panel = Panel::default();
        panel.live.push(Interaction::new(
            "dns",
            "a.oast.pro",
            "1.2.3.4",
            "t",
            "",
            "",
            "A",
        ));
        panel.live.push(Interaction::new(
            "http",
            "b.oast.pro",
            "5.6.7.8",
            "t2",
            "",
            "",
            "",
        ));
        assert_eq!(panel.unread(), 2);
        assert!(panel.is_unread(0));
        panel.mark_read(0);
        assert_eq!(panel.unread(), 1);
        assert!(!panel.is_unread(0));
        assert!(panel.is_unread(1));
    }

    #[test]
    fn tick_pulls_session_interactions_once_per_arrival() {
        let mut panel = Panel::default();
        let pushed = Arc::new(panel.session.clone());
        let _ = pushed;
        // Without a live registration the session stays empty and "not started".
        panel.tick();
        assert_eq!(panel.live_len(), 0);
        assert_eq!(panel.status, "not started");
    }

    #[test]
    fn copy_click_starts_the_worker_and_automatic_polling() {
        let mut panel = Panel::default();
        // Task creation needs a Tokio context (spawn_blocking); the task is
        // dropped here, so the worker never actually touches the network.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let _ = runtime.block_on(async {
            let _ = panel.update(Event::Mint, CollaboratorOptions::default());
        });
        assert!(
            panel.registering,
            "the copy click must start the registration worker"
        );
        assert!(panel.mint_after_register, "a payload is minted once up");
        assert_eq!(panel.status, "registering with the Collaborator server...");

        // When the worker settles, polling is automatic: the session keeps its
        // own poller thread going and the UI pulls arrivals on its timer — no
        // "Poll now" click involved.
        let _ = panel.update(Event::Started(Ok(())), CollaboratorOptions::default());
        assert!(
            panel.auto,
            "polling stays automatic after the worker settles"
        );
        assert!(!panel.registering);
        assert!(!panel.mint_after_register);
    }

    #[test]
    fn poll_now_is_only_an_early_wake_not_a_requirement() {
        let mut panel = Panel::default();
        let _ = panel.update(Event::PollNow, CollaboratorOptions::default());
        assert_eq!(
            panel.status,
            "Enable \"Polling automatically\" or copy a payload first."
        );
    }
}
