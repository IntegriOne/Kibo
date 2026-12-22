use super::*;
use iced::{
    Center, Fill, Length,
    widget::{column, *},
};
use kibo::proxy::proxy_rule::{REQUEST_ITEMS, RESPONSE_ITEMS};

impl From<A> for M {
    fn from(action: A) -> M {
        send(action)
    }
}
fn send(action: A) -> M {
    M::Settings(Event::Proxy(action))
}
pub(in crate::settings) fn action<'a>(
    name: &'static str,
    a: impl Into<M>,
    enabled: bool,
) -> Button<'a, M> {
    control(container(bold(name)).center_x(Fill), M::Ignore, HEAD)
        .width(91)
        .height(24)
        .padding([3, 4])
        .on_press_maybe(enabled.then(|| a.into()))
}

pub(in crate::settings) fn heading(name: &'static str, hint: &'static str) -> View<'static> {
    let help = container(bold("?").size(16))
        .center_x(22)
        .center_y(22)
        .style(|theme: &iced::Theme| container::Style {
            border: iced::Border::default()
                .width(2)
                .rounded(11)
                .color(theme.palette().text),
            ..Default::default()
        });
    row![
        tooltip(
            help,
            paper(label(hint), HEAD).padding(6),
            tooltip::Position::Right
        ),
        title(name)
    ]
    .align_y(Center)
    .spacing(12)
    .into()
}

fn settings_line(section: Section, caption: &'static str) -> View<'static> {
    let gear = control(glyph("\u{e713}", "⚙", 22.), send(A::Menu(section)), CLEAR).padding(0);
    row![
        tooltip(
            gear,
            paper(label("Section settings"), HEAD).padding(5),
            tooltip::Position::Right
        ),
        label(caption)
    ]
    .spacing(12)
    .align_y(Center)
    .height(23)
    .into()
}

pub(in crate::settings) fn table<'a>(
    cols: &[(&'static str, u16)],
    rows: Column<'a, M>,
    focus: Table,
    expanded: bool,
    toggle: M,
) -> View<'a> {
    let frame = paper(
        paper(
            column![
                header(cols),
                hline(),
                scrollable(rows.width(Fill)).id(focus.id()).height(Fill)
            ],
            WHITE,
        )
        .height(Fill)
        .width(Fill),
        LINE,
    )
    .padding(1)
    .height(if expanded { 300 } else { 150 })
    .width(Fill);
    let arrow = control(
        glyph(
            if expanded { "\u{e76b}" } else { "\u{e76c}" },
            if expanded { "‹" } else { "›" },
            10.,
        ),
        toggle,
        CLEAR,
    )
    .padding([6, 1])
    .width(12);
    let hint = if expanded {
        "Show fewer rows"
    } else {
        "Show more rows"
    };
    row![
        frame,
        tooltip(
            arrow,
            paper(label(hint), HEAD).padding(5),
            tooltip::Position::Left
        )
    ]
    .align_y(Center)
    .width(Fill)
    .into()
}

fn display_name(value: &str) -> String {
    let mut chars = value.chars();
    match chars.next() {
        Some(c) => format!("{}{}", c.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn table_row<'a>(line: Row<'a, M>, selected: bool, index: usize, select: A, edit: A) -> View<'a> {
    let bg = if selected {
        SELECTED
    } else if index % 2 == 1 {
        BG
    } else {
        WHITE
    };
    mouse_area(paper(line, bg).width(Fill))
        .on_press(send(select))
        .on_double_click(send(edit))
        .into()
}

pub(in crate::settings) fn check<'a>(on: bool, weight: u16, a: impl Into<M>) -> View<'a> {
    let message = a.into();
    container(checkbox(on).size(16).on_toggle(move |_| message.clone()))
        .center_y(20)
        .center_x(Length::FillPortion(weight))
        .into()
}

fn note<'a>(caption: &'static str, on: bool, action: fn(bool) -> A) -> View<'a> {
    checkbox(on)
        .size(16)
        .text_size(13.5)
        .label(caption)
        .on_toggle(move |v| send(action(v)))
        .into()
}

pub(in crate::settings) fn indent<'a>(c: impl Into<View<'a>>) -> View<'a> {
    container(c)
        .padding(iced::Padding::ZERO.left(34))
        .width(Fill)
        .into()
}

impl Settings {
    fn warning_color(&self) -> Color {
        if self.store.current.dark {
            Color::from_rgb8(255, 135, 138)
        } else {
            Color::from_rgb8(203, 34, 40)
        }
    }
    pub(crate) fn proxy_page(&self, intercept: bool) -> View<'_> {
        let state = &self.proxy;
        let listeners = &self.store.proxy.listeners;
        let any = state.selected < listeners.len();
        let failed = listeners
            .iter()
            .any(|c| state.runtime.failure(c.port).is_some());
        let controls = column![
            action("Add", A::Listener(true), true),
            action("Edit", A::Listener(false), any),
            action("Remove", A::Remove, any),
            action("Retry failed", A::RetryFailed, failed),
            action(
                "Stop all",
                A::StopAll,
                !state.runtime.active().is_empty() || failed || listeners.iter().any(|c| c.running)
            ),
        ]
        .spacing(5);
        let mut rows = column![];
        for (i, c) in listeners.iter().enumerate() {
            let server = state.runtime.active().get(&c.port);
            let running = server.is_some();
            let interface = server.map_or_else(|| c.interface_label(), |s| s.address().to_string());
            let line = row![
                check(running, 80, A::Running(i, !running)),
                cell(interface, 128, 20),
                cell(if c.invisible { "✓" } else { "" }, 80, 20),
                cell(
                    if c.service_tls != ServiceTls::Off {
                        format!("TLS {}", c.redirect_label())
                    } else {
                        c.redirect_label()
                    },
                    160,
                    20
                ),
                cell(
                    if !c.force_tls {
                        "None (HTTP)"
                    } else if c.cert == Cert::PerHost {
                        "Local CA"
                    } else {
                        if c.cert == Cert::Custom && c.custom.is_none() {
                            "Custom (load file)"
                        } else {
                            c.cert_label()
                        }
                    },
                    160,
                    20
                ),
                cell(c.tls_label(), 150, 20),
                check(c.http2, 70, A::ToggleHttp2(i, !c.http2)),
            ]
            .align_y(Center);
            rows = rows.push(table_row(
                line,
                state.selected == i && listeners.len() > 1,
                i,
                A::Select(i),
                A::Listener(false),
            ));
        }
        let errors = column(listeners.iter().filter_map(|c| {
            let error = state.runtime.failure(c.port)?;
            Some(
                label(format!("{} · {error}", c.interface_label()))
                    .color(self.warning_color())
                    .into(),
            )
        }))
        .spacing(4);
        let listeners = table(
            &[
                ("Running", 80),
                ("Interface", 128),
                ("Invisible", 80),
                ("Redirect", 160),
                ("Certificate", 160),
                ("TLS Protocols", 150),
                ("HTTP/2", 70),
            ],
            rows,
            Table::Listeners,
            state.expanded[0],
            send(A::Expand(Section::Listeners)),
        );
        let cert = |caption, width, action| {
            control(container(bold(caption)).center_x(Fill), send(action), HEAD)
                .padding([3, 5])
                .height(24)
                .width(width)
        };
        column![
            heading("Proxy listeners","Listeners intercept HTTP, HTTPS (CONNECT MITM) and WebSocket traffic on loopback, all interfaces, or a specific IP."),
            space().height(6),
            settings_line(Section::Listeners,"Running starts the listener now and on the next launch. Custom PKCS#12 certificates must be reloaded each session."),
            space().height(12),
            indent(row![controls,listeners].spacing(5)),
            failed.then(|| indent(errors)),
            state.runtime.fallback_port().map(|port| indent(label(format!("Port {DEFAULT_PORT} is busy. Using {port} until this listener stops.")))) ,
            space().height(15),
            indent(label("Kibo signs per-host HTTPS certificates with its CA. Export the public CA for clients, or import a PKCS#12 CA bundle. Regenerating replaces CA-signed certificates.")),
            space().height(15),
            indent(row![
                cert("Import / export CA certificate",224,A::Certificates),
                cert("Regenerate CA certificate",197,A::Regenerate)
            ].spacing(5)),
            space().height(15),hline(),space().height(20),
            self.rule_table(0, intercept),space().height(20),hline(),space().height(20),self.rule_table(1, intercept),
            space().height(20),hline(),space().height(20),self.websocket_review_controls(),
            space().height(10),
            indent(label(if self.store.proxy.project_interception_active() {
                "HTTP and WebSocket interception rules belong to this project. Save the project to keep changes."
            } else {
                "Temporary projects use your default HTTP and WebSocket interception rules."
            }))
        ].width(Fill).into()
    }

    fn websocket_review_controls(&self) -> View<'_> {
        use local_listener::WebSocketReview as Rules;
        let rules = self.store.proxy.websocket_review;
        let toggle = |caption, on, change: fn(Rules, bool) -> Rules| {
            checkbox(on)
                .size(16)
                .text_size(13.5)
                .label(caption)
                .on_toggle(move |value| send(A::WebSocketReview(change(rules, value))))
        };
        column![
            heading("WebSocket interception rules", "Pause WebSocket text and binary frames in Intercept so you can inspect, edit, forward, or drop them live."),
            indent(column![
                toggle("Intercept client-to-server messages", rules.client_to_server, |rules, value| Rules { client_to_server: value, ..rules }),
                toggle("Intercept server-to-client messages", rules.server_to_client, |rules, value| Rules { server_to_client: value, ..rules }),
                toggle("Only intercept in-scope messages", rules.in_scope_only, |rules, value| Rules { in_scope_only: value, ..rules }),
            ].spacing(8)),
        ].spacing(10).into()
    }

    fn rule_table(&self, side: usize, intercept: bool) -> View<'_> {
        let config = &self.store.proxy;
        let rules = &config.rules[side];
        let selected = self.proxy.rule[side];
        let mut rows = column![];
        let actions = column![
            action("Add", A::Rule(side, true), true),
            action("Edit", A::Rule(side, false), selected < rules.len()),
            action("Remove", A::RemoveRule(side), selected < rules.len()),
            action("Up", A::Move(side, true), selected > 0),
            action("Down", A::Move(side, false), selected + 1 < rules.len()),
        ]
        .spacing(5);
        for (i, rule) in rules.iter().enumerate() {
            let operator = if i == 0 {
                ""
            } else if rule.boolean_op == "or" {
                "Or"
            } else {
                "And"
            };
            let line = row![
                check(rule.enabled, 60, A::ToggleRule(side, i, !rule.enabled)),
                cell(operator, 60, 20),
                cell(display_name(&rule.match_item), 96, 20),
                cell(display_name(&rule.relationship), 119, 20),
                cell(&rule.condition, 179, 20)
            ]
            .align_y(Center);
            rows = rows.push(table_row(
                line,
                selected == i,
                i,
                A::SelectRule(side, i),
                A::Rule(side, false),
            ));
        }
        let (section, caption, hint) = if side == 0 {
            (
                Section::Request,
                "Intercept requests based on the following rules:",
                "Pause matching local HTTP requests before delivery. Rules use the recorded metadata.",
            )
        } else {
            (
                Section::Response,
                "Intercept responses based on the following rules:",
                "Pause matching buffered local HTTP responses before they reach the client.",
            )
        };
        let table = table(
            &[
                ("Enabled", 60),
                ("Operator", 60),
                ("Match type", 96),
                ("Relationship", 119),
                ("Condition", 179),
            ],
            rows,
            Table::Rules(side),
            self.proxy.expanded[section as usize],
            send(A::Expand(section)),
        );
        let enabled = checkbox(config.enabled[side])
            .size(16)
            .text_size(13.5)
            .label(caption)
            .on_toggle(move |v| send(A::Enable(side, v)));
        let status = label(if intercept {
            "Intercept is on"
        } else {
            "Intercept is off"
        })
        .font(iced::Font {
            style: iced::font::Style::Italic,
            ..FACE
        })
        .color(if intercept {
            ACCENT
        } else {
            self.warning_color()
        });
        let mut body = column![
            heading(
                section.title(),
                "Matching local HTTP operations wait in Intercept. Imports are reviewed offline."
            ),
            space().height(6),
            settings_line(section, hint),
            space().height(17),
            indent(row![enabled, status].align_y(Center).spacing(7)),
            space().height(11),
            indent(row![actions, container(table).width(700)].spacing(5)),
        ];
        if side == 0 {
            body = body
                .push(space().height(17))
                .push(indent(note(
                    "Trim trailing request body newlines on the saved copy",
                    config.fix_newlines,
                    A::FixNewlines,
                )))
                .push(space().height(10))
                .push(indent(note(
                    "Automatically update Content-Length on the review copy",
                    config.update_length,
                    A::UpdateLength,
                )));
        } else {
            body = body.push(space().height(17)).push(indent(note(
                "Automatically update Content-Length on the response review copy",
                config.update_response_length,
                A::UpdateResponseLength,
            )));
        }
        body.into()
    }

    pub(crate) fn proxy_dialog(&self) -> Option<View<'_>> {
        let state = &self.proxy;
        let dialog = state.dialog.as_ref()?;
        let cancel = btn("Cancel", send(A::Close));
        let mut buttons = row![space().width(Fill)].spacing(8);
        let (title_text, content): (&str, View) = match dialog {
            Dialog::Menu(part) => {
                let item = |name, action| {
                    control(label(name), send(action), CLEAR)
                        .width(Fill)
                        .padding([6, 10])
                };
                let mut items = column![
                    item("Restore defaults", A::Reset(*part)),
                    hline(),
                    item("Load settings", A::File(*part, false)),
                    item("Save settings", A::File(*part, true)),
                ]
                .width(180);
                if *part != Section::Listeners {
                    items = items.push(hline()).push(item(
                        "Test on saved history",
                        A::Test(usize::from(*part == Section::Response)),
                    ));
                }
                let menu = opaque(paper(paper(items, WHITE).padding(4), LINE).padding(1));
                let p = self.pointer;
                let x = p.x.clamp(0., (self.width - 194.).max(0.));
                let y = p.y.clamp(0., (self.height - 143.).max(0.));
                return Some(
                    stack![
                        mouse_area(space().width(Fill).height(Fill)).on_press(send(A::Close)),
                        pin(menu).x(x).y(y)
                    ]
                    .into(),
                );
            }
            Dialog::Reset(part) => {
                buttons = buttons
                    .push(cancel)
                    .push(primary("Restore defaults", send(A::Restore)));
                ("Restore defaults",label(format!("Restore the default settings for {}? Other sections will keep their current settings.",part.title())).into())
            }
            Dialog::Listener {
                index,
                page,
                bind_mode,
                bind_address,
                local_addresses,
                address: _,
                port,
                explicit_port: _,
                service,
                redirect_host,
                invisible,
                service_tls,
                service_ca,
                upstream,
                tls,
                http2,
                cert,
                bundle,
                hostname,
                protocols,
                start,
            } => {
                let mut tabs = row![];
                for (i, name) in [
                    "Binding",
                    "Request handling",
                    "Certificate",
                    "TLS Protocols",
                    "HTTP",
                ]
                .iter()
                .enumerate()
                {
                    tabs = tabs.push(tab(*name, send(A::Tab(i)), *page == i));
                }
                let mut fields = column![tabs, hline()].spacing(12);
                fields=match page {
                    0=>{
                        let bind_radio = |caption: &'static str, mode: Bind| {
                            radio(caption, mode, Some(*bind_mode), |m| send(A::BindMode(m)))
                                .size(15)
                                .text_size(13.5)
                        };
                        let selected_local = local_addresses
                            .iter()
                            .find(|addr| addr.as_str() == bind_address.trim())
                            .cloned();
                        fields
                            .push(row![bold("Bind to port").width(145),field("Port",port,|v|send(A::Port(v))).width(110).id("listener-port").on_submit(send(A::Save)),space().width(9),btn("Find free port",send(A::FreePort))].align_y(Center))
                            .push(bold("Bind to address"))
                            .push(row![bind_radio("Loopback only (127.0.0.1)", Bind::Loopback), bind_radio("All interfaces (0.0.0.0)", Bind::All)].spacing(18).align_y(Center))
                            .push(row![bind_radio("Specific address", Bind::Specific),
                                pick_list(local_addresses.as_slice(), selected_local, |addr| send(A::BindAddress(addr)))
                                    .placeholder("Local interface")
                                    .text_size(13)
                                    .width(160),
                                field("IPv4 or IPv6", bind_address, |v| send(A::BindAddress(v))).width(170).on_submit(send(A::Save))].spacing(8).align_y(Center))
                            .push(note(if *cert == Cert::Custom { "Running for this session" } else { "Running now and on startup" },*start,A::Start))
                    },
                    1=>{
                        let secure = *service_tls != ServiceTls::Off;
                        let mut fields = fields.push(bold("Redirect to host / invisible proxying"))
                            .push(row![
                                field("Redirect host (optional)", redirect_host, |v| send(A::RedirectHost(v))).width(240),
                                field("Port",upstream,|v|send(A::Upstream(v))).width(108)
                            ].spacing(8).align_y(Center))
                            .push(note("Support invisible proxying (use Host header when no proxy URI is sent)", *invisible, A::Invisible))
                            .push(note("Force use of TLS to the destination server",secure,|on| A::VerifyService(if on {ServiceTls::Localhost} else {ServiceTls::Off})));
                        if secure {
                            fields = fields.push(row![label("Verify certificate for"),
                                radio("localhost",ServiceTls::Localhost,Some(*service_tls),|v|send(A::VerifyService(v))).size(15).text_size(13),
                                radio(service.to_string(),ServiceTls::Address,Some(*service_tls),|v|send(A::VerifyService(v))).size(15).text_size(13)]
                                .spacing(14).align_y(Center))
                                .push(row![btn("Choose service CA ...",send(A::PickServiceCa)),
                                    service_ca.is_some().then(||btn("Clear",send(A::ClearServiceCa)))].spacing(8).align_y(Center));
                            if let Some(ca) = service_ca {
                                fields = fields.push(label("Service CA SHA-256")).push(label(ca.fingerprint()).font(iced::Font::MONOSPACE).size(12));
                            } else {
                                fields = fields.push(label("Select the public CA that signed the service certificate (PEM or DER)."));
                            }
                            fields.push(label("Only this listener uses the selected CA. The server must support HTTPS or WSS."))
                        } else {
                            fields.push(label("Leave host and port empty for standard forward & HTTPS CONNECT MITM proxy mode. Set both to redirect all traffic to a fixed destination."))
                        }
                    },
                    2=>{
                        let mode = |caption: &'static str, choice| {
                            radio(caption,choice,Some(*cert),|v|send(A::Certificate(v))).size(15).text_size(13.5)
                        };
                        let mut fields = fields.push(note("Use HTTPS directly on this listener (TLS without CONNECT)",*tls,A::Tls))
                            .push(mode("Use a self-signed certificate", Cert::SelfSigned))
                            .push(mode("Generate CA-signed per-host certificates (recommended for MITM)", Cert::PerHost))
                            .push(row![mode("Generate CA-signed certificate with specific hostname",Cert::SpecificHostname),
                                field("Hostname or IP", hostname, |v| send(A::Hostname(v))).width(210)]
                                .spacing(12).align_y(Center))
                            .push(row![mode("Use a custom certificate (PKCS#12)",Cert::Custom),
                                btn("Select file ...", send(A::PickBundle))].spacing(12).align_y(Center));
                        if *cert == Cert::Custom {
                            if let Some(path) = &bundle.selected {
                                let name = path.file_name().unwrap_or_default().to_string_lossy();
                                fields = fields.push(label(format!("File  {}", name.chars().take(65).collect::<String>())));
                                fields = if bundle.pending.is_some() {
                                    fields.push(label("Loading certificate..."))
                                } else {
                                    fields.push(row![text_input("PKCS#12 password",bundle.password.0.as_str())
                                        .secure(true).size(13).width(275)
                                        .on_input(|v|send(A::Password(Password(Zeroizing::new(v)))))
                                        .on_submit(send(A::LoadBundle)),
                                        btn("Load",send(A::LoadBundle))].spacing(10).align_y(Center))
                                };
                            } else if let Some(leaf) = &bundle.loaded {
                                fields = fields.push(label(format!("Loaded for this session  ·  SHA-256  {}",leaf.fingerprint())).size(12));
                            } else {
                                fields = fields.push(label("Select a server certificate for this session (.p12 or .pfx)."));
                            }
                        }
                        if *cert != Cert::Custom || bundle.loaded.is_some() {
                            fields = fields.push(row![label("Public server certificate"),btn("Export DER",send(A::Export(false))),btn("Export PEM",send(A::Export(true))),
                                (!state.comparison.is_empty()).then(||label("Exported"))].spacing(8).align_y(Center));
                        }
                        fields
                    },
                    3=>fields.push(note("Use HTTPS for this listener",*tls,A::Tls))
                        .push(pick_list(["Default","TLS 1.2","TLS 1.3"],Some(if protocols.is_empty(){"Default"}else{protocols.as_str()}),|s|send(A::Protocols(if s=="Default"{String::new()}else{s.into()}))))
                        .push(label("Default accepts TLS 1.2 and TLS 1.3.")),
                    _=>fields.push(note("Support HTTP/2",*http2,A::Http2))
                        .push(note("Use HTTPS directly on this listener",*tls,A::Tls))
                        .push(label("HTTPS clients and CONNECT tunnels can negotiate HTTP/2 or HTTP/1.1. Plain HTTP and WebSockets use HTTP/1.1."))
                        .push(label("Full headers, cookies, query strings, and payloads are forwarded and editable live in Intercept.")),
                };
                buttons = buttons.push(cancel).push(primary("OK", send(A::Save)));
                (
                    if index.is_some() {
                        "Edit proxy listener"
                    } else {
                        "Add proxy listener"
                    },
                    container(fields)
                        .height(
                            if *page == 2 || (*page == 1 && *service_tls != ServiceTls::Off) {
                                320
                            } else if *page == 0 {
                                240
                            } else {
                                220
                            },
                        )
                        .into(),
                )
            }
            Dialog::Remove(i) => {
                buttons = buttons
                    .push(cancel)
                    .push(primary("Remove", send(A::ConfirmRemove(*i))));
                (
                    "Remove proxy listener",
                    label(format!(
                        "Stop and remove {}?",
                        self.store.proxy.listeners[*i].interface_label()
                    ))
                    .into(),
                )
            }
            Dialog::Regenerate => {
                buttons = buttons
                    .push(cancel)
                    .push(primary("Regenerate", send(A::ConfirmRegenerate)));
                ("Regenerate CA certificate",label("CA-signed listeners will use a new local CA. Their clients will need the new public CA. Self-signed and custom listeners keep their certificates.").into())
            }
            Dialog::Certificates => {
                let identity = state.runtime.current_identity()?;
                let digest = identity.fingerprint();
                let spki = identity.spki_fingerprint();
                let mut panel = column![
                    bold("Kibo CA Certificate"),
                    label("For a test browser, export the public CA as kibo-ca.der. Check the SHA-256 fingerprint before trusting it. Keep the private key bundle separate."),
                    bold("SHA-256 fingerprint"),
                    label(digest.clone()).font(iced::Font::MONOSPACE).size(12),
                    bold("SPKI pin (Chromium --ignore-certificate-errors-spki-list)"),
                    label(spki.clone()).font(iced::Font::MONOSPACE).size(12),
                    row![
                        btn("Export CA (DER)", send(A::Export(false))),
                        btn("Export CA (PEM)", send(A::Export(true))),
                        btn("Export key (DER)", send(A::ExportCaKeyDer)),
                        btn("Compare public CA", send(A::Compare)),
                    ].spacing(8),
                    hline(),
                    bold("PKCS#12 CA bundle (certificate + private key)"),
                    row![
                        text_input("PKCS#12 password (optional)", state.ca_password.0.as_str())
                            .secure(true)
                            .size(13)
                            .width(220)
                            .on_input(|v| send(A::CaPassword(Password(Zeroizing::new(v))))),
                        btn("Export PKCS#12", send(A::ExportCaPkcs12)),
                        btn("Choose PKCS#12 ...", send(A::PickCaPkcs12)),
                    ].spacing(8).align_y(Center),
                ]
                .spacing(10);
                if let Some(path) = &state.ca_import_path {
                    let name = path.file_name().unwrap_or_default().to_string_lossy();
                    panel = panel.push(
                        row![
                            label(format!(
                                "Selected: {}",
                                name.chars().take(48).collect::<String>()
                            )),
                            space().width(Fill),
                            primary("Import CA", send(A::ImportCaPkcs12)),
                        ]
                        .spacing(8)
                        .align_y(Center),
                    );
                }
                let cert_name = state
                    .ca_cert_file
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "No certificate selected".into());
                let key_name = state
                    .ca_key_file
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "No private key selected".into());
                let can_import_pair = state.ca_cert_file.is_some() && state.ca_key_file.is_some();
                panel = panel
                    .push(hline())
                    .push(bold("Import CA from separate DER / PEM files"))
                    .push(
                        row![
                            btn("Choose cert ...", send(A::PickCaCertFile)),
                            label(cert_name).size(12).width(Fill),
                            btn("Choose key ...", send(A::PickCaKeyFile)),
                            label(key_name).size(12).width(Fill),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    )
                    .push(
                        row![
                            space().width(Fill),
                            control(
                                container(bold("Import cert + key")).padding([4, 10]),
                                M::Ignore,
                                ACCENT,
                            )
                            .on_press_maybe(can_import_pair.then(|| send(A::ImportCaCertAndKey))),
                        ]
                        .align_y(Center),
                    );
                if !state.comparison.is_empty() {
                    panel = panel.push(label(&state.comparison));
                }
                buttons = buttons
                    .push(btn("Copy SHA-256", M::Copy(digest)))
                    .push(btn("Copy SPKI", M::Copy(spki)))
                    .push(primary("Close", send(A::Close)));
                ("Import / export CA certificate", panel.into())
            }
            Dialog::Rule { side, index, rule } => {
                let items = if *side == 0 {
                    REQUEST_ITEMS
                } else {
                    RESPONSE_ITEMS
                };
                let first = *index == Some(0)
                    || (index.is_none() && self.store.proxy.rules[*side].is_empty());
                let choices = ProxyRule::relationships_for(&rule.match_item, *side == 1);
                let operator_view: View<'_> = if first {
                    label("First rule in chain (operator not used)").into()
                } else {
                    pick_list(["or", "and"], Some(rule.boolean_op.as_str()), |v| {
                        send(A::Operator(v.into()))
                    })
                    .into()
                };
                let mut panel = column![
                    row![bold("Operator").width(140), operator_view].align_y(Center),
                    row![
                        bold("Match type").width(140),
                        pick_list(items, Some(rule.match_item.as_str()), |v| send(A::Item(
                            v.into()
                        )))
                    ]
                    .align_y(Center),
                    row![
                        bold("Relationship").width(140),
                        pick_list(choices, Some(rule.relationship.as_str()), |v| send(
                            A::Relationship(v.into())
                        ))
                    ]
                    .align_y(Center)
                ]
                .spacing(10);
                if needs_condition(rule) {
                    panel = panel.push(
                        row![
                            bold("Condition").width(140),
                            field("Condition", &rule.condition, |s| send(A::Condition(s)))
                                .on_submit(send(A::Save))
                        ]
                        .align_y(Center),
                    );
                }
                buttons = buttons.push(cancel).push(primary("OK", send(A::Save)));
                (
                    if index.is_some() {
                        "Edit interception rule"
                    } else {
                        "Add interception rule"
                    },
                    panel.into(),
                )
            }
        };
        let mut panel = column![
            row![
                title(title_text),
                space().width(Fill),
                link("×", send(A::Close))
            ],
            hline(),
            content
        ]
        .spacing(14);
        if !state.error.is_empty() {
            panel = panel.push(label(&state.error).color(self.warning_color()));
        }
        let panel = paper(
            paper(panel.push(buttons), WHITE).padding(17).width(635),
            LINE,
        )
        .padding(1);
        Some(opaque(container(opaque(panel)).center(Fill).style(|_| {
            container::Style::default().background(Color::BLACK.scale_alpha(0.26))
        })))
    }
}

impl App {
    pub(crate) fn logging_picker(&self) -> View<'static> {
        use kibo::core::history_filter::ProxyLogging;
        pick_list(
            [ProxyLogging::All, ProxyLogging::InScope, ProxyLogging::Off],
            Some(self.project.proxy_logging),
            |mode| M::Settings(Event::ProxyLogging(mode)),
        )
        .text_size(13)
        .padding([4, 8])
        .into()
    }

    pub(crate) fn proxy_history_summary(&self) -> String {
        let runtime = &self.settings.proxy.runtime;
        let policy = runtime.policy_skips();
        let cap = runtime.missed();
        let not_recorded = policy.total() + cap;
        let mut text = format!(
            "{} HTTP · {} WebSocket · {not_recorded} not recorded",
            runtime.recorded(),
            runtime.recorded_frames(),
        );
        if not_recorded > 0 {
            text.push_str(&format!(
                " ({} off, {} out of scope, {cap} capacity)",
                policy.off, policy.out_of_scope
            ));
        }
        if self.project.proxy_logging == ProxyLogging::Off {
            text.push_str(" · Logging off");
        } else if self.project.proxy_logging == ProxyLogging::InScope
            && !self.project.scope.has_enabled_include()
        {
            text.push_str(" · No target scope");
        } else {
            if runtime.recorded() >= MAX_LOCAL_ROWS {
                text.push_str(" · HTTP full");
            }
            if runtime.recorded_frames() >= MAX_LOCAL_ROWS {
                text.push_str(" · WebSocket full");
            }
        }
        text
    }

    pub(in crate::settings) fn listener_edit_warning(&self) -> Option<View<'static>> {
        let drafts = self.live_intercept_edit_label()?;
        Some(label(format!(
            "Intercept has {drafts}. Stopping a listener discards its drafts. Use Save item in Intercept to keep a copy."
        )).color(self.settings.warning_color()).into())
    }

    pub(crate) fn listener_web_links(&self, port: u16) -> View<'static> {
        match self.settings.listener_page_url(port) {
            Ok(url) => row![
                link(format!("{url}/"), M::OpenListener(port)),
                link("Download DER", M::OpenListenerCertificate(port)),
                link("Copy DER URL", M::Copy(format!("{url}/cert/der"))),
            ]
            .spacing(10)
            .into(),
            Err(reason) => label(reason).size(12).into(),
        }
    }

    pub(crate) fn listener_panel(&self) -> View<'_> {
        let settings = &self.settings;
        let state = &settings.proxy;
        let mut list = column![].spacing(5);
        for (i, cfg) in settings.store.proxy.listeners.iter().enumerate() {
            let server = state.runtime.active().get(&cfg.port);
            let port = server.map_or(cfg.port, Server::port);
            let url = settings.listener_url(port);
            let running = url.is_some();
            let mut line = row![
                toggler(running)
                    .label("Running")
                    .size(16)
                    .text_size(13)
                    .on_toggle(move |on| send(A::Running(i, on))),
                label(endpoint_url(cfg, port)),
                space().width(Fill),
            ]
            .spacing(14)
            .align_y(Center);
            if let Some(url) = url {
                line = line
                    .push(btn("Proxied browser", M::LaunchProxiedBrowser(port)))
                    .push(btn("Copy URL", M::Copy(url)));
            } else if cfg.running {
                line = line.push(btn("Disable on startup", send(A::Running(i, false))));
            }
            let mut item = column![line].spacing(4);
            if running {
                item = item.push(self.listener_web_links(port));
            }
            if let Some((protocol, at)) = server.and_then(Server::last_proxy_check) {
                item = item.push(label(format!(
                    "Last {protocol} proxy check on port {port} at {}",
                    at.with_timezone(&chrono::Local).format("%H:%M:%S")
                )));
            }
            if let Some(error) = state.runtime.failure(cfg.port) {
                item = item.push(label(error).color(settings.warning_color()));
            }
            list = list.push(paper(item, BG).padding(8).width(Fill));
        }
        if settings.store.proxy.listeners.is_empty() {
            list = list.push(label("Add a local listener in Proxy settings."));
        }
        let mut panel = column![
            row![
                title("Proxy listeners").size(16),
                space().width(Fill),
                label(settings.listener_status()).size(12),
                label(format!("{} running", state.runtime.active().len())),
            ]
            .spacing(10)
            .align_y(Center),
            list,
            state.runtime.fallback_port().map(|port|label(format!("Port {DEFAULT_PORT} is busy. Using {port} until this listener stops."))),
            row![bold("Proxy history logging"),self.logging_picker(),space().width(Fill),
                link(format!("{} HTTP",state.runtime.recorded()), M::Page(1)),link(format!("{} WS",state.runtime.recorded_frames()), M::Page(2))].align_y(Center).spacing(10),
            label("Proxy history records full HTTP requests, responses, headers, cookies, payloads, and WebSocket messages passing through active listeners."),
            row![link("HTTP history", M::Page(1)),link("WebSockets history", M::Page(2)),link("Match and replace",M::Page(3))].spacing(16),
        ].spacing(12);
        if state.runtime.recorded() >= MAX_LOCAL_ROWS {
            panel = panel.push(
                label("HTTP history is full. Existing WebSockets can still record messages.")
                    .color(settings.warning_color()),
            );
        } else if self.project.proxy_logging == kibo::core::history_filter::ProxyLogging::InScope
            && !self.project.scope.has_enabled_include()
        {
            panel = panel.push(
                row![
                    label("No target scope defined. Local requests will be skipped."),
                    link("Target scope", M::Go(Tab::Target, 1))
                ]
                .spacing(10),
            );
        }
        if state.runtime.recorded_frames() >= MAX_LOCAL_ROWS {
            panel = panel.push(
                label("WebSocket history is full. Delete local messages to resume recording.")
                    .color(settings.warning_color()),
            );
        }
        let skipped = state.runtime.history_skips();
        for (count, reason) in [
            (skipped.buffer, "temporary buffer full"),
            (skipped.http_limit, "HTTP history limit"),
            (skipped.frame_limit, "WebSocket history limit"),
        ] {
            if count != 0 {
                panel = panel.push(
                    label(format!("{count} skipped · {reason}")).color(settings.warning_color()),
                );
            }
        }
        let policy = state.runtime.policy_skips();
        for (count, reason) in [
            (policy.off, "logging off"),
            (policy.out_of_scope, "out of scope"),
        ] {
            if count != 0 {
                panel = panel.push(label(format!("{count} not recorded · {reason}")));
            }
        }
        let failed = settings
            .store
            .proxy
            .listeners
            .iter()
            .any(|c| state.runtime.failure(c.port).is_some());
        if !failed && !state.listener_error.is_empty() {
            panel = panel.push(label(&state.listener_error).color(settings.warning_color()));
        }
        if let Some(warning) = self.listener_edit_warning() {
            panel = panel.push(warning);
        }
        panel = panel.push(
            row![
                btn("Proxy settings", Page::Proxy.open()),
                failed.then(|| btn("Retry failed", send(A::RetryFailed))),
                (!state.runtime.active().is_empty()).then(|| btn("Stop all", send(A::StopAll))),
                space().width(Fill),
                primary("Close", M::Dismiss)
            ]
            .spacing(8),
        );
        container(scrollable(panel).height(Length::Shrink))
            .width((self.width / self.zoom - 60.).clamp(320., 740.))
            .max_height((self.height / self.zoom - 75.).max(200.))
            .into()
    }
}

impl Settings {
    pub(crate) fn intercept_startup_controls(&self) -> View<'_> {
        let mut list = column![].spacing(7);
        for (value, name) in [
            (InterceptStart::Always, "Always enable interception"),
            (InterceptStart::Never, "Always disable interception"),
            (InterceptStart::Restore, "Restore the previous state"),
        ] {
            list = list.push(
                radio(name, value, Some(self.store.current.intercept_start), |v| {
                    M::Settings(Event::Change(Change::InterceptStartup(v)))
                })
                .size(16)
                .text_size(13),
            );
        }
        let state = if self.intercept_at_startup() {
            "on"
        } else {
            "off"
        };
        list.push(label(format!("Intercept at next startup: {state}")))
            .into()
    }
}
