//! One menu per settings section. Runtime handles and certificate material stay in memory.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Listeners,
    Request,
    Response,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Listener {
    port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bind: Option<Bind>,
    #[serde(default)]
    address: Option<IpAddr>,
    local_service: u16,
    #[serde(default)]
    service_address: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    redirect_host: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    invisible: bool,
    #[serde(default)]
    service_tls: ServiceTls,
    https: bool,
    #[serde(default)]
    http2: bool,
    protocols: String,
    #[serde(default)]
    signing: Cert,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    hostname: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "section", deny_unknown_fields)]
enum Snapshot {
    Listeners {
        items: Vec<Listener>,
    },
    Request {
        enabled: bool,
        rules: Vec<ProxyRule>,
        fix_newlines: bool,
        update_length: bool,
    },
    Response {
        #[serde(default = "response_length_default")]
        update_length: bool,
        enabled: bool,
        rules: Vec<ProxyRule>,
    },
}

fn response_length_default() -> bool {
    true
}

impl Section {
    pub(super) fn title(self) -> &'static str {
        match self {
            Self::Listeners => "Proxy listeners",
            Self::Request => "Request interception rules",
            Self::Response => "Response interception rules",
        }
    }
    fn snapshot(self, cfg: &Config) -> Snapshot {
        match self {
            Self::Listeners => Snapshot::Listeners {
                items: cfg
                    .listeners
                    .iter()
                    .map(|l| Listener {
                        port: l.port,
                        bind: (l.bind == Bind::All).then_some(Bind::All),
                        address: l.bind_host().parse().ok(),
                        local_service: l.redirect_port,
                        service_address: l.redirect_host.parse().ok(),
                        redirect_host: if l.redirect_host.parse::<IpAddr>().is_ok() {
                            String::new()
                        } else {
                            l.redirect_host.clone()
                        },
                        invisible: l.invisible && l.redirect_port == 0,
                        service_tls: l.service_tls,
                        https: l.force_tls,
                        http2: l.http2,
                        protocols: l.tls_protocols.clone(),
                        signing: l.cert,
                        hostname: if l.cert == Cert::SpecificHostname {
                            l.cert_hostname.clone()
                        } else {
                            String::new()
                        },
                    })
                    .collect(),
            },
            Self::Request => Snapshot::Request {
                enabled: cfg.enabled[0],
                rules: cfg.rules[0].clone(),
                fix_newlines: cfg.fix_newlines,
                update_length: cfg.update_length,
            },
            Self::Response => Snapshot::Response {
                enabled: cfg.enabled[1],
                update_length: cfg.update_response_length,
                rules: cfg.rules[1].clone(),
            },
        }
    }
    pub(super) fn serialize(self, cfg: &Config) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec_pretty(&self.snapshot(cfg))?)
    }
}

impl State {
    pub(super) fn replace_section(
        &mut self,
        cfg: &mut Config,
        section: Section,
        data: Option<&[u8]>,
    ) -> Result<()> {
        let input = match data {
            Some(bytes) => serde_json::from_slice(bytes)?,
            None => section.snapshot(&Config::default()),
        };
        match (section, input) {
            (Section::Listeners, Snapshot::Listeners { items }) => {
                let listeners: Vec<_> = items
                    .into_iter()
                    .map(|l| {
                        let mut entry = initial(l.port);
                        if data.is_none() && l.port == DEFAULT_PORT {
                            entry.explicit_port = false;
                        }
                        if l.bind == Some(Bind::All) {
                            entry.bind = Bind::All;
                            entry.bind_address.clear();
                        } else {
                            set_address(&mut entry, l.address.unwrap_or(IPV4));
                        }
                        entry.force_tls = l.https;
                        entry.service_tls = l.service_tls;
                        entry.http2 = l.http2;
                        entry.tls_protocols = l.protocols;
                        entry.cert = l.signing;
                        if l.signing == Cert::SpecificHostname {
                            entry.cert_hostname = l.hostname;
                        }
                        if l.local_service != 0 {
                            entry.redirect_host = if !l.redirect_host.trim().is_empty() {
                                l.redirect_host.trim().to_string()
                            } else {
                                l.service_address.unwrap_or(IPV4).to_string()
                            };
                            entry.redirect_port = l.local_service;
                            entry.invisible = true;
                        } else if !l.redirect_host.trim().is_empty() {
                            entry.redirect_host = l.redirect_host.trim().to_string();
                            entry.invisible = l.invisible;
                        } else {
                            entry.invisible = l.invisible;
                        }
                        // A section file never grants trust to a new destination.
                        if let Some(current) = cfg.listeners.iter().find(|c| {
                            c.port == entry.port
                                && c.redirect_host == entry.redirect_host
                                && c.redirect_port == entry.redirect_port
                                && c.service_tls == entry.service_tls
                        }) {
                            entry.service_ca.clone_from(&current.service_ca);
                        }
                        // A section import may keep a running socket, never start a new one.
                        entry.running = data.is_none()
                            || (entry.cert != Cert::Custom
                                && self.runtime.active().contains_key(&entry.port));
                        entry
                    })
                    .collect();
                self.runtime.validate_listeners(&listeners)?;
                if self.runtime.active().keys().any(|port| {
                    let current = cfg.listeners.iter().find(|c| c.port == *port);
                    current != listeners.iter().find(|c| c.port == *port)
                }) {
                    return Err(
                        "Stop the affected listeners before replacing their settings.".into(),
                    );
                }
                self.runtime.clear_failures();
                cfg.listeners = listeners;
                self.selected = 0;
            }
            (
                Section::Request,
                Snapshot::Request {
                    enabled,
                    rules,
                    fix_newlines,
                    update_length,
                },
            ) => {
                InterceptionSettings::validate_rules(&rules, false)?;
                cfg.rules[0] = rules;
                cfg.enabled[0] = enabled;
                cfg.fix_newlines = fix_newlines;
                cfg.update_length = update_length;
                self.rule[0] = 0;
            }
            (
                Section::Response,
                Snapshot::Response {
                    enabled,
                    rules,
                    update_length,
                },
            ) => {
                InterceptionSettings::validate_rules(&rules, true)?;
                cfg.rules[1] = rules;
                cfg.enabled[1] = enabled;
                cfg.update_response_length = update_length;
                self.rule[1] = 0;
            }
            _ => return Err(format!("Choose a settings file for {}.", section.title()).into()),
        }
        Ok(())
    }
}

impl Settings {
    pub(super) fn section_file(&mut self, section: Section, save: bool) -> kibo::Result<()> {
        let dialog = rfd::FileDialog::new().add_filter("Kibo settings", &["json"]);
        if save {
            let name = section.title().to_ascii_lowercase().replace(' ', "-");
            if let Some(path) = dialog
                .set_file_name(format!("kibo-{name}.json"))
                .save_file()
            {
                let bytes = section
                    .serialize(&self.store.proxy)
                    .map_err(|e| e.to_string())?;
                kibo::save_local(&path, &bytes)?;
                self.notice = format!("Saved {}.", section.title());
            }
        } else if let Some(path) = dialog.pick_file() {
            let bytes = kibo::read_local(&path)?;
            self.proxy
                .replace_section(&mut self.store.proxy, section, Some(&bytes))
                .map_err(|e| e.to_string())?;
            self.notice = format!("Loaded {}.", section.title());
            if section == Section::Listeners || !self.store.proxy.project_interception_active() {
                self.persist();
            }
        }
        Ok(())
    }
}
