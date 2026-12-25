//! Proxy page. Only listener definitions and rule preferences belong on disk.
mod section;
#[cfg(test)]
mod tests;
pub(super) mod view;
use section::Section;

use super::*;
use Action as A;
use kibo::core::history_filter::ProxyLogging;
#[cfg(test)]
use kibo::proxy::local_listener::IPV6;
use kibo::proxy::{
    intercept_exclusion,
    local_listener::{self, CustomCertificate, IPV4, Listeners, MAX_LOCAL_ROWS, Server, ServiceCa},
    proxy_listener::{Bind, Cert, DEFAULT_PORT, ProxyListener, ServiceTls},
    proxy_rule::{InterceptionSettings, ProxyRule, ReviewRules},
};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, sync::Arc};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn endpoint_url(cfg: &ProxyListener, port: u16) -> String {
    let scheme = if cfg.force_tls { "https" } else { "http" };
    format!("{scheme}://{}:{port}", local_listener::local_host(cfg))
}

fn set_address(listener: &mut ProxyListener, address: IpAddr) {
    if address != IPV4 {
        listener.bind = Bind::Specific;
        listener.bind_address = address.to_string();
    }
}

fn initial(port: u16) -> ProxyListener {
    ProxyListener {
        running: false,
        ..ProxyListener::with_port(port)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Config {
    // Retain the user's defaults while a disk project's settings are active.
    #[serde(skip)]
    user_interception: Option<InterceptionSettings>,
    #[serde(rename = "start_default", skip_serializing)]
    legacy_start_default: Option<bool>,
    pub(crate) listeners: Vec<ProxyListener>,
    pub(super) rules: [Vec<ProxyRule>; 2],
    enabled: [bool; 2],
    fix_newlines: bool,
    update_length: bool,
    update_response_length: bool,
    websocket_review: local_listener::WebSocketReview,
    #[serde(rename = "intercept_start", skip_serializing)]
    pub(super) legacy_intercept_start: Option<InterceptStart>,
    pub(super) last_intercept: bool,
}
impl Default for Config {
    fn default() -> Self {
        let options = InterceptionSettings::default();
        Self {
            user_interception: None,
            legacy_start_default: None,
            listeners: vec![ProxyListener::default()],
            rules: options.rules,
            enabled: options.enabled,
            fix_newlines: options.fix_newlines,
            update_length: options.update_length,
            update_response_length: options.update_response_length,
            websocket_review: options.websocket_review,
            legacy_intercept_start: None,
            last_intercept: false,
        }
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InterceptStart {
    Always,
    #[default]
    Never,
    Restore,
}

#[derive(Default)]
pub(super) struct State {
    runtime: Listeners,
    listener_error: String,
    pub(super) selected: usize,
    pub(super) rule: [usize; 2],
    dialog: Option<Dialog>,
    error: String,
    comparison: String,
    ca_import_path: Option<std::path::PathBuf>,
    ca_cert_file: Option<std::path::PathBuf>,
    ca_key_file: Option<std::path::PathBuf>,
    ca_password: Password,
    expanded: [bool; 3],
}

#[derive(Clone, Default)]
pub struct Password(Zeroizing<String>);

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<hidden>")
    }
}

#[derive(Default)]
struct Bundle {
    selected: Option<std::path::PathBuf>,
    password: Password,
    pending: Option<Arc<()>>,
    loaded: Option<CustomCertificate>,
}

enum Dialog {
    Menu(Section),
    Reset(Section),
    Listener {
        index: Option<usize>,
        page: usize,
        bind_mode: Bind,
        bind_address: String,
        local_addresses: Vec<String>,
        address: IpAddr,
        port: String,
        explicit_port: bool,
        service: IpAddr,
        redirect_host: String,
        invisible: bool,
        service_tls: ServiceTls,
        service_ca: Option<ServiceCa>,
        upstream: String,
        tls: bool,
        http2: bool,
        cert: Cert,
        bundle: Bundle,
        hostname: String,
        protocols: String,
        start: bool,
    },
    Rule {
        side: usize,
        index: Option<usize>,
        rule: ProxyRule,
    },
    Remove(usize),
    Certificates,
    Regenerate,
}

#[derive(Debug, Clone)]
pub enum Action {
    Expand(Section),
    WebSocketReview(local_listener::WebSocketReview),
    EnableListeners,
    RetryFailed,
    StopAll,
    Menu(Section),
    Reset(Section),
    Restore,
    File(Section, bool),
    Select(usize),
    Running(usize, bool),
    ToggleHttp2(usize, bool),
    Listener(bool),
    Remove,
    ConfirmRemove(usize),
    Tab(usize),
    BindMode(Bind),
    BindAddress(String),
    #[cfg(test)]
    Address(IpAddr),
    #[cfg(test)]
    Service(IpAddr),
    RedirectHost(String),
    Invisible(bool),
    VerifyService(ServiceTls),
    PickServiceCa,
    ClearServiceCa,
    Port(String),
    FreePort,
    Upstream(String),
    Tls(bool),
    Http2(bool),
    Certificate(Cert),
    PickBundle,
    Password(Password),
    LoadBundle,
    BundleLoaded(Arc<()>, std::result::Result<CustomCertificate, String>),
    Hostname(String),
    Protocols(String),
    Start(bool),
    Certificates,
    Export(bool),
    ExportCaKeyDer,
    PickCaCertFile,
    PickCaKeyFile,
    ImportCaCertAndKey,
    PickCaPkcs12,
    CaPassword(Password),
    ImportCaPkcs12,
    ExportCaPkcs12,
    Compare,
    Regenerate,
    ConfirmRegenerate,
    Test(usize),
    Enable(usize, bool),
    FixNewlines(bool),
    UpdateLength(bool),
    UpdateResponseLength(bool),
    SelectRule(usize, usize),
    ToggleRule(usize, usize, bool),
    Move(usize, bool),
    Rule(usize, bool),
    RemoveRule(usize),
    Operator(String),
    Item(String),
    Relationship(String),
    Condition(String),
    Save,
    Close,
}

impl State {
    pub(super) fn load_bundle(&mut self) -> Task<M> {
        let Some(Dialog::Listener {
            cert: Cert::Custom,
            bundle,
            ..
        }) = &mut self.dialog
        else {
            return Task::none();
        };
        let Some(path) = bundle.selected.clone() else {
            self.error = "Choose a PKCS#12 file first.".into();
            return Task::none();
        };
        if bundle.pending.is_some() {
            return Task::none();
        }
        self.error.clear();
        let ticket = Arc::new(());
        bundle.pending = Some(ticket.clone());
        let password = std::mem::take(&mut bundle.password);
        Task::perform(
            async move {
                kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "ui-settings-proxy-io",
                    move || {
                    CustomCertificate::load(&path, &password.0).map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|_| Err("Could not read the PKCS#12 file.".into()))
            },
            move |result| M::Settings(Event::Proxy(A::BundleLoaded(ticket.clone(), result))),
        )
    }

    fn save(&mut self, cfg: &mut Config) -> Result<()> {
        match &self.dialog {
            Some(Dialog::Listener {
                index,
                bind_mode,
                bind_address,
                address,
                port,
                explicit_port,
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
                ..
            }) => {
                let parse = |value: &str| {
                    value
                        .trim()
                        .parse::<u16>()
                        .ok()
                        .filter(|&p| p != 0)
                        .ok_or("Enter a port from 1 to 65535.")
                };
                let parsed_port = parse(port)?;
                let mut next = initial(parsed_port);
                next.explicit_port = *explicit_port || parsed_port != DEFAULT_PORT;
                match *bind_mode {
                    Bind::Loopback => set_address(&mut next, *address),
                    Bind::All => {
                        next.bind = Bind::All;
                        next.bind_address.clear();
                    }
                    Bind::Specific => {
                        let ip: IpAddr = bind_address
                            .trim()
                            .parse()
                            .map_err(|_| "Enter a valid IPv4 or IPv6 bind address.")?;
                        if ip == IPV4 {
                            next.bind = Bind::Loopback;
                            next.bind_address.clear();
                        } else {
                            next.bind = Bind::Specific;
                            next.bind_address = ip.to_string();
                        }
                    }
                }
                let redir_host = redirect_host.trim();
                if !upstream.trim().is_empty() {
                    next.redirect_host = if redir_host.is_empty() {
                        service.to_string()
                    } else {
                        redir_host.to_string()
                    };
                    next.redirect_port = parse(upstream)?;
                    next.invisible = true;
                } else {
                    next.redirect_host = redir_host.to_string();
                    next.invisible = *invisible;
                }
                next.service_tls = *service_tls;
                if *service_tls != ServiceTls::Off {
                    next.service_ca = Some(
                        service_ca
                            .clone()
                            .ok_or("Choose the local service CA under Request handling.")?,
                    );
                }
                next.force_tls = *tls;
                next.http2 = *http2;
                next.cert = *cert;
                if *cert == Cert::Custom {
                    if !*tls {
                        return Err("Enable HTTPS to use a custom certificate.".into());
                    }
                    next.custom = Some(
                        bundle
                            .loaded
                            .clone()
                            .ok_or("Load a PKCS#12 file under Certificate before saving.")?,
                    );
                }
                if *cert == Cert::SpecificHostname {
                    next.cert_hostname.clone_from(hostname);
                }
                next.tls_protocols = protocols.clone();
                // Custom PKCS#12 credentials only exist until the application exits.
                next.running = *start && next.cert != Cert::Custom;
                let row = index.unwrap_or(cfg.listeners.len());
                let mut listeners = cfg.listeners.clone();
                let old = if let Some(c) = listeners.get_mut(row) {
                    Some(std::mem::replace(c, next.clone()))
                } else {
                    listeners.push(next.clone());
                    None
                };
                // Bind before replacing a working listener, so failures are reversible.
                let running = *start;
                if running {
                    self.runtime.apply_edit(&next, &listeners)?;
                } else {
                    self.runtime.validate_listeners(&listeners)?;
                }
                if let Some(old) = old
                    && (!running || old.port != next.port)
                {
                    self.runtime.stop(old.port);
                }
                self.selected = row;
                cfg.listeners = listeners;
            }
            Some(Dialog::Rule { side, index, rule }) => {
                if rule.relationship.contains("match") {
                    regex::Regex::new(&rule.condition)?;
                }
                let rules = &mut cfg.rules[*side];
                self.rule[*side] = index.unwrap_or(rules.len());
                if let Some(i) = index {
                    rules[*i] = rule.clone()
                } else {
                    rules.push(rule.clone())
                }
            }
            _ => return Ok(()),
        }
        self.dialog = None;
        Ok(())
    }

    fn update(&mut self, cfg: &mut Config, action: Action) -> Result<bool> {
        self.error.clear();
        match action {
            A::WebSocketReview(rules) => {
                cfg.websocket_review = rules;
                return Ok(true);
            }
            A::StopAll => {
                self.runtime.stop_all();
                let changed = cfg.listeners.iter().any(|c| c.running);
                for c in &mut cfg.listeners {
                    c.running = false;
                }
                return Ok(changed);
            }
            A::EnableListeners | A::RetryFailed => {
                let result = if matches!(action, A::RetryFailed) {
                    self.runtime.retry_failed(&cfg.listeners)
                } else {
                    self.runtime.start_all(&cfg.listeners)
                };
                if let Err(error) = result {
                    self.listener_error = error.to_string();
                }
                let mut changed = false;
                for c in &mut cfg.listeners {
                    if self.runtime.active().contains_key(&c.port)
                        && !c.running
                        && c.cert != Cert::Custom
                    {
                        c.running = true;
                        changed = true;
                    }
                }
                return Ok(changed);
            }
            A::Expand(part) => self.expanded[part as usize] ^= true,
            A::Menu(part) => self.dialog = Some(Dialog::Menu(part)),
            A::Reset(part) => self.dialog = Some(Dialog::Reset(part)),
            A::Restore => {
                if let Some(Dialog::Reset(section)) = self.dialog {
                    self.replace_section(cfg, section, None)?;
                    self.dialog = None;
                    return Ok(true);
                }
            }
            A::Select(i) => self.selected = i,
            A::Running(i, running) => {
                let Some(c) = cfg.listeners.get(i) else {
                    return Ok(false);
                };
                self.selected = i;
                if running {
                    self.runtime.start(c, &cfg.listeners)?;
                } else {
                    self.runtime.stop(c.port);
                }
                let restore = running && c.cert != Cert::Custom;
                if c.running != restore {
                    cfg.listeners[i].running = restore;
                    return Ok(true);
                }
            }
            A::ToggleHttp2(i, on) => {
                let Some(existing) = cfg.listeners.get(i) else {
                    return Ok(false);
                };
                self.selected = i;
                if existing.http2 == on {
                    return Ok(false);
                }
                let mut listeners = cfg.listeners.clone();
                listeners[i].http2 = on;
                if self.runtime.active().contains_key(&listeners[i].port) {
                    self.runtime.apply_edit(&listeners[i], &listeners)?;
                }
                cfg.listeners = listeners;
                return Ok(true);
            }
            A::Listener(add) => {
                let index = (!add).then_some(self.selected);
                let c = if let Some(i) = index {
                    let Some(c) = cfg.listeners.get(i) else {
                        return Ok(false);
                    };
                    c.clone()
                } else {
                    // Keep 8080 as the saved preference when adding the default.
                    // Additional listeners need an immediately available port.
                    let reserved = cfg
                        .listeners
                        .iter()
                        .any(|c| c.port == DEFAULT_PORT || c.redirect_port == DEFAULT_PORT);
                    if reserved {
                        initial(self.runtime.find_free_port(IPV4, &cfg.listeners, None)?)
                    } else {
                        ProxyListener {
                            running: false,
                            ..ProxyListener::default()
                        }
                    }
                };
                self.comparison.clear();
                let parsed_bind: IpAddr = c.bind_host().parse().unwrap_or(IPV4);
                let local_addresses = kibo::proxy::local_addresses::all();
                self.dialog = Some(Dialog::Listener {
                    index,
                    page: 0,
                    bind_mode: c.bind,
                    bind_address: c.bind_host().to_owned(),
                    local_addresses,
                    address: parsed_bind,
                    port: c.port.to_string(),
                    explicit_port: c.explicit_port || c.port != DEFAULT_PORT,
                    service: c.redirect_host.parse().unwrap_or(IPV4),
                    redirect_host: c.redirect_host.clone(),
                    invisible: c.invisible,
                    service_tls: c.service_tls,
                    service_ca: c.service_ca,
                    upstream: if c.redirect_port == 0 {
                        String::new()
                    } else {
                        c.redirect_port.to_string()
                    },
                    tls: c.force_tls,
                    http2: c.http2,
                    cert: c.cert,
                    bundle: Bundle {
                        loaded: c.custom,
                        ..Bundle::default()
                    },
                    hostname: if c.cert_hostname.trim().is_empty() {
                        "localhost".to_owned()
                    } else {
                        c.cert_hostname
                    },
                    protocols: c.tls_protocols,
                    start: add
                        || self.runtime.active().contains_key(&c.port)
                        || self.runtime.failure(c.port).is_some(),
                });
            }
            A::Remove => {
                if self.selected < cfg.listeners.len() {
                    self.dialog = Some(Dialog::Remove(self.selected))
                }
            }
            A::ConfirmRemove(i) => {
                if matches!(self.dialog,Some(Dialog::Remove(id)) if id==i) {
                    self.runtime.stop(cfg.listeners.remove(i).port);
                    self.selected = i.min(cfg.listeners.len().saturating_sub(1));
                    self.dialog = None;
                    return Ok(true);
                }
            }
            A::Certificates => {
                self.comparison.clear();
                self.ca_import_path = None;
                self.ca_cert_file = None;
                self.ca_key_file = None;
                self.ca_password = Password::default();
                self.runtime.identity()?;
                self.dialog = Some(Dialog::Certificates);
            }
            A::ExportCaKeyDer => {
                if let Some(mut path) = rfd::FileDialog::new()
                    .add_filter("CA private key (PKCS#8 DER)", &["der"])
                    .set_file_name("kibo-ca-key.der")
                    .save_file()
                {
                    if path.extension().is_none() {
                        path.set_extension("der");
                    }
                    self.runtime.export_ca_key_der(&path)?;
                    self.comparison =
                        format!("Exported CA private key (owner-only) to {}", path.display());
                }
            }
            A::PickCaCertFile => {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("CA certificate (DER or PEM)", &["der", "pem", "cer", "crt"])
                    .pick_file()
                {
                    self.ca_cert_file = Some(path);
                    self.comparison.clear();
                }
            }
            A::PickCaKeyFile => {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("CA private key (DER or PEM)", &["der", "pem", "key"])
                    .pick_file()
                {
                    self.ca_key_file = Some(path);
                    self.comparison.clear();
                }
            }
            A::ImportCaCertAndKey => {
                let cert_path = self
                    .ca_cert_file
                    .clone()
                    .ok_or("Choose a CA certificate file (.der or .pem) first.")?;
                let key_path = self
                    .ca_key_file
                    .clone()
                    .ok_or("Choose a CA private key file (.der or .pem) first.")?;
                if cert_path.metadata()?.len() > 1024 * 1024
                    || key_path.metadata()?.len() > 1024 * 1024
                {
                    return Err("Certificate or private key file exceeds 1 MiB.".into());
                }
                let cert_bytes = std::fs::read(&cert_path)?;
                let key_bytes = std::fs::read(&key_path)?;
                self.runtime
                    .import_ca_files(&cert_bytes, &key_bytes, &cfg.listeners)?;
                self.ca_cert_file = None;
                self.ca_key_file = None;
                let digest = self.runtime.identity()?.fingerprint();
                self.comparison = format!("Imported CA from certificate + key\n{digest}");
            }
            A::PickCaPkcs12 => {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("PKCS#12 CA bundle", &["p12", "pfx"])
                    .pick_file()
                {
                    self.ca_import_path = Some(path);
                    self.ca_password = Password::default();
                    self.comparison.clear();
                }
            }
            A::CaPassword(pw) => self.ca_password = pw,
            A::ImportCaPkcs12 => {
                let path = self
                    .ca_import_path
                    .clone()
                    .ok_or("Choose a PKCS#12 CA file (.p12 or .pfx) first.")?;
                if path.metadata()?.len() > 4 * 1024 * 1024 {
                    return Err("PKCS#12 file exceeds 4 MiB.".into());
                }
                let bytes = std::fs::read(&path)?;
                let password = std::mem::take(&mut self.ca_password);
                self.runtime
                    .import_ca_pkcs12(&bytes, &password.0, &cfg.listeners)?;
                self.ca_import_path = None;
                let digest = self.runtime.identity()?.fingerprint();
                self.comparison = format!("Imported CA certificate\n{digest}");
            }
            A::ExportCaPkcs12 => {
                let password = std::mem::take(&mut self.ca_password);
                let bytes = self.runtime.export_ca_pkcs12(&password.0)?;
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("PKCS#12 CA bundle", &["p12", "pfx"])
                    .set_file_name("kibo-ca.p12")
                    .save_file()
                {
                    std::fs::write(&path, &bytes)?;
                    let _ = kibo::core::private_files::restrict_file(&path);
                    self.comparison = format!("Exported PKCS#12 CA to {}", path.display());
                }
            }
            A::Regenerate => self.dialog = Some(Dialog::Regenerate),
            A::ConfirmRegenerate => {
                if matches!(self.dialog, Some(Dialog::Regenerate)) {
                    self.runtime.rotate(&cfg.listeners)?;
                    self.comparison.clear();
                    self.dialog = Some(Dialog::Certificates);
                }
            }
            A::Export(false) if matches!(self.dialog, Some(Dialog::Certificates)) => {
                let identity = self.runtime.identity()?;
                if let Some(mut path) = rfd::FileDialog::new()
                    .add_filter("Public CA certificate", &["der"])
                    .set_file_name("kibo-ca.der")
                    .save_file()
                {
                    if path.extension().is_none() {
                        path.set_extension("der");
                    }
                    identity.export_ca_der(&path)?;
                    self.comparison = format!("Exported public CA to {}", path.display());
                }
            }
            A::Export(pem) => {
                let ext = if pem { "pem" } else { "der" };
                let identity = self.runtime.identity()?;
                let (name, bytes) = match &self.dialog {
                    Some(Dialog::Listener {
                        cert: Cert::Custom,
                        bundle,
                        ..
                    }) => {
                        let leaf = bundle.loaded.as_ref().ok_or("Load a PKCS#12 file first.")?;
                        (
                            "kibo-server",
                            if pem {
                                leaf.pem().into_bytes()
                            } else {
                                leaf.der().to_vec()
                            },
                        )
                    }
                    Some(Dialog::Listener { cert, hostname, .. }) => {
                        let leaf = identity.server_certificate(*cert, hostname)?;
                        (
                            "kibo-server",
                            if pem {
                                leaf.pem().into_bytes()
                            } else {
                                leaf.der().to_vec()
                            },
                        )
                    }
                    Some(Dialog::Certificates) => ("opensuite-ca", identity.pem().into_bytes()),
                    _ => return Ok(false),
                };
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("Public certificate", &[ext])
                    .set_file_name(format!("{name}.{ext}"))
                    .save_file()
                {
                    std::fs::write(&path, bytes)?;
                    self.comparison = format!("Exported {}", path.display());
                }
            }
            A::Compare => {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("Public CA certificate", &["der", "pem", "cer", "crt"])
                    .pick_file()
                {
                    if path.metadata()?.len() > 1024 * 1024 {
                        return Err("Certificate exceeds 1 MiB".into());
                    }
                    let (name, digest) = local_listener::inspect_ca(&std::fs::read(path)?)?;
                    let same = digest == self.runtime.identity()?.fingerprint();
                    self.comparison = format!(
                        "{} · {}\n{digest}",
                        name,
                        if same {
                            "Matches this session"
                        } else {
                            "Different CA"
                        }
                    );
                }
            }
            A::Enable(side, on) => {
                cfg.enabled[side] = on;
                return Ok(true);
            }
            A::FixNewlines(on) => {
                cfg.fix_newlines = on;
                return Ok(true);
            }
            A::UpdateResponseLength(on) => {
                cfg.update_response_length = on;
                return Ok(true);
            }
            A::UpdateLength(on) => {
                cfg.update_length = on;
                return Ok(true);
            }
            A::SelectRule(side, i) => self.rule[side] = i,
            A::ToggleRule(side, i, on) => {
                if let Some(rule) = cfg.rules[side].get_mut(i) {
                    self.rule[side] = i;
                    rule.enabled = on;
                    return Ok(true);
                }
            }
            A::Move(side, up) => {
                let i = self.rule[side];
                let j = if up { i.saturating_sub(1) } else { i + 1 };
                if j < cfg.rules[side].len() && i != j {
                    cfg.rules[side].swap(i, j);
                    self.rule[side] = j;
                    return Ok(true);
                }
            }
            A::RemoveRule(side) => {
                let i = self.rule[side];
                let rules = &mut cfg.rules[side];
                if i < rules.len() {
                    rules.remove(i);
                    self.rule[side] = i.min(rules.len().saturating_sub(1));
                    return Ok(true);
                }
            }
            A::Rule(side, add) => {
                let index = (!add).then_some(self.rule[side]);
                let rule = index
                    .and_then(|i| cfg.rules[side].get(i))
                    .cloned()
                    .unwrap_or_default();
                self.dialog = Some(Dialog::Rule { side, index, rule });
            }
            A::Save => {
                self.save(cfg)?;
                return Ok(true);
            }
            A::Close => {
                self.ca_import_path = None;
                self.ca_cert_file = None;
                self.ca_key_file = None;
                self.ca_password = Password::default();
                self.dialog = None;
            }
            other => match &mut self.dialog {
                Some(Dialog::Listener {
                    page,
                    bind_mode,
                    bind_address,
                    address,
                    port,
                    explicit_port,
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
                    ..
                }) => match other {
                    A::Tab(i) => *page = i,
                    A::BindMode(mode) => {
                        *bind_mode = mode;
                        match mode {
                            Bind::Loopback => {
                                *address = IPV4;
                                *bind_address = IPV4.to_string();
                            }
                            Bind::All => {
                                *address = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
                                *bind_address = "0.0.0.0".to_owned();
                            }
                            Bind::Specific => {
                                if let Ok(ip) = bind_address.trim().parse::<IpAddr>() {
                                    *address = ip;
                                }
                            }
                        }
                    }
                    A::BindAddress(val) => {
                        *bind_mode = Bind::Specific;
                        *bind_address = val;
                        if let Ok(ip) = bind_address.trim().parse::<IpAddr>() {
                            *address = ip;
                        }
                    }
                    #[cfg(test)]
                    A::Address(ip) => {
                        if *hostname != "localhost" {
                            *hostname = ip.to_string();
                            self.comparison.clear();
                        }
                        *address = ip;
                        *bind_address = ip.to_string();
                        *bind_mode = if ip == IPV4 {
                            Bind::Loopback
                        } else if ip.is_unspecified() {
                            Bind::All
                        } else {
                            Bind::Specific
                        };
                    }
                    #[cfg(test)]
                    A::Service(ip) => {
                        *service = ip;
                        *redirect_host = ip.to_string();
                    }
                    A::RedirectHost(val) => {
                        if let Ok(ip) = val.trim().parse::<IpAddr>() {
                            *service = ip;
                        }
                        *redirect_host = val;
                    }
                    A::Invisible(on) => *invisible = on,
                    A::VerifyService(mode) => *service_tls = mode,
                    A::PickServiceCa => {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("Public service CA", &["der", "pem", "cer", "crt"])
                            .pick_file()
                        {
                            use std::io::Read;
                            let file = std::fs::File::open(path)?;
                            if !file.metadata()?.is_file() {
                                return Err("Select a service CA file.".into());
                            }
                            let mut bytes = Vec::new();
                            file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
                            *service_ca = Some(ServiceCa::parse(&bytes)?);
                        }
                    }
                    A::ClearServiceCa => *service_ca = None,
                    A::Port(v) => {
                        *port = v;
                        *explicit_port = true;
                    }
                    A::FreePort => {
                        let ip = match bind_mode {
                            Bind::Specific => bind_address
                                .trim()
                                .parse::<IpAddr>()
                                .map_err(|_| "Enter a valid IPv4 or IPv6 bind address.")?,
                            Bind::All => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                            Bind::Loopback => *address,
                        };
                        let redirect = upstream.trim().parse::<u16>().ok();
                        *port = self
                            .runtime
                            .find_free_port(ip, &cfg.listeners, redirect)?
                            .to_string();
                        *explicit_port = true;
                    }
                    A::Upstream(v) => *upstream = v,
                    A::Tls(on) => *tls = on,
                    A::Http2(on) => *http2 = on,
                    A::PickBundle => {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("PKCS#12", &["p12", "pfx"])
                            .pick_file()
                        {
                            *bundle = Bundle {
                                selected: Some(path),
                                ..Bundle::default()
                            };
                            *cert = Cert::Custom;
                            *tls = true;
                            self.comparison.clear();
                        }
                    }
                    A::Password(value) if bundle.pending.is_none() => bundle.password = value,
                    A::BundleLoaded(ticket, result) => {
                        if bundle
                            .pending
                            .as_ref()
                            .is_some_and(|id| Arc::ptr_eq(id, &ticket))
                        {
                            bundle.pending = None;
                            bundle.loaded = Some(result?);
                            bundle.selected = None;
                        }
                    }
                    A::Certificate(mode) => {
                        *cert = mode;
                        if mode == Cert::Custom {
                            *tls = true;
                        } else {
                            bundle.password = Password::default();
                            bundle.pending = None;
                        }
                        self.comparison.clear();
                    }
                    A::Hostname(name) => {
                        bundle.password = Password::default();
                        bundle.pending = None;
                        *cert = Cert::SpecificHostname;
                        *hostname = name;
                        self.comparison.clear();
                    }
                    A::Protocols(val) => *protocols = val,
                    A::Start(on) => *start = on,
                    _ => {}
                },
                Some(Dialog::Rule { side, rule, .. }) => match other {
                    A::Operator(v) => rule.boolean_op = v,
                    A::Item(v) => {
                        rule.relationship = ProxyRule::relationships_for(&v, *side == 1)[0].into();
                        rule.match_item = v;
                        rule.condition.clear();
                    }
                    A::Relationship(v) => {
                        rule.relationship = v;
                        if !needs_condition(rule) {
                            rule.condition.clear()
                        }
                    }
                    A::Condition(v) => rule.condition = v,
                    _ => {}
                },
                _ => {}
            },
        }
        Ok(false)
    }
}
fn needs_condition(rule: &ProxyRule) -> bool {
    ProxyRule::takes_condition(&rule.match_item) && rule.relationship != "is in target scope"
}

impl Settings {
    pub(crate) fn record_listener_events(&mut self, log: &mut kibo::dashboard::activity::EventLog) {
        for event in self.proxy.runtime.drain_events() {
            log.record(kibo::dashboard::activity::Activity::Listener(event));
        }
    }

    pub(crate) fn init_persistent_ca(&mut self) {
        if let Err(error) = self
            .proxy
            .runtime
            .use_persistent_ca(&local_listener::default_ca_dir())
        {
            self.notice = format!("Could not load persistent CA: {error}");
        }
    }

    pub(crate) fn set_tls_pt_feedback(&mut self, kind: super::TlsPtFeedbackKind, message: String) {
        self.tls_pt_feedback = Some((kind, message.clone()));
        self.notice = message;
    }

    pub(crate) fn sync_proxy_runtime(&mut self, project: &kibo::Project) {
        self.proxy.runtime.sync_project_proxy(project);
    }

    pub(crate) fn spki_fingerprint(&mut self) -> Result<String> {
        self.proxy.runtime.spki_fingerprint()
    }

    pub(crate) fn stage_show(&self, real_url: Option<String>, response_raw: Vec<u8>) -> String {
        self.proxy.runtime.stage_show(real_url, response_raw)
    }

    pub(crate) fn restore_listeners(&mut self) {
        if self.notice == self.proxy.listener_error {
            self.notice.clear();
        }
        self.proxy.listener_error.clear();
        let before = self.proxy.runtime.fallback_port();
        if let Err(error) = self
            .proxy
            .runtime
            .start_enabled(&self.store.proxy.listeners)
        {
            self.proxy.listener_error = error.to_string();
            self.notice.clone_from(&self.proxy.listener_error);
        } else if self.notice.is_empty()
            && let Some(port) = self.proxy.runtime.fallback_port()
            && before != Some(port)
            && let Some(url) = self.listener_url(port)
        {
            self.notice = format!("Port {DEFAULT_PORT} is busy. Listening on {url}.");
        }
    }

    pub(crate) fn review_rules(&self) -> ReviewRules {
        self.store.proxy.review_rules()
    }

    pub(crate) fn interception_defaults(&self) -> InterceptionSettings {
        let cfg = &self.store.proxy;
        cfg.user_interception
            .clone()
            .unwrap_or_else(|| cfg.interception())
    }

    pub(super) fn current_interception(&self) -> InterceptionSettings {
        self.store.proxy.interception()
    }

    pub(crate) fn restore_interception(&mut self, project: &kibo::Project) {
        let cfg = &mut self.store.proxy;
        cfg.restore_user_interception();
        if let Some(options) = &project.proxy_interception {
            cfg.user_interception = Some(cfg.interception());
            cfg.apply_interception(options.clone());
        }
        self.proxy.rule = [0, 0];
        self.proxy.dialog = None;
        self.proxy.error.clear();
    }

    pub(crate) fn capture_interception(&self, project: &mut kibo::Project) -> bool {
        let options = self.store.proxy.interception();
        if project.proxy_interception.as_ref() == Some(&options) {
            return false;
        }
        project.proxy_interception = Some(options);
        true
    }

    pub(crate) fn project_websockets(&self) -> Vec<local_listener::LiveProxySocketInfo> {
        self.proxy.runtime.project_websockets()
    }

    pub(crate) fn project_websocket(&self, id: u64) -> Option<local_listener::LiveProxySocketInfo> {
        self.proxy.runtime.project_websocket(id)
    }

    pub(crate) fn websocket_review(&self) -> local_listener::WebSocketReview {
        self.store.proxy.websocket_review
    }

    pub(crate) fn copy_options(&self) -> kibo::proxy::archive_queue::CopyOptions {
        let cfg = &self.store.proxy;
        kibo::proxy::archive_queue::CopyOptions {
            fix_newlines: cfg.fix_newlines,
            update_length: cfg.update_length,
            update_response_length: cfg.update_response_length,
        }
    }

    pub(crate) fn exclude_request(
        &mut self,
        item: &local_listener::Held,
        kind: intercept_exclusion::Kind,
        edited: Option<Vec<u8>>,
        log: &mut kibo::dashboard::activity::EventLog,
    ) -> String {
        let Some((service, request)) = item.exclusion_context() else {
            return "Exclusions apply to requests only.".into();
        };
        if !intercept_exclusion::applies(kind, Some(&request)) {
            return "This exclusion does not apply to the selected request.".into();
        }
        let cfg = &mut self.store.proxy;
        let added =
            intercept_exclusion::add(&mut cfg.rules[0], kind, Some(&service), Some(&request));
        let forwarded = if edited.is_some() {
            "Edited request forwarded."
        } else {
            "Request forwarded."
        };
        if !self
            .proxy
            .runtime
            .forward_edited_with_rules(item.id, cfg.review_rules(), edited)
        {
            if added {
                cfg.rules[0].pop();
            }
            return "Request already finished. No rules changed.".into();
        }
        if !added {
            return format!("{forwarded} An equivalent rule already exists.");
        }
        self.proxy.rule[0] = cfg.rules[0].len() - 1;
        log.record(kibo::dashboard::activity::Activity::InterceptExclusion(
            kind,
        ));
        self.notice.clear();
        if !self.store.proxy.project_interception_active() {
            self.persist();
        }
        format!("{forwarded} Added an exclusion. {}", self.notice)
            .trim_end()
            .to_owned()
    }

    pub(crate) fn sync_local_intercept(&self, enabled: bool, project: &kibo::Project) {
        self.proxy.runtime.configure_review(
            enabled.then(|| self.review_rules()),
            &project.scope,
            self.store.proxy.websocket_review,
            self.store.current.intercept_wait,
        );
    }

    pub(crate) fn resolve_local_intercept(
        &self,
        ids: &[u64],
        action: local_listener::Decision,
    ) -> usize {
        self.proxy.runtime.decide(ids, action)
    }

    pub(crate) fn capture_response(
        &self,
        id: u64,
        edited: Option<Vec<u8>>,
    ) -> Option<local_listener::ResponseCapture> {
        self.proxy.runtime.capture_response(id, edited)
    }

    pub(crate) fn resolve_local_intercept_edited(
        &self,
        id: u64,
        action: local_listener::Decision,
        edited: Option<Vec<u8>>,
    ) -> bool {
        self.proxy.runtime.decide_with_edit(id, action, edited)
    }

    pub(crate) fn poll_held(
        &self,
        previous: &[local_listener::Held],
    ) -> (Option<Vec<local_listener::Held>>, usize) {
        self.proxy.runtime.poll_held(previous)
    }

    #[cfg(test)]
    pub(crate) fn held_http(&self) -> Vec<local_listener::Held> {
        self.proxy.runtime.held()
    }

    #[cfg(test)]
    pub(crate) fn bind_test_listener(&mut self, port: u16) -> M {
        self.store.proxy.listeners[0].port = port;
        M::Settings(Event::Proxy(Action::Running(0, true)))
    }

    pub(crate) fn intercept_at_startup(&self) -> bool {
        match self.store.current.intercept_start {
            InterceptStart::Always => true,
            InterceptStart::Never => false,
            InterceptStart::Restore => self.store.proxy.last_intercept,
        }
    }
    pub(crate) fn remember_intercept(&mut self, enabled: bool) {
        if self.store.proxy.last_intercept == enabled {
            return;
        }
        self.store.proxy.last_intercept = enabled;
        if self.file.is_some() {
            self.persist();
        }
    }
    pub(crate) fn set_listener_http(&mut self, options: local_listener::HttpOptions) {
        self.timeout_draft = None;
        self.proxy.runtime.set_http_options(options);
    }

    pub(crate) fn begin_listener_project(&mut self, project: &kibo::Project, enabled: bool) {
        self.timeout_draft = None;
        let rules = enabled.then(|| self.review_rules());
        self.proxy.runtime.begin_project_with_review(
            project,
            rules,
            self.store.proxy.websocket_review,
            self.store.current.intercept_wait,
        );
    }

    pub(crate) fn remove_history_frames(
        &mut self,
        project: &mut kibo::Project,
        keys: &std::collections::BTreeSet<kibo::websocket::FrameIndex>,
    ) -> usize {
        self.proxy.runtime.remove_frames(project, keys)
    }

    pub(crate) fn update_listener_scope(&self, scope: &kibo::core::scope::Scope) {
        self.proxy.runtime.update_scope(scope);
    }

    pub(crate) fn close_proxy_dialog(&mut self) -> bool {
        self.matching.dismiss(true) || self.proxy.dialog.take().is_some()
    }
    pub(crate) fn listener_url(&self, port: u16) -> Option<String> {
        let cfg = self.store.proxy.listeners.iter().find(|c| {
            self.proxy
                .runtime
                .active()
                .get(&c.port)
                .is_some_and(|server| server.port() == port)
        })?;
        Some(endpoint_url(cfg, port))
    }
    pub(crate) fn running_ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.proxy.runtime.running_ports()
    }

    pub(crate) fn listener_page_url(&self, port: u16) -> std::result::Result<String, &'static str> {
        self.proxy
            .runtime
            .active()
            .values()
            .find(|server| server.port() == port)
            .ok_or("The selected listener is no longer running.")?
            .web_interface_url()
    }

    pub(crate) fn intercept_listener_label(&self, compact: bool) -> Option<String> {
        let active = self.proxy.runtime.active();
        let port = self.running_ports().next()?;
        let mut text = if compact {
            format!("Local :{port}")
        } else if let Some(url) = self.listener_url(port) {
            format!("Local · {url}")
        } else {
            format!("Local :{port}")
        };
        if active.len() > 1 {
            text.push_str(&format!(" (+{})", active.len() - 1));
        }
        Some(text)
    }
    #[cfg(test)]
    pub(crate) fn listener_metrics(&self) -> String {
        let runtime = &self.proxy.runtime;
        let (http, frames, _) = runtime.history_depth();
        let (queued_bytes, compressed, fallback_budget) = runtime.history_ram_stats();
        let (kibo_ram, budget_bytes) = crate::resources::memory()
            .map(|(used, total)| {
                let budget = total.saturating_mul(kibo::proxy::memory_guard::RAM_BUDGET_PERCENT) / 100;
                (used, budget)
            })
            .unwrap_or((queued_bytes as u64, fallback_budget as u64));
        let fmt = kibo::proxy::memory_guard::format_bytes;
        format!(
            "HTTP queued: {http}   WebSocket queued: {frames}\nQueue RAM: {}/{} (80% RAM budget)   Queued data: {}   Compressed items: {compressed}   Buffer skips: {}",
            fmt(kibo_ram),
            fmt(budget_bytes),
            fmt(queued_bytes as u64),
            runtime.history_skips().buffer
        )
    }

    pub(crate) fn proxy_skip_counts(
        &self,
    ) -> (local_listener::PolicySkips, local_listener::HistorySkips) {
        (
            self.proxy.runtime.policy_skips(),
            self.proxy.runtime.history_skips(),
        )
    }

    pub(crate) fn listener_status(&self) -> String {
        let active = self.proxy.runtime.active();
        if active.is_empty() {
            return "No proxy listeners are currently running".into();
        }
        let labels: Vec<String> = self
            .running_ports()
            .map(|port| {
                self.listener_url(port)
                    .unwrap_or_else(|| format!("port :{port}"))
            })
            .collect();
        if labels.is_empty() {
            format!(
                "{} active listener{}",
                active.len(),
                if active.len() == 1 { "" } else { "s" }
            )
        } else {
            labels.join(", ")
        }
    }
    pub(crate) fn has_ca(&self) -> bool {
        self.proxy.runtime.current_identity().is_some()
    }
    pub(super) fn changes_interception(&self, action: &Action) -> bool {
        match action {
            A::Save => matches!(self.proxy.dialog, Some(Dialog::Rule { .. })),
            A::Restore => matches!(
                self.proxy.dialog,
                Some(Dialog::Reset(Section::Request | Section::Response))
            ),
            A::File(Section::Request | Section::Response, false)
            | A::Enable(..)
            | A::FixNewlines(_)
            | A::WebSocketReview(_)
            | A::UpdateLength(_)
            | A::UpdateResponseLength(_)
            | A::ToggleRule(..)
            | A::Move(..)
            | A::RemoveRule(_) => true,
            _ => false,
        }
    }

    pub(super) fn proxy_action(&mut self, action: Action, project: &kibo::Project) {
        if let A::File(section, save) = action {
            self.proxy.dialog = None;
            self.notice.clear();
            if let Err(e) = self.section_file(section, save) {
                self.notice = format!(
                    "Could not {} settings. {e}",
                    if save { "save" } else { "load" }
                );
            }
            return;
        }
        if let A::Test(side) = action {
            self.proxy.dialog = None;
            self.notice = self.store.proxy.test_history(project, side);
            return;
        }
        self.notice.clear();
        self.proxy.listener_error.clear();
        let before = self.proxy.runtime.fallback_port();
        let running = matches!(
            action,
            A::Running(..) | A::EnableListeners | A::StopAll | A::RetryFailed
        );
        let project_edit =
            self.store.proxy.project_interception_active() && self.changes_interception(&action);
        match self.proxy.update(&mut self.store.proxy, action) {
            Ok(true) if project_edit => {}
            Ok(true) if !running || self.file.is_some() => self.persist(),
            Ok(_) => {}
            Err(e) => {
                if self.proxy.dialog.is_some() {
                    self.proxy.error = e.to_string()
                } else {
                    self.notice = e.to_string();
                    if running {
                        self.proxy.listener_error.clone_from(&self.notice);
                    }
                }
            }
        }
        if self.notice.is_empty() && !self.proxy.listener_error.is_empty() {
            self.notice.clone_from(&self.proxy.listener_error);
        }
        if self.notice.is_empty()
            && let Some(port) = self.proxy.runtime.fallback_port()
            && before != Some(port)
            && let Some(url) = self.listener_url(port)
        {
            self.notice = format!("Port {DEFAULT_PORT} is busy. Listening on {url}.");
        }
    }
}
impl Config {
    pub(super) fn project_interception_active(&self) -> bool {
        self.user_interception.is_some()
    }

    fn interception(&self) -> InterceptionSettings {
        InterceptionSettings {
            rules: self.rules.clone(),
            enabled: self.enabled,
            fix_newlines: self.fix_newlines,
            update_length: self.update_length,
            update_response_length: self.update_response_length,
            websocket_review: self.websocket_review,
        }
    }

    fn apply_interception(&mut self, options: InterceptionSettings) {
        self.rules = options.rules;
        self.enabled = options.enabled;
        self.fix_newlines = options.fix_newlines;
        self.update_length = options.update_length;
        self.update_response_length = options.update_response_length;
        self.websocket_review = options.websocket_review;
    }

    pub(super) fn restore_user_interception(&mut self) {
        if let Some(defaults) = self.user_interception.take() {
            self.apply_interception(defaults);
        }
    }

    pub(super) fn migrate_listener_startup(&mut self) {
        // Older profiles stored a single switch and wrote running=false on every row.
        if let Some(start) = self.legacy_start_default.take() {
            for listener in &mut self.listeners {
                listener.running = start
                    && listener.port == DEFAULT_PORT
                    && listener.redirect_port == 0
                    && listener.cert != Cert::Custom;
            }
        }
    }

    fn review_rules(&self) -> ReviewRules {
        ReviewRules::new(
            &self.rules,
            self.enabled,
            self.fix_newlines,
            [self.update_length, self.update_response_length],
        )
    }

    fn test_history(&self, project: &kibo::Project, side: usize) -> String {
        if !self.enabled[side] {
            return "Enable this rule set to test it against saved history.".into();
        }
        let rules = self.review_rules();
        let matches = project
            .entries
            .iter()
            .filter(|entry| rules.classify(entry, &project.scope)[side])
            .count();
        format!(
            "{} rules matched {matches} of {} saved exchanges. No messages were modified.",
            if side == 0 { "Request" } else { "Response" },
            project.entries.len()
        )
    }
}

impl App {
    pub(crate) fn apply_proxy_logging(&mut self, mode: ProxyLogging) {
        self.project.proxy_logging = mode;
        self.settings.proxy.runtime.set_logging(&self.project);
        self.traffic.intercept.reset_logging_notice();
        self.mark_dirty();
    }

    pub(crate) fn enable_listeners_message(&self) -> M {
        M::Settings(Event::Proxy(A::EnableListeners))
    }
    pub(crate) fn listener_subscription(&self) -> iced::Subscription<M> {
        let checking_listener = matches!(
            self.popup,
            Some(crate::Popup::Intercept(
                crate::traffic::intercept::Menu::Listeners
            ))
        ) && !self.settings.proxy.runtime.active().is_empty();
        let runtime = &self.settings.proxy.runtime;
        let keep_ticking = checking_listener
            || self.awaiting_intercept_response()
            || self.traffic.intercept.live().is_some();
        if !keep_ticking && !runtime.needs_poll() {
            return iced::Subscription::none();
        }
        // Suppress idle ticks before they trigger a rebuild of the active view.
        // Keep fast polling for live Intercept; coalesce history table drains to ~6-7 Hz
        // so burst traffic does not hammer full view rebuilds at 60 FPS.
        let (http, frames, _) = runtime.history_depth();
        let interval = if keep_ticking || (self.intercept_page() && http + frames > 0) {
            16
        } else if http + frames > 0 {
            150
        } else {
            250
        };
        iced::time::every(std::time::Duration::from_millis(interval))
            .with((runtime.activity(), keep_ticking))
            .filter_map(|((activity, keep_ticking), _)| {
                (keep_ticking || activity.has_updates()).then_some(M::ListenerTick)
            })
    }

    pub(crate) fn collect_listener_history(&mut self) -> Task<M> {
        self.drain_listener_history(usize::MAX)
    }

    pub(crate) fn drain_listener_history(&mut self, limit: usize) -> Task<M> {
        use crate::traffic::intercept::Menu as InterceptMenu;
        let selected = self.traffic.intercept.live().map(|h| h.id);
        let changed = self.refresh_live_intercept();
        if changed && selected != self.traffic.intercept.live().map(|h| h.id) {
            if matches!(
                self.popup,
                Some(crate::Popup::Intercept(
                    InterceptMenu::Forward
                        | InterceptMenu::Drop
                        | InterceptMenu::More
                        | InterceptMenu::LiveOptions
                        | InterceptMenu::LiveContext(_)
                        | InterceptMenu::Exclude(_)
                        | InterceptMenu::ArchiveContext(_)
                ))
            ) || self.intercept_page() && matches!(self.popup, Some(crate::Popup::Editor(_)))
            {
                self.popup = None;
            }
        }
        let auto_pt = self.settings.proxy.runtime.drain_auto_passthrough();
        if !auto_pt.is_empty() {
            let mut added_hosts = Vec::new();
            for host in auto_pt {
                if !self
                    .project
                    .tls_passthrough
                    .iter()
                    .any(|h| kibo::proxy::tls_pass_through::same_entry(h, &host))
                {
                    self.project.tls_passthrough.push(host.clone());
                    added_hosts.push(host);
                }
            }
            if !added_hosts.is_empty() {
                crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                self.status = format!(
                    "Added {} to TLS pass-through after client TLS failure",
                    added_hosts.join(", ")
                );
                self.settings
                    .set_tls_pt_feedback(super::TlsPtFeedbackKind::Info, self.status.clone());
            }
        }
        let runtime = &mut self.settings.proxy.runtime;
        let had_audit = self.project.header_audit.is_some();
        let previous_frames = runtime.recorded_frames();
        let previous_http = runtime.recorded();
        let before = runtime.history_skips();
        let (added, updated) = runtime.collect_history_with_updates(&mut self.project, limit);
        let processed_frames = runtime.recorded_frames().saturating_sub(previous_frames);
        crate::workers::record_entries_processed(added.len() + updated.len() + processed_frames);
        let frames_changed = processed_frames != 0;
        if frames_changed {
            self.traffic.index.frames_changed();
        }
        let skipped = runtime.history_skips();
        let mut warnings = Vec::new();
        if skipped.buffer > before.buffer {
            warnings.push(format!(
                "Buffer full, {} records skipped.",
                skipped.buffer - before.buffer
            ));
        }
        if MAX_LOCAL_ROWS != usize::MAX
            && previous_http < MAX_LOCAL_ROWS
            && runtime.recorded() == MAX_LOCAL_ROWS
        {
            warnings.push("HTTP history full. Open another project to record new requests.".into());
        }
        if MAX_LOCAL_ROWS != usize::MAX
            && previous_frames < MAX_LOCAL_ROWS
            && runtime.recorded_frames() == MAX_LOCAL_ROWS
        {
            warnings
                .push("WebSocket history full. Delete local messages to resume recording.".into());
        }
        if !warnings.is_empty() {
            self.status = warnings.join(" ");
        }
        for &idx in &updated {
            self.traffic.index.update_row(idx, &self.project);
        }
        if added.is_empty() && updated.is_empty() {
            let windows = if frames_changed {
                crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                self.sync_frame_windows()
            } else {
                Task::none()
            };
            if changed && self.intercept_page() {
                let panes = self.sync_panes();
                self.sync_inspector_selection();
                return Task::batch([windows, panes]);
            }
            return if frames_changed && self.tab == Tab::Proxy && self.page() == 2 {
                Task::batch([windows, self.sync_panes()])
            } else {
                windows
            };
        }
        // Background arrivals must not change the selection, editor or active tab.
        let selected = self.traffic.selected;
        let passive_task = if self.live_passive_enabled() {
            let mut batch_indices = std::collections::BTreeSet::new();
            batch_indices.extend(added.clone());
            batch_indices.extend(updated.iter().copied());
            let http_batch = batch_indices
                .into_iter()
                .filter_map(|idx| self.project.entries.get(idx))
                .filter(|e| !e.response.is_empty() && matches!(e.url.scheme(), "http" | "https"))
                .cloned()
                .collect();
            self.schedule_live_passive_audit(http_batch)
        } else {
            Task::none()
        };
        let web_sync_task = self.schedule_web_memory_autosync(added.clone(), &updated);
        // Local delivery has already made both decisions. Only imports use
        // queue_local_history, otherwise Forward would prompt twice.
        if !added.is_empty() {
            self.archive_added(added);
        }
        self.traffic.selected = selected;
        if matches!(
            self.tab,
            Tab::Logger | Tab::Proxy | Tab::Target | Tab::Organizer
        ) && self.messages_visible()
            && !self.intercept_page()
            && !self.index_active()
        {
            self.keep_selection_visible();
        }
        crate::record_dirty(&mut self.dirty, &mut self.project_revision);
        if had_audit {
            self.reset_issue_selection();
        }
        let selected_updated = selected.is_some_and(|s| updated.contains(&s));
        let need_panes = (changed && self.intercept_page())
            || selected.is_none()
            || selected_updated
            || (frames_changed && self.tab == Tab::Proxy && self.page() == 2);
        let panes = if need_panes {
            self.sync_panes()
        } else {
            Task::none()
        };
        if changed && self.intercept_page() {
            self.sync_inspector_selection();
        }
        Task::batch([
            self.refresh_searches(),
            panes,
            self.sync_frame_windows(),
            passive_task,
            web_sync_task,
        ])
    }
}
