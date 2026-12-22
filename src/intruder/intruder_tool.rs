//! Top-level Intruder tool: attack tabs, launch preparation and configuration
//! round-trips (from `intruder.IntruderTool`).

use crate::core::{
    http_message::HttpMessage, http_service::HttpService, resource_pool::ResourcePool,
};
use crate::intruder::{
    attack_engine::{AttackEngine, AttackSink, AttackTransport},
    attack_file::SavedResult,
    attack_type::AttackType,
    options_panel::OptionsPanel,
    payloads_panel::PayloadsPanel,
    positions_panel::{PositionsPanel, with_host},
    response_grep::ResponseGrep,
    sandbox::{self, AttackJobSpec, SandboxHandle, SandboxMeta},
    target_panel::TargetPanel,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

/// The resource pool an attack runs in: an existing pool by name, or a new one
/// described on the panel (from `ui.ResourcePoolPanel`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolChoice {
    pub use_existing: bool,
    /// The chosen existing pool's name; empty names the default pool.
    pub existing: String,
    pub new_pool: ResourcePool,
}

impl Default for PoolChoice {
    fn default() -> Self {
        Self {
            use_existing: true,
            existing: ResourcePool::default_pool().name,
            new_pool: ResourcePool::new(String::new()),
        }
    }
}

impl PoolChoice {
    /// The pool the attack should run in, falling back to the default when the
    /// named one is gone.
    pub fn selected(&self, pools: &[ResourcePool]) -> ResourcePool {
        if self.use_existing {
            pools
                .iter()
                .find(|p| p.name == self.existing)
                .cloned()
                .unwrap_or_else(ResourcePool::default_pool)
        } else {
            self.new_pool.clone()
        }
    }
}

/// Report from importing an attack configuration (`.properties` or JSON),
/// surfacing any unrecognized keys or invalid sections that could not be retained.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigImportReport {
    pub applied: bool,
    pub unrecognized_keys: Vec<String>,
    pub invalid_sections: Vec<&'static str>,
}

impl ConfigImportReport {
    pub fn warning(&self) -> Option<String> {
        let mut notes = Vec::new();
        if !self.invalid_sections.is_empty() {
            notes.push(format!("invalid: {}", self.invalid_sections.join(", ")));
        }
        if !self.unrecognized_keys.is_empty() {
            let listed: Vec<&str> = self
                .unrecognized_keys
                .iter()
                .take(4)
                .map(String::as_str)
                .collect();
            let extra = self.unrecognized_keys.len().saturating_sub(listed.len());
            if extra > 0 {
                notes.push(format!(
                    "unsupported fields: {} (+{extra} more)",
                    listed.join(", ")
                ));
            } else {
                notes.push(format!("unsupported fields: {}", listed.join(", ")));
            }
        }
        (!notes.is_empty()).then(|| notes.join("; "))
    }
}

/// One Intruder attack configuration tab: everything a numbered tab holds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttackTab {
    pub title: String,
    pub target: TargetPanel,
    pub positions: PositionsPanel,
    pub payloads: PayloadsPanel,
    pub options: OptionsPanel,
    pub pool: PoolChoice,
}

impl AttackTab {
    pub fn new(title: impl Into<String>) -> Self {
        let mut tab = Self {
            title: title.into(),
            ..Default::default()
        };
        tab.sync_positions();
        tab
    }

    /// Copy only the attack configuration (attack type, payloads, resource pool,
    /// and settings) from `source`, keeping this tab's target and marked request.
    pub fn apply_config_from(&mut self, source: &AttackTab) {
        self.positions.attack_type = source.positions.attack_type;
        self.payloads = source.payloads.clone();
        self.pool = source.pool.clone();
        self.options = source.options.clone();
        self.sync_positions();
    }

    /// Export this tab's attack configuration (attack type, payloads, pool, settings)
    /// as a `.properties`-compatible configuration document.
    pub fn export_config_text(&self) -> String {
        let mut map = BTreeMap::new();
        map.insert(
            "attackType".to_owned(),
            attack_type_key(self.positions.attack_type).to_owned(),
        );
        if let Ok(json) = serde_json::to_string(&self.payloads) {
            map.insert("payloads/json".to_owned(), json);
        }
        if let Ok(json) = serde_json::to_string(&self.pool) {
            map.insert("pool/json".to_owned(), json);
        }
        if let Ok(json) = serde_json::to_string(&self.options) {
            map.insert("settings/json".to_owned(), json);
        }
        config_text(&map)
    }

    /// Import an attack configuration and report any unrecognized keys or invalid
    /// sections that could not be retained. Preserves the tab when nothing applies.
    pub fn import_config_detailed(&mut self, text: &str) -> ConfigImportReport {
        let mut report = ConfigImportReport::default();
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return report;
        }
        if trimmed.starts_with('{') {
            if let Ok(serde_json::Value::Object(mut obj)) =
                serde_json::from_str::<serde_json::Value>(trimmed)
            {
                for key in obj.keys() {
                    if !matches!(
                        key.as_str(),
                        "title" | "target" | "positions" | "payloads" | "options" | "pool"
                    ) {
                        report.unrecognized_keys.push(key.clone());
                    }
                }
                if let Some(payloads_val) = obj.get_mut("payloads") {
                    sanitize_payloads_json_value(payloads_val, &mut report);
                }
                if let Ok(parsed) =
                    serde_json::from_value::<AttackTab>(serde_json::Value::Object(obj))
                {
                    self.apply_config_from(&parsed);
                    report.applied = true;
                } else {
                    report.invalid_sections.push("json");
                }
            } else {
                report.invalid_sections.push("json");
            }
            return report;
        }
        let map = config_from(trimmed);
        if map.is_empty() {
            report.invalid_sections.push("properties");
            return report;
        }
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "attackType" | "payloads/json" | "pool/json" | "settings/json"
            ) {
                report.unrecognized_keys.push(key.clone());
            }
        }
        if let Some(raw_kind) = map.get("attackType") {
            if let Some(kind) = parse_attack_type_key(raw_kind) {
                self.positions.attack_type = kind;
                report.applied = true;
            } else {
                report.invalid_sections.push("attackType");
            }
        }
        if let Some(json) = map.get("payloads/json") {
            if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(json) {
                sanitize_payloads_json_value(&mut val, &mut report);
                if let Ok(payloads) = serde_json::from_value::<PayloadsPanel>(val) {
                    self.payloads = payloads;
                    report.applied = true;
                } else {
                    report.invalid_sections.push("payloads/json");
                }
            } else {
                report.invalid_sections.push("payloads/json");
            }
        }
        if let Some(json) = map.get("pool/json") {
            if let Ok(pool) = serde_json::from_str::<PoolChoice>(json) {
                self.pool = pool;
                report.applied = true;
            } else {
                report.invalid_sections.push("pool/json");
            }
        }
        if let Some(json) = map.get("settings/json") {
            if let Ok(options) = serde_json::from_str::<OptionsPanel>(json) {
                self.options = options;
                report.applied = true;
            } else {
                report.invalid_sections.push("settings/json");
            }
        }
        if report.applied {
            self.sync_positions();
        }
        report
    }

    /// Import an attack configuration from either a `.properties` file (legacy or Rust
    /// `export_config_text`) or a raw JSON `AttackTab` snapshot, preserving target
    /// and request text.
    pub fn import_config_text(&mut self, text: &str) -> bool {
        self.import_config_detailed(text).applied
    }

    /// Re-derive the number of payload sets from the attack type and positions.
    pub fn sync_positions(&mut self) {
        let pos_count = self.positions.position_count();
        self.payloads
            .set_attack(self.positions.attack_type, pos_count);
        self.payloads.set_base(self.positions.original_values());
    }

    /// Concurrency from the chosen resource pool.
    pub fn threads(&self, pools: &[ResourcePool]) -> usize {
        usize::try_from(self.pool.selected(pools).effective_concurrent())
            .unwrap_or(1)
            .max(1)
    }

    /// Pacing: the pool's delay when it has one.
    pub fn throttle(&self, pools: &[ResourcePool]) -> u64 {
        let pool = self.pool.selected(pools);
        if pool.delay_on {
            u64::from(pool.delay_ms)
        } else {
            0
        }
    }

    /// The problems with starting this attack, gathered the way the reference
    /// gathers them: positions, then per-set empty lists, then the target host.
    pub fn validate(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        let position_count = self.positions.position_count();
        if position_count == 0 {
            errors.push("No payload positions defined.".to_owned());
        }
        let base = self.positions.original_values();
        self.payloads.set_base(base.clone());
        let active = self
            .payloads
            .active_set_count
            .max(1)
            .min(self.payloads.sets.len());
        let sets: Vec<&crate::intruder::payload_set::PayloadSet> =
            (0..active).map(|i| &self.payloads.sets[i]).collect();
        // A sniper attack puts one set into every position in turn. Where a rule
        // works from the position's own value, each position gets payloads of its own.
        let per_position = self.positions.attack_type == AttackType::Sniper
            && sets.len() == 1
            && sets[0].uses_base();
        let count = if per_position {
            position_count
        } else {
            sets.len()
        };
        for k in 0..count {
            let set = sets[if per_position { 0 } else { k }];
            let base_k = base.get(k).map(String::as_str).unwrap_or("");
            if !set.has_any(base_k) && (!per_position || k == 0) {
                errors.push(format!(
                    "Payload position {}: The payload list is empty.",
                    k + 1
                ));
            }
        }
        if self.target.service().host().trim().is_empty() {
            errors.push("No target host is set.".to_owned());
        }
        errors
    }

    fn prepare_attack(
        &mut self,
        pools: &[ResourcePool],
        threads_override: Option<usize>,
    ) -> Option<PreparedAttack> {
        let svc = self.target.service();
        if svc.host().trim().is_empty() {
            return None;
        }
        let position_count = self.positions.position_count();
        // Feed the marked positions' original values to transforming payload
        // types (character and case substitution) so they have base items.
        let base = self.positions.original_values();
        self.payloads.set_base(base.clone());
        let active = self
            .payloads
            .active_set_count
            .max(1)
            .min(self.payloads.sets.len());
        let sets: Vec<&crate::intruder::payload_set::PayloadSet> =
            (0..active).map(|i| &self.payloads.sets[i]).collect();
        let per_position = self.positions.attack_type == AttackType::Sniper
            && sets.len() == 1
            && sets[0].uses_base();
        let count = if per_position {
            position_count
        } else {
            sets.len()
        };
        let mut materialised = Vec::with_capacity(count);
        let mut originals: HashMap<String, String> = HashMap::new();
        for k in 0..count {
            let set = sets[if per_position { 0 } else { k }];
            let base_k = base.get(k).map(String::as_str).unwrap_or("");
            let (p, set_originals) = set.payloads_with_originals(base_k);
            for (sent, plain) in set_originals {
                originals.entry(sent).or_insert(plain);
            }
            materialised.push(p);
        }

        let text = self.positions.text.clone();
        let marked = if self.target.update_host_header {
            with_host(&text, &svc)
        } else {
            text
        };
        let mut grep = self.options.build_grep();
        grep.set_originals(originals);
        Some(PreparedAttack {
            svc,
            marked,
            position_count,
            materialised,
            threads: threads_override
                .unwrap_or_else(|| self.threads(pools))
                .max(1),
            throttle_ms: self.throttle(pools),
            grep,
        })
    }

    /// Build the engine for an attack from this tab. With no target host there
    /// is nowhere to send it, so nothing comes back.
    pub fn build_engine(&mut self, pools: &[ResourcePool]) -> Option<AttackEngine> {
        self.build_engine_with_threads(pools, None)
    }

    /// Build the engine using an explicit concurrency grant when throttled by shared pools.
    pub fn build_engine_with_threads(
        &mut self,
        pools: &[ResourcePool],
        threads_override: Option<usize>,
    ) -> Option<AttackEngine> {
        let p = self.prepare_attack(pools, threads_override)?;
        Some(AttackEngine::new(
            p.svc,
            p.marked,
            p.position_count,
            self.positions.attack_type,
            p.materialised,
            p.threads,
            p.throttle_ms,
            p.grep,
            self.options.to_attack_options(),
        ))
    }

    /// Build a serializable job specification for running the attack inside an isolated sandbox subprocess.
    pub fn build_job_spec(
        &mut self,
        attack_number: usize,
        pools: &[ResourcePool],
        threads_override: Option<usize>,
        scope: crate::core::scope::Scope,
        start_paused: bool,
    ) -> Option<AttackJobSpec> {
        let p = self.prepare_attack(pools, threads_override)?;
        Some(AttackJobSpec {
            attack_number,
            service: p.svc,
            marked_text: p.marked,
            positions: p.position_count,
            attack_type: self.positions.attack_type,
            payloads_per_set: p.materialised,
            threads: p.threads,
            throttle_ms: p.throttle_ms,
            grep: p.grep.to_spec(),
            opts: self.options.to_attack_options(),
            prefers_h2: self.options.prefers_http2(None),
            scope,
            start_paused,
        })
    }
}

struct PreparedAttack {
    svc: HttpService,
    marked: String,
    position_count: usize,
    materialised: Vec<Vec<String>>,
    threads: usize,
    throttle_ms: u64,
    grep: ResponseGrep,
}

/// Shared sink receiving live attack progress and results from the engine thread.
#[derive(Default)]
pub struct SharedSink {
    pub inbox: Mutex<Vec<SavedResult>>,
    pub total: Mutex<usize>,
    pub completed: AtomicUsize,
    pub done: AtomicBool,
    pub auto_paused_at: Mutex<Option<i32>>,
    pub sandbox_meta: Mutex<Option<SandboxMeta>>,
    pub sandbox_error: Mutex<Option<String>>,
}

impl SharedSink {
    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    /// Take the results that arrived since the last drain, newest last.
    pub fn drain(&self) -> Vec<SavedResult> {
        let mut guard = match self.inbox.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        std::mem::take(&mut *guard)
    }

    pub fn total(&self) -> usize {
        self.total.lock().map(|g| *g).unwrap_or(0)
    }

    pub fn completed(&self) -> usize {
        self.completed.load(Ordering::Acquire)
    }

    pub fn auto_paused_at(&self) -> Option<i32> {
        self.auto_paused_at.lock().ok().and_then(|g| *g)
    }

    /// Consume any pending auto-pause signal once so resuming does not immediately re-pause.
    pub fn take_auto_paused_at(&self) -> Option<i32> {
        self.auto_paused_at.lock().ok().and_then(|mut g| g.take())
    }

    pub fn set_sandbox_meta(&self, meta: SandboxMeta) {
        if let Ok(mut g) = self.sandbox_meta.lock() {
            *g = Some(meta);
        }
    }

    pub fn sandbox_meta(&self) -> Option<SandboxMeta> {
        self.sandbox_meta.lock().ok().and_then(|g| g.clone())
    }

    pub fn set_sandbox_error(&self, err: String) {
        if let Ok(mut g) = self.sandbox_error.lock() {
            *g = Some(err);
        }
    }

    pub fn sandbox_error(&self) -> Option<String> {
        self.sandbox_error.lock().ok().and_then(|g| g.clone())
    }
}

impl AttackSink for SharedSink {
    fn set_total(&self, total: usize) {
        if let Ok(mut g) = self.total.lock() {
            *g = total;
        }
    }

    fn add_result(&self, result: SavedResult) {
        if let Ok(mut g) = self.inbox.lock() {
            g.push(result);
        }
    }

    fn auto_paused(&self, request_number: i32) {
        if let Ok(mut g) = self.auto_paused_at.lock() {
            *g = Some(request_number);
        }
    }

    fn completed(&self) {
        self.completed.fetch_add(1, Ordering::AcqRel);
    }

    fn finished(&self) {
        self.done.store(true, Ordering::Release);
    }
}

/// A running attack: its engine for pause/stop, optional OS sandbox subprocess, and the sink its workers fill.
pub struct AttackRun {
    pub engine: Arc<AttackEngine>,
    pub sink: Arc<SharedSink>,
    sandbox: Option<Arc<SandboxHandle>>,
}

impl AttackRun {
    /// Send the attack's requests on background threads in-process (for mock transports / tests).
    pub fn start(engine: AttackEngine, transport: Arc<dyn AttackTransport>) -> Arc<AttackRun> {
        let engine = Arc::new(engine);
        let sink = Arc::new(SharedSink::default());
        let thread_engine = Arc::clone(&engine);
        let thread_sink = Arc::clone(&sink);
        if crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Io,
            "intruder-attack",
            move || {
                thread_engine.run(transport.as_ref(), thread_sink.as_ref());
            })
            .is_err()
        {
            sink.finished();
        }
        Arc::new(AttackRun {
            engine,
            sink,
            sandbox: None,
        })
    }

    /// Launch the attack inside its own isolated OS sandbox subprocess with dedicated worker threads.
    pub fn start_sandboxed(spec: AttackJobSpec) -> Result<Arc<AttackRun>, String> {
        let engine = Arc::new(spec.build_engine());
        let sink = Arc::new(SharedSink::default());
        let handle = sandbox::spawn_sandboxed_attack(spec, Arc::clone(&sink))?;
        Ok(Arc::new(AttackRun {
            engine,
            sink,
            sandbox: Some(handle),
        }))
    }

    /// A run that sends nothing, for windows over saved attacks.
    pub fn standby() -> AttackRun {
        AttackRun {
            engine: Arc::new(AttackEngine::new(
                crate::core::http_service::HttpService::new("", 80, false),
                String::new(),
                0,
                crate::intruder::attack_type::AttackType::Sniper,
                Vec::new(),
                1,
                0,
                Default::default(),
                Default::default(),
            )),
            sink: Arc::new(SharedSink::default()),
            sandbox: None,
        }
    }

    pub fn sandbox_pid(&self) -> Option<u32> {
        self.sandbox.as_ref().map(|s| s.pid)
    }

    pub fn sandbox_meta(&self) -> Option<SandboxMeta> {
        self.sink.sandbox_meta()
    }

    pub fn set_paused(&self, paused: bool) {
        self.engine.set_paused(paused);
        if let Some(sb) = &self.sandbox {
            sb.set_paused(paused);
        }
    }

    pub fn stop(&self) {
        self.engine.stop();
        if let Some(sb) = &self.sandbox {
            sb.stop();
        }
    }
}

/// Top-level Intruder workspace owning numbered attack tabs.
pub struct IntruderTool {
    pub tabs: Vec<AttackTab>,
    pub active_tab: usize,
    next_tab_id: usize,
}

impl Default for IntruderTool {
    fn default() -> Self {
        Self::new()
    }
}

impl IntruderTool {
    pub fn new() -> Self {
        Self {
            tabs: vec![AttackTab::new("1")],
            active_tab: 0,
            next_tab_id: 2,
        }
    }

    /// Open a new attack tab holding the example request, and select it.
    pub fn new_tab(&mut self, title: Option<String>) -> &mut AttackTab {
        let name = title.unwrap_or_else(|| self.next_tab_id.to_string());
        self.tabs.push(AttackTab::new(name));
        self.active_tab = self.tabs.len() - 1;
        self.next_tab_id += 1;
        &mut self.tabs[self.active_tab]
    }

    /// Open a new attack tab for a request sent to Intruder, and select it.
    pub fn open_request(&mut self, service: &HttpService, request: &HttpMessage, append: bool) {
        let tab = self.new_tab(None);
        tab.target.set_service(service);
        tab.positions.set_request(request.raw(), append);
        tab.sync_positions();
    }

    /// A copy of a tab: the same target and marked request in a new tab.
    pub fn duplicate(&mut self, from: usize) {
        let Some(source) = self.tabs.get(from) else {
            return;
        };
        let source = source.clone();
        let tab = self.new_tab(None);
        tab.target = source.target.clone();
        tab.positions = source.positions.clone();
        tab.sync_positions();
    }
}

fn attack_type_key(kind: AttackType) -> &'static str {
    match kind {
        AttackType::Sniper => "SNIPER",
        AttackType::BatteringRam => "BATTERING_RAM",
        AttackType::Pitchfork => "PITCHFORK",
        AttackType::ClusterBomb => "CLUSTER_BOMB",
    }
}

fn parse_attack_type_key(s: &str) -> Option<AttackType> {
    match s.trim().to_ascii_uppercase().as_str() {
        "SNIPER" => Some(AttackType::Sniper),
        "BATTERING_RAM" | "BATTERINGRAM" => Some(AttackType::BatteringRam),
        "PITCHFORK" => Some(AttackType::Pitchfork),
        "CLUSTER_BOMB" | "CLUSTERBOMB" => Some(AttackType::ClusterBomb),
        _ => None,
    }
}

/// Serialise an attack configuration map into `.properties` text (`IntruderTool.configText`).
pub fn config_text(config: &BTreeMap<String, String>) -> String {
    let mut out = String::from("# Kibo Intruder attack configuration\n");
    for (k, v) in config {
        escape_prop(k, true, &mut out);
        out.push('=');
        escape_prop(v, false, &mut out);
        out.push('\n');
    }
    out
}

fn escape_prop(input: &str, escape_space: bool, out: &mut String) {
    use std::fmt::Write as _;
    for (i, ch) in input.chars().enumerate() {
        match ch {
            ' ' => {
                if i == 0 || escape_space {
                    out.push('\\');
                }
                out.push(' ');
            }
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\x0c' => out.push_str("\\f"),
            '=' | ':' | '#' | '!' => {
                out.push('\\');
                out.push(ch);
            }
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{u:04x}");
                }
            }
            c => out.push(c),
        }
    }
}

/// Parse `.properties` text produced by [`config_text`] (`IntruderTool.configFrom`).
/// Text that is not a configuration returns an empty map.
pub fn config_from(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let first = lines[i].trim_start_matches([' ', '\t', '\x0c']);
        i += 1;
        if first.is_empty() || first.starts_with('#') || first.starts_with('!') {
            continue;
        }
        let mut logical = first.to_owned();
        while ends_with_odd_backslashes(&logical) && i < lines.len() {
            logical.pop();
            logical.push_str(lines[i].trim_start_matches([' ', '\t', '\x0c']));
            i += 1;
        }
        let Some((key, val)) = split_prop_line(&logical) else {
            return BTreeMap::new();
        };
        out.insert(key, val);
    }
    out
}

fn ends_with_odd_backslashes(s: &str) -> bool {
    s.chars().rev().take_while(|&c| c == '\\').count() % 2 == 1
}

fn split_prop_line(line: &str) -> Option<(String, String)> {
    let chars: Vec<char> = line.chars().collect();
    let mut idx = 0usize;
    let mut key_raw = String::new();
    while idx < chars.len() {
        let c = chars[idx];
        if c == '\\' {
            key_raw.push(c);
            idx += 1;
            if idx < chars.len() {
                key_raw.push(chars[idx]);
                idx += 1;
            }
            continue;
        }
        if matches!(c, '=' | ':' | ' ' | '\t' | '\x0c') {
            break;
        }
        key_raw.push(c);
        idx += 1;
    }
    while idx < chars.len() && matches!(chars[idx], ' ' | '\t' | '\x0c') {
        idx += 1;
    }
    if idx < chars.len() && matches!(chars[idx], '=' | ':') {
        idx += 1;
        while idx < chars.len() && matches!(chars[idx], ' ' | '\t' | '\x0c') {
            idx += 1;
        }
    }
    let val_raw: String = chars[idx..].iter().collect();
    Some((unescape_prop(&key_raw)?, unescape_prop(&val_raw)?))
}

fn unescape_prop(raw: &str) -> Option<String> {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] != '\\' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            break;
        }
        match chars[i] {
            't' => {
                out.push('\t');
                i += 1;
            }
            'n' => {
                out.push('\n');
                i += 1;
            }
            'r' => {
                out.push('\r');
                i += 1;
            }
            'f' => {
                out.push('\x0c');
                i += 1;
            }
            'u' => {
                if i + 4 >= chars.len() {
                    return None;
                }
                let hex: String = chars[i + 1..i + 5].iter().collect();
                let unit = u16::from_str_radix(&hex, 16).ok()?;
                i += 5;
                if (0xD800..=0xDBFF).contains(&unit)
                    && i + 5 < chars.len()
                    && chars[i] == '\\'
                    && chars[i + 1] == 'u'
                {
                    let lo_hex: String = chars[i + 2..i + 6].iter().collect();
                    let lo = u16::from_str_radix(&lo_hex, 16).ok()?;
                    let ch = char::decode_utf16([unit, lo]).next()?.ok()?;
                    out.push(ch);
                    i += 6;
                } else {
                    out.push(char::from_u32(u32::from(unit))?);
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    Some(out)
}

fn is_known_rule_kind(kind: &str) -> bool {
    matches!(
        kind,
        "Prefix"
            | "Suffix"
            | "MatchReplace"
            | "Substring"
            | "ReverseSubstring"
            | "Case"
            | "Encode"
            | "Decode"
            | "Hash"
            | "Raw"
            | "Skip"
            | "Base"
            | "Collaborator"
    )
}

/// Inspect a `PayloadsPanel` JSON value for unrecognized `RuleKind` variants or out-of-range
/// payload generator indices, reporting them clearly while stripping bad rule entries so valid
/// rules and sets still load intact.
fn sanitize_payloads_json_value(val: &mut serde_json::Value, report: &mut ConfigImportReport) {
    let Some(sets) = val
        .get_mut("sets")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    let max_type = crate::intruder::payload_set::PayloadSet::LABELS.len() as u64;
    for set in sets {
        if let Some(selected) = set.get("selected").and_then(serde_json::Value::as_u64)
            && selected >= max_type
        {
            report
                .unrecognized_keys
                .push(format!("payload_type:{selected}"));
        }
        let Some(rules) = set
            .get_mut("processor")
            .and_then(|p| p.get_mut("rules"))
            .and_then(serde_json::Value::as_array_mut)
        else {
            continue;
        };
        rules.retain(|rule| {
            let Some(kind) = rule.get("kind").and_then(serde_json::Value::as_str) else {
                report
                    .unrecognized_keys
                    .push("processor.rule.kind:<missing>".to_owned());
                return false;
            };
            if is_known_rule_kind(kind) {
                true
            } else {
                report
                    .unrecognized_keys
                    .push(format!("processor.rule.kind:{kind}"));
                false
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_collects_every_problem_at_once() {
        let mut tab = AttackTab::new("1");
        tab.target.url = String::new();
        tab.positions.set_marked_text("GET / HTTP/1.0\r\n\r\n");
        tab.sync_positions();
        let errors = tab.validate();
        assert!(errors.contains(&"No payload positions defined.".to_owned()));
        assert!(errors.contains(&"No target host is set.".to_owned()));
        // With no positions there is still one (empty) payload set to report.
        assert!(errors.contains(&"Payload position 1: The payload list is empty.".to_owned()));
        assert_eq!(errors.len(), 3);
    }

    #[test]
    fn empty_payload_list_is_reported_per_position() {
        let mut tab = AttackTab::new("1");
        tab.target.url = "http://example.invalid/".into();
        tab.positions
            .set_marked_text("GET /a?x=§v§&y=§w§ HTTP/1.0\r\n\r\n");
        tab.payloads.set_attack(AttackType::Pitchfork, 2);
        let errors = tab.validate();
        assert!(errors.contains(&"Payload position 1: The payload list is empty.".to_owned()));
        assert!(errors.contains(&"Payload position 2: The payload list is empty.".to_owned()));
        // An item in the first set answers the first position; the second still runs dry.
        tab.payloads.sets[0].simple.add_item("one");
        let errors = tab.validate();
        assert_eq!(
            errors,
            vec!["Payload position 2: The payload list is empty.".to_owned()]
        );
    }

    #[test]
    fn sniper_one_set_feeds_every_position() {
        let mut tab = AttackTab::new("1");
        tab.target.url = "http://example.invalid/".into();
        tab.positions
            .set_marked_text("GET /a?x=§v§&y=§w§ HTTP/1.0\r\n\r\n");
        tab.payloads.sets[0].simple.add_item("1");
        tab.payloads.sets[0].simple.add_item("2");
        tab.sync_positions();
        let engine = tab.build_engine(&[]).unwrap();
        let combos = engine.build_combos();
        assert_eq!(combos.len(), 4); // 2 positions * 2 payloads; the baseline joins in run()
    }

    #[test]
    fn pool_choice_carries_concurrency_and_delay() {
        let mut pool = ResourcePool::new("Narrow");
        pool.limit_concurrent = true;
        pool.concurrent = 4;
        pool.delay_on = true;
        pool.delay_ms = 250;
        let choice = PoolChoice {
            use_existing: true,
            existing: "Narrow".into(),
            new_pool: ResourcePool::new(String::new()),
        };
        let tab = AttackTab {
            pool: choice,
            ..Default::default()
        };
        assert_eq!(tab.threads(&[pool.clone()]), 4);
        assert_eq!(tab.throttle(&[pool]), 250);
    }

    #[test]
    fn a_base_rule_gives_each_position_its_own_payloads() {
        use crate::intruder::payload_processor::{ProcessingRule, RuleKind};
        let mut tab = AttackTab::new("1");
        tab.target.url = "http://example.invalid/".into();
        tab.positions
            .set_marked_text("GET /a?x=§v§&y=§w§ HTTP/1.0\r\n\r\n");
        tab.payloads.sets[0].processor.rules.push(ProcessingRule {
            enabled: true,
            kind: RuleKind::Base,
            a: "{base}".into(),
            b: String::new(),
            from: 0,
            length: 0,
            location: false,
        });
        tab.payloads.sets[0].simple.items = vec!["{base}".to_owned()];
        tab.payloads.sets[0].processor.encode_enabled = false;
        tab.sync_positions();
        let engine = tab.build_engine(&[]).unwrap();
        let combos = engine.build_combos();
        // Sniper with a base rule materialises payloads per position: each position's own value.
        assert_eq!(combos.len(), 2); // "v", then "w"; the baseline joins in run()
        assert_eq!(combos[0].label, "v");
        assert_eq!(combos[1].label, "w");
    }
}
