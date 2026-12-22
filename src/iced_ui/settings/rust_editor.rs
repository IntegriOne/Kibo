//! Rust user preferences. Intercept startup belongs to the installation, not a project.
use super::{Preferences, Store, proxy::InterceptStart};
use crate::{
    message_view::{BodyCharset, CharsetMode, Mode, ViewChange},
    traffic::INSPECTOR_WIDGETS,
};
use kibo::{Result, engine::scan_config_store::parse_properties};
use std::{fmt::Write, path::Path};

const SIDES: [&str; 2] = ["editor.request", "editor.response"];
const HEADERS: [&str; 2] = ["editor.hideRequestHeaders", "editor.hideResponseHeaders"];
const STARTUP: &str = "proxy.intercept.startup";
const LAST: &str = "proxy.intercept.last";

fn slug(name: &str) -> String {
    name.to_ascii_lowercase().replace(' ', "-")
}

fn switches(p: &mut Preferences) -> [(&'static str, &mut bool); 7] {
    let [request, response] = &mut p.highlight;
    [
        ("editor.display.highlightRequest", request),
        ("editor.display.highlightResponse", response),
        ("editor.display.prettyByDefault", &mut p.pretty),
        (
            "editor.display.hideDecodedOnHover",
            &mut p.hide_decoded_on_hover,
        ),
        ("editor.search.caseSensitive", &mut p.case_sensitive),
        ("editor.search.regex", &mut p.regex),
        ("editor.search.autoScroll", &mut p.auto_scroll),
    ]
}

fn boolean(key: &str, value: &str) -> Result<bool> {
    if value.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if value.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(format!("Expected true or false for {key}").into())
    }
}

// Only apply the new preferences once the entire set of recognized values parses.
#[allow(dead_code)]
pub(super) fn load(path: &Path, store: &mut Store) -> Result<String> {
    load_with_tasks(path, store).map(|(msg, _)| msg)
}

#[derive(Debug, Default)]
pub(super) struct TaskProperties {
    pub(super) task_schedules: Option<Vec<kibo::core::task_schedule::Entry>>,
    pub(super) new_tasks_paused: Option<bool>,
}

pub(super) fn load_with_tasks(path: &Path, store: &mut Store) -> Result<(String, TaskProperties)> {
    let bytes = kibo::read_local(path)?;
    let mut fields = parse_properties(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))?;
    let total = fields.len();
    let mut task_props = TaskProperties::default();
    if let Some(raw_schedule) = fields.remove(kibo::core::task_schedule::KEY) {
        task_props.task_schedules = Some(kibo::core::task_schedule::parse(&raw_schedule));
    }
    if let Some(autostart) = fields.remove("tasks.autostart") {
        let norm = autostart.trim().to_ascii_lowercase();
        task_props.new_tasks_paused = match norm.as_str() {
            "pause" | "true" => Some(true),
            "start" | "false" => Some(false),
            _ => return Err("Expected start or pause for tasks.autostart".into()),
        };
    }
    let mut p = store.current.clone();
    if let Some(mode) = fields.remove(STARTUP) {
        p.intercept_start = match mode.trim() {
            "always" => InterceptStart::Always,
            "never" => InterceptStart::Never,
            "restore" => InterceptStart::Restore,
            _ => return Err(format!("Expected always, never or restore for {STARTUP}.").into()),
        };
    }
    let last = fields
        .remove(LAST)
        .map(|raw| boolean(LAST, raw.trim()))
        .transpose()?;
    if let Some(mode) = fields.remove("editor.charset") {
        p.body_charset.mode = CharsetMode::ALL
            .into_iter()
            .find(|value| value.key() == mode)
            .ok_or("Invalid editor.charset setting")?;
    }
    if let Some(name) = fields.remove("editor.charset.name") {
        if BodyCharset::supports(&name) {
            p.body_charset.name = name;
        } else if p.body_charset.mode == CharsetMode::Specific {
            return Err("Unsupported editor.charset.name setting".into());
        } else {
            fields.insert("editor.charset.name".into(), name);
        }
    }
    for (key, value) in switches(&mut p) {
        if let Some(raw) = fields.remove(key) {
            *value = boolean(key, &raw)?;
        }
    }
    for (side, prefix) in SIDES.iter().enumerate() {
        let key = HEADERS[side];
        let headers = &mut p.hidden_headers[side];
        if let Some(value) = fields.remove(key) {
            headers.enabled = boolean(key, &value)?;
        }
        if let Some(list) = fields.remove(&format!("{key}.list")) {
            // InterfacePages treats an empty property as the factory list.
            headers.names = if list.is_empty() {
                kibo::core::header_visibility::HeaderVisibility::defaults(side == 1).names
            } else {
                let mut names = Vec::new();
                let mut seen = std::collections::HashSet::new();
                for name in list.lines().map(str::trim).filter(|n| !n.is_empty()) {
                    if !kibo::core::header_visibility::HeaderVisibility::valid_name(name) {
                        return Err(format!("Invalid header name in {key}.list").into());
                    }
                    if seen.insert(name.to_ascii_lowercase()) {
                        names.push(name.to_owned());
                    }
                }
                names
            };
        }
        let views = &mut p.editor_views[side];
        let response = side == 1;
        if let Some(order) = fields.remove(&format!("{prefix}.order")) {
            views.restore_order(response, &order);
        }
        for mode in views.ordered(response) {
            let base = format!("{prefix}.{}", slug(mode.label()));
            let key = format!("{base}.show");
            if mode != Mode::Raw
                && let Some(raw) = fields.remove(&key)
            {
                views.change(response, ViewChange::Show(mode, boolean(&key, &raw)?));
            }
            let key = format!("{base}.wrap");
            if mode.table()
                && let Some(raw) = fields.remove(&key)
            {
                views.change(response, ViewChange::Wrap(mode, boolean(&key, &raw)?));
            }
        }
    }
    if let Some(position) = fields.remove("sidepanel.position") {
        p.inspector_left = match position.as_str() {
            "left" => true,
            "right" => false,
            _ => return Err("Invalid sidepanel.position".into()),
        };
    }
    if let Some(mode) = fields.remove("sidepanel.mode") {
        p.inspector_collapsed = match mode.as_str() {
            "collapsed" => true,
            "auto" => false,
            _ => return Err("Invalid sidepanel.mode".into()),
        };
    }
    if let Some(order) = fields.remove("inspector.order") {
        let mut seen = [false; 7];
        let mut next = 0;
        for name in order.split('|').chain(INSPECTOR_WIDGETS) {
            if let Some(index) = INSPECTOR_WIDGETS.iter().position(|&widget| widget == name)
                && !seen[index]
            {
                p.order[next] = index;
                seen[index] = true;
                next += 1;
            }
        }
    }
    // The Selection widget is always visible, open and wrapped.
    for (index, name) in INSPECTOR_WIDGETS.iter().enumerate().skip(1) {
        for (suffix, target) in [
            ("show", &mut p.visible[index]),
            ("open", &mut p.expanded[index]),
            ("wrap", &mut p.inspector_wrap[index]),
        ] {
            let key = format!("inspector.{}.{suffix}", slug(name));
            if let Some(raw) = fields.remove(&key) {
                *target = boolean(&key, &raw)?;
            }
        }
    }
    let skipped = fields.len();
    let loaded = total - skipped;
    if loaded == 0 {
        return Err("No supported Rust user settings found.".into());
    }
    p.validate()?;
    store.current = p;
    if let Some(enabled) = last {
        store.proxy.last_intercept = enabled;
    }
    Ok((
        format!("Loaded {loaded} Rust user settings. Skipped {skipped} other settings."),
        task_props,
    ))
}

#[allow(dead_code)]
pub(super) fn save(path: &Path, store: &Store) -> Result<()> {
    save_with_tasks(path, store, &[], false)
}

pub(super) fn save_with_tasks(
    path: &Path,
    store: &Store,
    schedules: &[kibo::core::task_schedule::Entry],
    new_tasks_paused: bool,
) -> Result<()> {
    let mut p = store.current.clone();
    let startup = match p.intercept_start {
        InterceptStart::Always => "always",
        InterceptStart::Never => "never",
        InterceptStart::Restore => "restore",
    };
    // Header names are ASCII field tokens. Escape list separators for Properties.load.
    let mut out = String::from("#Kibo user settings\n");
    writeln!(out, "{STARTUP}={startup}")?;
    writeln!(out, "{LAST}={}", store.proxy.last_intercept)?;
    writeln!(out, "editor.charset={}", p.body_charset.mode.key())?;
    writeln!(out, "editor.charset.name={}", p.body_charset.name)?;
    for (key, value) in switches(&mut p) {
        writeln!(out, "{key}={value}")?;
    }
    for (side, prefix) in SIDES.iter().enumerate() {
        let key = HEADERS[side];
        let headers = &p.hidden_headers[side];
        writeln!(out, "{key}={}", headers.enabled)?;
        // A single blank line keeps an explicitly cleared list empty when imported into older versions.
        writeln!(out, "{key}.list={}\\n", headers.names.join("\\n"))?;
        let views = &p.editor_views[side];
        let modes = views.ordered(side == 1);
        let order = modes
            .iter()
            .map(|m| m.label())
            .collect::<Vec<_>>()
            .join("|");
        writeln!(out, "{prefix}.order={order}")?;
        for mode in modes {
            let base = format!("{prefix}.{}", slug(mode.label()));
            if mode != Mode::Raw {
                writeln!(out, "{base}.show={}", views.shown(mode))?;
            }
            if mode.table() {
                writeln!(out, "{base}.wrap={}", views.wraps(mode))?;
            }
        }
    }
    let position = if p.inspector_left { "left" } else { "right" };
    let mode = if p.inspector_collapsed {
        "collapsed"
    } else {
        "auto"
    };
    writeln!(out, "sidepanel.position={position}")?;
    writeln!(out, "sidepanel.mode={mode}")?;
    let order = p.order.map(|index| INSPECTOR_WIDGETS[index]).join("|");
    writeln!(out, "inspector.order={order}")?;
    for (index, name) in INSPECTOR_WIDGETS.iter().enumerate().skip(1) {
        let base = format!("inspector.{}", slug(name));
        writeln!(out, "{base}.show={}", p.visible[index])?;
        writeln!(out, "{base}.open={}", p.expanded[index])?;
        writeln!(out, "{base}.wrap={}", p.inspector_wrap[index])?;
    }
    writeln!(
        out,
        "tasks.autostart={}",
        if new_tasks_paused { "pause" } else { "start" }
    )?;
    if !schedules.is_empty() {
        let formatted = kibo::core::task_schedule::format(schedules)
            .replace('\\', "\\\\")
            .replace('\t', "\\t")
            .replace('\n', "\\n");
        writeln!(out, "{}={formatted}", kibo::core::task_schedule::KEY)?;
    }
    kibo::save_local(path, out.as_bytes())
}
