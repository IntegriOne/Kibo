//! Native report wizard for the main window. Snapshot only the selected findings.
#[cfg(test)]
mod tests;
mod view;

use crate::{App, Message as M, Popup, View};
use iced::{Task, keyboard};
use kibo::{
    Issue,
    issue_report::{Messages, Organise, Plan, Written},
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(windows)]
const LOCAL_FILE_REQUIRED: &str = "Choose a local file, not a network, device, or stream path.";

#[derive(Debug, Clone, Copy)]
pub enum Selection {
    Chosen,
    All,
    Visible,
    Group(usize),
    One(usize),
}
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Section {
    Background,
    Remediation,
    References,
    Detail,
    RemediationDetail,
    Classes,
}
#[derive(Debug, Clone)]
pub enum Event {
    Open(Selection),
    OpenXml(Selection),
    OpenSite(String),
    Back,
    Next,
    Close,
    Html(bool),
    Base64(bool),
    Detail(Section, bool),
    Mode(usize, Messages),
    Limit(usize, bool),
    Bytes(usize, String),
    Adjust(usize, i32),
    Page(usize),
    All(bool),
    Type(usize, bool),
    FalsePositives(bool),
    File(String),
    Choose,
    FileChosen(Option<PathBuf>),
    Title(String),
    Organise(Organise),
    Levels(u8),
    Table(bool),
    Chart(bool),
    ExportSarif,
    ExportMarkdown,
    ExtraExported(Result<Option<String>, String>),
    Done(Result<Written, String>),
}
use Event as E;
pub(super) fn open(selection: Selection) -> M {
    M::Report(E::Open(selection))
}

pub(super) fn open_xml(selection: Selection) -> M {
    M::Report(E::OpenXml(selection))
}

pub(crate) fn open_site(origin: &str) -> M {
    M::Report(E::OpenSite(origin.to_owned()))
}

struct Kind {
    name: String,
    count: usize,
    selected: bool,
}
#[derive(Debug, Clone, Copy, PartialEq)]
enum Step {
    Format,
    Details,
    Messages,
    Types,
    Structure,
    Progress,
}
#[derive(Default)]
enum Progress {
    #[default]
    Ready,
    Writing,
    Done(Written),
    Failed(String),
}
struct Limit {
    enabled: bool,
    bytes: String,
}
impl Default for Limit {
    fn default() -> Self {
        Self {
            enabled: false,
            bytes: "5000".into(),
        }
    }
}
impl Limit {
    fn value(&self, mode: Messages) -> Result<usize, &'static str> {
        if !self.enabled || mode == Messages::None {
            return Ok(0);
        }
        self.bytes
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|n| (100..=10_000_000).contains(n))
            .ok_or("Enter a byte limit from 100 to 10,000,000.")
    }
}

#[cfg(windows)]
fn is_local_file_path(path: &Path) -> bool {
    use std::path::{Component, Prefix};

    path.components().all(|component| match component {
        Component::Prefix(prefix) => {
            matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        }
        // A colon outside a drive prefix can name an alternate data stream.
        Component::Normal(part) => !part.as_encoded_bytes().contains(&b':'),
        _ => true,
    })
}

pub(super) struct Wizard {
    issues: Arc<[Issue]>,
    types: Vec<Kind>,
    offset: usize,
    step: Step,
    plan: Plan,
    limits: [Limit; 2],
    basename: String,
    file: String,
    choosing: bool,
    error: String,
    notice: String,
    progress: Progress,
}
impl Wizard {
    fn new(issues: Vec<Issue>, origin: Option<&str>) -> Self {
        let mut ordered: Vec<_> = issues.iter().collect();
        ordered.sort_by_cached_key(|i| i.report_rank());
        let mut groups = indexmap::IndexMap::<&str, usize>::new();
        for issue in ordered {
            *groups.entry(&issue.title).or_default() += 1;
        }
        let types = groups
            .into_iter()
            .map(|(name, count)| Kind {
                name: name.into(),
                count,
                selected: true,
            })
            .collect();
        let mut prefix = "kibo-report".to_owned();
        if let Some(url) = origin.and_then(|origin| url::Url::parse(origin).ok())
            && let Some(host) = url.host_str()
        {
            prefix.push('-');
            prefix.extend(host.trim_matches(['[', ']']).chars().take(100).map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') {
                    c
                } else {
                    '_'
                }
            }));
        }
        Self {
            issues: issues.into(),
            types,
            offset: 0,
            step: Step::Format,
            plan: Plan::default(),
            limits: Default::default(),
            basename: format!("{prefix}-{}", chrono::Local::now().format("%Y%m%d-%H%M%S")),
            file: String::new(),
            choosing: false,
            error: String::new(),
            notice: String::new(),
            progress: Progress::Ready,
        }
    }
    fn extension(&self) -> &'static str {
        if self.plan.options.html {
            "html"
        } else {
            "xml"
        }
    }
    fn suggested_filename(&self) -> String {
        format!("{}.{}", self.basename, self.extension())
    }
    fn path(&self) -> PathBuf {
        if self.file.trim().is_empty() {
            crate::outputs::REPORTS
                .directory()
                .or_else(std::env::home_dir)
                .unwrap_or_default()
                .join(self.suggested_filename())
        } else {
            PathBuf::from(self.file.trim())
        }
    }
    fn browse(&mut self) -> Task<M> {
        let path = self.path();
        #[cfg(windows)]
        let path = if is_local_file_path(&path) {
            path
        } else {
            PathBuf::from(self.suggested_filename())
        };
        let mut dlg = rfd::AsyncFileDialog::new()
            .set_title("Save report to a new file")
            .add_filter("Kibo report", &[self.extension()]);
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            dlg = dlg.set_directory(dir);
        }
        if let Some(name) = path.file_name() {
            dlg = dlg.set_file_name(name.to_string_lossy());
        }
        self.choosing = true;
        Task::perform(
            async move { dlg.save_file().await.map(|file| file.path().to_path_buf()) },
            |path| M::Report(E::FileChosen(path)),
        )
    }
    fn back(&mut self) {
        self.step = match self.step {
            Step::Format | Step::Details => Step::Format,
            Step::Messages => Step::Details,
            Step::Types => Step::Messages,
            Step::Structure => Step::Types,
            Step::Progress if matches!(self.progress, Progress::Failed(_)) => Step::Structure,
            Step::Progress => return,
        };
        self.progress = Progress::Ready;
    }
    fn forward(&mut self) -> Result<Task<M>, &'static str> {
        self.step = match self.step {
            Step::Format => Step::Details,
            Step::Details => Step::Messages,
            Step::Messages => {
                let o = &mut self.plan.options;
                o.request_limit = self.limits[0].value(o.requests)?;
                o.response_limit = self.limits[1].value(o.responses)?;
                Step::Types
            }
            Step::Types => {
                self.plan.options.types = Some(
                    self.types
                        .iter()
                        .filter(|t| t.selected)
                        .map(|t| t.name.clone())
                        .collect(),
                );
                if !self.issues.iter().any(|i| self.plan.includes(i)) {
                    return Err("Select an issue type with at least one included finding.");
                }
                if self.file.trim().is_empty() {
                    self.file = self.path().to_string_lossy().into_owned();
                }
                Step::Structure
            }
            Step::Structure => {
                if self.file.trim().is_empty() {
                    return Err("Select a file for the report.");
                }
                let mut path = self.path();
                #[cfg(windows)]
                if !is_local_file_path(&path) {
                    return Err(LOCAL_FILE_REQUIRED);
                }
                if path.extension().is_none() {
                    path.set_extension(self.extension());
                }
                if !path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case(self.extension()))
                {
                    return Err(if self.plan.options.html {
                        "Choose a file ending in .html."
                    } else {
                        "Choose a file ending in .xml."
                    });
                }
                self.file = path.to_string_lossy().into_owned();
                self.step = Step::Progress;
                self.progress = Progress::Writing;
                let issues = Arc::clone(&self.issues);
                let plan = self.plan.clone();
                return Ok(Task::perform(
                    async move {
                        // The local writer publishes without replacing a destination.
                        crate::workers::run(move || {
                            plan.generate(&path, &issues).map_err(|error| {
                                if error.downcast_ref::<tempfile::PersistError>().is_some_and(
                                    |error| error.error.kind() == std::io::ErrorKind::AlreadyExists,
                                ) {
                                    "This file already exists. Choose a new file name.".into()
                                } else {
                                    error.to_string()
                                }
                            })
                        })
                        .await
                        .map_err(str::to_owned)?
                    },
                    |result| M::Report(E::Done(result)),
                ));
            }
            Step::Progress => Step::Progress,
        };
        Ok(Task::none())
    }
    fn update(&mut self, event: E) -> Task<M> {
        if self.choosing {
            if let E::FileChosen(path) = event {
                self.choosing = false;
                if let Some(path) = path {
                    #[cfg(windows)]
                    if !is_local_file_path(&path) {
                        self.error = LOCAL_FILE_REQUIRED.into();
                        return Task::none();
                    }
                    self.file = path.to_string_lossy().into_owned();
                }
            }
            return Task::none();
        }
        if matches!(self.progress, Progress::Writing) {
            if let E::Done(result) = event {
                self.progress = match result {
                    Ok(info) => Progress::Done(info),
                    Err(e) => Progress::Failed(e),
                };
            }
            return Task::none();
        }
        self.error.clear();
        let o = &mut self.plan.options;
        match event {
            E::Next => match self.forward() {
                Ok(task) => return task,
                Err(reason) => self.error = reason.into(),
            },
            E::Back => self.back(),
            E::Html(html) => {
                if html != o.html && !self.file.is_empty() {
                    let path = Path::new(&self.file);
                    if path.extension().is_some_and(|s| {
                        s.eq_ignore_ascii_case(if o.html { "html" } else { "xml" })
                    }) {
                        self.file = path
                            .with_extension(if html { "html" } else { "xml" })
                            .to_string_lossy()
                            .into_owned();
                    }
                }
                o.html = html;
            }
            E::Base64(v) => o.base64 = v,
            E::Detail(d, v) => match d {
                Section::Background => o.background = v,
                Section::Remediation => o.remediation = v,
                Section::References => o.references = v,
                Section::Detail => o.detail = v,
                Section::RemediationDetail => self.plan.remediation_detail = v,
                Section::Classes => o.classifications = v,
            },
            E::Mode(0, m) => o.requests = m,
            E::Mode(_, m) => o.responses = m,
            E::Limit(i, v) => self.limits[i].enabled = v,
            E::Bytes(i, s) => self.limits[i].bytes = s,
            E::Adjust(i, delta) => {
                let limit = &mut self.limits[i];
                let value = limit.bytes.parse::<i32>().unwrap_or(5000);
                limit.bytes = value
                    .saturating_add(delta)
                    .clamp(100, 10_000_000)
                    .to_string();
            }
            E::Page(i) => {
                self.offset = i.min(self.types.len().saturating_sub(1) / 100 * 100);
                return iced::widget::operation::snap_to(
                    "report-types",
                    iced::widget::operation::RelativeOffset::START,
                );
            }
            E::All(v) => self.types.iter_mut().for_each(|kind| kind.selected = v),
            E::Type(index, v) => {
                if let Some(kind) = self.types.get_mut(index) {
                    kind.selected = v;
                }
            }
            E::FalsePositives(v) => o.false_positives = v,
            E::File(path) => self.file = path,
            E::Choose if self.step == Step::Structure => return self.browse(),
            E::Title(s) => o.title = s,
            E::Organise(by) => o.organise = by,
            E::Levels(v) => o.contents_levels = v,
            E::Table(v) => o.summary_table = v,
            E::Chart(v) => o.summary_chart = v,
            E::Open(_)
            | E::OpenXml(_)
            | E::OpenSite(_)
            | E::Close
            | E::Choose
            | E::FileChosen(_)
            | E::Done(_) => {}
            E::ExportSarif | E::ExportMarkdown => {
                let sarif = matches!(event, E::ExportSarif);
                let issues = self.issues.clone();
                let title = if self.plan.options.title.trim().is_empty() {
                    "Kibo Security Report".to_owned()
                } else {
                    self.plan.options.title.trim().to_owned()
                };
                return Task::perform(
                    async move {
                        let (ext, label, default_name) = if sarif {
                            ("sarif", "SARIF 2.1.0", "kibo-report.sarif")
                        } else {
                            ("md", "Markdown", "kibo-report.md")
                        };
                        let Some(file) = rfd::AsyncFileDialog::new()
                            .set_title(format!("Export {label} report"))
                            .add_filter(label, &[ext])
                            .set_file_name(default_name)
                            .save_file()
                            .await
                        else {
                            return Ok(None);
                        };
                        let path = file.path().to_owned();
                        kibo::core::resource_pool::spawn_blocking_managed(
                            kibo::core::resource_pool::ThreadClass::Io,
                            "ui-report-export",
                            move || {
                            let content = if sarif {
                                format_sarif_snapshot(&issues, &title)?
                            } else {
                                format_markdown_snapshot(&issues, &title)
                            };
                            kibo::core::private_files::write_bytes(&path, content.as_bytes())
                                .map_err(|e| format!("Failed to write {label} report (existing file preserved): {e}"))?;
                            Ok(Some(format!("Saved {label} report: {}", path.display())))
                        })
                        .await
                        .map_err(|e| e.to_string())?
                    },
                    |res| M::Report(E::ExtraExported(res)),
                );
            }
            E::ExtraExported(Ok(Some(msg))) => {
                self.error.clear();
                self.notice = msg;
            }
            E::ExtraExported(Ok(None)) => {}
            E::ExtraExported(Err(err)) => {
                self.notice.clear();
                self.error = err;
            }
        }
        Task::none()
    }
}
impl App {
    pub(super) fn report_event(&mut self, event: E) -> Task<M> {
        let start = match &event {
            E::Open(selection) => Some((*selection, true, None)),
            E::OpenXml(selection) => Some((*selection, false, None)),
            E::OpenSite(origin) => Some((Selection::Visible, true, Some(origin.as_str()))),
            _ => None,
        };
        if let Some((selection, html, origin)) = start {
            if self.report.is_none() {
                let mut wizard = Wizard::new(self.report_items(selection), origin);
                wizard.plan.options.html = html;
                self.report = Some(Box::new(wizard));
                self.popup = Some(Popup::Report);
            }
            return Task::none();
        }
        let Some(wizard) = self.report.as_mut() else {
            return Task::none();
        };
        if matches!(event, E::Close)
            || matches!(event, E::Next)
                && (wizard.issues.is_empty() || wizard.step == Step::Progress)
        {
            if !wizard.choosing && !matches!(wizard.progress, Progress::Writing) {
                self.report = None;
                self.popup = None;
            }
            return Task::none();
        }
        wizard.update(event)
    }
    pub(super) fn report_modal(&mut self, message: &M) -> Option<Task<M>> {
        use keyboard::{Key, key::Named};
        match message {
            M::Report(_)
            | M::Resized(..)
            | M::Map(..)
            | M::Comparison(..)
            | M::SearchWindow(..)
            | M::RefreshSearch => None,
            M::Close(id) if *id != self.main_window => None,
            M::Dismiss | M::Close(_) => Some(self.report_event(E::Close)),
            M::Key(
                id,
                keyboard::Event::KeyPressed {
                    key, repeat: false, ..
                },
            ) if *id == self.main_window => match key.as_ref() {
                Key::Named(Named::Escape) => Some(self.report_event(E::Close)),
                Key::Named(Named::Enter) => Some(self.report_event(E::Next)),
                _ => Some(Task::none()),
            },
            _ => Some(Task::none()),
        }
    }
}

fn format_sarif_snapshot(issues: &[Issue], title: &str) -> Result<String, String> {
    let mut rules_map = std::collections::BTreeMap::<String, serde_json::Value>::new();
    let mut results = Vec::with_capacity(issues.len());
    for issue in issues {
        let rule_id = issue.title.to_ascii_lowercase().replace(' ', "-");
        let level = match issue.severity.to_ascii_lowercase().as_str() {
            "high" | "critical" => "error",
            "medium" => "warning",
            _ => "note",
        };
        rules_map.entry(rule_id.clone()).or_insert_with(|| {
            serde_json::json!({
                "id": rule_id,
                "name": issue.title,
                "shortDescription": { "text": issue.title },
                "fullDescription": { "text": issue.background },
                "help": { "text": issue.remediation },
                "defaultConfiguration": { "level": level },
            })
        });
        let uri = format!("{}{}", issue.host, issue.path);
        results.push(serde_json::json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": if issue.detail.is_empty() { &issue.evidence } else { &issue.detail } },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri }
                }
            }],
            "properties": {
                "severity": issue.severity,
                "confidence": issue.confidence,
            }
        }));
    }
    let rules: Vec<serde_json::Value> = rules_map.into_values().collect();
    let doc = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Kibo",
                    "informationUri": "https://github.com/IntegriOne/Kibo",
                    "rules": rules,
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "properties": { "title": title }
            }],
            "results": results,
        }]
    });
    serde_json::to_string_pretty(&doc).map_err(|e| format!("failed to serialize SARIF: {e}"))
}

fn format_markdown_snapshot(issues: &[Issue], title: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "# {title}\n");
    let _ = writeln!(out, "| Severity | Confidence | Title | Location |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for issue in issues {
        let loc = format!("{}{}", issue.host, issue.path).replace('|', "\\|");
        let name = issue.title.replace('|', "\\|");
        let _ = writeln!(
            out,
            "| {} | {} | {name} | `{loc}` |",
            issue.severity, issue.confidence,
        );
    }
    for issue in issues {
        let _ = writeln!(out, "\n## {} ({})\n", issue.title, issue.severity);
        let _ = writeln!(out, "- **Location:** `{}{}`", issue.host, issue.path);
        let _ = writeln!(out, "- **Confidence:** {}", issue.confidence);
        if !issue.detail.is_empty() {
            let _ = writeln!(out, "\n### Detail\n\n{}", issue.detail);
        }
        if !issue.evidence.is_empty() {
            let _ = writeln!(out, "\n### Evidence\n\n{}", issue.evidence);
        }
        if !issue.remediation.is_empty() {
            let _ = writeln!(out, "\n### Remediation\n\n{}", issue.remediation);
        }
    }
    out
}
