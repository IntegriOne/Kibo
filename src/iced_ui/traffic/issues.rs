//! Grouped issue browser. Reports may not include any HTTP messages.
//! Correlated entries are labelled as workspace traffic, never as issue proof.
use super::{App, Event as E, Issue, M, Tab, View, sites::Node};
use crate::{
    report::{self, Selection},
    widgets::*,
};
use iced::{
    Center, Color, Fill, Length, Task,
    widget::{column, *},
};
use kibo::Entry;
use std::collections::HashSet;
use url::Position;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Detail {
    #[default]
    Advisory,
    Request,
    Response,
    Path,
    Log,
}
#[derive(Debug, Clone)]
pub enum Action {
    Select(usize),
    Expand(usize),
    Detail(Detail),
    AllLocations(bool),
    More,
    ToggleSearch(bool),
    SearchQuery(String),
    SearchStep(bool),
    SearchCase(bool),
    JumpEvidence(usize),
}

#[derive(Default, Debug, Clone)]
pub(crate) struct Browser {
    pub selected: Option<usize>,
    open: HashSet<usize>,
    pub detail: Detail,
    all_locations: Option<bool>,
    more: usize,
    pub search_open: bool,
    pub search_query: String,
    pub search_active: usize,
    pub search_case: bool,
    pub evidence_active: usize,
}
const BATCH: usize = 300;
const DETAIL_SCROLL_ID: &str = "issue-detail";
const DETAIL_SEARCH_ID: &str = "issue-detail-search";

fn send(action: Action) -> M {
    M::Traffic(E::Finding(action))
}
impl Browser {
    fn visible_locations(&self, count: usize, prefs: &crate::settings::Preferences) -> usize {
        if !prefs.group_evidence || self.all_locations.unwrap_or(prefs.expand_evidence) {
            count
        } else {
            count.min(5)
        }
    }
    pub fn update(&mut self, action: Action) -> Task<M> {
        match action {
            Action::Select(id) => {
                self.selected = Some(id);
                self.all_locations = None;
                self.search_active = 0;
                self.evidence_active = 0;
            }
            Action::Expand(id) => {
                if !self.open.remove(&id) {
                    self.open.insert(id);
                }
                return Task::none();
            }
            Action::Detail(detail) => {
                self.detail = detail;
                self.search_active = 0;
                self.evidence_active = 0;
            }
            Action::AllLocations(value) => self.all_locations = Some(value),
            Action::More => {
                self.more += BATCH;
                return Task::none();
            }
            Action::ToggleSearch(open) => {
                self.search_open = open;
                if open {
                    return operation::focus(DETAIL_SEARCH_ID)
                        .chain(operation::select_all(DETAIL_SEARCH_ID));
                }
                self.search_query.clear();
                self.search_active = 0;
                return Task::none();
            }
            Action::SearchQuery(query) => {
                self.search_query = query;
                self.search_active = 0;
                return Task::none();
            }
            Action::SearchStep(_) | Action::JumpEvidence(_) => {
                return Task::none();
            }
            Action::SearchCase(case_sensitive) => {
                self.search_case = case_sensitive;
                self.search_active = 0;
                return Task::none();
            }
        }
        operation::snap_to(DETAIL_SCROLL_ID, operation::RelativeOffset::START)
    }
}
fn host_matches(host: &str, origin: &str) -> bool {
    if host.eq_ignore_ascii_case(origin) {
        return true;
    }
    if host.contains("://") {
        return url::Url::parse(host).is_ok_and(|u| u.origin().ascii_serialization() == origin);
    }
    url::Url::parse(origin).is_ok_and(|u| {
        u.host_str().is_some_and(|h| h.eq_ignore_ascii_case(host))
            || u[Position::BeforeHost..Position::AfterPort].eq_ignore_ascii_case(host)
    })
}
fn under(node: &Node, issue: &Issue) -> bool {
    let (path, query) = issue.path.split_once('?').unwrap_or((&issue.path, ""));
    host_matches(&issue.host, node.origin()) && node.contains_issue(path, query)
}
type Group<'a> = Vec<(usize, &'a Issue)>;
#[cfg(test)]
fn groups<'a>(
    issues: impl Iterator<Item = &'a Issue>,
    nodes: &[Node],
    query: &str,
) -> Vec<Group<'a>> {
    groups_for(issues, nodes, query, |_| true)
}

fn groups_for<'a>(
    issues: impl Iterator<Item = &'a Issue>,
    nodes: &[Node],
    query: &str,
    include: impl Fn(&Issue) -> bool,
) -> Vec<Group<'a>> {
    let q = query.trim().to_lowercase();
    let mut sorted: Vec<_> = issues
        .enumerate()
        .filter(|(_, x)| {
            include(x)
                && (nodes.is_empty() || nodes.iter().any(|n| under(n, x)))
                && (q.is_empty()
                    || [
                        &x.title,
                        &x.host,
                        &x.path,
                        &x.parameter,
                        &x.severity,
                        &x.confidence,
                        &x.cwe,
                        &x.source,
                    ]
                    .iter()
                    .any(|s| s.to_lowercase().contains(&q)))
        })
        .collect();
    sorted.sort_by_key(|(_, x)| severity(&x.severity));
    let mut seen = HashSet::new();
    let mut grouped = indexmap::IndexMap::<&str, Group<'a>>::new();
    for (i, x) in sorted {
        if seen.insert((&x.title, &x.host, &x.path, &x.parameter)) {
            grouped.entry(&x.title).or_default().push((i, x));
        }
    }
    grouped.into_values().collect()
}

pub(crate) fn issue_badge(issue: &Issue) -> View<'static> {
    let rank = if issue.false_positive() {
        3
    } else {
        severity(&issue.severity)
    };
    let glyph = kibo::issue_menu::issue_glyph(&issue.severity, &issue.confidence);
    container(bold(glyph).size(11).color(WHITE))
        .center(14)
        .style(move |_| container::Style {
            background: Some(SEVERITIES[rank].into()),
            border: iced::Border::default().rounded(7),
            ..Default::default()
        })
        .into()
}

pub(crate) fn evidence_ranges(
    issue: &Issue,
    text: &str,
    response: bool,
) -> Vec<std::ops::Range<usize>> {
    let marks = kibo::issue_menu::mark_report_evidence(issue);
    let term = if response {
        marks.response
    } else {
        marks.request
    };
    if term.trim().is_empty() {
        Vec::new()
    } else {
        kibo::issue_menu::mark_spans(text, &[term])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HighlightKind {
    Evidence,
    Search,
    Active,
}

fn search_ranges(text: &str, query: &str, case_sensitive: bool) -> Vec<std::ops::Range<usize>> {
    if query.is_empty() {
        return Vec::new();
    }
    crate::message_view::Matches::search(text, query, case_sensitive, false).ranges
}

fn relative_scroll_for_offset(text: &str, byte_offset: usize) -> f32 {
    let clamped = byte_offset.min(text.len());
    let total_lines = text.bytes().filter(|&b| b == b'\n').count() + 1;
    if total_lines <= 1 {
        return 0.;
    }
    let target_line = text.as_bytes()[..clamped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count();
    if target_line <= 4 {
        return 0.;
    }
    let lead = target_line.saturating_sub(2);
    let total_est = total_lines as f32 + 4.;
    ((lead as f32 + 3.5) / total_est).clamp(0., 1.)
}

fn merge_highlights(
    text: &str,
    evidence: &[std::ops::Range<usize>],
    evidence_active: usize,
    search: &[std::ops::Range<usize>],
    search_active: usize,
) -> Vec<(std::ops::Range<usize>, HighlightKind)> {
    let mut events: Vec<(usize, bool, HighlightKind)> =
        Vec::with_capacity((evidence.len() + search.len()) * 2);
    let has_search = !search.is_empty();
    let push_range = |out: &mut Vec<(usize, bool, HighlightKind)>,
                      r: &std::ops::Range<usize>,
                      kind: HighlightKind| {
        if r.start < r.end && r.end <= text.len() && text.is_char_boundary(r.start) && text.is_char_boundary(r.end) {
            out.push((r.start, true, kind));
            out.push((r.end, false, kind));
        }
    };
    for (idx, r) in evidence.iter().enumerate() {
        let kind = if !has_search && idx == evidence_active {
            HighlightKind::Active
        } else {
            HighlightKind::Evidence
        };
        push_range(&mut events, r, kind);
    }
    for (idx, r) in search.iter().enumerate() {
        let kind = if idx == search_active {
            HighlightKind::Active
        } else {
            HighlightKind::Search
        };
        push_range(&mut events, r, kind);
    }
    if events.is_empty() {
        return Vec::new();
    }
    events.sort_by_key(|&(pos, _, _)| pos);
    let mut out: Vec<(std::ops::Range<usize>, HighlightKind)> = Vec::new();
    let mut counts = [0usize; 3];
    let mut cursor = 0usize;
    let mut i = 0usize;
    while i < events.len() {
        let pos = events[i].0;
        if pos > cursor {
            let kind = if counts[2] > 0 {
                Some(HighlightKind::Active)
            } else if counts[1] > 0 {
                Some(HighlightKind::Search)
            } else if counts[0] > 0 {
                Some(HighlightKind::Evidence)
            } else {
                None
            };
            if let Some(k) = kind {
                if let Some((prev_range, prev_kind)) = out.last_mut()
                    && *prev_kind == k
                    && prev_range.end == cursor
                {
                    prev_range.end = pos;
                } else {
                    out.push((cursor..pos, k));
                }
            }
            cursor = pos;
        }
        while i < events.len() && events[i].0 == pos {
            let (_, start, kind) = events[i];
            let slot = match kind {
                HighlightKind::Evidence => 0,
                HighlightKind::Search => 1,
                HighlightKind::Active => 2,
            };
            if start {
                counts[slot] += 1;
            } else {
                counts[slot] = counts[slot].saturating_sub(1);
            }
            i += 1;
        }
    }
    out
}

fn highlighted_message(
    text: &str,
    spans: &[(std::ops::Range<usize>, HighlightKind)],
    dark: bool,
) -> View<'static> {
    if spans.is_empty() {
        return mono(text.to_owned()).into();
    }
    let normal_ink = if dark {
        Color::from_rgb8(230, 230, 230)
    } else {
        INK
    };
    let mut pieces: Vec<text::Span<'static, M>> = Vec::with_capacity(spans.len() * 2 + 1);
    let mut at = 0usize;
    for (range, kind) in spans {
        if range.start > at {
            pieces.push(span(text[at..range.start].to_owned()).color(normal_ink));
        }
        let bg = match kind {
            HighlightKind::Active => crate::message_view::ACTIVE,
            HighlightKind::Search => ACCENT,
            HighlightKind::Evidence => crate::message_view::MATCH,
        };
        pieces.push(
            span(text[range.start..range.end].to_owned())
                .color(INK)
                .background(bg),
        );
        at = range.end;
    }
    if at < text.len() {
        pieces.push(span(text[at..].to_owned()).color(normal_ink));
    }
    rich_text(pieces)
        .font(iced::Font::MONOSPACE)
        .size(13)
        .into()
}

pub(super) fn advisory_fields(x: &Issue) -> View<'_> {
    let mut info = column![].spacing(7);
    let severity_text: std::borrow::Cow<'_, str> = if x.false_positive()
        && let Some(reported) = x.reported_severity.as_deref()
    {
        std::borrow::Cow::Owned(format!("False positive (reported as {reported})"))
    } else {
        std::borrow::Cow::Borrowed(&x.severity)
    };
    for (name, value) in [
        ("Severity", severity_text.as_ref()),
        ("Confidence", x.confidence.as_str()),
        ("Host", x.host.as_str()),
        ("Path", x.path.as_str()),
        ("Parameter", x.parameter.as_str()),
        ("CWE", x.cwe.as_str()),
        ("Source", x.source.as_str()),
    ] {
        if !value.is_empty() {
            info = info.push(row![
                label(name).width(94),
                label(value.to_owned()).width(Fill)
            ]);
        }
    }

    info.into()
}
pub(super) fn advisory_text(x: &Issue) -> View<'_> {
    advisory_sections(x, true)
}

fn advisory_sections(x: &Issue, evidence: bool) -> View<'_> {
    let mut info = column![].spacing(7);
    for (name, text) in [
        ("Issue detail", x.detail.as_str()),
        ("Evidence", if evidence { x.evidence.as_str() } else { "" }),
        ("Issue background", &x.background),
        ("Remediation", &x.remediation),
        ("Remediation detail", &x.remediation_detail),
        ("References", &x.references),
        ("Vulnerability classifications", &x.classifications),
    ] {
        if !text.is_empty() {
            info = info.push(bold(name)).push(label(text));
        }
    }
    info.into()
}

fn location(issue: &Issue) -> String {
    let mut text = format!("{}{}", issue.host, issue.path);
    if !issue.parameter.is_empty() {
        text.push_str(&format!("  ({})", issue.parameter));
    }
    text
}

fn attached_start_line(issue: &Issue) -> Option<String> {
    let raw = issue.attachment(false)?;
    let prefix = &raw[..raw.len().min(4096)];
    let line = prefix.split(|&b| b == b'\r' || b == b'\n').next()?;
    (!line.is_empty()).then(|| kibo::core::bytes::latin1(line))
}

impl App {
    fn site_contains_finding(&self, id: usize) -> bool {
        let nodes = &self.traffic.tree.selected;
        self.issues()
            .nth(id)
            .is_some_and(|issue| nodes.is_empty() || nodes.iter().any(|node| under(node, issue)))
    }

    pub(super) fn reconcile_site_finding(&mut self) {
        // An implicit first row also owns the active detail tab and expansion.
        let selected = self.traffic.findings.selected;
        if !selected.is_some_and(|id| self.site_contains_finding(id)) {
            self.traffic.findings = Browser::default();
        }
    }

    fn dashboard_issue_visible(&self, id: usize) -> bool {
        self.issues()
            .nth(id)
            .is_some_and(|issue| self.issue_matches_active_dashboard_task(issue))
    }

    pub(crate) fn issues_message_detail_visible(&self) -> bool {
        if !matches!(
            self.traffic.findings.detail,
            Detail::Request | Detail::Response
        ) {
            return false;
        }
        (self.tab == Tab::Target && self.page() == 0 && self.site_widths().1.is_some())
            || (self.tab == Tab::Dashboard && self.page() == 2)
    }

    fn current_issue_message_text(&self, response: bool) -> Option<(usize, String)> {
        let task = (self.tab == Tab::Dashboard)
            .then(|| self.active_selected_task())
            .flatten();
        let site = task.is_none() && self.tab == Tab::Target && self.page() == 0;
        let nodes = if site {
            self.traffic.tree.selected.as_slice()
        } else {
            &[]
        };
        let origin = self.site_for_task(task);
        let groups = groups_for(
            self.issues(),
            nodes,
            if site {
                ""
            } else {
                task.map_or(self.search.as_str(), |t| self.task_query(t.id, 2))
            },
            |issue| task.is_none_or(|t| t.matches_issue(issue, origin.as_deref())),
        );
        let (id, x) = groups
            .iter()
            .find_map(|items| {
                items
                    .iter()
                    .find(|(id, _)| Some(*id) == self.traffic.findings.selected)
                    .copied()
            })
            .or_else(|| groups.first().map(|items| items[0]))?;
        if let Some(raw) = x.attachment(response) {
            let visible = &raw[..raw.len().min(64 * 1024)];
            return Some((id, kibo::core::bytes::latin1(visible)));
        }
        let ids = site
            .then(|| self.traffic.index.location_ids(self, &x.path))
            .transpose()
            .ok()
            .flatten();
        let (_, entry) = matching_exchanges(&self.project.entries, x, ids)
            .find(|(_, e)| task.is_none_or(|t| t.matches_entry(e, origin.as_deref())))?;
        let data = if response {
            &entry.response
        } else {
            &entry.request
        };
        if data.is_empty() {
            return None;
        }
        let end = data.floor_char_boundary(data.len().min(64 * 1024));
        Some((id, data[..end].to_owned()))
    }

    fn snap_issue_detail(&self) -> Task<M> {
        let state = &self.traffic.findings;
        if !matches!(state.detail, Detail::Request | Detail::Response) {
            return operation::snap_to(DETAIL_SCROLL_ID, operation::RelativeOffset::START);
        }
        let response = state.detail == Detail::Response;
        let Some((id, text)) = self.current_issue_message_text(response) else {
            return operation::snap_to(DETAIL_SCROLL_ID, operation::RelativeOffset::START);
        };
        let Some(issue) = self.issues().nth(id) else {
            return operation::snap_to(DETAIL_SCROLL_ID, operation::RelativeOffset::START);
        };
        let target_offset = if state.search_open && !state.search_query.is_empty() {
            let hits = search_ranges(&text, &state.search_query, state.search_case);
            hits.get(state.search_active).map(|r| r.start)
        } else {
            let evidence = evidence_ranges(issue, &text, response);
            evidence.get(state.evidence_active).map(|r| r.start)
        };
        let y = target_offset.map_or(0., |off| relative_scroll_for_offset(&text, off));
        operation::snap_to(DETAIL_SCROLL_ID, operation::RelativeOffset { x: 0., y })
    }

    pub(super) fn finding_action(&mut self, action: Action) -> Task<M> {
        if let Action::Select(id) | Action::Expand(id) = action {
            if self.tab == Tab::Target && self.page() == 0 && !self.site_contains_finding(id) {
                return Task::none();
            }
            if self.tab == Tab::Dashboard && !self.dashboard_issue_visible(id) {
                return Task::none();
            }
        }
        let should_snap = matches!(
            action,
            Action::Select(_)
                | Action::Detail(Detail::Request | Detail::Response)
                | Action::SearchQuery(_)
                | Action::SearchStep(_)
                | Action::SearchCase(_)
                | Action::JumpEvidence(_)
        );
        match &action {
            Action::SearchStep(forward) => {
                let response = self.traffic.findings.detail == Detail::Response;
                if let Some((_, text)) = self.current_issue_message_text(response) {
                    let count = search_ranges(
                        &text,
                        &self.traffic.findings.search_query,
                        self.traffic.findings.search_case,
                    )
                    .len();
                    if count > 0 {
                        let cur = self.traffic.findings.search_active % count;
                        self.traffic.findings.search_active = if *forward {
                            (cur + 1) % count
                        } else {
                            (cur + count - 1) % count
                        };
                    }
                }
            }
            Action::JumpEvidence(idx) => {
                self.traffic.findings.evidence_active = *idx;
            }
            _ => {}
        }
        let task = self.traffic.findings.update(action);
        if should_snap {
            let snap = self.snap_issue_detail();
            Task::batch([task, snap])
        } else {
            task
        }
    }

    pub(crate) fn report_items(&self, selection: Selection) -> Vec<Issue> {
        match selection {
            Selection::Chosen => self
                .issues()
                .enumerate()
                .filter(|(i, _)| self.dock.chosen.contains(i))
                .map(|(_, i)| i.clone())
                .collect(),
            Selection::All => self.issues().cloned().collect(),
            Selection::One(id) => self.issues().nth(id).cloned().into_iter().collect(),
            Selection::Visible | Selection::Group(_) => self
                .group_items(selection)
                .into_iter()
                .map(|(_, issue)| issue.clone())
                .collect(),
        }
    }
    pub(super) fn group_items(&self, selection: Selection) -> Group<'_> {
        let site = self.tab == Tab::Target && self.page() == 0;
        let nodes = if site {
            self.traffic.tree.selected.as_slice()
        } else {
            &[]
        };
        let query = if site { "" } else { &self.search };
        let task = (self.tab == Tab::Dashboard)
            .then(|| self.active_selected_task())
            .flatten();
        let origin = self.site_for_task(task);
        groups_for(self.issues(), nodes, query, |issue| {
            task.map_or(self.tab != Tab::Dashboard, |t| {
                t.matches_issue(issue, origin.as_deref())
            })
        })
        .into_iter()
        .filter(|group| match selection {
            Selection::Group(id) => group.iter().any(|(i, _)| *i == id),
            _ => true,
        })
        .flatten()
        .collect()
    }
    pub(super) fn issue_list(&self) -> View<'_> {
        self.issue_list_for(None)
    }

    fn finding_browser(&self, task: Option<&kibo::core::scan_task::DashboardTask>) -> &Browser {
        task.and_then(|t| self.detached_tasks.values().find(|w| w.task_id == t.id))
            .map_or(&self.traffic.findings, |win| &win.findings)
    }

    pub(super) fn issue_list_for(
        &self,
        task: Option<&kibo::core::scan_task::DashboardTask>,
    ) -> View<'_> {
        let site = task.is_none() && self.tab == Tab::Target && self.page() == 0;
        let nodes = if site {
            self.traffic.tree.selected.as_slice()
        } else {
            &[]
        };
        let origin = self.site_for_task(task);
        let groups = groups_for(
            self.issues(),
            nodes,
            if site {
                ""
            } else {
                task.map_or(self.search.as_str(), |t| self.task_query(t.id, 2))
            },
            |issue| task.is_none_or(|t| t.matches_issue(issue, origin.as_deref())),
        );
        let state = self.finding_browser(task);
        let selected = groups
            .iter()
            .enumerate()
            .find_map(|(i, items)| {
                items
                    .iter()
                    .find(|(id, _)| Some(*id) == state.selected)
                    .map(|&(id, x)| (i, id, x))
            })
            .or_else(|| groups.first().map(|x| (0, x[0].0, x[0].1)));
        let mut rows = column![].width(Fill);
        let mut remaining = state.more + BATCH;
        let mut more = false;
        'groups: for (group, items) in groups.iter().enumerate() {
            if remaining == 0 {
                more = true;
                break;
            }
            remaining -= 1;
            let (id, x) = items[0];
            let picked = selected.is_some_and(|(index, _, _)| index == group);
            let expanded = state.open.contains(&id);
            let arrow = glyph(
                if expanded { "\u{e70d}" } else { "\u{e76c}" },
                if expanded { "⌄" } else { "›" },
                9.,
            );
            let toggle =
                control(container(arrow).center(18), send(Action::Expand(id)), CLEAR).padding(0);
            let mark = issue_badge(x);
            let title =
                label(format!("{} [{}]", x.title, items.len())).wrapping(text::Wrapping::None);
            let line = container(row![mark, title].spacing(5).align_y(Center))
                .width(Fill)
                .height(19)
                .clip(true);
            rows = rows.push(row![
                toggle,
                mouse_area(
                    control(
                        line,
                        send(Action::Select(id)),
                        if picked { SELECTED } else { WHITE }
                    )
                    .width(Fill)
                    .padding(0)
                )
                .on_right_press(super::dock::actions(Selection::Group(id)))
            ]);
            if expanded {
                for &(idx, issue) in items {
                    if remaining == 0 {
                        more = true;
                        break 'groups;
                    }
                    remaining -= 1;
                    let caption = label(location(issue)).wrapping(text::Wrapping::None);
                    let bg = if selected.is_some_and(|(_, i, _)| i == idx) {
                        SELECTED
                    } else {
                        WHITE
                    };
                    rows = rows.push(
                        mouse_area(
                            control(
                                container(caption).width(Fill).clip(true),
                                send(Action::Select(idx)),
                                bg,
                            )
                            .padding([2, 30])
                            .width(Fill),
                        )
                        .on_right_press(super::dock::actions(Selection::One(idx))),
                    );
                }
            }
        }
        if more {
            rows = rows.push(btn("Show more", send(Action::More)));
        }
        let mut tabs = row![].align_y(Center);
        for (name, page) in [
            ("Advisory", Detail::Advisory),
            ("Request", Detail::Request),
            ("Response", Detail::Response),
            ("Path to issue", Detail::Path),
            ("Log", Detail::Log),
        ] {
            tabs = tabs.push(tab(name, send(Action::Detail(page)), state.detail == page));
        }
        let details = match selected {
            Some((group, id, x)) => self.issue_details(id, x, &groups[group], task),
            None => label("No issues to display").into(),
        };
        let search_bar = (state.search_open
            && matches!(state.detail, Detail::Request | Detail::Response)
            && selected.is_some())
        .then(|| {
            let response = state.detail == Detail::Response;
            let count = selected
                .and_then(|(_, _, x)| {
                    if let Some(raw) = x.attachment(response) {
                        let visible = &raw[..raw.len().min(64 * 1024)];
                        let text = kibo::core::bytes::latin1(visible);
                        Some(search_ranges(&text, &state.search_query, state.search_case).len())
                    } else {
                        self.current_issue_message_text(response)
                            .map(|(_, text)| {
                                search_ranges(&text, &state.search_query, state.search_case).len()
                            })
                    }
                })
                .unwrap_or(0);
            let status_text = if state.search_query.is_empty() {
                String::new()
            } else if count == 0 {
                "0".to_owned()
            } else {
                format!("{}/{count}", (state.search_active % count) + 1)
            };
            container(
                row![
                    field("Find in message (Ctrl+F)", &state.search_query, |q| {
                        send(Action::SearchQuery(q))
                    })
                    .id(DETAIL_SEARCH_ID)
                    .size(12.5)
                    .padding([3, 7])
                    .on_submit(send(Action::SearchStep(true)))
                    .width(Fill),
                    label(status_text).size(11.5).tone(Color::from_rgb8(130, 130, 130)),
                    control(
                        if state.search_case {
                            label("Aa").size(11.5).on_accent_fg()
                        } else {
                            label("Aa").size(11.5).tone(INK)
                        },
                        send(Action::SearchCase(!state.search_case)),
                        if state.search_case { ACCENT } else { CLEAR },
                    )
                    .padding([2, 5]),
                    control(label("‹").size(14), send(Action::SearchStep(false)), CLEAR)
                        .padding([1, 5]),
                    control(label("›").size(14), send(Action::SearchStep(true)), CLEAR)
                        .padding([1, 5]),
                    control(label("×").size(14), send(Action::ToggleSearch(false)), CLEAR)
                        .padding([1, 5]),
                ]
                .spacing(5)
                .align_y(Center),
            )
            .padding([4, 8])
            .width(Fill)
        });
        let head = row![
            bold("Issues"),
            space().width(Fill),
            site.then(|| link(
                "Report issues",
                match nodes {
                    [node] => report::open_site(node.origin()),
                    _ => report::open(Selection::Visible),
                }
            )),
            space().width(6),
            label({
                let total: usize = groups.iter().map(Vec::len).sum();
                if total == groups.len() {
                    total.to_string()
                } else {
                    format!("{} ({total})", groups.len())
                }
            })
        ]
        .align_y(Center);
        let mut panel = column![
            container(head).padding([3, 5]),
            hline(),
            scrollable(rows).height(Length::FillPortion(2)),
            hline(),
            tabs.wrap(),
            hline(),
        ];
        if let Some(bar) = search_bar {
            panel = panel.push(bar).push(hline());
        }
        panel
            .push(
                scrollable(container(details).padding(10).width(Fill))
                    .id(DETAIL_SCROLL_ID)
                    .height(Length::FillPortion(3)),
            )
            .height(Fill)
            .width(Fill)
            .into()
    }

    fn issue_details<'a>(
        &'a self,
        id: usize,
        x: &'a Issue,
        items: &[(usize, &'a Issue)],
        task: Option<&kibo::core::scan_task::DashboardTask>,
    ) -> View<'a> {
        let state = self.finding_browser(task);
        let mut info = column![
            row![issue_badge(x), title(&x.title).size(17)]
                .spacing(8)
                .align_y(Center)
        ]
        .spacing(9)
        .width(Fill);
        let site = task.is_none() && self.tab == Tab::Target && self.page() == 0;
        let origin = self.site_for_task(task);
        let exchanges = || {
            site.then(|| self.traffic.index.location_ids(self, &x.path))
                .transpose()
                .map(|ids| {
                    matching_exchanges(&self.project.entries, x, ids)
                        .filter(|(_, e)| task.is_none_or(|t| t.matches_entry(e, origin.as_deref())))
                })
        };
        match state.detail {
            Detail::Advisory => {
                info = info.push(advisory_fields(x));
                info = info
                    .push(hline())
                    .push(bold(format!("Affected locations ({})", items.len())));
                let prefs = &self.settings.store.current;
                let separate = !prefs.group_evidence && items.len() > 1;
                let count = state.visible_locations(items.len(), prefs);
                for (n, &(i, item)) in items.iter().take(count).enumerate() {
                    if separate {
                        info = info.push(bold(format!("Evidence {}", n + 1)));
                    }
                    let link = control(
                        label(format!("•  {}", location(item))).tone(if id == i {
                            INK
                        } else {
                            ACCENT
                        }),
                        send(Action::Select(i)),
                        CLEAR,
                    );
                    info = info.push(link.padding(0));
                    if separate && !item.evidence.is_empty() {
                        info = info.push(
                            paper(mono(item.evidence.as_str()), BG)
                                .padding(6)
                                .width(Fill),
                        );
                    }
                }
                if prefs.group_evidence && items.len() > 5 {
                    let expanded = count == items.len();
                    let toggle = if expanded {
                        "Show fewer".to_owned()
                    } else {
                        format!("Show {} more", items.len() - 5)
                    };
                    info = info.push(link(toggle, send(Action::AllLocations(!expanded))));
                }
                info = info.push(advisory_sections(x, !separate));
            }
            Detail::Request | Detail::Response => {
                let response = state.detail == Detail::Response;
                let dark = self.settings.store.current.dark;
                let find_btn = link(
                    "Find (Ctrl+F)",
                    send(Action::ToggleSearch(!state.search_open)),
                );
                if let Some(raw) = x.attachment(response) {
                    let visible = &raw[..raw.len().min(64 * 1024)];
                    let message_text = kibo::core::bytes::latin1(visible);
                    let evidence = evidence_ranges(x, &message_text, response);
                    let search = if state.search_open {
                        search_ranges(&message_text, &state.search_query, state.search_case)
                    } else {
                        Vec::new()
                    };
                    let active_ev = if evidence.is_empty() {
                        0
                    } else {
                        state.evidence_active % evidence.len()
                    };
                    let active_sr = if search.is_empty() {
                        0
                    } else {
                        state.search_active % search.len()
                    };
                    let spans =
                        merge_highlights(&message_text, &evidence, active_ev, &search, active_sr);
                    info = info.push(
                        row![
                            label(format!("Attached to this issue · {} bytes", raw.len())),
                            space().width(Fill),
                            find_btn,
                        ]
                        .align_y(Center),
                    );
                    if let Some(first) = evidence.get(active_ev) {
                        let next_ev = (active_ev + 1) % evidence.len();
                        info = info.push(
                            control(
                                bold(format!(
                                    "Evidence mark · {} match{} highlighted ({}..{})",
                                    evidence.len(),
                                    if evidence.len() == 1 { "" } else { "es" },
                                    first.start,
                                    first.end
                                ))
                                .tone(ACCENT),
                                send(Action::JumpEvidence(next_ev)),
                                CLEAR,
                            )
                            .padding(0),
                        );
                    }
                    info =
                        info.push(hline())
                            .push(highlighted_message(&message_text, &spans, dark));
                    if visible.len() < raw.len() {
                        info = info.push(label("Preview limited to 64 KiB."));
                    }
                } else {
                    let mut history = match exchanges() {
                        Ok(history) => history,
                        Err(message) => return info.push(label(message)).into(),
                    };
                    let Some((i, entry)) = history.next() else {
                        return info
                            .push(label("No matching exchange in this project."))
                            .into();
                    };
                    let data = if response {
                        &entry.response
                    } else {
                        &entry.request
                    };
                    info = info
                        .push(
                            row![
                                label("Workspace traffic · not attached to this issue"),
                                space().width(Fill),
                                find_btn,
                            ]
                            .align_y(Center),
                        )
                        .push(link(
                            format!("Open #{} in Logger", i + 1),
                            M::Traffic(E::Open(i)),
                        ));
                    if data.is_empty() {
                        info = info.push(hline()).push(label("No saved message."));
                    } else {
                        let end = data.floor_char_boundary(data.len().min(64 * 1024));
                        let visible = &data[..end];
                        let evidence = evidence_ranges(x, visible, response);
                        let search = if state.search_open {
                            search_ranges(visible, &state.search_query, state.search_case)
                        } else {
                            Vec::new()
                        };
                        let active_ev = if evidence.is_empty() {
                            0
                        } else {
                            state.evidence_active % evidence.len()
                        };
                        let active_sr = if search.is_empty() {
                            0
                        } else {
                            state.search_active % search.len()
                        };
                        let spans =
                            merge_highlights(visible, &evidence, active_ev, &search, active_sr);
                        if let Some(first) = evidence.get(active_ev) {
                            let next_ev = (active_ev + 1) % evidence.len();
                            info = info.push(
                                control(
                                    bold(format!(
                                        "Evidence mark · {} match{} highlighted ({}..{})",
                                        evidence.len(),
                                        if evidence.len() == 1 { "" } else { "es" },
                                        first.start,
                                        first.end
                                    ))
                                    .tone(ACCENT),
                                    send(Action::JumpEvidence(next_ev)),
                                    CLEAR,
                                )
                                .padding(0),
                            );
                        }
                        info = info
                            .push(hline())
                            .push(highlighted_message(visible, &spans, dark));
                        if end < data.len() {
                            info = info.push(label(
                                "Preview limited to 64 KiB. Open Logger for the full message.",
                            ));
                        }
                    }
                }
            }
            Detail::Path => {
                info = info
                    .push(bold("Reported location"))
                    .push(label(location(x)));
                if let Some(line) = attached_start_line(x) {
                    info = info.push(bold("Attached request")).push(mono(line));
                } else {
                    info = info.push(label("No request attached to this issue."));
                }
                let history = match exchanges() {
                    Ok(history) => history,
                    Err(message) => return info.push(label(message)).into(),
                };
                info = info
                    .push(hline())
                    .push(bold("Workspace traffic · newest first"));
                for (i, e) in history.take(100) {
                    info = info.push(link(
                        format!(
                            "#{}   {}   {}   {}",
                            i + 1,
                            e.method,
                            e.status,
                            super::table::display_time(&e.time)
                        ),
                        M::Traffic(E::Open(i)),
                    ));
                }
            }
            Detail::Log => {
                let source = if !x.source.is_empty() {
                    &x.source
                } else if id >= self.project.issues.len() {
                    "Local header review"
                } else {
                    "Imported finding"
                };
                info = info.push(row![bold("Source").width(84), label(source)]);
                if !x.found_by.is_empty() {
                    info = info.push(row![
                        bold("Found by").width(84),
                        label(x.found_by.join(", "))
                    ]);
                }
                if x.is_revision() {
                    info = info.push(row![
                        bold("Revision").width(84),
                        label(x.revision().to_string())
                    ]);
                }
                if let Some(reported) = x.reported_severity.as_deref() {
                    info = info.push(row![bold("Reported").width(84), label(reported)]);
                }
                info = info.push(bold("Issue recorded"));
                if !x.time.is_empty() {
                    info = info.push(label(super::table::display_time(&x.time)));
                }
                info = info.push(label(&x.path));
                if let Some(line) = attached_start_line(x) {
                    info = info.push(bold("Attached request")).push(mono(line));
                }
            }
        }
        info.into()
    }
}
fn matching_exchanges<'a>(
    entries: &'a [Entry],
    issue: &'a Issue,
    ids: Option<&'a [usize]>,
) -> impl Iterator<Item = (usize, &'a Entry)> {
    (0..ids.map_or(entries.len(), <[usize]>::len))
        .rev()
        .filter_map(move |i| {
            let id = ids.map_or(i, |rows| rows[i]);
            let e = entries.get(id)?;
            (e.url[Position::BeforePath..Position::AfterQuery] == issue.path
                && host_matches(&issue.host, &e.origin()))
            .then_some((id, e))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn evidence_display_follows_preferences_and_per_group_override() {
        let mut browser = Browser::default();
        let mut p = crate::settings::Preferences::default();
        assert_eq!(browser.visible_locations(11, &p), 5);
        assert_eq!(browser.visible_locations(2, &p), 2);
        p.expand_evidence = true;
        assert_eq!(browser.visible_locations(11, &p), 11);
        let _ = browser.update(Action::AllLocations(false));
        assert_eq!(browser.visible_locations(11, &p), 5);
        let _ = browser.update(Action::Select(1));
        assert_eq!(browser.visible_locations(11, &p), 11);
        p.expand_evidence = false;
        p.group_evidence = false;
        assert_eq!(browser.visible_locations(11, &p), 11);
    }

    #[test]
    fn grouping_counts_distinct_locations_and_uses_highest_severity() {
        let issue = |title: &str, severity: &str, path: &str| Issue {
            host: "https://docs.invalid".into(),
            path: path.into(),
            title: title.into(),
            severity: severity.into(),
            ..Default::default()
        };
        let data = [
            issue("A", "Low", "/a"),
            issue("B", "Medium", "/b"),
            issue("A", "High", "/a"),
            issue("A", "Low", "/c"),
        ];
        let items = groups(data.iter(), &[], "");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].len(), 2);
        assert_eq!(items[0][0].0, 2);
        assert_eq!(groups(data.iter(), &[], "/c")[0].len(), 1);
        assert!(groups(data.iter(), &[Node::host("http://docs.invalid".into())], "").is_empty());
    }
    #[test]
    fn correlation_requires_exact_location_including_query() {
        let app = crate::traffic::tests::sample();
        let issue = Issue {
            host: "https://docs.invalid".into(),
            path: "/a/b?q=1".into(),
            ..Default::default()
        };
        let items = matching_exchanges(&app.project.entries, &issue, None)
            .map(|(i, _)| i)
            .collect::<Vec<_>>();
        assert_eq!(items, [4, 3, 0]);
    }

    #[test]
    fn switching_selection_after_sorting_updates_evidence_ranges_and_views() {
        let mut app = crate::traffic::tests::sample();
        let req1 = b"GET /first?q=alpha HTTP/1.1\r\nHost: docs.invalid\r\n\r\n";
        let resp1 = b"HTTP/1.1 200 OK\r\n\r\n<p>first marker alpha-proof here</p>";
        let req2 = b"GET /second?q=beta HTTP/1.1\r\nHost: docs.invalid\r\n\r\n";
        let resp2 = b"HTTP/1.1 200 OK\r\n\r\n<div>\n  <span>beta-proof</span>\n</div>";

        app.project.issues.push(Issue {
            title: "Finding A".into(),
            severity: "Low".into(),
            confidence: "Tentative".into(),
            host: "https://docs.invalid".into(),
            path: "/first".into(),
            evidence: "alpha-proof".into(),
            attack: "q=alpha".into(),
            messages: Some(kibo::issue_report::Attachments {
                request: Some(req1.to_vec().into()),
                response: Some(resp1.to_vec().into()),
            }),
            ..Default::default()
        });
        app.project.issues.push(Issue {
            title: "Finding B".into(),
            severity: "High".into(),
            confidence: "Certain".into(),
            host: "https://docs.invalid".into(),
            path: "/second".into(),
            evidence: "<span>beta-proof</span>".into(),
            attack: "q=beta".into(),
            messages: Some(kibo::issue_report::Attachments {
                request: Some(req2.to_vec().into()),
                response: Some(resp2.to_vec().into()),
            }),
            ..Default::default()
        });

        let order: Vec<usize> = groups(app.issues(), &[], "")
            .into_iter()
            .map(|g| g[0].0)
            .collect();
        // Sorted by severity: High ("Finding B", id 1) precedes Low ("Finding A", id 0).
        assert_eq!(order, [1, 0]);

        let _ = app.finding_action(Action::Detail(Detail::Response));
        let _ = app.finding_action(Action::Select(order[0]));
        {
            let second = app.issues().nth(order[0]).unwrap();
            let second_body = kibo::core::bytes::latin1(second.attachment(true).unwrap());
            let second_ranges = evidence_ranges(second, &second_body, true);
            assert_eq!(second_ranges.len(), 1);
            assert_eq!(
                &second_body[second_ranges[0].clone()],
                "<span>beta-proof</span>"
            );
        }

        let _ = app.finding_action(Action::Select(order[1]));
        let _ = app.finding_action(Action::Detail(Detail::Response));
        {
            let first = app.issues().nth(order[1]).unwrap();
            let first_body = kibo::core::bytes::latin1(first.attachment(true).unwrap());
            let first_ranges = evidence_ranges(first, &first_body, true);
            assert_eq!(first_ranges.len(), 1);
            assert_eq!(&first_body[first_ranges[0].clone()], "alpha-proof");
        }

        let _ = app.finding_action(Action::Detail(Detail::Request));
        {
            let first = app.issues().nth(order[1]).unwrap();
            let first_req = kibo::core::bytes::latin1(first.attachment(false).unwrap());
            let req_ranges = evidence_ranges(first, &first_req, false);
            assert_eq!(req_ranges.len(), 1);
            assert_eq!(&first_req[req_ranges[0].clone()], "q=alpha");
        }
        drop(app.view());
    }

    #[test]
    fn issue_response_auto_scrolls_to_evidence_and_supports_ctrl_f_search() {
        let mut app = crate::traffic::tests::sample();
        let padding = "line\n".repeat(120);
        let resp = format!("HTTP/1.1 200 OK\r\n\r\n{padding}<span>subject-hit-1</span>\n{padding}<span>subject-hit-2</span>\n");
        let req = b"GET /vuln?q=probe HTTP/1.1\r\nHost: docs.invalid\r\n\r\n";
        app.project.issues.push(Issue {
            title: "XSS".into(),
            severity: "High".into(),
            confidence: "Certain".into(),
            host: "https://docs.invalid".into(),
            path: "/vuln".into(),
            evidence: "subject-hit-1".into(),
            attack: "q=probe".into(),
            messages: Some(kibo::issue_report::Attachments {
                request: Some(req.to_vec().into()),
                response: Some(resp.clone().into_bytes().into()),
            }),
            ..Default::default()
        });
        let _ = app.finding_action(Action::Select(0));
        let _ = app.finding_action(Action::Detail(Detail::Response));

        // Evidence scroll fraction must jump well past the top (line ~121 / ~242).
        let ev = evidence_ranges(app.issues().nth(0).unwrap(), &resp, true);
        assert_eq!(ev.len(), 1);
        let y = relative_scroll_for_offset(&resp, ev[0].start);
        assert!((0.4..0.6).contains(&y), "unexpected scroll offset y={y}");

        // Toggle Ctrl+F search, query "subject-hit", step forward and backward, merge spans safely.
        let _ = app.finding_action(Action::ToggleSearch(true));
        assert!(app.traffic.findings.search_open);
        let _ = app.finding_action(Action::SearchQuery("subject-hit".into()));
        let hits = search_ranges(&resp, "subject-hit", false);
        assert_eq!(hits.len(), 2);
        let merged = merge_highlights(&resp, &ev, 0, &hits, 0);
        assert!(merged.windows(2).all(|w| w[0].0.end <= w[1].0.start));
        assert_eq!(merged[0].1, HighlightKind::Active);
        assert_eq!(merged[1].1, HighlightKind::Evidence);
        let _ = app.finding_action(Action::SearchStep(true));
        assert_eq!(app.traffic.findings.search_active, 1);
        let _ = app.finding_action(Action::SearchStep(false));
        assert_eq!(app.traffic.findings.search_active, 0);
        let _ = app.finding_action(Action::ToggleSearch(false));
        assert!(!app.traffic.findings.search_open);
        assert!(app.traffic.findings.search_query.is_empty());
        drop(app.view());
    }
}
