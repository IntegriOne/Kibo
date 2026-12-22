//! Shared editor for Target and Project settings. All rules apply to saved entries.
use self::Action as A;
use super::*;
use iced::widget::column;
use kibo::core::{
    scope::{Rule, Scope},
    scope_rules::{display, normalise_prefix},
};
use std::collections::BTreeSet;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Include,
    Exclude,
}
impl Side {
    fn exclude(self) -> bool {
        self == Self::Exclude
    }
    fn heading(self) -> &'static str {
        if self.exclude() {
            "Exclude from scope"
        } else {
            "Include in scope"
        }
    }
}

#[derive(Default)]
struct Panel {
    selected: BTreeSet<usize>,
    anchor: Option<usize>,
    editing: Option<usize>,
    fields: [String; 4],
}
impl Panel {
    fn protocol(&self) -> &'static str {
        match self.fields[0].as_str() {
            "http" => "http",
            "https" => "https",
            _ => "any",
        }
    }
    fn advanced_rule(&self, scope: &Scope, side: Side) -> kibo::Result<Rule> {
        // Preserve the exact regex (including anchors and legacy quoting) when
        // the user edits a different field in the friendly representation.
        let original = self.editing.and_then(|i| scope.rules()[i].patterns());
        let pattern = |i: usize| {
            let typed = self.fields[i].as_str();
            original
                .map(|fields| fields[i])
                .filter(|raw| display(raw) == typed)
                .unwrap_or(typed)
        };
        Rule::advanced(
            self.protocol(),
            pattern(1),
            pattern(2),
            pattern(3),
            side.exclude(),
        )
    }
    fn load(&mut self, i: usize, rule: &Rule) -> kibo::Result<()> {
        self.fields = if let Some(values) = rule.patterns() {
            values.map(display)
        } else {
            let url = url::Url::parse(rule.prefix())?;
            let host = regex::escape(url.host_str().unwrap_or_default());
            let host = if rule.subdomains {
                format!(r"(^|\.){host}$")
            } else {
                format!("^{host}$")
            };
            let port = url
                .port_or_known_default()
                .map(|v| format!("^{v}$"))
                .unwrap_or_default();
            [
                url.scheme().to_owned(),
                host,
                port,
                format!("^{}", regex::escape(url.path())),
            ]
        };
        self.editing = Some(i);
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct State {
    panels: [Panel; 2],
    dialog: Option<(window::Id, Dialog)>,
    prefix: String,
    subdomains: bool,
    notice: String,
    check_url: String,
    explanation: String,
}

impl State {
    fn reset_rules(&mut self) {
        *self = Self {
            check_url: std::mem::take(&mut self.check_url),
            explanation: std::mem::take(&mut self.explanation),
            ..Self::default()
        };
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Dialog {
    Prefix(Side),
    Help,
    Reset,
}

#[derive(Clone, Debug)]
pub enum Action {
    Mode(bool),
    CheckUrl(String),
    Select(Side, usize),
    Enabled(usize, bool),
    Subdomains(usize, bool),
    Open(window::Id, Dialog),
    Edit(window::Id, Side),
    Remove(Side),
    Cancel,
    Restore,
    Prefix(String),
    IncludeSubs(bool),
    Paste(Option<Side>),
    Pasted(Option<Side>, Option<String>),
    Load(Side),
    Field(Side, usize, String),
    Commit(Side),
    ClearFields(Side),
}
fn send(action: A) -> M {
    M::Traffic(E::EditScope(action))
}

fn prefix(text: &str, side: Side, subdomains: bool) -> kibo::Result<Rule> {
    let text = normalise_prefix(text).ok_or("Enter an HTTP or HTTPS URL or host name.")?;
    Rule::from_prefix(&text, side.exclude(), subdomains)
}

impl App {
    fn scope_urls(&self) -> Vec<url::Url> {
        if self.popup == Some(Popup::SiteMenu) {
            return self
                .traffic
                .tree
                .selected
                .iter()
                .filter_map(|n| n.scope_url())
                .collect();
        }
        let ids = if self.tab == Tab::Proxy && self.page() == 2 {
            self.selected_frames()
                .into_iter()
                .map(|(id, _)| id)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect()
        } else {
            self.selected_requests()
        };
        ids.into_iter()
            .map(|i| {
                let mut url = self.project.entries[i].url.clone();
                url.set_fragment(None);
                url.set_query(None);
                url
            })
            .collect()
    }

    pub(crate) fn scope_menu_item(&self) -> (&'static str, M) {
        let include = self
            .scope_urls()
            .iter()
            .any(|url| !self.project.scope.contains(url));
        (
            if include {
                "Add to scope"
            } else {
                "Remove from scope"
            },
            M::Traffic(E::ScopeSelection(include)),
        )
    }

    pub(crate) fn site_menu(&self) -> View<'_> {
        let (caption, action) = self.scope_menu_item();
        let nodes = &self.traffic.tree.selected;
        let urls = nodes
            .iter()
            .filter_map(|node| {
                let mut url = node.scope_url()?;
                if let Some((_, query)) = &node.variant {
                    url.set_query(query.as_deref());
                }
                Some(String::from(url))
            })
            .collect::<Vec<_>>()
            .join("\n");
        let copy = if nodes.len() > 1 {
            "Copy URLs"
        } else {
            "Copy URL"
        };
        let item = |name: &'static str, msg| control(label(name), msg, CLEAR).width(Fill);
        column![
            item(caption, action),
            item(copy, M::Copy(urls)),
            item("Compare site maps", M::CompareMaps),
            item("Show new site map window", M::OpenSiteWindow),
            hline(),
            item("Scope settings", M::Go(Tab::Target, 1))
        ]
        .width(220)
        .spacing(3)
        .into()
    }

    pub(super) fn scope_selection(&mut self, include: bool) {
        let urls = self.scope_urls();
        self.popup = None;
        self.apply_scope_urls(urls, include);
    }

    pub(super) fn apply_scope_urls(&mut self, urls: Vec<url::Url>, include: bool) {
        let mut changed = false;
        let mut blocked = false;
        for url in urls {
            match self.project.scope.set_url(&url, include) {
                Ok(applied) => changed |= applied,
                Err(e) => {
                    self.status = e.to_string();
                    break;
                }
            }
            blocked |= self.project.scope.contains(&url) != include;
        }
        if changed {
            self.mark_dirty();
            self.reset_scope_editor();
            if self.traffic.scope_only {
                self.traffic.tree.selected.clear();
                self.traffic.findings = issues::Browser::default();
            }
            self.status = "Target scope updated".into();
            if include {
                self.on_scope_include_added();
            }
        }
        if blocked {
            self.status = "A wider exclusion still applies. Review Target > Scope.".into();
        }
    }
    fn explain_scope(&mut self) {
        let state = &mut self.traffic.scope_editor;
        let text = state.check_url.trim();
        state.explanation = if text.is_empty() {
            String::new()
        } else if let Ok(url) = url::Url::parse(text)
            && matches!(url.scheme(), "http" | "https" | "ws" | "wss")
            && url.has_host()
        {
            self.project.scope.decision(&url).to_string()
        } else {
            "Enter an HTTP(S) or WebSocket URL.".into()
        };
    }

    fn sync_scope(&mut self) {
        self.traffic.index.scope_changed();
        self.settings.update_listener_scope(&self.project.scope);
        self.explain_scope();
    }

    pub(crate) fn reset_scope_editor(&mut self) {
        self.traffic.scope_editor.reset_rules();
        self.sync_scope();
        self.traffic.offset = 0;
        self.reset_history_selection();
    }

    pub(crate) fn scope_modal(&self, id: window::Id) -> bool {
        self.traffic
            .scope_editor
            .dialog
            .is_some_and(|(owner, _)| owner == id)
    }
    pub(crate) fn close_scope_modal(&mut self, id: window::Id) {
        if self.scope_modal(id) {
            let _ = self.scope_action(A::Cancel);
        }
    }
    pub(super) fn scope_action(&mut self, action: A) -> Task<M> {
        if !matches!(action, A::CheckUrl(_)) {
            self.traffic.scope_editor.notice.clear();
        }
        let revision = self.project_revision;
        let mode_only = matches!(action, A::Mode(_));
        match self.change_scope(action) {
            Ok(task) => {
                if !mode_only && revision != self.project_revision {
                    self.sync_scope();
                }
                task
            }
            Err(err) => {
                self.traffic.scope_editor.notice = err.to_string();
                Task::none()
            }
        }
    }
    fn import_prefixes(&mut self, side: Side, input: &str) {
        let mut added = 0;
        let mut invalid = 0;
        let mut unchanged = 0;
        for line in input
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match prefix(line, side, false).and_then(|rule| self.project.scope.put(None, rule)) {
                Ok(true) => added += 1,
                Ok(false) => unchanged += 1,
                Err(_) => invalid += 1,
            }
        }
        self.mark_dirty_if(added != 0);
        self.traffic.scope_editor.notice =
            format!("{added} added or enabled, {unchanged} unchanged, {invalid} invalid.");
        if added != 0 && side == Side::Include {
            self.on_scope_include_added();
        }
    }
    fn change_scope(&mut self, action: A) -> kibo::Result<Task<M>> {
        let state = &mut self.traffic.scope_editor;
        let scope = &mut self.project.scope;
        match action {
            A::CheckUrl(value) => {
                state.check_url = value;
                self.explain_scope();
            }
            A::Mode(value) => {
                let changed = self.project.scope_advanced != value;
                self.project.scope_advanced = value;
                if changed {
                    crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                }
                state.panels = Default::default();
            }
            A::Select(side, i) => {
                let panel = &mut state.panels[side as usize];
                let order = scope
                    .rules()
                    .iter()
                    .enumerate()
                    .filter_map(|(n, r)| (r.exclude == side.exclude()).then_some(n))
                    .collect::<Vec<_>>();
                if order.contains(&i) {
                    table::select_rows(
                        &order,
                        i,
                        self.dock.modifiers,
                        &mut panel.anchor,
                        &mut panel.selected,
                    );
                }
            }
            A::Enabled(i, value) | A::Subdomains(i, value) => {
                let Some(mut rule) = scope.rules().get(i).cloned() else {
                    return Ok(Task::none());
                };
                let is_include = !rule.exclude;
                if matches!(action, A::Enabled(..)) {
                    rule.enabled = value;
                } else {
                    rule.subdomains = value;
                }
                let changed = scope.put(Some(i), rule)?;
                self.mark_dirty_if(changed);
                if changed && is_include && value && matches!(action, A::Enabled(..)) {
                    self.on_scope_include_added();
                }
            }
            A::Open(id, dialog) => {
                if let Dialog::Prefix(side) = dialog {
                    state.panels[side as usize].editing = None;
                    state.prefix.clear();
                    state.subdomains = false;
                }
                state.dialog = Some((id, dialog));
                if matches!(dialog, Dialog::Prefix(_)) {
                    return Ok(operation::focus("scope-prefix"));
                }
            }
            A::Edit(id, side) => {
                let panel = &mut state.panels[side as usize];
                let Some(&i) = panel.selected.first() else {
                    return Err("Select a rule to edit.".into());
                };
                let rule = &scope.rules()[i];
                if self.project.scope_advanced {
                    panel.load(i, rule)?;
                    return Ok(operation::focus(format!("scope-host-{}", side as usize)));
                }
                if rule.patterns().is_some() {
                    return Err("Select Use advanced scope control to edit this rule.".into());
                }
                panel.editing = Some(i);
                state.prefix = rule.prefix().to_owned();
                state.subdomains = rule.subdomains;
                state.dialog = Some((id, Dialog::Prefix(side)));
                return Ok(operation::focus("scope-prefix"));
            }
            A::Remove(side) => {
                let panel = &state.panels[side as usize];
                if panel.selected.is_empty() {
                    return Err("Select a rule to remove.".into());
                }
                for &i in panel.selected.iter().rev() {
                    scope.remove(i);
                }
                // Both tables index the same project list.
                state.panels = Default::default();
                self.mark_dirty();
            }
            A::Cancel => {
                if let Some((_, Dialog::Prefix(side))) = state.dialog {
                    state.panels[side as usize].editing = None;
                }
                state.dialog = None;
            }
            A::Restore => {
                if matches!(state.dialog, Some((_, Dialog::Reset))) {
                    let had_rules = !scope.is_empty();
                    *scope = Scope::default();
                    if had_rules {
                        crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                    }
                    state.reset_rules();
                }
            }
            A::Prefix(value) => state.prefix = value,
            A::IncludeSubs(on) => state.subdomains = on,
            A::Paste(side) => {
                return Ok(iced::clipboard::read().map(move |text| send(A::Pasted(side, text))));
            }
            A::Pasted(side, text) => {
                let value = text
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("The clipboard does not contain a URL.")?;
                if let Some(side) = side {
                    let rule = prefix(value, side, false)?;
                    let changed = scope.put(None, rule)?;
                    if changed {
                        crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                    }
                    if !changed {
                        state.notice = "That rule already exists.".into();
                    } else if side == Side::Include {
                        self.on_scope_include_added();
                    }
                } else if matches!(state.dialog, Some((_, Dialog::Prefix(_)))) {
                    state.prefix = value.to_owned();
                }
            }
            A::Load(side) => {
                if let Some(path) = rfd::FileDialog::new().set_title("Load URLs").pick_file() {
                    let input = kibo::read_local(&path)?;
                    self.import_prefixes(side, std::str::from_utf8(&input)?);
                }
            }
            A::Field(side, i, value) => state.panels[side as usize].fields[i] = value,
            A::ClearFields(side) => {
                let panel = &mut state.panels[side as usize];
                panel.fields = Default::default();
                panel.editing = None;
            }
            A::Commit(side) => {
                let panel = &mut state.panels[side as usize];
                let mut rule = if matches!(state.dialog,Some((_,Dialog::Prefix(active))) if active==side)
                {
                    prefix(&state.prefix, side, state.subdomains)?
                } else if self.project.scope_advanced {
                    panel.advanced_rule(scope, side)?
                } else {
                    return Ok(Task::none());
                };
                if let Some(i) = panel.editing {
                    rule.enabled = scope.rules()[i].enabled;
                }
                let selected = panel.editing.unwrap_or_else(|| {
                    scope
                        .rules()
                        .iter()
                        .position(|r| r.same_target(&rule))
                        .unwrap_or(scope.rules().len())
                });
                let was_new = panel.editing.is_none();
                let changed = scope.put(panel.editing, rule)?;
                if changed {
                    crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                }
                if !changed && was_new {
                    return Err("That rule already exists.".into());
                }
                if changed && was_new {
                    panel.selected = BTreeSet::from([selected]);
                }
                state.dialog = None;
                panel.editing = None;
                panel.fields = Default::default();
                if changed && was_new && side == Side::Include {
                    self.on_scope_include_added();
                }
            }
        }
        Ok(Task::none())
    }

    pub(crate) fn scope_overlay<'a>(&'a self, id: window::Id, base: View<'a>) -> View<'a> {
        let state = &self.traffic.scope_editor;
        let Some((owner, dialog)) = state.dialog else {
            return base;
        };
        if id != owner {
            return base;
        }
        let close = send(A::Cancel);
        let mut body = column![].spacing(12);
        match dialog {
            Dialog::Prefix(side) => {
                let mode = if state.panels[side as usize].editing.is_some() {
                    "Edit"
                } else {
                    "Add"
                };
                let target = if side.exclude() {
                    "out-of-scope"
                } else {
                    "in-scope"
                };
                body = body
                    .push(title(format!("{mode} prefix for {target} URLs")))
                    .push(label("Specify a prefix for URLs you want to match."))
                    .push(
                        row![
                            label("Prefix:"),
                            field("https://example.org/", &state.prefix, |v| send(A::Prefix(
                                v
                            )))
                            .id("scope-prefix")
                            .on_submit(send(A::Commit(side)))
                        ]
                        .spacing(10)
                        .align_y(Center),
                    );
                if !side.exclude() || state.subdomains {
                    body = body.push(
                        checkbox(state.subdomains)
                            .label("Include subdomains")
                            .size(15)
                            .text_size(13)
                            .on_toggle(|v| send(A::IncludeSubs(v))),
                    );
                }
                if !state.notice.is_empty() {
                    body = body.push(label(&state.notice).tone(SEVERITIES[0]));
                }
                body = body.push(
                    row![
                        btn("Paste URL", send(A::Paste(None))),
                        space().width(Fill),
                        primary("OK", send(A::Commit(side))),
                        btn("Cancel", close.clone())
                    ]
                    .align_y(Center)
                    .spacing(7),
                );
            }
            Dialog::Help => {
                body=body.push(title("Target scope"))
                    .push(label("Use Include in scope to choose saved hosts or URL prefixes. Exclusions take priority. Uncheck Enabled to temporarily turn a rule off."))
                    .push(label("Advanced rules match the protocol and regular expressions for the host, port and path. An empty field matches any value."))
                    .push(row![space().width(Fill),primary("OK",close.clone())]);
            }
            Dialog::Reset => {
                body=body.push(title("Scope settings"))
                    .push(label("Restore defaults and remove all included and excluded rules from this project?"))
                    .push(row![space().width(Fill),btn("Cancel",close.clone()),primary("Restore defaults",send(A::Restore))].spacing(8).align_y(Center));
            }
        }
        let panel = paper(paper(body, WHITE).padding(16).width(480), LINE).padding(1);
        let overlay =
            mouse_area(
                container(opaque(panel))
                    .center(Fill)
                    .style(|_| container::Style {
                        background: Some(iced::Color::from_rgba(0., 0., 0., 0.16).into()),
                        ..Default::default()
                    }),
            )
            .on_press(close);
        stack![base, opaque(overlay)].into()
    }

    pub(crate) fn scope_check(&self) -> View<'_> {
        let state = &self.traffic.scope_editor;
        let mut body = column![
            row![
                label("Check project scope"),
                field("https://example.org/path", &state.check_url, |value| send(
                    A::CheckUrl(value)
                ))
            ]
            .spacing(10)
            .align_y(Center)
        ]
        .spacing(5);
        if !state.explanation.is_empty() {
            body = body.push(label(&state.explanation));
        }
        body.width(Fill).into()
    }

    pub(crate) fn scope_controls(&self, settings: bool) -> View<'_> {
        let id = if settings {
            self.settings.id.unwrap_or(self.main_window)
        } else {
            self.main_window
        };
        let state = &self.traffic.scope_editor;
        let tools = column![
            control(
                glyph("\u{e897}", "?", 19.),
                send(A::Open(id, Dialog::Help)),
                CLEAR
            )
            .padding(2),
            control(
                glyph("\u{e713}", "⚙", 20.),
                send(A::Open(id, Dialog::Reset)),
                CLEAR
            )
            .padding(2)
        ]
        .spacing(5);
        let mut body=column![
            title("Target scope"),
            label("The hosts and URLs that make up the target of your present work. Tools throughout the suite act on what is set here."),
            self.scope_check(),
            checkbox(self.project.scope_advanced).label("Use advanced scope control").text_size(13).size(16).on_toggle(|on|send(A::Mode(on)))
        ].spacing(12).width(Fill);
        if state.dialog.is_none() && !state.notice.is_empty() {
            body = body.push(label(&state.notice).tone(ACCENT));
        }
        for side in [Side::Include, Side::Exclude] {
            body = body
                .push(space().height(1))
                .push(self.scope_table(id, side));
        }
        row![tools, body].spacing(10).width(Fill).into()
    }
    fn scope_table(&self, id: window::Id, side: Side) -> View<'_> {
        let panel = &self.traffic.scope_editor.panels[side as usize];
        let advanced = self.project.scope_advanced;
        let adding = if advanced {
            send(A::Commit(side))
        } else {
            send(A::Open(id, Dialog::Prefix(side)))
        };
        let mut buttons = column![].spacing(5);
        for (name, action) in [
            (
                if advanced && panel.editing.is_some() {
                    "Update"
                } else {
                    "Add"
                },
                adding,
            ),
            ("Edit", send(A::Edit(id, side))),
            ("Remove", send(A::Remove(side))),
            ("Paste URL", send(A::Paste(Some(side)))),
            ("Load ...", send(A::Load(side))),
        ] {
            buttons = buttons.push(
                control(label(name).center().width(Fill), action, HEAD)
                    .padding([4, 4])
                    .width(97),
            );
        }
        let headings: &[(&str, u16)] = if advanced {
            &[
                ("Enabled", 65),
                ("Protocol", 77),
                ("Host / IP range", 190),
                ("Port", 62),
                ("File", 146),
            ]
        } else {
            &[
                ("Enabled", 65),
                ("Prefix", 344),
                ("Include subdomains", 131),
            ]
        };
        let mut rows = column![].width(Fill);
        for (i, rule) in self
            .project
            .scope
            .rules()
            .iter()
            .enumerate()
            .filter(|(_, r)| r.exclude == side.exclude())
        {
            let check = |value: bool, weight: u16, change: fn(usize, bool) -> A| {
                container(
                    checkbox(value)
                        .size(15)
                        .on_toggle(move |v| send(change(i, v))),
                )
                .center_x(iced::Length::FillPortion(weight))
                .center_y(22)
            };
            let mut line = row![check(rule.enabled, 65, A::Enabled)].align_y(Center);
            if advanced {
                if let Some([protocol, host, port, file]) = rule.patterns() {
                    line = line
                        .push(cell(protocol, 77, 22))
                        .push(cell(display(host), 190, 22))
                        .push(cell(display(port), 62, 22))
                        .push(cell(display(file), 146, 22));
                } else {
                    let suffix = if rule.subdomains {
                        " (and subdomains)"
                    } else {
                        ""
                    };
                    line = line.push(cell("", 77, 22)).push(cell(
                        format!("{}{suffix}", rule.prefix()),
                        398,
                        22,
                    ));
                }
            } else if rule.patterns().is_some() {
                line = line.push(cell(rule.to_string(), 475, 22));
            } else {
                line = line.push(cell(rule.prefix(), 344, 22)).push(check(
                    rule.subdomains,
                    131,
                    A::Subdomains,
                ));
            }
            rows = rows.push(
                control(
                    line,
                    send(A::Select(side, i)),
                    if panel.selected.contains(&i) {
                        SELECTED
                    } else {
                        CLEAR
                    },
                )
                .width(Fill)
                .padding(0),
            );
        }
        let list = column![header(headings), scrollable(rows).height(Fill)]
            .height(150)
            .width(Fill);
        let table = paper(paper(list, WHITE), LINE).padding(1).width(Fill);
        let mut body = column![label(side.heading()), row![buttons, table].spacing(6)]
            .spacing(8)
            .width(Fill);
        if advanced {
            let input = |name, i: usize| {
                field(name, &panel.fields[i], move |v| send(A::Field(side, i, v)))
                    .on_submit(send(A::Commit(side)))
            };
            let mut form = row![
                label(if panel.editing.is_some() {
                    "Edit rule:"
                } else {
                    "New rule:"
                })
                .width(97),
                pick_list(["any", "http", "https"], Some(panel.protocol()), move |v| {
                    send(A::Field(side, 0, v.to_string()))
                })
                .text_size(13)
                .width(77),
                input("Host", 1).id(format!("scope-host-{}", side as usize)),
                input("Port", 2).width(64),
                input("File", 3)
            ]
            .spacing(5)
            .align_y(Center);
            if panel.editing.is_some() {
                form = form.push(btn("Cancel", send(A::ClearFields(side))));
            }
            body = body.push(form);
        }
        container(body).max_width(645).width(Fill).into()
    }
}
