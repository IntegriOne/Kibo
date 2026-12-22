use super::*;
use crate::settings::proxy::view::{action, check, heading, indent, table};
use iced::{
    Center, Fill,
    widget::{column, *},
};

fn send(a: A) -> M {
    M::Settings(Event::Replace(a))
}

impl App {
    pub(crate) fn match_page(&self) -> View<'_> {
        let sections = container(self.match_sections(false))
            .padding(20)
            .width((self.width / self.zoom - 12.).max(830.));
        let page = paper(
            scrollable(sections)
                .direction(scrollable::Direction::Both {
                    vertical: Default::default(),
                    horizontal: Default::default(),
                })
                .width(Fill)
                .height(Fill),
            WHITE,
        );
        if let Some(dialog) = self.settings.match_dialog(false) {
            stack![page, dialog].into()
        } else {
            page.into()
        }
    }

    pub(in crate::settings) fn match_sections(&self, settings: bool) -> View<'_> {
        column![
            self.match_section(Kind::Http, settings),
            hline(),
            self.match_section(Kind::WebSocket, settings)
        ]
        .spacing(18)
        .into()
    }

    fn match_section(&self, k: Kind, settings: bool) -> View<'_> {
        let cfg = &self.project.match_rules;
        let rules = k.list(cfg);
        let i = self.settings.matching.selected[k as usize];
        let http = k == Kind::Http;
        let (name, description) = if http {
            (
                "HTTP match and replace rules",
                "Automatically rewrite live HTTP requests and responses passing through the proxy, or test rules on saved history.",
            )
        } else {
            (
                "WebSocket match and replace rules",
                "Automatically rewrite live WebSocket text messages passing through the proxy, or test rules on saved history.",
            )
        };
        let controls = column![
            action("Add", send(A::Open(k, None, settings)), true),
            action("Edit", send(A::Open(k, Some(i), settings)), i < rules.len()),
            action("Remove", send(A::Remove(k)), i < rules.len()),
            action("Up", send(A::Move(k, true)), i > 0 && i < rules.len()),
            action("Down", send(A::Move(k, false)), i + 1 < rules.len())
        ]
        .spacing(5);
        let mut rows = column![];
        for (n, r) in rules.iter().enumerate() {
            let mut line = row![
                check(r.enabled, 8, send(A::Enabled(k, n, !r.enabled))),
                cell(super::Rule::shown(&r.rule_type), 16, 20)
            ];
            if http {
                line = line.push(cell(&r.name, 12, 20))
            }
            let line = line
                .push(cell(&r.match_expr, 16, 20))
                .push(cell(&r.replace, 18, 20))
                .push(cell(if r.literal { "Literal" } else { "Regex" }, 7, 20))
                .push(cell(&r.comment, 17, 20));
            rows = rows.push(
                mouse_area(paper(line, if n == i { SELECTED } else { WHITE }).width(Fill))
                    .on_press(send(A::Select(k, n, settings)))
                    .on_double_click(send(A::Open(k, Some(n), settings))),
            );
        }
        let cols: &[(&str, u16)] = if http {
            &[
                ("Enabled", 8),
                ("Item", 16),
                ("Name", 12),
                ("Match", 16),
                ("Replace", 18),
                ("Type", 7),
                ("Comment", 17),
            ]
        } else {
            &[
                ("Enabled", 8),
                ("Direction", 16),
                ("Match", 16),
                ("Replace", 18),
                ("Type", 7),
                ("Comment", 17),
            ]
        };
        let defaults = send(A::Defaults(k, settings));
        let mut header_bar = row![
            tooltip(
                control(glyph("\u{e713}", "⚙", 21.), defaults.clone(), CLEAR).padding(0),
                label("Restore defaults"),
                tooltip::Position::Right,
            ),
            label(description),
            space().width(Fill),
        ]
        .align_y(Center)
        .spacing(12);
        if http {
            header_bar = header_bar
                .push(link("Import rules…", send(A::ImportPrompt)))
                .push(link("Export rules…", send(A::ExportPrompt)));
        }
        header_bar = header_bar.push(link("Restore defaults", defaults));
        column![
            heading(name,"Enabled rules run in table order on live proxied traffic and can also be previewed on saved history."),
            header_bar,
            indent(row![checkbox(k.scoped(cfg)).size(16).text_size(13.5).label("Only apply to in-scope items").on_toggle(move|v|send(A::Scope(k,v))),space().width(Fill),btn("Test on saved history",send(A::Test(k,settings)))].align_y(Center)),
            indent(row![controls,table(cols,rows,Table::Match(k,settings),self.settings.matching.expanded[k as usize], send(A::Expand(k)))].spacing(5)),
        ].spacing(9).into()
    }
}

impl Settings {
    pub(in crate::settings) fn match_dialog(&self, settings: bool) -> Option<View<'_>> {
        if self.matching.in_settings != settings {
            return None;
        }
        let (name, body, ok): (&str, View, Option<(&str, A)>) = match self
            .matching
            .dialog
            .as_ref()?
        {
            Dialog::Editor(e) => {
                let r = &e.rule;
                let ws = e.kind == Kind::WebSocket;
                let types = e.kind.types();
                let choices = types
                    .iter()
                    .map(|v| super::Rule::shown(v))
                    .collect::<Vec<_>>();
                let selector =
                    pick_list(choices, Some(super::Rule::shown(&r.rule_type)), move |s| {
                        let value = types
                            .iter()
                            .find(|v| super::Rule::shown(v) == s)
                            .unwrap_or(&types[0]);
                        send(A::Type((*value).into()))
                    })
                    .text_size(14)
                    .padding(5)
                    .width(Fill);
                let line = |name: &'static str, edit: View<'static>| {
                    row![label(name).width(94), edit].align_y(Center)
                };
                let input = |s: &str, op: fn(String) -> A| {
                    field("", s, move |x| send(op(x)))
                        .on_submit(send(A::Save))
                        .into()
                };
                let mut form =
                    column![line(if ws { "Direction" } else { "Type" }, selector.into())]
                        .spacing(10);
                if !ws {
                    form = form.push(line("Name", input(&r.name, A::Name)))
                }
                form = form
                    .push(line("Match", input(&r.match_expr, A::Match)))
                    .push(line("Replace", input(&r.replace, A::Replace)))
                    .push(line("Comment", input(&r.comment, A::Comment)))
                    .push(line(
                        "",
                        checkbox(!r.literal)
                            .label("Regex match")
                            .size(16)
                            .text_size(14)
                            .on_toggle(|on| send(A::Regex(on)))
                            .into(),
                    ));
                if !e.error.is_empty() {
                    form = form.push(label(&e.error).color(Color::from_rgb8(215, 67, 62)))
                } else if r.is_header_rule() {
                    form=form.push(label("Leave Match blank to add a header. Leave Replace blank to remove a matching line."))
                }
                let name = match (ws, e.index.is_some()) {
                    (true, true) => "Edit WebSocket match/replace rule",
                    (true, false) => "Add WebSocket match/replace rule",
                    (false, true) => "Edit match/replace rule",
                    (false, false) => "Add match/replace rule",
                };
                (name, form.into(), Some(("OK", A::Save)))
            }
            Dialog::Restore(kind) => (
                "Restore defaults",
                label(if *kind == Kind::Http {
                    "Replace the HTTP rules with the built-in rules?"
                } else {
                    "Remove all WebSocket rules?"
                })
                .into(),
                Some(("Restore defaults", A::Restore)),
            ),
            Dialog::Test(result) => {
                let body = match result {
                    Err(err) => column![label(err)],
                    Ok(s) => {
                        fn pane<'a>(name: &'static str, value: &'a str) -> Column<'a, M> {
                            column![
                                bold(name),
                                paper(
                                    scrollable(
                                        text(value)
                                            .font(iced::Font::MONOSPACE)
                                            .size(13)
                                            .width(Fill)
                                    )
                                    .height(140),
                                    BG
                                )
                                .width(Fill)
                                .padding(8)
                            ]
                            .width(Fill)
                            .spacing(6)
                        }
                        column![
                            row![
                                text(format!("Change {} of {}  ·  {} checked  ·  {} over 256 KiB", s.position(),s.count(),s.checked,s.skipped)).size(13),
                                space().width(Fill),
                                action("Previous",send(A::Step(false)),s.position()>1),
                                action("Next",send(A::Step(true)),s.position()<s.count())
                            ].spacing(6).align_y(Center),
                            text(format!("{}  ·  Rules {}",s.description,s.applied.iter().map(usize::to_string).collect::<Vec<_>>().join(", "))).size(13),
                            row![pane("Before", &s.before), pane("After", &s.after)].spacing(10),
                            label("Save the displayed change as a separate history entry. The original stays unchanged.")
                        ]
                        .spacing(10)
                    }
                };
                (
                    "Test on saved history",
                    body.into(),
                    result.is_ok().then_some(("Save edited copy", A::SaveCopy)),
                )
            }
        };
        let mut buttons = row![space().width(Fill)].spacing(8);
        if let Some((name, a)) = ok {
            buttons = buttons
                .push(primary(name, send(a)))
                .push(btn("Cancel", send(A::Close)))
        } else {
            buttons = buttons.push(btn("Close", send(A::Close)))
        }
        let panel = column![
            row![title(name), space().width(Fill), link("×", send(A::Close))].align_y(Center),
            hline(),
            scrollable(body),
            buttons
        ]
        .spacing(12);
        let width = if matches!(self.matching.dialog, Some(Dialog::Test(_))) {
            790
        } else {
            590
        };
        let modal = paper(paper(panel, WHITE).padding(16), LINE)
            .padding(1)
            .width(width);
        Some(opaque(container(opaque(modal)).center(Fill).style(|_| {
            container::Style::default().background(Color::BLACK.scale_alpha(0.26))
        })))
    }
}
