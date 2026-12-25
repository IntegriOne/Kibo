use super::super::{View, widgets::*};
use super::*;
use Action as A;
use journal::Event as J;
fn book(e: J) -> M {
    msg(A::Journal(e))
}
use iced::{
    Border, Center, Color, Fill, Theme,
    widget::{
        canvas, checkbox, column, container, markdown, pick_list, pin, row, scrollable, space,
        stack, text_input,
    },
};
use kibo::agents::context::SCOPES;

pub(super) const MUTED: Color = Color::from_rgb8(107, 107, 107);
const READING_WIDTH: f32 = 760.;

impl std::fmt::Display for Page {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Page::Chat => "Chat",
            Page::Provider => "Provider",
            Page::Settings => "Settings",
            Page::Context => "Tools",
            Page::History => "Sessions",
            Page::Help => "Help",
            Page::Permissions => "Tool permissions",
            Page::WorkflowHelp => "Workflow help",
            Page::Goals => "Workflow",
            Page::Orchestrator => "Orchestrator",
            Page::Examples => "Prompts",
            Page::Usage => "Usage",
            Page::Library => "Memory & skills",
            Page::Notes => "Notes",
        })
    }
}

pub(super) fn panel<'a>(body: impl Into<View<'a>>) -> iced::widget::Container<'a, M> {
    container(body)
        .padding(12)
        .width(Fill)
        .style(|theme| container::Style {
            background: Some(surface(theme, BG).into()),
            border: Border::default()
                .rounded(9)
                .width(1)
                .color(surface(theme, LINE)),
            ..Default::default()
        })
}

// The tab and dock share destinations. Detail pages belong to their parent
// section so selecting Notes never skips the library's scope picker.
impl Page {
    fn section(self) -> Self {
        match self {
            Self::Notes => Self::Library,
            Self::Permissions => Self::Help,
            Self::WorkflowHelp => Self::Goals,
            page => page,
        }
    }
}

pub(super) fn navigation_pages(compact: bool, sidebar: bool) -> (Vec<Page>, Vec<Page>) {
    use Page::*;
    let pages: Vec<Page> = [
        Chat,
        History,
        Orchestrator,
        Context,
        Settings,
        Provider,
        Library,
        Examples,
        Usage,
        Help,
    ]
    .into_iter()
    .filter(|&page| page != History || !sidebar)
    .collect();
    if compact {
        (Vec::new(), pages)
    } else {
        (pages, Vec::new())
    }
}

fn navigation(current: Page, compact: bool, sidebar: bool, plain: bool) -> View<'static> {
    let section = current.section();
    let (primary, more) = navigation_pages(compact, sidebar);
    let mut tabs = row![].spacing(3).align_y(Center);
    for page in primary {
        let active = section == page;
        let name = if plain && page == Page::Goals {
            "Goals".to_owned()
        } else {
            page.to_string()
        };
        let caption = if active {
            bold(name).tone(ACCENT)
        } else {
            label(name)
        };
        tabs = tabs.push(
            control(
                caption.size(13),
                msg(A::Page(page)),
                if active { SELECTED } else { CLEAR },
            )
            .padding([6, 8]),
        );
    }
    if !more.is_empty() {
        let selected = more.contains(&section).then_some(section);
        let picker = pick_list(more, selected, |page| msg(A::Page(page)))
            .placeholder("Menu")
            .text_size(13)
            .padding([6, 8])
            .width(Fill)
            .style(move |theme: &Theme, status| {
                let mut style = pick_list::default(theme, status);
                style.background =
                    surface(theme, if selected.is_some() { SELECTED } else { BG }).into();
                style.placeholder_color = theme.palette().text;
                style.border = Border::default()
                    .rounded(6)
                    .width(1)
                    .color(surface(theme, LINE));
                style
            });
        tabs = tabs.push(picker);
        return tabs.into();
    }
    scrollable(tabs)
        .direction(scrollable::Direction::Horizontal(
            scrollable::Scrollbar::new().width(2).scroller_width(2),
        ))
        .width(Fill)
        .into()
}

struct TypingDots(iced::time::Instant);

impl canvas::Program<M> for TypingDots {
    type State = ();

    fn update(
        &self,
        _: &mut (),
        event: &canvas::Event,
        _: iced::Rectangle,
        _: iced::mouse::Cursor,
    ) -> Option<canvas::Action<M>> {
        // Only the mounted indicator requests frames. No chat-wide timer.
        if let iced::Event::Window(iced::window::Event::RedrawRequested(now)) = event {
            return Some(canvas::Action::request_redraw_at(
                *now + iced::time::Duration::from_millis(16),
            ));
        }
        None
    }

    fn draw(
        &self,
        _: &(),
        renderer: &iced::Renderer,
        theme: &Theme,
        bounds: iced::Rectangle,
        _: iced::mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let t = self.0.elapsed().as_secs_f32();
        for i in 0..3 {
            let phase = (t - i as f32 * 0.16) * std::f32::consts::TAU / 1.35;
            let wave = 0.5 + 0.5 * phase.sin();
            let ease = wave * wave * (3.0 - 2.0 * wave);
            let center = iced::Point::new(6.0 + 10.0 * i as f32, 11.5 - 2.6 * ease);
            let radius = 2.3 + 0.65 * ease;
            frame.fill(
                &canvas::Path::circle(center, radius),
                theme.palette().text.scale_alpha(0.28 + ease * 0.60),
            );
        }
        vec![frame.into_geometry()]
    }
}

pub(super) fn chat_markdown(theme: &Theme) -> markdown::Settings {
    let style = markdown::Style {
        font: FACE,
        inline_code_color: theme.palette().text,
        inline_code_padding: [1, 3].into(),
        inline_code_highlight: markdown::Highlight {
            background: surface(theme, HEAD).into(),
            border: Border::default()
                .color(surface(theme, LINE))
                .width(1)
                .rounded(4),
        },
        link_color: theme.extended_palette().primary.strong.color,
        ..theme.into()
    };
    markdown::Settings {
        code_size: 14.into(),
        h1_size: 22.into(),
        h2_size: 20.into(),
        h3_size: 18.into(),
        h4_size: 16.into(),
        spacing: 8.into(),
        ..markdown::Settings::with_text_size(15, style)
    }
}

impl<'a> markdown::Viewer<'a, M> for selection::Blocks<'a> {
    fn on_link_click(url: markdown::Uri) -> M {
        M::Copy(url)
    }

    fn paragraph(&self, settings: markdown::Settings, text: &markdown::Text) -> View<'a> {
        self.rich(
            text.spans(settings.style),
            settings.text_size,
            FACE,
            1.5.into(),
        )
    }

    fn heading(
        &self,
        settings: markdown::Settings,
        level: &'a markdown::HeadingLevel,
        text: &'a markdown::Text,
        index: usize,
    ) -> View<'a> {
        use markdown::HeadingLevel::*;
        let size = match level {
            H1 => settings.h1_size,
            H2 => settings.h2_size,
            H3 => settings.h3_size,
            H4 => settings.h4_size,
            H5 => settings.h5_size,
            H6 => settings.h6_size,
        };
        container(self.rich(text.spans(settings.style), size, FACE, Default::default()))
            .padding(iced::padding::top(if index == 0 {
                0.
            } else {
                settings.text_size.0 / 2.
            }))
            .into()
    }

    fn code_block(
        &self,
        settings: markdown::Settings,
        language: Option<&'a str>,
        code: &'a str,
        lines: &'a [markdown::Text],
    ) -> View<'a> {
        let header = row![
            bold(language.unwrap_or("Code")).size(12).width(Fill),
            quiet("Copy code", M::Copy(code.to_owned())),
        ]
        .align_y(Center);
        let size = settings.code_size;
        let code = column(lines.iter().map(|line| {
            self.rich(
                line.spans(settings.style),
                size,
                settings.style.code_block_font,
                Default::default(),
            )
        }));
        let body =
            scrollable(container(code).padding(size)).direction(scrollable::Direction::Horizontal(
                scrollable::Scrollbar::default()
                    .width(size / 2)
                    .scroller_width(size / 2),
            ));
        column![
            paper(header, HEAD).padding([3, 10]).width(Fill),
            container(body)
                .width(Fill)
                .padding(size / 4)
                .style(container::dark),
        ]
        .into()
    }
}

fn message_body<'a>(
    blocks: &selection::Blocks<'a>,
    raw: &'a str,
    items: &'a [markdown::Item],
    settings: markdown::Settings,
) -> View<'a> {
    // Preserve Shift+Enter line breaks in unformatted chat messages.
    let plain = matches!(items, [markdown::Item::Paragraph(text)] if
        text.spans(settings.style).iter().all(|span|
            span.font == Some(FACE) && span.link.is_none()
                && span.highlight.is_none() && !span.strikethrough));
    if items.is_empty() || plain {
        return blocks.plain(raw, settings.text_size, 1.5.into());
    }
    markdown::view_with(items, settings, blocks)
}

fn user_message<'a>(
    blocks: &selection::Blocks<'a>,
    input: &'a str,
    time: &'a str,
    edit: Option<usize>,
    items: &'a [markdown::Item],
    settings: markdown::Settings,
) -> View<'a> {
    let mut user = row![
        bold("You"),
        label(time).size(12).tone(MUTED),
        quiet("Copy", M::Copy(input.to_owned()))
    ]
    .spacing(6)
    .align_y(Center);
    if let Some(index) = edit {
        user = user.push(quiet("Edit", book(J::Revise(index))));
    }
    let bubble = container(message_body(blocks, input, items, settings))
        .max_width(560)
        .padding([10, 14])
        .style(|theme| container::Style {
            background: Some(surface(theme, SELECTED).into()),
            border: Border::default().rounded(12),
            ..Default::default()
        });
    column![user, bubble]
        .align_x(iced::Right)
        .width(Fill)
        .spacing(4)
        .into()
}

fn muted_color(theme: &Theme) -> Color {
    if theme.extended_palette().is_dark {
        Color::from_rgb8(175, 175, 175)
    } else {
        MUTED
    }
}

/// Collapsible agent-reasoning block: collapsed to `▸ Thinking` when done,
/// toggleable even while streaming.
fn thinking_block<'a>(
    blocks: &selection::Blocks<'a>,
    turn: usize,
    thinking: &'a str,
    open: bool,
    live: bool,
) -> View<'a> {
    let header = if live { "Thinking…" } else { "Thinking" };
    let marker = if open { "▾" } else { "▸" };
    let mut col =
        column![quiet_dyn(format!("{marker} {header}"), msg(A::ToggleThinking(turn)))].spacing(4);
    if open {
        let display_text = if live && thinking.len() > 4096 {
            let mut start = thinking.len() - 4096;
            while start < thinking.len() && !thinking.is_char_boundary(start) {
                start += 1;
            }
            &thinking[start..]
        } else {
            thinking
        };
        let body = paper(blocks.plain(display_text, 12.into(), Default::default()), BG)
            .width(Fill)
            .padding([8, 10]);
        let content: View<'a> = if live {
            container(scrollable(body).anchor_bottom().width(Fill))
                .max_height(150)
                .width(Fill)
                .into()
        } else {
            container(scrollable(body).width(Fill))
                .max_height(240)
                .width(Fill)
                .into()
        };
        col = col.push(container(content).padding(iced::Padding {
            top: 0.0,
            right: 0.0,
            bottom: 0.0,
            left: 14.0,
        }));
    }
    col.width(Fill).into()
}

/// Nested collapsible tool-call trace:
/// `▸ Tools (N)` -> indented `▸ tool_a (ok)` -> `Arguments / Return`.
fn tools_block<'a>(
    blocks: &selection::Blocks<'a>,
    turn: usize,
    calls: &'a [super::TraceCall],
    notes: &'a [String],
    open: bool,
) -> View<'a> {
    let running = calls.iter().filter(|c| c.result.is_none()).count();
    let failed = calls
        .iter()
        .filter(|c| c.result.is_some() && !c.ok)
        .count();
    let count_label = if running > 0 {
        format!("{} · {} running…", calls.len(), running)
    } else if failed > 0 {
        format!("{} · {} failed", calls.len(), failed)
    } else {
        calls.len().to_string()
    };
    let group_marker = if open { "▾" } else { "▸" };
    let mut col = column![quiet_dyn(
        format!("{group_marker} Tools ({count_label})"),
        msg(A::ToggleToolsGroup(turn)),
    )]
    .spacing(3);

    if open {
        let mut children = column![].spacing(3).width(Fill);
        for (i, call) in calls.iter().enumerate() {
            let state = if call.result.is_none() {
                "running…"
            } else if call.ok {
                "ok"
            } else {
                "failed"
            };
            let marker = if call.open { "▾" } else { "▸" };
            children = children.push(quiet_dyn(
                format!("{marker} {} ({state})", call.name),
                msg(A::ToggleTrace(turn, i)),
            ));
            if call.open {
                let mut detail = column![label("Arguments").size(11).tone(MUTED)]
                    .spacing(3)
                    .width(Fill);
                detail = detail.push(blocks.plain(&call.args, 12.into(), Default::default()));
                if let Some(result) = &call.result {
                    detail = detail.push(label("Return").size(11).tone(MUTED));
                    detail = detail.push(blocks.plain(result, 12.into(), Default::default()));
                }
                let detail_box = container(
                    scrollable(paper(detail, BG).width(Fill).padding([6, 8])).width(Fill),
                )
                .max_height(220)
                .width(Fill);
                children = children.push(container(detail_box).padding(iced::Padding {
                    top: 0.0,
                    right: 0.0,
                    bottom: 2.0,
                    left: 14.0,
                }));
            }
        }
        for line in notes {
            children = children.push(blocks.plain(line, 12.into(), Default::default()));
        }
        col = col.push(container(children).padding(iced::Padding {
            top: 0.0,
            right: 0.0,
            bottom: 0.0,
            left: 14.0,
        }));
    }

    col.width(Fill).into()
}

fn session_shadow(theme: &Theme, elevated: bool, hovered: bool) -> iced::Shadow {
    let dark = theme.extended_palette().is_dark;
    let base = if dark {
        Color::BLACK
    } else {
        Color::from_rgb8(0x24, 0x1C, 0x16)
    };
    let (alpha, blur, y) = match (elevated, hovered) {
        (true, true) => (if dark { 0.48 } else { 0.14 }, 13.0, 3.0),
        (true, false) => (if dark { 0.38 } else { 0.10 }, 10.0, 2.0),
        (false, true) => (if dark { 0.36 } else { 0.10 }, 7.0, 2.0),
        (false, false) => (if dark { 0.24 } else { 0.06 }, 4.0, 1.0),
    };
    iced::Shadow {
        color: base.scale_alpha(alpha),
        offset: iced::Vector::new(0.0, y),
        blur_radius: blur,
    }
}

fn session_pill_btn<'a>(caption: &'static str, action: M) -> iced::widget::Button<'a, M> {
    iced::widget::button(label(caption).size(12.5))
        .on_press(action)
        .padding([5, 10])
        .style(|theme: &Theme, status| {
            let hot = matches!(
                status,
                iced::widget::button::Status::Hovered | iced::widget::button::Status::Pressed
            );
            iced::widget::button::Style {
                background: Some(surface(theme, if hot { SELECTED } else { WHITE }).into()),
                text_color: theme.palette().text,
                border: Border::default()
                    .rounded(7)
                    .width(1)
                    .color(surface(theme, LINE)),
                shadow: session_shadow(theme, false, hot),
                ..Default::default()
            }
        })
}

fn session_icon_btn<'a>(
    glyph_str: &'static str,
    tip: &'static str,
    action: M,
    danger: bool,
) -> View<'a> {
    let btn_widget = iced::widget::button(
        container(label(glyph_str).size(12).tone(if danger { MUTED } else { INK }))
            .width(24)
            .height(22)
            .center_x(24)
            .center_y(22),
    )
    .on_press(action)
    .padding(0)
    .style(move |theme: &Theme, status| {
        let hot = matches!(
            status,
            iced::widget::button::Status::Hovered | iced::widget::button::Status::Pressed
        );
        let dark = theme.extended_palette().is_dark;
        let (bg, border_color) = if hot && danger {
            let tint = if dark {
                Color::from_rgb8(0x4A, 0x24, 0x22)
            } else {
                Color::from_rgb8(0xFA, 0xE6, 0xE4)
            };
            let edge = Color::from_rgb8(0xC8, 0x4B, 0x3E).scale_alpha(if dark { 0.65 } else { 0.55 });
            (tint, edge)
        } else if hot {
            (surface(theme, SELECTED), surface(theme, LINE))
        } else {
            (surface(theme, BG), surface(theme, LINE))
        };
        iced::widget::button::Style {
            background: Some(bg.into()),
            text_color: theme.palette().text,
            border: Border::default().rounded(6).width(1).color(border_color),
            shadow: session_shadow(theme, false, hot),
            ..Default::default()
        }
    });
    let tooltip_card = container(label(tip).size(11.5))
        .padding([4, 8])
        .style(|theme: &Theme| container::Style {
            background: Some(surface(theme, WHITE).into()),
            border: Border::default()
                .rounded(6)
                .width(1)
                .color(surface(theme, LINE)),
            shadow: session_shadow(theme, true, false),
            ..Default::default()
        });
    iced::widget::tooltip(
        btn_widget,
        tooltip_card,
        iced::widget::tooltip::Position::Top,
    )
    .into()
}

fn session_filter_tab<'a>(
    name: &'static str,
    filter: sessions_db::SessionFilter,
    active: bool,
) -> iced::widget::Button<'a, M> {
    let caption = if active {
        bold(name).size(12).tone(ACCENT)
    } else {
        label(name).size(12).tone(MUTED)
    };
    iced::widget::button(container(caption).center_x(Fill))
        .on_press(msg(A::SessionFilter(filter)))
        .padding([5, 6])
        .width(Fill)
        .style(move |theme: &Theme, status| {
            let hot = matches!(
                status,
                iced::widget::button::Status::Hovered | iced::widget::button::Status::Pressed
            );
            if active {
                iced::widget::button::Style {
                    background: Some(surface(theme, WHITE).into()),
                    text_color: theme.palette().text,
                    border: Border::default()
                        .rounded(6.5)
                        .width(1)
                        .color(surface(theme, LINE)),
                    shadow: session_shadow(theme, false, hot),
                    ..Default::default()
                }
            } else {
                iced::widget::button::Style {
                    background: Some(
                        if hot {
                            surface(theme, SELECTED).scale_alpha(0.65)
                        } else {
                            CLEAR
                        }
                        .into(),
                    ),
                    text_color: theme.palette().text,
                    border: Border::default().rounded(6.5),
                    ..Default::default()
                }
            }
        })
}

fn session_entry_btn<'a>(
    content: View<'a>,
    action: M,
    selected: bool,
) -> iced::widget::Button<'a, M> {
    iced::widget::button(content)
        .on_press(action)
        .padding(if selected { [2, 2] } else { [9, 11] })
        .width(Fill)
        .style(move |theme: &Theme, status| {
            let hot = matches!(
                status,
                iced::widget::button::Status::Hovered | iced::widget::button::Status::Pressed
            );
            if selected {
                iced::widget::button::Style {
                    background: Some(CLEAR.into()),
                    text_color: theme.palette().text,
                    ..Default::default()
                }
            } else if hot {
                iced::widget::button::Style {
                    background: Some(surface(theme, WHITE).into()),
                    text_color: theme.palette().text,
                    border: Border::default()
                        .rounded(9)
                        .width(1)
                        .color(surface(theme, LINE)),
                    shadow: session_shadow(theme, false, true),
                    ..Default::default()
                }
            } else {
                iced::widget::button::Style {
                    background: Some(CLEAR.into()),
                    text_color: theme.palette().text,
                    border: Border::default()
                        .rounded(9)
                        .width(1)
                        .color(CLEAR),
                    ..Default::default()
                }
            }
        })
}

fn session_footer_btn<'a>(caption: &'static str, action: M) -> iced::widget::Button<'a, M> {
    iced::widget::button(container(bold(caption).size(13)).center_x(Fill))
        .on_press(action)
        .padding([8, 12])
        .width(Fill)
        .style(|theme: &Theme, status| {
            let hot = matches!(
                status,
                iced::widget::button::Status::Hovered | iced::widget::button::Status::Pressed
            );
            iced::widget::button::Style {
                background: Some(surface(theme, if hot { SELECTED } else { WHITE }).into()),
                text_color: theme.palette().text,
                border: Border::default()
                    .rounded(9)
                    .width(1)
                    .color(surface(theme, LINE)),
                shadow: session_shadow(theme, true, hot),
                ..Default::default()
            }
        })
}

fn session_rename_box<'a>(text: &'a str) -> View<'a> {
    container(
        row![
            field("Chat title", text, |v| book(J::Title(v)))
                .width(Fill)
                .on_submit(book(J::CommitTitle)),
            session_pill_btn("Save", book(J::CommitTitle)),
        ]
        .spacing(6)
        .align_y(Center),
    )
    .padding([8, 10])
    .width(Fill)
    .style(|theme: &Theme| container::Style {
        background: Some(surface(theme, WHITE).into()),
        border: Border::default()
            .rounded(10)
            .width(1)
            .color(surface(theme, ACCENT).scale_alpha(0.45)),
        shadow: session_shadow(theme, true, false),
        ..Default::default()
    })
    .into()
}

fn session_kebab_btn<'a>(open: bool) -> View<'a> {
    let btn_widget = iced::widget::button(
        container(label("⋮").size(15).tone(if open { ACCENT } else { MUTED }))
            .width(24)
            .height(24)
            .center_x(24)
            .center_y(24),
    )
    .on_press(msg(A::ToggleSessionMenu))
    .padding(0)
    .style(move |theme: &Theme, status| {
        let hot = matches!(
            status,
            iced::widget::button::Status::Hovered | iced::widget::button::Status::Pressed
        );
        let bg = if open || hot {
            surface(theme, SELECTED)
        } else {
            CLEAR
        };
        iced::widget::button::Style {
            background: Some(bg.into()),
            text_color: if open {
                surface(theme, ACCENT)
            } else {
                theme.palette().text
            },
            border: Border::default().rounded(7).width(0).color(CLEAR),
            ..Default::default()
        }
    });
    let tooltip_card = container(label("Session options").size(11.5))
        .padding([4, 8])
        .style(|theme: &Theme| container::Style {
            background: Some(surface(theme, WHITE).into()),
            border: Border::default()
                .rounded(6)
                .width(1)
                .color(surface(theme, LINE)),
            shadow: session_shadow(theme, true, false),
            ..Default::default()
        });
    iced::widget::tooltip(
        btn_widget,
        tooltip_card,
        iced::widget::tooltip::Position::Top,
    )
    .gap(5)
    .into()
}

fn session_menu_item<'a>(
    glyph_str: &'static str,
    caption: &'static str,
    action: M,
    danger: bool,
) -> View<'a> {
    iced::widget::button(
        row![
            container(label(glyph_str).size(12.5))
                .width(16)
                .center_x(16),
            label(caption).size(12.5).width(Fill),
        ]
        .spacing(8)
        .align_y(Center)
        .width(Fill),
    )
    .on_press(action)
    .padding([6, 9])
    .width(Fill)
    .style(move |theme: &Theme, status| {
        let hot = matches!(
            status,
            iced::widget::button::Status::Hovered | iced::widget::button::Status::Pressed
        );
        let dark = theme.extended_palette().is_dark;
        let (bg, text_color) = if danger {
            let fg = if dark {
                Color::from_rgb8(0xF0, 0x8A, 0x80)
            } else {
                Color::from_rgb8(0xB8, 0x3B, 0x30)
            };
            let bg = if hot {
                if dark {
                    Color::from_rgb8(0x4A, 0x24, 0x22)
                } else {
                    Color::from_rgb8(0xFA, 0xE6, 0xE4)
                }
            } else {
                CLEAR
            };
            (bg, fg)
        } else {
            (
                if hot { surface(theme, SELECTED) } else { CLEAR },
                theme.palette().text,
            )
        };
        iced::widget::button::Style {
            background: Some(bg.into()),
            text_color,
            border: Border::default().rounded(6).width(0).color(CLEAR),
            ..Default::default()
        }
    })
    .into()
}

/// Wraps the active session entry inside a sleek minimalist card with a subtle
/// left accent bar and a top-right vertical kebab menu (`⋮`) revealing
/// `Rename`, `Archive`/`Restore`, and `Delete`.
fn session_box_with_actions<'a>(entry: View<'a>, archived: bool, menu_open: bool) -> View<'a> {
    let (arc_icon, arc_label) = if archived {
        ("↺", "Restore")
    } else {
        ("◫", "Archive")
    };
    let accent_bar = container(space().width(3).height(30)).style(|theme: &Theme| {
        container::Style {
            background: Some(surface(theme, ACCENT).into()),
            border: Border::default().rounded(2),
            ..Default::default()
        }
    });
    let header = row![
        container(accent_bar).padding([3, 0]),
        container(entry).width(Fill),
        session_kebab_btn(menu_open),
    ]
    .spacing(8)
    .align_y(iced::Alignment::Start)
    .width(Fill);

    let mut card_body = column![header].spacing(6).width(Fill);
    if menu_open {
        let divider = container(space().width(Fill).height(1)).style(|theme: &Theme| {
            container::Style {
                background: Some(surface(theme, LINE).scale_alpha(0.65).into()),
                ..Default::default()
            }
        });
        let menu_panel = container(
            column![
                session_menu_item("✎", "Rename", book(J::Rename), false),
                session_menu_item(arc_icon, arc_label, book(J::Archive), false),
                container(divider).padding([2, 6]),
                session_menu_item("×", "Delete", msg(A::Delete), true),
            ]
            .spacing(2)
            .width(Fill),
        )
        .padding([4, 4])
        .width(Fill)
        .style(|theme: &Theme| container::Style {
            background: Some(surface(theme, BG).into()),
            border: Border::default()
                .rounded(8)
                .width(1)
                .color(surface(theme, LINE).scale_alpha(0.85)),
            ..Default::default()
        });
        card_body = card_body.push(menu_panel);
    }

    container(card_body)
        .padding([8, 10])
        .width(Fill)
        .style(move |theme: &Theme| container::Style {
            background: Some(surface(theme, WHITE).into()),
            border: Border::default()
                .rounded(10)
                .width(1)
                .color(if menu_open {
                    surface(theme, ACCENT).scale_alpha(0.35)
                } else {
                    surface(theme, LINE)
                }),
            shadow: session_shadow(theme, true, false),
            ..Default::default()
        })
        .into()
}

pub(super) fn quiet<'a>(name: &'static str, action: M) -> iced::widget::Button<'a, M> {
    control(label(name).size(13), action, CLEAR).padding([4, 7])
}

/// Same styling as [`quiet`] but for dynamically composed captions.
pub(super) fn quiet_dyn<'a>(name: String, action: M) -> iced::widget::Button<'a, M> {
    control(label(name).size(13), action, CLEAR).padding([4, 7])
}

/// Keep the return action in view even when the page is scrolled in the dock.
pub(super) fn detail_page<'a>(heading: &'static str, body: impl Into<View<'a>>) -> View<'a> {
    column![
        row![
            title(heading).size(19).width(Fill),
            quiet("Back to chat", msg(A::Page(Page::Chat))),
        ]
        .align_y(Center)
        .spacing(8),
        scrollable(container(body).width(Fill))
            .spacing(5)
            .height(Fill),
    ]
    .spacing(10)
    .width(Fill)
    .height(Fill)
    .into()
}

pub(super) fn permissions_link<'a>() -> iced::widget::Button<'a, M> {
    btn("Tool permissions", msg(A::Page(Page::Permissions)))
}

fn risk_tag(risk: RiskTier) -> &'static str {
    match risk {
        RiskTier::ReadOnly => "Read",
        RiskTier::MutateWorkspace => "Write",
        RiskTier::NetworkActive => "Active",
        RiskTier::DestructiveOrDisk => "Disk",
    }
}

fn tool_summary<'a>() -> View<'a> {
    let tools = all_tool_specs();
    let mut counts = row![].spacing(4);
    for risk in [
        RiskTier::ReadOnly,
        RiskTier::MutateWorkspace,
        RiskTier::NetworkActive,
        RiskTier::DestructiveOrDisk,
    ] {
        let count = tools.iter().filter(|spec| spec.risk == risk).count();
        counts = counts.push(
            column![
                label(risk_tag(risk)).size(12).tone(MUTED),
                bold(count.to_string()).size(17),
            ]
            .width(Fill)
            .spacing(2),
        );
    }
    column![
        bold(format!("{} internal tools registered", tools.len())),
        counts,
    ]
    .spacing(8)
    .into()
}

fn empty_chat(plain: bool) -> View<'static> {
    let bubble = |bg, ink| {
        container(column![bar(ink, 24, 2), bar(ink, 15, 2)].spacing(4))
            .padding([9, 10])
            .style(move |theme| container::Style {
                background: Some(surface(theme, bg).into()),
                border: Border::default().rounded(8),
                ..Default::default()
            })
    };
    let mark = stack![
        space().width(66).height(44),
        pin(bubble(SELECTED, ACCENT)),
        pin(bubble(ACCENT, SELECTED)).x(22).y(18)
    ];
    let (heading, hint) = if plain {
        (
            "Text chat",
            "Type / to explore commands or start with a message.",
        )
    } else {
        (
            "Ask about your project",
            "Start a conversation or type / to browse commands.",
        )
    };
    let welcome = column![
        mark,
        title(heading).size(22).align_x(Center),
        label(hint).size(14).tone(MUTED).align_x(Center),
    ]
    .align_x(Center)
    .spacing(12)
    .max_width(370);
    container(welcome).center(Fill).clip(true).into()
}

fn input<'a>(hint: &str, value: &str, f: Field) -> iced::widget::TextInput<'a, M> {
    field(hint, value, move |v| msg(A::Set(f, Zeroizing::new(v))))
}

impl App {
    pub(crate) fn chat_view(&self, dock: bool) -> View<'_> {
        let state = &self.chat;
        let s = &state.sessions[state.index];
        let theme = self.settings.store.current.theme();
        let busy = s.pending.is_some();
        let width = self.width / self.zoom;
        let wide = !dock && width >= 950.;
        let sidebar = wide && !state.sessions_hidden;
        let compact = dock || width < 730.;
        let top = row![
            btn("+ New", msg(A::New)),
            if dock {
                quiet("Expand", M::Select(Tab::Chat))
            } else {
                quiet("Dock", msg(A::Dock))
            },
        ]
        .spacing(6)
        .align_y(Center);
        let tabs = navigation(state.page, compact, sidebar, s.plain());
        let title_widget: View<'_> = if state.page == Page::Chat
            && let Some(text) = &state.journal.renaming
        {
            row![
                field("Chat title", text, |v| book(J::Title(v)))
                    .width(if compact { Fill } else { 220.into() })
                    .on_submit(book(J::CommitTitle)),
                btn("Save", book(J::CommitTitle)),
            ]
            .spacing(4)
            .align_y(Center)
            .into()
        } else {
            let name = s.name();
            let caption = if name.chars().count() > 36 {
                let short: String = name.chars().take(35).collect();
                format!("{short}…")
            } else {
                name
            };
            control(
                row![bold(caption).size(14), label("✎").size(12).tone(MUTED)]
                    .spacing(4)
                    .align_y(Center),
                book(J::Rename),
                CLEAR,
            )
                .padding([3, 6])
                .into()
        };
        let header: View<'_> = if compact {
            column![
                row![title_widget, space().width(Fill), top].align_y(Center),
                tabs
            ]
            .spacing(6)
            .into()
        } else {
            let mut top_row = row![title_widget, space().width(Fill)]
                .align_y(Center)
                .spacing(6);
            if wide && !sidebar {
                top_row = top_row.push(quiet("Show sessions", msg(A::ToggleSessions)));
            }
            column![top_row.push(top), tabs].spacing(6).into()
        };
        let body = match state.page {
            Page::Provider => {
                s.provider_view(state.response_options_open, &state.custom_endpoints)
            }
            Page::Settings => s.settings_view(state, &self.project, compact),
            Page::Chat => s.conversation(state, compact, &theme),
            Page::Context => s.context_view(state),
            Page::History if sidebar => {
                scrollable(container(state.session_actions(&theme)).center_x(Fill))
                    .height(Fill)
                    .into()
            }
            Page::History => state.history(false, &theme),
            Page::Library => s.library_view(&state.memory_console),
            Page::Notes => state.notes.view(),
            Page::Permissions => s.permissions_view(),
            Page::Orchestrator => s.orchestrator_view(state),
            Page::Examples => s.examples_view(state, &self.project),
            page => s.details(state, &self.project, page),
        };
        let reading_page = match state.page {
            Page::Provider
            | Page::Orchestrator
            | Page::Library
            | Page::Notes
            | Page::Examples
            | Page::Usage
            | Page::Help
            | Page::Permissions
            | Page::History => true,
            Page::Goals => s.plain() || state.show_writing_goal,
            _ => false,
        };
        let body = if reading_page {
            container(container(body).width(Fill).max_width(READING_WIDTH))
                .center_x(Fill)
                .height(Fill)
                .into()
        } else {
            body
        };
        let mut content = column![header, hline(), body]
            .spacing(if compact { 7 } else { 12 })
            .padding(if compact { 10 } else { 16 })
            .width(Fill)
            .height(Fill);
        if let Some(error) = state.journal.db_error {
            content = content.push(label(error).width(Fill));
        }
        if let Some(error) = state.storage.error {
            content = content.push(
                row![
                    label(error).width(Fill),
                    btn(
                        "Retry saving skills",
                        msg(A::Library(library::Action::RetrySave))
                    )
                ]
                .spacing(6),
            );
        } else if let Some(error) = state.workflow.error {
            let retry_label = if state.workflow.load_blocked {
                "Retry loading workflow"
            } else {
                "Retry saving workflow"
            };
            content = content.push(
                row![
                    label(error).width(Fill),
                    btn(retry_label, msg(A::RetryWorkflowSave)),
                ]
                .spacing(6),
            );
        } else if state.page != Page::History
            && let Some(error) = state.journal.error
        {
            let mut warning = row![label(error).width(Fill)].align_y(Center);
            if state.journal.path.is_some() {
                warning = warning.push(btn("Retry save", book(J::Retry)));
            }
            content = content.push(warning);
        }
        let inline_stop = busy && state.page == Page::Chat && s.outgoing.is_some();
        if !inline_stop && (busy || !s.status.is_empty()) {
            let mut status = row![label(&s.status).width(Fill)].align_y(Center);
            if busy {
                status = status.push(btn("Stop", msg(A::Stop)));
            }
            content = content.push(status);
        }
        let workspace: View<'_> = if sidebar {
            let max_side = (width * 0.45).max(260.);
            let side = state.sidebar_width.unwrap_or(252.).clamp(180., max_side);
            row![
                paper(state.history(true, &theme), BG)
                    .width(side)
                    .height(Fill)
                    .padding(14),
                crate::traffic::split::resize_handle(side, false, false, |v| {
                    msg(A::ResizeSidebar(v))
                }),
                paper(content, WHITE)
            ]
            .into()
        } else {
            paper(content, WHITE).into()
        };
        container(workspace)
            .style(|theme: &Theme| container::Style::default().color(theme.palette().text))
            .into()
    }
}

impl State {
    fn history(&self, sidebar: bool, theme: &Theme) -> View<'_> {
        let j = &self.journal;
        let current = &self.sessions[self.index];
        let mut heading = row![
            title(if sidebar { "Sessions" } else { "Chat history" }).size(15.5),
            space().width(Fill),
            session_pill_btn("+ Text chat", book(J::NewText)),
        ]
        .spacing(6)
        .align_y(Center);
        if sidebar {
            heading = heading.push(session_pill_btn("Hide", msg(A::ToggleSessions)));
        }
        let search_input = field("Search chats", &j.search, |v| book(J::Filter(v)))
            .width(Fill)
            .padding([7, 10])
            .style(|theme: &Theme, _| {
                let ink = theme.palette().text;
                text_input::Style {
                    background: CLEAR.into(),
                    border: Border::default(),
                    icon: surface(theme, MUTED),
                    placeholder: surface(theme, MUTED),
                    value: ink,
                    selection: surface(theme, ACCENT).scale_alpha(0.25),
                }
            });
        let mut search_inner = row![search_input].spacing(4).align_y(Center);
        if !j.search.is_empty() {
            search_inner = search_inner.push(session_pill_btn("Clear", book(J::Filter(String::new()))));
        }
        let search = container(search_inner)
            .padding([1, 4])
            .width(Fill)
            .style(|theme: &Theme| container::Style {
                background: Some(surface(theme, WHITE).into()),
                border: Border::default()
                    .rounded(9)
                    .width(1)
                    .color(surface(theme, LINE)),
                shadow: session_shadow(theme, false, false),
                ..Default::default()
            });
        let filter_row = container(
            row![
                session_filter_tab(
                    "All",
                    sessions_db::SessionFilter::All,
                    self.session_filter == sessions_db::SessionFilter::All,
                ),
                session_filter_tab(
                    "Agent",
                    sessions_db::SessionFilter::Agent,
                    self.session_filter == sessions_db::SessionFilter::Agent,
                ),
                session_filter_tab(
                    "Text",
                    sessions_db::SessionFilter::Text,
                    self.session_filter == sessions_db::SessionFilter::Text,
                ),
                session_filter_tab(
                    "Archived",
                    sessions_db::SessionFilter::Archived,
                    self.session_filter == sessions_db::SessionFilter::Archived,
                ),
            ]
            .spacing(3),
        )
        .padding(3)
        .width(Fill)
        .style(|theme: &Theme| container::Style {
            background: Some(surface(theme, HEAD).into()),
            border: Border::default()
                .rounded(9)
                .width(1)
                .color(surface(theme, LINE)),
            ..Default::default()
        });
        let filters = column![heading, search, filter_row].spacing(10);
        let mut sessions = column![].spacing(6).width(Fill).padding([2, 2]);
        let mut has_sessions = false;
        let filter = j.search.trim().to_lowercase();
        let ascii_filter = filter.is_ascii();
        let matches_filter = |text: &str| -> bool {
            if filter.is_empty() {
                return true;
            }
            if ascii_filter {
                let needle = filter.as_bytes();
                let hay = text.as_bytes();
                hay.len() >= needle.len()
                    && hay
                        .windows(needle.len())
                        .any(|w| w.eq_ignore_ascii_case(needle))
            } else {
                text.to_lowercase().contains(&filter)
            }
        };
        // The database returns newest first. Render oldest first and anchor to
        // the bottom so prepending an older page preserves the reading position.
        let now = chrono::Local::now().timestamp();
        for saved in self.saved_sessions.iter().rev() {
            has_sessions = true;
            let selected = current.db_id == Some(saved.id);
            let kind = if saved.tools_enabled { "Agent" } else { "Text" };
            let subtitle = saved
                .target_host
                .as_deref()
                .filter(|host| !host.trim().is_empty())
                .unwrap_or(&saved.provider);
            let age = sessions_db::format_relative_time(saved.updated_at, now);
            let title = container(if selected {
                bold(saved.title.as_str()).tone(ACCENT)
            } else {
                label(saved.title.as_str())
            })
            .clip(true)
            .width(Fill);
            let entry = session_entry_btn(
                column![
                    title,
                    row![
                        label(format!("{kind} · {subtitle}"))
                            .size(12)
                            .tone(MUTED)
                            .width(Fill),
                        label(age).size(11.5).tone(MUTED),
                    ]
                    .spacing(4)
                    .align_y(Center)
                ]
                .spacing(3)
                .into(),
                msg(A::OpenSavedSession(saved.id)),
                selected,
            );
            if selected {
                if let Some(text) = &j.renaming {
                    sessions = sessions.push(session_rename_box(text));
                } else {
                    sessions = sessions.push(session_box_with_actions(
                        entry.into(),
                        current.record.archived,
                        self.session_menu_open,
                    ));
                }
            } else {
                let mut item = row![entry].spacing(5).align_y(Center);
                if !self.sessions.iter().any(|s| s.db_id == Some(saved.id)) {
                    item = item.push(session_icon_btn(
                        "×",
                        "Delete",
                        msg(A::DeleteSavedSession(saved.id)),
                        true,
                    ));
                }
                sessions = sessions.push(item);
            }
        }
        // Only drafts and local-only chats need a separate in-memory row.
        for (i, s) in self.sessions.iter().enumerate() {
            if s.db_id.is_some() || s.record.archived != j.archived {
                continue;
            }
            if self.session_filter == sessions_db::SessionFilter::Agent && !s.tools_enabled
                || self.session_filter == sessions_db::SessionFilter::Text && s.tools_enabled
            {
                continue;
            }
            let name = s.display_name(theme);
            if !matches_filter(&name)
                && !s
                    .turns
                    .iter()
                    .any(|t| matches_filter(&t.input) || matches_filter(&t.output))
            {
                continue;
            }
            has_sessions = true;
            let kind = if s.tools_enabled { "Agent" } else { "Text" };
            let selected = i == self.index;
            let entry = session_entry_btn(
                column![
                    container(if selected {
                        bold(name).tone(ACCENT)
                    } else {
                        label(name)
                    })
                    .clip(true)
                    .width(Fill),
                    label(format!("{kind} · {}", s.profile.provider))
                        .size(12)
                        .tone(MUTED),
                ]
                .spacing(3)
                .into(),
                msg(A::Open(i)),
                selected,
            );
            if selected {
                if let Some(text) = &j.renaming {
                    sessions = sessions.push(session_rename_box(text));
                } else {
                    sessions = sessions.push(session_box_with_actions(
                        entry.into(),
                        s.record.archived,
                        self.session_menu_open,
                    ));
                }
            } else {
                sessions = sessions.push(entry);
            }
        }
        if !has_sessions {
            let hint = if !filter.is_empty() {
                "No matching chats"
            } else if j.archived {
                "No archived chats"
            } else {
                "No active chats"
            };
            sessions = sessions.push(label(hint).tone(MUTED));
        }
        let mut history = scrollable(sessions)
            .id(HISTORY_ID)
            .anchor_bottom()
            .spacing(2)
            .height(Fill);
        if j.has_more
            && j.loading_older.is_none()
            && let Some(oldest) = self.saved_sessions.last()
        {
            let id = oldest.id;
            history = history.on_scroll(move |viewport| {
                if viewport.absolute_offset().y > 0. && viewport.absolute_offset_reversed().y < 240.
                {
                    msg(A::HistoryNearTop(id))
                } else {
                    M::Ignore
                }
            });
        }
        if !sidebar {
            return column![
                filters,
                history.height(iced::Length::FillPortion(3)),
                hline(),
                scrollable(self.session_actions(theme)).height(iced::Length::FillPortion(2)),
            ]
            .spacing(12)
            .height(Fill)
            .into();
        }
        let (storage, persisted) = if current.tools_enabled {
            if current.save_sqlite {
                ("Local saving enabled (redacted SQLite)", true)
            } else {
                ("Conversation in memory only", false)
            }
        } else if current.record.keep && !current.private_history {
            ("Local saving enabled (plain text)", true)
        } else {
            ("Conversation in memory only", false)
        };
        let status_dot = container(space().width(7).height(7)).style(move |theme: &Theme| {
            let dot_color = if persisted {
                Color::from_rgb8(0x3D, 0x99, 0x70)
            } else {
                surface(theme, MUTED).scale_alpha(0.55)
            };
            container::Style {
                background: Some(dot_color.into()),
                border: Border::default().rounded(4),
                ..Default::default()
            }
        });
        let body = column![
            row![status_dot, label(storage).size(11.5).tone(MUTED)]
                .spacing(6)
                .align_y(Center),
            if self.page == Page::History {
                session_footer_btn("Back to chat", msg(A::Page(Page::Chat)))
            } else {
                session_footer_btn("Manage chat", msg(A::Page(Page::History)))
            }
        ]
        .spacing(10);
        column![filters, history, hline(), body]
            .spacing(12)
            .height(Fill)
            .into()
    }

    fn session_actions(&self, theme: &Theme) -> View<'_> {
        let j = &self.journal;
        let current = &self.sessions[self.index];
        // Keep the controls above the variable-height title in short docks.
        let controls = if let Some(text) = &j.renaming {
            row![
                field("Chat name", text, |v| book(J::Title(v)))
                    .width(Fill)
                    .on_submit(book(J::CommitTitle)),
                session_pill_btn("Save name", book(J::CommitTitle)),
            ]
        } else {
            let archive = if current.record.archived {
                "Restore"
            } else {
                "Archive"
            };
            row![
                bold("Current session").size(12).tone(MUTED).width(Fill),
                session_pill_btn("Rename", book(J::Rename)),
                session_pill_btn(archive, book(J::Archive)),
            ]
        };
        let mut actions = column![
            controls.spacing(4).align_y(Center),
            title(current.display_name(theme)).size(19)
        ]
        .spacing(10)
        .max_width(520);
        if current.plain() || current.record.keep {
            actions = actions
                .push(
                    checkbox(current.record.keep)
                        .label("Save locally")
                        .on_toggle(|on| book(J::Keep(on))),
                )
                .push(
                    label(if current.record.keep && !current.private_history {
                        "Plain text on this device. Only save non-sensitive chats."
                    } else {
                        "Conversation in memory only (not written to chats.json or sessions.db)."
                    })
                    .size(12),
                );
        } else if current.tools_enabled {
            actions = actions
                .push(
                    checkbox(current.save_sqlite)
                        .label("Save redacted history (SQLite)")
                        .on_toggle(|on| msg(A::ToggleSaveSqlite(on))),
                )
                .push(
                    label(if current.save_sqlite {
                        "Redacted history saved to sessions.db (not written to chats.json)"
                    } else {
                        "Conversation in memory only (not written to chats.json or sessions.db)"
                    })
                    .size(12),
                );
        } else {
            actions = actions.push(
                label("Conversation in memory only (not written to chats.json or sessions.db)")
                    .size(12),
            );
        }
        if !(current.plain() || current.record.keep) {
            if self.workflow.load_blocked {
                actions = actions.push(
                    label("Workflow progress: unreadable file on disk (not overwritten)").size(12),
                );
            } else if self.workflow.error.is_some() {
                let status = if self.workflow.has_file {
                    "Workflow progress: save failed (latest changes unsaved)"
                } else {
                    "Workflow progress: save failed (not saved to disk)"
                };
                actions = actions.push(label(status).size(12));
            } else if self.workflow.has_file {
                actions = actions.push(
                    label("Workflow progress stays with this project. Skills are global.").size(12),
                );
            } else {
                actions = actions.push(
                    label("Workflow progress: none saved (skills/memory live in .kibo)").size(12),
                );
            }
        }
        if let Some(error) = j.error {
            actions = actions.push(label(error));
            if j.path.is_some() {
                actions = actions.push(btn("Retry save", book(J::Retry)))
            }
        }
        if let Some(error) = self.workflow.error {
            let retry_label = if self.workflow.load_blocked {
                "Retry load"
            } else {
                "Retry save"
            };
            actions = actions.push(
                row![
                    label(error).width(Fill),
                    btn(retry_label, msg(A::RetryWorkflowSave)),
                ]
                .spacing(6),
            );
        }
        if self.workflow.has_file
            || (current.workflow_active
                && (!current.record.plan.goals.is_empty()
                    || current.evidence_ledger.total_proofs() > 0))
        {
            actions = actions.push(btn("Clear saved progress", msg(A::ClearWorkflow)));
        }
        actions = actions
            .push(btn("Export chat (.md)", msg(A::Export)))
            .push(hline())
            .push(btn("Delete current chat", msg(A::Delete)))
            .push(
                label("Deletes only this chat. Skills and workflow progress are kept.")
                    .size(12)
                    .tone(MUTED),
            );
        container(panel(actions).padding(16)).max_width(552).into()
    }
}
impl Session {
    fn display_name(&self, theme: &Theme) -> String {
        if self.record.title.is_empty()
            && self.first_rendered == 0
            && let Some(markdown::Item::Paragraph(text) | markdown::Item::Heading(_, text)) =
                self.rendered.first().and_then(|turn| turn.input.first())
        {
            let spans = text.spans(chat_markdown(theme).style);
            let mut chars = spans.iter().flat_map(|span| span.text.chars());
            let mut name: String = chars.by_ref().take(26).collect();
            if chars.next().is_some() {
                name.push('…');
            }
            return name;
        }
        let mut title = self.name();
        if self.record.title.is_empty()
            && let Some(line) = self
                .turns
                .first()
                .and_then(|turn| turn.input.lines().next())
            && line.len() > title.len()
        {
            title.push('…');
        }
        title
    }

    fn model_picker(&self) -> View<'_> {
        let selected = self
            .models
            .options()
            .iter()
            .find(|m| m.id == self.profile.model);
        let hint = if self.profile.provider.cli().is_some() {
            "CLI default"
        } else if !self.profile.model.trim().is_empty() && selected.is_none() {
            self.profile.model.as_str()
        } else if self.models.options().is_empty() {
            "Load models to select"
        } else {
            "Search models"
        };
        let picker = iced::widget::combo_box(&self.models, hint, selected, |model| {
            msg(A::PickModel(model))
        })
        .size(13)
        .padding([6, 9])
        .input_style(|theme: &Theme, status| {
            let mut style = text_input::default(theme, status);
            style.background = surface(theme, WHITE).into();
            style.placeholder = muted_color(theme);
            style.border.radius = 5.into();
            style
        })
        .width(Fill);
        let mut form = column![
            row![
                label("Model"),
                picker,
                quiet("Refresh", msg(A::RefreshModels))
            ]
            .spacing(6)
            .align_y(Center)
        ]
        .spacing(4);
        if let Some(model) = selected {
            let mut parts = Vec::new();
            if let Some(n) = model.context_tokens {
                parts.push(format!("Context {n} tokens"));
            }
            if let Some(n) = model.max_output_tokens {
                parts.push(format!("Output {n} tokens"));
            }
            if !parts.is_empty() {
                form = form.push(label(parts.join(" / ")).size(12).tone(MUTED));
            }
        }
        let effort = self.profile.reasoning_effort.unwrap_or_default();
        let options = if self.profile.provider.cli().is_some() {
            kibo::agents::orchestrator::ReasoningEffort::ALL.to_vec()
        } else {
            kibo::agents::orchestrator::model_reasoning_capability(
                self.profile.provider,
                self.profile.format,
                &self.profile.model,
                &Default::default(),
            )
            .dropdown_options()
        };
        if options.len() > 1 {
            form = form.push(
                row![
                    label("Reasoning"),
                    pick_list(options, Some(effort), |value| msg(A::PickReasoning(value)))
                        .text_size(12),
                ]
                .spacing(6)
                .align_y(Center),
            );
        }
        form.into()
    }

    /// Slim provider/model/reasoning bar anchored directly above the composer.
    fn composer_model_bar<'a>(
        &'a self,
        compact: bool,
        custom_endpoints: &'a [super::provider_store::SavedCustomEndpoint],
    ) -> View<'a> {
        let p = &self.profile;
        let provider: View<'_> = pick_list(Provider::ALL, Some(p.provider), |p| msg(A::Choose(p)))
            .text_size(12)
            .padding([4, 8])
            .style(|theme: &Theme, status| {
                let mut style = pick_list::default(theme, status);
                style.background = surface(theme, BG).into();
                style.border.radius = 5.into();
                style
            })
            .width(if compact { Fill } else { 130.into() })
            .into();
        let saved_custom: Option<View<'_>> = (p.provider == Provider::Custom
            && !custom_endpoints.is_empty())
        .then(|| {
            let selected = custom_endpoints.iter().find(|ep| ep.url == p.url).cloned();
            pick_list(custom_endpoints, selected, |ep| msg(A::PickCustomEndpoint(ep)))
                .placeholder("Saved endpoint")
                .text_size(12)
                .padding([4, 8])
                .style(|theme: &Theme, status| {
                    let mut style = pick_list::default(theme, status);
                    style.background = surface(theme, BG).into();
                    style.border.radius = 5.into();
                    style
                })
                .width(if compact { Fill } else { 150.into() })
                .into()
        });
        let selected = self
            .models
            .options()
            .iter()
            .find(|m| m.id == self.profile.model);
        let hint = if self.profile.provider.cli().is_some() {
            "CLI default"
        } else if !self.profile.model.trim().is_empty() && selected.is_none() {
            self.profile.model.as_str()
        } else if self.models.options().is_empty() {
            "Model"
        } else {
            "Model"
        };
        let model_box = iced::widget::combo_box(&self.models, hint, selected, |model| {
            msg(A::PickModel(model))
        })
        .size(12)
        .padding([4, 8])
        .input_style(|theme: &Theme, status| {
            let mut style = text_input::default(theme, status);
            style.background = surface(theme, WHITE).into();
            style.placeholder = muted_color(theme);
            style.border.radius = 5.into();
            style
        })
        .width(Fill);
        let refresh = quiet("Refresh", msg(A::RefreshModels));
        let effort = self.profile.reasoning_effort.unwrap_or_default();
        let options = if self.profile.provider.cli().is_some() {
            kibo::agents::orchestrator::ReasoningEffort::ALL.to_vec()
        } else {
            kibo::agents::orchestrator::model_reasoning_capability(
                self.profile.provider,
                self.profile.format,
                &self.profile.model,
                &Default::default(),
            )
            .dropdown_options()
        };
        let reasoning: Option<View<'_>> = (options.len() > 1).then(|| {
            pick_list(options, Some(effort), |value| msg(A::PickReasoning(value)))
                .text_size(12)
                .padding([4, 8])
                .into()
        });
        if compact {
            let mut first = row![provider].spacing(6).align_y(Center).width(Fill);
            if let Some(ep) = saved_custom {
                first = first.push(ep);
            }
            let mut second = row![label("Model").size(12).tone(MUTED), model_box, refresh]
                .spacing(6)
                .align_y(Center);
            if let Some(r) = reasoning {
                second = second.push(r);
            }
            column![first, second].spacing(4).width(Fill).into()
        } else {
            let mut bar = row![provider].spacing(6).align_y(Center).width(Fill);
            if let Some(ep) = saved_custom {
                bar = bar.push(ep);
            }
            bar = bar
                .push(label("Model").size(12).tone(MUTED))
                .push(model_box)
                .push(refresh);
            if let Some(r) = reasoning {
                bar = bar.push(r);
            }
            bar.into()
        }
    }

    fn provider_view<'a>(
        &'a self,
        response_options_open: bool,
        custom_endpoints: &'a [super::provider_store::SavedCustomEndpoint],
    ) -> View<'a> {
        let p = &self.profile;
        let mut form = column![bold("Provider")]
            .spacing(8)
            .max_width(READING_WIDTH);
        form = form.push(
            pick_list(Provider::ALL, Some(p.provider), |v| msg(A::Choose(v))).width(Fill),
        );
        if !self.turns.is_empty() {
            form = form.push(
                label("Switching here continues this chat: the next send summarizes the earlier conversation into the new provider.")
                    .size(12)
                    .tone(MUTED),
            );
        }
        if let Some(cli) = p.provider.cli() {
            let codex = p.provider == Provider::Codex;
            form = form
                .push(bold(format!("Official {cli} executable")))
                .push(input("Absolute path", &self.path, Field::Path));
            if self.login.is_some() {
                form = form.push(btn("Disconnect", msg(A::Disconnect)));
            } else if let Some(prompt) = &self.prompt {
                if let Some(code) = prompt.code() {
                    form = form
                        .push(bold("Enter this code at auth.openai.com/codex/device"))
                        .push(title(code).size(22))
                        .push(label(
                            "Only enter a code you requested here. Never share it in chat.",
                        ));
                } else {
                    form = form.push(bold("Complete sign-in in your browser."));
                }
                form = form.push(btn("Open again", msg(A::ReopenSignIn)));
            } else if self.pending.is_none() {
                if !codex {
                    form = form.push(label("Sign in to Claude Code using claude auth login."));
                }
                form=form.push(label("Allow the selected CLI to use its account for this chat. Send shares your conversation and attachments with the provider and uses your plan."))
                    .push(primary("Allow for this chat",msg(A::Connect)));
                if codex {
                    form=form.push(hline()).push(bold("Need to sign in to ChatGPT?"))
                        .push(label("Both options open OpenAI and authorize this chat. Signing in can change the account shared by Codex and your IDE."))
                        .push(row![btn("Device code",msg(A::SignIn(SignIn::Device))),btn("Browser login",msg(A::SignIn(SignIn::Browser)))].spacing(6))
                        .push(label("Device code login must be enabled in ChatGPT security or workspace settings."));
                }
            }
        } else {
            if p.provider == Provider::Custom {
                let selected_ep = custom_endpoints.iter().find(|ep| ep.url == p.url).cloned();
                let mut saved_row = row![
                    pick_list(custom_endpoints, selected_ep.clone(), |ep| {
                        msg(A::PickCustomEndpoint(ep))
                    })
                    .placeholder(if custom_endpoints.is_empty() {
                        "No saved endpoints yet"
                    } else {
                        "Switch saved endpoint"
                    })
                    .width(Fill),
                    btn("+ New", msg(A::NewCustomEndpoint)),
                ]
                .spacing(6)
                .align_y(Center);
                if let Some(ep) = selected_ep {
                    saved_row = saved_row.push(btn("Remove", msg(A::DeleteCustomEndpoint(ep.url))));
                }
                form = form
                    .push(bold("Saved custom endpoints"))
                    .push(saved_row)
                    .push(bold("Name (optional)"))
                    .push(
                        text_input("Example", &self.custom_label)
                            .on_input(|s| msg(A::SetCustomLabel(s)))
                            .padding([7, 9])
                            .size(14),
                    );
            }
            form = form
                .push(bold("Protocol"))
                .push(
                    pick_list(
                        [Format::Chat, Format::Messages, Format::Responses],
                        Some(p.format),
                        |v| msg(A::Format(v)),
                    )
                    .width(Fill),
                )
                .push(bold("Endpoint"))
                .push(input(
                    "Full URL including the API route",
                    &p.url,
                    Field::Url,
                ));
            let key_status = if p.key.is_empty() {
                "Missing key — enter API key or set provider env var"
            } else {
                "Key saved (encrypted vault / env)"
            };
            form = form
                .push(bold("API key"))
                .push(
                    input("API key (stored encrypted in Kibo vault)", &p.key, Field::Key)
                        .secure(true)
                        .on_submit(msg(A::RefreshModels)),
                )
                .push(label(key_status).size(12).tone(MUTED));
        }
        form = form.push(self.model_picker());
        let input_limit = column![
            label("Max input bytes"),
            input("524288", &p.context, Field::Context)
        ]
        .spacing(4);
        if p.provider.cli().is_some() {
            form = form.push(input_limit);
        } else {
            let caption = if response_options_open {
                "Hide response options"
            } else {
                "Response options"
            };
            form = form.push(btn(caption, msg(A::ToggleResponseOptions)));
            if response_options_open {
                form = form.push(panel(
                    column![
                        row![
                            input_limit.width(Fill),
                            column![
                                label("Max output tokens"),
                                input("2048", &p.output, Field::Output)
                            ]
                            .spacing(4)
                            .width(Fill)
                        ]
                        .spacing(8),
                        label("Temperature"),
                        input("Default", &p.temperature, Field::Temperature),
                        checkbox(p.stream)
                            .label("Stream response")
                            .on_toggle(|v| msg(A::Stream(v))),
                    ]
                    .spacing(8),
                ));
            }
        }
        form = form.push(hline()).push(
            checkbox(self.tools_enabled)
                .label("Enable Kibo API tools")
                .on_toggle(|v| msg(A::ToggleTools(v))),
        );
        if self.tools_enabled {
            let mode = self.autonomy_policy;
            let mode_hint = match mode {
                AutonomyPolicy::Manual => {
                    "Read-only tools run automatically; active actions ask for confirmation."
                }
                AutonomyPolicy::InScopeAuto => {
                    "Tools run automatically inside Target Scope. Out-of-scope & destructive routes stay blocked."
                }
                AutonomyPolicy::AutoTest => {
                    "YOLO Mode: full autonomous pentest inside Target Scope with automatic budgets & safety guard."
                }
            };
            let mode_btn = |label_text: &'static str, target: AutonomyPolicy| {
                if mode == target {
                    primary(label_text, msg(A::SetAutonomyPolicy(target)))
                } else {
                    btn(label_text, msg(A::SetAutonomyPolicy(target)))
                }
            };
            form = form
                .push(
                    row![
                        label("Mode"),
                        mode_btn("Ask first", AutonomyPolicy::Manual),
                        mode_btn("Auto in scope", AutonomyPolicy::InScopeAuto),
                        mode_btn("YOLO Mode", AutonomyPolicy::AutoTest),
                        quiet("Open Agent Settings", msg(A::Page(Page::Settings))),
                    ]
                    .spacing(6)
                    .align_y(Center),
                )
                .push(label(mode_hint).size(12).tone(MUTED));
        }
        form = form.push(primary("Back to chat", msg(A::Page(Page::Chat))));
        scrollable(form).height(Fill).into()
    }

    fn permissions_view(&self) -> View<'_> {
        let mut guide = column![
            row![btn("Chat commands", msg(A::Page(Page::Help))), btn("Settings", msg(A::Page(Page::Settings)))].spacing(6),
            panel(column![
                bold(if self.tools_enabled { "Tools enabled for this chat" } else { "Tools disabled for this chat" }),
                label("These counts describe the catalog. Opening this guide does not grant permissions or run a tool.").size(13).tone(MUTED),
                hline(),
                tool_summary(),
            ].spacing(8)),
            title("What the labels mean"),
        ].spacing(10);
        for (risk, meaning) in [
            (
                RiskTier::ReadOnly,
                "Can inspect data. The result may still contain private information.",
            ),
            (
                RiskTier::MutateWorkspace,
                "Can change workspace items or saved notes.",
            ),
            (RiskTier::NetworkActive, "Can send data over the network."),
            (
                RiskTier::DestructiveOrDisk,
                "Can affect files or make changes that are hard to undo.",
            ),
        ] {
            guide = guide.push(
                row![
                    bold(risk_tag(risk)).size(13).width(62),
                    label(meaning).width(Fill),
                ]
                .spacing(8),
            );
        }
        guide = guide.push(hline()).push(title("Registered tools"));
        for spec in all_tool_specs() {
            let meaning = tool_permission_note(spec.name).unwrap_or(spec.description);
            guide = guide.push(
                column![
                    row![
                        mono(spec.name).width(Fill),
                        label(risk_tag(spec.risk)).size(12).tone(MUTED)
                    ]
                    .align_y(Center),
                    label(meaning).size(13),
                ]
                .spacing(3),
            );
        }
        guide = guide.push(hline())
            .push(title("Before you share"))
            .push(label("Review attachments and remove secrets before sending. Your provider can receive the conversation and attached data."))
            .push(label("Local chat history is plain text. Check transcripts before exporting or sharing them."))
            .push(label("If you are unsure what a requested action will change, decline it and review the permissions in Settings."));
        detail_page("Tool permissions", guide)
    }

    fn settings_view<'a>(
        &'a self,
        state: &'a State,
        project: &'a kibo::Project,
        compact: bool,
    ) -> View<'a> {
        let mode_box = |target: AutonomyPolicy,
                        badge: &'static str,
                        heading: &'static str,
                        summary: &'static str|
         -> View<'a> {
            let selected = self.autonomy_policy == target;
            let status_text = if selected {
                format!("{badge}  ·  ACTIVE")
            } else {
                badge.to_owned()
            };
            let inner = column![
                if selected {
                    bold(status_text).size(10).tone(ACCENT)
                } else {
                    bold(status_text).size(10).tone(MUTED)
                },
                if selected {
                    bold(heading).size(14).tone(ACCENT)
                } else {
                    bold(heading).size(14)
                },
                label(summary).size(11).tone(MUTED),
            ]
            .spacing(4)
            .width(Fill);

            iced::widget::button(container(inner).padding(10).width(Fill))
                .on_press(msg(A::SetAutonomyPolicy(target)))
                .padding(0)
                .width(Fill)
                .style(move |theme: &Theme, status| {
                    let hovered = matches!(status, iced::widget::button::Status::Hovered);
                    let border_color = if selected || hovered {
                        surface(theme, ACCENT)
                    } else {
                        surface(theme, LINE)
                    };
                    let bg = if selected {
                        surface(theme, SELECTED)
                    } else {
                        surface(theme, WHITE)
                    };
                    iced::widget::button::Style {
                        background: Some(bg.into()),
                        text_color: theme.palette().text,
                        border: Border::default()
                            .color(border_color)
                            .width(if selected { 1.5 } else { 1.0 })
                            .rounded(6),
                        ..Default::default()
                    }
                })
                .into()
        };

        let box_safe = mode_box(
            AutonomyPolicy::Manual,
            "SAFE DEFAULT",
            "Ask First",
            "Read-only runs auto; active requests ask approval first.",
        );
        let box_auto = mode_box(
            AutonomyPolicy::InScopeAuto,
            "RECOMMENDED",
            "Auto in Scope",
            "Runs tools automatically inside Target Scope with safety guards.",
        );
        let box_yolo = mode_box(
            AutonomyPolicy::AutoTest,
            "FULL AUTO",
            "YOLO Mode",
            "Autonomous execution inside scope with automatic budgets.",
        );

        let mode_boxes: View<'a> = if compact {
            column![box_safe, box_auto, box_yolo]
                .spacing(6)
                .width(Fill)
                .into()
        } else {
            row![box_safe, box_auto, box_yolo]
                .spacing(8)
                .width(Fill)
                .into()
        };

        let tools_panel = panel(
            column![
                row![
                    bold("How Agentic Pentest Workflows Work")
                        .size(13)
                        .width(Fill),
                    permissions_link(),
                ]
                .align_y(Center),
                row![
                    container(
                        checkbox(self.tools_enabled)
                            .label("Enable Kibo API tools")
                            .text_size(12)
                            .on_toggle(|v| msg(A::ToggleTools(v)))
                    )
                    .width(Fill),
                    container(
                        checkbox(self.strict_verify)
                            .label("Verify tool evidence before finishing")
                            .text_size(12)
                            .on_toggle(|v| msg(A::ToggleStrictVerify(v)))
                    )
                    .width(Fill),
                ]
                .spacing(12)
                .align_y(Center),
                tool_summary(),
            ]
            .spacing(6),
        )
        .width(Fill);

        let include_rules: Vec<&str> = project
            .scope
            .rules()
            .iter()
            .filter(|r| r.enabled && !r.exclude)
            .map(|r| r.prefix())
            .collect();
        let scope_summary = match include_rules.len() {
            0 => "No Target Scope configured".to_owned(),
            1 => format!("Active: {}", include_rules[0]),
            n => format!("Active: {} (+{} more)", include_rules[0], n - 1),
        };
        let add_scope_msg = msg(A::AddWorkflowScopeTarget);
        let scope_box = panel(
            column![
                row![
                    bold("Target Scope").size(13).width(Fill),
                    label(scope_summary).size(11).tone(MUTED),
                ]
                .align_y(Center),
                row![
                    field(
                        "https://target.local or http://127.0.0.1:8080",
                        &state.workflow_target,
                        |u| msg(A::WorkflowTarget(u)),
                    )
                    .on_submit(add_scope_msg.clone()),
                    primary("Add to Scope", add_scope_msg),
                ]
                .spacing(6)
                .align_y(Center),
            ]
            .spacing(6),
        )
        .width(Fill);

        let page = column![
            bold("Execution mode").size(13),
            mode_boxes,
            tools_panel,
            scope_box,
        ]
        .spacing(10)
        .max_width(780)
        .width(Fill);

        container(container(detail_page("Agent & Workflow Settings", page)).max_width(780))
            .center_x(Fill)
            .height(Fill)
            .into()
    }

    fn transcript(&self, theme: &Theme) -> View<'_> {
        if self.turns.is_empty()
            && self.pending.is_none()
            && self.partial.raw.is_empty()
            && self.thinking_live.is_empty()
            && self.trace.is_empty()
            && self.pending_tools.is_none()
            && self.suggestion.is_none()
        {
            return empty_chat(self.plain());
        }
        let markdown = chat_markdown(theme);
        let blocks = selection::Blocks::default();
        let mut feed = column![].spacing(18).width(Fill).padding([8, 6]);
        for (index, turn) in self.turns.iter().enumerate().skip(self.first_rendered) {
            let edit = (self.plain() && self.pending.is_none()).then_some(index);
            let rendered = self.rendered.get(index - self.first_rendered);
            feed = feed.push(user_message(
                &blocks,
                &turn.input,
                &turn.time,
                edit,
                rendered.map_or(&[], |r| &r.input),
                markdown,
            ));
            let mut reply = column![
                row![
                    bold("Assistant").tone(ACCENT),
                    space().width(Fill),
                    quiet("Copy", M::Copy(turn.output.clone()))
                ]
                .align_y(Center)
                .spacing(6)
            ]
            .spacing(8)
            .width(Fill);
            if !turn.thinking.is_empty() {
                reply = reply.push(thinking_block(
                    &blocks,
                    index,
                    &turn.thinking,
                    turn.thinking_open,
                    false,
                ));
            }
            if !turn.tools.is_empty() {
                reply = reply.push(tools_block(
                    &blocks,
                    index,
                    &turn.tools,
                    &[],
                    turn.tools_open,
                ));
            }
            reply = reply.push(message_body(
                &blocks,
                &turn.output,
                rendered.map_or(&[], |r| &r.output),
                markdown,
            ));
            if self.plain() && self.pending.is_none() && index + 1 == self.turns.len() {
                reply = reply.push(link("Regenerate in new chat", book(J::Regenerate(index))));
            }
            feed = feed.push(reply);
        }
        if let Some(sent) = &self.outgoing {
            feed = feed.push(user_message(
                &blocks,
                sent.draft.trim(),
                &sent.time,
                None,
                &sent.rendered,
                markdown,
            ));
        }
        let has_live_turn = !self.partial.raw.trim().is_empty()
            || !self.thinking_live.trim().is_empty()
            || !self.trace.is_empty()
            || (self.outgoing.is_some()
                && (self.pending.is_some() || self.pending_tools.is_some()));
        if has_live_turn {
            let mut live_reply = column![bold("Assistant").tone(ACCENT)]
                .spacing(6)
                .width(Fill);
            if !self.thinking_live.trim().is_empty() {
                live_reply = live_reply.push(thinking_block(
                    &blocks,
                    self.turns.len(),
                    &self.thinking_live,
                    self.live_thinking_open,
                    true,
                ));
            }
            if !self.trace.is_empty() {
                live_reply = live_reply.push(tools_block(
                    &blocks,
                    self.turns.len(),
                    &self.trace,
                    &[],
                    self.live_tools_open,
                ));
            }
            if !self.partial.raw.trim().is_empty() {
                live_reply = live_reply.push(message_body(
                    &blocks,
                    &self.partial.raw,
                    self.partial.content.items(),
                    markdown,
                ));
            } else if let Some(sent) = &self.outgoing
                && (self.pending.is_some() || self.pending_tools.is_some())
            {
                live_reply =
                    live_reply.push(canvas(TypingDots(sent.started)).width(32).height(20));
            }
            feed = feed.push(live_reply);
        }
        if let Some(batch) = &self.pending_tools
            && batch.in_flight.is_empty()
            && !batch.calls.is_empty()
        {
            let mut card = column![bold("Kibo tool approval required")].spacing(6);
            for call in &batch.calls {
                let risk = find_tool_spec(&call.name).map_or("Action", |sp| sp.risk.label());
                card = card.push(label(format!(
                    "• {} [{}]: {}",
                    call.name,
                    risk,
                    cap_tool_json(call.arguments.clone())
                )));
            }
            card = card.push(
                row![
                    primary(
                        "Approve & run",
                        msg(A::ApprovePendingTools {
                            always_allow: false
                        })
                    ),
                    btn(
                        "Always allow in chat",
                        msg(A::ApprovePendingTools { always_allow: true })
                    ),
                    btn("Deny", msg(A::DenyPendingTools)),
                ]
                .spacing(6),
            );
            feed = feed.push(paper(card, SELECTED).width(Fill).padding(9));
        }
        if let Some((proposal, _)) = &self.suggestion {
            let scope = match proposal.action {
                Intent::RepeaterOpen => Some(Scope::Repeater),
                Intent::IntruderOpen => Some(Scope::Intruder),
                Intent::ProjectOpen => Some(Scope::Project),
                Intent::HttpOpen => Some(Scope::Http),
                Intent::WebSocketOpen => Some(Scope::WebSocket),
                Intent::OrganizerOpen => Some(Scope::Organizer),
                _ => None,
            };
            feed = feed.push(btn(
                "Review suggested action",
                msg(scope.map_or(A::Page(Page::Context), A::Navigate)),
            ));
        }
        let mut transcript = scrollable(blocks.wrap(feed.into(), self))
            .id(TRANSCRIPT_ID)
            .spacing(2)
            .anchor_bottom()
            .height(Fill);
        if let Some(id) = self.db_id
            && self.first_rendered > 0
        {
            let first = self.first_rendered;
            transcript = transcript.on_scroll(move |viewport| {
                if viewport.absolute_offset().y > 0. && viewport.absolute_offset_reversed().y < 240.
                {
                    msg(A::EarlierMessages(id, first))
                } else {
                    M::Ignore
                }
            });
        }
        transcript.into()
    }

    fn conversation<'a>(&'a self, state: &'a State, compact: bool, theme: &Theme) -> View<'a> {
        let mode_badge = match self.autonomy_policy {
            AutonomyPolicy::Manual => "Mode: Ask First",
            AutonomyPolicy::InScopeAuto => "Mode: Auto in Scope",
            AutonomyPolicy::AutoTest => "Mode: YOLO",
        };
        let mode = quiet(mode_badge, msg(A::Page(Page::Settings)));
        let phase_picker: Option<View<'_>> = self.tools_enabled.then(|| {
            pick_list(
                kibo::agents::orchestrator::OrchestratorPhase::ALL,
                Some(self.phase_guard.phase),
                |ph| msg(A::SetPhase(ph)),
            )
            .text_size(12)
            .padding([5, 8])
            .width(142)
            .into()
        });
        let mut col = column![]
            .spacing(if compact { 6 } else { 10 })
            .width(Fill)
            .height(Fill);
        let mut top_row = row![mode].align_y(Center).spacing(6);
        if let Some(pp) = phase_picker {
            top_row = top_row.push(pp);
        }
        col = col.push(top_row);
        if let Some(pending) = &state.pending_blueprint {
            col = col.push(
                paper(
                    row![
                        label(format!(
                            "Blueprint '{}' ready: {}",
                            pending.name, pending.context
                        ))
                        .size(12)
                        .width(Fill),
                        primary("Run", msg(A::RunPendingBlueprint)),
                        quiet("Dismiss", msg(A::DismissPendingBlueprint)),
                    ]
                    .spacing(6)
                    .align_y(Center),
                    SELECTED,
                )
                .padding([5, 8])
                .width(Fill),
            );
        }
        let orch_cfg = state
            .orchestrator
            .for_provider_endpoint(self.profile.provider, &self.profile.url);
        // Keep the composer in the same widget slot as command suggestions open and close.
        let mut messages = column![self.transcript(theme)].height(Fill);
        if let Some(menu) = self.suggestions() {
            messages = messages.push(menu);
        }
        col = col.push(messages);
        if !self.queue.is_empty() {
            col = col.push(self.queue_strip());
        }
        if let Some(goal_bar) = self.goal_dropdown(&orch_cfg, state.goal_dropdown_open) {
            col = col.push(goal_bar);
        }
        col = col.push(self.composer_model_bar(compact, &state.custom_endpoints));
        col = col.push(self.composer(compact));
        container(col.max_width(READING_WIDTH))
            .center_x(Fill)
            .height(Fill)
            .into()
    }

    /// Drafts held while the agent is busy; the oldest sends on completion.
    fn queue_strip(&self) -> View<'_> {
        let mut col = column![
            bold("Queued messages"),
            label("Sent automatically when the agent finishes.")
                .size(12)
                .tone(MUTED),
        ]
        .spacing(4);
        for (i, queued) in self.queue.iter().enumerate() {
            let preview: String = queued
                .text
                .lines()
                .next()
                .unwrap_or_default()
                .chars()
                .take(64)
                .collect();
            col = col.push(
                row![
                    label(format!("{}. {preview} ({})", i + 1, queued.time))
                        .size(12)
                        .width(Fill),
                    quiet("Remove", msg(A::RemoveQueued(i))),
                ]
                .spacing(6)
                .align_y(Center),
            );
        }
        paper(col, BG).width(Fill).padding(8).into()
    }

    fn composer(&self, compact: bool) -> View<'_> {
        let idle = self.pending.is_none() && self.pending_tools.is_none();
        let mut form = column![].spacing(6);
        if let Some(snapshot) = &self.snapshot {
            form = form.push(
                row![
                    label(format!("Attached {} bytes", snapshot.json().len())).size(13),
                    quiet("Remove", msg(A::Detach))
                ]
                .spacing(8)
                .align_y(Center),
            );
        }
        let mut editor = text_editor(&self.editor)
            .id(self.editor_id.clone())
            .placeholder("Write a message or type / for commands")
            .font(FACE)
            .size(15)
            .key_binding(self.command_key())
            .line_height(1.45)
            .height(if compact { 60 } else { 78 })
            .padding(8)
            .style(|theme: &Theme, status| {
                let mut style = text_editor::default(theme, status);
                style.background = surface(theme, WHITE).into();
                style.border = Border::default().rounded(6);
                style.placeholder = muted_color(theme);
                style
            });
        // The composer stays typeable while the agent works; sends queue up.
        editor = editor.on_action(|a| msg(A::Edit(a)));
        let editor = selection::composer(editor.into(), self, true);
        let bytes = self.context_bytes();
        let mut actions = row![quiet("Attach", msg(A::Page(Page::Context)))]
            .spacing(8)
            .align_y(Center);
        if self.turns.is_empty() && self.agent_turns.is_empty() {
            actions = actions.push(quiet("Prompts", msg(A::Page(Page::Examples))));
        }
        let limit = self.profile.context.parse::<usize>().unwrap_or(524_288);
        let presets = [
            ("256 KiB", 262_144),
            ("512 KiB", 524_288),
            ("900 KiB", 921_600),
            ("1 MiB", 1_048_576),
        ];
        let mut choices: Vec<String> = presets.iter().map(|(label, _)| (*label).into()).collect();
        let selected = if let Some((label, _)) = presets.iter().find(|(_, size)| *size == limit) {
            (*label).to_owned()
        } else {
            let custom = format!("Custom: {limit} bytes");
            choices.push(custom.clone());
            custom
        };
        actions = actions.push(
            label(format!("{} / {} KiB", bytes.div_ceil(1024), limit.div_ceil(1024)))
                .size(12)
                .tone(MUTED)
                .width(Fill)
                .align_x(iced::Right),
        );
        actions = actions.push(
            pick_list(choices, Some(selected), move |choice| {
                let size = presets
                    .iter()
                    .find(|(label, _)| *label == choice)
                    .map_or(limit, |(_, size)| *size);
                msg(A::SetContextLimit(size))
            })
            .text_size(12)
            .width(92),
        );
        if idle {
            actions = actions.push(primary("Send", msg(A::Send)));
        } else {
            actions = actions.push(primary("Queue", msg(A::Send)));
            if self.pending.is_some() && self.outgoing.is_some() {
                actions = actions.push(btn("Stop", msg(A::Stop)));
            }
        }
        container(form.push(editor).push(hline()).push(actions))
            .width(Fill)
            .padding(8)
            .style(|theme| container::Style {
                background: Some(surface(theme, WHITE).into()),
                border: Border::default()
                    .rounded(12)
                    .width(1)
                    .color(surface(theme, LINE)),
                ..Default::default()
            })
            .into()
    }

    fn context_view(&self, state: &State) -> View<'_> {
        let specs = all_tool_specs();
        let total_tools = specs.len();
        let filter = state.tool_filter.trim().to_ascii_lowercase();
        let mut col = column![permissions_link()].spacing(8).width(Fill);
        let mut catalog = column![
            row![
                bold(format!("Kibo Agent Tools ({total_tools})")).width(Fill),
                quiet(
                    if state.show_tool_catalog {
                        "Hide list"
                    } else {
                        "Show list"
                    },
                    msg(A::ToggleToolCatalog)
                )
            ]
            .align_y(Center),
            label("Live tools backed directly by Kibo's Proxy, Repeater, Intruder, and Memory.")
                .size(12)
                .tone(MUTED),
        ]
        .spacing(6);
        if state.show_tool_catalog {
            catalog = catalog.push(field(
                "Filter tools (e.g. memory, proxy, repeater, intruder)...",
                &state.tool_filter,
                |q| msg(A::FilterTools(q)),
            ));
            let mut list = column![].spacing(4).width(Fill);
            let mut shown = 0usize;
            for spec in specs {
                if !filter.is_empty()
                    && !spec.name.to_ascii_lowercase().contains(&filter)
                    && !spec.description.to_ascii_lowercase().contains(&filter)
                {
                    continue;
                }
                shown += 1;
                let tag = risk_tag(spec.risk);
                list = list.push(
                    row![
                        label(format!("[{tag}]")).size(11).tone(MUTED).width(52),
                        column![
                            bold(spec.name).size(12),
                            label(spec.description).size(11).tone(MUTED),
                        ]
                        .spacing(1)
                        .width(Fill),
                    ]
                    .spacing(6),
                );
            }
            if shown == 0 {
                list = list.push(label("No tools match your filter.").size(12).tone(MUTED));
            }
            catalog = catalog
                .push(
                    label(format!("Showing {shown} of {total_tools} tools"))
                        .size(11)
                        .tone(MUTED),
                )
                .push(scrollable(list).height(240));
        }
        col = col
            .push(paper(catalog, BG).padding(10).width(Fill))
            .push(hline())
            .push(bold("Project context"))
            .push(label(
                "Choose metadata to preview and attach. Request bodies, URLs and cookies stay out of the snapshot.",
            ));
        for (scope, name) in SCOPES {
            let mut r = row![
                checkbox(self.scopes.contains(&scope))
                    .label(name)
                    .on_toggle(move |v| msg(A::Toggle(scope, v))),
                space().width(Fill)
            ]
            .align_y(Center)
            .spacing(4);
            if let Some(older) = self.snapshot.as_ref().and_then(|s| s.older(scope)) {
                r = r.push(btn("Older", msg(A::Preview(older))));
            }
            col = col.push(r.push(btn("Open", msg(A::Navigate(scope)))));
        }
        col = col
            .push(
                row![
                    label("Repeater / Intruder tab"),
                    input("1", &self.tab, Field::Tab).width(76)
                ]
                .spacing(6)
                .align_y(Center),
            )
            .push(
                row![
                    btn("Preview latest", msg(A::Preview(Cursor::default()))),
                    btn("Detach", msg(A::Detach))
                ]
                .spacing(6),
            );
        if let Some(doc) = &self.snapshot {
            col = col
                .push(scrollable(label(doc.json())).height(130))
                .push(primary("Use in chat", msg(A::Page(Page::Chat))));
        }
        col = col
            .push(hline())
            .push(btn("Compare last two HTTP responses", msg(A::Compare)))
            .push(bold("Local QA check"))
            .push(label(
                "Enter a loopback URL or leave blank to check the previewed local Repeater tab.",
            ))
            .push(input(
                "http://127.0.0.1:port/path",
                &self.check,
                Field::Check,
            ));
        if let Some(call) = &self.confirmation {
            col = col
                .push(label(format!("{} {}", call.method, call.url)))
                .push(
                    row![
                        primary("Run once", msg(A::Confirm)),
                        btn("Cancel", msg(A::Cancel))
                    ]
                    .spacing(6),
                );
        } else {
            col = col.push(btn("Preview request", msg(A::Inspect)));
        }
        detail_page("Tools & context", col)
    }

    fn examples_view<'a>(&'a self, state: &'a State, project: &'a kibo::Project) -> View<'a> {
        let first_scope = project
            .scope
            .rules()
            .iter()
            .find(|r| r.enabled && !r.exclude)
            .map(|r| r.prefix());
        let raw_target = state.workflow_target.trim();
        let target = if !raw_target.is_empty() {
            raw_target.to_owned()
        } else if let Some(rule) = first_scope {
            rule.to_owned()
        } else {
            "https://target.example".to_owned()
        };
        let scope_note = match first_scope {
            Some(rule) => format!("Active scope rule: {rule}"),
            None => "No Target Scope configured yet. Add a target URL below before using --auto."
                .to_owned(),
        };

        let command_card = |heading: &'static str, note: &'static str, cmd: String| -> View<'a> {
            let copy_cmd = cmd.clone();
            let use_cmd = cmd.clone();
            card(
                column![
                    row![
                        bold(heading).size(13).width(Fill),
                        quiet("Copy", M::Copy(copy_cmd)),
                        primary("Use", msg(A::UseExampleCommand(use_cmd))),
                    ]
                    .spacing(6)
                    .align_y(Center),
                    label(note).size(12).tone(MUTED),
                    paper(mono(cmd).size(12), BG).padding(8).width(Fill),
                ]
                .spacing(6),
            )
            .width(Fill)
            .into()
        };

        let add_scope_msg = msg(A::AddWorkflowScopeTarget);
        let setup = panel(
            column![
                row![
                    bold("Target Scope").size(13),
                    label(scope_note).size(12).tone(MUTED).width(Fill),
                ]
                .spacing(8)
                .align_y(Center),
                row![
                    field(
                        "https://target.example",
                        &state.workflow_target,
                        |u| msg(A::WorkflowTarget(u)),
                    )
                    .on_submit(add_scope_msg.clone()),
                    btn("Add to Scope", add_scope_msg),
                ]
                .spacing(6)
                .align_y(Center),
            ]
            .spacing(6),
        );

        let mut custom_section = column![
            row![
                title("My Prompts").size(16).width(Fill),
                primary("+ New Prompt", msg(A::NewPromptTemplate)),
            ]
            .spacing(6)
            .align_y(Center),
        ]
        .spacing(8)
        .width(Fill);

        if state.prompt_form_open {
            let heading = if state.prompt_editing_id.is_some() {
                "Edit prompt template"
            } else {
                "New prompt template"
            };
            custom_section = custom_section.push(
                card(
                    column![
                        bold(heading).size(13),
                        text_input("Template title", &state.prompt_draft_title)
                            .on_input(|v| msg(A::SetPromptTitle(v)))
                            .padding([7, 9])
                            .size(14),
                        text_input("Prompt text (or /goal /workflow command)", &state.prompt_draft_body)
                            .on_input(|v| msg(A::SetPromptBody(v)))
                            .on_submit(msg(A::SavePromptTemplate))
                            .padding([7, 9])
                            .size(14),
                        row![
                            primary("Save template", msg(A::SavePromptTemplate)),
                            quiet("Cancel", msg(A::CancelPromptTemplate)),
                        ]
                        .spacing(6),
                    ]
                    .spacing(6),
                )
                .width(Fill),
            );
        }

        if state.custom_prompts.is_empty() && !state.prompt_form_open {
            custom_section = custom_section.push(
                label("No custom prompts saved yet. Click + New Prompt to save your own reusable prompt or /goal template.")
                    .size(12)
                    .tone(MUTED),
            );
        } else {
            for item in &state.custom_prompts {
                let copy_body = item.body.clone();
                let use_body = item.body.clone();
                let edit_id = item.id.clone();
                let del_id = item.id.clone();
                custom_section = custom_section.push(
                    card(
                        column![
                            row![
                                bold(&item.title).size(13).width(Fill),
                                quiet("Edit", msg(A::EditPromptTemplate(edit_id))),
                                quiet("Delete", msg(A::DeletePromptTemplate(del_id))),
                                quiet("Copy", M::Copy(copy_body)),
                                primary("Use", msg(A::UseExampleCommand(use_body))),
                            ]
                            .spacing(6)
                            .align_y(Center),
                            paper(mono(&item.body).size(12), BG).padding(8).width(Fill),
                        ]
                        .spacing(6),
                    )
                    .width(Fill),
                );
            }
        }

        let full_goal_prompt = format!(
            "/goal Run the full autonomous pentest engagement for {target}:\n\
Phase 0 (Bootstrap): Call find_memory, read_memory(action=\"coverage\"), and find_web_memory first. If the target picture is thin, build it from captured traffic via search_http_proxy / search_websocket_proxy and get_http_full / get_websocket_full, persisting accounts, privileges, user/tenant/object IDs, and session patterns with save_memory(action=\"add_fact\").\n\
Phase 1 (Characterize): Determine the REST / GraphQL / WebSocket mix and the tech stack, and answer HOW the front-end communicates with the backend (base URLs, auth headers, body shapes, WS channels). Save it and give me a one-screen summary, then continue without waiting.\n\
Phase 2 (Enrich): Issue save_web_memory (sync_history -> extract_js -> sync_index) and fetch_web_assets (complete CDN asset URLs) in the same round; then inspect JS via read_web_memory (stats, coverage, outline, extract, search_index, js_symbols, callers/callees/js_trace) and save compact facts using URL:line:col pointers only.\n\
Phase 3 (Matrix): Seed endpoints with save_memory(action=\"seed_from_project\"|\"seed_endpoint\"), tracking GraphQL per operation as POST /graphql#query:<op> / #mutation:<op>.\n\
Phase 4 (Battery loop): For every REST endpoint, GraphQL operation, and WebSocket operation listed in read_memory(action=\"coverage\"), run the full bug battery (IDOR/BOLA, BFLA, RBAC/privesc, multi-tenant bypass, path traversal, XSS reflected/stored/blind, business logic such as price manipulation, race via group single-packet, SSRF, cache poisoning/deception, SQLi/NoSQL/GraphQL injection) through Repeater against baseline, and settle each cell with save_memory(action=\"record_test\", status=\"vuln|refuted|skipped\", evidence_ref=..., notes=...). Ask me ONCE for second account/tenant IDs at the first cross-account check; if I have none, record those cells as skipped and continue. Analyze the JS for endpoints NOT recorded in Kibo, stage them in Repeater, and test them the same way. Keep looping until coverage is complete.\n\
Phase 5 (Findings): When you suspect a vuln, keep working. Verify it with 3 independent delegate_pentest_task(mode=\"readonly\") roles — Reproducer (replay the evidence), Skeptic (hunt false positives), Assessor (impact + scope). With 2/3 agreement, stage the exact exploit request in a Repeater tab and report it to me for manual review (is it a bug, is it in scope); otherwise record it as refuted with the panel's reasons.\n\
Phase 6 (Fallback + report): If nothing is verified, fuzz every endpoint and parameter with Intruder (baseline_request: true, get_intruder_results(only_anomalies=true)). Then deliver a COMPLETE report (what was tested, verdict totals with evidence, skipped items with reasons) and ask me what to do next.\n\
Safety: every automated send stays strictly inside Target Scope; out-of-scope hosts/paths are recorded as passive facts and never probed."
        );

        let col = column![
            row![btn("Chat commands", msg(A::Page(Page::Help)))].spacing(6),
            setup,
            custom_section,
            hline(),
            title("1. Orchestrator loop (full & phased)").size(16),
            label("Each /workflow run preset automatically switches the active Orchestrator phase and tool allowlist.").size(12).tone(MUTED),
            command_card(
                "Full engagement (all phases)",
                "Runs the complete preset across recon, testing, and verification.",
                format!("/workflow run pentest-full-engagement {target} --auto"),
            ),
            command_card(
                "Phase 1A — Passive recon (12 tools)",
                "Zero outbound network requests: Memory, Proxy, Web Memory, and Skills only.",
                format!("/workflow run pentest-recon-scope {target} --auto"),
            ),
            command_card(
                "Phase 1B — Recon + fetch JS/CDN (13 tools)",
                "Adds unauthenticated fetch_web_assets (no Cookie/Authorization) for bundles, chunk maps, and bootloaders.",
                format!("/workflow run pentest-recon-fetch {target} --auto"),
            ),
            command_card(
                "Phase 3 — Discovery expansion (22 tools)",
                "Optional passive subdomain extraction and contextual hidden-path Intruder fuzzing with soft-404 baseline.",
                format!("/workflow run pentest-discovery-expansion {target} --auto"),
            ),
            hline(),
            title("2. Manual /goal template (all-in-one)").size(16),
            label("Use when the phase selector is set to Full (All tools) or Testing (Matrix).").size(12).tone(MUTED),
            command_card(
                "All-in-one autonomous loop",
                "Phase-by-phase engagement: bootstrap, characterization, parallel enrichment, bug-matrix battery over REST/GraphQL/WebSocket, 3-agent finding panel, Intruder fallback, and final report.",
                full_goal_prompt,
            ),
            hline(),
            title("3. Execution mode & workflow helpers").size(16),
            command_card(
                "Auto in scope",
                "Runs tools automatically inside Target Scope while blocking out-of-scope and destructive routes.",
                "/workflow policy in_scope_auto".to_owned(),
            ),
            command_card(
                "YOLO mode (auto_test)",
                "Maximum autonomous execution inside Target Scope with Hardline Safety Floor and budgets enabled.",
                "/workflow policy auto_test".to_owned(),
            ),
            command_card(
                "Ask first (manual)",
                "Safe default: read-only tools run automatically; active actions ask for approval.",
                "/workflow policy manual".to_owned(),
            ),
            command_card(
                "List workflow presets",
                "Shows all available pentest workflow preset names.",
                "/workflow list".to_owned(),
            ),
            command_card(
                "Workflow help",
                "Opens the workflow reference and self-check view.",
                "/workflow help".to_owned(),
            ),
            hline(),
            title("4. Session & context helpers").size(16),
            command_card(
                "Compact context",
                "Summarizes older turns locally while keeping the full history.",
                "/compact".to_owned(),
            ),
            command_card(
                "Clear active context",
                "Excludes earlier turns from the next prompt while retaining saved history.",
                "/clear".to_owned(),
            ),
            command_card(
                "List chat commands",
                "Opens the full slash command reference.",
                "/help".to_owned(),
            ),
        ]
        .spacing(10)
        .width(Fill);
        detail_page("Prompts", col)
    }
}

/// Optional short plain-language overrides for the Tool permissions guide.
/// The guide always iterates `all_tool_specs()` directly, falling back to
/// `spec.description` for any tool without an entry here.
fn tool_permission_note(name: &str) -> Option<&'static str> {
    Some(match name {
        "read_memory" => "Reads or queries global LZ4-compressed target memory (.kmem.lz4).",
        "find_memory" => "Searches across all stored global target memories.",
        "save_memory" => "Saves facts, lessons, matrix verdicts, or graph nodes/edges to .kmem.lz4.",
        "save_web_memory" => "Captures raw HTTP bytes and JS assets into project web memory.",
        "fetch_web_assets" => "Fetches unauthenticated external JS/CDN assets into web memory.",
        "read_web_memory" => "Queries project web memory, SQLite index, and JS AST call graph.",
        "find_web_memory" => "Metadata-only search across all targets in project web memory.",
        "search_http_proxy" => "Searches HTTP proxy history and returns compact {id, host} matches.",
        "search_websocket_proxy" => "Searches WebSocket proxy history and returns compact {id, host} matches.",
        "get_http_full" => "Returns the full HTTP request and response for a history id.",
        "get_websocket_full" => "Returns WebSocket handshake and decoded UTF-8 frames for a history id.",
        "set_http_to_repeater" => "Sends an HTTP history item to Repeater with chat docked on the left.",
        "set_websocket_to_repeater" => "Sends a WebSocket history item to Repeater with chat docked on the left.",
        "edit_repeater_request" => "Edits an HTTP Repeater request surgically (header/query/body/replace/raw).",
        "send_repeater_http" => "Sends an HTTP Repeater tab by its 1-based tab number.",
        "send_repeater_websocket" => "Sends the draft frame on a connected WebSocket Repeater tab.",
        "create_repeater_group" => "Groups HTTP Repeater tabs by 1-based tab id for synchronized sending.",
        "send_group_single_packet" => "Sends a Repeater group together using single-packet (H2) or parallel send (H1).",
        "set_http_to_intruder" => "Opens an Intruder tab from HTTP history or raw request with chat docked left.",
        "list_intruder_tabs" => "Lists open Intruder tabs with 1-based id, positions, and estimated requests.",
        "configure_intruder" => "Configures positions, attack_type, payload generators/processors, grep, and options.",
        "start_intruder" => "Runs an Intruder tab inside the isolated worker sandbox (optional max_requests cap).",
        "list_intruder_attacks" => "Lists active and retained Intruder attacks with progress and sandbox PID.",
        "control_intruder" => "Pauses, resumes, or stops a running Intruder attack.",
        "await_engine_task" => "Waits until an Intruder attack finishes or times out, returning a summary.",
        "get_intruder_results" => "Reads paginated Intruder rows with baseline #0, deltas, grep columns, and filters.",
        "get_intruder_result_detail" => "Reads full request/response and grep values for one Intruder row (0=baseline).",
        "read_skill" => "Reads the full procedure of an approved skill saved in Memory & skills.",
        "propose_skill" => "Stages a reusable, non-sensitive procedural skill in Pending review.",
        "create_goal" => "Creates and activates a new session goal with an empty sub-goal list.",
        "read_goal" => "Reads the active session goal, phase, progress, and sub-goal list.",
        "update_goal" => "Updates the active goal's title, phase, reason, or decisions.",
        "finish_goal" => "Marks the active goal completed after all sub-goals are finished.",
        "delete_goal" => "Deletes the active or indexed goal from the session plan.",
        "create_sub_goals" => "Adds or replaces ordered sub-goals for the active session goal.",
        "read_sub_goal" => "Reads one sub-goal by step number or the current pending sub-goal.",
        "update_sub_goal" => "Updates a sub-goal's title, criteria, guidance, evidence, or status.",
        "finish_sub_goal" => "Marks a sub-goal completed and returns the next pending sub-goal.",
        "delete_sub_goal" => "Deletes a sub-goal by 1-based step number from the active goal.",
        _ => return None,
    })
}
