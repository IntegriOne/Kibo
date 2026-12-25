//! Native Iced renderer for server-driven declarative `UiNode` trees emitted by IPC extensions.
use super::{Event as E, send};
use crate::{Message as M, View, widgets::*};
use iced::{Alignment, Center, Color, Fill, Length, widget::{*, column}};
use kibo::extensions::ipc::{BadgeTone, UiEventKind, UiNode};

fn tone_color(theme: &iced::Theme, tone: BadgeTone) -> Color {
    match tone {
        BadgeTone::Neutral => surface(theme, LINE),
        BadgeTone::Info => theme.palette().primary,
        BadgeTone::Success => Color::from_rgb8(46, 160, 67),
        BadgeTone::Warning => Color::from_rgb8(210, 153, 34),
        BadgeTone::Danger => Color::from_rgb8(218, 54, 51),
    }
}

pub(super) fn render_surface<'a>(
    ext_id: &'a str,
    surface_id: &'a str,
    node: &'a UiNode,
) -> View<'a> {
    render_node(ext_id, surface_id, node)
}

fn render_node<'a>(ext_id: &'a str, surface_id: &'a str, node: &'a UiNode) -> View<'a> {
    match node {
        UiNode::Column { gap, children } => {
            let mut col = column![].spacing(u32::from(*gap)).width(Fill);
            for child in children {
                col = col.push(render_node(ext_id, surface_id, child));
            }
            col.into()
        }
        UiNode::Row { gap, children } => {
            let mut r = row![].spacing(u32::from(*gap)).align_y(Center);
            for child in children {
                r = r.push(render_node(ext_id, surface_id, child));
            }
            r.into()
        }
        UiNode::Card { title: heading, children } => {
            let mut body = column![].spacing(6).width(Fill);
            if let Some(t) = heading.as_deref().filter(|s| !s.is_empty()) {
                body = body.push(bold(t).size(13)).push(hline());
            }
            for child in children {
                body = body.push(render_node(ext_id, surface_id, child));
            }
            card(body).padding(10).width(Fill).into()
        }
        UiNode::Scrollable { max_height, child } => {
            let inner = render_node(ext_id, surface_id, child);
            let s = scrollable(inner).width(Fill);
            if let Some(h) = max_height {
                s.height(Length::Fixed(f32::from(*h))).into()
            } else {
                s.height(Fill).into()
            }
        }
        UiNode::SplitPane { left, right, ratio } => {
            let r = ratio.unwrap_or(0.5).clamp(0.15, 0.85);
            let left_portion = ((r * 100.0).round() as u16).max(15);
            let right_portion = 100u16.saturating_sub(left_portion).max(15);
            row![
                container(render_node(ext_id, surface_id, left))
                    .width(Length::FillPortion(left_portion))
                    .height(Fill),
                vline(),
                container(render_node(ext_id, surface_id, right))
                    .width(Length::FillPortion(right_portion))
                    .height(Fill),
            ]
            .spacing(10)
            .width(Fill)
            .height(Fill)
            .into()
        }
        UiNode::Text {
            value,
            muted: is_muted,
            monospace,
        } => {
            let t = if *monospace {
                mono(value.as_str())
            } else {
                label(value.as_str())
            };
            let t = t.wrapping(text::Wrapping::WordOrGlyph);
            if *is_muted {
                t.style(|theme: &iced::Theme| text::Style {
                    color: Some(Color {
                        a: 0.7,
                        ..theme.palette().text
                    }),
                })
                .into()
            } else {
                t.into()
            }
        }
        UiNode::Heading { value, level } => {
            let size = match level {
                1 => 18,
                2 => 15,
                _ => 13,
            };
            bold(value.as_str()).size(size).into()
        }
        UiNode::Badge { label: text_val, tone } => {
            let badge_tone = *tone;
            container(label(text_val.as_str()).size(11))
                .padding([2, 8])
                .style(move |theme: &iced::Theme| {
                    let accent = tone_color(theme, badge_tone);
                    container::Style {
                        background: Some(Color { a: 0.16, ..accent }.into()),
                        border: iced::Border {
                            color: Color { a: 0.55, ..accent },
                            width: 1.0,
                            radius: 10.0.into(),
                        },
                        ..Default::default()
                    }
                })
                .into()
        }
        UiNode::Button {
            id,
            label: caption,
            primary: is_primary,
            disabled,
        } => {
            let msg = send(E::UiAction {
                ext_id: ext_id.to_owned(),
                surface_id: surface_id.to_owned(),
                action_id: id.clone(),
                kind: UiEventKind::Click,
                value: None,
                checked: None,
                row_id: None,
            });
            if *disabled {
                button(label(caption.as_str()))
                    .padding([5, 12])
                    .into()
            } else if *is_primary {
                primary(caption.as_str(), msg).into()
            } else {
                btn(caption.as_str(), msg).into()
            }
        }
        UiNode::TextInput {
            id,
            value,
            placeholder,
        } => {
            let ext_owned = ext_id.to_owned();
            let surf_owned = surface_id.to_owned();
            let id_owned = id.clone();
            let ext_submit = ext_owned.clone();
            let surf_submit = surf_owned.clone();
            let id_submit = id_owned.clone();
            let current_submit = value.clone();
            field(placeholder.as_str(), value.as_str(), move |next| {
                send(E::UiAction {
                    ext_id: ext_owned.clone(),
                    surface_id: surf_owned.clone(),
                    action_id: id_owned.clone(),
                    kind: UiEventKind::Change,
                    value: Some(next),
                    checked: None,
                    row_id: None,
                })
            })
            .on_submit(send(E::UiAction {
                ext_id: ext_submit,
                surface_id: surf_submit,
                action_id: id_submit,
                kind: UiEventKind::Submit,
                value: Some(current_submit),
                checked: None,
                row_id: None,
            }))
            .width(Fill)
            .into()
        }
        UiNode::Checkbox { id, label: caption, checked } => {
            let ext_owned = ext_id.to_owned();
            let surf_owned = surface_id.to_owned();
            let id_owned = id.clone();
            checkbox(*checked)
                .label(caption.as_str())
                .size(15)
                .on_toggle(move |next| {
                    send(E::UiAction {
                        ext_id: ext_owned.clone(),
                        surface_id: surf_owned.clone(),
                        action_id: id_owned.clone(),
                        kind: UiEventKind::Toggle,
                        value: None,
                        checked: Some(next),
                        row_id: None,
                    })
                })
                .into()
        }
        UiNode::Toggler { id, label: caption, checked } => {
            let ext_owned = ext_id.to_owned();
            let surf_owned = surface_id.to_owned();
            let id_owned = id.clone();
            toggler(*checked)
                .label(caption.as_str())
                .size(17)
                .style(themed_toggler_style)
                .on_toggle(move |next| {
                    send(E::UiAction {
                        ext_id: ext_owned.clone(),
                        surface_id: surf_owned.clone(),
                        action_id: id_owned.clone(),
                        kind: UiEventKind::Toggle,
                        value: None,
                        checked: Some(next),
                        row_id: None,
                    })
                })
                .into()
        }
        UiNode::Table {
            id,
            columns,
            rows,
            empty_text,
        } => render_table(ext_id, surface_id, id, columns, rows, empty_text.as_deref()),
        UiNode::CodeBlock { content, max_lines } => {
            let display: String = if let Some(limit) = max_lines {
                content.lines().take(*limit).collect::<Vec<_>>().join("\n")
            } else {
                content.clone()
            };
            container(mono(display).size(12).wrapping(text::Wrapping::WordOrGlyph))
                .padding(8)
                .width(Fill)
                .style(|theme: &iced::Theme| container::Style {
                    background: Some(surface(theme, HEAD).into()),
                    border: iced::Border {
                        color: surface(theme, LINE),
                        width: 1.0,
                        radius: 4.0.into(),
                    },
                    ..Default::default()
                })
                .into()
        }
        UiNode::KeyValue { items } => {
            let mut col = column![].spacing(4).width(Fill);
            for item in items {
                col = col.push(
                    row![
                        container(bold(item.key.as_str()).size(12)).width(130),
                        label(item.value.as_str())
                            .size(12)
                            .wrapping(text::Wrapping::WordOrGlyph),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Start),
                );
            }
            col.into()
        }
        UiNode::Progress { value, label: caption } => {
            let clamped = value.clamp(0.0, 1.0);
            let pct = (clamped * 100.0).round() as u32;
            let bar_row = row![
                container(
                    progress_bar(0.0..=1.0, clamped).girth(8)
                )
                .width(Fill),
                label(format!("{pct}%")).size(11),
            ]
            .spacing(8)
            .align_y(Center);
            if let Some(cap) = caption.as_deref().filter(|s| !s.is_empty()) {
                column![label(cap).size(12), bar_row].spacing(4).width(Fill).into()
            } else {
                bar_row.into()
            }
        }
        UiNode::Divider => hline(),
    }
}

fn render_table<'a>(
    ext_id: &'a str,
    surface_id: &'a str,
    table_id: &'a str,
    columns: &'a [kibo::extensions::ipc::TableColumn],
    rows: &'a [kibo::extensions::ipc::TableRow],
    empty_text: Option<&'a str>,
) -> View<'a> {
    let mut header_row = row![].height(26).align_y(Center);
    for (idx, col) in columns.iter().enumerate() {
        if idx > 0 {
            header_row = header_row.push(vline());
        }
        let width = col
            .width
            .map(|w| Length::Fixed(f32::from(w)))
            .unwrap_or(Length::Fill);
        header_row = header_row.push(
            container(bold(col.label.as_str()).size(12))
                .width(width)
                .padding([0, 7])
                .center_y(26),
        );
    }

    let mut body = column![].width(Fill);
    if rows.is_empty() {
        let placeholder = empty_text.unwrap_or("No rows.");
        body = body.push(
            container(
                label(placeholder)
                    .size(12)
                    .style(|theme: &iced::Theme| text::Style {
                        color: Some(Color {
                            a: 0.65,
                            ..theme.palette().text
                        }),
                    }),
            )
            .padding(10),
        );
    } else {
        for (row_idx, r) in rows.iter().enumerate() {
            let mut cells_row = row![].height(26).align_y(Center);
            for (col_idx, col) in columns.iter().enumerate() {
                if col_idx > 0 {
                    cells_row = cells_row.push(vline());
                }
                let width = col
                    .width
                    .map(|w| Length::Fixed(f32::from(w)))
                    .unwrap_or(Length::Fill);
                let cell_text = r.cells.get(col_idx).map(String::as_str).unwrap_or("");
                cells_row = cells_row.push(
                    container(label(cell_text).size(12).wrapping(text::Wrapping::None))
                        .width(width)
                        .padding([0, 7])
                        .clip(true)
                        .center_y(26),
                );
            }
            let bg = if row_idx % 2 == 0 { WHITE } else { BG };
            let click_msg: M = send(E::UiAction {
                ext_id: ext_id.to_owned(),
                surface_id: surface_id.to_owned(),
                action_id: table_id.to_owned(),
                kind: UiEventKind::RowSelect,
                value: None,
                checked: None,
                row_id: Some(r.id.clone()),
            });
            body = body.push(
                control(cells_row, click_msg, bg)
                    .width(Fill)
                    .padding(0),
            );
            body = body.push(hline());
        }
    }

    container(column![
        paper(header_row, HEAD).width(Fill),
        hline(),
        scrollable(body).height(Fill).width(Fill),
    ])
    .width(Fill)
    .height(Fill)
    .style(|theme: &iced::Theme| container::Style {
        border: iced::Border {
            color: surface(theme, LINE),
            width: 1.0,
            ..Default::default()
        },
        ..Default::default()
    })
    .into()
}
