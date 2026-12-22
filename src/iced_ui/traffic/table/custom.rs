//! Custom columns are read-only projections of captured data.
#[cfg(test)]
mod tests;
mod value;

use self::Action as A;
use super::{App, Entry, Event, Field, M, Order, Tab, View, columns};
use crate::{Popup, widgets::*};
use iced::{
    Center, Fill, Task,
    widget::{
        checkbox, column, container, operation, pick_list, row, scrollable, space, text_editor,
    },
};
use kibo::core::HistoryColumn;
use value::EXAMPLES;
pub(super) use value::{Expression, Value};

pub(super) struct Column {
    pub(super) definition: HistoryColumn,
    pub(super) expr: Option<Expression>,
}
impl Column {
    pub(super) fn value(&self, entry: &Entry) -> Value {
        self.expr.as_ref().map_or(Value::Empty, |e| e.read(entry))
    }
}

#[derive(Default)]
pub(in crate::traffic) struct Editor {
    index: Option<usize>,
    name: String,
    source: text_editor::Content,
    error: String,
    confirm: bool,
}

#[derive(Clone, Debug)]
pub enum Action {
    Open(Option<usize>),
    Name(String),
    Edit(text_editor::Action),
    Example(&'static str),
    Move(usize, bool),
    Save,
    Remove,
}

fn send(a: A) -> M {
    M::Traffic(Event::Column(a))
}

impl Order {
    fn move_column(&mut self, tab: Tab, i: usize, up: bool) {
        let count = columns(tab).len() + self.custom.len();
        let next = i.saturating_add_signed(if up { -1 } else { 1 });
        if i >= count || next >= count || i == next {
            return;
        }
        if self.positions.is_empty() {
            self.positions.extend(0..count)
        }
        self.positions.swap(i, next);
    }

    fn remove_custom(&mut self, tab: Tab, index: usize) {
        self.custom.remove(index);
        let removed = columns(tab).len() + index;
        self.positions.retain_mut(|pos| {
            if *pos == removed {
                return false;
            }
            if *pos > removed {
                *pos -= 1
            }
            true
        });
        self.hidden.retain_mut(|field| {
            if let Field::Custom(i) = field {
                if *i == index {
                    return false;
                }
                if *i > index {
                    *i -= 1
                }
            }
            true
        });
        if let Field::Custom(i) = &mut self.field {
            if *i == index {
                self.field = Field::Number;
                self.ascending = false
            } else if *i > index {
                *i -= 1
            }
        }
        if self.visible(tab).next().is_none() {
            self.hidden.retain(|f| *f != columns(tab)[0].1)
        }
    }
}

impl App {
    pub(crate) fn validate_history_columns(definitions: &[HistoryColumn]) -> kibo::Result<()> {
        let mut names: std::collections::HashSet<_> = columns(Tab::Proxy)
            .iter()
            .map(|(name, _, _)| name.to_ascii_lowercase())
            .collect();
        for (index, col) in definitions.iter().enumerate() {
            let name = col.name.trim();
            if name.is_empty() || !names.insert(name.to_ascii_lowercase()) {
                return Err(format!("Column {} needs a unique name.", index + 1).into());
            }
            if let Some(source) = &col.source {
                Expression::parse(source).map_err(|e| format!("Column {}. {e}", index + 1))?;
            }
        }
        Ok(())
    }

    pub(crate) fn restore_history_columns(&mut self) {
        let order = &mut self.traffic.order[Tab::Proxy as usize];
        // An import can replace a sorted, hidden or reordered custom column.
        for i in (0..order.custom.len()).rev() {
            order.remove_custom(Tab::Proxy, i);
        }
        if !order.positions.is_empty() {
            let start = columns(Tab::Proxy).len();
            order
                .positions
                .extend(start..start + self.project.history_columns.len());
        }
        self.traffic.column_editor = Editor::default();
        order.custom = self
            .project
            .history_columns
            .iter()
            .map(|definition| {
                let expr = definition
                    .source
                    .as_deref()
                    .and_then(|s| Expression::parse(s).ok());
                Column {
                    definition: definition.clone(),
                    expr,
                }
            })
            .collect();
    }

    pub(in crate::traffic) fn column_action(&mut self, a: Action) -> Task<M> {
        let tab = self.tab;
        let order = &mut self.traffic.order[tab as usize];
        let edit = &mut self.traffic.column_editor;
        if let A::Move(i, up) = a {
            order.move_column(tab, i, up);
            return Task::none();
        }
        if let A::Open(index) = a {
            let (name, source) = match index {
                None => (String::new(), EXAMPLES[0].1),
                Some(i) => {
                    let Some(c) = order.custom.get(i) else {
                        return Task::none();
                    };
                    (
                        c.definition.name.clone(),
                        c.definition.source.as_deref().unwrap_or_default(),
                    )
                }
            };
            *edit = Editor {
                index,
                name,
                source: text_editor::Content::with_text(source),
                ..Editor::default()
            };
            self.popup = Some(Popup::CustomColumn);
            return operation::focus("column-name");
        }
        if self.popup != Some(Popup::CustomColumn) {
            return Task::none();
        }
        edit.error.clear();
        if !matches!(a, A::Remove) {
            edit.confirm = false
        }
        match a {
            A::Name(name) => edit.name = name,
            A::Edit(action) => edit.source.perform(action),
            A::Example(example) => edit.source = text_editor::Content::with_text(example),
            A::Save | A::Remove => {
                if matches!(a, A::Remove) {
                    let Some(i) = edit.index.filter(|i| *i < order.custom.len()) else {
                        return Task::none();
                    };
                    if !edit.confirm {
                        edit.confirm = true;
                        return Task::none();
                    }
                    order.remove_custom(tab, i);
                    self.popup = Some(Popup::TableLayout);
                } else {
                    let name = edit.name.trim();
                    if name.is_empty() {
                        edit.error = "Enter a column name.".into();
                        return operation::focus("column-name");
                    }
                    if order.all(tab).any(|(n, f, _)| {
                        n.eq_ignore_ascii_case(name) && Some(f) != edit.index.map(Field::Custom)
                    }) {
                        edit.error = "This table already has a column with that name.".into();
                        return Task::none();
                    }
                    let source = edit.source.text();
                    let Ok(expr) = Expression::parse(&source) else {
                        return Task::none();
                    };
                    let definition = HistoryColumn {
                        name: name.into(),
                        source: Some(source),
                    };
                    let column = Column {
                        definition,
                        expr: Some(expr),
                    };
                    if let Some(i) = edit.index {
                        let Some(old) = order.custom.get_mut(i) else {
                            return Task::none();
                        };
                        *old = column;
                        order.show(tab, Field::Custom(i), true)
                    } else {
                        if !order.positions.is_empty() {
                            order
                                .positions
                                .push(columns(tab).len() + order.custom.len())
                        }
                        order.custom.push(column)
                    }
                    self.popup = None;
                }
                if tab == Tab::Proxy {
                    let definitions = order
                        .custom
                        .iter()
                        .map(|col| col.definition.clone())
                        .collect::<Vec<_>>();
                    let changed = self.project.history_columns != definitions;
                    if changed {
                        crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                    }
                    self.project.history_columns = definitions;
                }
                if edit.index.is_none() {
                    return operation::snap_to(
                        "history-horizontal",
                        operation::RelativeOffset { x: 1., y: 0. },
                    );
                }
            }
            A::Open(_) | A::Move(..) => unreachable!(),
        }
        Task::none()
    }

    pub(crate) fn add_column_button(&self) -> View<'static> {
        btn("Add custom column", send(A::Open(None))).into()
    }

    pub(crate) fn table_layout(&self) -> View<'_> {
        let order = &self.traffic.order[self.tab as usize];
        let count = columns(self.tab).len() + order.custom.len();
        let last = order.visible(self.tab).count() == 1;
        let mut list = column![].spacing(2);
        for (i, (name, f, _)) in order.all(self.tab).enumerate() {
            let on = !order.hidden.contains(&f);
            let mut tick = checkbox(on).size(15).text_size(13).label(name);
            if !on || !last {
                tick = tick.on_toggle(move |v| M::Traffic(Event::ShowColumn(f, v)))
            }
            let mut line = row![tick, space().width(Fill)].align_y(Center).spacing(5);
            if let Field::Custom(index) = f {
                if order.custom[index].expr.is_none() {
                    line = line.push(label("Inactive"))
                }
                line = line.push(link("Edit", send(A::Open(Some(index)))).padding([3, 7]));
            }
            let up = btn("Up", M::Ignore)
                .width(48)
                .on_press_maybe((i > 0).then(|| send(A::Move(i, true))));
            let down = btn("Down", M::Ignore)
                .width(65)
                .on_press_maybe((i + 1 < count).then(|| send(A::Move(i, false))));
            list = list.push(line.push(up).push(down));
        }
        column![
            scrollable(container(list).padding(iced::Padding::ZERO.right(16)))
                .height((self.height / self.zoom - 220.).clamp(190., 430.)),
            hline(),
            row![
                btn("Restore default layout", M::Traffic(Event::ResetColumns)),
                self.add_column_button(),
                space().width(Fill),
                primary("Done", M::Dismiss)
            ]
            .spacing(8)
        ]
        .spacing(10)
        .into()
    }

    pub(crate) fn column_heading(&self) -> &'static str {
        if self.traffic.column_editor.index.is_some() {
            "Edit custom column"
        } else {
            "Add custom column"
        }
    }

    pub(crate) fn column_form(&self) -> View<'_> {
        let edit = &self.traffic.column_editor;
        let select = pick_list(
            EXAMPLES.iter().map(|e| e.0).collect::<Vec<_>>(),
            None::<&str>,
            |name| {
                EXAMPLES
                    .iter()
                    .find(|e| e.0 == name)
                    .map_or(M::Ignore, |e| send(A::Example(e.1)))
            },
        )
        .placeholder("Insert example")
        .text_size(13)
        .padding(5);
        let script = crate::shortcuts::editor(&edit.source, |a| send(A::Edit(a)))
            .height(116)
            .size(13)
            .font(iced::Font::MONOSPACE);
        let preview = match Expression::parse(&edit.source.text()) {
            Err(error) => label(error).tone(SEVERITIES[0]),
            Ok(expr) => match self
                .message_selection()
                .and_then(|i| self.project.entries.get(i))
            {
                Some(e) => {
                    let value = expr.read(e).display();
                    if value.is_empty() {
                        label("Empty value")
                    } else {
                        mono(value)
                    }
                }
                None => label("No visible row to preview"),
            },
        };
        let mut panel=column![
            row![bold("Column name").width(108),field("Name",&edit.name,|s|send(A::Name(s))).id("column-name").on_submit(send(A::Save))].align_y(Center),
            row![bold("Script"),space().width(Fill),select].align_y(Center),
            script,
            label("Use one read-only return expression. Choose an example to see the supported fields."),
            bold("Preview for selected row"),
            paper(container(preview).height(34).width(Fill).clip(true).align_y(Center),BG).padding([3,8]).width(Fill)
        ].spacing(9);
        if !edit.error.is_empty() {
            panel = panel.push(label(&edit.error).tone(SEVERITIES[0]))
        }
        let mut buttons = row![].spacing(8).align_y(Center);
        if edit.index.is_some() {
            buttons = buttons.push(btn(
                if edit.confirm {
                    "Confirm removal"
                } else {
                    "Remove"
                },
                send(A::Remove),
            ))
        }
        let note = if self.tab == Tab::Proxy {
            "Saved with the project"
        } else {
            "For this session"
        };
        panel
            .push(hline())
            .push(
                buttons
                    .push(label(note))
                    .push(space().width(Fill))
                    .push(btn("Cancel", M::Dismiss))
                    .push(primary("OK", send(A::Save))),
            )
            .into()
    }
}
