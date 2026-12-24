//! Events are resolved against the active generation and the current view only.
use crate::{
    Panel,
    schema::{Action, Grid, Node, PAGE_SIZE, plain},
};

#[derive(Clone, Debug)]
pub enum Edit {
    Press,
    Type(String),
    Check(bool),
    Select(String),
    Filter(String),
    Sort(usize),
    Page(usize),
}

impl Grid {
    pub fn matches<'a>(&self, rows: &'a [Vec<String>]) -> Vec<&'a [String]> {
        let filter = self.query.trim().to_lowercase();
        let mut visible: Vec<_> = rows
            .iter()
            .filter(|row| {
                filter.is_empty() || row.iter().any(|cell| cell.to_lowercase().contains(&filter))
            })
            .map(Vec::as_slice)
            .collect();
        if let Some((column, reverse)) = self.sort {
            visible.sort_by_cached_key(|row| row[column].to_lowercase());
            if reverse {
                visible.reverse();
            }
        }
        visible
    }
}

impl Panel {
    // State is local to a view. A file edit may move fields, reorder pages or replace a widget.
    pub fn restore_edits(&mut self, previous: &Panel) -> usize {
        let mut count = 0;
        for page in &mut self.manifest.tab.views {
            let Some(old) = previous.manifest.tab.views.iter().find(|v| v.id == page.id) else {
                continue;
            };
            for key in &old.edited {
                match (page.root.find_mut(key), old.root.find(key)) {
                    (
                        Some(Node::Input { value, preview, .. }),
                        Some(Node::Input {
                            value: v,
                            preview: p,
                            ..
                        }),
                    ) => {
                        value.clone_from(v);
                        preview.clone_from(p);
                    }
                    (
                        Some(Node::Checkbox { checked, .. }),
                        Some(Node::Checkbox { checked: prev, .. }),
                    ) => *checked = *prev,
                    (
                        Some(Node::Number { value, max, .. }),
                        Some(Node::Number { value: v, .. }),
                    ) if *v <= *max => *value = *v,
                    (
                        Some(Node::Select { value, options, .. }),
                        Some(Node::Select { value: v, .. }),
                    ) if options.contains(v) => value.clone_from(v),
                    (
                        Some(Node::Table {
                            columns,
                            rows,
                            state,
                            ..
                        }),
                        Some(Node::Table {
                            columns: cols,
                            state: prev,
                            ..
                        }),
                    ) if columns == cols => {
                        state.clone_from(prev);
                        state.page = state
                            .page
                            .min(state.matches(rows).len().saturating_sub(1) / PAGE_SIZE);
                    }
                    _ => continue,
                }
                page.edited.insert(key.clone());
                count += 1;
            }
        }
        count
    }

    pub fn edit(&mut self, key: &str, edit: Edit) {
        let views = &mut self.manifest.tab.views;
        let crate::schema::Page { root, edited, .. } = &mut views[self.route.page];
        let Some(control) = root.visible_control(root, key) else {
            return;
        };
        if let (Node::Button { action, .. }, Edit::Press) = (control, &edit) {
            match action.clone() {
                Action::Open { view } => {
                    if let Some(index) = views.iter().position(|p| p.id == view) {
                        self.route.page = index;
                    }
                }
                Action::Toggle { target } => {
                    if root.visible_control(root, &target).is_some()
                        && let Some(Node::Checkbox { checked, .. }) = root.find_mut(&target)
                    {
                        *checked = !*checked;
                        edited.insert(target);
                    }
                }
                Action::Clear { target } => {
                    if root.visible_control(root, &target).is_some()
                        && let Some(Node::Input { value, preview, .. }) = root.find_mut(&target)
                    {
                        value.clear();
                        preview.clear();
                        edited.insert(target);
                    }
                }
                Action::Adjust { target, by } => {
                    if root.visible_control(root, &target).is_some()
                        && let Some(Node::Number { value, max, .. }) = root.find_mut(&target)
                    {
                        *value = value.saturating_add_signed(i32::from(by)).min(*max);
                        edited.insert(target);
                    }
                }
            }
            return;
        }
        match (root.find_mut(key), edit) {
            (Some(Node::Input { value, preview, .. }), Edit::Type(next)) if plain(&next, 256) => {
                *preview = crate::schema::inline_preview(&next);
                *value = next;
            }
            (Some(Node::Select { options, value, .. }), Edit::Select(next))
                if options.contains(&next) =>
            {
                *value = next
            }
            (Some(Node::Checkbox { checked, .. }), Edit::Check(next)) => *checked = next,
            (Some(Node::Table { state, .. }), Edit::Filter(next)) if plain(&next, 128) => {
                state.query = next;
                state.page = 0;
            }
            (Some(Node::Table { state, columns, .. }), Edit::Sort(i)) if i < columns.len() => {
                state.sort = Some((i, state.sort == Some((i, false))));
                state.page = 0;
            }
            (Some(Node::Table { state, rows, .. }), Edit::Page(i)) => {
                state.page = i.min(state.matches(rows).len().saturating_sub(1) / PAGE_SIZE);
            }
            _ => return,
        }
        edited.insert(key.to_owned());
    }
}
