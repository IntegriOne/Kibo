//! Server-driven declarative UI tree rendered natively by Kibo's Iced UI.
use serde::{Deserialize, Serialize};

/// Safety limits preventing runaway extensions from freezing or exhausting host memory.
pub const MAX_UI_NODES: usize = 1_024;
pub const MAX_TABLE_ROWS: usize = 2_000;
pub const MAX_TREE_DEPTH: usize = 24;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BadgeTone {
    #[default]
    Neutral,
    Info,
    Success,
    Warning,
    Danger,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableColumn {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub width: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableRow {
    pub id: String,
    pub cells: Vec<String>,
    #[serde(default)]
    pub tone: Option<BadgeTone>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyValueItem {
    pub key: String,
    pub value: String,
}

fn default_gap() -> u16 {
    8
}

fn default_heading_level() -> u8 {
    2
}

/// Declarative UI node emitted by an extension via `ui.render`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiNode {
    Column {
        #[serde(default = "default_gap")]
        gap: u16,
        #[serde(default)]
        children: Vec<UiNode>,
    },
    Row {
        #[serde(default = "default_gap")]
        gap: u16,
        #[serde(default)]
        children: Vec<UiNode>,
    },
    Card {
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        children: Vec<UiNode>,
    },
    Scrollable {
        #[serde(default)]
        max_height: Option<u16>,
        child: Box<UiNode>,
    },
    SplitPane {
        left: Box<UiNode>,
        right: Box<UiNode>,
        #[serde(default)]
        ratio: Option<f32>,
    },
    Text {
        value: String,
        #[serde(default)]
        muted: bool,
        #[serde(default)]
        monospace: bool,
    },
    Heading {
        value: String,
        #[serde(default = "default_heading_level")]
        level: u8,
    },
    Badge {
        label: String,
        #[serde(default)]
        tone: BadgeTone,
    },
    Button {
        id: String,
        label: String,
        #[serde(default)]
        primary: bool,
        #[serde(default)]
        disabled: bool,
    },
    TextInput {
        id: String,
        #[serde(default)]
        value: String,
        #[serde(default)]
        placeholder: String,
    },
    Checkbox {
        id: String,
        label: String,
        #[serde(default)]
        checked: bool,
    },
    Toggler {
        id: String,
        label: String,
        #[serde(default)]
        checked: bool,
    },
    Table {
        id: String,
        #[serde(default)]
        columns: Vec<TableColumn>,
        #[serde(default)]
        rows: Vec<TableRow>,
        #[serde(default)]
        empty_text: Option<String>,
    },
    CodeBlock {
        content: String,
        #[serde(default)]
        max_lines: Option<usize>,
    },
    KeyValue {
        #[serde(default)]
        items: Vec<KeyValueItem>,
    },
    Progress {
        /// Normalized progress in `0.0..=1.0`.
        value: f32,
        #[serde(default)]
        label: Option<String>,
    },
    Divider,
}

impl UiNode {
    /// Enforce depth, node-count, and row-count caps in-place so oversized trees degrade safely.
    pub fn sanitize(&mut self) {
        let mut budget = MAX_UI_NODES;
        self.sanitize_inner(0, &mut budget);
    }

    fn sanitize_inner(&mut self, depth: usize, budget: &mut usize) {
        if *budget == 0 || depth >= MAX_TREE_DEPTH {
            *self = UiNode::Text {
                value: "[UI truncated: node or depth limit reached]".to_owned(),
                muted: true,
                monospace: false,
            };
            return;
        }
        *budget = budget.saturating_sub(1);
        match self {
            UiNode::Column { children, .. }
            | UiNode::Row { children, .. }
            | UiNode::Card { children, .. } => {
                let mut kept = Vec::with_capacity(children.len().min(*budget));
                for mut child in std::mem::take(children) {
                    if *budget == 0 {
                        break;
                    }
                    child.sanitize_inner(depth + 1, budget);
                    kept.push(child);
                }
                *children = kept;
            }
            UiNode::Scrollable { child, .. } => {
                child.sanitize_inner(depth + 1, budget);
            }
            UiNode::SplitPane { left, right, ratio } => {
                if let Some(r) = ratio {
                    *r = r.clamp(0.15, 0.85);
                }
                left.sanitize_inner(depth + 1, budget);
                right.sanitize_inner(depth + 1, budget);
            }
            UiNode::Table { rows, .. } => {
                if rows.len() > MAX_TABLE_ROWS {
                    let drop_count = rows.len() - MAX_TABLE_ROWS;
                    rows.drain(0..drop_count);
                }
            }
            UiNode::Progress { value, .. } => {
                *value = if value.is_finite() {
                    value.clamp(0.0, 1.0)
                } else {
                    0.0
                };
            }
            UiNode::Heading { level, .. } => {
                *level = (*level).clamp(1, 3);
            }
            _ => {}
        }
    }

    /// Append delta rows to a named `Table` node without re-sending the entire UI tree.
    pub fn append_table_rows(
        &mut self,
        table_id: &str,
        new_rows: Vec<TableRow>,
        max_rows: usize,
    ) -> bool {
        let cap = max_rows.clamp(1, MAX_TABLE_ROWS);
        match self {
            UiNode::Table { id, rows, .. } if id == table_id => {
                rows.extend(new_rows);
                if rows.len() > cap {
                    let excess = rows.len() - cap;
                    rows.drain(0..excess);
                }
                true
            }
            UiNode::Column { children, .. }
            | UiNode::Row { children, .. }
            | UiNode::Card { children, .. } => {
                for child in children {
                    if child.append_table_rows(table_id, new_rows.clone(), cap) {
                        return true;
                    }
                }
                false
            }
            UiNode::Scrollable { child, .. } => child.append_table_rows(table_id, new_rows, cap),
            UiNode::SplitPane { left, right, .. } => {
                if left.append_table_rows(table_id, new_rows.clone(), cap) {
                    return true;
                }
                right.append_table_rows(table_id, new_rows, cap)
            }
            _ => false,
        }
    }

    /// Optimistically update a `TextInput` value locally while the event is in flight.
    pub fn set_input_value(&mut self, target_id: &str, new_value: &str) -> bool {
        match self {
            UiNode::TextInput { id, value, .. } if id == target_id => {
                new_value.clone_into(value);
                true
            }
            UiNode::Column { children, .. }
            | UiNode::Row { children, .. }
            | UiNode::Card { children, .. } => children
                .iter_mut()
                .any(|c| c.set_input_value(target_id, new_value)),
            UiNode::Scrollable { child, .. } => child.set_input_value(target_id, new_value),
            UiNode::SplitPane { left, right, .. } => {
                left.set_input_value(target_id, new_value)
                    || right.set_input_value(target_id, new_value)
            }
            _ => false,
        }
    }

    /// Optimistically update a `Checkbox` or `Toggler` state locally while the event is in flight.
    pub fn set_bool_value(&mut self, target_id: &str, new_checked: bool) -> bool {
        match self {
            UiNode::Checkbox { id, checked, .. } | UiNode::Toggler { id, checked, .. }
                if id == target_id =>
            {
                *checked = new_checked;
                true
            }
            UiNode::Column { children, .. }
            | UiNode::Row { children, .. }
            | UiNode::Card { children, .. } => children
                .iter_mut()
                .any(|c| c.set_bool_value(target_id, new_checked)),
            UiNode::Scrollable { child, .. } => child.set_bool_value(target_id, new_checked),
            UiNode::SplitPane { left, right, .. } => {
                left.set_bool_value(target_id, new_checked)
                    || right.set_bool_value(target_id, new_checked)
            }
            _ => false,
        }
    }
}

/// User interaction type emitted from Kibo's native renderer back to the extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiEventKind {
    Click,
    Change,
    Submit,
    Toggle,
    RowSelect,
}
