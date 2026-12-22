//! Form values and legacy table cell encodings from ui.FormState.
use std::collections::BTreeMap;

pub const SKIP: &str = "opensuite.formState.skip";
const SEP: char = '\u{1f}';
const ROW: char = '\u{1e}';
const COLUMN: char = '\u{1d}';

/// A properties map, with escapes handled by the file reader/writer.
pub type Properties = BTreeMap<String, String>;

#[derive(Clone, Debug, PartialEq)]
pub enum Cell {
    Null,
    Boolean(bool),
    Integer(i32),
    Text(String),
}
#[derive(Clone, Debug, PartialEq)]
pub enum Spinner {
    Integer(i32),
    Long(i64),
    Double(f64),
    Text(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Control {
    /// Includes passwords, read-only values, and excluded subtrees. No value is supplied.
    Skip,
    Group(Vec<Node>),
    Text(String),
    Toggle {
        checked: bool,
        radio: bool,
    },
    Combo {
        index: i32,
        items: usize,
        editor: Option<String>,
    },
    Spinner(Spinner),
    Table {
        columns: usize,
        rows: Vec<Vec<Cell>>,
    },
}
#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    /// The Swing class name keeps property keys stable during migration.
    pub class: String,
    pub control: Control,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    SetText(String),
    Click,
    Choose(usize),
    Edit(String),
    Spin(Spinner),
    ReplaceRows(Vec<Vec<Cell>>),
}

/// Build a fresh tree after each pass. Dispatch clicks through the same handler
/// as user input so dependent controls can be rebuilt. Ignore stale keys.
pub trait Form {
    fn snapshot(&self) -> Node;
    fn dispatch(&mut self, key: &str, change: Change);
}

pub fn rows(data: &[Vec<Cell>], columns: usize) -> String {
    let mut out = String::new();
    for (r, row) in data.iter().enumerate() {
        if r > 0 {
            out.push(ROW);
        }
        for column in 0..columns {
            if column > 0 {
                out.push(COLUMN);
            }
            match row.get(column).unwrap_or(&Cell::Null) {
                Cell::Null => out.push('n'),
                Cell::Boolean(v) => out.push_str(if *v { "btrue" } else { "bfalse" }),
                Cell::Integer(n) => {
                    out.push('i');
                    out.push_str(&n.to_string());
                }
                Cell::Text(value) => {
                    out.push('s');
                    out.push_str(value);
                }
            }
        }
    }
    out
}
pub fn set_rows(text: &str, columns: usize) -> Vec<Vec<Cell>> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split(ROW)
        .map(|row| {
            let mut cells = row.split(COLUMN);
            (0..columns)
                .map(|_| {
                    let mut cell = cells.next().unwrap_or_default().chars();
                    let kind = cell.next();
                    let body = cell.as_str();
                    match kind {
                        Some('b') => Cell::Boolean(body.eq_ignore_ascii_case("true")),
                        Some('i') => body
                            .parse()
                            .map(Cell::Integer)
                            .unwrap_or_else(|_| Cell::Text(body.into())),
                        Some('n') | None => Cell::Null,
                        _ => Cell::Text(body.into()),
                    }
                })
                .collect()
        })
        .collect()
}

impl Control {
    fn encode(&self) -> Option<String> {
        Some(match self {
            Self::Skip | Self::Group(_) => return None,
            Self::Text(text) => format!("T{text}"),
            Self::Toggle { checked, .. } => {
                if *checked {
                    "B1".into()
                } else {
                    "B0".into()
                }
            }
            Self::Combo { index, editor, .. } => {
                format!("C{index}{SEP}{}", editor.as_deref().unwrap_or_default())
            }
            Self::Spinner(value) => match value {
                Spinner::Integer(v) => format!("S{v}"),
                Spinner::Long(v) => format!("S{v}"),
                Spinner::Double(v) => format!("S{v:?}"),
                Spinner::Text(v) => format!("S{v}"),
            },
            Self::Table {
                columns,
                rows: data,
            } => format!("R{}", rows(data, *columns)),
        })
    }
    fn change(&self, value: &str) -> Option<Change> {
        if self.encode().as_deref() == Some(value) {
            return None;
        }
        match self {
            Self::Skip | Self::Group(_) => None,
            Self::Text(_) => Some(Change::SetText(value.strip_prefix('T')?.into())),
            Self::Toggle { radio, checked } => {
                let want = value.strip_prefix('B')? == "1";
                (want != *checked && (want || !*radio)).then_some(Change::Click)
            }
            Self::Combo {
                index,
                items,
                editor,
            } => {
                let (position, text) = value.strip_prefix('C')?.split_once(SEP)?;
                let target = position.parse::<i32>().ok()?;
                if target < 0 {
                    editor
                        .as_ref()
                        .filter(|s| s.as_str() != text)
                        .map(|_| Change::Edit(text.into()))
                } else {
                    (target != *index && (target as usize) < *items)
                        .then_some(Change::Choose(target as usize))
                }
            }
            Self::Spinner(current) => {
                let text = value.strip_prefix('S')?;
                let next = match current {
                    Spinner::Integer(_) => Spinner::Integer(text.parse().ok()?),
                    Spinner::Long(_) => Spinner::Long(text.parse().ok()?),
                    Spinner::Double(_) => Spinner::Double(text.parse().ok()?),
                    Spinner::Text(_) => Spinner::Text(text.into()),
                };
                (&next != current).then_some(Change::Spin(next))
            }
            Self::Table { columns, .. } => Some(Change::ReplaceRows(set_rows(
                value.strip_prefix('R')?,
                *columns,
            ))),
        }
    }
}

fn walk(node: &Node, path: &str, visit: &mut impl FnMut(String, &Control)) {
    match &node.control {
        Control::Skip => {}
        Control::Group(children) => {
            for (i, child) in children.iter().enumerate() {
                walk(child, &format!("{path}{i}/"), visit);
            }
        }
        value => visit(format!("{path}{}", node.class), value),
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FormState(Properties);
impl FormState {
    pub fn capture(root: &Node) -> Self {
        let mut state = Properties::new();
        walk(root, "", &mut |key, control| {
            if let Some(value) = control.encode() {
                state.insert(key, value);
            }
        });
        Self(state)
    }
    pub fn apply(&self, form: &mut impl Form) {
        for _ in 0..4 {
            let root = form.snapshot();
            walk(&root, "", &mut |key, control| {
                if let Some(change) = self.0.get(&key).and_then(|value| control.change(value)) {
                    form.dispatch(&key, change);
                }
            });
        }
    }
    pub fn to_properties(&self) -> Properties {
        self.0.clone()
    }
    pub fn from_properties(properties: Properties) -> Self {
        Self(properties)
    }
}
