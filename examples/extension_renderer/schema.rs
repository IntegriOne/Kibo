//! The folder is data only. No extension names, paths or executable hooks in the renderer.
use anyhow::{Context, Result, bail, ensure};
use iced::widget::markdown;
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Read,
    path::Path,
};

pub const LIMIT: usize = 128 * 1024;
pub const MAX_PANELS: usize = 8;
pub const PAGE_SIZE: usize = 5;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    format: u16,
    api: String,
    pub id: String,
    pub name: String,
    pub version: String,
    permissions: Vec<String>,
    pub tab: Tab,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tab {
    pub id: String,
    pub title: String,
    pub views: Vec<Page>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub id: String,
    pub title: String,
    pub root: Node,
    #[serde(skip)]
    pub edited: HashSet<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Heading,
    #[default]
    Body,
    Caption,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Open { view: String },
    Adjust { target: String, by: i16 },
    Clear { target: String },
    Toggle { target: String },
}

#[derive(Clone, Debug, Default)]
pub struct Grid {
    pub query: String,
    pub page: usize,
    pub sort: Option<(usize, bool)>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Node {
    Column {
        children: Vec<Node>,
    },
    Row {
        children: Vec<Node>,
    },
    Split {
        children: Vec<Node>,
    },
    Panel {
        title: String,
        children: Vec<Node>,
    },
    When {
        target: String,
        #[serde(default)]
        equals: Option<String>,
        children: Vec<Node>,
    },
    Text {
        value: String,
        #[serde(default)]
        style: Role,
    },
    Divider {},
    Markdown {
        value: String,
        #[serde(skip)]
        items: Vec<markdown::Item>,
    },
    Button {
        id: String,
        label: String,
        action: Action,
    },
    Input {
        id: String,
        label: String,
        #[serde(default)]
        value: String,
        #[serde(skip)]
        preview: Vec<markdown::Item>,
    },
    Preview {
        target: String,
    },
    Select {
        id: String,
        label: String,
        options: Vec<String>,
        value: String,
    },
    Checkbox {
        id: String,
        label: String,
        #[serde(default)]
        checked: bool,
    },
    Number {
        id: String,
        label: String,
        value: u32,
        max: u32,
    },
    Progress {
        target: String,
    },
    Table {
        id: String,
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
        #[serde(skip)]
        state: Grid,
    },
}

impl Node {
    pub fn children(&self) -> &[Self] {
        use Node::*;
        match self {
            Column { children }
            | Row { children }
            | Split { children }
            | Panel { children, .. }
            | When { children, .. } => children,
            _ => &[],
        }
    }

    pub fn children_mut(&mut self) -> &mut [Self] {
        use Node::*;
        match self {
            Column { children }
            | Row { children }
            | Split { children }
            | Panel { children, .. }
            | When { children, .. } => children,
            _ => &mut [],
        }
    }

    fn control(&self) -> Option<(&str, &'static str)> {
        use Node::*;
        Some(match self {
            Input { id, .. } => (id, "input"),
            Select { id, .. } => (id, "select"),
            Checkbox { id, .. } => (id, "checkbox"),
            Button { id, .. } => (id, "button"),
            Number { id, .. } => (id, "number"),
            Table { id, .. } => (id, "table"),
            _ => return None,
        })
    }

    pub fn find(&self, key: &str) -> Option<&Self> {
        if self.control().is_some_and(|(id, _)| id == key) {
            return Some(self);
        }
        self.children().iter().find_map(|child| child.find(key))
    }

    pub fn find_mut(&mut self, key: &str) -> Option<&mut Self> {
        if self.control().is_some_and(|(id, _)| id == key) {
            return Some(self);
        }
        self.children_mut()
            .iter_mut()
            .find_map(|child| child.find_mut(key))
    }

    pub fn visible(&self, root: &Self) -> bool {
        match self {
            Self::When { target, equals, .. } => match (root.find(target), equals) {
                (Some(Self::Checkbox { checked, .. }), None) => *checked,
                (Some(Self::Select { value, .. }), Some(expected)) => value == expected,
                _ => false,
            },
            _ => true,
        }
    }

    pub fn visible_control(&self, root: &Self, key: &str) -> Option<&Self> {
        if !self.visible(root) {
            return None;
        }
        if self.control().is_some_and(|(id, _)| id == key) {
            return Some(self);
        }
        self.children()
            .iter()
            .find_map(|child| child.visible_control(root, key))
    }
}

fn slug(value: &str) -> bool {
    value.len() <= 40
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub fn plain(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(|c| c.is_control() || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

fn label(s: &str) -> bool {
    !s.trim().is_empty() && s.trim() == s && plain(s, 80)
}

pub fn inline_preview(s: &str) -> Vec<markdown::Item> {
    if s.matches('>').count() > 8 {
        return Vec::new();
    }
    markdown::parse(s).collect()
}

impl Manifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= LIMIT, "manifest.json exceeds 128 KiB");
        let mut m: Self = serde_json::from_slice(bytes).context("Invalid manifest.json")?;
        ensure!(
            m.format == 1 && m.api == "kibo:lab/views@1",
            "Expected format 1 and kibo:lab/views@1"
        );
        ensure!(
            m.permissions.is_empty(),
            "This preview accepts no permissions"
        );
        ensure!(
            m.id.strip_prefix("local.").is_some_and(slug),
            "Expected local.<id>"
        );
        ensure!(
            label(&m.name) && label(&m.tab.title) && slug(&m.tab.id),
            "Invalid extension or tab name"
        );
        ensure!(
            !m.tab.title.eq_ignore_ascii_case("Extensions"),
            "Reserved tab title"
        );
        ensure!(
            m.version.split('.').count() == 3
                && m.version
                    .split('.')
                    .all(|n| n.parse::<u32>().is_ok_and(|v| v.to_string() == n)),
            "Expected a numeric x.y.z version"
        );
        ensure!((1..=8).contains(&m.tab.views.len()), "Expected 1–8 views");
        let mut views = HashSet::new();
        let mut titles = HashSet::new();
        for page in &m.tab.views {
            ensure!(
                slug(&page.id) && views.insert(page.id.clone()),
                "Invalid or duplicate view ID"
            );
            ensure!(
                label(&page.title) && titles.insert(page.title.to_lowercase()),
                "Invalid or duplicate view title"
            );
        }
        let mut budget = 128;
        for page in &mut m.tab.views {
            let mut controls = HashMap::new();
            inspect(&mut page.root, 1, &mut budget, &mut controls)
                .with_context(|| format!("View {}", page.id))?;
            references(&page.root, &page.root, &controls, &views)
                .with_context(|| format!("View {}", page.id))?;
        }
        Ok(m)
    }
}

fn inspect(
    node: &mut Node,
    depth: usize,
    remaining: &mut usize,
    controls: &mut HashMap<String, &'static str>,
) -> Result<()> {
    use Node::*;
    ensure!(
        depth <= 8 && *remaining > 0,
        "Layout exceeds 8 levels or 128 nodes"
    );
    *remaining -= 1;
    if let Some((id, kind)) = node.control() {
        ensure!(
            slug(id) && controls.insert(id.to_owned(), kind).is_none(),
            "Invalid or duplicate widget ID"
        );
    }
    match node {
        Column { children } | Row { children } | When { children, .. } => {
            ensure!(!children.is_empty(), "Empty layout")
        }
        Split { children } => ensure!(children.len() == 2, "Split needs two children"),
        Panel { title, children } => ensure!(label(title) && !children.is_empty(), "Invalid panel"),
        Text { value, .. } => ensure!(plain(value, 2048), "Invalid text"),
        Markdown { value, items } => {
            ensure!(
                value.len() <= 8192 && value.lines().count() <= 128,
                "Markdown exceeds 8 KiB or 128 lines"
            );
            // Bound nesting and embedded Markdown table widths before parsing.
            ensure!(
                value.lines().all(|line| {
                    line.len() <= 1024
                        && line.bytes().filter(|b| *b == b'>').count() <= 8
                        && line.matches('|').count() <= 10
                        && line.len() - line.trim_start().len() <= 24
                }),
                "Markdown is too deeply nested or too wide"
            );
            *items = markdown::parse(value).collect();
        }
        Button { label: s, .. } | Checkbox { label: s, .. } => ensure!(label(s), "Invalid label"),
        Input {
            label: s,
            value,
            preview,
            ..
        } => {
            ensure!(label(s) && plain(value, 256), "Invalid input");
            *preview = inline_preview(value);
        }
        Select {
            label: s,
            options,
            value,
            ..
        } => {
            ensure!(
                label(s)
                    && (1..=20).contains(&options.len())
                    && options.iter().all(|v| label(v))
                    && options.iter().collect::<HashSet<_>>().len() == options.len()
                    && options.contains(value),
                "Invalid selection or options"
            );
        }
        Number {
            label: s,
            value,
            max,
            ..
        } => ensure!(
            label(s) && (1..=999_999).contains(max) && *value <= *max,
            "Invalid number or range"
        ),
        Table { columns, rows, .. } => {
            ensure!(
                (1..=8).contains(&columns.len()) && columns.iter().all(|c| label(c)),
                "Expected 1–8 named columns"
            );
            ensure!(
                rows.len() <= 500
                    && rows
                        .iter()
                        .all(|r| r.len() == columns.len() && r.iter().all(|s| plain(s, 256))),
                "Invalid cells, row width or more than 500 rows"
            );
        }
        Divider {} | Progress { .. } | Preview { .. } => {}
    }
    for child in node.children_mut() {
        inspect(child, depth + 1, remaining, controls)?;
    }
    Ok(())
}

// Second pass allows forward references but never reaches into another view.
fn references(
    node: &Node,
    root: &Node,
    controls: &HashMap<String, &'static str>,
    views: &HashSet<String>,
) -> Result<()> {
    for child in node.children() {
        references(child, root, controls, views)?;
    }
    let (key, expected) = match node {
        Node::Button {
            action: Action::Open { view },
            ..
        } => {
            ensure!(views.contains(view), "Unknown view {view}");
            return Ok(());
        }
        Node::Button {
            action: Action::Clear { target },
            ..
        }
        | Node::Preview { target } => (target, "input"),
        Node::Button {
            action: Action::Adjust { target, .. },
            ..
        }
        | Node::Progress { target } => (target, "number"),
        Node::When {
            target,
            equals: Some(value),
            ..
        } => {
            ensure!(
                matches!(root.find(target), Some(Node::Select {options, ..}) if options.contains(value)),
                "Expected a declared option of {target}"
            );
            return Ok(());
        }
        Node::Button {
            action: Action::Toggle { target },
            ..
        }
        | Node::When { target, .. } => (target, "checkbox"),
        _ => return Ok(()),
    };
    if controls.get(key).copied() != Some(expected) {
        bail!("Expected {expected} target {key}");
    }
    Ok(())
}

pub fn read(folder: &Path) -> Result<Vec<u8>> {
    let dir = fs::symlink_metadata(folder).context("Can't read the folder")?;
    ensure!(
        dir.is_dir() && !redirects(&dir),
        "Select a regular local folder"
    );
    let path = folder.join("manifest.json");
    let meta = fs::symlink_metadata(&path).context("Missing manifest.json")?;
    ensure!(
        meta.is_file() && !redirects(&meta),
        "Select a regular manifest.json file"
    );
    let file = fs::File::open(&path)?;
    ensure!(file.metadata()?.is_file(), "Invalid manifest.json file");
    let mut bytes = Vec::new();
    file.take(LIMIT as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= LIMIT, "manifest.json exceeds 128 KiB");
    Ok(bytes)
}

fn redirects(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}
