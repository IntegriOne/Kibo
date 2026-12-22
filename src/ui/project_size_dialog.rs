//! Project size by tool and findings from ui.ProjectSizeDialog.
use crate::core::{issue::Issue, log_entry::lock, message_store::MessageStore};
use std::{collections::HashMap, io, path::Path};

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Row {
    pub what: String,
    pub count: usize,
    pub header_bytes: u64,
    pub body_bytes: u64,
}
impl Row {
    pub fn total(&self) -> u64 {
        self.header_bytes + self.body_bytes
    }
}

pub fn rows(store: &MessageStore, issues: &[Issue]) -> io::Result<Vec<Row>> {
    let mut result = Vec::<Row>::new();
    let mut by_tool = HashMap::new();
    for entry in store.all() {
        let item = lock(&entry)?;
        let tool = &item.meta.tool;
        let i = *by_tool.entry(tool.clone()).or_insert_with(|| {
            result.push(Row {
                what: format!("{tool} history"),
                ..Default::default()
            });
            result.len() - 1
        });
        let row = &mut result[i];
        let (headers, body) = item.original_response_sizes()?;
        row.count += 1;
        row.header_bytes += item.request_info().header_bytes as u64
            + item.response_info().header_bytes as u64
            + headers as u64;
        row.body_bytes +=
            item.request_body_bytes() as u64 + item.response_body_bytes() as u64 + body as u64;
    }
    let mut findings = Row {
        what: "findings".into(),
        count: issues.len(),
        ..Default::default()
    };
    for issue in issues {
        let details = issue.details();
        for message in [&details.request, &details.response].into_iter().flatten() {
            findings.header_bytes += message.body_offset() as u64;
            findings.body_bytes += message.body().len() as u64;
        }
    }
    result.push(findings);
    Ok(result)
}
pub fn human(bytes: u64) -> String {
    match bytes {
        0..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{:.1} KB", bytes as f64 / 1024.0),
        1_048_576..1_073_741_824 => format!("{:.1} MB", bytes as f64 / 1_048_576.0),
        _ => format!("{:.2} GB", bytes as f64 / 1_073_741_824.0),
    }
}

pub struct ProjectSizeDialog {
    rows: Vec<Row>,
    note: String,
}
impl ProjectSizeDialog {
    pub fn new(
        store: &MessageStore,
        issues: &[Issue],
        project: Option<&Path>,
        keep_audit_bodies: bool,
    ) -> io::Result<Self> {
        let rows = rows(store, issues)?;
        let total = human(rows.iter().map(Row::total).sum());
        let file = match project {
            None => "This session has not been saved as a project.".to_owned(),
            Some(path) => {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                let size = human(path.metadata()?.len());
                format!("{name} uses {size} on disk.")
            }
        };
        let policy = if keep_audit_bodies {
            "The project keeps audit response bodies."
        } else {
            "The project omits audit response bodies. Findings retain their full copies."
        };
        let note = format!(
            "Uncompressed messages use {total}. {file} {policy} To reduce the size, save a copy with in-scope items only or fewer tools."
        );
        Ok(Self { rows, note })
    }
}
