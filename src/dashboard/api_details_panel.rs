//! Read-only definition summary from dashboard.ApiDetailsPanel.
use crate::{Result, core::save_local_with, report::export::csv};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub method: String,
    pub path: String,
    pub summary: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiDetailsPanel {
    pub source: String,
    pub base: String,
    pub endpoints: Vec<Endpoint>,
}

/// Column used to order a view of imported endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointColumn {
    Method,
    Path,
    Summary,
}

impl ApiDetailsPanel {
    pub const COLUMNS: [&'static str; 3] = ["Method", "Path", "Summary"];

    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    /// Returns a row by its index in the imported definition.
    pub fn endpoint(&self, index: usize) -> Option<&Endpoint> {
        self.endpoints.get(index)
    }

    /// Finds rows by case-insensitive text in any column. Results contain source
    /// indices; sorting never changes the definition or reassigns a selection.
    pub fn filtered_rows(&self, query: &str, sort: Option<(EndpointColumn, bool)>) -> Vec<usize> {
        let query = query.trim().to_lowercase();
        let mut rows: Vec<_> = self
            .endpoints
            .iter()
            .enumerate()
            .filter_map(|(index, e)| {
                (query.is_empty()
                    || [&e.method, &e.path, &e.summary]
                        .iter()
                        .any(|value| value.to_lowercase().contains(&query)))
                .then_some(index)
            })
            .collect();
        if let Some((column, descending)) = sort {
            let key = |index: usize| match column {
                EndpointColumn::Method => &self.endpoints[index].method,
                EndpointColumn::Path => &self.endpoints[index].path,
                EndpointColumn::Summary => &self.endpoints[index].summary,
            };
            rows.sort_by(|&a, &b| {
                let order = key(a).cmp(key(b));
                if descending { order.reverse() } else { order }
            });
        }
        rows
    }

    /// Writes selected source rows in the supplied order as spreadsheet-safe CSV.
    ///
    /// # Errors
    /// Fails for invalid source indices or if the bounded file cannot be written.
    pub fn export_csv(&self, path: &Path, rows: &[usize]) -> Result<()> {
        save_local_with(path, |out| {
            writeln!(out, "{}", Self::COLUMNS.join(","))?;
            for &index in rows {
                let row = self.endpoint(index).ok_or("invalid API endpoint row")?;
                writeln!(
                    out,
                    "{},{},{}",
                    csv(&row.method),
                    csv(&row.path),
                    csv(&row.summary)
                )?;
            }
            Ok(())
        })
    }

    pub fn summary_line(&self) -> String {
        let mut summary = format!("{} endpoint(s) from {}", self.endpoints.len(), self.source);
        if !self.base.is_empty() {
            summary.push_str(", base URL ");
            summary.push_str(&self.base);
        }
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filtered_sort_keeps_source_indices_for_selection_and_csv() {
        let details = super::super::api_definition_panel::parse(
            r#"{"openapi":"3.0.0","paths":{"/zebra":{"get":{"summary":"List, zebras"}},"/axolotl":{"get":{"summary":"=List axolotls"}},"/other":{"post":{}}}}"#,
            "animals.json",
        )
        .unwrap();
        let rows = details.filtered_rows(" GET ", Some((EndpointColumn::Path, false)));
        assert_eq!(rows, [1, 0]);
        assert_eq!(details.endpoint(rows[0]).unwrap().path, "/axolotl");
        assert!(details.endpoint(3).is_none());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("endpoints.csv");
        details.export_csv(&path, &rows).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            before,
            "Method,Path,Summary\nGET,/axolotl,'=List axolotls\nGET,/zebra,\"List, zebras\"\n"
        );
        assert!(details.export_csv(&path, &[0, 3]).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }
}
