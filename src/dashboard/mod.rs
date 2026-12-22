use crate::Project;
use std::collections::HashSet;

pub mod activity;
pub mod api_definition_panel;
pub mod api_details_panel;
pub mod application_login_panel;
pub mod crawl_graph;
pub mod dashboard_tool;
pub mod new_scan_wizard;
pub mod page_image;
pub mod scan_config_panel;
pub mod session_check_dialog;

pub struct Summary {
    pub exchanges: usize,
    pub origins: usize,
    pub bookmarks: usize,
    pub findings: usize,
    pub error_responses: usize,
}

impl Project {
    pub fn dashboard_summary(&self) -> Summary {
        let mut origins = HashSet::new();
        let mut bookmarks = 0;
        let mut error_responses = 0;
        for entry in &self.entries {
            origins.insert(entry.origin());
            bookmarks += usize::from(entry.annotation.is_some());
            error_responses += usize::from((400..600).contains(&entry.status));
        }
        Summary {
            exchanges: self.entries.len(),
            origins: origins.len(),
            bookmarks,
            findings: self.findings_count(),
            error_responses,
        }
    }
}
