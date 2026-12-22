//! Engagement sink classification and menu labels from ui.Engagement.

const ENGAGEMENT_SINKS: &[&str] = &[
    "CSRF PoC",
    "clickjacking PoC",
    "content discovery",
    "find references",
    "find comments",
    "find scripts",
    "analyse target",
    "compare site maps",
];

pub fn is_engagement(sink: &str) -> bool {
    ENGAGEMENT_SINKS.contains(&sink)
}

pub fn needs_request(sink: &str) -> bool {
    matches!(sink, "CSRF PoC" | "clickjacking PoC")
}

pub fn label(sink: &str) -> &str {
    match sink {
        "CSRF PoC" => "Generate CSRF PoC",
        "clickjacking PoC" => "Generate clickjacking PoC",
        "content discovery" => "Discover content",
        "find references" => "Find references",
        "find comments" => "Find comments",
        "find scripts" => "Find scripts",
        "analyse target" => "Analyse target",
        "compare site maps" => "Compare site maps",
        _ => sink,
    }
}
