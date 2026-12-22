//! HTML finding view from ui.Advisory.
use crate::core::{
    classifications::{self, Entry},
    issue::Issue,
    settings::Settings,
};
use std::fmt::Write;

pub const COLLAPSED: usize = 5;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    Full,
    Compact,
    Body,
}
#[derive(Clone, Copy)]
pub struct Evidence {
    pub grouped: bool,
    pub expanded: bool,
}
impl Default for Evidence {
    fn default() -> Self {
        Self {
            grouped: true,
            expanded: false,
        }
    }
}
impl Evidence {
    pub fn read(settings: &Settings) -> Self {
        Self {
            grouped: settings.get("ui.issueEvidence", "grouped") != "ungrouped",
            expanded: settings.get_bool("ui.expandEvidence", false),
        }
    }
}

fn excerpt(s: &str) -> String {
    let mut remaining = 2000usize;
    for (idx, c) in s.char_indices() {
        if c.len_utf16() > remaining {
            return format!("{}...", &s[..idx]);
        }
        remaining -= c.len_utf16();
    }
    s.into()
}

pub fn esc(s: &str) -> String {
    html_escape::encode_double_quoted_attribute(s).into_owned()
}

fn web(s: &str) -> bool {
    (s.starts_with("http://") || s.starts_with("https://"))
        && url::Url::parse(s).is_ok_and(|url| url.has_host())
}

enum Section {
    Evidence {
        heading: String,
        location: Option<String>,
        sample: String,
    },
    Locations {
        total: usize,
        shown: Vec<String>,
    },
    Text(&'static str, String),
    Links(&'static str, Vec<Entry>),
}
pub struct Advisory {
    title: Option<String>,
    rows: Vec<(&'static str, String)>,
    sections: Vec<Section>,
}

impl Advisory {
    pub fn new(issue: &Issue, layout: Layout, prefs: Evidence) -> Self {
        let d = issue.details();
        let host = d.service.as_ref().map(|s| s.url()).unwrap_or_default();
        let full = layout == Layout::Full;
        let severity = if issue.false_positive {
            format!("False positive (reported as {})", d.severity.label())
        } else {
            d.severity.label().into()
        };
        let mut rows = vec![
            ("Severity", severity),
            ("Confidence", d.confidence.label().to_owned()),
        ];
        let count = issue.location_count();
        if full {
            rows.push(("Host", host.clone()));
            let mut path = d.path.clone();
            if count > 1 {
                write!(path, "  (+{} more below)", count - 1).unwrap();
            }
            rows.push(("Path", path));
        } else if d.service.is_some() {
            rows.push(("URL", format!("{host}{}", d.path)));
        }
        if let Some(p) = d.param.as_ref().filter(|p| !p.trim().is_empty()) {
            rows.push(("Parameter", p.clone()));
        }
        if let Some(check) = &d.check {
            rows.push(("Raised by", format!("custom check {check}")));
        }
        if d.module_id > 0 {
            rows.push(("Module", d.module_id.to_string()));
        }

        let mut sections = Vec::new();
        let mut sample = if d.evidence.trim().is_empty() {
            String::new()
        } else {
            excerpt(&d.evidence)
        };
        if full && count > 1 {
            let urls = issue.locations().into_iter().map(|s| format!("{host}{s}"));
            if prefs.grouped {
                let n = if prefs.expanded { count } else { COLLAPSED };
                sections.push(Section::Locations {
                    total: count,
                    shown: urls.take(n).collect(),
                });
            } else {
                for (idx, url) in urls.enumerate() {
                    // The sample was captured only at the first location.
                    sections.push(Section::Evidence {
                        heading: format!("Evidence {}", idx + 1),
                        location: Some(url),
                        sample: std::mem::take(&mut sample),
                    });
                }
            }
        }
        if !sample.is_empty() {
            sections.push(Section::Evidence {
                heading: "Evidence".into(),
                location: None,
                sample,
            });
        }
        for (label, text) in [
            ("Issue detail", &d.detail),
            ("Issue description", &d.background),
            ("Issue remediation", &d.remediation),
        ] {
            if !text.trim().is_empty() {
                sections.push(Section::Text(label, text.clone()));
            }
        }
        let refs: Vec<_> = classifications::references(issue)
            .into_iter()
            .map(|s| Entry {
                label: s.into(),
                link: s.into(),
            })
            .collect();
        for (title, entries) in [
            ("References", refs),
            ("Vulnerability classifications", classifications::of(issue)),
        ] {
            if !entries.is_empty() {
                sections.push(Section::Links(title, entries));
            }
        }
        Self {
            title: (layout != Layout::Body).then(|| d.title.clone()),
            rows,
            sections,
        }
    }
    fn more(n: usize) -> String {
        format!("and {n} more. Settings > Display > Issues lists them all.")
    }

    pub fn render(&self, text: [u8; 3], background: [u8; 3]) -> String {
        fn hex(c: [u8; 3]) -> String {
            format!("#{:02X}{:02X}{:02X}", c[0], c[1], c[2])
        }
        let mut out = format!(
            "<html><body style='font-family:sans-serif;font-size:11px;padding:6px;overflow-wrap:anywhere;color:{}'>",
            hex(text)
        );
        if let Some(title) = &self.title {
            write!(out, "<h2>{}</h2>", esc(title)).unwrap();
        }
        out.push_str("<table>");
        for (key, value) in &self.rows {
            write!(
                out,
                "<tr><td valign='top'>{key}:</td><td>{}</td></tr>",
                esc(value)
            )
            .unwrap();
        }
        out.push_str("</table><hr>");
        for section in &self.sections {
            match section {
                Section::Evidence {
                    heading,
                    location,
                    sample,
                } => {
                    write!(out, "<h3>{}</h3>", esc(heading)).unwrap();
                    if let Some(url) = location {
                        write!(out, "<div>{}</div>", esc(url)).unwrap();
                    }
                    if !sample.is_empty() {
                        write!(
                            out,
                            "<div style='font-family:monospace;background:{};padding:6px'>{}</div>",
                            hex(background),
                            esc(sample).replace('\n', "<br>")
                        )
                        .unwrap();
                    }
                }
                Section::Locations { total, shown } => {
                    write!(out, "<h3>Affected locations ({total})</h3><ul>").unwrap();
                    for url in shown {
                        write!(out, "<li>{}</li>", esc(url)).unwrap();
                    }
                    out.push_str("</ul>");
                    if shown.len() < *total {
                        write!(out, "<div>{}</div>", esc(&Self::more(*total - shown.len())))
                            .unwrap();
                    }
                }
                Section::Text(label, body) => {
                    write!(
                        out,
                        "<h3>{label}</h3><div>{}</div>",
                        esc(body).replace('\n', "<br>")
                    )
                    .unwrap();
                }
                Section::Links(title, links) => {
                    write!(out, "<h3>{title}</h3><ul>").unwrap();
                    for e in links {
                        if web(&e.link) {
                            write!(
                                out,
                                "<li><a href=\"{}\">{}</a></li>",
                                esc(&e.link),
                                esc(&e.label)
                            )
                            .unwrap();
                        } else {
                            write!(out, "<li>{}</li>", esc(&e.label)).unwrap();
                        }
                    }
                    out.push_str("</ul>");
                }
            }
        }
        out.push_str("</body></html>");
        out
    }
}
