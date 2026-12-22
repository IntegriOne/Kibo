//! Built-in and custom wordlist chooser for SimpleListGenerator (from `intruder.ListChoices`).

use crate::intruder::sqli::sql_catalogue::{NamedList, SqlCatalogue};
use std::path::{Path, PathBuf};

pub const FIRST_ROW: &str = "Add from list...";
pub const SQL_HEADER: &str = "SQL injection detection";

const BUILT_IN: &[(&str, &[&str])] = &[
    (
        "Short words",
        &["a", "b", "c", "d", "e", "f", "g", "test", "foo", "bar"],
    ),
    (
        "Common directories",
        &[
            "admin", "api", "assets", "backup", "cgi-bin", "config", "css", "images", "js", "logs",
            "private", "public", "static", "tmp", "uploads",
        ],
    ),
    (
        "Common filenames",
        &[
            "index.html",
            "index.php",
            "login.php",
            "admin.php",
            "config.php",
            "web.config",
            ".env",
            ".git/HEAD",
            "robots.txt",
            "sitemap.xml",
            "backup.zip",
        ],
    ),
    (
        "HTTP methods",
        &[
            "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT",
        ],
    ),
    (
        "Fuzzing - quick",
        &[
            "'", "\"", "<script>", "../", "..\\", "%00", "${7*7}", "{{7*7}}", "|id", ";id", "`id`",
        ],
    ),
];

const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0",
    "curl/8.5.0",
    "python-requests/2.31.0",
    "Googlebot/2.1",
    "Wget/1.21",
];

#[derive(Debug, Clone)]
enum ChoiceSource {
    None,
    Static(&'static [&'static str]),
    Numbers0To99,
    File(PathBuf),
    Sql(NamedList),
}

/// One row in the "Add from list..." dropdown.
#[derive(Debug, Clone)]
pub struct ListChoice {
    pub name: String,
    pub warns: bool,
    source: ChoiceSource,
}

impl ListChoice {
    pub fn header(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            warns: false,
            source: ChoiceSource::None,
        }
    }

    pub fn adds(&self) -> bool {
        !matches!(self.source, ChoiceSource::None)
    }

    pub fn load(&self, limit: usize) -> Result<Vec<String>, String> {
        match &self.source {
            ChoiceSource::None => Ok(Vec::new()),
            ChoiceSource::Static(items) => {
                Ok(items.iter().take(limit).map(|s| (*s).to_string()).collect())
            }
            ChoiceSource::Numbers0To99 => Ok((0..100).take(limit).map(|n| n.to_string()).collect()),
            ChoiceSource::File(path) => {
                crate::intruder::simple_list_generator::read_payload_file(path)
                    .map(|lines| lines.into_iter().take(limit).collect())
            }
            ChoiceSource::Sql(list) => Ok(list.items(limit)),
        }
    }
}

/// Builds the full list of choices offered by the dropdown.
pub fn offered(custom_dir: Option<&Path>, sql: &SqlCatalogue) -> Vec<ListChoice> {
    let mut out = vec![ListChoice::header(FIRST_ROW)];

    if let Some(dir) = custom_dir.filter(|d| d.is_dir()) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut files: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_file() && !is_hidden_file(p))
                .collect();
            files.sort();
            for file in files {
                let raw_name = file.file_name().and_then(|n| n.to_str()).unwrap_or("list");
                let name = raw_name
                    .strip_suffix(".txt")
                    .or_else(|| raw_name.strip_suffix(".lst"))
                    .or_else(|| raw_name.strip_suffix(".list"))
                    .unwrap_or(raw_name)
                    .to_string();
                out.push(ListChoice {
                    name,
                    warns: false,
                    source: ChoiceSource::File(file),
                });
            }
        }
    } else {
        for &(name, items) in BUILT_IN {
            out.push(ListChoice {
                name: name.to_string(),
                warns: false,
                source: ChoiceSource::Static(items),
            });
        }
        out.push(ListChoice {
            name: "Numbers 0-99".to_string(),
            warns: false,
            source: ChoiceSource::Numbers0To99,
        });
        out.push(ListChoice {
            name: "User agents".to_string(),
            warns: false,
            source: ChoiceSource::Static(USER_AGENTS),
        });
    }

    out.push(ListChoice::header(SQL_HEADER));
    for list in sql.lists() {
        out.push(ListChoice {
            name: list.name.clone(),
            warns: true,
            source: ChoiceSource::Sql(list),
        });
    }
    out
}

fn is_hidden_file(path: &Path) -> bool {
    if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with('.'))
    {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
        if let Ok(meta) = std::fs::metadata(path) {
            return (meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN) != 0;
        }
    }
    false
}
