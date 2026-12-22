//! Gray-box source route mapper (8 ecosystems), file risk scoring per
//! [`BugClass`], and verbatim evidence canonicalization (`canonicalize_evidence`).
//!
//! Modeled on OpenHack's `source_map.py`, `source_hints.py`, and
//! `scanner.ts::canonicalizeEvidence()`.

use super::bug_matrix::{BugClass, TargetTestMatrix};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const MAX_FILES: usize = 4_000;
const MAX_TOTAL_BYTES: usize = 48 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 256 * 1024;

static JS_ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:app|router|server|fastify|koa|hono)\.(get|post|put|patch|delete|all)\(\s*["'`]([^"'`]+)["'`]"#)
        .expect("valid regex")
});
static PY_ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)@\w+\.(get|post|put|patch|delete|route|api_route)\(\s*["']([^"']+)["']"#)
        .expect("valid regex")
});
static DJANGO_ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:re_)?path\(\s*r?["']([^"']+)["']"#).expect("valid regex")
});
static RAILS_ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*(get|post|put|patch|delete|match)\s+["']?([/\w:.\-{}]+)"#)
        .expect("valid regex")
});
static SPRING_ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?["']([^"']+)["']"#)
        .expect("valid regex")
});
static LARAVEL_ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"Route::(get|post|put|patch|delete|any|match)\(\s*["']([^"']+)["']"#)
        .expect("valid regex")
});
static GO_ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|HandleFunc|Handle)\(\s*["']([^"']+)["']"#)
        .expect("valid regex")
});

const EXCLUDED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".svelte-kit",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".ssh",
    ".aws",
];

fn is_secret_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with(".env")
        || lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
        || lower.starts_with("credentials")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".keystore")
}

fn is_supported_ext(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some(
            "ts" | "tsx"
                | "js"
                | "jsx"
                | "mjs"
                | "cjs"
                | "svelte"
                | "py"
                | "rb"
                | "java"
                | "kt"
                | "php"
                | "go"
                | "rs"
                | "sql"
        )
    )
}

/// Immutable in-memory snapshot of a local source directory with SHA-256 hash.
#[derive(Clone, Debug)]
pub struct SourceSnapshot {
    pub root: PathBuf,
    pub files: BTreeMap<String, String>,
    pub source_hash: String,
    pub total_bytes: usize,
    pub skipped: usize,
    pub limited: bool,
}

impl SourceSnapshot {
    /// Captures regular, non-secret UTF-8 source files inside `root`, rejecting
    /// symlinks so traversal never escapes the directory.
    pub fn capture(root: impl AsRef<Path>) -> Result<Self, String> {
        let root = root
            .as_ref()
            .canonicalize()
            .map_err(|e| format!("source_map: invalid root directory: {e}"))?;
        if !root.is_dir() {
            return Err("source_map: path is not a directory".to_owned());
        }
        let mut files = BTreeMap::new();
        let mut total_bytes = 0usize;
        let mut skipped = 0usize;
        let mut limited = false;
        let mut stack = vec![root.clone()];

        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                skipped += 1;
                continue;
            };
            let mut list: Vec<_> = entries.flatten().collect();
            list.sort_by_key(|e| e.file_name());
            for entry in list {
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    skipped += 1;
                    continue;
                };
                if meta.file_type().is_symlink() {
                    skipped += 1;
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if meta.is_dir() {
                    if EXCLUDED_DIRS.contains(&name.as_str()) {
                        skipped += 1;
                        continue;
                    }
                    stack.push(path);
                    continue;
                }
                if !meta.is_file() || is_secret_filename(&name) || !is_supported_ext(&path) {
                    skipped += 1;
                    continue;
                }
                if meta.len() > MAX_FILE_BYTES
                    || files.len() >= MAX_FILES
                    || total_bytes + (meta.len() as usize) > MAX_TOTAL_BYTES
                {
                    skipped += 1;
                    limited = true;
                    continue;
                }
                let Ok(bytes) = fs::read(&path) else {
                    skipped += 1;
                    continue;
                };
                let Ok(text) = String::from_utf8(bytes) else {
                    skipped += 1;
                    continue;
                };
                let Ok(rel) = path.strip_prefix(&root) else {
                    skipped += 1;
                    continue;
                };
                let rel_key = rel.to_string_lossy().replace('\\', "/");
                total_bytes += text.len();
                files.insert(rel_key, text);
            }
        }

        let mut hasher = Sha256::new();
        for (path, body) in &files {
            hasher.update(path.as_bytes());
            hasher.update([0]);
            hasher.update(body.as_bytes());
            hasher.update([0]);
        }
        Ok(Self {
            root,
            files,
            source_hash: hex::encode(hasher.finalize()),
            total_bytes,
            skipped,
            limited,
        })
    }

    pub fn from_in_memory(files: BTreeMap<String, String>) -> Self {
        let mut hasher = Sha256::new();
        let mut total_bytes = 0usize;
        for (path, body) in &files {
            total_bytes += body.len();
            hasher.update(path.as_bytes());
            hasher.update([0]);
            hasher.update(body.as_bytes());
            hasher.update([0]);
        }
        Self {
            root: PathBuf::from("<memory>"),
            files,
            source_hash: hex::encode(hasher.finalize()),
            total_bytes,
            skipped: 0,
            limited: false,
        }
    }
}

/// One extracted backend route with ecosystem label and source file provenance.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MappedRoute {
    pub ecosystem: String,
    pub method: String,
    pub path: String,
    pub file: String,
}

fn normalize_route_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "/".to_owned()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Extracts routes across 8 ecosystems: Next.js, SvelteKit, JS/TS
/// (Express/Fastify/Koa/Hono), Python (Flask/FastAPI/Django), Ruby on Rails,
/// Java/Kotlin Spring, PHP Laravel, and Go.
pub fn extract_routes(snapshot: &SourceSnapshot) -> Vec<MappedRoute> {
    let mut routes = BTreeSet::new();
    for (rel, body) in &snapshot.files {
        // 1. Next.js app/pages router
        if let Some(after_app) = rel.strip_prefix("app/").or_else(|| rel.strip_prefix("src/app/")) {
            if after_app.ends_with("/route.ts")
                || after_app.ends_with("/route.js")
                || after_app == "route.ts"
                || after_app == "route.js"
            {
                let dir = after_app.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                let route = format!("/{}", dir.replace('[', "{").replace(']', "}"));
                let mut found_method = false;
                for verb in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] {
                    if body.contains(&format!("function {verb}"))
                        || body.contains(&format!("const {verb}"))
                    {
                        routes.insert(MappedRoute {
                            ecosystem: "nextjs".into(),
                            method: verb.into(),
                            path: route.clone(),
                            file: rel.clone(),
                        });
                        found_method = true;
                    }
                }
                if !found_method {
                    routes.insert(MappedRoute {
                        ecosystem: "nextjs".into(),
                        method: "GET".into(),
                        path: route,
                        file: rel.clone(),
                    });
                }
            }
        }
        // 2. SvelteKit routes
        if let Some(after) = rel.strip_prefix("src/routes/")
            && (after.ends_with("+server.ts")
                || after.ends_with("+server.js")
                || after.ends_with("+page.server.ts")
                || after.ends_with("+page.svelte"))
        {
            let dir = after.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            let route = format!("/{}", dir.replace('[', "{").replace(']', "}"));
            routes.insert(MappedRoute {
                ecosystem: "sveltekit".into(),
                method: "GET".into(),
                path: route,
                file: rel.clone(),
            });
        }
        // 3. JS/TS Express/Fastify/Koa/Hono
        if rel.ends_with(".js") || rel.ends_with(".ts") || rel.ends_with(".mjs") || rel.ends_with(".cjs") {
            for cap in JS_ROUTE_RE.captures_iter(body) {
                let m = cap.get(1).map(|x| x.as_str().to_ascii_uppercase()).unwrap_or_default();
                let p = cap.get(2).map(|x| normalize_route_path(x.as_str())).unwrap_or_default();
                routes.insert(MappedRoute {
                    ecosystem: "js".into(),
                    method: if m == "ALL" { "GET".into() } else { m },
                    path: p,
                    file: rel.clone(),
                });
            }
        }
        // 4. Python Flask / FastAPI / Django
        if rel.ends_with(".py") {
            for cap in PY_ROUTE_RE.captures_iter(body) {
                let m = cap.get(1).map(|x| x.as_str().to_ascii_uppercase()).unwrap_or_default();
                let p = cap.get(2).map(|x| normalize_route_path(x.as_str())).unwrap_or_default();
                routes.insert(MappedRoute {
                    ecosystem: "python".into(),
                    method: if matches!(m.as_str(), "ROUTE" | "API_ROUTE") { "GET".into() } else { m },
                    path: p,
                    file: rel.clone(),
                });
            }
            if rel.ends_with("urls.py") {
                for cap in DJANGO_ROUTE_RE.captures_iter(body) {
                    let p = cap.get(1).map(|x| normalize_route_path(x.as_str().trim_matches(['^', '$']))).unwrap_or_default();
                    routes.insert(MappedRoute {
                        ecosystem: "django".into(),
                        method: "GET".into(),
                        path: p,
                        file: rel.clone(),
                    });
                }
            }
        }
        // 5. Ruby on Rails
        if rel.ends_with("routes.rb") {
            for cap in RAILS_ROUTE_RE.captures_iter(body) {
                let m = cap.get(1).map(|x| x.as_str().to_ascii_uppercase()).unwrap_or_default();
                let p = cap.get(2).map(|x| normalize_route_path(x.as_str())).unwrap_or_default();
                routes.insert(MappedRoute {
                    ecosystem: "rails".into(),
                    method: if m == "MATCH" { "GET".into() } else { m },
                    path: p,
                    file: rel.clone(),
                });
            }
        }
        // 6. Java / Kotlin Spring
        if rel.ends_with(".java") || rel.ends_with(".kt") {
            for cap in SPRING_ROUTE_RE.captures_iter(body) {
                let m = cap.get(1).map(|x| x.as_str().to_ascii_uppercase()).unwrap_or_default();
                let p = cap.get(2).map(|x| normalize_route_path(x.as_str())).unwrap_or_default();
                routes.insert(MappedRoute {
                    ecosystem: "spring".into(),
                    method: if m == "REQUEST" { "GET".into() } else { m },
                    path: p,
                    file: rel.clone(),
                });
            }
        }
        // 7. PHP Laravel
        if rel.ends_with(".php") && rel.contains("routes/") {
            for cap in LARAVEL_ROUTE_RE.captures_iter(body) {
                let m = cap.get(1).map(|x| x.as_str().to_ascii_uppercase()).unwrap_or_default();
                let p = cap.get(2).map(|x| normalize_route_path(x.as_str())).unwrap_or_default();
                routes.insert(MappedRoute {
                    ecosystem: "laravel".into(),
                    method: if matches!(m.as_str(), "ANY" | "MATCH") { "GET".into() } else { m },
                    path: p,
                    file: rel.clone(),
                });
            }
        }
        // 8. Go
        if rel.ends_with(".go") {
            for cap in GO_ROUTE_RE.captures_iter(body) {
                let verb = cap.get(1).map(|x| x.as_str().to_ascii_uppercase()).unwrap_or_default();
                let raw_path = cap.get(2).map(|x| x.as_str()).unwrap_or_default();
                let (method, path) = if let Some((m, p)) = raw_path.split_once(' ')
                    && matches!(m, "GET" | "POST" | "PUT" | "PATCH" | "DELETE")
                {
                    (m.to_owned(), normalize_route_path(p))
                } else {
                    (
                        if matches!(verb.as_str(), "HANDLEFUNC" | "HANDLE") {
                            "GET".to_owned()
                        } else {
                            verb
                        },
                        normalize_route_path(raw_path),
                    )
                };
                routes.insert(MappedRoute {
                    ecosystem: "go".into(),
                    method,
                    path,
                    file: rel.clone(),
                });
            }
        }
    }
    routes.into_iter().collect()
}

/// Risk-ranked file hint pointing the LLM at high-value security sinks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRiskHint {
    pub file: String,
    pub score: u32,
    pub matched_classes: Vec<String>,
}

/// Scores snapshot files by security sink density and returns the top `limit` files.
pub fn score_files_for_bug_classes(snapshot: &SourceSnapshot, limit: usize) -> Vec<FileRiskHint> {
    let rules: &[(BugClass, &[&str], u32)] = &[
        (BugClass::Sqli, &["$queryraw", "select ", "execute(", "raw("], 5),
        (BugClass::CommandInjection, &["child_process", "execsync", "command::new", "subprocess", "os.system"], 5),
        (BugClass::FileUpload, &["multipart", "upload", "formdata", "save_file"], 4),
        (BugClass::PathTraversal, &["readfile", "join(", "sendfile", "../"], 3),
        (BugClass::JwtVulnerabilities, &["jwt", "jsonwebtoken", "alg", "verify_token"], 4),
        (BugClass::PriceManipulation, &["price", "checkout", "coupon", "discount", "balance", "transfer"], 5),
        (BugClass::IdorBola, &["findbyid", "findunique", "params.id", "req.params"], 4),
        (BugClass::Ssti, &["render_template_string", "jinja", "handlebars", "ejs.render"], 4),
        (BugClass::Ssrf, &["fetch(", "reqwest", "axios.get", "webhook", "redirect"], 3),
    ];
    let mut hints = Vec::new();
    for (file, content) in &snapshot.files {
        let lower = content.to_ascii_lowercase();
        let mut score = 0u32;
        let mut matched = Vec::new();
        for (class, needles, weight) in rules {
            if needles.iter().any(|n| lower.contains(n)) {
                score += *weight;
                matched.push(class.id().to_owned());
            }
        }
        if score > 0 {
            hints.push(FileRiskHint {
                file: file.clone(),
                score,
                matched_classes: matched,
            });
        }
    }
    hints.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.file.cmp(&b.file)));
    hints.truncate(limit);
    hints
}

/// Seeds all extracted routes into a [`TargetTestMatrix`] as `NotTested`.
pub fn seed_matrix_from_source(
    snapshot: &SourceSnapshot,
    matrix: &mut TargetTestMatrix,
    now_ts: u64,
) -> (usize, usize) {
    let routes = extract_routes(snapshot);
    let mut added = 0usize;
    for r in &routes {
        added += matrix.seed_endpoint(&r.method, &r.path, "", None, now_ts);
    }
    (routes.len(), added)
}

/// Verbatim source-code evidence citation for gray-box findings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeEvidence {
    pub file: String,
    pub line: usize,
    pub end_line: usize,
    pub evidence: String,
}

/// Validates verbatim evidence inside `snapshot`. If the quote matches a unique
/// contiguous line range ignoring leading/trailing indentation, relocates
/// `line`/`end_line` and restores exact verbatim indentation.
pub fn canonicalize_evidence(
    snapshot: &SourceSnapshot,
    candidate: &CodeEvidence,
) -> Result<CodeEvidence, String> {
    let Some(source) = snapshot.files.get(&candidate.file) else {
        return Err("evidence file is outside the source snapshot".to_owned());
    };
    let lines: Vec<&str> = source.lines().collect();
    if candidate.line >= 1
        && candidate.end_line >= candidate.line
        && candidate.end_line <= lines.len()
        && candidate.end_line - candidate.line <= 160
        && lines[candidate.line - 1..candidate.end_line]
            .join("\n")
            .contains(candidate.evidence.trim())
    {
        return Ok(candidate.clone());
    }
    let quoted: Vec<&str> = candidate
        .evidence
        .trim()
        .lines()
        .map(str::trim)
        .collect();
    if quoted.is_empty() || quoted.len() > 161 {
        return Err("evidence quote is empty or exceeds line limit".to_owned());
    }
    let mut matches = Vec::new();
    for start in 0..=lines.len().saturating_sub(quoted.len()) {
        if quoted
            .iter()
            .enumerate()
            .all(|(i, q)| lines[start + i].trim() == *q)
        {
            matches.push(start);
        }
    }
    if matches.len() != 1 {
        return Err("evidence quote does not uniquely match source snapshot".to_owned());
    }
    let start = matches[0];
    Ok(CodeEvidence {
        file: candidate.file.clone(),
        line: start + 1,
        end_line: start + quoted.len(),
        evidence: lines[start..start + quoted.len()].join("\n"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_routes_across_eight_ecosystems() {
        let mut files = BTreeMap::new();
        files.insert("src/app/api/orders/[id]/route.ts".into(), "export async function GET() {}\nexport async function DELETE() {}".into());
        files.insert("src/routes/admin/+server.ts".into(), "export const GET = () => {};".into());
        files.insert("server/index.ts".into(), "app.post(\"/api/checkout\", h)".into());
        files.insert("api/users.py".into(), "@router.get(\"/users/me\")\ndef me(): pass".into());
        files.insert("config/routes.rb".into(), "post '/sessions', to: 'sessions#create'".into());
        files.insert("src/OrderController.java".into(), "@PostMapping(\"/orders/pay\") public void pay() {}".into());
        files.insert("routes/api.php".into(), "Route::get('/invoices', [C::class, 'index']);".into());
        files.insert("main.go".into(), "r.HandleFunc(\"GET /healthz\", h)".into());
        let snap = SourceSnapshot::from_in_memory(files);
        let routes = extract_routes(&snap);
        let ecosystems: BTreeSet<&str> = routes.iter().map(|r| r.ecosystem.as_str()).collect();
        for eco in ["nextjs", "sveltekit", "js", "python", "rails", "spring", "laravel", "go"] {
            assert!(ecosystems.contains(eco), "missing ecosystem {eco}");
        }
        assert!(routes.iter().any(|r| r.path == "/api/orders/{id}" && r.method == "DELETE"));
    }

    #[test]
    fn canonicalize_evidence_relocates_unique_indentation_drift_and_rejects_invented() {
        let mut files = BTreeMap::new();
        files.insert(
            "src/auth.rs".into(),
            "fn a() {\n    let price = req.price;\n    charge(price);\n}\n".into(),
        );
        let snap = SourceSnapshot::from_in_memory(files);
        let shifted = CodeEvidence {
            file: "src/auth.rs".into(),
            line: 1,
            end_line: 1,
            evidence: "let price = req.price;\ncharge(price);".into(),
        };
        let canon = canonicalize_evidence(&snap, &shifted).expect("unique relocation");
        assert_eq!(canon.line, 2);
        assert_eq!(canon.end_line, 3);
        assert!(canon.evidence.starts_with("    let price"));

        let fake = CodeEvidence {
            file: "src/auth.rs".into(),
            line: 1,
            end_line: 2,
            evidence: "let invented = true;".into(),
        };
        assert!(canonicalize_evidence(&snap, &fake).is_err());

        let hints = score_files_for_bug_classes(&snap, 5);
        assert_eq!(hints[0].file, "src/auth.rs");
        assert!(hints[0].matched_classes.contains(&"price_manipulation".to_owned()));
    }
}
