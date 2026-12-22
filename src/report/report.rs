//! Standalone findings report from report.Report.
use crate::core::{bytes, classifications, http_message::HttpMessage, issue::Issue};
use base64::{Engine, prelude::BASE64_STANDARD};
use chrono::{Local, SecondsFormat};
use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Messages {
    None,
    Extract,
    Full,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Organise {
    ByType,
    BySeverity,
    BySite,
}

pub const DEFAULT_TITLE: &str = "Kibo Scanner Report";
#[derive(Clone, Debug)]
pub struct Options {
    pub html: bool,
    pub base64: bool,
    pub background: bool,
    pub remediation: bool,
    pub references: bool,
    pub detail: bool,
    pub classifications: bool,
    pub requests: Messages,
    pub responses: Messages,
    /// Zero leaves the message uncapped.
    pub request_limit: usize,
    pub response_limit: usize,
    /// None includes every issue type. An empty set includes none.
    pub types: Option<HashSet<String>>,
    pub false_positives: bool,
    pub title: String,
    pub organise: Organise,
    pub contents_levels: u8,
    pub summary_table: bool,
    pub summary_chart: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            html: true,
            base64: true,
            background: true,
            remediation: true,
            references: true,
            detail: true,
            classifications: true,
            requests: Messages::Extract,
            responses: Messages::Extract,
            request_limit: 0,
            response_limit: 0,
            types: None,
            false_positives: false,
            title: DEFAULT_TITLE.into(),
            organise: Organise::ByType,
            contents_levels: 2,
            summary_table: true,
            summary_chart: true,
        }
    }
}
const SEV: [&str; 5] = ["High", "Medium", "Low", "Information", "False positive"];
pub(crate) const COLORS: [&str; 5] = ["#D51F3D", "#FF6633", "#26649D", "#B0AFAF", "#C9CDD2"];
const CONF: [&str; 3] = ["Certain", "Firm", "Tentative"];
pub(crate) const LOGO: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 2 16 11" width="54" height="37" aria-hidden="true"><defs><mask id="osp"><rect width="16" height="16" fill="#fff"/><g transform="translate(8.45 8.75) scale(.84) translate(-8.5 -8.35)" stroke="#000" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" fill="none"><path d="M5.4 6.2l2.6 2.1-2.6 2.1"/><path d="M9 10.5h2.6"/></g></mask></defs><path d="M4.406 3.342A5.53 5.53 0 0 1 8 2c2.69 0 4.923 2 5.166 4.579C14.758 6.804 16 8.137 16 9.773 16 11.569 14.502 13 12.687 13H3.781C1.708 13 0 11.366 0 9.318c0-1.763 1.266-3.223 2.942-3.593.143-.863.698-1.723 1.464-2.383" fill="#26639C" mask="url(#osp)"/></svg>"##;
pub(crate) const CSS: &str = r#"body{font:14px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1c2733;margin:0;background:#fff}
.page{max-width:1100px;margin:0 auto;padding:10px 40px 60px}
.top{text-align:center;padding:34px 0 22px;border-bottom:2px solid #26639C}
.brand{display:inline-flex;align-items:center;gap:10px;font-size:30px;font-weight:700;letter-spacing:-.5px;color:#414143}.brand span{color:#26639C}
.top h1{margin:14px 0 0;font-size:24px;color:#414143}.top p{margin:6px 0 0;color:#5b6877}
table.m,table.chart{margin:14px auto}
h1.s{font-size:22px;margin:34px 0 10px;padding-bottom:6px;border-bottom:1px solid #dde3ea;color:#414143}
h2{font-size:19px;margin:30px 0 8px}h3{font-size:16px;margin:24px 0 6px}h4{font-size:14px;margin:18px 0 6px;color:#0B0B1E}
table.m{border-collapse:collapse}table.m th,table.m td{padding:6px 14px;text-align:center;border:1px solid #dde3ea}table.m th{background:#f3f5f8;font-weight:600}
table.m td.l,table.m th.l{text-align:left}
.b{display:inline-block;min-width:34px;padding:2px 8px;border-radius:3px;color:#fff;font-weight:600}
.bar{height:18px;border-radius:2px;display:inline-block;vertical-align:middle}.chart td{padding:4px 10px 4px 0}
table.k{border-collapse:collapse}table.k td{padding:3px 18px 3px 0;vertical-align:top}table.k td:first-child{color:#5b6877}
ul.toc{list-style:none;padding-left:0}ul.toc ul{list-style:none;padding-left:22px}ul.toc a{color:#1c2733;text-decoration:none}ul.toc a:hover{text-decoration:underline}
pre{background:#f6f8fa;border:1px solid #dde3ea;padding:10px;overflow:auto;white-space:pre-wrap;word-break:break-all;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace}
mark{background:#FFD9A8;color:inherit;padding:1px 0}.snip{color:#8a94a0}.rule{border-top:1px solid #dde3ea;margin:30px 0 0}
.nav{font-size:12px;float:right}.nav a{color:#26639C;margin-left:10px}a{color:#215789}
"#;
const SNIP: &str = "<span class=\"snip\">\n...[SNIP]...\n</span>";

fn severity(i: &Issue) -> usize {
    if i.false_positive {
        4
    } else {
        i.details().severity as usize
    }
}
fn order(i: &Issue) -> usize {
    if i.false_positive {
        99
    } else {
        severity(i) * 3 + i.details().confidence as usize
    }
}
pub fn chosen<'a>(all: &'a [Issue], o: &Options) -> Vec<&'a Issue> {
    let mut issues: Vec<_> = all
        .iter()
        .filter(|i| {
            (!i.false_positive || o.false_positives)
                && o.types
                    .as_ref()
                    .is_none_or(|types| types.contains(&i.details().title))
        })
        .collect();
    issues.sort_by(|a, b| {
        order(a).cmp(&order(b)).then_with(|| {
            a.details()
                .title
                .encode_utf16()
                .cmp(b.details().title.encode_utf16())
        })
    });
    issues
}

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            other => out.push(other),
        }
    }
    out
}
pub fn strip_invalid_xml(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && !matches!(c, '\u{fffe}' | '\u{ffff}'))
        })
        .collect()
}
pub fn xml_esc(s: &str) -> String {
    strip_invalid_xml(&esc(s))
}
pub fn site_of(issue: &Issue) -> String {
    issue
        .details()
        .service
        .as_ref()
        .map_or_else(|| issue.host().to_owned(), |s| s.url())
}
pub(super) fn groups<'a>(
    issues: impl IntoIterator<Item = &'a Issue>,
    by: Organise,
) -> Vec<(String, Vec<&'a Issue>)> {
    // Preserve the first occurrence of each heading even after the severity sort.
    let mut index = HashMap::new();
    let mut result = Vec::<(String, Vec<&Issue>)>::new();
    for issue in issues {
        let name = match by {
            Organise::ByType => issue.details().title.clone(),
            Organise::BySeverity => issue.severity_label().into(),
            Organise::BySite => site_of(issue),
        };
        let pos = *index.entry(name.clone()).or_insert_with(|| {
            result.push((name, Vec::new()));
            result.len() - 1
        });
        result[pos].1.push(issue);
    }
    result
}
fn entry_title(issue: &Issue, by: Organise) -> String {
    let d = issue.details();
    if by == Organise::BySite {
        return format!("{} {}", d.title, d.path);
    }
    let mut place = site_of(issue);
    place.push_str(&d.path);
    if let Some(p) = d.param.as_deref().filter(|p| !p.trim().is_empty()) {
        write!(place, " [{p}]").unwrap();
    }
    if by == Organise::ByType {
        place
    } else {
        format!("{} {place}", d.title)
    }
}

pub fn marked(text: &str, mark: &str) -> String {
    if mark.trim().is_empty() {
        return esc(text);
    }
    let mut out = String::new();
    let mut from = 0;
    for (at, part) in text.match_indices(mark) {
        out.push_str(&esc(&text[from..at]));
        write!(out, "<mark>{}</mark>", esc(part)).unwrap();
        from = at + part.len();
    }
    out.push_str(&esc(&text[from..]));
    out
}

/// These strings are byte projections: each Latin-1 character occupies one
/// original HTTP byte, regardless of its length when re-encoded as UTF-8.
fn prefix(text: &str, count: usize) -> &str {
    let end = text
        .char_indices()
        .nth(count)
        .map_or(text.len(), |(at, _)| at);
    &text[..end]
}
pub fn full(text: &str, mark: &str, limit: usize) -> String {
    let shown = if limit == 0 {
        text
    } else {
        prefix(text, limit)
    };
    let mut out = marked(shown, mark);
    if shown.len() < text.len() {
        out.push_str(SNIP);
    }
    out
}
pub fn extract(text: &str, mark: &str, limit: usize) -> String {
    let end = text.find("\r\n\r\n").map_or(text.len(), |n| n + 4);
    let (head, body) = text.split_at(end);
    let mut out = marked(head, mark);
    let budget = if limit == 0 {
        usize::MAX
    } else {
        limit.saturating_sub(head.chars().count())
    };
    if budget == 0 || body.is_empty() {
        return out;
    }
    let Some(at) = body.find(mark).filter(|_| !mark.is_empty()) else {
        let shown = prefix(body, 600.min(budget));
        out.push_str(&esc(shown));
        if shown.len() < body.len() {
            out.push_str(SNIP);
        }
        return out;
    };
    let start = body[..at]
        .char_indices()
        .rev()
        .nth(239)
        .map_or(0, |(offset, _)| offset);
    let after = at + mark.len();
    let desired = after + prefix(&body[after..], 240).len();
    // In the original format the evidence has priority over the surrounding context.
    let end =
        (start + prefix(&body[start..desired], budget).len()).max(at + prefix(mark, budget).len());
    if start > 0 {
        out.push_str(SNIP);
    }
    out.push_str(&marked(&body[start..end], mark));
    if end < body.len() {
        out.push_str(SNIP);
    }
    out
}
fn message(
    out: &mut String,
    title: &str,
    msg: Option<&HttpMessage>,
    how: Messages,
    limit: usize,
    mark: &str,
) {
    let Some(msg) = msg.filter(|m| !m.is_empty() && how != Messages::None) else {
        return;
    };
    let raw = bytes::latin1(msg.raw());
    let rendered = if how == Messages::Full {
        full(&raw, mark, limit)
    } else {
        extract(&raw, mark, limit)
    };
    writeln!(out, "<h4>{title}</h4>\n<pre>{rendered}</pre>").unwrap();
}
fn text(out: &mut String, title: &str, content: &str) {
    if content.trim().is_empty() {
        return;
    }
    writeln!(out, "<h4>{title}</h4>").unwrap();
    let normalized = content.trim().replace("\r\n", "\n").replace(
        ['\r', '\x0b', '\x0c', '\u{85}', '\u{2028}', '\u{2029}'],
        "\n",
    );
    let mut open = false;
    for line in normalized.split('\n') {
        if line.trim().is_empty() {
            if open {
                out.push_str("</p>\n");
                open = false;
            }
        } else {
            out.push_str(if open { "<br>" } else { "<p>" });
            out.push_str(&esc(line));
            open = true;
        }
    }
    if open {
        out.push_str("</p>\n");
    }
}
fn link(label: &str, target: &str) -> String {
    if target.starts_with("https://") || target.starts_with("http://") {
        format!("<a href=\"{}\">{}</a>", esc(target), esc(label))
    } else {
        esc(label)
    }
}
fn common(out: &mut String, i: &Issue, o: &Options) {
    let d = i.details();
    if o.background {
        text(out, "Issue background", &d.background);
    }
    if o.remediation {
        text(out, "Issue remediation", &d.remediation);
    }
    if o.references {
        let refs = classifications::references(i);
        if !refs.is_empty() {
            out.push_str("<h4>References</h4>\n<ul>");
            for r in refs {
                write!(out, "<li>{}</li>", link(r, r)).unwrap();
            }
            out.push_str("</ul>\n");
        }
    }
    if o.classifications {
        let classes = classifications::of(i);
        if !classes.is_empty() {
            out.push_str("<h4>Vulnerability classifications</h4>\n<ul>");
            for c in classes {
                write!(out, "<li>{}</li>", link(&c.label, &c.link)).unwrap();
            }
            out.push_str("</ul>\n");
        }
    }
}

fn summary(out: &mut String, issues: &[&Issue], o: &Options) {
    if !o.summary_table && !o.summary_chart {
        return;
    }
    let mut grid = [[0usize; 3]; 5];
    for i in issues {
        grid[severity(i)][i.details().confidence as usize] += 1;
    }
    let rows = if o.false_positives { 5 } else { 4 };
    let totals = grid.map(|row| row.into_iter().sum::<usize>());
    out.push_str("<h1 class=\"s\">Summary</h1>\n");
    if o.summary_table {
        out.push_str("<p>Severity describes the likely impact of a finding. Confidence describes how reliably it was identified.</p>\n");
        out.push_str("<table class=\"m\"><tr><th></th><th></th><th colspan=\"3\">Confidence</th><th></th></tr>\n<tr><th></th><th></th><th>Certain</th><th>Firm</th><th>Tentative</th><th>Total</th></tr>\n");
        for s in 0..rows {
            out.push_str("<tr>");
            if s == 0 {
                write!(out, "<th rowspan=\"{rows}\">Severity</th>").unwrap();
            }
            write!(out, "<th class=\"l\">{}</th>", SEV[s]).unwrap();
            for (c, value) in grid[s].iter().enumerate() {
                write!(
                    out,
                    "<td><span class=\"b\" style=\"background:{};opacity:{}\">{value}</span></td>",
                    COLORS[s],
                    ["1", ".8", ".6"][c]
                )
                .unwrap();
            }
            writeln!(out, "<td><b>{}</b></td></tr>", totals[s]).unwrap();
        }
        out.push_str("</table>\n");
    }
    if o.summary_chart {
        let max = totals.iter().copied().max().unwrap_or(0).max(1);
        out.push_str("<p>Each bar shows the number of findings by severity. Lighter segments indicate lower confidence.</p>\n<table class=\"chart\">\n");
        for s in 0..rows {
            write!(out, "<tr><td>{}</td><td>", SEV[s]).unwrap();
            for (c, value) in grid[s].iter().enumerate() {
                let w = (600. * (*value as f64) / max as f64).round() as usize;
                if w > 0 {
                    write!(out,"<span class=\"bar\" title=\"{}: {value}\" style=\"width:{w}px;background:{};opacity:{}\"></span>",CONF[c],COLORS[s],["1",".7",".45"][c]).unwrap();
                }
            }
            writeln!(out, " {}</td></tr>", totals[s]).unwrap();
        }
        out.push_str("</table>\n");
    }
}
fn contents(out: &mut String, groups: &[(String, Vec<&Issue>)], o: &Options) {
    if o.contents_levels == 0 {
        return;
    }
    out.push_str("<h1 class=\"s\">Contents</h1>\n<ul class=\"toc\">\n");
    for (index, (title, items)) in groups.iter().enumerate() {
        let g = index + 1;
        write!(out, "<li><a href=\"#g{g}\">{g}. {}</a>", esc(title)).unwrap();
        if o.contents_levels > 1 && (items.len() > 1 || o.organise != Organise::ByType) {
            out.push_str("<ul>");
            for (pos, i) in items.iter().enumerate() {
                let n = pos + 1;
                write!(
                    out,
                    "<li><a href=\"#g{g}i{n}\">{g}.{n}. {}</a></li>",
                    esc(&entry_title(i, o.organise))
                )
                .unwrap();
            }
            out.push_str("</ul>");
        }
        out.push_str("</li>\n");
    }
    out.push_str("</ul>\n");
}
fn finding(out: &mut String, i: &Issue, o: &Options, g: usize, n: usize, count: usize) {
    let d = i.details();
    let site = site_of(i);
    write!(out, "<h3 id=\"g{g}i{n}\"><span class=\"nav\">").unwrap();
    if n > 1 {
        write!(out, "<a href=\"#g{g}i{}\">Previous</a>", n - 1).unwrap();
    }
    if n < count {
        write!(out, "<a href=\"#g{g}i{}\">Next</a>", n + 1).unwrap();
    }
    writeln!(
        out,
        "</span>{g}.{n}. {}</h3>",
        esc(&entry_title(i, o.organise))
    )
    .unwrap();
    out.push_str("<h4>Summary</h4>\n<table class=\"k\">");
    write!(
        out,
        "<tr><td>Severity:</td><td><b style=\"color:{}\">{}</b></td></tr>",
        COLORS[severity(i)],
        i.severity_label()
    )
    .unwrap();
    let mut row = |title: &str, value: &str| {
        write!(
            out,
            "<tr><td>{title}:</td><td><b>{}</b></td></tr>",
            esc(value)
        )
        .unwrap()
    };
    row("Confidence", d.confidence.label());
    row("Host", &site);
    row("Path", &d.path);
    if let Some(p) = d.param.as_deref().filter(|p| !p.trim().is_empty()) {
        row("Parameter", p);
    }
    if let Some(name) = &d.check {
        row("Raised by", &format!("custom check {name}"));
    }
    out.push_str("</table>\n");
    if i.location_count() > 1 {
        write!(
            out,
            "<h4>Affected locations ({})</h4>\n<ul>",
            i.location_count()
        )
        .unwrap();
        for location in i.locations() {
            write!(out, "<li>{}{}</li>", esc(&site), esc(&location)).unwrap();
        }
        out.push_str("</ul>\n");
    }
    if o.detail {
        text(out, "Issue detail", &d.detail);
    }
    if o.organise != Organise::ByType {
        common(out, i, o);
    }
    message(
        out,
        "Request",
        d.request.as_ref(),
        o.requests,
        o.request_limit,
        if i.attack.is_empty() {
            &d.evidence
        } else {
            &i.attack
        },
    );
    message(
        out,
        "Response",
        d.response.as_ref(),
        o.responses,
        o.response_limit,
        &d.evidence,
    );
}

pub fn html(all: &[Issue], o: &Options) -> String {
    let issues = chosen(all, o);
    let groups = groups(issues.iter().copied(), o.organise);
    let mut out = String::with_capacity(64 * 1024);
    let title = esc(&o.title);
    let stamp = Local::now().format("%-d %B %Y, %H:%M").to_string();
    writeln!(out,"<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n<title>{title}</title>\n<style>\n{CSS}</style></head><body>").unwrap();
    writeln!(out,"<div class=\"page\">\n<div class=\"top\"><div class=\"brand\">{LOGO}<div>Ki<span>bo</span></div></div><h1>{title}</h1><p>Generated {stamp} &middot; {} {}</p></div>",issues.len(),if issues.len()==1{"issue"}else{"issues"}).unwrap();
    summary(&mut out, &issues, o);
    contents(&mut out, &groups, o);
    for (index, (name, items)) in groups.iter().enumerate() {
        let g = index + 1;
        writeln!(
            out,
            "<div class=\"rule\"></div>\n<h2 id=\"g{g}\">{g}. {}</h2>",
            esc(name)
        )
        .unwrap();
        if o.organise == Organise::ByType {
            if items.len() > 1 {
                writeln!(
                    out,
                    "<p>There are {} instances of this issue.</p>",
                    items.len()
                )
                .unwrap();
            }
            common(&mut out, items[0], o);
        }
        for (pos, i) in items.iter().enumerate() {
            finding(&mut out, i, o, g, pos + 1, items.len());
        }
    }
    out.push_str("<div class=\"rule\"></div>\n<p style=\"color:#8a94a0;font-size:12px\">Report generated by Kibo.</p>\n</div></body></html>\n");
    out
}

fn element(out: &mut String, name: &str, value: &str) {
    if !value.trim().is_empty() {
        writeln!(out, "    <{name}>{}</{name}>", xml_esc(value)).unwrap();
    }
}
fn raw(out: &mut String, name: &str, msg: &HttpMessage, limit: usize, encode: bool) {
    let data = msg.raw();
    let data = if limit == 0 {
        data
    } else {
        &data[..limit.min(data.len())]
    };
    let value = if encode {
        BASE64_STANDARD.encode(data)
    } else {
        xml_esc(&bytes::latin1(data))
    };
    writeln!(out, "      <{name} base64=\"{encode}\">{value}</{name}>").unwrap();
}
pub fn xml(all: &[Issue], o: &Options) -> String {
    let stamp = Local::now().to_rfc3339_opts(SecondsFormat::AutoSi, false);
    let mut out =
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<issues exportTime=\"{stamp}\">\n");
    for i in chosen(all, o) {
        let d = i.details();
        out.push_str("  <issue>\n");
        element(&mut out, "name", &d.title);
        element(&mut out, "host", &site_of(i));
        element(&mut out, "path", &d.path);
        if let Some(param) = &d.param {
            element(&mut out, "parameter", param);
        }
        if let Some(check) = &d.check {
            element(&mut out, "raisedBy", &format!("custom check {check}"));
        }
        element(&mut out, "severity", i.severity_label());
        element(&mut out, "confidence", d.confidence.label());
        if i.location_count() > 1 {
            out.push_str("    <locations>\n");
            for loc in i.locations() {
                writeln!(out, "      <location>{}</location>", xml_esc(&loc)).unwrap();
            }
            out.push_str("    </locations>\n");
        }
        if o.background {
            element(&mut out, "issueBackground", &d.background);
        }
        if o.remediation {
            element(&mut out, "remediationBackground", &d.remediation);
        }
        if o.detail {
            element(&mut out, "issueDetail", &d.detail);
        }
        if o.references {
            element(
                &mut out,
                "references",
                &classifications::references(i).join("\n"),
            );
        }
        if o.classifications {
            let names = classifications::of(i)
                .into_iter()
                .map(|e| e.label)
                .collect::<Vec<_>>()
                .join("\n");
            element(&mut out, "vulnerabilityClassifications", &names);
        }
        element(&mut out, "evidence", &d.evidence);
        let req = d.request.as_ref().filter(|_| o.requests != Messages::None);
        let resp = d
            .response
            .as_ref()
            .filter(|_| o.responses != Messages::None);
        if req.is_some() || resp.is_some() {
            out.push_str("    <requestresponse>\n");
            if let Some(m) = req {
                raw(&mut out, "request", m, o.request_limit, o.base64);
            }
            if let Some(m) = resp {
                raw(&mut out, "response", m, o.response_limit, o.base64);
            }
            out.push_str("    </requestresponse>\n");
        }
        out.push_str("  </issue>\n");
    }
    out.push_str("</issues>\n");
    out
}

/// Export findings as SARIF 2.1.0 JSON for CI/CD code-scanning integration.
pub fn export_sarif(issues: &[Issue], title: &str) -> Result<String, String> {
    let mut rules_map = std::collections::BTreeMap::<String, serde_json::Value>::new();
    let mut results = Vec::with_capacity(issues.len());
    for issue in issues {
        let d = issue.details();
        let rule_id = d.title.to_ascii_lowercase().replace(' ', "-");
        let level = match severity(issue) {
            0 | 1 => "error",
            2 => "warning",
            _ => "note",
        };
        rules_map.entry(rule_id.clone()).or_insert_with(|| {
            serde_json::json!({
                "id": rule_id,
                "name": d.title,
                "shortDescription": { "text": d.title },
                "fullDescription": { "text": d.background },
                "help": { "text": d.remediation },
                "defaultConfiguration": { "level": level },
            })
        });
        let uri = format!("{}{}", site_of(issue), d.path);
        results.push(serde_json::json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": if d.detail.is_empty() { &d.evidence } else { &d.detail } },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri }
                }
            }],
            "properties": {
                "severity": issue.severity_label(),
                "confidence": d.confidence.label(),
                "falsePositive": issue.false_positive,
            }
        }));
    }
    let rules: Vec<serde_json::Value> = rules_map.into_values().collect();
    let doc = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Kibo",
                    "informationUri": "https://github.com/IntegriOne/Kibo",
                    "rules": rules,
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "properties": { "title": title }
            }],
            "results": results,
        }]
    });
    serde_json::to_string_pretty(&doc).map_err(|e| format!("failed to serialize SARIF: {e}"))
}

/// Export findings as portable GitHub-Flavored Markdown.
pub fn export_markdown(issues: &[Issue], title: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# {title}\n");
    let _ = writeln!(out, "| Severity | Confidence | Title | Location |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for issue in issues {
        let d = issue.details();
        let loc = format!("{}{}", site_of(issue), d.path).replace('|', "\\|");
        let name = d.title.replace('|', "\\|");
        let _ = writeln!(
            out,
            "| {} | {} | {name} | `{loc}` |",
            issue.severity_label(),
            d.confidence.label(),
        );
    }
    for issue in issues {
        let d = issue.details();
        let _ = writeln!(out, "\n## {} ({})\n", d.title, issue.severity_label());
        let _ = writeln!(out, "- **Location:** `{}{}`", site_of(issue), d.path);
        let _ = writeln!(out, "- **Confidence:** {}", d.confidence.label());
        if !d.detail.is_empty() {
            let _ = writeln!(out, "\n### Detail\n\n{}", d.detail);
        }
        if !d.evidence.is_empty() {
            let _ = writeln!(out, "\n### Evidence\n\n{}", d.evidence);
        }
        if !d.remediation.is_empty() {
            let _ = writeln!(out, "\n### Remediation\n\n{}", d.remediation);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        http_service::HttpService,
        issue::{Confidence, IssueDetails, Severity},
    };

    fn xss_issue() -> Issue {
        let service = HttpService::new("example.invalid", 443, true);
        IssueDetails {
            title: "XSS \"><script>alert(1)</script>".into(),
            severity: Severity::High,
            confidence: Confidence::Certain,
            service: Some(service),
            path: "/search?q=<img src=x onerror=alert(2)>".into(),
            param: Some("q".into()),
            background: "Reflected XSS".into(),
            remediation: "Encode output".into(),
            detail: "Payload <script>alert(1)</script> reflected".into(),
            evidence: "<img src=x onerror=alert(2)>".into(),
            ..IssueDetails::default()
        }
        .build()
    }

    #[test]
    fn html_report_escapes_xss_payloads_and_emits_csp_header() {
        let issue = xss_issue();
        let html = html(&[issue], &Options::default());
        assert!(html.contains("http-equiv=\"Content-Security-Policy\""));
        assert!(html.contains("Ki<span>bo</span>"));
        assert!(!html.contains("Open <span>Suite</span>"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img src=x onerror=alert(2)>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    #[test]
    fn sarif_export_matches_schema_2_1_0_structure() {
        let issue = xss_issue();
        let raw = export_sarif(&[issue], "Security Scan").expect("sarif must serialize");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"][0]["tool"]["driver"]["name"], "Kibo");
        assert_eq!(parsed["runs"][0]["results"][0]["level"], "error");
        assert_eq!(parsed["runs"][0]["results"][0]["properties"]["confidence"], "Certain");
    }

    #[test]
    fn markdown_export_renders_findings_with_escaped_pipes() {
        let mut issue = xss_issue();
        let mut details = issue.details().clone();
        details.title = "SQL | Injection".into();
        issue = details.build();
        let md = export_markdown(&[issue], "Audit");
        assert!(md.contains("# Audit"));
        assert!(md.contains("SQL \\| Injection"));
    }
}
