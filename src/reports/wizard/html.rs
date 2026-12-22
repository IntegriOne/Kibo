use super::*;
use crate::report::report::{COLORS, CSS, LOGO};
use indexmap::IndexMap;

const SNIP: &str = "<span class=\"snip\">\n...[SNIP]...\n</span>";

fn severity(i: &Issue) -> &str {
    if i.false_positive() {
        "False positive"
    } else if i.severity.trim().is_empty() {
        "Unspecified"
    } else {
        &i.severity
    }
}
fn color(i: &Issue) -> &'static str {
    match i.report_rank() / 5 {
        0 | 1 => COLORS[0],
        2 => COLORS[1],
        3 => COLORS[2],
        4 => COLORS[3],
        _ => COLORS[4],
    }
}
fn summary(out: &mut dyn Write, o: &Options, issues: &[&Issue]) -> Result<()> {
    if !o.summary_chart && !o.summary_table {
        return Ok(());
    }
    let mut grid = IndexMap::new();
    for &i in issues {
        let (_, counts) = grid.entry(severity(i)).or_insert((color(i), [0usize; 4]));
        let c = match i.confidence.to_ascii_lowercase().as_str() {
            "certain" => 0,
            "firm" => 1,
            "tentative" => 2,
            _ => 3,
        };
        counts[c] += 1;
    }
    writeln!(out, "<h1 class=\"s\">Summary</h1>")?;
    if o.summary_table {
        writeln!(
            out,
            "<table class=\"m\"><thead><tr><th>Severity</th><th>Certain</th><th>Firm</th><th>Tentative</th><th>Other confidence</th><th>Total</th></tr></thead><tbody>"
        )?;
        for (name, (color, counts)) in &grid {
            let ink = if [COLORS[0], COLORS[2]].contains(color) {
                "#fff"
            } else {
                "#111"
            };
            write!(out, "<tr><th class=\"l\">{}</th>", escape(name))?;
            for count in counts {
                write!(
                    out,
                    "<td><span class=\"b\" style=\"background:{color};color:{ink}\">{count}</span></td>"
                )?;
            }
            writeln!(out, "<td><b>{}</b></td></tr>", counts.iter().sum::<usize>())?;
        }
        writeln!(out, "</tbody></table>")?;
    }
    if o.summary_chart {
        let max = grid
            .values()
            .map(|(_, row)| row.iter().sum::<usize>())
            .max()
            .unwrap_or(1);
        writeln!(
            out,
            "<table class=\"chart\" aria-label=\"Findings by severity\">"
        )?;
        for (name, (color, row)) in grid {
            let total = row.iter().sum::<usize>();
            let width = 600 * total / max;
            writeln!(
                out,
                "<tr><td>{}</td><td><span class=\"bar\" style=\"background:{color};width:{width}px\"></span> {total}</td></tr>",
                escape(name)
            )?;
        }
        writeln!(out, "</table>")?;
    }
    Ok(())
}

fn entry(i: &Issue, by: Organise) -> String {
    let mut location = format!("{}{}", i.host, i.path);
    if !i.parameter.is_empty() {
        location.push_str(&format!(" [{}]", i.parameter));
    }
    match by {
        Organise::BySite => format!("{} {}", i.title, i.path),
        Organise::BySeverity => format!("{} {location}", i.title),
        Organise::ByType => location,
    }
}

fn marked(out: &mut dyn Write, data: &[u8], mark: &[u8]) -> Result<()> {
    let text = bytes::latin1(data);
    if mark.is_empty() {
        write!(out, "{}", escape(&text))?;
    } else {
        let needle = bytes::latin1(mark);
        let mut parts = text.split(&needle);
        write!(out, "{}", escape(parts.next().unwrap_or_default()))?;
        let matched = escape(&needle);
        for part in parts {
            write!(out, "<mark>{matched}</mark>{}", escape(part))?;
        }
    }
    Ok(())
}

/// Return the header length and the half-open body slice, in original bytes.
/// An explicit limit covers the entire attachment, including headers.
pub(super) fn extract(raw: &[u8], mark: &[u8], limit: usize) -> (usize, usize, usize) {
    let cap = capped(raw, limit).len();
    let head = bytes::index_of(raw, b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| bytes::index_of(raw, b"\n\n").map(|i| i + 2))
        .unwrap_or(raw.len())
        .min(cap);
    let budget = cap - head;
    if !mark.is_empty()
        && let Some(pos) = bytes::index_of(&raw[head..], mark)
    {
        let at = head + pos;
        let start = at - (budget.saturating_sub(mark.len()) / 2).min(240).min(pos);
        let end = (at + mark.len() + 240).min(start + budget).min(raw.len());
        (head, start, end)
    } else {
        (head, head, head + budget.min(600))
    }
}

fn message(
    out: &mut dyn Write,
    name: &str,
    raw: &[u8],
    mode: Messages,
    limit: usize,
    evidence: &str,
) -> Result<()> {
    if mode == Messages::None || raw.is_empty() {
        return Ok(());
    }
    let mark = if evidence.trim().is_empty() {
        Vec::new()
    } else if evidence.chars().all(|c| c as u32 <= 255) {
        bytes::bytes(evidence)
    } else {
        evidence.as_bytes().to_owned()
    };
    write!(out, "<h4>{name}</h4><pre>")?;
    let end = if mode == Messages::Full {
        let data = capped(raw, limit);
        marked(out, data, &mark)?;
        data.len()
    } else {
        let (head, start, end) = extract(raw, &mark, limit);
        marked(out, &raw[..head], &mark)?;
        if start > head && start < end {
            write!(out, "{SNIP}")?;
        }
        marked(out, &raw[start..end], &mark)?;
        if start == end { head } else { end }
    };
    if end < raw.len() {
        write!(out, "{SNIP}")?;
    }
    writeln!(out, "</pre>")?;
    Ok(())
}

fn finding(out: &mut dyn Write, p: &Plan, i: &Issue) -> Result<()> {
    let o = &p.options;
    write!(out, "<h4>Summary</h4><table class=\"k\">")?;
    for (name, value) in [
        ("Severity", severity(i)),
        ("Confidence", &i.confidence),
        ("Host", &i.host),
        ("Path", &i.path),
        ("Parameter", &i.parameter),
        ("Raised by", &i.raised_by),
        ("Source", &i.source),
    ] {
        if !value.is_empty() {
            write!(
                out,
                "<tr><td>{name}</td><td><b>{}</b></td></tr>",
                escape(value)
            )?;
        }
    }
    writeln!(out, "</table>")?;
    for (title, data, on) in [
        ("Issue detail", &i.detail, o.detail),
        ("Evidence", &i.evidence, true),
        ("Issue background", &i.background, o.background),
        ("Issue remediation", &i.remediation, o.remediation),
        (
            "Remediation detail",
            &i.remediation_detail,
            p.remediation_detail,
        ),
        ("References", &i.references, o.references),
        ("CWE", &i.cwe, o.classifications),
        (
            "Vulnerability classifications",
            &i.classifications,
            o.classifications,
        ),
    ] {
        if on && !data.is_empty() {
            writeln!(
                out,
                "<h4>{title}</h4><p class=\"text\">{}</p>",
                escape(data)
            )?;
        }
    }
    if let Some(raw) = i.attachment(false) {
        message(
            out,
            "Request",
            raw,
            o.requests,
            o.request_limit,
            &i.evidence,
        )?;
    }
    if let Some(raw) = i.attachment(true) {
        message(
            out,
            "Response",
            raw,
            o.responses,
            o.response_limit,
            &i.evidence,
        )?;
    }
    Ok(())
}

pub(super) fn render(out: &mut dyn Write, plan: &Plan, issues: &[&Issue]) -> Result<()> {
    let o = &plan.options;
    let mut groups = IndexMap::<&str, Vec<&Issue>>::new();
    for &i in issues {
        let key = match o.organise {
            Organise::ByType => i.title.as_str(),
            Organise::BySeverity => severity(i),
            Organise::BySite => &i.host,
        };
        groups.entry(key).or_default().push(i);
    }
    let title = escape(if o.title.trim().is_empty() {
        DEFAULT_TITLE
    } else {
        o.title.trim()
    });
    let date = chrono::Local::now().format("%-d %B %Y, %H:%M").to_string();
    writeln!(
        out,
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title><style>{CSS}
.text{{white-space:pre-wrap}}.page{{overflow-wrap:anywhere}}
</style></head><body><div class="page"><div class="top">
<div class="brand">{LOGO}<div>Open <span>Suite</span></div></div><h1>{title}</h1>
<p>Generated {date} &middot; {} {}</p></div>"#,
        issues.len(),
        if issues.len() == 1 { "issue" } else { "issues" }
    )?;
    if issues
        .iter()
        .any(|i| i.confidence == "Captured headers only")
    {
        writeln!(
            out,
            "<p>Passive header observations require review before confirmation.</p>"
        )?;
    }
    summary(out, o, issues)?;
    if o.contents_levels > 0 {
        writeln!(out, "<h1 class=\"s\">Contents</h1><ul class=\"toc\">")?;
        for (g, (label, items)) in groups.iter().enumerate() {
            write!(
                out,
                "<li><a href=\"#g{g}\">{}. {}</a>",
                g + 1,
                escape(label)
            )?;
            if o.contents_levels > 1 {
                write!(out, "<ul>")?;
                for (n, i) in items.iter().enumerate() {
                    write!(
                        out,
                        "<li><a href=\"#g{g}i{n}\">{}.{}. {}</a></li>",
                        g + 1,
                        n + 1,
                        escape(&entry(i, o.organise))
                    )?;
                }
                write!(out, "</ul>")?;
            }
            writeln!(out, "</li>")?;
        }
        writeln!(out, "</ul>")?;
    }
    for (g, (label, items)) in groups.iter().enumerate() {
        writeln!(
            out,
            "<div class=\"rule\"></div><h2 id=\"g{g}\">{}. {}</h2>",
            g + 1,
            escape(label)
        )?;
        if o.organise == Organise::ByType && items.len() > 1 {
            writeln!(
                out,
                "<p>There are {} instances of this issue.</p>",
                items.len()
            )?;
        }
        for (n, i) in items.iter().enumerate() {
            write!(out, "<h3 id=\"g{g}i{n}\"><span class=\"nav\">")?;
            if n > 0 {
                write!(out, "<a href=\"#g{g}i{}\">Previous</a>", n - 1)?;
            }
            if n + 1 < items.len() {
                write!(out, "<a href=\"#g{g}i{}\">Next</a>", n + 1)?;
            }
            writeln!(
                out,
                "</span>{}.{}. {}</h3>",
                g + 1,
                n + 1,
                escape(&entry(i, o.organise))
            )?;
            finding(out, plan, i)?;
        }
    }
    writeln!(
        out,
        "<div class=\"rule\"></div><p>Report generated by Kibo.</p></div></body></html>"
    )?;
    Ok(())
}
