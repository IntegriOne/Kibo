//! Compact reports, traffic and saved-item exports from report.Export.
use super::report::{self, Organise, esc};
use crate::core::{bytes, http_message::HttpMessage, issue::Issue, log_entry::LogEntry};
use base64::{prelude::BASE64_STANDARD, write::EncoderWriter};
use chrono::{DateTime, Local, SecondsFormat};
use serde_json::{Value, json};
use std::{
    fmt::Write as _,
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    time::SystemTime,
};

const COMPACT_HEAD: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Kibo report</title>
<style>
body{font-family:system-ui,Segoe UI,Helvetica,Arial,sans-serif;margin:32px;color:#1c2733;}
h1{color:#26639C;} h2{margin:0 0 4px;} .meta{color:#667;} hr{border:0;border-top:1px solid #dde3ea;margin:24px 0;}
.sev{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:12px;font-weight:600;}
.High{background:#E0474C;}.Medium{background:#7E57C2;}.Low{background:#4477CC;}.Information{background:#888;}
pre{background:#f5f7fa;border:1px solid #dde3ea;padding:10px;overflow:auto;white-space:pre-wrap;word-break:break-all;}
</style></head><body>
<h1>Kibo findings</h1>
<p class="meta">Generated "#;
const ITEMS_DOCTYPE: &str = r#"<!DOCTYPE items [
<!ELEMENT items (item*)>
<!ATTLIST items exportTool CDATA "">
<!ATTLIST items exportVersion CDATA "">
<!ATTLIST items exportTime CDATA "">
<!ELEMENT item (time, url, host, port, protocol, method, path, extension, request, status, responselength, mimetype, response, comment)>
<!ELEMENT time (#PCDATA)>
<!ELEMENT url (#PCDATA)>
<!ELEMENT host (#PCDATA)>
<!ATTLIST host ip CDATA "">
<!ELEMENT port (#PCDATA)>
<!ELEMENT protocol (#PCDATA)>
<!ELEMENT method (#PCDATA)>
<!ELEMENT path (#PCDATA)>
<!ELEMENT extension (#PCDATA)>
<!ELEMENT request (#PCDATA)>
<!ATTLIST request base64 (true|false) "false">
<!ELEMENT status (#PCDATA)>
<!ELEMENT responselength (#PCDATA)>
<!ELEMENT mimetype (#PCDATA)>
<!ELEMENT response (#PCDATA)>
<!ATTLIST response base64 (true|false) "false">
<!ELEMENT comment (#PCDATA)>
]>
"#;

pub fn by_site(issues: &[Issue]) -> Vec<(String, Vec<&Issue>)> {
    report::groups(issues, Organise::BySite)
}
fn counts<'a>(issues: impl IntoIterator<Item = &'a Issue>) -> [usize; 4] {
    let mut totals = [0; 4];
    for i in issues {
        totals[i.details().severity as usize] += 1;
    }
    totals
}
pub fn issues_html(issues: &[Issue]) -> String {
    let [high, med, low, info] = counts(issues);
    let mut out = String::from(COMPACT_HEAD);
    writeln!(out,"{} &middot; {} findings &middot; High {high}, Medium {med}, Low {low}, Information {info}</p>",Local::now().to_rfc3339_opts(SecondsFormat::AutoSi,false),issues.len()).unwrap();
    let groups = by_site(issues);
    let grouped = groups.len() > 1;
    if grouped {
        out.push_str("<h2>Sites</h2>\n<table style=\"border-collapse:collapse\">\n<tr><th align=\"left\">Site</th><th>High</th><th>Medium</th><th>Low</th><th>Information</th></tr>\n");
        for (idx, (site, items)) in groups.iter().enumerate() {
            write!(
                out,
                "<tr><td style=\"padding:2px 24px 2px 0\"><a href=\"#site{}\">{}</a></td>",
                idx + 1,
                esc(site)
            )
            .unwrap();
            for n in counts(items.iter().copied()) {
                write!(out, "<td align=\"center\">{n}</td>").unwrap();
            }
            out.push_str("</tr>\n");
        }
        out.push_str("</table>\n");
    }
    for (idx, (site, items)) in groups.iter().enumerate() {
        if grouped {
            writeln!(out, "<hr>\n<h1 id=\"site{}\">{}</h1>", idx + 1, esc(site)).unwrap();
        }
        for i in items {
            compact_finding(&mut out, i);
        }
    }
    out.push_str("</body></html>\n");
    out
}
fn compact_finding(out: &mut String, i: &Issue) {
    let d = i.details();
    let sev = d.severity.label();
    writeln!(
        out,
        "<hr>\n<h2>{}</h2>\n<p><span class=\"sev {sev}\">{sev}</span> &middot; confidence {}</p>",
        esc(&d.title),
        d.confidence.label()
    )
    .unwrap();
    if let Some(check) = &d.check {
        writeln!(
            out,
            "<p class=\"meta\">Raised by: custom check {}</p>",
            esc(check)
        )
        .unwrap();
    }
    write!(out, "<p class=\"meta\">{}{}", esc(i.host()), esc(&d.path)).unwrap();
    if let Some(p) = d.param.as_deref().filter(|s| !s.is_empty()) {
        write!(out, " &middot; parameter {}", esc(p)).unwrap();
    }
    out.push_str("</p>\n");
    if i.location_count() > 1 {
        writeln!(
            out,
            "<p><b>Affected locations ({}):</b></p>\n<ul>",
            i.location_count()
        )
        .unwrap();
        for loc in i.locations() {
            writeln!(out, "<li>{}{}</li>", esc(i.host()), esc(&loc)).unwrap();
        }
        out.push_str("</ul>\n");
    }
    for (label, value) in [
        ("Issue detail", &d.detail),
        ("Background", &d.background),
        ("Remediation", &d.remediation),
        ("Evidence", &d.evidence),
    ] {
        if !value.trim().is_empty() {
            writeln!(out, "<p><b>{label}:</b> {}</p>", esc(value)).unwrap();
        }
    }
    if d.cwe > 0 {
        writeln!(out, "<p class=\"meta\">CWE-{}</p>", d.cwe).unwrap();
    }
    for (title, slot) in [("Request", &d.request), ("Response", &d.response)] {
        if let Some(message) = slot {
            let mut value = bytes::latin1(&message.raw()[..message.len().min(4000)]);
            if message.len() > 4000 {
                value.push_str("\n... (truncated)");
            }
            writeln!(out, "<p><b>{title}</b></p>\n<pre>{}</pre>", esc(&value)).unwrap();
        }
    }
}
fn element(out: &mut String, name: &str, value: &str) {
    let xml = report::strip_invalid_xml(value)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    writeln!(out, "    <{name}>{xml}</{name}>").unwrap();
}
pub fn issues_xml(issues: &[Issue]) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<issues>\n");
    for i in issues {
        let d = i.details();
        out.push_str("  <issue>\n");
        element(&mut out, "title", &d.title);
        element(&mut out, "severity", d.severity.label());
        element(&mut out, "confidence", d.confidence.label());
        element(&mut out, "host", i.host());
        element(&mut out, "path", &d.path);
        element(
            &mut out,
            "parameter",
            d.param.as_deref().unwrap_or_default(),
        );
        if let Some(check) = &d.check {
            element(&mut out, "raisedBy", &format!("custom check {check}"));
        }
        if i.location_count() > 1 {
            out.push_str("    <locations>\n");
            for loc in i.locations() {
                element(&mut out, "location", &loc);
            }
            out.push_str("    </locations>\n");
        }
        let cwe = if d.cwe > 0 {
            d.cwe.to_string()
        } else {
            String::new()
        };
        for (name, body) in [
            ("cwe", &cwe),
            ("detail", &d.detail),
            ("background", &d.background),
            ("remediation", &d.remediation),
            ("evidence", &d.evidence),
        ] {
            element(&mut out, name, body);
        }
        out.push_str("  </issue>\n");
    }
    out.push_str("</issues>\n");
    out
}
/// Prefix spreadsheet expressions before quoting the CSV cell.
pub fn csv(value: &str) -> String {
    let mut out = String::new();
    let quote = value.contains([',', '"', '\n', '\r']);
    if quote {
        out.push('"');
    }
    if value
        .trim_start_matches(' ')
        .starts_with(['=', '+', '-', '@', '\t', '\r', '\n'])
    {
        out.push('\'');
    }
    for c in value.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    if quote {
        out.push('"');
    }
    out
}
pub fn traffic_csv(entries: &[LogEntry]) -> String {
    let mut out =
        String::from("number,time,tool,method,url,status,length,mime,duration_ms,remote_ip\n");
    for e in entries {
        let m = &e.meta;
        let time = DateTime::<Local>::from(m.time)
            .format("%a %b %d %H:%M:%S %Z %Y")
            .to_string();
        writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{}",
            m.number,
            csv(&time),
            csv(&m.tool),
            csv(&e.request_info().method),
            csv(&e.url()),
            e.response_info().status,
            e.response_len(),
            csv(&e.response_info().mime),
            m.duration_millis,
            csv(&m.remote_ip)
        )
        .unwrap();
    }
    out
}
fn har_message(message: Option<&HttpMessage>, request_url: Option<&str>) -> Value {
    let headers: Vec<Value> = message
        .into_iter()
        .flat_map(HttpMessage::header_lines)
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some(json!({"name":name.trim(),"value":value.trim()}))
        })
        .collect();
    let size = message.map_or(0, |m| m.body().len());
    let body = message.map(HttpMessage::body_text).unwrap_or_default();
    let mime = message.map(HttpMessage::content_type).unwrap_or_default();
    let mut fields = json!({"httpVersion":"HTTP/1.1","headers":headers,"cookies":[],"headersSize":-1,"bodySize":size});
    if let Some(url) = request_url {
        fields["method"] = message.map(HttpMessage::method).unwrap_or_default().into();
        fields["url"] = url.into();
        fields["queryString"] = json!([]);
        if size > 0 {
            fields["postData"] = json!({"mimeType":mime,"text":body});
        }
    } else {
        fields["status"] = message.map_or(0, HttpMessage::status_code).into();
        fields["statusText"] = message
            .map(HttpMessage::status_text)
            .unwrap_or_default()
            .into();
        fields["content"] = json!({"size":size,"mimeType":mime,"text":body});
        fields["redirectURL"] = "".into();
    }
    fields
}
pub fn write_har(out: &mut dyn Write, entries: &[LogEntry]) -> io::Result<()> {
    out.write_all(
        br#"{"log":{"version":"1.2","creator":{"name":"Kibo","version":"1"},"entries":["#,
    )?;
    for (i, e) in entries.iter().enumerate() {
        if i != 0 {
            out.write_all(b",")?;
        }
        let started =
            DateTime::<Local>::from(e.meta.time).to_rfc3339_opts(SecondsFormat::Millis, false);
        let duration = e.meta.duration_millis;
        let request = har_message(e.request()?.as_deref(), Some(&e.url()));
        let response = har_message(e.response()?.as_deref(), None);
        let entry = json!({"startedDateTime":started,"time":duration,"request":request,"response":response,
            "cache":{},"timings":{"send":0,"wait":duration,"receive":0}});
        out.write_all(b"\n")?;
        serde_json::to_writer(&mut *out, &entry)?;
    }
    out.write_all(b"\n]}}\n")
}
pub fn traffic_har(entries: &[LogEntry]) -> io::Result<String> {
    let mut buf = Vec::new();
    write_har(&mut buf, entries)?;
    String::from_utf8(buf).map_err(io::Error::other)
}

fn time(stamp: SystemTime) -> String {
    DateTime::<Local>::from(stamp).to_rfc3339_opts(SecondsFormat::Millis, false)
}
fn plain(out: &mut dyn Write, tag: &str, value: &str) -> io::Result<()> {
    writeln!(out, "    <{tag}>{}</{tag}>", esc(value))
}
fn cdata(out: &mut dyn Write, tag: &str, value: &str) -> io::Result<()> {
    writeln!(
        out,
        "    <{tag}><![CDATA[{}]]></{tag}>",
        value.replace("]]>", "]]]]><![CDATA[>")
    )
}
fn body(
    out: &mut dyn Write,
    tag: &str,
    message: Option<&HttpMessage>,
    base64: bool,
) -> io::Result<()> {
    write!(out, "    <{tag} base64=\"{base64}\"><![CDATA[")?;
    let raw = message.map(HttpMessage::raw).unwrap_or_default();
    if base64 {
        let mut encoder = EncoderWriter::new(&mut *out, &BASE64_STANDARD);
        encoder.write_all(raw)?;
        encoder.finish()?;
    } else {
        // Track the previous two bytes across buffers so even a split CDATA
        // terminator cannot end the field. Plain mode preserves literal NULs.
        let mut buf = String::with_capacity(16 * 1024);
        let mut brackets = 0;
        for &b in raw {
            if b == b'>' && brackets == 2 {
                buf.push_str("]]><![CDATA[");
            }
            buf.push(char::from(b));
            brackets = if b == b']' { (brackets + 1).min(2) } else { 0 };
            if buf.len() >= 8192 {
                out.write_all(buf.as_bytes())?;
                buf.clear();
            }
        }
        out.write_all(buf.as_bytes())?;
    }
    writeln!(out, "]]></{tag}>")
}
fn item(out: &mut dyn Write, e: &LogEntry, base64: bool) -> io::Result<()> {
    let meta = &e.meta;
    let service = &meta.service;
    let request = e.request_info();
    let response = e.response_info();
    writeln!(out, "  <item>")?;
    plain(out, "time", &time(meta.time))?;
    cdata(out, "url", &e.url())?;
    writeln!(
        out,
        "    <host ip=\"{}\">{}</host>",
        esc(&meta.remote_ip),
        esc(service.host())
    )?;
    plain(out, "port", &service.port().to_string())?;
    plain(out, "protocol", service.protocol())?;
    cdata(out, "method", &request.method)?;
    cdata(out, "path", &request.path)?;
    plain(
        out,
        "extension",
        if request.extension.is_empty() {
            "null"
        } else {
            &request.extension
        },
    )?;
    body(out, "request", e.request()?.as_deref(), base64)?;
    let status = if response.status == 0 {
        String::new()
    } else {
        response.status.to_string()
    };
    plain(out, "status", &status)?;
    plain(out, "responselength", &e.response_len().to_string())?;
    plain(out, "mimetype", &response.mime)?;
    body(out, "response", e.response()?.as_deref(), base64)?;
    cdata(out, "comment", &meta.notes)?;
    writeln!(out, "  </item>")
}
pub fn write_items(out: &mut dyn Write, entries: &[LogEntry], base64: bool) -> io::Result<()> {
    writeln!(out, "<?xml version=\"1.1\"?>")?;
    writeln!(
        out,
        "<!-- Plain message data can contain NUL or other bytes that XML parsers reject. Choose Base64 to preserve binary content. -->"
    )?;
    out.write_all(ITEMS_DOCTYPE.as_bytes())?;
    writeln!(
        out,
        "<items exportTool=\"Kibo\" exportVersion=\"{}\" exportTime=\"{}\">",
        esc(env!("CARGO_PKG_VERSION")),
        time(SystemTime::now())
    )?;
    for e in entries {
        item(out, e, base64)?;
    }
    writeln!(out, "</items>")
}
pub fn items_xml(entries: &[LogEntry], base64: bool) -> io::Result<String> {
    let mut buf = Vec::new();
    write_items(&mut buf, entries, base64)?;
    String::from_utf8(buf).map_err(io::Error::other)
}
/// Keep an existing export intact on a disk read, encoding or write error.
/// Stream into a sibling temp file so large histories do not need a second copy.
pub fn save_with(
    path: &Path,
    write: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<u64> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    {
        let mut out = BufWriter::new(tmp.as_file_mut());
        write(&mut out)?;
        out.flush()?;
    }
    tmp.as_file().sync_all()?;
    let length = tmp.as_file().metadata()?.len();
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(length)
}
pub fn save(path: &Path, content: &str) -> io::Result<u64> {
    save_with(path, |out| out.write_all(content.as_bytes()))
}
pub fn save_dialog(suggested: &str, content: &str) -> io::Result<Option<PathBuf>> {
    let target = rfd::FileDialog::new()
        .set_title("Export")
        .set_file_name(suggested)
        .save_file();
    if let Some(path) = &target {
        save(path, content)?;
    }
    Ok(target)
}
