//! Pure response inspection for comments, inline/external scripts, and references
//! from engagement.ContentFinder.

use crate::core::http_message::HttpMessage;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    pub src: Option<String>,
    pub code: String,
}

impl Script {
    pub fn external(&self) -> bool {
        self.src.is_some()
    }

    pub fn summary(&self) -> String {
        if let Some(src) = &self.src {
            return src.clone();
        }
        let collapsed: String = self.code.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.chars().count() > 120 {
            let cut: String = collapsed.chars().take(120).collect();
            format!("{cut}...")
        } else {
            collapsed
        }
    }
}

struct Element<'a> {
    attrs: &'a str,
    code: &'a str,
    start: usize,
    end: usize,
}

pub fn is_script(resp: &HttpMessage) -> bool {
    let ct = resp.content_type().to_ascii_lowercase();
    ct.contains("javascript") || ct.contains("ecmascript")
}

fn is_text(resp: &HttpMessage) -> bool {
    if resp.body().is_empty() {
        return false;
    }
    let ct = resp.content_type().to_ascii_lowercase();
    ct.is_empty()
        || ct.contains("html")
        || ct.contains("xml")
        || ct.contains("javascript")
        || ct.contains("ecmascript")
        || ct.contains("json")
        || ct.contains("css")
        || ct.starts_with("text/")
}

pub fn comments(resp: &HttpMessage) -> Vec<String> {
    let mut out = Vec::new();
    if !is_text(resp) {
        return out;
    }
    let body = resp.body_text();
    if is_script(resp) {
        script_comments(&body, &mut out);
        return out;
    }

    let mut page = String::new();
    let mut last = 0usize;
    let mut in_scripts = Vec::new();
    for elem in script_elements(&body) {
        page.push_str(&body[last..elem.start]);
        last = elem.end;
        script_comments(elem.code, &mut in_scripts);
    }
    page.push_str(&body[last..]);

    let mut at = 0usize;
    while let Some(rel) = page[at..].find("<!--") {
        let start = at + rel + 4;
        let Some(end_rel) = page[start..].find("-->") else {
            break;
        };
        push_trimmed(&mut out, &page[start..start + end_rel]);
        at = start + end_rel + 3;
    }
    out.extend(in_scripts);
    out
}

pub fn script_comments(src: &str, out: &mut Vec<String>) {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' || b == b'`' {
            i = skip_string(src, i);
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let body_start = i + 2;
            let body_end = src[body_start..]
                .find("*/")
                .map_or(bytes.len(), |rel| body_start + rel);
            push_trimmed(out, &src[body_start..body_end]);
            i = (body_end + 2).min(bytes.len());
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let mut end = i + 2;
            while end < bytes.len() && bytes[end] != b'\n' && bytes[end] != b'\r' {
                end += 1;
            }
            push_trimmed(out, &src[i + 2..end]);
            i = end;
        } else {
            i += src[i..]
                .chars()
                .next()
                .map_or(1, char::len_utf8);
        }
    }
}

pub fn scripts(resp: &HttpMessage) -> Vec<Script> {
    let mut out = Vec::new();
    if !is_text(resp) {
        return out;
    }
    let body = resp.body_text();
    if is_script(resp) {
        if !body.trim().is_empty() {
            out.push(Script {
                src: None,
                code: body,
            });
        }
        return out;
    }

    for elem in script_elements(&body) {
        if let Some(src_val) = extract_src_attr(elem.attrs) {
            out.push(Script {
                src: Some(src_val),
                code: String::new(),
            });
        } else if !elem.code.trim().is_empty() {
            out.push(Script {
                src: None,
                code: elem.code.to_owned(),
            });
        }
    }
    out
}

pub fn refers_to(resp: &HttpMessage, same_host: bool, full_url: &str, path: &str) -> bool {
    if !is_text(resp) {
        return false;
    }
    let body = resp.body_text();
    if !full_url.is_empty() && contains_bounded(&body, full_url) {
        return true;
    }
    if !same_host || path.len() < 2 {
        return false;
    }
    contains_bounded(&body, path)
}

fn contains_bounded(body: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut at = 0usize;
    while let Some(rel) = body[at..].find(needle) {
        let end = at + rel + needle.len();
        if end >= body.len() || needle.ends_with('/') {
            return true;
        }
        if let Some(next) = body[end..].chars().next()
            && !next.is_ascii_alphanumeric()
            && next != '-'
            && next != '_'
            && next != '.'
            && next != '/'
        {
            return true;
        }
        at = end;
    }
    false
}

fn script_elements(body: &str) -> Vec<Element<'_>> {
    let lower = body.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut from = 0usize;
    while let Some(open_rel) = lower[from..].find("<script") {
        let open_start = from + open_rel;
        let after_tag = open_start + 7;
        let boundary = lower
            .as_bytes()
            .get(after_tag)
            .copied()
            .is_some_and(|b| b.is_ascii_whitespace() || b == b'>');
        if !boundary {
            from = after_tag;
            continue;
        }
        let Some(gt_rel) = body[after_tag..].find('>') else {
            break;
        };
        let gt = after_tag + gt_rel;
        let Some(close_end) = find_script_close(&lower, gt + 1) else {
            break;
        };
        let close_start = gt + 1
            + lower[gt + 1..close_end]
                .rfind("</script")
                .unwrap_or_default();
        out.push(Element {
            attrs: &body[after_tag..gt],
            code: &body[gt + 1..close_start],
            start: open_start,
            end: close_end,
        });
        from = close_end;
    }
    out
}

fn find_script_close(lower: &str, from: usize) -> Option<usize> {
    let mut pos = from;
    while let Some(rel) = lower[pos..].find("</script") {
        let start = pos + rel;
        let mut cursor = start + 8;
        let bytes = lower.as_bytes();
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor < bytes.len() && bytes[cursor] == b'>' {
            return Some(cursor + 1);
        }
        pos = start + 8;
    }
    None
}

fn extract_src_attr(attrs: &str) -> Option<String> {
    let lower = attrs.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("src") {
        let start = pos + rel;
        let before_ok = start == 0
            || !bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_';
        if !before_ok {
            pos = start + 3;
            continue;
        }
        let mut cursor = start + 3;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'=') {
            pos = start + 3;
            continue;
        }
        cursor += 1;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= bytes.len() {
            return None;
        }
        let quote = bytes[cursor];
        if quote == b'"' || quote == b'\'' {
            let val_start = cursor + 1;
            let val_end = attrs[val_start..]
                .find(quote as char)
                .map_or(attrs.len(), |r| val_start + r);
            return Some(attrs[val_start..val_end].to_owned());
        }
        let val_start = cursor;
        let mut val_end = val_start;
        while val_end < bytes.len() && !bytes[val_end].is_ascii_whitespace() && bytes[val_end] != b'>'
        {
            val_end += 1;
        }
        if val_end > val_start {
            return Some(attrs[val_start..val_end].to_owned());
        }
        pos = cursor;
    }
    None
}

fn skip_string(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == quote {
            return i + 1;
        }
        if quote != b'`' && (b == b'\n' || b == b'\r') {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn push_trimmed(out: &mut Vec<String>, text: &str) {
    let trimmed = text.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_owned());
    }
}
