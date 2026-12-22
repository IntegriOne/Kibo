//! Display-only formatting and source line tracking from ui.PrettyPrint.
//! Never replace an editable message with its presentation text.
use std::borrow::Cow;

pub const MAX_CHARS: usize = 400_000;
const MAX_INDENT_DEPTH: usize = 20;
const VOID: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

pub fn wrap_long_lines(text: &str, max: usize) -> Cow<'_, str> {
    if max == 0 || text.encode_utf16().take(max.saturating_add(1)).count() <= max {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut count = 0;
    while let Some(c) = chars.next() {
        out.push(c);
        if matches!(c, '\r' | '\n') {
            count = 0;
            continue;
        }
        count += c.len_utf16();
        if count >= max {
            if !matches!(chars.peek(), Some('\r' | '\n')) {
                out.push('\n');
            }
            count = 0;
        }
    }
    Cow::Owned(out)
}

pub fn message<'a>(text: &'a str, content_type: &str) -> Cow<'a, str> {
    let unchanged = Cow::Borrowed(text);
    if text.encode_utf16().take(MAX_CHARS + 1).count() > MAX_CHARS {
        return unchanged;
    }
    let Some(start) = text
        .find("\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| text.find("\n\n").map(|i| i + 2))
    else {
        return unchanged;
    };
    let (head, body) = text.split_at(start);
    let view = format_body(body, content_type);
    if view == body {
        return unchanged;
    }
    let mut out = String::with_capacity(head.len() + view.len());
    out.push_str(head);
    out.push_str(&view);
    Cow::Owned(out)
}

pub fn is_javascript_mime(content_type: &str) -> bool {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        mime.as_str(),
        "application/javascript"
            | "application/x-javascript"
            | "text/javascript"
            | "text/x-javascript"
            | "application/ecmascript"
            | "text/ecmascript"
    ) || mime.ends_with("+javascript")
        || mime.ends_with("+ecmascript")
}

pub fn format_body<'a>(body: &'a str, content_type: &str) -> Cow<'a, str> {
    let unchanged = Cow::Borrowed(body);
    if body.encode_utf16().take(MAX_CHARS + 1).count() > MAX_CHARS {
        return unchanged;
    }
    let trimmed = body.trim_start();
    if trimmed.is_empty() {
        return unchanged;
    }
    let ct = content_type.to_ascii_lowercase();
    let mut view = if is_javascript_mime(content_type) {
        javascript(body)
    } else if ct.contains("json") || trimmed.starts_with(['{', '[']) {
        json(body)
    } else if ct.contains("html") || ct.contains("xml") || trimmed.starts_with('<') {
        markup(body)
    } else {
        return unchanged;
    };
    if body.ends_with('\n') && !view.ends_with('\n') {
        view.to_mut().push('\n');
    }
    view
}

/// Zero denotes an extra display line. Fall back to ordinary numbering if the
/// texts do not correspond or no new numbering is needed.
pub fn source_lines(raw: &str, pretty: &str) -> Option<Vec<usize>> {
    let raw: Cow<'_, str> = if raw.contains("\r\n") {
        Cow::Owned(raw.replace("\r\n", "\n"))
    } else {
        Cow::Borrowed(raw)
    };
    let pretty: Cow<'_, str> = if pretty.contains("\r\n") {
        Cow::Owned(pretty.replace("\r\n", "\n"))
    } else {
        Cow::Borrowed(pretty)
    };
    if *raw == *pretty {
        return None;
    }
    let lines: Vec<_> = raw.split('\n').collect();
    let mut src = raw.chars();
    let (mut source, mut last, mut current) = (1, 0, 0);
    let mut result = Vec::new();
    for line in pretty.split('\n') {
        let mut number = 0;
        let mut begun = false;
        for c in line.chars().filter(|c| !c.is_whitespace()) {
            loop {
                let found = src.next()?;
                if found == '\n' {
                    source += 1;
                }
                if !found.is_whitespace() {
                    if c != found {
                        return None;
                    }
                    break;
                }
            }
            if !begun && source > last {
                number = source;
                last = source;
            }
            begun = true;
            current = source;
        }
        if !begun && current + 1 > last && lines.get(current).is_some_and(|s| s.trim().is_empty()) {
            current += 1;
            number = current;
            last = current;
        }
        result.push(number);
    }
    src.all(char::is_whitespace).then_some(result)
}

fn newline(out: &mut String, depth: usize) {
    out.push('\n');
    for _ in 0..depth.min(MAX_INDENT_DEPTH) {
        out.push_str("  ");
    }
}

/// Process the original token stream to retain ordering, repeated keys and number spelling.
pub fn json(body: &str) -> Cow<'_, str> {
    let s = body.trim();
    if !s.starts_with(['{', '[']) {
        return Cow::Borrowed(body);
    }
    let mut out = String::with_capacity(s.len());
    let mut stack = Vec::new();
    let mut quoted = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            out.push(c);
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if c == '"' {
                quoted = false;
            }
            continue;
        }
        match c {
            '"' => {
                quoted = true;
                out.push(c);
            }
            '{' | '[' => {
                let close = if c == '{' { '}' } else { ']' };
                out.push(c);
                while chars.next_if(|c| c.is_whitespace()).is_some() {}
                if chars.next_if_eq(&close).is_some() {
                    newline(&mut out, stack.len());
                    out.push(close);
                } else {
                    stack.push(close);
                    newline(&mut out, stack.len());
                }
            }
            '}' | ']' => {
                if stack.pop() != Some(c) {
                    return Cow::Borrowed(body);
                }
                newline(&mut out, stack.len());
                out.push(c);
            }
            ',' => {
                out.push(c);
                newline(&mut out, stack.len());
            }
            c if c.is_whitespace() => {}
            _ => out.push(c),
        }
    }
    if quoted || !stack.is_empty() {
        Cow::Borrowed(body)
    } else {
        Cow::Owned(out)
    }
}

fn tag_end(s: &str) -> usize {
    if s.starts_with("<!--") {
        return s.find("-->").map_or(s.len(), |n| n + 3);
    }
    let mut quote = None;
    for (i, c) in s.char_indices().skip(1) {
        match quote {
            Some(q) if q == c => quote = None,
            Some(_) => {}
            None if c == '>' => return i + 1,
            None if matches!(c, '\'' | '"') => quote = Some(c),
            _ => {}
        }
    }
    s.len()
}
fn fold_lines(out: &mut String, s: &str) {
    let mut lines = s.split('\n').map(str::trim).filter(|s| !s.is_empty());
    if let Some(first) = lines.next() {
        out.push_str(first);
    }
    for line in lines {
        out.push(' ');
        out.push_str(line);
    }
}
pub fn markup(body: &str) -> Cow<'_, str> {
    let mut s = body.trim();
    if !s.starts_with('<') {
        return Cow::Borrowed(body);
    }
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    let mut after_declaration = false;
    while !s.is_empty() {
        if !s.starts_with('<') {
            let (text, rest) = s.split_at(s.find('<').unwrap_or(s.len()));
            s = rest;
            if !text.trim().is_empty() {
                after_declaration = false;
                newline(&mut out, depth);
                fold_lines(&mut out, text);
            }
            continue;
        }
        let (tag, rest) = s.split_at(tag_end(s));
        s = rest;
        let closing = tag.starts_with("</");
        let name_tail = &tag[if closing { 2 } else { 1 }..];
        let name_len = name_tail
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | ':')))
            .unwrap_or(name_tail.len());
        let name = &name_tail[..name_len];
        let declaration = tag.starts_with("<!") || tag.starts_with("<?");
        if closing {
            depth = depth.saturating_sub(1);
        }
        // Only leading declarations can share a line with the root. Avoid
        // rescanning the complete output after each processing instruction.
        let first_line = out.is_empty() || after_declaration;
        if !first_line {
            newline(&mut out, depth);
        }
        out.push_str(tag);
        after_declaration =
            first_line && declaration && !tag.starts_with("<!--") && !tag.contains('\n');
        if closing
            || declaration
            || tag.ends_with("/>")
            || VOID.iter().any(|v| v.eq_ignore_ascii_case(name))
        {
            continue;
        }
        depth += 1;
        let close_tag = if name.eq_ignore_ascii_case("style") {
            Some((true, b"</style".as_slice()))
        } else if name.eq_ignore_ascii_case("script") {
            Some((false, b"</script".as_slice()))
        } else {
            None
        };
        if let Some((is_style, end)) = close_tag {
            let at = s
                .as_bytes()
                .windows(end.len())
                .position(|w| w.eq_ignore_ascii_case(end))
                .unwrap_or(s.len());
            let raw = s[..at].trim();
            if is_style {
                css(raw, &mut out, depth);
            } else if !raw.is_empty() {
                if script_is_json(tag) {
                    let formatted = json(raw);
                    for line in formatted.lines() {
                        newline(&mut out, depth);
                        out.push_str(line);
                    }
                } else {
                    newline(&mut out, depth);
                    javascript_into(raw, &mut out, depth);
                }
            }
            s = &s[at..];
        }
    }
    Cow::Owned(out)
}

fn css_line(out: &mut String, depth: usize, line: &mut String, end: &str) {
    let text = line.trim();
    if !text.is_empty() || !matches!(end, "" | ";") {
        newline(out, depth);
        out.push_str(text);
        out.push_str(end);
    }
    line.clear();
}
pub fn css(raw: &str, out: &mut String, depth: usize) {
    let mut level = 0usize;
    let mut line = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' => {
                line.push(c);
                while let Some(d) = chars.next() {
                    line.push(d);
                    if d == c {
                        break;
                    }
                    if d == '\\'
                        && let Some(e) = chars.next()
                    {
                        line.push(e);
                    }
                }
            }
            '/' if chars.next_if_eq(&'*').is_some() => {
                line.push_str("/*");
                while let Some(d) = chars.next() {
                    line.push(d);
                    if d == '*' && chars.next_if_eq(&'/').is_some() {
                        line.push('/');
                        break;
                    }
                }
            }
            '(' => {
                let mut open = 1;
                let mut expr = String::from("(");
                for d in chars.by_ref() {
                    expr.push(d);
                    if d == '(' {
                        open += 1;
                    } else if d == ')' {
                        open -= 1;
                    }
                    if open == 0 {
                        break;
                    }
                }
                fold_lines(&mut line, &expr);
            }
            '{' => {
                css_line(out, depth + level, &mut line, "{");
                level += 1;
            }
            ';' => css_line(out, depth + level, &mut line, ";"),
            '}' => {
                css_line(out, depth + level, &mut line, "");
                level = level.saturating_sub(1);
                css_line(out, depth + level, &mut line, "}");
            }
            c if c.is_whitespace() => {
                if !line.is_empty() && !line.ends_with([' ', ':', ',']) {
                    line.push(' ');
                }
            }
            _ => {
                if level > 0 && matches!(c, ':' | ',') && line.ends_with(' ') {
                    line.pop();
                }
                line.push(c);
            }
        }
    }
    css_line(out, depth + level, &mut line, "");
}

fn script_is_json(tag: &str) -> bool {
    let lower = tag.to_ascii_lowercase();
    lower.contains("ld+json")
        || lower.contains("application/json")
        || lower.contains("importmap")
        || lower.contains("speculationrules")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsBlock {
    Brace,
    Paren,
    Bracket,
    TemplateExpr,
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || matches!(c, '_' | '$')
}

fn is_ident_cont(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '$')
}

fn keyword_allows_regex(word: &str) -> bool {
    matches!(
        word,
        "return"
            | "throw"
            | "case"
            | "in"
            | "of"
            | "typeof"
            | "void"
            | "delete"
            | "new"
            | "yield"
            | "await"
            | "else"
            | "do"
            | "export"
    )
}

fn keyword_space_before_paren(word: &str) -> bool {
    matches!(
        word,
        "if" | "for" | "while" | "switch" | "catch" | "with" | "return" | "throw" | "case" | "await"
    )
}

fn flush_js_ws(out: &mut String, indent: usize, pending_nl: &mut bool, pending_sp: &mut bool) {
    if *pending_nl {
        if !out.is_empty() && !out.ends_with('\n') {
            newline(out, indent);
        } else if out.ends_with('\n') {
            for _ in 0..indent.min(MAX_INDENT_DEPTH) {
                out.push_str("  ");
            }
        }
        *pending_nl = false;
        *pending_sp = false;
    } else if *pending_sp {
        if !out.is_empty() && !out.ends_with([' ', '\n', '\t', '(', '[', '{']) {
            out.push(' ');
        }
        *pending_sp = false;
    }
}

fn copy_js_quoted(quote: char, chars: &mut std::iter::Peekable<std::str::Chars<'_>>, out: &mut String) {
    out.push(quote);
    while let Some(d) = chars.next() {
        out.push(d);
        if d == '\\' {
            if let Some(e) = chars.next() {
                out.push(e);
            }
        } else if d == quote {
            break;
        }
    }
}

fn copy_js_template_segment(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    out: &mut String,
) -> bool {
    while let Some(d) = chars.next() {
        out.push(d);
        if d == '\\' {
            if let Some(e) = chars.next() {
                out.push(e);
            }
        } else if d == '`' {
            return false;
        } else if d == '$' && chars.next_if_eq(&'{').is_some() {
            out.push('{');
            return true;
        }
    }
    false
}

/// Display-only pure-Rust token-based JavaScript beautifier.
/// Never drops or alters non-whitespace characters so `source_lines()` stays exact.
pub fn javascript(body: &str) -> Cow<'_, str> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Cow::Borrowed(body);
    }
    let mut out = String::with_capacity(trimmed.len() + trimmed.len() / 6);
    javascript_into(trimmed, &mut out, 0);
    if out == body {
        Cow::Borrowed(body)
    } else {
        Cow::Owned(out)
    }
}

pub fn javascript_into(raw: &str, out: &mut String, base_depth: usize) {
    let mut chars = raw.trim().chars().peekable();
    let mut blocks: Vec<JsBlock> = Vec::new();
    let mut indent = base_depth;
    let mut pending_nl = false;
    let mut pending_sp = false;
    let mut allow_regex = true;
    let mut last_word = String::new();
    let mut after_close_brace = false;

    while let Some(c) = chars.next() {
        if c.is_whitespace() {
            if c == '\n' && !matches!(blocks.last(), Some(JsBlock::Paren)) {
                pending_nl = true;
            } else if !pending_nl {
                pending_sp = true;
            }
            continue;
        }

        if after_close_brace {
            after_close_brace = false;
            if matches!(c, ';' | ',' | ')' | ']' | '.') {
                pending_nl = false;
                pending_sp = false;
            } else if is_ident_start(c) {
                let mut peek_chars = chars.clone();
                let mut word = String::new();
                word.push(c);
                while let Some(&nc) = peek_chars.peek() {
                    if is_ident_cont(nc) {
                        word.push(nc);
                        peek_chars.next();
                    } else {
                        break;
                    }
                }
                if matches!(word.as_str(), "else" | "catch" | "finally" | "while") {
                    pending_nl = false;
                    pending_sp = true;
                }
            }
        }

        match c {
            '\'' | '"' => {
                flush_js_ws(out, indent, &mut pending_nl, &mut pending_sp);
                copy_js_quoted(c, &mut chars, out);
                last_word.clear();
                allow_regex = false;
            }
            '`' => {
                flush_js_ws(out, indent, &mut pending_nl, &mut pending_sp);
                out.push('`');
                if copy_js_template_segment(&mut chars, out) {
                    blocks.push(JsBlock::TemplateExpr);
                    allow_regex = true;
                } else {
                    allow_regex = false;
                }
                last_word.clear();
            }
            '/' if chars.next_if_eq(&'/').is_some() => {
                flush_js_ws(out, indent, &mut pending_nl, &mut pending_sp);
                out.push_str("//");
                while let Some(&nc) = chars.peek() {
                    if nc == '\n' {
                        break;
                    }
                    out.push(chars.next().unwrap_or(nc));
                }
                pending_nl = true;
                last_word.clear();
                allow_regex = true;
            }
            '/' if chars.next_if_eq(&'*').is_some() => {
                flush_js_ws(out, indent, &mut pending_nl, &mut pending_sp);
                out.push_str("/*");
                let mut multiline = false;
                while let Some(d) = chars.next() {
                    out.push(d);
                    if d == '\n' {
                        multiline = true;
                    }
                    if d == '*' && chars.next_if_eq(&'/').is_some() {
                        out.push('/');
                        break;
                    }
                }
                if multiline {
                    pending_nl = true;
                } else {
                    pending_sp = true;
                }
                last_word.clear();
            }
            '/' if allow_regex => {
                flush_js_ws(out, indent, &mut pending_nl, &mut pending_sp);
                out.push('/');
                let mut in_class = false;
                while let Some(&d) = chars.peek() {
                    if d == '\n' {
                        break;
                    }
                    let d = chars.next().unwrap_or(d);
                    out.push(d);
                    if d == '\\' {
                        if let Some(&e) = chars.peek() {
                            if e != '\n' {
                                out.push(chars.next().unwrap_or(e));
                            }
                        }
                    } else if d == '[' {
                        in_class = true;
                    } else if d == ']' {
                        in_class = false;
                    } else if d == '/' && !in_class {
                        break;
                    }
                }
                while let Some(&f) = chars.peek() {
                    if f.is_ascii_alphabetic() {
                        out.push(chars.next().unwrap_or(f));
                    } else {
                        break;
                    }
                }
                last_word.clear();
                allow_regex = false;
            }
            '{' => {
                let mut lookahead = chars.clone();
                while lookahead.next_if(|ch| ch.is_whitespace()).is_some() {}
                let is_empty = lookahead.peek() == Some(&'}');
                if !pending_nl
                    && !out.is_empty()
                    && !out.ends_with([' ', '\n', '(', '[', '{', '=', ':', ',', ';', '!'])
                {
                    pending_sp = true;
                }
                flush_js_ws(out, indent, &mut pending_nl, &mut pending_sp);
                if is_empty {
                    while chars.next_if(|ch| ch.is_whitespace()).is_some() {}
                    let _ = chars.next();
                    out.push_str("{}");
                    allow_regex = false;
                } else {
                    out.push('{');
                    blocks.push(JsBlock::Brace);
                    indent += 1;
                    pending_nl = true;
                    allow_regex = true;
                }
                last_word.clear();
            }
            '}' => {
                if let Some(JsBlock::TemplateExpr) = blocks.last().copied() {
                    blocks.pop();
                    out.push('}');
                    if copy_js_template_segment(&mut chars, out) {
                        blocks.push(JsBlock::TemplateExpr);
                        allow_regex = true;
                    } else {
                        allow_regex = false;
                    }
                    last_word.clear();
                    continue;
                }
                if matches!(blocks.last(), Some(JsBlock::Brace)) {
                    blocks.pop();
                    indent = indent.saturating_sub(1);
                }
                pending_nl = true;
                flush_js_ws(out, indent, &mut pending_nl, &mut pending_sp);
                out.push('}');
                pending_nl = true;
                after_close_brace = true;
                last_word.clear();
                allow_regex = true;
            }
            '(' => {
                if !last_word.is_empty() && keyword_space_before_paren(&last_word) {
                    pending_sp = true;
                }
                flush_js_ws(out, indent, &mut pending_nl, &mut pending_sp);
                out.push('(');
                blocks.push(JsBlock::Paren);
                last_word.clear();
                allow_regex = true;
            }
            ')' => {
                if matches!(blocks.last(), Some(JsBlock::Paren)) {
                    blocks.pop();
                }
                pending_sp = false;
                pending_nl = false;
                out.push(')');
                last_word.clear();
                allow_regex = false;
            }
            '[' => {
                flush_js_ws(out, indent, &mut pending_nl, &mut pending_sp);
                out.push('[');
                blocks.push(JsBlock::Bracket);
                last_word.clear();
                allow_regex = true;
            }
            ']' => {
                if matches!(blocks.last(), Some(JsBlock::Bracket)) {
                    blocks.pop();
                }
                pending_sp = false;
                out.push(']');
                last_word.clear();
                allow_regex = false;
            }
            ';' => {
                pending_sp = false;
                pending_nl = false;
                out.push(';');
                if matches!(blocks.last(), Some(JsBlock::Paren)) {
                    pending_sp = true;
                } else {
                    pending_nl = true;
                }
                last_word.clear();
                allow_regex = true;
            }
            ',' => {
                pending_sp = false;
                pending_nl = false;
                out.push(',');
                if matches!(blocks.last(), Some(JsBlock::Brace)) {
                    pending_nl = true;
                } else {
                    pending_sp = true;
                }
                last_word.clear();
                allow_regex = true;
            }
            ':' => {
                out.push(':');
                pending_sp = true;
                last_word.clear();
                allow_regex = true;
            }
            _ if is_ident_start(c) => {
                flush_js_ws(out, indent, &mut pending_nl, &mut pending_sp);
                last_word.clear();
                last_word.push(c);
                out.push(c);
                while let Some(&nc) = chars.peek() {
                    if is_ident_cont(nc) {
                        last_word.push(nc);
                        out.push(chars.next().unwrap_or(nc));
                    } else {
                        break;
                    }
                }
                allow_regex = keyword_allows_regex(&last_word);
            }
            _ if c.is_ascii_digit() => {
                flush_js_ws(out, indent, &mut pending_nl, &mut pending_sp);
                out.push(c);
                while let Some(&nc) = chars.peek() {
                    if nc.is_ascii_alphanumeric() || matches!(nc, '.' | '_') {
                        out.push(chars.next().unwrap_or(nc));
                    } else {
                        break;
                    }
                }
                last_word.clear();
                allow_regex = false;
            }
            _ => {
                flush_js_ws(out, indent, &mut pending_nl, &mut pending_sp);
                out.push(c);
                last_word.clear();
                allow_regex = matches!(
                    c,
                    '=' | '!' | '<' | '>' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^' | '~' | '?'
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_lines_and_markup_zero_alloc_paths_preserve_contract() {
        let raw =
            "HTTP/1.0 200 OK\r\nContent-type: text/html\r\n\r\n<html><body>hello</body></html>\n";
        let formatted = message(raw, "text/html");
        let lines = source_lines(raw, &formatted).unwrap();
        assert_eq!(&lines[..4], &[1, 2, 3, 4]);
        assert!(lines[4..lines.len() - 1].iter().all(|&n| n == 0));
        assert_eq!(*lines.last().unwrap(), 5);
        assert!(source_lines(raw, raw).is_none());
        assert!(source_lines("a\nb", "a\nc").is_none());

        let styled = markup(
            "<HTML><STYLE>body { margin : 0 }</style><SCRIPT>if (a < b) { go(); }</SCRIPT><BR></html>",
        );
        assert!(styled.contains("margin:0"));
        assert!(styled.contains("if (a < b) {\n      go();\n    }"));
        assert!(source_lines(
            "<HTML><STYLE>body { margin : 0 }</style><SCRIPT>if (a < b) { go(); }</SCRIPT><BR></html>",
            &styled
        )
        .is_some());

        // JavaScript MIME detection and beautification
        for mime in [
            "application/javascript",
            "application/javascript; charset=utf-8",
            "application/x-javascript",
            "text/javascript",
            "text/x-javascript",
            "application/ecmascript",
        ] {
            assert!(is_javascript_mime(mime), "{mime}");
        }
        assert!(!is_javascript_mime("application/json"));
        assert!(!is_javascript_mime("text/html"));

        let js_raw = "function greet(x){const re=/a;b}/gi;for(let i=0;i<2;i++){console.log(`${x}:${i}`,{a:1,b:2});}return re.test(x);}";
        let js_msg = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-javascript\r\n\r\n{js_raw}"
        );
        let js_pretty = message(&js_msg, "application/x-javascript");
        assert!(js_pretty.contains("function greet(x) {\n  const re=/a;b}/gi;\n"));
        assert!(js_pretty.contains("for (let i=0; i<2; i++) {\n"));
        assert!(js_pretty.contains("a: 1,\n"));
        assert!(source_lines(&js_msg, &js_pretty).is_some());

        // Inline JSON script stays JSON-formatted
        let ld = markup("<script type=\"application/ld+json\">{\"a\":1,\"b\":2}</script>");
        assert!(ld.contains("\"a\":1,\n    \"b\":2"));

        // Unclosed string/comment/regex never panics or drops bytes
        let partial = "const s = \"unclosed; /* open comment";
        assert_eq!(javascript(partial), partial);

        // Nesting bounds (PrettyPrintNestingTest)
        let deep_tags = "<a>".repeat(5_000);
        let msg_tags = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{deep_tags}");
        let out_tags = message(&msg_tags, "text/html");
        assert!(out_tags.len() < deep_tags.len() * 50);

        let deep_json = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
        let msg_json =
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{deep_json}");
        let out_json = message(&msg_json, "application/json");
        assert!(out_json.len() < deep_json.len() * 50);
    }
}
