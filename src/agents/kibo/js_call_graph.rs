//! Static JavaScript AST-style call graph extractor for Web Memory.
//!
//! Zero-dependency lexer + scope-aware recursive parser producing:
//! - [`JsSymbol`]: functions, arrow functions, methods, constructors, and classes
//!   with 1-based `(line, col)` spans.
//! - [`JsCallSite`]: static `CALLS` edges (`caller -> callee`) resolved within the
//!   same file (`same_file`), plus dynamic-call detection (`eval`, `Function`,
//!   computed member calls `obj[expr]()`).
//!
//! Static AST analysis cannot resolve every dynamic JavaScript dispatch; callers
//! should treat `resolution = "unresolved"` and `is_dynamic = true` explicitly.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_JS_AST_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_JS_TOKENS: usize = 250_000;
pub const MAX_SYMBOLS_PER_ASSET: usize = 10_000;
pub const MAX_CALLS_PER_ASSET: usize = 40_000;
const MAX_NESTING_DEPTH: usize = 256;

/// Resolution state of a static JS `CALLS` edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallResolution {
    SameFile,
    CrossFile,
    Ambiguous,
    Unresolved,
    Dynamic,
}

impl CallResolution {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SameFile => "same_file",
            Self::CrossFile => "cross_file",
            Self::Ambiguous => "ambiguous",
            Self::Unresolved => "unresolved",
            Self::Dynamic => "dynamic",
        }
    }
}

/// Extracted JavaScript symbol (function, arrow, method, class, or module root).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsSymbol {
    /// Stable per-asset symbol key (e.g. `fn:calculate@1:1`, `method:Cart.add@12:3`).
    pub symbol_id: String,
    pub name: String,
    pub qualified_name: String,
    /// `function | arrow | method | constructor | class`
    pub kind: String,
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub is_exported: bool,
}

/// Extracted call edge from an enclosing symbol (or `<module>`) to a callee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsCallSite {
    pub caller_symbol_id: String,
    pub caller_name: String,
    /// Bare or member callee name (e.g. `total`, `this.save`, `api.post`).
    pub callee_name: String,
    /// Unqualified tail identifier for cross-file lookup (e.g. `save`, `post`).
    pub callee_short_name: String,
    /// Same-file resolved target `symbol_id` when matched deterministically.
    pub resolved_symbol_id: Option<String>,
    pub line: usize,
    pub col: usize,
    pub resolution: CallResolution,
    pub is_dynamic: bool,
}

/// Output of [`extract_js_call_graph`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsCallGraph {
    pub symbols: Vec<JsSymbol>,
    pub calls: Vec<JsCallSite>,
    pub dynamic_calls: usize,
    pub truncated: bool,
    pub truncation_reason: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokKind {
    Ident,
    Keyword,
    Number,
    StringLit,
    Template,
    Regex,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Dot,
    OptChain,
    Comma,
    Semi,
    Colon,
    Assign,
    Arrow,
    Star,
    Other,
}

#[derive(Clone, Debug)]
struct Token<'a> {
    kind: TokKind,
    text: &'a str,
    line: usize,
    col: usize,
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$' || b >= 0x80
}

fn is_ident_continue(b: u8) -> bool {
    is_ident_start(b) || b.is_ascii_digit()
}

fn is_js_keyword(word: &str) -> bool {
    matches!(
        word,
        "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "enum"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "function"
            | "if"
            | "import"
            | "in"
            | "instanceof"
            | "let"
            | "new"
            | "null"
            | "return"
            | "super"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "with"
            | "yield"
            | "await"
            | "async"
            | "static"
            | "of"
    )
}

fn is_control_keyword(word: &str) -> bool {
    matches!(
        word,
        "if" | "for"
            | "while"
            | "switch"
            | "catch"
            | "with"
            | "return"
            | "throw"
            | "typeof"
            | "void"
            | "delete"
            | "in"
            | "instanceof"
            | "case"
            | "else"
            | "do"
            | "await"
            | "yield"
            | "of"
            | "export"
            | "import"
            | "class"
            | "extends"
    )
}

fn is_dynamic_callee(name: &str) -> bool {
    matches!(name, "eval" | "Function" | "window.eval" | "globalThis.eval")
}

/// Returns `true` when a `/` token can legally begin a regex literal.
fn prev_allows_regex(prev: Option<&Token<'_>>) -> bool {
    let Some(p) = prev else {
        return true;
    };
    match p.kind {
        TokKind::LParen
        | TokKind::LBrace
        | TokKind::LBracket
        | TokKind::Comma
        | TokKind::Semi
        | TokKind::Colon
        | TokKind::Assign
        | TokKind::Arrow
        | TokKind::Star
        | TokKind::Other => true,
        TokKind::Keyword => matches!(
            p.text,
            "return"
                | "throw"
                | "case"
                | "delete"
                | "void"
                | "typeof"
                | "yield"
                | "await"
                | "in"
                | "instanceof"
                | "new"
                | "else"
                | "do"
                | "of"
        ),
        TokKind::Ident
        | TokKind::Number
        | TokKind::StringLit
        | TokKind::Template
        | TokKind::Regex
        | TokKind::RParen
        | TokKind::RBrace
        | TokKind::RBracket
        | TokKind::Dot
        | TokKind::OptChain => false,
    }
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
    /// Stack of open `${ ... }` brace nesting depths inside template literals.
    template_expr_stack: Vec<usize>,
    brace_depth: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
            template_expr_stack: Vec::new(),
            brace_depth: 0,
        }
    }

    fn advance(&mut self) -> Option<u8> {
        let &b = self.bytes.get(self.pos)?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else if b != b'\r' {
            self.col += 1;
        }
        Some(b)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_next(&self) -> Option<u8> {
        self.bytes.get(self.pos + 1).copied()
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C) => {
                    self.advance();
                }
                Some(b'/') if self.peek_next() == Some(b'/') => {
                    self.advance();
                    self.advance();
                    while let Some(b) = self.peek() {
                        if b == b'\n' || b == b'\r' {
                            break;
                        }
                        self.advance();
                    }
                }
                Some(b'/') if self.peek_next() == Some(b'*') => {
                    self.advance();
                    self.advance();
                    while let Some(b) = self.advance() {
                        if b == b'*' && self.peek() == Some(b'/') {
                            self.advance();
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }

    fn read_quoted(&mut self, quote: u8) {
        while let Some(b) = self.advance() {
            if b == b'\\' {
                let _ = self.advance();
            } else if b == quote || b == b'\n' {
                break;
            }
        }
    }

    fn read_regex(&mut self) {
        let mut in_class = false;
        while let Some(b) = self.advance() {
            match b {
                b'\\' => {
                    let _ = self.advance();
                }
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => {
                    while let Some(f) = self.peek() {
                        if f.is_ascii_alphabetic() {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    break;
                }
                b'\n' => break,
                _ => {}
            }
        }
    }

    /// Reads template literal segment starting right after `` ` `` or `}`.
    /// If `${` is hit, pushes current brace depth so the matching `}` resumes
    /// lexing the remainder of the template literal.
    fn read_template_segment(&mut self) {
        while let Some(b) = self.advance() {
            match b {
                b'\\' => {
                    let _ = self.advance();
                }
                b'`' => return,
                b'$' if self.peek() == Some(b'{') => {
                    self.advance();
                    self.brace_depth += 1;
                    self.template_expr_stack.push(self.brace_depth);
                    return;
                }
                _ => {}
            }
        }
    }

    fn tokenize(mut self, max_tokens: usize) -> (Vec<Token<'a>>, bool) {
        let mut out = Vec::with_capacity((self.bytes.len() / 6).clamp(16, max_tokens.min(32_768)));
        let mut truncated = false;
        loop {
            self.skip_ws_and_comments();
            let Some(b) = self.peek() else {
                break;
            };
            if out.len() >= max_tokens {
                truncated = true;
                break;
            }
            let start = self.pos;
            let line = self.line;
            let col = self.col;

            let (kind, text) = match b {
                b'\'' | b'"' => {
                    self.advance();
                    self.read_quoted(b);
                    (TokKind::StringLit, &self.src[start..self.pos])
                }
                b'`' => {
                    self.advance();
                    let entered_before = self.template_expr_stack.len();
                    self.read_template_segment();
                    let entered = self.template_expr_stack.len() > entered_before;
                    out.push(Token {
                        kind: TokKind::Template,
                        text: "",
                        line,
                        col,
                    });
                    if entered {
                        // Expose an implicit grouping brace so calls inside `${...}` stay scoped.
                        out.push(Token {
                            kind: TokKind::LBrace,
                            text: "${",
                            line: self.line,
                            col: self.col,
                        });
                    }
                    continue;
                }
                b'/' if prev_allows_regex(out.last()) => {
                    self.advance();
                    self.read_regex();
                    (TokKind::Regex, "")
                }
                b'(' => {
                    self.advance();
                    (TokKind::LParen, "(")
                }
                b')' => {
                    self.advance();
                    (TokKind::RParen, ")")
                }
                b'{' => {
                    self.advance();
                    self.brace_depth += 1;
                    (TokKind::LBrace, "{")
                }
                b'}' => {
                    self.advance();
                    let closing_tpl = self
                        .template_expr_stack
                        .last()
                        .copied()
                        .is_some_and(|d| d == self.brace_depth);
                    self.brace_depth = self.brace_depth.saturating_sub(1);
                    if closing_tpl {
                        self.template_expr_stack.pop();
                        out.push(Token {
                            kind: TokKind::RBrace,
                            text: "}",
                            line,
                            col,
                        });
                        let entered_before = self.template_expr_stack.len();
                        self.read_template_segment();
                        if self.template_expr_stack.len() > entered_before {
                            out.push(Token {
                                kind: TokKind::LBrace,
                                text: "${",
                                line: self.line,
                                col: self.col,
                            });
                        }
                        continue;
                    }
                    (TokKind::RBrace, "}")
                }
                b'[' => {
                    self.advance();
                    (TokKind::LBracket, "[")
                }
                b']' => {
                    self.advance();
                    (TokKind::RBracket, "]")
                }
                b'.' => {
                    self.advance();
                    (TokKind::Dot, ".")
                }
                b'?' if self.peek_next() == Some(b'.') => {
                    self.advance();
                    self.advance();
                    (TokKind::OptChain, "?.")
                }
                b',' => {
                    self.advance();
                    (TokKind::Comma, ",")
                }
                b';' => {
                    self.advance();
                    (TokKind::Semi, ";")
                }
                b':' => {
                    self.advance();
                    (TokKind::Colon, ":")
                }
                b'=' if self.peek_next() == Some(b'>') => {
                    self.advance();
                    self.advance();
                    (TokKind::Arrow, "=>")
                }
                b'=' if !matches!(self.peek_next(), Some(b'=')) => {
                    self.advance();
                    (TokKind::Assign, "=")
                }
                b'=' => {
                    self.advance();
                    self.advance();
                    if self.peek() == Some(b'=') {
                        self.advance();
                    }
                    (TokKind::Other, "==")
                }
                b'*' => {
                    self.advance();
                    (TokKind::Star, "*")
                }
                c if c.is_ascii_digit() => {
                    while let Some(d) = self.peek() {
                        if d.is_ascii_alphanumeric() || d == b'.' || d == b'_' {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    (TokKind::Number, &self.src[start..self.pos])
                }
                c if is_ident_start(c) => {
                    self.advance();
                    while let Some(d) = self.peek() {
                        if is_ident_continue(d) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    let word = &self.src[start..self.pos];
                    let k = if is_js_keyword(word) {
                        TokKind::Keyword
                    } else {
                        TokKind::Ident
                    };
                    (k, word)
                }
                _ => {
                    self.advance();
                    // Keep UTF-8 boundary valid when skipping non-ASCII punctuation.
                    while self.pos < self.bytes.len() && !self.src.is_char_boundary(self.pos) {
                        self.pos += 1;
                    }
                    (TokKind::Other, &self.src[start..self.pos])
                }
            };
            out.push(Token {
                kind,
                text,
                line,
                col,
            });
        }
        (out, truncated)
    }
}

#[derive(Clone, Debug)]
struct ScopeEntry {
    symbol_idx: Option<usize>,
    symbol_id: String,
    name: String,
    kind: ScopeKind,
    depth: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScopeKind {
    Module,
    Function,
    Class,
    Block,
}

fn find_matching_paren(tokens: &[Token<'_>], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, tok) in tokens.iter().enumerate().skip(open_idx) {
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn is_exported_at(tokens: &[Token<'_>], idx: usize) -> bool {
    let mut k = idx;
    for _ in 0..3 {
        if k == 0 {
            break;
        }
        k -= 1;
        let t = &tokens[k];
        if t.kind == TokKind::Keyword && t.text == "export" {
            return true;
        }
        if !matches!(t.text, "default" | "async" | "const" | "let" | "var") {
            break;
        }
    }
    false
}

/// Reads an optional member chain ending at `end_idx` (inclusive), e.g. `this.api.save`.
fn read_callee_chain(tokens: &[Token<'_>], end_idx: usize) -> Option<(String, String, bool)> {
    let last = tokens.get(end_idx)?;
    if last.kind == TokKind::RBracket {
        // Computed call: `obj[expr](...)` — dynamic dispatch!
        return Some(("<computed>".into(), "<computed>".into(), true));
    }
    if last.kind != TokKind::Ident
        && !(last.kind == TokKind::Keyword && matches!(last.text, "super" | "import"))
    {
        return None;
    }
    let short_name = last.text.to_owned();
    let mut parts = vec![last.text];
    let mut cur = end_idx;
    let mut hops = 0usize;
    while cur >= 2 && hops < 6 {
        let sep = &tokens[cur - 1];
        if !matches!(sep.kind, TokKind::Dot | TokKind::OptChain) {
            break;
        }
        let prev = &tokens[cur - 2];
        if prev.kind == TokKind::Ident
            || (prev.kind == TokKind::Keyword && matches!(prev.text, "this" | "super"))
        {
            parts.push(prev.text);
            cur -= 2;
            hops += 1;
        } else {
            break;
        }
    }
    parts.reverse();
    let full = parts.join(".");
    let dynamic = is_dynamic_callee(&full) || is_dynamic_callee(&short_name);
    Some((full, short_name, dynamic))
}

/// Extracts symbols and static `CALLS` edges from one JavaScript source buffer.
pub fn extract_js_call_graph(src: &str) -> JsCallGraph {
    let mut graph = JsCallGraph::default();
    let sliced = if src.len() > MAX_JS_AST_BYTES {
        graph.truncated = true;
        graph.truncation_reason = Some(format!(
            "asset exceeds {MAX_JS_AST_BYTES} byte AST limit"
        ));
        let mut end = MAX_JS_AST_BYTES;
        while end > 0 && !src.is_char_boundary(end) {
            end -= 1;
        }
        &src[..end]
    } else {
        src
    };

    let (tokens, lex_trunc) = Lexer::new(sliced).tokenize(MAX_JS_TOKENS);
    if lex_trunc {
        graph.truncated = true;
        graph.truncation_reason = Some(format!("token count reached {MAX_JS_TOKENS} limit"));
    }

    let mut symbols: Vec<JsSymbol> = Vec::new();
    let mut raw_calls: Vec<JsCallSite> = Vec::new();
    let mut scopes: Vec<ScopeEntry> = vec![ScopeEntry {
        symbol_idx: None,
        symbol_id: "<module>".into(),
        name: "<module>".into(),
        kind: ScopeKind::Module,
        depth: 0,
    }];
    let mut brace_depth = 0usize;
    let mut pending_scope: Option<ScopeEntry> = None;
    let mut i = 0usize;

    let current_caller = |scopes: &[ScopeEntry]| -> (String, String) {
        for s in scopes.iter().rev() {
            if matches!(s.kind, ScopeKind::Function) {
                return (s.symbol_id.clone(), s.name.clone());
            }
        }
        ("<module>".into(), "<module>".into())
    };

    let current_class = |scopes: &[ScopeEntry]| -> Option<String> {
        scopes
            .iter()
            .rev()
            .find(|s| s.kind == ScopeKind::Class)
            .map(|s| s.name.clone())
    };

    let mut sym_truncated = false;
    let mut push_symbol = |symbols: &mut Vec<JsSymbol>,
                           name: String,
                           qualified_name: String,
                           kind: &str,
                           line: usize,
                           col: usize,
                           is_exported: bool|
     -> Option<usize> {
        if symbols.len() >= MAX_SYMBOLS_PER_ASSET {
            sym_truncated = true;
            return None;
        }
        let symbol_id = format!("{kind}:{qualified_name}@{line}:{col}");
        let idx = symbols.len();
        symbols.push(JsSymbol {
            symbol_id,
            name,
            qualified_name,
            kind: kind.to_owned(),
            line,
            col,
            end_line: line,
            is_exported,
        });
        Some(idx)
    };

    while i < tokens.len() {
        let tok = &tokens[i];
        match tok.kind {
            TokKind::LBrace => {
                brace_depth += 1;
                if scopes.len() < MAX_NESTING_DEPTH {
                    if let Some(mut ps) = pending_scope.take() {
                        ps.depth = brace_depth;
                        scopes.push(ps);
                    } else {
                        let (cid, cname) = current_caller(&scopes);
                        scopes.push(ScopeEntry {
                            symbol_idx: None,
                            symbol_id: cid,
                            name: cname,
                            kind: ScopeKind::Block,
                            depth: brace_depth,
                        });
                    }
                }
                i += 1;
                continue;
            }
            TokKind::RBrace => {
                if let Some(top) = scopes.last()
                    && top.depth == brace_depth
                    && top.depth > 0
                {
                    let popped = scopes.pop().expect("non-empty scope stack");
                    if let Some(si) = popped.symbol_idx
                        && let Some(sym) = symbols.get_mut(si)
                    {
                        sym.end_line = tok.line.max(sym.line);
                    }
                }
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }

        // 1. `class Name [extends Base] { ... }`
        if tok.kind == TokKind::Keyword
            && tok.text == "class"
            && let Some(name_tok) = tokens.get(i + 1)
            && name_tok.kind == TokKind::Ident
        {
            let exported = is_exported_at(&tokens, i);
            let name = name_tok.text.to_owned();
            if let Some(si) = push_symbol(
                &mut symbols,
                name.clone(),
                name.clone(),
                "class",
                name_tok.line,
                name_tok.col,
                exported,
            ) {
                pending_scope = Some(ScopeEntry {
                    symbol_idx: Some(si),
                    symbol_id: symbols[si].symbol_id.clone(),
                    name,
                    kind: ScopeKind::Class,
                    depth: 0,
                });
            }
            i += 2;
            continue;
        }

        // 2. `[async] function [*] [name](...) { ... }`
        if tok.kind == TokKind::Keyword && tok.text == "function" {
            let exported = is_exported_at(&tokens, i);
            let mut cursor = i + 1;
            if tokens.get(cursor).is_some_and(|t| t.kind == TokKind::Star) {
                cursor += 1;
            }
            let (name, name_line, name_col, next_cursor) =
                if let Some(nt) = tokens.get(cursor)
                    && nt.kind == TokKind::Ident
                {
                    (nt.text.to_owned(), nt.line, nt.col, cursor + 1)
                } else {
                    // Check `const foo = function(...)` or `obj.foo = function(...)` or `key: function(...)`.
                    let assigned = i
                        .checked_sub(2)
                        .filter(|_| matches!(tokens.get(i - 1).map(|t| t.kind), Some(TokKind::Assign | TokKind::Colon)))
                        .and_then(|end| read_callee_chain(&tokens, end))
                        .map(|(full, short, _)| (short, full));
                    if let Some((short, _full)) = assigned {
                        (short, tok.line, tok.col, cursor)
                    } else {
                        (format!("<anon@{}:{}>", tok.line, tok.col), tok.line, tok.col, cursor)
                    }
                };
            if let Some(lp) = tokens.get(next_cursor)
                && lp.kind == TokKind::LParen
                && let Some(rp_idx) = find_matching_paren(&tokens, next_cursor)
            {
                let qualified = if let Some(cls) = current_class(&scopes) {
                    format!("{cls}.{name}")
                } else {
                    name.clone()
                };
                if let Some(si) = push_symbol(
                    &mut symbols,
                    name.clone(),
                    qualified,
                    "function",
                    name_line,
                    name_col,
                    exported,
                ) {
                    pending_scope = Some(ScopeEntry {
                        symbol_idx: Some(si),
                        symbol_id: symbols[si].symbol_id.clone(),
                        name,
                        kind: ScopeKind::Function,
                        depth: 0,
                    });
                }
                i = rp_idx + 1;
                continue;
            }
        }

        // 3. Arrow function assignments: `name = [async] (...) => { ... }` or `key: (...) => { ... }`
        //    and single-arg arrows: `name = [async] x => { ... }`
        if tok.kind == TokKind::Arrow {
            let mut target_name: Option<(String, String, usize, usize, bool)> = None;
            if let Some(prev) = i.checked_sub(1).and_then(|k| tokens.get(k)) {
                let lhs_end = if prev.kind == TokKind::RParen {
                    // Find matching `(`.
                    let mut depth = 0usize;
                    let mut open = None;
                    let mut k = i - 1;
                    loop {
                        match tokens[k].kind {
                            TokKind::RParen => depth += 1,
                            TokKind::LParen => {
                                depth = depth.saturating_sub(1);
                                if depth == 0 {
                                    open = Some(k);
                                    break;
                                }
                            }
                            _ => {}
                        }
                        if k == 0 {
                            break;
                        }
                        k -= 1;
                    }
                    open
                } else if prev.kind == TokKind::Ident {
                    Some(i - 1)
                } else {
                    None
                };
                if let Some(mut start_rhs) = lhs_end {
                    if start_rhs > 0
                        && tokens[start_rhs - 1].kind == TokKind::Keyword
                        && tokens[start_rhs - 1].text == "async"
                    {
                        start_rhs -= 1;
                    }
                    if start_rhs >= 2
                        && matches!(tokens[start_rhs - 1].kind, TokKind::Assign | TokKind::Colon)
                    {
                        let exported = is_exported_at(&tokens, start_rhs - 2);
                        if let Some((full, short, _)) = read_callee_chain(&tokens, start_rhs - 2) {
                            let name_tok = &tokens[start_rhs - 2];
                            target_name = Some((short, full, name_tok.line, name_tok.col, exported));
                        }
                    }
                }
            }
            if let Some((short, full, line, col, exported)) = target_name {
                let qual = if full.contains('.') {
                    full
                } else if let Some(cls) = current_class(&scopes) {
                    format!("{cls}.{short}")
                } else {
                    short.clone()
                };
                if let Some(si) = push_symbol(
                    &mut symbols,
                    short.clone(),
                    qual,
                    "arrow",
                    line,
                    col,
                    exported,
                ) && tokens.get(i + 1).is_some_and(|t| t.kind == TokKind::LBrace)
                {
                    pending_scope = Some(ScopeEntry {
                        symbol_idx: Some(si),
                        symbol_id: symbols[si].symbol_id.clone(),
                        name: short,
                        kind: ScopeKind::Function,
                        depth: 0,
                    });
                }
            }
            i += 1;
            continue;
        }

        // 4. Class / object literal method definitions: `[static|async|get|set] name(...) {`
        if tok.kind == TokKind::Ident
            && let Some(lp) = tokens.get(i + 1)
            && lp.kind == TokKind::LParen
            && let Some(rp_idx) = find_matching_paren(&tokens, i + 1)
            && tokens.get(rp_idx + 1).is_some_and(|t| t.kind == TokKind::LBrace)
        {
            let prev_kind = i.checked_sub(1).and_then(|k| tokens.get(k));
            let in_class_or_obj = scopes.last().is_some_and(|s| s.kind == ScopeKind::Class)
                || prev_kind.is_some_and(|p| matches!(p.kind, TokKind::LBrace | TokKind::Comma))
                || prev_kind.is_some_and(|p| {
                    p.kind == TokKind::Keyword
                        && matches!(p.text, "static" | "async" | "get" | "set")
                });
            let not_member_call = prev_kind.is_none_or(|p| {
                !matches!(p.kind, TokKind::Dot | TokKind::OptChain)
                    && !(p.kind == TokKind::Keyword && p.text == "new")
            });
            let not_keyword_stmt = !is_control_keyword(tok.text);
            if in_class_or_obj && not_member_call && not_keyword_stmt {
                let kind_str = if tok.text == "constructor" {
                    "constructor"
                } else {
                    "method"
                };
                let name = tok.text.to_owned();
                let qual = if let Some(cls) = current_class(&scopes) {
                    format!("{cls}.{name}")
                } else {
                    name.clone()
                };
                if let Some(si) = push_symbol(
                    &mut symbols,
                    name.clone(),
                    qual,
                    kind_str,
                    tok.line,
                    tok.col,
                    false,
                ) {
                    pending_scope = Some(ScopeEntry {
                        symbol_idx: Some(si),
                        symbol_id: symbols[si].symbol_id.clone(),
                        name,
                        kind: ScopeKind::Function,
                        depth: 0,
                    });
                }
                i = rp_idx + 1;
                continue;
            }
        }

        // 5. Static call site: `<ident | member.chain | obj[expr]>(...)`
        if tok.kind == TokKind::LParen && i > 0 {
            let prev = &tokens[i - 1];
            let skip_keyword = prev.kind == TokKind::Keyword
                && (is_control_keyword(prev.text)
                    || matches!(prev.text, "function" | "new" | "async" | "static"));
            if !skip_keyword
                && let Some((callee_name, short_name, is_dynamic)) =
                    read_callee_chain(&tokens, i - 1)
            {
                // Skip function declaration / method definition headers that already registered.
                let is_def_header = find_matching_paren(&tokens, i)
                    .and_then(|rp| tokens.get(rp + 1))
                    .is_some_and(|t| t.kind == TokKind::Arrow)
                    || (i >= 2
                        && tokens[i - 2].kind == TokKind::Keyword
                        && tokens[i - 2].text == "function");
                if !is_def_header {
                    if raw_calls.len() >= MAX_CALLS_PER_ASSET {
                        graph.truncated = true;
                    } else {
                        let (caller_symbol_id, caller_name) = current_caller(&scopes);
                        raw_calls.push(JsCallSite {
                            caller_symbol_id,
                            caller_name,
                            callee_name,
                            callee_short_name: short_name,
                            resolved_symbol_id: None,
                            line: prev.line,
                            col: prev.col,
                            resolution: if is_dynamic {
                                CallResolution::Dynamic
                            } else {
                                CallResolution::Unresolved
                            },
                            is_dynamic,
                        });
                    }
                }
            }
        }

        i += 1;
    }

    // Build same-file lookup tables for deterministic symbol resolution.
    let mut by_qualified: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, sym) in symbols.iter().enumerate() {
        if sym.kind != "class" {
            by_qualified
                .entry(sym.qualified_name.clone())
                .or_default()
                .push(idx);
            by_name.entry(sym.name.clone()).or_default().push(idx);
        }
    }

    let mut seen_edges: BTreeSet<(String, String, usize, usize)> = BTreeSet::new();
    let mut calls = Vec::with_capacity(raw_calls.len());
    let mut dynamic_calls = 0usize;
    for mut call in raw_calls {
        if !seen_edges.insert((
            call.caller_symbol_id.clone(),
            call.callee_name.clone(),
            call.line,
            call.col,
        )) {
            continue;
        }
        if call.is_dynamic {
            dynamic_calls += 1;
        } else if let Some(matches) = by_qualified
            .get(&call.callee_name)
            .or_else(|| by_name.get(&call.callee_short_name))
        {
            if matches.len() == 1 {
                call.resolved_symbol_id = Some(symbols[matches[0]].symbol_id.clone());
                call.resolution = CallResolution::SameFile;
            } else {
                call.resolved_symbol_id = Some(symbols[matches[0]].symbol_id.clone());
                call.resolution = CallResolution::Ambiguous;
            }
        }
        calls.push(call);
    }

    graph.symbols = symbols;
    graph.calls = calls;
    graph.dynamic_calls = dynamic_calls;
    if sym_truncated {
        graph.truncated = true;
    }
    graph
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_function_arrow_method_and_calls_edges() {
        let src = r#"
            // ignore fakeCommentCall()
            const s = "ignoreStringCall()";
            const re = /foo(bar)/gi;

            export function calculate() {
                return total();
            }

            function total() {
                return 100;
            }

            const render = () => {
                calculate();
                console.log(`val=${formatVal(1)}`);
            };

            function formatVal(n) {
                return String(n);
            }

            class Cart {
                add(item) {
                    this.validate(item);
                    eval("x()");
                }
                validate(item) {
                    return item;
                }
            }
        "#;
        let g = extract_js_call_graph(src);
        let names: BTreeSet<&str> = g.symbols.iter().map(|s| s.name.as_str()).collect();
        for expected in ["calculate", "total", "render", "formatVal", "Cart", "add", "validate"] {
            assert!(names.contains(expected), "missing symbol {expected}: {names:?}");
        }
        assert!(
            g.symbols
                .iter()
                .find(|s| s.name == "calculate")
                .is_some_and(|s| s.is_exported)
        );

        let has_edge = |caller: &str, callee: &str, res: CallResolution| {
            g.calls.iter().any(|c| {
                c.caller_name == caller && c.callee_name == callee && c.resolution == res
            })
        };
        assert!(has_edge("calculate", "total", CallResolution::SameFile));
        assert!(has_edge("render", "calculate", CallResolution::SameFile));
        assert!(has_edge("render", "formatVal", CallResolution::SameFile));
        assert!(has_edge("add", "this.validate", CallResolution::SameFile));
        assert!(has_edge("add", "eval", CallResolution::Dynamic));
        assert_eq!(g.dynamic_calls, 1);

        // No fake edges from comments or strings.
        assert!(!g.calls.iter().any(|c| c.callee_name == "fakeCommentCall"));
        assert!(!g.calls.iter().any(|c| c.callee_name == "ignoreStringCall"));
    }

    #[test]
    fn computed_call_is_marked_dynamic_and_control_keywords_ignored() {
        let src = r#"
            function dispatch(map, key) {
                if (key) {
                    return map[key]();
                }
                for (let i = 0; i < 1; i++) {
                    while (false) {}
                }
            }
        "#;
        let g = extract_js_call_graph(src);
        assert!(
            g.calls
                .iter()
                .any(|c| c.caller_name == "dispatch" && c.is_dynamic && c.resolution == CallResolution::Dynamic)
        );
        for kw in ["if", "for", "while"] {
            assert!(!g.calls.iter().any(|c| c.callee_name == kw));
        }
    }
}
