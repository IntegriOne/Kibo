//! Bounded search filter for MCP history queries from mcp.McpSearch.
//!
//! Uses a pure-Rust bounded matcher (no external regex crate required) with a
//! shared character-inspection budget, and allows plugging an external engine at
//! integration time via [`SearchFilter::with_custom`].

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

pub const MAX_REGEX_LEN: usize = 1024;
pub const DEFAULT_CHAR_BUDGET: usize = 2_000_000;
const MAX_RECURSION_DEPTH: usize = 256;

pub type CustomMatcher = Arc<dyn Fn(&str) -> Result<bool, String> + Send + Sync>;

pub enum SearchFilter {
    Literal { needle_lower: String },
    BoundedRegex { ast: Expr, remaining: AtomicUsize },
    Custom { matcher: CustomMatcher },
}

impl SearchFilter {
    pub fn compile(search: &str, regex: bool) -> Result<Self, String> {
        if !regex {
            return Ok(Self::Literal {
                needle_lower: search.to_lowercase(),
            });
        }
        if search.len() > MAX_REGEX_LEN {
            return Err("regex too long".to_string());
        }
        let ast = parse_regex(search)?;
        Ok(Self::BoundedRegex {
            ast,
            remaining: AtomicUsize::new(DEFAULT_CHAR_BUDGET),
        })
    }

    pub fn with_custom(matcher: CustomMatcher) -> Self {
        Self::Custom { matcher }
    }

    pub fn matches(&self, text: &str) -> Result<bool, String> {
        match self {
            Self::Literal { needle_lower } => {
                if needle_lower.is_empty() {
                    return Ok(true);
                }
                Ok(text.to_lowercase().contains(needle_lower))
            }
            Self::BoundedRegex { ast, remaining } => {
                let chars: Vec<char> = text.chars().collect();
                for start in 0..=chars.len() {
                    let results = eval_expr(ast, &chars, start, remaining, 0)?;
                    if !results.is_empty() {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Self::Custom { matcher } => matcher(text),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Expr {
    branches: Vec<Vec<AtomCount>>,
}

#[derive(Clone, Debug)]
struct AtomCount {
    atom: Atom,
    min: usize,
    max: Option<usize>,
    lazy: bool,
}

#[derive(Clone, Debug)]
enum Atom {
    Any,
    AnchorStart,
    AnchorEnd,
    Literal(char),
    Digit(bool),
    Word(bool),
    Space(bool),
    Class {
        negated: bool,
        items: Vec<ClassItem>,
    },
    Group(Expr),
}

#[derive(Clone, Debug)]
enum ClassItem {
    Single(char),
    Range(char, char),
    Digit(bool),
    Word(bool),
    Space(bool),
}

struct Parser<'a> {
    chars: Vec<char>,
    pos: usize,
    _src: &'a str,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            chars: src.chars().collect(),
            pos: 0,
            _src: src,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    fn parse_expr(&mut self, stop_on_paren: bool) -> Result<Expr, String> {
        let mut branches = vec![Vec::new()];
        while let Some(ch) = self.peek() {
            if stop_on_paren && ch == ')' {
                break;
            }
            if ch == '|' {
                self.pos += 1;
                branches.push(Vec::new());
                continue;
            }
            let atom = self.parse_atom()?;
            let (min, max, lazy) = self.parse_quantifier(&atom)?;
            if let Some(current) = branches.last_mut() {
                current.push(AtomCount {
                    atom,
                    min,
                    max,
                    lazy,
                });
            }
        }
        Ok(Expr { branches })
    }

    fn parse_atom(&mut self) -> Result<Atom, String> {
        let Some(ch) = self.next() else {
            return Err("unexpected end of regex".to_string());
        };
        match ch {
            '.' => Ok(Atom::Any),
            '^' => Ok(Atom::AnchorStart),
            '$' => Ok(Atom::AnchorEnd),
            '(' => {
                if self.chars.get(self.pos) == Some(&'?')
                    && self.chars.get(self.pos + 1) == Some(&':')
                {
                    self.pos += 2;
                }
                let inner = self.parse_expr(true)?;
                if self.next() != Some(')') {
                    return Err("unclosed group in regex".to_string());
                }
                Ok(Atom::Group(inner))
            }
            '[' => self.parse_class(),
            '\\' => self.parse_escape(),
            '*' | '+' | '?' => Err("dangling quantifier in regex".to_string()),
            other => Ok(Atom::Literal(other)),
        }
    }

    fn parse_escape(&mut self) -> Result<Atom, String> {
        let Some(ch) = self.next() else {
            return Err("trailing backslash in regex".to_string());
        };
        Ok(match ch {
            'd' => Atom::Digit(false),
            'D' => Atom::Digit(true),
            'w' => Atom::Word(false),
            'W' => Atom::Word(true),
            's' => Atom::Space(false),
            'S' => Atom::Space(true),
            'n' => Atom::Literal('\n'),
            'r' => Atom::Literal('\r'),
            't' => Atom::Literal('\t'),
            other => Atom::Literal(other),
        })
    }

    fn parse_class(&mut self) -> Result<Atom, String> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut items = Vec::new();
        let mut first = true;
        while let Some(ch) = self.next() {
            if ch == ']' && !first {
                return Ok(Atom::Class { negated, items });
            }
            first = false;
            if ch == '\\' {
                match self.parse_escape()? {
                    Atom::Digit(n) => items.push(ClassItem::Digit(n)),
                    Atom::Word(n) => items.push(ClassItem::Word(n)),
                    Atom::Space(n) => items.push(ClassItem::Space(n)),
                    Atom::Literal(c) => {
                        if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                            self.pos += 1;
                            let end = self.parse_class_char()?;
                            items.push(ClassItem::Range(c, end));
                        } else {
                            items.push(ClassItem::Single(c));
                        }
                    }
                    _ => {}
                }
                continue;
            }
            if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                self.pos += 1;
                let end = self.parse_class_char()?;
                items.push(ClassItem::Range(ch, end));
            } else {
                items.push(ClassItem::Single(ch));
            }
        }
        Err("unclosed character class in regex".to_string())
    }

    fn parse_class_char(&mut self) -> Result<char, String> {
        let Some(ch) = self.next() else {
            return Err("unclosed character class range".to_string());
        };
        if ch == '\\' {
            match self.parse_escape()? {
                Atom::Literal(c) => Ok(c),
                _ => Err("invalid range endpoint in regex".to_string()),
            }
        } else {
            Ok(ch)
        }
    }

    fn parse_quantifier(&mut self, atom: &Atom) -> Result<(usize, Option<usize>, bool), String> {
        if matches!(atom, Atom::AnchorStart | Atom::AnchorEnd) {
            return Ok((1, Some(1), false));
        }
        let base = match self.peek() {
            Some('*') => {
                self.pos += 1;
                (0, None)
            }
            Some('+') => {
                self.pos += 1;
                (1, None)
            }
            Some('?') => {
                self.pos += 1;
                (0, Some(1))
            }
            Some('{') => self.parse_brace_quantifier()?,
            _ => return Ok((1, Some(1), false)),
        };
        let lazy = if self.peek() == Some('?') {
            self.pos += 1;
            true
        } else {
            false
        };
        Ok((base.0, base.1, lazy))
    }

    fn parse_brace_quantifier(&mut self) -> Result<(usize, Option<usize>), String> {
        let saved = self.pos;
        self.pos += 1;
        let Some(min) = self.read_number() else {
            self.pos = saved;
            return Ok((1, Some(1)));
        };
        let max = if self.peek() == Some(',') {
            self.pos += 1;
            if self.peek() == Some('}') {
                None
            } else if let Some(m) = self.read_number() {
                if m < min {
                    return Err("invalid repetition range in regex".to_string());
                }
                Some(m)
            } else {
                self.pos = saved;
                return Ok((1, Some(1)));
            }
        } else {
            Some(min)
        };
        if self.next() != Some('}') {
            self.pos = saved;
            return Ok((1, Some(1)));
        }
        Ok((min, max))
    }

    fn read_number(&mut self) -> Option<usize> {
        let start = self.pos;
        let mut value = 0usize;
        while let Some(ch) = self.peek() {
            let Some(digit) = ch.to_digit(10) else {
                break;
            };
            self.pos += 1;
            value = value.saturating_mul(10).saturating_add(digit as usize);
        }
        (self.pos > start).then_some(value)
    }
}

fn parse_regex(src: &str) -> Result<Expr, String> {
    let mut parser = Parser::new(src);
    let expr = parser.parse_expr(false)?;
    if parser.pos != parser.chars.len() {
        return Err("unexpected ')' in regex".to_string());
    }
    Ok(expr)
}

fn take_budget(remaining: &AtomicUsize) -> Result<(), String> {
    let prev = remaining.try_update(Ordering::Relaxed, Ordering::Relaxed, |val| {
        val.checked_sub(1)
    });
    if prev.is_err() {
        return Err("regex exceeds matching budget".to_string());
    }
    Ok(())
}

fn char_eq_fold(a: char, b: char) -> bool {
    a == b || a.to_lowercase().eq(b.to_lowercase())
}

fn eval_expr(
    expr: &Expr,
    chars: &[char],
    pos: usize,
    remaining: &AtomicUsize,
    depth: usize,
) -> Result<Vec<usize>, String> {
    if depth >= MAX_RECURSION_DEPTH {
        return Err("regex exceeds matching budget".to_string());
    }
    let mut out = Vec::new();
    for branch in &expr.branches {
        let ends = eval_seq(branch, chars, pos, remaining, depth + 1)?;
        for end in ends {
            if !out.contains(&end) {
                out.push(end);
            }
        }
    }
    Ok(out)
}

fn eval_seq(
    seq: &[AtomCount],
    chars: &[char],
    pos: usize,
    remaining: &AtomicUsize,
    depth: usize,
) -> Result<Vec<usize>, String> {
    let Some((first, rest)) = seq.split_first() else {
        return Ok(vec![pos]);
    };
    let positions = eval_quantified(first, chars, pos, remaining, depth + 1)?;
    let mut out = Vec::new();
    for next_pos in positions {
        let tails = eval_seq(rest, chars, next_pos, remaining, depth + 1)?;
        for end in tails {
            if !out.contains(&end) {
                out.push(end);
            }
        }
    }
    Ok(out)
}

fn eval_quantified(
    item: &AtomCount,
    chars: &[char],
    pos: usize,
    remaining: &AtomicUsize,
    depth: usize,
) -> Result<Vec<usize>, String> {
    if depth >= MAX_RECURSION_DEPTH {
        return Err("regex exceeds matching budget".to_string());
    }
    let max_reps = item.max.unwrap_or(chars.len().saturating_sub(pos) + 1);
    let mut states = vec![vec![pos]];
    let mut rep = 0usize;
    while rep < max_reps {
        let mut next_level = Vec::new();
        for &cur in &states[rep] {
            for next_pos in eval_atom(&item.atom, chars, cur, remaining, depth + 1)? {
                if !next_level.contains(&next_pos) {
                    next_level.push(next_pos);
                }
            }
        }
        if next_level.is_empty() {
            break;
        }
        // Prevent zero-width infinite loops inside unbounded groups.
        let same_only = next_level == states[rep] && rep >= item.min;
        states.push(next_level);
        rep += 1;
        if same_only {
            break;
        }
    }

    let mut out = Vec::new();
    let collect_range: Box<dyn Iterator<Item = usize>> = if item.lazy {
        Box::new(item.min..states.len())
    } else {
        Box::new((item.min..states.len()).rev())
    };
    for count in collect_range {
        for &p in &states[count] {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    Ok(out)
}

fn eval_atom(
    atom: &Atom,
    chars: &[char],
    pos: usize,
    remaining: &AtomicUsize,
    depth: usize,
) -> Result<Vec<usize>, String> {
    match atom {
        Atom::AnchorStart => Ok(if pos == 0 { vec![pos] } else { Vec::new() }),
        Atom::AnchorEnd => Ok(if pos == chars.len() {
            vec![pos]
        } else {
            Vec::new()
        }),
        Atom::Group(inner) => eval_expr(inner, chars, pos, remaining, depth + 1),
        _ => {
            take_budget(remaining)?;
            let Some(&ch) = chars.get(pos) else {
                return Ok(Vec::new());
            };
            let matched = match atom {
                Atom::Any => ch != '\n' && ch != '\r',
                Atom::Literal(lit) => char_eq_fold(ch, *lit),
                Atom::Digit(neg) => ch.is_ascii_digit() ^ *neg,
                Atom::Word(neg) => (ch.is_ascii_alphanumeric() || ch == '_') ^ *neg,
                Atom::Space(neg) => ch.is_whitespace() ^ *neg,
                Atom::Class { negated, items } => {
                    let hit = items.iter().any(|entry| match entry {
                        ClassItem::Single(c) => char_eq_fold(ch, *c),
                        ClassItem::Range(lo, hi) => {
                            let c_low: Vec<char> = ch.to_lowercase().collect();
                            let lo_low: Vec<char> = lo.to_lowercase().collect();
                            let hi_low: Vec<char> = hi.to_lowercase().collect();
                            c_low >= lo_low && c_low <= hi_low
                        }
                        ClassItem::Digit(neg) => ch.is_ascii_digit() ^ *neg,
                        ClassItem::Word(neg) => (ch.is_ascii_alphanumeric() || ch == '_') ^ *neg,
                        ClassItem::Space(neg) => ch.is_whitespace() ^ *neg,
                    });
                    hit ^ *negated
                }
                Atom::AnchorStart | Atom::AnchorEnd | Atom::Group(_) => false,
            };
            Ok(if matched { vec![pos + 1] } else { Vec::new() })
        }
    }
}
