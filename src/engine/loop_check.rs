//! Duplicate path and page detection in a saved site history (LoopCheck).
use std::collections::{HashMap, HashSet};

const TRIES: u8 = 3;

#[derive(Clone, Debug)]
pub struct Page {
    pub status: i32,
    pub body: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub site: String,
    pub name: String,
    pub is_loop: bool,
    pub sample: String,
    pub shorter: String,
    pub pattern: String,
}

/// Keep query, fragment and original spelling outside the path untouched.
fn split_url(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let start = rest.find(['/', '?', '#'])?;
    if start == 0 || !rest[start..].starts_with('/') {
        return None;
    }
    let path = &rest[start + 1..];
    let end = path.find(['?', '#']).unwrap_or(path.len());
    Some((&url[..scheme.len() + 3 + start], &path[..end], &path[end..]))
}

pub fn repeated_name(url: &str) -> Option<String> {
    let (_, path, _) = split_url(url)?;
    let mut positions: HashMap<String, (usize, usize)> = HashMap::new();
    for (i, segment) in path.split('/').enumerate() {
        if segment.is_empty() {
            break;
        }
        if !segment.bytes().any(|b| b.is_ascii_alphabetic()) {
            continue;
        }
        positions
            .entry(segment.to_ascii_lowercase())
            .or_insert((i, 0))
            .1 += 1;
    }
    // The original reluctant match chooses the earliest first occurrence, even
    // when another repeated name reaches its third occurrence sooner.
    positions
        .into_iter()
        .filter(|(_, (_, count))| *count >= 3)
        .min_by_key(|(_, (i, _))| *i)
        .map(|(name, _)| name)
}

pub fn shorter(url: &str, name: &str) -> String {
    let Some((site, path, suffix)) = split_url(url) else {
        return url.into();
    };
    let segments: Vec<_> = path.split('/').collect();
    let mut matching = segments
        .iter()
        .enumerate()
        .filter_map(|(i, part)| part.eq_ignore_ascii_case(name).then_some(i));
    let Some(first) = matching.next() else {
        return url.into();
    };
    let Some(last) = matching.next_back() else {
        return url.into();
    };
    let mut out = site.to_owned();
    for segment in segments[..=first].iter().chain(&segments[last + 1..]) {
        out.push('/');
        out.push_str(segment);
    }
    out.push_str(suffix);
    out
}

/// Legacy pattern text is retained for the project report. Local checks use
/// path segments directly rather than evaluating an imported expression.
pub fn pattern_for(site: &str, name: &str) -> String {
    let mut escaped = String::new();
    for ch in site.chars() {
        if !ch.is_alphanumeric() && !matches!(ch, '/' | ':' | '-' | '_') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    let quoted = name.replace(r"\E", r"\E\\E\Q");
    let segment = format!(r"(?:/[^/?#]+)*?/\Q{quoted}\E");
    format!("(?i){escaped}{}(?:[/?#].*)?", segment.repeat(3))
}

fn lines(body: &str) -> HashSet<&str> {
    body.split(['\r', '\n'])
        .flat_map(|line| line.split_inclusive('>'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}
pub fn same_page(a: &Page, b: &Page) -> bool {
    if a.status != b.status {
        return false;
    }
    if a.body == b.body {
        return true;
    }
    let a = lines(&a.body);
    let b = lines(&b.body);
    let common = a.intersection(&b).count() as u64;
    let either = a.len() as u64 + b.len() as u64 - common;
    either >= 8 && common * 100 >= either * 90
}

#[derive(Default)]
pub struct LoopCheck {
    settled: HashSet<(String, String)>,
    tried: HashMap<(String, String), u8>,
    loops: Vec<Finding>,
    looked: HashSet<String>,
}
impl LoopCheck {
    pub fn is_loop(&self, url: &str) -> bool {
        self.loops.iter().any(|finding| {
            let Some(site) = url.get(..finding.site.len()) else {
                return false;
            };
            if !site.eq_ignore_ascii_case(&finding.site) {
                return false;
            }
            let Some(path) = url[site.len()..].strip_prefix('/') else {
                return false;
            };
            path.split(['?', '#'])
                .next()
                .unwrap_or_default()
                .split('/')
                .take_while(|p| !p.is_empty())
                .filter(|p| p.eq_ignore_ascii_case(&finding.name))
                .take(3)
                .count()
                == 3
        })
    }
    pub fn patterns(&self) -> impl Iterator<Item = &str> {
        self.loops.iter().map(|finding| finding.pattern.as_str())
    }
    /// Compare only records already present in the caller's archive.
    /// An incomplete pair may be reconsidered when a later page is imported.
    pub fn examine<'a>(
        &mut self,
        site: &str,
        urls: impl IntoIterator<Item = &'a str>,
        archive: &HashMap<String, Page>,
    ) -> Vec<Finding> {
        let mut results = Vec::new();
        for url in urls {
            if !self.looked.insert(url.to_owned()) {
                continue;
            }
            let Some(name) = repeated_name(url) else {
                continue;
            };
            let key = (site.to_owned(), name.clone());
            if self.settled.contains(&key) {
                continue;
            }
            let attempts = self.tried.entry(key.clone()).or_default();
            if *attempts >= TRIES {
                continue;
            }
            *attempts += 1;
            let short = shorter(url, &name);
            let Some((a, b)) = archive
                .get(url)
                .zip(archive.get(&short))
                .filter(|_| short != url)
            else {
                self.looked.remove(url);
                continue;
            };
            let is_loop = same_page(a, b);
            self.settled.insert(key);
            let finding = Finding {
                site: site.into(),
                pattern: pattern_for(site, &name),
                name,
                is_loop,
                sample: url.into(),
                shorter: short,
            };
            if is_loop {
                self.loops.push(finding.clone());
            }
            results.push(finding);
        }
        results
    }
}
