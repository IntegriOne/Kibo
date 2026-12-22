//! Display counts and serialized progress from core.RuleProgress.
use std::{
    cmp::Ordering,
    collections::{BTreeSet, HashMap},
    fmt::{self, Write},
    sync::OnceLock,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub site: String,
    pub id: i32,
    pub name: String,
    pub per_site: bool,
    pub state: char,
    pub skipped: bool,
    pub missed: bool,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Count {
    pub run: usize,
    pub total: usize,
}

impl Count {
    pub fn done(self) -> bool {
        self.total > 0 && self.run >= self.total
    }
    pub fn percent(self) -> u8 {
        if self.total == 0 {
            return 0;
        }
        (self.run as u128 * 100 / self.total as u128).min(100) as u8
    }
}
impl Ord for Count {
    fn cmp(&self, other: &Self) -> Ordering {
        let a = self.run as u128 * other.total.max(1) as u128;
        let b = other.run as u128 * self.total.max(1) as u128;
        a.cmp(&b).then(self.total.cmp(&other.total))
    }
}
impl PartialOrd for Count {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl fmt::Display for Count {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} of {}", self.run, self.total)
    }
}

pub fn site(address: &str) -> String {
    let Some((scheme, rest)) = address.split_once("://") else {
        return address.to_lowercase();
    };
    let scheme = scheme.to_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority
        .rsplit('@')
        .next()
        .unwrap_or_default()
        .to_lowercase();
    let port = if host.rfind(':') > host.rfind(']') {
        ""
    } else if scheme == "https" {
        ":443"
    } else {
        ":80"
    };
    format!("{scheme}://{host}{port}")
}
/// Match an event's first URL authority, never a hostname inside a path or query.
/// Older status lines sometimes contain only a host and explicit port.
pub fn event_matches_site(line: &str, origin: &str) -> bool {
    let target = site(origin);
    let authority = target.split_once("://").map_or(target.as_str(), |(_, h)| h);
    let mut host_match = false;
    for word in line.split_whitespace() {
        let word = word.trim_matches(['(', ')', ',', ';', '"', '<', '>']);
        let value =
            word.split_once('=').map_or(
                word,
                |(key, value)| {
                    if key.contains("://") { word } else { value }
                },
            );
        if value
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
            || value
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        {
            return site(value) == target;
        }
        let host = word.trim_end_matches(':');
        let default_port = if target.starts_with("https://") {
            ":443"
        } else {
            ":80"
        };
        host_match |= host.eq_ignore_ascii_case(authority)
            || authority
                .strip_suffix(default_port)
                .is_some_and(|name| host.eq_ignore_ascii_case(name));
    }
    host_match
}

pub fn key(url: &str) -> String {
    let address = url.split(['?', '#']).next().unwrap_or_default();
    let Some((_, rest)) = address.split_once("://") else {
        return address.into();
    };
    let path = rest.find('/').map_or("/", |i| &rest[i..]);
    let mut origin = site(address);
    if origin.starts_with("http://") && origin.ends_with(":80") {
        origin.truncate(origin.len() - 3);
    } else if origin.starts_with("https://") && origin.ends_with(":443") {
        origin.truncate(origin.len() - 4);
    }
    origin.push_str(path);
    origin
}

pub fn rule(line: &str) -> Option<Rule> {
    let mut fields = line.splitn(7, '\t');
    Some(Rule {
        site: fields.next()?.into(),
        id: fields.next()?.trim().parse().ok()?,
        per_site: fields.next()? == "H",
        state: fields.next()?.chars().next()?,
        skipped: fields.next()? == "1",
        missed: fields.next()? == "1",
        name: fields.next()?.into(),
    })
}

#[derive(Clone, Default, Debug)]
pub struct RuleProgress {
    addresses: Vec<String>,
    started: HashMap<String, BTreeSet<usize>>,
    names: Vec<String>,
    name_at: HashMap<String, usize>,
    sites: Vec<String>,
    by_site: HashMap<String, Vec<Rule>>,
    version: u64,
    totals: OnceLock<[usize; 2]>,
}
impl RuleProgress {
    fn changed(&mut self) {
        self.version += 1;
        self.totals.take();
    }
    fn remember(&mut self, address: &str) -> String {
        let key = key(address);
        if !self.started.contains_key(&key) {
            self.addresses.push(key.clone());
            self.started.insert(key.clone(), BTreeSet::new());
            self.changed();
        }
        key
    }
    pub fn started(&mut self, name: &str, address: &str) {
        let key = self.remember(address);
        let id = if let Some(id) = self.name_at.get(name) {
            *id
        } else {
            let index = self.names.len();
            self.names.push(name.into());
            self.name_at.insert(name.into(), index);
            index
        };
        if self.started.entry(key).or_default().insert(id) {
            self.changed();
        }
    }
    pub fn rules(&mut self, rules: impl IntoIterator<Item = Rule>) {
        let mut grouped = HashMap::<String, Vec<Rule>>::new();
        for r in rules {
            let origin = site(&r.site);
            if !self.by_site.contains_key(&origin) && !grouped.contains_key(&origin) {
                self.sites.push(origin.clone());
            }
            grouped.entry(origin).or_default().push(r);
        }
        for (origin, list) in grouped {
            if self.by_site.get(&origin) != Some(&list) {
                self.by_site.insert(origin, list);
                self.changed();
            }
        }
    }
    pub fn known(&self) -> bool {
        !self.addresses.is_empty()
    }
    pub fn version(&self) -> u64 {
        self.version
    }
    pub fn addresses(&self, from: usize) -> &[String] {
        self.addresses.get(from..).unwrap_or_default()
    }
    fn ran(&self, rule: &Rule, address: &str) -> bool {
        (rule.missed && rule.state == 'C')
            || self
                .name_at
                .get(&rule.name)
                .is_some_and(|i| self.started.get(address).is_some_and(|set| set.contains(i)))
    }
    pub fn count(&self, address: &str) -> Option<Count> {
        let address = key(address);
        let mut count = Count::default();
        for r in self.by_site.get(&site(&address))? {
            if !r.skipped && !r.per_site {
                count.total += 1;
                count.run += usize::from(self.ran(r, &address));
            }
        }
        Some(count)
    }
    pub fn waiting(&self, address: &str) -> Vec<&str> {
        let address = key(address);
        self.by_site
            .get(&site(&address))
            .into_iter()
            .flatten()
            .filter(|r| !r.per_site && !r.skipped && !self.ran(r, &address))
            .map(|r| r.name.as_str())
            .collect()
    }
    pub fn skipped(&self, address: &str) -> Vec<&str> {
        self.by_site
            .get(&site(&key(address)))
            .into_iter()
            .flatten()
            .filter(|r| r.skipped && !r.per_site)
            .map(|r| r.name.as_str())
            .collect()
    }
    pub fn totals(&self) -> [usize; 2] {
        *self.totals.get_or_init(|| {
            [
                self.addresses.len(),
                self.addresses
                    .iter()
                    .filter(|a| self.count(a).is_some_and(Count::done))
                    .count(),
            ]
        })
    }
    /// Counts `[addresses, addresses with every rule started]` scoped to one site origin.
    pub fn site_totals(&self, origin: &str) -> [usize; 2] {
        let target = site(origin);
        let mut total = 0usize;
        let mut done = 0usize;
        for address in &self.addresses {
            if site(address) != target {
                continue;
            }
            total += 1;
            if self.count(address).is_some_and(Count::done) {
                done += 1;
            }
        }
        [total, done]
    }
    pub fn save(&self) -> String {
        let mut text = String::new();
        if !self.known() {
            return text;
        }
        for origin in &self.sites {
            let Some(rules) = self.by_site.get(origin) else {
                continue;
            };
            for r in rules {
                let _ = writeln!(
                    text,
                    "R\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    r.site,
                    r.id,
                    if r.per_site { "H" } else { "A" },
                    r.state,
                    u8::from(r.skipped),
                    u8::from(r.missed),
                    r.name
                );
            }
        }
        for name in &self.names {
            let _ = writeln!(text, "N\t{name}");
        }
        for address in &self.addresses {
            let Some(started) = self.started.get(address) else {
                continue;
            };
            let _ = write!(text, "A\t{address}\t");
            for (n, id) in started.iter().enumerate() {
                if n > 0 {
                    text.push(',');
                }
                let _ = write!(text, "{id}");
            }
            text.push('\n');
        }
        text
    }
    pub fn load(&mut self, saved: &str) {
        let mut rules = Vec::new();
        let mut names = Vec::new();
        for line in saved.lines() {
            if let Some(body) = line.strip_prefix("R\t") {
                if let Some(r) = rule(body) {
                    rules.push(r);
                }
            } else if let Some(name) = line.strip_prefix("N\t") {
                names.push(name);
            } else if let Some(body) = line.strip_prefix("A\t") {
                let (address, ids) = body.split_once('\t').unwrap_or((body, ""));
                self.remember(address);
                for index in ids
                    .split(',')
                    .filter_map(|v| v.trim().parse::<usize>().ok())
                {
                    if let Some(name) = names.get(index) {
                        self.started(name, address);
                    }
                }
            }
        }
        self.rules(rules);
    }
}
