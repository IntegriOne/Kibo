//! Site status rows and project text from core.SiteProgress.
use std::{collections::HashSet, fmt::Write};
use url::Url;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Status {
    #[default]
    Waiting,
    Crawling,
    Queued,
    Crawled,
    Auditing,
    Finished,
    Failed,
    Skipped,
    Stopped,
}

impl Status {
    const ORDER: [Self; 8] = [
        Self::Finished,
        Self::Auditing,
        Self::Crawled,
        Self::Crawling,
        Self::Queued,
        Self::Waiting,
        Self::Skipped,
        Self::Stopped,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::Waiting => "Waiting",
            Self::Crawling => "Crawling",
            Self::Queued => "Queued",
            Self::Crawled => "Crawled",
            Self::Auditing => "Auditing",
            Self::Finished => "Finished",
            Self::Failed => "Failed",
            Self::Skipped => "Skipped",
            Self::Stopped => "Stopped",
        }
    }
    pub fn is_over(self) -> bool {
        matches!(
            self,
            Self::Finished | Self::Failed | Self::Skipped | Self::Stopped
        )
    }
    fn restored(value: &str) -> Self {
        match value {
            "FINISHED" => Self::Finished,
            "FAILED" => Self::Failed,
            "SKIPPED" => Self::Skipped,
            _ => Self::Stopped,
        }
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Site {
    pub site: String,
    pub start: String,
    pub status: Status,
    pub locations: u32,
    pub note: String,
    pub skip_asked: bool,
}
impl Site {
    pub fn host(&self) -> &str {
        self.site
            .split_once("://")
            .map_or(&self.site, |(_, host)| host)
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct SiteProgress {
    sites: Vec<Site>,
    version: u64,
}

impl SiteProgress {
    pub fn add(&mut self, site: &str, start: Option<&str>) -> &Site {
        let index = self
            .sites
            .iter()
            .position(|s| s.site.eq_ignore_ascii_case(site))
            .unwrap_or_else(|| {
                self.sites.push(Site {
                    site: site.into(),
                    start: start.unwrap_or(site).into(),
                    ..Default::default()
                });
                self.version += 1;
                self.sites.len() - 1
            });
        &self.sites[index]
    }
    pub fn get(&self, site: &str) -> Option<&Site> {
        self.sites
            .iter()
            .find(|s| s.site.eq_ignore_ascii_case(site))
    }
    pub fn all(&self) -> &[Site] {
        &self.sites
    }
    pub fn len(&self) -> usize {
        self.sites.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sites.is_empty()
    }
    pub fn several(&self) -> bool {
        self.len() > 1
    }
    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn set(&mut self, site: &str, status: Status, note: Option<&str>) {
        if let Some(s) = self
            .sites
            .iter_mut()
            .find(|s| s.site.eq_ignore_ascii_case(site))
        {
            s.status = status;
            if let Some(text) = note {
                text.clone_into(&mut s.note);
            }
            self.version += 1;
        }
    }
    pub fn set_locations(&mut self, site: &str, locations: u32) {
        if let Some(s) = self
            .sites
            .iter_mut()
            .find(|s| s.site.eq_ignore_ascii_case(site))
        {
            if s.locations != locations {
                s.locations = locations;
                self.version += 1;
            }
        }
    }
    pub fn skip(&mut self, site: &str) -> bool {
        let Some(s) = self
            .sites
            .iter_mut()
            .find(|s| s.site.eq_ignore_ascii_case(site))
        else {
            return false;
        };
        if s.status.is_over() {
            return false;
        }
        s.skip_asked = true;
        if matches!(s.status, Status::Waiting | Status::Queued | Status::Crawled) {
            s.status = Status::Skipped;
            s.note = "Skipped, as asked".into();
        }
        self.version += 1;
        true
    }
    pub fn stop_rest(&mut self) {
        for site in &mut self.sites {
            if !site.status.is_over() {
                site.status = Status::Stopped;
                self.version += 1;
            }
        }
    }
    pub fn count(&self, status: Status) -> usize {
        self.sites.iter().filter(|s| s.status == status).count()
    }
    pub fn summary_parts(&self) -> [String; 2] {
        if !self.several() {
            return Default::default();
        }
        let mut line = format!("{} sites:", self.len());
        for status in Status::ORDER {
            let count = self.count(status);
            if count > 0 {
                if !line.ends_with(':') {
                    line.push(',');
                }
                let _ = write!(line, " {count} {}", status.label().to_ascii_lowercase());
            }
        }
        let failed = self.count(Status::Failed);
        [
            line,
            if failed == 0 {
                String::new()
            } else {
                format!("{failed} failed")
            },
        ]
    }
    pub fn summary(&self) -> String {
        let [mut line, failed] = self.summary_parts();
        if !failed.is_empty() {
            if !line.ends_with(':') {
                line.push(',');
            }
            line.push(' ');
            line.push_str(&failed);
        }
        line
    }

    pub fn save(&self) -> String {
        let mut text = String::new();
        for s in &self.sites {
            let _ = writeln!(
                text,
                "{}\t{}\t{}\t{}\t{}",
                s.site,
                s.start,
                s.status.label().to_ascii_uppercase(),
                s.locations,
                s.note.replace(['\t', '\n'], " ")
            );
        }
        text
    }
    pub fn load(&mut self, text: &str) {
        self.sites.clear();
        for line in text.lines() {
            let mut fields = line.split('\t');
            let (Some(site), Some(start), Some(status), Some(count)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            self.sites.push(Site {
                site: site.into(),
                start: start.into(),
                status: Status::restored(status),
                locations: count.parse().unwrap_or_default(),
                note: fields.next().unwrap_or_default().into(),
                skip_asked: false,
            });
        }
        self.version += 1;
    }
}

fn key(text: &str) -> String {
    let Ok(url) = Url::parse(text) else {
        return text.to_lowercase();
    };
    let Some(host) = url.host_str() else {
        return text.to_lowercase();
    };
    let mut result = format!("{}://{}", url.scheme(), host.to_lowercase());
    if let Some(port) = url.port().filter(|&p| p > 0) {
        let _ = write!(result, ":{port}");
    }
    result.push_str(url.path().trim_end_matches('/'));
    if let Some(query) = url.query() {
        result.push('?');
        result.push_str(query);
    }
    result
}
pub fn without_repeats<'a>(urls: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut seen = HashSet::new();
    urls.into_iter()
        .map(str::trim)
        .filter(|s| !s.is_empty() && seen.insert(key(s)))
        .collect()
}
