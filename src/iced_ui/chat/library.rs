//! Reviewed writing templates and local notes. Nothing here runs code, grants tool
//! consent, reads linked files, or sends a draft without an explicit user action.
use super::{Action as A, Exchange, M, Page, Session, State, Task, msg};
use crate::{View, widgets::*};
use chrono::Local;
use iced::{
    Fill,
    widget::{checkbox, column, row, scrollable},
};
use kibo::agents::blueprint::{
    BlueprintConfig, builtin_blueprints, parse_blueprint_frontmatter,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub(super) mod store;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Skill {
    #[serde(default)]
    global: bool,
    #[serde(default)]
    temporary: bool,
    name: String,
    versions: Vec<String>,
    pinned: bool,
    locked: bool,
    archived: bool,
    uses: u64,
    last: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blueprint: Option<BlueprintConfig>,
}
const LIFETIME: i64 = 30 * 86400;

fn now() -> i64 {
    Local::now().timestamp()
}
fn expires(last: i64) -> String {
    chrono::DateTime::from_timestamp(last.saturating_add(LIFETIME), 0)
        .map(|time| {
            time.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "unknown".into())
}
impl Skill {
    fn preview(&self) -> String {
        self.versions
            .last()
            .and_then(|v| v.lines().next())
            .unwrap_or("")
            .chars()
            .take(120)
            .collect()
    }

    fn expires(&self) -> bool {
        self.temporary && !self.locked && !self.pinned
    }
    fn expired(&self, time: i64) -> bool {
        self.expires() && time.saturating_sub(self.last) >= LIFETIME
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Candidate {
    name: String,
    body: String,
    #[serde(default = "now")]
    created: i64,
    #[serde(default)]
    temporary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blueprint: Option<BlueprintConfig>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Library {
    #[serde(skip_serializing)]
    skills: Vec<Skill>,
    #[serde(skip_serializing)]
    pending: Vec<Candidate>,
    notes: Vec<String>,
    disabled: bool,
    review: bool,
    review_exchanges: Vec<usize>,
    reviews: usize,
    #[serde(skip)]
    pub(super) review_token: Option<Arc<()>>,
    #[serde(skip)]
    pub(super) session_tool_names: Vec<String>,
    #[serde(skip)]
    expanded_skill: Option<String>,
}
#[derive(Clone)]
pub(crate) enum Action {
    Reviewed(Arc<()>, Vec<(String, String)>),
    Stored(Arc<()>, Result<(), &'static str>),
    RetrySave,
    Expire,
    Toggle(bool),
    Review(bool),
    Approve(usize),
    Reject(usize),
    ToggleDetails(usize),
    Archive(usize),
    #[cfg(test)]
    Rollback(usize),
    Delete(usize),
    Forget(usize),
    Draft(String),
}
fn send(e: Action) -> M {
    msg(A::Library(e))
}
pub(super) fn sensitive(text: &str) -> bool {
    let lower = text.to_lowercase();
    [
        "authorization:",
        "api_key",
        "api-key",
        "bearer ",
        "password",
        "cookie:",
        "private key",
        "access_token",
        "refresh_token",
        "kibo metadata",
        "open suite metadata",
    ]
    .iter()
    .any(|s| lower.contains(s))
        || lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .any(|word| word.starts_with("sk-") && word.len() >= 16)
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}
#[cfg(test)]
fn parse(text: &str) -> Result<(String, String), &'static str> {
    let (name, body, _) = parse_with_blueprint(text)?;
    Ok((name, body))
}

pub(super) fn parse_with_blueprint(
    text: &str,
) -> Result<(String, String, Option<BlueprintConfig>), &'static str> {
    let text = crate::platform::plain_text(text);
    let (header, body) = text
        .strip_prefix("---\n")
        .and_then(|s| s.split_once("\n---\n"))
        .ok_or("Select a SKILL.md with a name in its front matter.")?;
    let name = header
        .lines()
        .find_map(|l| l.strip_prefix("name:"))
        .ok_or("Missing skill name.")?
        .trim();
    let blueprint = parse_blueprint_frontmatter(header);
    Ok((name.to_owned(), body.trim().to_owned(), blueprint))
}
fn review(inputs: &[String]) -> Vec<(String, String)> {
    // Never retain a raw message or a model-generated instruction during automatic review.
    // Inputs are newest first. Only allow quantitative style preferences to
    // contribute a number and a known unit. Never interpolate surrounding text.
    let inputs: Vec<_> = inputs
        .iter()
        .filter(|s| !sensitive(s))
        .map(|s| s.to_lowercase())
        .collect();
    let mut suggestions = Vec::new();
    let mut units = std::collections::BTreeSet::new();
    for input in &inputs {
        let words: Vec<_> = input
            .split(|ch: char| !ch.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .collect();
        for (i, number) in words.iter().enumerate() {
            let Ok(n) = number.parse::<u16>() else {
                continue;
            };
            if n == 0
                || i == 0
                || !matches!(
                    words[i - 1],
                    "use"
                        | "write"
                        | "exactly"
                        | "maximum"
                        | "most"
                        | "to"
                        | "within"
                        | "gunakan"
                        | "tulis"
                        | "maksimal"
                        | "sebanyak"
                        | "tepat"
                )
            {
                continue;
            }
            let (name, unit) = match words.get(i + 1).copied() {
                Some("word" | "words" | "kata") => ("word-count", "word"),
                Some("paragraph" | "paragraphs" | "paragraf") => ("paragraph-count", "paragraph"),
                Some("sentence" | "sentences" | "kalimat") => ("sentence-count", "sentence"),
                Some("bullet" | "bullets" | "poin") => ("bullet-count", "bullet point"),
                _ => continue,
            };
            if !units.insert(name) {
                continue;
            }
            let qualifier = match words[i - 1] {
                "maximum" | "most" | "within" | "to" | "maksimal" => "at most",
                _ => "exactly",
            };
            let plural = if n == 1 { "" } else { "s" };
            suggestions.push((name.to_owned(),format!("Use {qualifier} {n} {unit}{plural}. Check the {unit} count before returning the written text.")));
        }
    }
    for (name, hints, description) in [
        (
            "concise-writing",
            &[
                "keep it short",
                "be concise",
                "lebih singkat",
                "jangan bertele-tele",
            ][..],
            "Use short sentences. Lead with the result and omit repeated background.",
        ),
        (
            "comparison-table",
            &["use a table", "as a table", "gunakan tabel", "dalam tabel"][..],
            "Compare alternatives in a table using consistent columns and explicit units.",
        ),
        (
            "structured-notes",
            &["use bullet points", "bullet list", "poin-poin"][..],
            "Group related facts under short headings with one bullet per decision.",
        ),
    ] {
        if inputs.iter().any(|t| hints.iter().any(|h| t.contains(h))) {
            suggestions.push((name.to_owned(), description.to_owned()));
        }
    }
    suggestions
}

impl Library {
    pub(super) fn clear_review(&mut self) {
        self.review_exchanges.clear();
        self.review_token = None;
        self.session_tool_names.clear();
    }

    pub(super) fn record_tool_name(&mut self, tool_name: &str) {
        if self.session_tool_names.len() >= 120 {
            self.session_tool_names.remove(0);
        }
        self.session_tool_names.push(tool_name.to_owned());
    }

    pub(super) fn list_skill_summaries(
        &self,
    ) -> Vec<(String, String, bool, bool, bool, u64, usize)> {
        let time = now();
        self.skills
            .iter()
            .filter(|s| !s.archived && !s.expired(time))
            .map(|s| {
                (
                    s.name.clone(),
                    s.preview(),
                    s.global,
                    s.pinned,
                    s.locked,
                    s.uses,
                    s.versions.len(),
                )
            })
            .collect()
    }

    #[allow(dead_code)]
    pub(super) fn pending_names(&self) -> Vec<String> {
        self.pending.iter().map(|p| p.name.clone()).collect()
    }

    #[allow(dead_code)]
    pub(super) fn view_skill_or_preset(
        &mut self,
        name: &str,
    ) -> Option<(String, String, Vec<String>, String)> {
        if !self.disabled
            && let Some(i) = self
                .skills
                .iter()
                .position(|s| !s.archived && !s.expired(now()) && s.name == name)
        {
            let s = &mut self.skills[i];
            let body = s.versions.last()?.clone();
            s.uses = s.uses.saturating_add(1);
            s.last = Local::now().timestamp();
            let scope = if s.global { "global" } else { "project" }.to_owned();
            return Some((s.name.clone(), scope, s.versions.clone(), body));
        }
        let preset = super::pentest::find_preset(name)?;
        Some((
            preset.name.to_owned(),
            "builtin-preset".to_owned(),
            vec![preset.procedure.to_owned()],
            preset.procedure.to_owned(),
        ))
    }

    pub(super) fn stage_pentest_presets(&mut self) -> Result<usize, &'static str> {
        let mut staged = 0usize;
        for preset in super::pentest::presets() {
            let before = self.pending.len();
            self.propose(preset.name, preset.procedure, false)?;
            if self.pending.len() > before {
                staged += 1;
            }
        }
        Ok(staged)
    }

    pub(super) fn install_builtin_blueprints(&mut self) -> Result<usize, &'static str> {
        if self.disabled {
            return Err("Library disabled.");
        }
        let mut installed = 0usize;
        let ts = Local::now().timestamp();
        for bp in builtin_blueprints() {
            if self.skills.iter().any(|s| s.name == bp.name) {
                continue;
            }
            self.skills.push(Skill {
                global: true,
                temporary: false,
                name: bp.name.to_owned(),
                versions: vec![bp.body.to_owned()],
                pinned: false,
                locked: false,
                archived: false,
                uses: 0,
                last: ts,
                blueprint: Some(bp.config()),
            });
            installed += 1;
        }
        self.skills
            .sort_by(|a, b| (a.global, &a.name).cmp(&(b.global, &b.name)));
        Ok(installed)
    }

    pub(super) fn list_blueprints(&self) -> Vec<(String, BlueprintConfig, String)> {
        let time = now();
        self.skills
            .iter()
            .filter(|s| !self.disabled && !s.archived && !s.expired(time))
            .filter_map(|s| {
                let bp = s.blueprint.clone()?;
                let body = s.versions.last()?.clone();
                Some((s.name.clone(), bp, body))
            })
            .collect()
    }

    pub(super) fn set_blueprint_enabled(
        &mut self,
        name: &str,
        enabled: bool,
    ) -> Result<bool, &'static str> {
        let clean = name.trim();
        let Some(skill) = self
            .skills
            .iter_mut()
            .find(|s| s.name == clean && !s.archived)
        else {
            return Err("Blueprint skill not found. Run /workflow blueprints install first.");
        };
        let Some(bp) = skill.blueprint.as_mut() else {
            return Err("That skill does not define a blueprint trigger.");
        };
        bp.enabled = enabled;
        Ok(enabled)
    }

    pub(super) fn matching_issue_blueprints(
        &self,
        severity: &str,
    ) -> Vec<(String, BlueprintConfig, String)> {
        self.list_blueprints()
            .into_iter()
            .filter(|(_, bp, _)| bp.enabled && bp.trigger.matches_issue_severity(severity))
            .collect()
    }

    pub(super) fn matching_host_blueprints(&self) -> Vec<(String, BlueprintConfig, String)> {
        self.list_blueprints()
            .into_iter()
            .filter(|(_, bp, _)| {
                bp.enabled
                    && matches!(
                        bp.trigger,
                        kibo::agents::blueprint::BlueprintTrigger::OnNewInScopeHost
                    )
            })
            .collect()
    }

    pub(super) fn matching_schedule_blueprints(
        &self,
        since: chrono::NaiveDateTime,
        now_dt: chrono::NaiveDateTime,
    ) -> Vec<(String, BlueprintConfig, String)> {
        self.list_blueprints()
            .into_iter()
            .filter(|(_, bp, _)| bp.enabled && bp.trigger.is_schedule_due(since, now_dt))
            .collect()
    }

    #[allow(dead_code)]
    pub(super) fn rollback_by_name(&mut self, name: &str) -> Result<usize, &'static str> {
        let Some(skill) = self.skills.iter_mut().find(|s| s.name == name) else {
            return Err("Skill not found in active library.");
        };
        if skill.locked {
            return Err("Skill is locked.");
        }
        if skill.versions.len() <= 1 {
            return Err("No previous version to roll back to.");
        }
        skill.versions.pop();
        Ok(skill.versions.len())
    }

    pub(super) fn read_approved_skill(
        &mut self,
        name: &str,
    ) -> Option<(String, String, usize, String)> {
        let clean = name.trim().trim_start_matches('/');
        if self.disabled || clean.is_empty() {
            return None;
        }
        let i = self
            .skills
            .iter()
            .position(|s| !s.archived && !s.expired(now()) && s.name == clean)?;
        let s = &mut self.skills[i];
        let body = s.versions.last()?.clone();
        s.uses = s.uses.saturating_add(1);
        s.last = Local::now().timestamp();
        let scope = if s.global { "global" } else { "project" }.to_owned();
        Some((s.name.clone(), scope, s.versions.len(), body))
    }

    pub(super) fn propose_agent_skill(
        &mut self,
        name: &str,
        procedure: &str,
        temporary: bool,
    ) -> Result<bool, &'static str> {
        let clean = name.trim().trim_start_matches('/');
        let body = procedure.trim();
        let already_same = self
            .skills
            .iter()
            .any(|s| s.name == clean && s.versions.last().is_some_and(|v| v == body))
            || self.pending.iter().any(|p| p.name == clean && p.body == body)
            || self.skills.iter().any(|s| s.versions.last().is_some_and(|v| v == body))
            || self.pending.iter().any(|p| p.body == body);
        self.propose(clean, body, temporary)?;
        Ok(!already_same)
    }

    pub(super) fn prompt_index(&self) -> String {
        use std::fmt::Write;
        let summaries = self.list_skill_summaries();
        let mut out = String::new();
        if !summaries.is_empty() {
            out.push_str(
                "### Approved workspace skills (call read_skill or type /<name>)\n",
            );
            for (name, preview, global, _, _, _, _) in summaries.iter().take(24) {
                let scope = if *global { "global" } else { "project" };
                let _ = writeln!(out, "- `{name}` ({scope}): {preview}");
            }
        }
        let _ = writeln!(
            out,
            "### Built-in workflow presets (run via /workflow run <preset> [url])"
        );
        for preset in super::pentest::presets() {
            let _ = writeln!(out, "- `{}`: {}", preset.name, preset.summary);
        }
        out
    }
    // Only learn the structure of checked prose. Never copy section names,
    // quotes, correction instructions or user text into a reusable skill.
    pub(super) fn learn_document(
        &mut self,
        goal: &super::plan::Goal,
        turns: &[Exchange],
        cleared: usize,
    ) -> Option<String> {
        if self.disabled
            || !self.review
            || goal.phase != super::plan::Phase::Completed
            || goal.tasks.is_empty()
            || goal.tasks.len() != goal.briefs.len()
        {
            return None;
        }
        let plural = |n: usize| if n == 1 { "" } else { "s" };
        let count = goal.briefs.len();
        let name = format!("document-{count}");
        let mut template = format!(
            "Plan a document with {count} headed section{}. Identify the supplied source and a completion criterion for each section. Ask for missing material.",
            plural(count)
        );
        for (i, brief) in goal.briefs.iter().enumerate() {
            let index = brief.draft.filter(|n| *n >= cleared)?;
            let (_, prose) = turns.get(index)?.output.split_once("\n\n")?;
            if brief.evidence.is_empty() || !prose.contains(&brief.evidence) {
                return None;
            }
            let mut bullets = 0usize;
            let mut table = false;
            for line in prose.lines().map(str::trim) {
                if line.starts_with("- ") || line.starts_with("* ") {
                    bullets += 1;
                }
                table |= line.starts_with('|') && line.ends_with('|') && line.contains("---");
            }
            let paragraphs = prose.split("\n\n").filter(|s| !s.trim().is_empty()).count();
            template.push_str(&format!("\n{}. ", i + 1));
            if table {
                template.push_str("Present the data in a table. ");
            }
            if bullets > 0 {
                template.push_str(&format!("Use {bullets} bullet point{}. ", plural(bullets)));
            } else if !table {
                template.push_str(&format!(
                    "Use about {paragraphs} paragraph{}. ",
                    plural(paragraphs)
                ));
            }
            if !brief.previous_reviews.is_empty() {
                template.push_str("Recheck this section against its criterion after revision.");
            }
        }
        template.push_str("\nCheck each section against its source and revise any unsupported statements before returning the document.");
        self.reviews += 1;
        self.stage(&name, template.trim()).ok()?;
        self.pending.iter().any(|p| p.name == name).then_some(name)
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        let time = now();
        let mut seen = std::collections::BTreeSet::new();
        self.skills
            .iter()
            .filter(move |s| {
                !self.disabled && !s.archived && !s.expired(time) && seen.insert(s.name.as_str())
            })
            .map(|s| s.name.as_str())
    }
    pub fn insert(&mut self, name: &str, args: &str) -> Option<String> {
        if self.disabled {
            return None;
        }
        let i = self
            .skills
            .iter()
            .position(|s| !s.archived && s.name == name)?;
        self.insert_index(i, args)
    }
    fn insert_index(&mut self, i: usize, args: &str) -> Option<String> {
        let s = self
            .skills
            .get_mut(i)
            .filter(|s| !s.archived && !s.expired(now()))?;
        let text = s.versions.last()?;
        s.uses = s.uses.saturating_add(1);
        s.last = Local::now().timestamp();
        Some(format!("{text}\n\n{args}"))
    }
    fn stage(&mut self, name: &str, body: &str) -> Result<(), &'static str> {
        self.propose(name, body, true)
    }
    fn propose(&mut self, name: &str, body: &str, temporary: bool) -> Result<(), &'static str> {
        self.propose_with_blueprint(name, body, temporary, None)
    }

    fn propose_with_blueprint(
        &mut self,
        name: &str,
        body: &str,
        temporary: bool,
        blueprint: Option<BlueprintConfig>,
    ) -> Result<(), &'static str> {
        if self.disabled {
            return Err("Library disabled.");
        }
        if !store::valid_name(name) {
            return Err(
                "Use a unique lowercase skill name with letters, digits, hyphens or underscores.",
            );
        }
        let body = body.trim();
        if body.is_empty() || body.len() > 16384 || sensitive(body) {
            return Err("Empty, sensitive or oversized template.");
        }
        if let Some(s) = self.skills.iter().find(|s| s.name == name) {
            if s.locked {
                return Err("Skill is locked.");
            }
            if s.versions.last().is_some_and(|v| v == body) && s.blueprint == blueprint {
                return Ok(());
            }
        }
        if blueprint.is_none()
            && (self
                .skills
                .iter()
                .any(|s| s.versions.last().is_some_and(|v| v == body))
                || self.pending.iter().any(|p| p.body == body))
        {
            return Ok(());
        }
        let proposal = Candidate {
            name: name.to_owned(),
            body: body.to_owned(),
            created: now(),
            temporary,
            blueprint: blueprint.map(|mut bp| {
                // Imported/proposed blueprints always start disabled until explicitly opted in.
                bp.enabled = false;
                bp.clamped()
            }),
        };
        if let Some(current) = self.pending.iter_mut().find(|p| p.name == name) {
            *current = proposal;
            return Ok(());
        }
        if self.pending.len() >= 40 {
            return Err("Review pending skills first.");
        }
        self.pending.push(proposal);
        Ok(())
    }
    pub(super) fn skill_body(&self, name: &str) -> Option<String> {
        self.skills
            .iter()
            .find(|s| s.name == name)
            .and_then(|s| s.versions.last().cloned())
    }

    pub(super) fn delete_skill_by_name(&mut self, name: &str) -> bool {
        let before = self.skills.len();
        self.skills.retain(|s| s.name != name || s.locked);
        self.skills.len() != before
    }

    pub(super) fn save_manual_skill(
        &mut self,
        original_name: Option<&str>,
        name: &str,
        body: &str,
    ) -> Result<String, &'static str> {
        let trimmed_name = name.trim();
        let trimmed_body = body.trim();
        if trimmed_name.is_empty() {
            return Err("Enter a skill name.");
        }
        if trimmed_body.is_empty() {
            return Err("Enter SKILL.md content.");
        }
        self.propose(trimmed_name, trimmed_body, false)?;
        let pos = self
            .pending
            .iter()
            .rposition(|c| c.name.eq_ignore_ascii_case(trimmed_name) || c.body == trimmed_body)
            .unwrap_or_else(|| self.pending.len().saturating_sub(1));
        let saved_name = self
            .pending
            .get(pos)
            .map(|c| c.name.clone())
            .unwrap_or_else(|| trimmed_name.to_owned());
        if pos < self.pending.len() {
            self.approve(pos);
        }
        // Keep only the latest body (no version history for manually saved/edited skills).
        if let Some(s) = self.skills.iter_mut().find(|s| s.name == saved_name) {
            s.versions = vec![trimmed_body.to_owned()];
        }
        // If renamed during edit, remove the previous skill entry.
        if let Some(orig) = original_name
            && orig != saved_name
        {
            self.skills.retain(|s| s.name != orig);
        }
        Ok(saved_name)
    }

    fn approve(&mut self, i: usize) {
        if self.disabled || i >= self.pending.len() {
            return;
        }
        let Candidate {
            name,
            body,
            temporary,
            created,
            blueprint,
        } = &self.pending[i];
        if now().saturating_sub(*created) >= LIFETIME {
            self.pending.remove(i);
            return;
        }
        let now = Local::now().timestamp();
        if let Some(s) = self.skills.iter_mut().find(|s| s.name == *name) {
            if s.locked {
                return;
            }
            s.versions.retain(|old| old != body);
            if s.versions.len() >= 12 {
                s.versions.remove(0);
            }
            s.versions.push(body.clone());
            if blueprint.is_some() {
                s.blueprint.clone_from(blueprint);
            }
            s.archived = false;
            s.last = now;
        } else {
            self.skills.push(Skill {
                global: true,
                temporary: *temporary,
                name: name.clone(),
                versions: vec![body.clone()],
                locked: false,
                pinned: false,
                archived: false,
                uses: 0,
                last: now,
                blueprint: blueprint.clone(),
            });
        }
        self.pending.remove(i);
        self.skills
            .sort_by(|a, b| (a.global, &a.name).cmp(&(b.global, &b.name)));
    }
    pub fn curate(&mut self) {
        let time = now();
        self.skills.retain(|s| !s.expired(time));
        self.pending
            .retain(|p| time.saturating_sub(p.created) < LIFETIME);
        for s in &mut self.skills {
            if !s.pinned && !s.locked && time.saturating_sub(s.last) >= LIFETIME {
                s.archived = true
            }
        }
    }
    pub(super) fn has_skill(&self, name: &str) -> bool {
        !self.disabled
            && self
                .skills
                .iter()
                .any(|s| !s.archived && !s.expired(now()) && s.name == name)
    }

    #[allow(dead_code)]
    pub(super) fn manage_skill(
        &mut self,
        action: &str,
        name: Option<&str>,
        body: Option<&str>,
        temporary: bool,
        tool_names: &[String],
    ) -> Result<serde_json::Value, String> {
        use serde_json::json;
        match action {
            "install_pentest_presets" => {
                let staged = self.stage_pentest_presets().map_err(|e| e.to_owned())?;
                Ok(json!({
                    "action": "install_pentest_presets",
                    "staged": staged,
                    "pending_count": self.pending.len(),
                    "note": "Review and approve staged pentest workflows in Skills (/skills).",
                }))
            }
            "rollback" => {
                let name = name
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Missing skill name for rollback.")?;
                let versions_left = self.rollback_by_name(name).map_err(|e| e.to_owned())?;
                Ok(json!({
                    "action": "rollback",
                    "name": name,
                    "versions_remaining": versions_left,
                }))
            }
            "propose" | "patch" => {
                let skill_name = name
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Missing skill name.")?;
                let template = body
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Missing skill template body.")?;
                if action == "patch"
                    && !self.skills.iter().any(|s| s.name == skill_name)
                    && !self.pending.iter().any(|p| p.name == skill_name)
                {
                    return Err(format!("Skill '{skill_name}' does not exist to patch."));
                }
                self.propose(skill_name, template, temporary)
                    .map_err(|e| e.to_owned())?;
                Ok(json!({
                    "action": action,
                    "name": skill_name,
                    "staged": true,
                    "pending_count": self.pending.len(),
                }))
            }
            "learn_recent" => {
                let mut staged = 0usize;
                for (pname, pbody) in super::pentest::learn_from_tool_log(tool_names) {
                    let before = self.pending.len();
                    self.stage(pname, pbody).map_err(|e| e.to_owned())?;
                    if self.pending.len() > before {
                        staged += 1;
                    }
                }
                Ok(json!({
                    "action": "learn_recent",
                    "staged": staged,
                    "pending_count": self.pending.len(),
                }))
            }
            other => Err(format!("Unknown skill_manage action '{other}'.")),
        }
    }

    #[cfg(test)]
    pub fn command(
        &mut self,
        name: &str,
        args: &str,
        turns: &[Exchange],
    ) -> Result<(), &'static str> {
        self.command_with_tools(name, args, turns, &[])
    }

    pub fn command_with_tools(
        &mut self,
        name: &str,
        args: &str,
        turns: &[Exchange],
        tool_names: &[String],
    ) -> Result<(), &'static str> {
        self.curate();
        match name {
            "memory" if !args.is_empty() => {
                if self.disabled || sensitive(args) || args.len() > 2048 {
                    return Err("Note unavailable. Check privacy and size.");
                }
                if !self.notes.iter().any(|t| t == args) {
                    self.notes.push(args.to_owned())
                }
            }
            "skills" if !args.is_empty() => {
                let (name, body) = args
                    .strip_prefix("add ")
                    .and_then(|v| v.split_once(' '))
                    .ok_or("Use /skills add <name> <writing template>.")?;
                self.propose(name, body, false)?;
            }
            "refine" => {
                let mut inputs: Vec<_> = turns
                    .iter()
                    .rev()
                    .take(10)
                    .map(|t| t.input.clone())
                    .collect();
                if !args.is_empty() {
                    inputs.insert(0, args.into())
                }
                for (name, body) in review(&inputs) {
                    self.stage(&name, &body)?
                }
                for (name, body) in super::pentest::learn_from_tool_log(tool_names) {
                    self.stage(name, body)?
                }
                self.reviews += 1;
            }
            _ => {}
        }
        Ok(())
    }
}

impl State {
    pub fn review_if_due(&mut self, index: usize) -> Task<M> {
        let s = &mut self.sessions[index];
        if s.turns.is_empty() {
            return Task::none();
        }
        let is_plain = s.plain();
        let l = &mut s.record.library;
        if !l.review || l.disabled {
            return Task::none();
        }
        // Only include user exchanges. A document can add many synthetic turns
        // between two ordinary messages, and compaction keeps indices stable.
        l.review_exchanges.push(s.turns.len() - 1);
        if l.review_exchanges.len() < 10 || l.review_token.is_some() {
            return Task::none();
        }
        let id = Arc::new(());
        l.review_token = Some(id.clone());
        let inputs: Vec<_> = l
            .review_exchanges
            .drain(..)
            .rev()
            .filter(|&n| n >= s.record.cleared)
            .filter_map(|n| s.turns.get(n))
            .take(10)
            .map(|t| t.input.clone())
            .collect();
        let tool_names = if is_plain {
            Vec::new()
        } else {
            l.session_tool_names.clone()
        };
        Task::perform(
            crate::workers::run(move || {
                let mut found = review(&inputs);
                for (name, body) in super::pentest::learn_from_tool_log(&tool_names) {
                    if !found.iter().any(|(existing, _)| existing == name) {
                        found.push((name.to_owned(), body.to_owned()));
                    }
                }
                found
            }),
            move |result| send(Action::Reviewed(id.clone(), result.unwrap_or_default())),
        )
    }

    pub fn library_action(&mut self, e: Action) -> Task<M> {
        let index = match &e {
            Action::Reviewed(id, _) => {
                let Some(index) = self.sessions.iter().position(|s| {
                    s.record
                        .library
                        .review_token
                        .as_ref()
                        .is_some_and(|k| Arc::ptr_eq(k, id))
                }) else {
                    return Task::none();
                };
                index
            }
            _ => self.index,
        };
        match e {
            Action::Stored(id, result) => return self.skills_stored(id, result),
            Action::RetrySave => return self.retry_skills(),
            Action::Expire => return self.expire_skills(now()),
            _ => {}
        }
        let s = &mut self.sessions[index];
        let l = &mut s.record.library;
        use Action::*;
        let update_chat = matches!(e, Toggle(_) | Review(_) | Reviewed(..) | Forget(_));
        match e {
            Toggle(on) => {
                l.disabled = !on;
                if !on {
                    l.clear_review();
                }
            }
            Review(on) => {
                l.review = on;
                l.clear_review();
            }
            Reviewed(_, items) => {
                l.review_token = None;
                if l.review && !l.disabled {
                    l.reviews += 1;
                    for (name, body) in items {
                        let _ = l.stage(&name, &body);
                    }
                    if !l.pending.is_empty() {
                        s.status = "Skill suggestions ready in Memory & skills.".into()
                    }
                }
            }
            Approve(i) if i < l.pending.len() => {
                if l.skills
                    .iter()
                    .any(|v| v.name == l.pending[i].name && v.locked)
                {
                    s.status = "Unlock the destination skill before updating it.".into();
                    return Task::none();
                }
                l.approve(i);
            }
            Reject(i) if i < l.pending.len() => {
                l.pending.remove(i);
            }
            ToggleDetails(i) if i < l.skills.len() => {
                let name = &l.skills[i].name;
                l.expanded_skill = (l.expanded_skill.as_ref() != Some(name)).then(|| name.clone());
                return Task::none();
            }
            Archive(i) if i < l.skills.len() && !l.skills[i].locked => {
                l.skills[i].archived = !l.skills[i].archived;
                if !l.skills[i].temporary {
                    l.skills[i].last = now();
                }
            }
            #[cfg(test)]
            Rollback(i)
                if i < l.skills.len() && !l.skills[i].locked && l.skills[i].versions.len() > 1 =>
            {
                l.skills[i].versions.pop();
            }
            Delete(i) if i < l.skills.len() && !l.skills[i].locked => {
                if l.expanded_skill.as_ref() == Some(&l.skills[i].name) {
                    l.expanded_skill = None;
                }
                l.skills.remove(i);
            }
            Forget(i) if i < l.notes.len() => {
                l.notes.remove(i);
            }
            Draft(text) if !l.disabled => {
                s.append(&text);
                self.page = Page::Chat;
            }
            _ => return Task::none(),
        }
        let skills = self.publish_library(index);
        if update_chat {
            Task::batch([skills, self.persist()])
        } else {
            skills
        }
    }
}

impl Session {
    pub fn library_view<'a>(
        &'a self,
        console: &'a super::memory_console::MemoryConsole,
    ) -> View<'a> {
        use Action::*;
        let l = &self.record.library;
        let mut view = column![
            row![
                title("Memory and skills").size(18).width(Fill),
                btn("Back to chat", msg(A::Page(Page::Chat))),
            ]
            .align_y(iced::Center),
            row![
                super::notes::scope_tabs(None),
                iced::widget::space().width(Fill),
                checkbox(!l.disabled)
                    .label("Enable memory & skills")
                    .text_size(12)
                    .on_toggle(|v| send(Toggle(v))),
                checkbox(l.review)
                    .label("Auto-suggest skills locally")
                    .text_size(12)
                    .on_toggle(|v| send(Review(v))),
            ]
            .spacing(12)
            .align_y(iced::Center)
            .wrap(),
            console.manual_skill_panel(
                &l.skills
                    .iter()
                    .map(|s| s.name.clone())
                    .collect::<Vec<_>>(),
            ),
            console.tools_panel(),
        ]
        .spacing(10);
        if l.notes.is_empty() && l.pending.is_empty() && l.skills.is_empty() {
            view = view.push(
                label("Empty. Use /memory <note> or /skills add <name> <text>.")
                    .size(12)
                    .tone(super::view::MUTED),
            );
            return scrollable(view.width(Fill)).height(Fill).into();
        }
        if !l.notes.is_empty() {
            view = view.push(bold("Notes").size(15));
            for (i, note) in l.notes.iter().enumerate() {
                view = view.push(super::view::panel(
                    column![
                        label(note).size(13),
                        row![
                            btn("Use in draft", send(Draft(note.clone()))),
                            btn("Delete", send(Forget(i))),
                        ]
                        .spacing(6),
                    ]
                    .spacing(6),
                ));
            }
        }
        if !l.pending.is_empty() {
            view = view.push(hline()).push(bold("Pending review").size(15));
            for (
                i,
                Candidate {
                    name,
                    body,
                    created,
                    temporary,
                    blueprint: _,
                },
            ) in l.pending.iter().enumerate()
            {
                let exists = l.skills.iter().any(|s| s.name == *name);
                let mut card = column![
                    row![
                        bold(format!("/{name}")).size(13),
                        label(format!(
                            "Expires {}{}",
                            expires(*created),
                            if *temporary && !exists {
                                "  ·  Temporary"
                            } else {
                                ""
                            }
                        ))
                        .size(11)
                        .tone(super::view::MUTED),
                    ]
                    .spacing(8)
                    .align_y(iced::Center),
                ]
                .spacing(6);
                for entry in l.skills.iter().filter(|s| s.name == *name) {
                    if let Some(previous) = entry.versions.last() {
                        card = card.push(
                            label(format!("Current\n{previous}"))
                                .size(12)
                                .tone(super::view::MUTED),
                        );
                    }
                }
                let caption = if exists {
                    "Update global skill"
                } else {
                    "Approve globally"
                };
                card = card.push(label(body).size(13)).push(
                    row![
                        primary(caption, send(Approve(i))),
                        btn("Reject", send(Reject(i))),
                    ]
                    .spacing(6)
                    .wrap(),
                );
                view = view.push(super::view::panel(card));
            }
        }
        if !l.skills.is_empty() {
            view = view.push(hline()).push(bold("Skills").size(15));
            for (i, s) in l.skills.iter().enumerate() {
                let mut meta = vec![if s.global { "Global" } else { "Project" }.to_owned()];
                if s.archived {
                    meta.push("Archived".to_owned());
                } else if s.locked {
                    meta.push("Locked".to_owned());
                }
                if s.expires() {
                    meta.push(format!("Expires {}", expires(s.last)));
                }
                if s.versions.len() > 1 {
                    let prev = s.versions.len() - 1;
                    meta.push(format!(
                        "{prev} previous version{}",
                        if prev == 1 { "" } else { "s" }
                    ));
                }
                let body = s.versions.last().map_or("", String::as_str);
                let preview = s.preview();
                let has_details = preview != body;
                let expanded = l.expanded_skill.as_ref() == Some(&s.name);
                let mut header = row![
                    bold(format!("/{}", s.name)).size(13),
                    label(meta.join("  ·  ")).size(11).tone(super::view::MUTED),
                ]
                .spacing(8)
                .align_y(iced::Center);
                if has_details {
                    header = header.push(btn(
                        if expanded { "Hide details" } else { "Details" },
                        send(ToggleDetails(i)),
                    ));
                }
                let collapsed = has_details && !expanded;
                let content = if collapsed {
                    label(format!("{}…", preview.trim_end_matches([' ', '.'])))
                        .tone(super::view::MUTED)
                } else {
                    label(body)
                };
                let mut card = column![header.wrap(), content.size(13)].spacing(6);
                if !s.locked {
                    let mut actions = row![
                        btn(
                            "Edit",
                            msg(A::MemoryConsole(super::memory_console::Action::EditSkill {
                                name: s.name.clone(),
                                body: body.to_owned(),
                            }))
                        ),
                        btn("Delete", send(Delete(i))),
                    ]
                    .spacing(6);
                    if s.archived {
                        actions = actions.push(btn("Restore", send(Archive(i))));
                    }
                    card = card.push(actions.wrap());
                }
                view = view.push(super::view::panel(card));
            }
        }
        scrollable(view.width(Fill)).height(Fill).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markdown_import_handles_bom_and_mixed_line_endings() {
        let (name, body) =
            parse("\u{feff}---\rname: docs\r\n---\nShow `\\n`\rthen continue.").unwrap();
        assert_eq!(name, "docs");
        assert_eq!(body, "Show `\\n`\nthen continue.");
    }

    #[test]
    fn temporary_templates_are_versioned_and_expire_only_when_eligible() {
        let (name, body) = parse("---\r\nname: docs\r\n---\r\nKeep headings short.").unwrap();
        let mut l = Library::default();
        l.stage(&name, &body).unwrap();
        l.stage(&name, &body).unwrap();
        assert_eq!(l.pending.len(), 1);
        assert!(l.insert("docs", "").is_none());
        l.approve(0);
        assert_eq!(
            l.insert("docs", "please").unwrap(),
            "Keep headings short.\n\nplease"
        );
        l.skills[0].locked = true;
        assert!(l.stage("docs", "Write in paragraphs.").is_err());
        l.skills[0].locked = false;
        l.stage("docs", "Write in paragraphs.").unwrap();
        l.approve(0);
        assert_eq!(l.skills[0].versions.len(), 2);
        l.skills[0].last = 1;
        l.skills[0].pinned = true;
        l.curate();
        assert!(l.names().next().is_some());
        l.skills[0].pinned = false;
        l.curate();
        assert!(l.skills.is_empty());
    }

    #[test]
    fn writing_preferences_are_derived_locally_and_updated_only_after_approval() {
        let mut library = Library::default();
        library
            .command(
                "refine",
                "Gunakan maksimal 125 kata untuk catatan rapat.",
                &[],
            )
            .unwrap();
        assert_eq!(library.pending.len(), 1);
        assert!(library.pending[0].body.contains("at most 125 words"));
        assert!(!library.pending[0].body.contains("rapat"));
        library.approve(0);
        library
            .command(
                "refine",
                "Write exactly 80 words for this private report.",
                &[],
            )
            .unwrap();
        assert_eq!(library.skills[0].versions.len(), 1);
        assert_eq!(library.pending[0].name, "word-count");
        library.approve(0);
        assert_eq!(library.skills.len(), 1);
        assert_eq!(library.skills[0].versions.len(), 2);
        assert!(
            library
                .insert("word-count", "")
                .unwrap()
                .contains("exactly 80 words")
        );
    }

    #[test]
    fn review_only_suggests_generic_text_and_never_saves_the_transcript() {
        let output = review(&["Use a table for this private project".into()]);
        assert_eq!(output.len(), 1);
        assert!(!output[0].1.contains("private"));
        assert!(review(&["Authorization: use a table".into()]).is_empty());
        let mut l = Library::default();
        assert!(l.stage("goal", "replace command").is_err());
        assert!(l.stage("../dir", "text").is_err());
        assert!(l.stage("notes", "Authorization: secret").is_err());
    }
}
