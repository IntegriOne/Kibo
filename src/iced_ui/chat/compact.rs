//! Local extractive summaries for text conversations. The on-screen transcript is never truncated.
use super::*;

fn excerpt(text: &str, max: usize) -> &str {
    &text[..text.floor_char_boundary(max.min(text.len()))]
}

impl Session {
    // Always rebuild the active objective from structured state. Summaries can
    // be replaced repeatedly without dropping decisions or reopening completed tasks.
    pub(super) fn objective(&self) -> String {
        use std::fmt::Write;
        let Some(goal) = self.record.plan.active() else {
            return String::new();
        };
        let mut text = format!("Active goal\n{}\n{}\n", goal.title, plan::DIRECTIVE);
        for decision in &goal.decisions {
            let _ = writeln!(text, "Decision: {decision}");
        }
        for (task, done) in &goal.tasks {
            let _ = writeln!(text, "[{}] {task}", if *done { 'x' } else { ' ' });
        }
        text
    }

    pub(super) fn context_bytes(&self) -> usize {
        self.request_bytes(self.input().len())
    }

    fn request_bytes(&self, incoming: usize) -> usize {
        if !self.plain() && !self.agent_turns.is_empty() {
            return self
                .agent_turns
                .iter()
                .map(kibo::agents::tools::ChatTurn::byte_len)
                .fold(0usize, usize::saturating_add)
                .saturating_add(incoming);
        }
        let (base, start) = if self.plain() {
            (
                self.record.summary.len() + self.objective().len(),
                self.record.offset,
            )
        } else {
            (0, 0)
        };
        self.turns
            .iter()
            .skip(start)
            .fold(base, |n, t| n + t.input.len() + t.output.len())
            + incoming
    }

    pub(super) fn compact(&mut self, manual: bool) -> Result<(), &'static str> {
        self.compact_request(manual, self.input().len())
    }

    fn compact_request(&mut self, manual: bool, incoming: usize) -> Result<(), &'static str> {
        if !self.plain() {
            return Err("Choose a text chat to compact the conversation.");
        }
        let limit = self
            .profile
            .context
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=1_048_576).contains(n))
            .ok_or("Invalid context limit.")?;
        let used = self.request_bytes(incoming);
        let old = self.record.offset;
        let count = self.turns.len().saturating_sub(old);
        let automatic = self.record.automatic || self.record.plan.active().is_some();
        if !manual && (!automatic || (used < limit * 4 / 5 && count < 120)) {
            return Ok(());
        }
        if count == 0 && (self.record.summary.is_empty() || used <= limit) {
            return if manual {
                Err("No new messages to compact.")
            } else {
                Ok(())
            };
        }
        let available = limit.checked_sub(incoming + self.objective().len()).ok_or(
            "The active objective and message exceed the provider context. Shorten the message.",
        )?;
        let budget = (available / 3).min(4096);
        if budget < 64 {
            return Err("Leave space for a conversation summary.");
        }
        let mut keep = 0;
        let mut boundary = self.turns.len();
        for t in self.turns[old..]
            .iter()
            .rev()
            .take(count.saturating_sub(1).min(3))
        {
            let size = t.input.len() + t.output.len();
            if keep + size > available / 2 {
                break;
            }
            keep += size;
            boundary -= 1;
        }
        let mut summary = String::from("Earlier conversation excerpts\n");
        let first = &self.turns[self.record.cleared];
        summary.push_str(excerpt(&first.input, budget / 4));
        summary.push('\n');
        let mut recent = Vec::new();
        let mut left = budget.saturating_sub(summary.len());
        for t in self.turns[self.record.cleared..boundary].iter().rev() {
            if left < 16 {
                break;
            }
            let part = format!(
                "Q {}  A {}\n",
                excerpt(&t.input, (left / 3).min(160)),
                excerpt(&t.output, (left / 2).min(240))
            );
            left = left.saturating_sub(part.len());
            recent.push(part);
        }
        for line in recent.into_iter().rev() {
            summary.push_str(&line)
        }
        if summary.len() + keep >= used.saturating_sub(incoming + self.objective().len())
            && count < 120
        {
            return if manual {
                Err("This chat is already short.")
            } else {
                Ok(())
            };
        }
        self.record.summary = summary;
        self.record.offset = boundary;
        Ok(())
    }

    pub(super) fn text_job(
        &mut self,
        project: &kibo::Project,
        input: &str,
    ) -> Result<Job, &'static str> {
        let profile = self.profile.clone();
        self.text_job_with_profile(project, &profile, input)
    }

    pub(super) fn text_job_with_profile(
        &mut self,
        project: &kibo::Project,
        profile: &Profile,
        input: &str,
    ) -> Result<Job, &'static str> {
        self.compact_request(false, input.len())?;
        let offset = self.record.offset.min(self.turns.len());
        let mut turns = Vec::with_capacity(2 * self.turns.len().saturating_sub(offset) + 2);
        let mut context = self.objective();
        context.push_str(&self.record.summary);
        if !context.is_empty() {
            turns.push(Turn {
                role: "user",
                content: &context,
            });
        }
        for t in &self.turns[offset..] {
            turns.push(Turn {
                role: "user",
                content: &t.input,
            });
            turns.push(Turn {
                role: "assistant",
                content: &t.output,
            });
        }
        turns.push(Turn {
            role: "user",
            content: input,
        });
        self.text_request_with_profile(project, profile, &turns)
    }

    pub(super) fn text_request_with_profile(
        &self,
        project: &kibo::Project,
        profile: &Profile,
        turns: &[Turn<'_>],
    ) -> Result<Job, &'static str> {
        if !self.plain() {
            return Err("Use a text chat for this request.");
        }
        if profile.provider.cli().is_some() {
            let login = self
                .login
                .as_ref()
                .ok_or("Allow access to your CLI login in Provider first.")?;
            Ok(Job::Local(login.request(profile, turns)?))
        } else {
            Ok(Job::Api(
                Call::chat(profile, turns)?.with_project_network(project),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn summary_fits_byte_budget_without_losing_utf8_or_reintroducing_cleared_data() {
        let mut s = Session::new(Provider::Custom.profile());
        s.tools_enabled = false;
        s.profile.context = "1024".into();
        s.turns.push(Exchange {
            input: "forgotten".into(),
            time: String::new(),
            output: String::new(),
            ..Default::default()
        });
        s.record.cleared = 1;
        s.record.offset = 1;
        for _ in 0..9 {
            s.turns.push(Exchange {
                input: "Design a document".into(),
                time: String::new(),
                output: "résumé".repeat(21),
                ..Default::default()
        });
        }
        s.compact(false).unwrap();
        assert!(s.context_bytes() <= 1024);
        assert!(!s.record.summary.contains("forgotten"));
        assert!(s.record.summary.contains("Design"));
        assert_eq!(s.turns.len(), 10);
        assert!(s.record.offset < 10);
    }

    #[test]
    fn active_goal_forces_repeated_compaction_and_keeps_the_checklist_in_the_next_request() {
        let mut s = Session::new(Provider::Custom.profile());
        s.tools_enabled = false;
        s.profile.context = "1200".into();
        s.profile.url = "http://127.0.0.1:10001/chat".into();
        s.profile.model = "fixture".into();
        s.record.automatic = false;
        for command in [
            "Write a travel guide",
            "add Plan chapters",
            "add Draft conclusion",
            "done 1",
            "decision Use plain English",
        ] {
            s.record.plan.command(command).unwrap();
        }
        let mut changes = 0;
        for i in 0..15 {
            let before = s.record.offset;
            s.editor = text_editor::Content::with_text(&format!("Write paragraph {i}"));
            s.update(Progress::Reply(Ok(Reply::Text(
                "A long paragraph. ".repeat(24),
            ))));
            if s.record.offset > before {
                changes += 1
            }
        }
        assert!(changes > 1);
        assert!(s.record.plan.active().is_some());
        assert_eq!(s.turns.len(), 15);
        s.editor = text_editor::Content::with_text("Continue");
        let Job::Api(request) = s.job(&kibo::Project::default()).unwrap() else {
            panic!()
        };
        for piece in [
            "Write a travel guide",
            "[x] Plan chapters",
            "[ ] Draft conclusion",
            "Use plain English",
            "Continue",
        ] {
            assert!(request.body().contains(piece), "missing {piece}");
        }
        assert!(s.context_bytes() <= 1200);
        s.record.plan.command("pause").unwrap();
        assert!(s.objective().is_empty());
        assert!(!s.record.automatic);
    }
}
