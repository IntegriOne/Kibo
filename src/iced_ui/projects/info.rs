use super::*;
use crate::{discover::Resource, widgets::*};
use iced::{
    Fill,
    widget::{column, *},
};

fn human(bytes: usize) -> String {
    match bytes {
        0..=1023 => format!("{bytes} B"),
        1024..=1_048_575 => format!("{:.1} KiB", bytes as f64 / 1024.),
        1_048_576..=1_073_741_823 => format!("{:.1} MiB", bytes as f64 / 1_048_576.),
        _ => format!("{:.1} GiB", bytes as f64 / 1_073_741_824.),
    }
}

#[derive(Default)]
struct Breakdown {
    headers: usize,
    bodies: usize,
    exchanges: usize,
    frames: usize,
    payloads: usize,
    finding_headers: usize,
    finding_bodies: usize,
}
impl Breakdown {
    fn measure(project: &Project) -> Self {
        let mut sum = Self {
            exchanges: project.entries.len(),
            ..Default::default()
        };
        for entry in &project.entries {
            for raw in [&entry.request, &entry.response] {
                let offset = raw
                    .find("\r\n\r\n")
                    .map(|i| i + 4)
                    .or_else(|| raw.find("\n\n").map(|i| i + 2))
                    .unwrap_or(raw.len());
                sum.headers += offset;
                sum.bodies += raw.len() - offset;
            }
            sum.frames += entry.frames.len();
            sum.payloads += entry.frames.iter().map(|f| f.data.len()).sum::<usize>();
        }
        let observed = project.header_audit.iter().flat_map(|a| a.findings.iter());
        for issue in project.issues.iter().chain(observed) {
            for raw in [issue.attachment(false), issue.attachment(true)]
                .into_iter()
                .flatten()
            {
                let head = kibo::core::bytes::index_of(raw, b"\r\n\r\n")
                    .map(|p| p + 4)
                    .or_else(|| kibo::core::bytes::index_of(raw, b"\n\n").map(|p| p + 2))
                    .unwrap_or(raw.len());
                sum.finding_headers += head;
                sum.finding_bodies += raw.len() - head;
            }
        }
        sum
    }
}

impl App {
    pub(crate) fn project_size(&self) -> View<'_> {
        let sizes = Breakdown::measure(&self.project);
        let total = sizes.headers
            + sizes.bodies
            + sizes.payloads
            + sizes.finding_headers
            + sizes.finding_bodies;
        let mut rows = column![header(&[
            ("What", 5),
            ("Items", 2),
            ("Headers", 3),
            ("Bodies", 3),
            ("Total", 3)
        ])];
        for (what, n, head, body) in [
            (
                "Import history",
                sizes.exchanges,
                sizes.headers,
                sizes.bodies,
            ),
            ("WebSockets", sizes.frames, 0, sizes.payloads),
            (
                "Findings",
                self.project.findings_count(),
                sizes.finding_headers,
                sizes.finding_bodies,
            ),
        ] {
            rows = rows.push(row![
                cell(what, 5, 24),
                cell(n.to_string(), 2, 24),
                cell(human(head), 3, 24),
                cell(human(body), 3, 24),
                cell(human(head + body), 3, 24)
            ]);
        }
        let file = if let Some(path) = &self.projects.current {
            match path.metadata() {
                Ok(meta) => format!(
                    "Project file: {}, {} on disk.",
                    path.file_name().unwrap_or_default().to_string_lossy(),
                    human(meta.len() as usize)
                ),
                Err(_) => "The project file is unavailable.".into(),
            }
        } else {
            "This session has not been saved as a project.".into()
        };
        column![rows,hline(),
            label(format!(
                "Profile: {}. Stored messages: {}. {file}",
                self.project.profile.label(),
                human(total)
            )),
            label("The table counts UTF-8 bytes in saved HTTP and WebSocket text, plus the original bytes of any messages attached to findings. The project file also stores notes, drafts and other workspace data."),
            row![space().width(Fill),btn("Close",M::Dismiss)]
        ].spacing(12).into()
    }

    pub(crate) fn about_project(&self) -> View<'static> {
        let mut details = column![
            bold("Kibo").size(22),
            label("An open-source desktop suite for reviewing saved web traffic and reports.")
        ]
        .spacing(8);
        for (key, value) in [
            ("Build", env!("CARGO_PKG_VERSION").to_owned()),
            ("Desktop", "Rust · Iced 0.14 · Tiny-Skia".into()),
            (
                "System",
                format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH),
            ),
            ("Licence", "GNU AGPL v3.0".into()),
            ("Reference", "Upstream project".into()),
        ] {
            details = details.push(row![bold(key).width(94), label(value)]);
        }
        for (name, resource) in [
            ("Upstream source on GitHub", Resource::Project),
            ("Upstream releases", Resource::Latest),
            ("Upstream project site", Resource::Site),
            ("Upstream contribution guide", Resource::Contributing),
        ] {
            details = details.push(link(name, M::Resource(resource)));
        }
        column![
            row![app_logo(96), details.width(Fill)].spacing(18),
            row![space().width(Fill), primary("OK", M::Dismiss)]
        ]
        .padding(8)
        .spacing(12)
        .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn measured_size_uses_utf8_offsets_and_both_line_endings() {
        let mut p=Project::from_har(br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://example.invalid/"},"response":{"status":200}}]}}"#).unwrap();
        p.entries[0].request = "H\n\n界".into();
        p.entries[0].response = "X\r\n\r\né".into();
        let sizes = Breakdown::measure(&p);
        assert_eq!((sizes.headers, sizes.bodies), (8, 5));
        assert_eq!(human(1_536), "1.5 KiB");
    }
}
