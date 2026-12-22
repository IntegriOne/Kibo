//! Opt-in, local-only redraw workload. The normal desktop never polls for frames.
use super::{App, Message, Project, Tab, Task, frames};
use crate::{
    settings::Page,
    traffic::{Event, split::Part},
};
use serde_json::{Value, json};
use std::{fs::File, time::Instant};

const WARMUP: usize = 10;
const SAMPLES: usize = 60;

#[derive(Default)]
pub(super) struct Audit {
    settings_windows: bool,
    closing: Option<iced::window::Id>,
    pub(super) setting: Option<Page>,
    page: usize,
    seen: u64,
    warmup: usize,
    previous: Option<Instant>,
    intervals: Vec<f64>,
    present: Vec<f64>,
    results: Vec<Value>,
    ticks: usize,
    preview_frames: usize,
    activity_frames: usize,
}

fn pages() -> impl Iterator<Item = (Tab, usize)> {
    Tab::ALL
        .into_iter()
        .flat_map(|tab| (0..tab.pages().len().max(1)).map(move |i| (tab, i)))
}

fn fixture() -> Project {
    let entries: Vec<_> = (1..=320)
        .map(|n| {
            json!({
                "request":{"method":"GET","url":format!("https://ui.invalid/row/{n}?id={n}"),
                    "headers":[{"name":"Host","value":"ui.invalid"}]},
                "response":{"status":200,"content":{"mimeType":"text/plain",
                    "text":format!("Sample {n}\n").repeat(if n%10 == 0 {8000} else {40})}}
            })
        })
        .collect();
    Project::from_har(&serde_json::to_vec(&json!({"log":{"entries":entries}})).unwrap()).unwrap()
}

fn percentile(values: &mut [f64], percent: usize) -> f64 {
    values.sort_unstable_by(f64::total_cmp);
    values[(values.len() * percent).div_ceil(100) - 1]
}

impl App {
    pub(super) fn boot_frame_audit() -> (Self, Task<Message>) {
        if std::env::args_os().any(|arg| arg == "--settings-windows") {
            let mut app = Self {
                frame_audit: Some(Audit {
                    settings_windows: true,
                    ..Default::default()
                }),
                ..Default::default()
            };
            app.project.interactions = (0..5000)
                .map(|i| kibo::collaborator::Interaction {
                    protocol: "Sample".into(),
                    full_id: format!("Row {i}"),
                    ..Default::default()
                })
                .collect();
            app.go(Tab::Collaborator, 0);
            let task = app.show_workspace();
            return (app, task);
        }
        let mut app = Self {
            frame_audit: Some(Audit::default()),
            project: fixture(),
            name: "Local frame audit".into(),
            ..Default::default()
        };
        let task = app.show_workspace();
        app.sync_crawl_graph_activity();
        let preview = app.update_inner(Message::Task(super::TaskEvent::StorePageShot {
            task_id: 1,
            site: None,
            url: "https://ui.invalid/row/1".into(),
            title: "Desktop preview check".into(),
            pages: 1,
            png: include_bytes!("../../assets/kibo_16.png").to_vec(),
            live: false,
        }));
        (app, Task::batch([task, preview]))
    }

    pub(super) fn advance_frame_audit(&mut self) -> Task<Message> {
        let Some(a) = self.frame_audit.as_mut() else {
            return Task::none();
        };
        a.ticks += 1;
        // Exercise the native second window, including reuse, rendering and destruction.
        if a.settings_windows {
            if frames::read(self.main_window).is_none() {
                return Task::none();
            }
            if let Some(id) = a.closing {
                if frames::adapter(id).is_some() {
                    return Task::none();
                }
                a.closing = None;
                a.page += 1;
            }
            if let Some(id) = self.settings.id {
                let Some((count, ..)) = frames::read(id) else {
                    return Task::none();
                };
                if count < 2 {
                    return Task::none();
                }
                if a.seen == 0 {
                    a.seen = count;
                    return self.update_inner(Page::Collaborator.open());
                }
                if count <= a.seen {
                    return Task::none();
                }
                a.seen = 0;
                a.closing = Some(id);
                return self.update_inner(Message::Close(id));
            }
            if a.page == 20 {
                eprintln!(
                    "Settings audit complete, {} cycles on {:?}",
                    a.page,
                    frames::adapter(self.main_window)
                );
                return iced::exit();
            }
            eprintln!("Opening settings {}", a.page + 1);
            return self.update_inner(Page::Proxy.open());
        }
        // Change visible pixels on every iteration, also on the software backend.
        self.status = format!(
            "Frame audit   {} / {}   ·   {}",
            a.page + 1,
            pages().count() + Page::ALL.len(),
            a.ticks
        );
        let Some((count, now, present, target)) = frames::read(self.main_window) else {
            return Task::none();
        };
        if a.seen == count {
            return Task::none();
        }
        a.seen = count;
        let resize = a.setting.is_none()
            && matches!(
                (self.tab, self.pages[self.tab as usize]),
                (Tab::Target, 0) | (Tab::Proxy, 1) | (Tab::Logger, 0)
            );
        let width = 226. + (a.ticks % 60).abs_diff(30) as f32 * 1.8;
        let redraw = |app: &mut App| {
            if resize {
                app.update_inner(Message::Traffic(Event::Resize(
                    Part::Inspector,
                    Some(width),
                )))
            } else {
                Task::none()
            }
        };
        let previous = a.previous.replace(now);
        if a.warmup < WARMUP {
            a.warmup += 1;
            if resize && a.warmup == 1 {
                return self.update_inner(Message::Traffic(Event::Select(0)));
            }
            return redraw(self);
        }
        let Some(previous) = previous else {
            return Task::none();
        };
        a.intervals.push((now - previous).as_secs_f64() * 1000.);
        a.present.push(present.as_secs_f64() * 1000.);
        if a.setting.is_none() && self.tab == Tab::Dashboard && self.pages[self.tab as usize] == 6 {
            use kibo::dashboard::crawl_graph::Face;
            match self.crawl_graph.face() {
                Face::Browser if self.page_image_handle.is_some() => a.preview_frames += 1,
                Face::Activity if self.crawl_graph.has_activity() => a.activity_frames += 1,
                _ => {}
            }
            if a.intervals.len() == SAMPLES / 2 {
                return self.update_inner(Message::Task(super::TaskEvent::ChooseGraphFace(
                    Face::Activity,
                )));
            }
        }
        if a.intervals.len() < SAMPLES {
            return redraw(self);
        }
        let tab = self.tab;
        let page = self.pages[tab as usize];
        let fps = 1000. * SAMPLES as f64 / a.intervals.iter().sum::<f64>();
        let mut sorted = a.intervals.clone();
        let p95 = percentile(&mut sorted, 95);
        let (name, label) = match a.setting {
            Some(p) => ("Settings", p.path()),
            None => (
                tab.label(),
                tab.pages().get(page).copied().unwrap_or("Main").to_owned(),
            ),
        };
        a.results.push(json!({
            "tab":name, "page":label, "resize_inspector":resize,
            "target":target, "fps":fps, "p95_ms":p95, "worst_ms":sorted.last(),
            "over_33ms":a.intervals.iter().filter(|&&d| d > 1000./30.).count(),
            "present_call_p95_ms":percentile(&mut a.present,95),
            "intervals_ms":a.intervals,
        }));
        a.page += 1;
        a.warmup = 0;
        a.intervals.clear();
        a.present.clear();
        if let Some((tab, page)) = pages().nth(a.page) {
            return self.update_inner(Message::Go(tab, page));
        }
        if let Some(&page) = Page::ALL.get(a.page - pages().count()) {
            a.setting = Some(page);
            self.settings.width = self.width;
            self.settings.height = self.height;
            self.settings.select(page);
            return Task::none();
        }
        let (backend, adapter) = frames::adapter(self.main_window).unwrap_or_default();
        let report = json!({"backend":backend,"adapter":adapter,
            "width":self.width,"height":self.height,"fixture_rows":self.project.entries.len(),
            "crawl_browser_frames":a.preview_frames, "crawl_activity_frames":a.activity_frames,
            "warmup_frames":WARMUP,"intervals_per_page":SAMPLES,"pages":a.results});
        let pid = std::process::id();
        let path = format!("frame-audit-{pid}.json");
        let write = || -> std::io::Result<()> {
            let file = File::create_new(&path).or_else(|err| {
                if err.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(err);
                }
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis();
                File::create_new(format!("frame-audit-{pid}-{stamp}.json"))
            })?;
            use std::io::Write;
            let mut file = std::io::BufWriter::new(file);
            serde_json::to_writer_pretty(&mut file, &report)?;
            file.flush()
        };
        if let Err(error) = write() {
            eprintln!("Could not save frame audit: {error}");
        }
        iced::exit()
    }
}
