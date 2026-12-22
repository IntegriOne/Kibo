//! First-use pages shared by the local Intruder and Repeater workspaces.
use super::{E, F, M, Tab, View};
use crate::{discover::Resource, widgets::*};
use canvas::{Frame, Path, Stroke};
use iced::{
    Center, Color, Fill, Point, Rectangle, Renderer, Size, Theme, Vector, mouse,
    widget::{canvas, column, container, row, space, tooltip},
};

pub(super) fn view(tool: Tab) -> View<'static> {
    let repeater = tool == Tab::Repeater;
    let (name, description, action) = if repeater {
        (
            "Repeater",
            "Edit a request in its own tab and compare your changes with the saved original.",
            btn("New draft", M::NewDraft(String::new())),
        )
    } else {
        (
            "Intruder",
            "Set up automated attacks that send one request over and over, each time with chosen values swapped for payloads from your lists.",
            btn("Import traffic", M::File(F::Traffic)),
        )
    };
    let close = |never| M::Tool(E::CloseIntro { never });
    let dismiss = tooltip(
        control(
            container(glyph("\u{e711}", "×", 19.)).center(25),
            close(false),
            CLEAR,
        )
        .padding(0),
        paper(label("Close this page"), HEAD).padding(5),
        tooltip::Position::Left,
    );
    let center = column![
        canvas(Artwork::Symbol(repeater)).width(76).height(58),
        space().height(if repeater { 35 } else { 32 }),
        title(name).size(23),
        label(description)
            .size(14)
            .align_x(Center)
            .width(if repeater { 268 } else { 306 }),
        row![
            action,
            primary("Learn more", M::Resource(Resource::Documentation))
        ]
        .spacing(8)
        .align_y(Center)
    ]
    .align_x(Center)
    .spacing(8);
    let right = column![
        row![space().width(Fill), dismiss].padding([6, 9]),
        container(center).center(Fill),
        container(link("Don't show this again", close(true)))
            .center_x(Fill)
            .center_y(42)
    ]
    .height(Fill)
    .width(Fill);
    row![
        paper(
            canvas(Artwork::Example(repeater)).width(Fill).height(Fill),
            SELECTED
        )
        .width(Fill)
        .height(Fill),
        paper(right, BG).width(Fill).height(Fill)
    ]
    .width(Fill)
    .height(Fill)
    .into()
}

enum Artwork {
    Symbol(bool),
    Example(bool),
}

impl canvas::Program<M> for Artwork {
    type State = ();
    fn draw(
        &self,
        _: &(),
        renderer: &Renderer,
        theme: &Theme,
        bounds: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        match self {
            Self::Symbol(repeater) => symbol(&mut frame, theme, *repeater),
            Self::Example(repeater) => {
                let scale = ((bounds.width - 36.) / 446.)
                    .min((bounds.height - 32.) / 410.)
                    .clamp(0.1, 1.);
                frame.translate(Vector::new(
                    (bounds.width - 446. * scale) / 2.,
                    (bounds.height - 410. * scale) / 2.,
                ));
                frame.scale(scale);
                example(&mut frame, theme, *repeater);
            }
        }
        vec![frame.into_geometry()]
    }
}

fn symbol(frame: &mut Frame, theme: &Theme, repeater: bool) {
    let pale = Color::from_rgb8(143, 176, 211);
    let blue = theme.palette().primary;
    let arrow = |from: f32, to: f32, y: f32, ink: Color, frame: &mut Frame| {
        let scale = if repeater { 2. } else { 1. };
        let neck = to - (to - from).signum() * 10. * scale;
        let path = Path::new(|p| {
            p.move_to(Point::new(from, y - 3. * scale));
            for (x, dy) in [
                (neck, -3.),
                (neck, -7.),
                (to, 0.),
                (neck, 7.),
                (neck, 3.),
                (from, 3.),
            ] {
                p.line_to(Point::new(x, y + dy * scale));
            }
            p.close();
        });
        frame.fill(&path, ink);
    };
    if repeater {
        arrow(6., 70., 14., pale, frame);
        arrow(70., 6., 41., blue, frame);
    } else {
        let center = Point::new(54., 29.);
        frame.stroke(
            &Path::circle(center, 15.),
            Stroke::default().with_width(4.).with_color(pale),
        );
        frame.fill(&Path::circle(center, 5.), blue);
        for y in [14., 44.] {
            arrow(12., 36., y, Color::from_rgb8(95, 141, 190), frame);
        }
        arrow(4., 48., 29., blue, frame);
    }
}

fn example(frame: &mut Frame, theme: &Theme, repeater: bool) {
    let text = theme.palette().text;
    let muted = theme.extended_palette().background.strong.text;
    let blue = theme.palette().primary;
    let card = surface(theme, WHITE);
    let bar = surface(theme, LINE);
    let menu = surface(theme, HEAD);
    let write = |f: &mut Frame, content: &str, x, y, size: f32, color| {
        f.fill_text(canvas::Text {
            content: content.into(),
            position: Point::new(x, y),
            color,
            font: FACE,
            size: size.into(),
            ..Default::default()
        })
    };
    let (first, second, command) = if repeater {
        (
            "To get started, send a request to Repeater",
            "from Proxy or Target.",
            "Send to Repeater",
        )
    } else {
        (
            "To get started, import saved traffic",
            "and open a request in Intruder.",
            "Import traffic",
        )
    };
    write(frame, first, 0., 0., 22., text);
    write(frame, second, 0., 31., 22., text);
    frame.fill_rectangle(Point::new(1., 85.), Size::new(444., 106.), card);
    for i in 0..4 {
        frame.fill_rectangle(
            Point::new(17., 102. + i as f32 * 19.),
            Size::new(428., 9.),
            bar,
        );
    }
    frame.fill_rectangle(Point::new(1., 201.), Size::new(237., 176.), card);
    frame.fill_rectangle(
        Point::new(248., 201.),
        Size::new(197., 176.),
        surface(theme, BG),
    );
    write(frame, "Request", 10., 207., 14.5, muted);
    write(frame, "Response", 258., 207., 14.5, muted);
    frame.fill(
        &Path::new(|p| {
            p.move_to(Point::new(50., 239.));
            for (x, y) in [(64., 245.), (58., 247.), (56., 253.)] {
                p.line_to(Point::new(x, y));
            }
            p.close();
        }),
        text,
    );
    write(
        frame,
        if repeater { "Right-click" } else { "Project" },
        76.,
        238.,
        13.5,
        text,
    );
    frame.fill_rectangle(Point::new(72., 272.), Size::new(139., 138.), menu);
    for y in [284., 361.] {
        for (i, width) in [115., 103., 81.].into_iter().enumerate() {
            frame.fill_rectangle(
                Point::new(84., y + i as f32 * 14.),
                Size::new(width, 8.),
                bar,
            );
        }
    }
    frame.fill_rectangle(Point::new(72., 326.), Size::new(139., 28.), blue);
    write(frame, command, 82., 331., 13.5, WHITE);
    let path = Path::new(|p| {
        p.move_to(Point::new(168., 247.));
        p.bezier_curve_to(
            Point::new(300., 241.),
            Point::new(305., 341.),
            Point::new(222., 341.),
        );
        p.line_to(Point::new(227., 338.));
        p.move_to(Point::new(222., 341.));
        p.line_to(Point::new(227., 344.));
    });
    frame.stroke(
        &path,
        Stroke::default()
            .with_width(1.)
            .with_color(surface(theme, Color::from_rgb8(176, 188, 203))),
    );
}
