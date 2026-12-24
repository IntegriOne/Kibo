//! Target shows the most recent exchange for each method, origin, path and
//! query. Keep the original capture indices so Logger still has every row.
use super::{App, Event as E, M, View};
use crate::message_view::{HttpSource, Layout, Pane};
use crate::{Popup, widgets::*};
use iced::{
    Center, Fill, Size, Task,
    widget::{column, *},
    window,
};
use kibo::Project;
pub(super) use kibo::target::site_map::SiteKey as Node;
use kibo::target::site_map::SiteTree;
use std::collections::HashSet;

const ROW_H: f32 = 25.;
const INDENT_PX: f32 = 15.;
const EXPAND_ALL_CAP: usize = 2_000;

#[derive(Debug, Clone)]
pub enum Action {
    Choose(Option<Node>),
    Fold(Node),
    ExpandAll,
    CollapseAll,
    #[cfg_attr(not(test), allow(dead_code))]
    Flat(bool),
    Issues(bool),
    #[cfg_attr(not(test), allow(dead_code))]
    References(bool),
    ReferenceSource(usize),
}
fn send(action: Action) -> M {
    M::Traffic(E::Site(action))
}

#[derive(Default)]
pub(super) struct Tree {
    pub(super) selected: Vec<Node>,
    pub(super) scroll: f32,
    open: HashSet<Node>,
    flat: bool,
    show_issues: Option<bool>,
    pub(super) references: bool,
    reference_source: Option<usize>,
}
impl Tree {
    pub fn update(&mut self, action: Action) {
        match action {
            Action::Choose(node) => self.selected = node.into_iter().collect(),
            Action::Fold(node) => {
                if !self.open.remove(&node) {
                    self.open.insert(node);
                }
            }
            Action::ExpandAll => {}
            Action::CollapseAll => self.open.clear(),
            Action::Flat(value) => {
                if self.flat != value {
                    self.flat = value;
                    let mut hosts = Vec::new();
                    for node in &self.selected {
                        let host = Node::host(node.origin.clone());
                        if !hosts.contains(&host) {
                            self.open.insert(host.clone());
                            hosts.push(host);
                        }
                    }
                    self.selected = hosts;
                }
            }
            Action::Issues(show) => self.show_issues = Some(show),
            Action::References(show) => self.references = show,
            Action::ReferenceSource(id) => self.reference_source = Some(id),
        }
    }

    pub(super) fn update_with_map(&mut self, action: Action, map: &SiteTree) {
        if matches!(action, Action::ExpandAll) {
            self.expand_all(map);
        } else {
            self.update(action);
        }
    }

    fn expand_all(&mut self, map: &SiteTree) {
        let root = Node::default();
        let mut stack: Vec<Node> = map.children(&root, self.flat).cloned().collect();
        let mut expanded = 0usize;
        while let Some(node) = stack.pop() {
            if expanded >= EXPAND_ALL_CAP {
                break;
            }
            let children: Vec<Node> = map.children(&node, self.flat).cloned().collect();
            if !children.is_empty() {
                self.open.insert(node);
                expanded += 1;
                if !self.flat {
                    stack.extend(children);
                }
            }
        }
    }

    pub(super) fn choose(
        &mut self,
        node: Node,
        modifiers: iced::keyboard::Modifiers,
        map: &SiteTree,
    ) {
        if modifiers.shift()
            && let Some(anchor) = self.selected.last()
        {
            let rows = self.rows(map);
            let position = |key: &Node| rows.iter().position(|row| row.node == key);
            if let (Some(a), Some(b)) = (position(anchor), position(&node)) {
                if !modifiers.command() {
                    self.selected.clear();
                }
                for row in &rows[a.min(b)..=a.max(b)] {
                    if !self.selected.contains(row.node) {
                        self.selected.push(row.node.clone());
                    }
                }
                return;
            }
        }
        if modifiers.command() {
            if let Some(pos) = self.selected.iter().position(|key| key == &node) {
                self.selected.remove(pos);
            } else {
                self.selected.push(node);
            }
        } else {
            self.update(Action::Choose(Some(node)));
        }
    }

    // Iterative walk over all expanded edges. Rendering is virtualized via row_window.
    // Avoids recursion so deeply nested paths (up to MAX_DEPTH = 512) never overflow the stack.
    fn rows<'a>(&self, map: &'a SiteTree) -> Vec<TreeRow<'a>> {
        let mut rows = Vec::new();
        let root = Node::default();
        let root_children: Vec<(&'a Node, usize)> =
            map.children_with_counts(&root, self.flat).collect();
        let root_len = root_children.len();
        let mut stack: Vec<(&'a Node, usize, usize, bool)> = root_children
            .into_iter()
            .enumerate()
            .rev()
            .map(|(idx, (node, count))| (node, 0, count, idx + 1 == root_len))
            .collect();
        while let Some((node, depth, count, is_last)) = stack.pop() {
            let branch = map.children(node, self.flat).next().is_some();
            rows.push(TreeRow {
                node,
                depth,
                branch,
                count,
                is_last,
            });
            if branch && self.open.contains(node) {
                let children: Vec<(&'a Node, usize)> =
                    map.children_with_counts(node, self.flat).collect();
                let child_len = children.len();
                for (idx, (child, child_count)) in children.into_iter().enumerate().rev() {
                    stack.push((child, depth + 1, child_count, idx + 1 == child_len));
                }
            }
        }
        rows
    }

    fn view(&self, map: &SiteTree, scope: &kibo::core::scope::Scope, height: f32) -> View<'static> {
        let header_row = row![
            control(
                row![
                    label("All sites").size(13),
                    space().width(Fill),
                    count_pill(map.len(), false),
                ]
                .align_y(Center)
                .spacing(6),
                send(Action::Choose(None)),
                if self.selected.is_empty() {
                    SELECTED
                } else {
                    CLEAR
                }
            )
            .padding([5, 9])
            .width(Fill),
        ]
        .width(Fill);
        let controls_row = row![
            link("Expand all", send(Action::ExpandAll)),
            label("·").size(11),
            link("Collapse all", send(Action::CollapseAll)),
            space().width(Fill),
        ]
        .spacing(6)
        .align_y(Center);
        let mut tree = column![
            header_row,
            container(controls_row).padding(iced::Padding::new(2.).left(9).right(9)),
            hline(),
        ]
        .width(Fill);
        let rows = self.rows(map);
        let count = rows.len();
        let max_depth = rows.iter().map(|r| r.depth).max().unwrap_or(0);
        let window = super::row_window(count, self.scroll - 52., height, ROW_H);
        let mut trail = Vec::<bool>::new();
        let mut visible_guides = Vec::with_capacity(window.len());
        for (idx, row) in rows.iter().enumerate() {
            if row.depth > 0 {
                trail.truncate(row.depth - 1);
                trail.push(!row.is_last);
            } else {
                trail.clear();
            }
            if idx >= window.start && idx < window.end {
                visible_guides.push(trail.clone());
            }
            if idx >= window.end {
                break;
            }
        }
        if window.start > 0 {
            tree = tree.push(space().height(window.start as f32 * ROW_H));
        }
        let scoped = scope.has_enabled_include();
        for (vis_idx, row) in rows.iter().skip(window.start).take(window.len()).enumerate() {
            let guides = &visible_guides[vis_idx];
            let selected = self.selected.contains(row.node);
            let muted = scoped
                && row
                    .node
                    .scope_url()
                    .is_some_and(|url| !scope.contains(&url));
            let mut line = row![].height(ROW_H).align_y(Center);

            line = line.push(space().width(4));

            // Subtle hierarchy guides with clean elbow connectors for sub-nodes.
            for col in 0..row.depth {
                let is_edge = col + 1 == row.depth;
                if is_edge {
                    line = line.push(
                        canvas(TreeEdge { is_last: row.is_last })
                            .width(INDENT_PX)
                            .height(ROW_H),
                    );
                } else if guides.get(col).copied().unwrap_or(false) {
                    line = line.push(
                        canvas(TreeGuide)
                            .width(INDENT_PX)
                            .height(ROW_H),
                    );
                } else {
                    line = line.push(space().width(INDENT_PX));
                }
            }

            // Minimalist vector fold chevron (right when collapsed, down when expanded).
            let expanded = self.open.contains(row.node);
            if row.branch {
                line = line.push(
                    control(
                        container(
                            canvas(FoldChevron { expanded, selected })
                                .width(10)
                                .height(10),
                        )
                        .center(16),
                        send(Action::Fold(row.node.clone())),
                        CLEAR,
                    )
                    .padding(0),
                );
            } else {
                line = line.push(space().width(16));
            }

            // Burp-style crisp outline vector icon for host (padlock/globe), folder, or endpoint (gear/page).
            let node_icon = classify_node_icon(row.node, row.branch, expanded);
            let mut content = row![
                canvas(SiteNodeIcon {
                    kind: node_icon,
                    selected,
                    muted,
                })
                .width(14)
                .height(14)
            ]
            .spacing(6)
            .align_y(Center)
            .padding(iced::Padding::ZERO.right(8));

            if row.node.is_host() {
                let host = row.text(self.flat);
                let caption = label(host).size(12.5).wrapping(text::Wrapping::None);
                let caption = if selected {
                    caption.style(selected_text_style)
                } else if muted {
                    caption.tone(iced::Color::from_rgb8(130, 134, 142))
                } else {
                    caption
                };
                content = content.push(caption);
            } else if let Some((method, query)) = &row.node.variant {
                let suffix = query.as_ref().map_or_else(String::new, |q| format!("?{q}"));
                let raw_detail = if self.flat {
                    format!("{}{suffix}", row.node.path)
                } else if suffix.is_empty() {
                    "/".to_owned()
                } else {
                    suffix
                };
                let detail = if raw_detail.chars().count() > 36 {
                    let short: String = raw_detail.chars().take(35).collect();
                    format!("{short}…")
                } else {
                    raw_detail
                };
                if method != "GET" || self.flat {
                    content = content.push(method_pill(method, muted && !selected));
                }
                let caption = label(detail).size(12.5).wrapping(text::Wrapping::None);
                let caption = if selected {
                    caption.style(selected_text_style)
                } else if muted {
                    caption.tone(iced::Color::from_rgb8(130, 134, 142))
                } else {
                    caption
                };
                content = content.push(caption);
            } else {
                let caption = label(row.text(self.flat))
                    .size(12.5)
                    .wrapping(text::Wrapping::None);
                let caption = if selected {
                    caption.style(selected_text_style)
                } else if muted {
                    caption.tone(iced::Color::from_rgb8(130, 134, 142))
                } else {
                    caption
                };
                content = content.push(caption);
            }

            let item = container(content).width(Fill).center_y(ROW_H);
            line = line.push(
                mouse_area(
                    control(item, send(Action::Choose(Some(row.node.clone()))), CLEAR)
                        .padding(0)
                        .width(Fill),
                )
                .on_right_press(M::Traffic(E::NodeMenu(row.node.clone()))),
            );
            tree = tree.push(
                container(line)
                    .width(Fill)
                    .style(move |theme: &iced::Theme| container::Style {
                        background: if selected {
                            Some(selected_tree_bg(theme).into())
                        } else {
                            None
                        },
                        border: iced::Border::default().rounded(4),
                        ..Default::default()
                    }),
            );
        }
        if window.end < count {
            tree = tree.push(space().height((count - window.end) as f32 * ROW_H));
        }
        let body = if max_depth > 6 {
            let min_width = 240. + max_depth as f32 * INDENT_PX;
            scrollable(tree.width(min_width))
                .direction(scrollable::Direction::Both {
                    vertical: scrollable::Scrollbar::default(),
                    horizontal: scrollable::Scrollbar::default(),
                })
                .height(Fill)
                .width(Fill)
        } else {
            scrollable(tree).height(Fill).width(Fill)
        };
        let pane = if window.len() < count {
            body.on_scroll(|v| M::Traffic(E::TreeScroll(v.absolute_offset().y)))
        } else {
            body
        };
        pane.into()
    }
}

fn guide_color(theme: &iced::Theme) -> iced::Color {
    if theme.extended_palette().is_dark {
        iced::Color::from_rgba(1.0, 1.0, 1.0, 0.11)
    } else {
        iced::Color::from_rgba(0.18, 0.14, 0.10, 0.12)
    }
}

fn chevron_color(theme: &iced::Theme) -> iced::Color {
    if theme.extended_palette().is_dark {
        iced::Color::from_rgb8(186, 176, 162)
    } else {
        iced::Color::from_rgb8(118, 108, 96)
    }
}

struct TreeGuide;

impl canvas::Program<M> for TreeGuide {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &iced::Renderer,
        theme: &iced::Theme,
        bounds: iced::Rectangle,
        _: iced::mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let x = 6.5;
        let line = canvas::Path::line(iced::Point::new(x, 0.), iced::Point::new(x, bounds.height));
        frame.stroke(
            &line,
            canvas::Stroke::default()
                .with_color(guide_color(theme))
                .with_width(1.),
        );
        vec![frame.into_geometry()]
    }
}

struct TreeEdge {
    is_last: bool,
}

impl canvas::Program<M> for TreeEdge {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &iced::Renderer,
        theme: &iced::Theme,
        bounds: iced::Rectangle,
        _: iced::mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let x = 6.5;
        let mid_y = bounds.height * 0.5;
        let end_y = if self.is_last { mid_y } else { bounds.height };
        let stroke = canvas::Stroke::default()
            .with_color(guide_color(theme))
            .with_width(1.);
        frame.stroke(
            &canvas::Path::line(iced::Point::new(x, 0.), iced::Point::new(x, end_y)),
            stroke,
        );
        frame.stroke(
            &canvas::Path::line(
                iced::Point::new(x, mid_y),
                iced::Point::new(bounds.width - 1., mid_y),
            ),
            stroke,
        );
        vec![frame.into_geometry()]
    }
}

struct FoldChevron {
    expanded: bool,
    selected: bool,
}

impl canvas::Program<M> for FoldChevron {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &iced::Renderer,
        theme: &iced::Theme,
        bounds: iced::Rectangle,
        _: iced::mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let path = canvas::Path::new(|b| {
            if self.expanded {
                b.move_to(iced::Point::new(1.8, 3.4));
                b.line_to(iced::Point::new(5.0, 6.7));
                b.line_to(iced::Point::new(8.2, 3.4));
            } else {
                b.move_to(iced::Point::new(3.4, 1.8));
                b.line_to(iced::Point::new(6.7, 5.0));
                b.line_to(iced::Point::new(3.4, 8.2));
            }
        });
        let color = if self.selected {
            selected_icon_color(theme)
        } else {
            chevron_color(theme)
        };
        frame.stroke(
            &path,
            canvas::Stroke::default()
                .with_color(color)
                .with_width(1.25)
                .with_line_cap(canvas::LineCap::Round)
                .with_line_join(canvas::LineJoin::Round),
        );
        vec![frame.into_geometry()]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NodeIconKind {
    HostHttps,
    HostHttp,
    Folder { expanded: bool },
    EndpointGear,
    EndpointPage,
}

pub(super) fn classify_node_icon(node: &Node, branch: bool, expanded: bool) -> NodeIconKind {
    if node.is_host() {
        if node.origin.starts_with("https://") || node.origin.starts_with("wss://") {
            return NodeIconKind::HostHttps;
        }
        return NodeIconKind::HostHttp;
    }
    if branch {
        return NodeIconKind::Folder { expanded };
    }
    if node.variant.is_some() || node.path == "/" || node.path.ends_with('/') {
        return NodeIconKind::EndpointGear;
    }
    let last = node.path.rsplit('/').next().unwrap_or_default();
    if let Some((_, ext)) = last.rsplit_once('.') {
        let ext = ext.to_ascii_lowercase();
        if matches!(
            ext.as_str(),
            "js" | "mjs" | "cjs" | "ts" | "php" | "asp" | "aspx" | "jsp" | "do" | "action" | "cgi"
        ) {
            return NodeIconKind::EndpointGear;
        }
        return NodeIconKind::EndpointPage;
    }
    NodeIconKind::EndpointGear
}

struct SiteNodeIcon {
    kind: NodeIconKind,
    selected: bool,
    muted: bool,
}

fn node_icon_color(theme: &iced::Theme, selected: bool, muted: bool) -> iced::Color {
    if selected {
        return selected_icon_color(theme);
    }
    if muted {
        return if theme.extended_palette().is_dark {
            iced::Color::from_rgb8(118, 122, 130)
        } else {
            iced::Color::from_rgb8(152, 158, 168)
        };
    }
    if theme.extended_palette().is_dark {
        iced::Color::from_rgb8(186, 192, 202)
    } else {
        iced::Color::from_rgb8(96, 104, 118)
    }
}

impl canvas::Program<M> for SiteNodeIcon {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &iced::Renderer,
        theme: &iced::Theme,
        bounds: iced::Rectangle,
        _: iced::mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let color = node_icon_color(theme, self.selected, self.muted);
        let stroke = canvas::Stroke::default()
            .with_color(color)
            .with_width(1.15)
            .with_line_cap(canvas::LineCap::Round)
            .with_line_join(canvas::LineJoin::Round);

        match self.kind {
            NodeIconKind::HostHttps => {
                let body = canvas::Path::rounded_rectangle(
                    iced::Point::new(2.5, 6.4),
                    iced::Size::new(9.0, 6.2),
                    1.2.into(),
                );
                frame.stroke(&body, stroke);
                let shackle = canvas::Path::new(|b| {
                    b.move_to(iced::Point::new(4.5, 6.4));
                    b.line_to(iced::Point::new(4.5, 4.3));
                    b.quadratic_curve_to(
                        iced::Point::new(4.5, 1.8),
                        iced::Point::new(7.0, 1.8),
                    );
                    b.quadratic_curve_to(
                        iced::Point::new(9.5, 1.8),
                        iced::Point::new(9.5, 4.3),
                    );
                    b.line_to(iced::Point::new(9.5, 6.4));
                });
                frame.stroke(&shackle, stroke);
                frame.fill(
                    &canvas::Path::circle(iced::Point::new(7.0, 9.5), 0.9),
                    color,
                );
            }
            NodeIconKind::HostHttp => {
                let center = iced::Point::new(7.0, 7.0);
                frame.stroke(&canvas::Path::circle(center, 5.1), stroke);
                let meridians = canvas::Path::new(|b| {
                    b.move_to(iced::Point::new(2.0, 7.0));
                    b.line_to(iced::Point::new(12.0, 7.0));
                    b.move_to(iced::Point::new(7.0, 1.9));
                    b.quadratic_curve_to(
                        iced::Point::new(4.2, 7.0),
                        iced::Point::new(7.0, 12.1),
                    );
                    b.move_to(iced::Point::new(7.0, 1.9));
                    b.quadratic_curve_to(
                        iced::Point::new(9.8, 7.0),
                        iced::Point::new(7.0, 12.1),
                    );
                });
                frame.stroke(&meridians, stroke);
            }
            NodeIconKind::Folder { expanded } => {
                let path = canvas::Path::new(|b| {
                    b.move_to(iced::Point::new(1.5, 3.2));
                    b.line_to(iced::Point::new(5.3, 3.2));
                    b.line_to(iced::Point::new(6.6, 4.7));
                    b.line_to(iced::Point::new(12.5, 4.7));
                    b.line_to(iced::Point::new(12.5, 11.6));
                    b.line_to(iced::Point::new(1.5, 11.6));
                    b.close();
                    if expanded {
                        b.move_to(iced::Point::new(2.6, 6.6));
                        b.line_to(iced::Point::new(11.4, 6.6));
                    }
                });
                frame.stroke(&path, stroke);
            }
            NodeIconKind::EndpointGear => {
                let center = iced::Point::new(7.0, 7.0);
                frame.stroke(&canvas::Path::circle(center, 2.2), stroke);
                frame.stroke(&canvas::Path::circle(center, 4.1), stroke);
                let teeth = canvas::Path::new(|b| {
                    for i in 0..8 {
                        let angle = (i as f32) * std::f32::consts::FRAC_PI_4;
                        let (sin, cos) = angle.sin_cos();
                        b.move_to(iced::Point::new(7.0 + cos * 4.1, 7.0 + sin * 4.1));
                        b.line_to(iced::Point::new(7.0 + cos * 5.6, 7.0 + sin * 5.6));
                    }
                });
                frame.stroke(&teeth, stroke);
            }
            NodeIconKind::EndpointPage => {
                let page = canvas::Path::new(|b| {
                    b.move_to(iced::Point::new(3.0, 1.8));
                    b.line_to(iced::Point::new(8.4, 1.8));
                    b.line_to(iced::Point::new(11.0, 4.4));
                    b.line_to(iced::Point::new(11.0, 12.2));
                    b.line_to(iced::Point::new(3.0, 12.2));
                    b.close();
                    b.move_to(iced::Point::new(8.4, 1.8));
                    b.line_to(iced::Point::new(8.4, 4.4));
                    b.line_to(iced::Point::new(11.0, 4.4));
                });
                frame.stroke(&page, stroke);
            }
        }
        vec![frame.into_geometry()]
    }
}

struct FilterFunnel;

impl canvas::Program<M> for FilterFunnel {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &iced::Renderer,
        theme: &iced::Theme,
        bounds: iced::Rectangle,
        _: iced::mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let color = if theme.extended_palette().is_dark {
            iced::Color::from_rgb8(176, 182, 192)
        } else {
            iced::Color::from_rgb8(96, 104, 118)
        };
        let funnel = canvas::Path::new(|b| {
            b.move_to(iced::Point::new(1.5, 2.2));
            b.line_to(iced::Point::new(11.5, 2.2));
            b.line_to(iced::Point::new(7.6, 6.8));
            b.line_to(iced::Point::new(7.6, 11.4));
            b.line_to(iced::Point::new(5.4, 10.2));
            b.line_to(iced::Point::new(5.4, 6.8));
            b.close();
        });
        frame.stroke(
            &funnel,
            canvas::Stroke::default()
                .with_color(color)
                .with_width(1.2)
                .with_line_cap(canvas::LineCap::Round)
                .with_line_join(canvas::LineJoin::Round),
        );
        vec![frame.into_geometry()]
    }
}

fn selected_tree_bg(theme: &iced::Theme) -> iced::Color {
    if theme.extended_palette().is_dark {
        iced::Color::from_rgb8(43, 77, 111)
    } else {
        iced::Color::from_rgb8(216, 232, 248)
    }
}

fn selected_icon_color(theme: &iced::Theme) -> iced::Color {
    if theme.extended_palette().is_dark {
        iced::Color::from_rgb8(240, 244, 250)
    } else {
        iced::Color::from_rgb8(22, 58, 96)
    }
}

fn selected_text_style(theme: &iced::Theme) -> text::Style {
    text::Style {
        color: Some(if theme.extended_palette().is_dark {
            iced::Color::from_rgb8(244, 247, 252)
        } else {
            iced::Color::from_rgb8(18, 42, 68)
        }),
    }
}

fn join_natural(items: &[&str]) -> String {
    match items.len() {
        0 => String::new(),
        1 => items[0].to_owned(),
        2 => format!("{} and {}", items[0], items[1]),
        _ => format!(
            "{} and {}",
            items[..items.len() - 1].join(", "),
            items[items.len() - 1]
        ),
    }
}

fn mime_filter_label(mime: kibo::core::history_filter::Mime) -> &'static str {
    use kibo::core::history_filter::Mime;
    match mime {
        Mime::Any => "all",
        Mime::Html => "HTML",
        Mime::Script => "script",
        Mime::Xml => "XML",
        Mime::Json => "JSON",
        Mime::Css => "CSS",
        Mime::Image => "image",
        Mime::Media => "media",
        Mime::Text => "plain text",
        Mime::Binary => "general binary",
        Mime::Unknown => "unknown",
    }
}

fn status_code_label(status: kibo::core::history_filter::Status) -> Option<&'static str> {
    use kibo::core::history_filter::Status;
    match status {
        Status::Informational => Some("1xx"),
        Status::Success => Some("2xx"),
        Status::Redirect => Some("3xx"),
        Status::ClientError => Some("4xx"),
        Status::ServerError => Some("5xx"),
        Status::Any | Status::NoResponse => None,
    }
}

/// Build a Burp Suite-style descriptive summary of the active Site map filter.
pub(super) fn site_map_filter_summary(
    filters: &kibo::core::history_filter::HistoryFilter,
    scope_only: bool,
) -> String {
    use kibo::core::history_filter::{Mime, Status};
    let mut parts: Vec<String> = Vec::new();
    if scope_only {
        parts.push("showing only in-scope items".into());
    }
    if filters.hide_not_found {
        parts.push("hiding not found items".into());
    }
    if !filters.hidden_mime.is_empty() {
        let labels: Vec<&str> = filters
            .hidden_mime
            .iter()
            .copied()
            .filter(|m| *m != Mime::Any)
            .map(mime_filter_label)
            .collect();
        if !labels.is_empty() {
            parts.push(format!("hiding {} content", join_natural(&labels)));
        }
    }
    if filters.mime != Mime::Any {
        parts.push(format!(
            "showing only {} content",
            mime_filter_label(filters.mime)
        ));
    }
    if filters.hidden_status.contains(&Status::NoResponse) {
        parts.push("hiding items without responses".into());
    }
    let hidden_codes: Vec<&str> = filters
        .hidden_status
        .iter()
        .copied()
        .filter_map(status_code_label)
        .collect();
    if !hidden_codes.is_empty() {
        parts.push(format!("hiding {} responses", join_natural(&hidden_codes)));
    }
    if filters.status != Status::Any {
        if filters.status == Status::NoResponse {
            parts.push("showing only items without responses".into());
        } else if let Some(code) = status_code_label(filters.status) {
            parts.push(format!("showing only {code} responses"));
        }
    }
    if filters.parameterised_only {
        parts.push("showing only parameterized requests".into());
    }
    if filters.notes_only {
        parts.push("showing only items with notes".into());
    }
    if filters.highlighted_only {
        parts.push("showing only highlighted items".into());
    }
    let inc = filters.include_extensions.trim();
    if !inc.is_empty() {
        parts.push(format!("showing only {inc}"));
    }
    let exc = filters.exclude_extensions.trim();
    if !exc.is_empty() {
        parts.push(format!("hiding {exc}"));
    }
    if let Some(search) = &filters.content {
        let (term, _, _, negative) = search.options();
        if !term.is_empty() {
            parts.push(format!(
                "{} \"{term}\"",
                if negative { "excluding" } else { "matching" }
            ));
        }
    }
    if parts.is_empty() {
        return "Showing all items".into();
    }
    parts.push("hiding empty folders".into());
    if let Some(first) = parts.first_mut() {
        let mut chars = first.chars();
        if let Some(ch) = chars.next() {
            *first = format!("{}{}", ch.to_uppercase(), chars.as_str());
        }
    }
    parts.join("; ")
}

fn pill<'a>(text_val: impl Into<String>, fg: iced::Color, bg: iced::Color) -> View<'a> {
    container(label(text_val.into()).size(10).color(fg))
        .padding([1, 5])
        .style(move |_: &iced::Theme| container::Style {
            background: Some(bg.into()),
            border: iced::Border::default().rounded(4),
            ..Default::default()
        })
        .into()
}

fn method_pill<'a>(method: &str, muted: bool) -> View<'a> {
    let upper = method.to_ascii_uppercase();
    let (fg, bg) = if muted {
        (
            iced::Color::from_rgb8(130, 134, 142),
            iced::Color::from_rgba(0.5, 0.5, 0.55, 0.12),
        )
    } else {
        match upper.as_str() {
            "GET" => (
                iced::Color::from_rgb8(32, 108, 184),
                iced::Color::from_rgba(0.13, 0.42, 0.72, 0.14),
            ),
            "POST" => (
                iced::Color::from_rgb8(30, 132, 78),
                iced::Color::from_rgba(0.12, 0.52, 0.31, 0.14),
            ),
            "PUT" | "PATCH" => (
                iced::Color::from_rgb8(184, 110, 22),
                iced::Color::from_rgba(0.72, 0.43, 0.09, 0.14),
            ),
            "DELETE" => (
                iced::Color::from_rgb8(196, 52, 56),
                iced::Color::from_rgba(0.77, 0.20, 0.22, 0.14),
            ),
            _ => (
                iced::Color::from_rgb8(102, 112, 128),
                iced::Color::from_rgba(0.40, 0.44, 0.50, 0.14),
            ),
        }
    };
    pill(upper, fg, bg)
}

fn count_pill<'a>(count: usize, muted: bool) -> View<'a> {
    let fg = if muted {
        iced::Color::from_rgb8(140, 144, 152)
    } else {
        iced::Color::from_rgb8(104, 114, 130)
    };
    let bg = iced::Color::from_rgba(0.45, 0.49, 0.56, 0.13);
    pill(count.to_string(), fg, bg)
}

struct TreeRow<'a> {
    node: &'a Node,
    depth: usize,
    branch: bool,
    #[allow(dead_code)]
    count: usize,
    is_last: bool,
}

impl TreeRow<'_> {
    fn text(&self, flat: bool) -> String {
        let node = self.node;
        if node.is_host() {
            return node
                .origin
                .split_once("://")
                .map_or(&node.origin[..], |(_, host)| host)
                .to_owned();
        }
        if let Some((method, query)) = &node.variant {
            let suffix = query.as_ref().map_or_else(String::new, |q| format!("?{q}"));
            return if flat {
                format!("{method} {}{suffix}", node.path)
            } else if method == "GET" {
                suffix
            } else {
                format!("{method} {suffix}")
            };
        }
        let segment = node
            .path
            .splitn(self.depth + 1, '/')
            .last()
            .unwrap_or_default();
        if segment.is_empty() {
            "/".into()
        } else {
            segment.into()
        }
    }
}

impl App {
    pub(super) fn site_indices(&self, query: &str) -> Vec<usize> {
        let t = &self.traffic;
        self.project
            .filter_site_map(query, t.scope_only, &t.filters)
    }
    pub(super) fn site_contents(&self) -> std::borrow::Cow<'_, [usize]> {
        if let Some(rows) = self.indexed_history() {
            return rows.into();
        }
        // A small project may be queried during update before scheduling the index.
        let mut rows = self.site_indices(&self.search);
        let nodes = &self.traffic.tree.selected;
        if !nodes.is_empty() {
            rows.retain(|&i| {
                nodes
                    .iter()
                    .any(|node| node.matches(&self.project.entries[i]))
            });
        }
        self.traffic.order[self.tab as usize].sort(&mut rows, &self.project.entries);
        rows.into()
    }
    pub(super) fn site_widths(&self) -> (f32, Option<f32>) {
        let w = self.width / self.zoom;
        let issues = self.traffic.tree.show_issues.unwrap_or(w >= 1600.);
        self.traffic.sizes.sites(w, issues)
    }

    fn reference_panel(&self) -> View<'_> {
        let map = match self.traffic.index.references(self) {
            Err(error) => return label(error).into(),
            Ok(None) => return label("Updating passive references…").into(),
            Ok(Some(map)) => map,
        };
        let complete = self.history_complete();
        let groups = map.sources();
        let mut header = row![
            bold("Passive references"),
            label(format!(
                "{} responses · {} references · {} sources",
                map.responses(),
                map.references(),
                groups.len()
            )),
            space().width(Fill)
        ]
        .spacing(10)
        .align_y(Center);
        if map.limited() {
            header = header.push(label("Results limited"));
        }
        if !complete {
            header = header.push(label("Reading saved messages…"));
        }
        if groups.is_empty() {
            let mut panel = column![header].spacing(6);
            if complete {
                panel = panel.push(label(if map.limited() {
                    "No references in processed HTML."
                } else {
                    "No HTML references in matching messages."
                }));
            }
            return panel.into();
        }
        // An archive ID survives new captures and never selects a synthetic row.
        let page = self
            .traffic
            .tree
            .reference_source
            .and_then(|id| groups.binary_search_by_key(&id, |s| s.id).ok())
            .unwrap_or(0);
        let source = &groups[page];
        if page > 0 {
            header = header.push(btn(
                "Previous source",
                send(Action::ReferenceSource(groups[page - 1].id)),
            ));
        }
        if let Some(next) = groups.get(page + 1) {
            header = header.push(btn("Next source", send(Action::ReferenceSource(next.id))));
        }
        let mut rows = column![bold(format!(
            "Message #{} · {}",
            source.id + 1,
            reference_caption(&source.url)
        ))]
        .spacing(4);
        for link in &source.links {
            let status = if map.requested(link) {
                "Requested"
            } else if complete {
                "Seen only"
            } else {
                "Checking…"
            };
            rows = rows.push(row![
                label(status).width(100),
                label(reference_caption(link))
            ]);
        }
        column![header, scrollable(rows).height(128)]
            .spacing(6)
            .into()
    }

    pub(super) fn sites(&self) -> View<'_> {
        let t = &self.traffic;
        let tree = &t.tree;
        let (width, issues) = self.site_widths();
        let map = &t.index.navigation;
        let total = map.len();
        let navigation = tree.view(map, &self.project.scope, self.height / self.zoom);
        let contents = self.site_contents();
        let mut body = row![
            paper(navigation, BG).padding([2, 4]).width(width).height(Fill),
            super::divider(super::Part::Tree, width, false),
            self.history_with_rows(&contents)
        ]
        .height(Fill);
        if let Some(width) = issues {
            body = body
                .push(super::divider(super::Part::Issues, width, true))
                .push(
                    container(self.issue_list())
                        .width(width)
                        .height(Fill)
                        .padding(5),
                );
        }
        let _ = total;
        let summary = site_map_filter_summary(&t.filters, t.scope_only);
        let filter_bar = button(
            row![
                canvas(FilterFunnel).width(13).height(13),
                label(format!("Site map filter: {summary}"))
                    .size(12)
                    .wrapping(text::Wrapping::None),
            ]
            .spacing(8)
            .align_y(Center)
            .width(Fill),
        )
        .on_press(M::Toggle(Popup::Filter))
        .padding([4, 10])
        .width(Fill)
        .style(|theme: &iced::Theme, status| {
            let dark = theme.extended_palette().is_dark;
            let bg = match status {
                button::Status::Hovered => {
                    if dark {
                        iced::Color::from_rgb8(46, 48, 52)
                    } else {
                        iced::Color::from_rgb8(236, 239, 244)
                    }
                }
                _ => {
                    if dark {
                        iced::Color::from_rgb8(38, 40, 44)
                    } else {
                        iced::Color::from_rgb8(244, 246, 249)
                    }
                }
            };
            let border_color = if dark {
                iced::Color::from_rgb8(70, 74, 82)
            } else {
                iced::Color::from_rgb8(204, 210, 220)
            };
            let text_color = if dark {
                iced::Color::from_rgb8(216, 220, 226)
            } else {
                iced::Color::from_rgb8(48, 54, 64)
            };
            button::Style {
                background: Some(bg.into()),
                text_color,
                border: iced::Border {
                    color: border_color,
                    width: 1.0,
                    radius: 4.0.into(),
                },
                ..Default::default()
            }
        });
        let toolbar = row![
            filter_bar,
            checkbox(t.scope_only)
                .label("In scope")
                .text_size(12)
                .on_toggle(|v| M::Traffic(E::Scope(v))),
            checkbox(issues.is_some())
                .label("Issues")
                .text_size(12)
                .on_toggle(|v| send(Action::Issues(v))),
            tooltip(
                control(glyph("\u{e897}", "?", 14.), M::Toggle(Popup::Filter), CLEAR).padding(2),
                paper(label("Filter the tree and contents together"), HEAD).padding(6),
                tooltip::Position::Bottom
            ),
        ]
        .spacing(8)
        .align_y(Center);
        let mut panel = column![paper(toolbar, BG).padding([3, 8]), hline(), body];
        if tree.references {
            panel = panel.push(hline()).push(
                paper(self.reference_panel(), BG)
                    .width(Fill)
                    .padding([6, 9]),
            );
        }
        panel.into()
    }
}

fn reference_caption(url: &str) -> std::borrow::Cow<'_, str> {
    if url.len() > 512 {
        format!("{}…", &url[..url.floor_char_boundary(512)]).into()
    } else {
        url.into()
    }
}

/// A secondary view shares the RAM archive, never the main window's selection.
pub(crate) struct SiteWindow {
    pub(crate) id: window::Id,
    index: super::index::Index,
    tree: Tree,
    search: String,
    selected: Option<usize>,
    scroll: f32,
    size: Size,
    panes: [Pane; 2],
}

impl SiteWindow {
    pub(crate) fn schedule(&mut self, project: &Project) -> Option<Task<M>> {
        let id = self.id;
        self.index
            .schedule_window(project, &self.tree.selected, &self.search)
            .map(|task| task.map(move |msg| M::SiteWindow(id, Box::new(msg))))
    }

    pub(crate) fn invalidate(&mut self) {
        self.index.invalidate();
    }

    fn rows(&self) -> &[usize] {
        if self.index.window_current(&self.tree.selected, &self.search) {
            self.index.contents()
        } else {
            &[]
        }
    }

    fn pane_width(&self) -> f32 {
        ((self.size.width - 260.) / 2.).max(200.)
    }

    fn sync(&mut self, project: &Project) -> Task<M> {
        let width = self.pane_width();
        let id = self.id;
        let selected = self.selected.filter(|i| self.rows().contains(i));
        let mut tasks = Vec::new();
        for (side, pane) in self.panes.iter_mut().enumerate() {
            let response = side == 1;
            if let Some(i) = selected
                && let Some(entry) = project.entries.get(i)
            {
                let raw = if response {
                    &entry.response
                } else {
                    &entry.request
                };
                let (changed, task) = pane.sync_history(
                    i,
                    raw,
                    entry.http_encoding[side],
                    HttpSource::History,
                    width,
                    side,
                );
                tasks.push(task);
                if changed {
                    tasks.push(pane.restore_scroll(response));
                }
            } else {
                pane.sync(None, "", width);
            }
        }
        Task::batch(tasks).map(move |msg| M::SiteWindow(id, Box::new(msg)))
    }

    pub(crate) fn update(&mut self, msg: M, project: &Project, status: &mut String) -> Task<M> {
        let id = self.id;
        match msg {
            M::HistoryBatch(token, result) => {
                let current = self.index.window_current(&self.tree.selected, &self.search);
                match self
                    .index
                    .finish_batch(token, result, project.entries.len(), current)
                {
                    Ok(true) => {
                        if self
                            .selected
                            .is_some_and(|i| !self.rows().contains(&i))
                            && !self.index.remaining(project.entries.len())
                        {
                            self.selected = self.rows().first().copied();
                        }
                    }
                    Ok(false) => return Task::none(),
                    Err(error) => *status = error.into(),
                }
            }
            M::Traffic(E::TableScroll(y)) => {
                self.scroll = y;
                return Task::none();
            }
            M::Traffic(E::TreeScroll(y)) => {
                self.tree.scroll = y;
                return Task::none();
            }
            M::Traffic(E::Site(action)) => {
                self.tree.update_with_map(action, &self.index.navigation);
                if !self.index.window_current(&self.tree.selected, &self.search) {
                    self.scroll = 0.;
                    self.selected = None;
                }
            }
            M::Traffic(E::NodeMenu(node)) => {
                return self.update(send(Action::Choose(Some(node))), project, status);
            }
            M::Traffic(E::Select(i)) if self.rows().contains(&i) => self.selected = Some(i),
            M::Search(term) => {
                self.search = term;
                self.scroll = 0.;
                self.selected = None;
            }
            M::Resized(_, size) => self.size = size,
            M::Pane(response, action) => {
                return self.panes[usize::from(response)]
                    .handle(response, action)
                    .map(move |msg| M::SiteWindow(id, Box::new(msg)));
            }
            M::DocumentReady(side, token, columns, result) => {
                if let Some(pane) = self.panes.get_mut(side)
                    && let Err(error) = pane.prepared(token, columns, result)
                {
                    *status = error.into();
                }
                return Task::none();
            }
            _ => return Task::none(),
        }
        self.sync(project)
    }

    pub(crate) fn view<'a>(&'a self, app: &'a App) -> View<'a> {
        let id = self.id;
        let rows = self.rows();
        let list_height = ((self.size.height - 60.) / 3.).max(120.);
        let window = super::row_window(rows.len(), self.scroll, list_height, ROW_H);
        let mut list = column![].width(Fill);
        if window.start > 0 {
            list = list.push(space().height(window.start as f32 * ROW_H));
        }
        for &i in rows.iter().skip(window.start).take(window.len()) {
            let entry = &app.project.entries[i];
            let caption = format!(
                "{}   {}   {}{}",
                entry.status,
                entry.method,
                entry.origin(),
                &entry.url[url::Position::BeforePath..url::Position::AfterQuery]
            );
            list = list.push(
                control(
                    label(caption).wrapping(text::Wrapping::None),
                    M::Traffic(E::Select(i)),
                    if self.selected == Some(i) {
                        SELECTED
                    } else {
                        CLEAR
                    },
                )
                .height(ROW_H)
                .width(Fill),
            );
        }
        if window.end < rows.len() {
            list = list.push(space().height((rows.len() - window.end) as f32 * ROW_H));
        }
        let pane = |side: usize| {
            self.panes[side].view(side == 1, self.pane_width(), Layout::Columns, false, false)
        };
        let contents = column![
            field("Search Contents", &self.search, M::Search),
            scrollable(list)
                .id("site-window-contents")
                .on_scroll(|v| M::Traffic(E::TableScroll(v.absolute_offset().y)))
                .height(iced::Length::FillPortion(1)),
            row![pane(0), pane(1)]
                .spacing(5)
                .height(iced::Length::FillPortion(2)),
        ]
        .spacing(5)
        .width(Fill);
        let navigation = container(self.tree.view(
            &self.index.navigation,
            &app.project.scope,
            self.size.height,
        ))
        .width(240)
        .height(Fill);
        let body: View = row![navigation, contents]
            .padding(8)
            .spacing(6)
            .height(Fill)
            .into();
        body.map(move |msg| M::SiteWindow(id, Box::new(msg)))
    }
}

impl App {
    pub(crate) fn open_site_window(&mut self) -> Task<M> {
        self.popup = None;
        if let Some(view) = &self.traffic.site_window {
            return window::gain_focus(view.id);
        }
        let size = Size::new(1100., 700.);
        let (id, open) = window::open(window::Settings {
            size,
            min_size: Some(Size::new(900., 500.)),
            position: window::Position::Centered,
            icon: crate::icon(),
            exit_on_close_request: false,
            ..Default::default()
        });
        let mut panes = [Pane::detached(), Pane::detached()];
        for (i, pane) in panes.iter_mut().enumerate() {
            pane.configure(i, &self.settings.store.current, None);
        }
        self.traffic.site_window = Some(SiteWindow {
            id,
            size,
            panes,
            index: Default::default(),
            tree: Tree::default(),
            search: String::new(),
            selected: None,
            scroll: 0.,
        });
        open.map(|_| M::Ignore)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::finish;
    use crate::traffic::tests::sample;
    use kibo::target::site_map::MAX_DEPTH;

    fn assert_site_labels(app: &App, expected: &[&str]) {
        check_site_labels(app, expected, &[]);
    }

    fn check_site_labels(app: &App, expected: &[&str], absent: &[&str]) {
        use iced::advanced::graphics::text::Text;
        let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
        let mut ui = iced_runtime::UserInterface::build(
            app.sites(),
            Size::new(1200., 780.),
            Default::default(),
            &mut renderer,
        );
        ui.draw(
            &mut renderer,
            &app.settings.store.current.theme(),
            &Default::default(),
            iced::mouse::Cursor::Unavailable,
        );
        let iced::Renderer::Secondary(renderer) = &mut renderer else {
            unreachable!()
        };
        let mut missing = expected.to_vec();
        for group in renderer.layers().iter().flat_map(|layer| &layer.text) {
            for primitive in group.as_slice() {
                if let Text::Paragraph { paragraph, .. } = primitive
                    && let Some(p) = paragraph.upgrade()
                {
                    for run in p.buffer().layout_runs() {
                        missing.retain(|label| *label != run.text);
                        assert!(!absent.contains(&run.text), "stale label: {}", run.text);
                    }
                }
            }
        }
        assert!(missing.is_empty(), "missing site labels: {missing:?}");
    }

    #[test]
    fn empty_site_drops_issue_selection_and_attached_evidence() {
        use super::super::issues::{Action as Finding, Detail};
        let mut app = sample();
        let a = Node::host("https://docs.invalid".into());
        let b = Node::host("http://docs.invalid".into());
        app.project.issues.push(kibo::Issue {
            title: "Site A note".into(),
            host: a.origin.clone(),
            path: "/a/b?q=1".into(),
            messages: Some(kibo::issue_report::Attachments {
                request: Some(b"attached request A".to_vec().into()),
                response: Some(b"attached response A".to_vec().into()),
            }),
            ..Default::default()
        });
        finish(&mut app, send(Action::Issues(true)));
        for change in [
            send(Action::Choose(Some(b.clone()))),
            M::Traffic(E::NodeMenu(b)),
        ] {
            finish(&mut app, send(Action::Choose(Some(a.clone()))));
            finish(&mut app, M::Traffic(E::Finding(Finding::Select(0))));
            assert_site_labels(&app, &["Site A note", "https://docs.invalid"]);
            for (tab, text) in [
                (Detail::Request, "attached request A"),
                (Detail::Response, "attached response A"),
            ] {
                finish(&mut app, M::Traffic(E::Finding(Finding::Detail(tab))));
                assert_site_labels(&app, &[text]);
            }
            finish(&mut app, change);
            check_site_labels(
                &app,
                &["No issues to display"],
                &["Site A note", "attached request A", "attached response A"],
            );
            assert_eq!(app.traffic.findings.selected, None);
            finish(&mut app, M::Traffic(E::Finding(Finding::Select(0))));
            assert_eq!(app.traffic.findings.selected, None);
            finish(&mut app, M::Dismiss);
        }
        assert!(!app.dirty);
    }

    #[test]
    fn issue_path_and_log_use_the_report_and_only_correlate_the_selected_origin() {
        use super::super::issues::{Action as Finding, Detail};
        let mut app = sample();
        app.project.issues.push(kibo::Issue {
            title: "Site note".into(),
            host: "docs.invalid".into(),
            path: "/a/b?q=1".into(),
            time: "2026-10-01T12:00:00Z".into(),
            source: "Local report".into(),
            messages: Some(kibo::issue_report::Attachments {
                request: Some(b"GET /original HTTP/1.1\r\n\r\n".to_vec().into()),
                response: None,
            }),
            ..Default::default()
        });
        finish(&mut app, send(Action::Issues(true)));
        let node = Node::resource(&app.project.entries[0]);
        finish(&mut app, send(Action::Choose(Some(node))));
        finish(&mut app, M::Traffic(E::Finding(Finding::Select(0))));
        let show = |detail| M::Traffic(E::Finding(Finding::Detail(detail)));
        finish(&mut app, show(Detail::Response));
        check_site_labels(
            &app,
            &[
                "Open #5 in Logger",
                "Workspace traffic · not attached to this issue",
            ],
            &["Open #6 in Logger"],
        );
        finish(&mut app, show(Detail::Path));
        assert_site_labels(&app, &["GET /original HTTP/1.1", "Reported location"]);
        finish(&mut app, show(Detail::Log));
        let recorded = super::super::table::display_time("2026-10-01T12:00:00Z");
        assert_site_labels(
            &app,
            &["Local report", "Issue recorded", &recorded, "/a/b?q=1"],
        );
    }

    #[test]
    fn stale_issue_history_stays_hidden_during_a_pending_site_change() {
        use super::super::issues::{Action as Finding, Detail};
        let mut app = sample();
        app.project.issues.push(kibo::Issue {
            title: "Both origins".into(),
            host: "docs.invalid".into(),
            path: "/a/b?q=1".into(),
            ..Default::default()
        });
        finish(&mut app, send(Action::Issues(true)));
        finish(&mut app, M::Traffic(E::Finding(Finding::Select(0))));
        finish(
            &mut app,
            M::Traffic(E::Finding(Finding::Detail(Detail::Response))),
        );
        assert_site_labels(&app, &["Open #6 in Logger"]);
        let node = Node::resource(&app.project.entries[0]);
        let pending = app.update(send(Action::References(true)));
        let _ = app.update(send(Action::References(false)));
        let _ = app.update(send(Action::Choose(Some(node))));
        check_site_labels(&app, &["Waiting for site history…"], &["Open #6 in Logger"]);
        use iced::futures::StreamExt;
        let runtime = iced::executor::Default::new().unwrap();
        let mut stream = iced_runtime::task::into_stream(pending).unwrap();
        while let Some(action) = runtime.block_on(stream.next()) {
            if let iced_runtime::Action::Output(message) = action {
                finish(&mut app, message);
            }
        }
        check_site_labels(&app, &["Open #5 in Logger"], &["Open #6 in Logger"]);
    }

    #[test]
    fn passive_references_use_real_workers_and_never_create_http_rows() {
        let mut app = sample();
        app.project.entries.truncate(1);
        app.project.entries[0].response = concat!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
            "<img src='/logo'><a href='/logo#again'>"
        )
        .into();
        assert_eq!(finish(&mut app, send(Action::References(true))), [0]);
        let map = app.traffic.index.references(&app).unwrap().unwrap();
        assert_eq!(map.responses(), 1);
        assert_eq!(map.references(), 1);
        assert_eq!(map.sources()[0].url, "https://docs.invalid/a/b?q=1");
        assert_eq!(map.sources()[0].links, ["https://docs.invalid/logo"]);
        assert!(!map.requested("https://docs.invalid/logo"));
        assert_eq!(app.project.entries.len(), 1);
        assert_eq!(app.filtered(), [0]);
        assert_eq!(app.traffic.index.navigation.len(), 1);
        assert!(!app.dirty);
        assert_site_labels(
            &app,
            &[
                "Passive references",
                "Message #1 · https://docs.invalid/a/b?q=1",
                "Seen only",
                "https://docs.invalid/logo",
            ],
        );

        let mut actual = app.project.entries[0].clone();
        actual.url = url::Url::parse("https://docs.invalid/logo").unwrap();
        actual.request = "GET /logo HTTP/1.1\r\nHost: docs.invalid\r\n\r\n".into();
        actual.response.clear();
        actual.status = 0;
        app.project.entries.push(actual);
        assert_eq!(finish(&mut app, M::Ignore), [1]);
        let map = app.traffic.index.references(&app).unwrap().unwrap();
        assert!(map.requested("https://docs.invalid/logo"));
        assert_eq!(map.responses(), 1);
        assert_eq!(map.references(), 1);
        assert_site_labels(&app, &["Requested", "https://docs.invalid/logo"]);
        assert_eq!(app.message_selection(), Some(0));
        assert_eq!(app.project.entries.len(), 2);
        finish(&mut app, send(Action::References(false)));
        assert!(app.traffic.index.references(&app).unwrap().is_none());
        assert_eq!(app.filtered(), [1, 0]);
    }

    #[test]
    fn passive_sources_survive_repeated_urls_and_filter_changes() {
        let mut app = sample();
        app.project.entries.truncate(1);
        let response = "HTTP/1.1 200 OK\nContent-Type: text/html\n\n";
        app.project.entries[0].response = format!("{response}<img src='/first'>");
        let mut second = app.project.entries[0].clone();
        second.response = format!("{response}<img src='/second'>");
        app.project.entries.push(second);
        finish(&mut app, send(Action::References(true)));
        assert_eq!(app.filtered(), [1]);
        assert_site_labels(&app, &["Next source", "https://docs.invalid/first"]);
        assert!(finish(&mut app, send(Action::ReferenceSource(1))).is_empty());
        assert_site_labels(&app, &["Previous source", "https://docs.invalid/second"]);
        finish(&mut app, M::Search("not-present".into()));
        assert_site_labels(&app, &["No HTML references in matching messages."]);
        finish(&mut app, M::Search(String::new()));
        assert_site_labels(&app, &["https://docs.invalid/second"]);
    }

    #[test]
    fn passive_scope_filters_destinations_but_not_request_evidence_in_later_batches() {
        let mut app = sample();
        app.project.entries[0].response = concat!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
            "<img src='/logo'><img src='//cdn.invalid/logo'>"
        )
        .into();
        app.project
            .scope
            .add("https://docs.invalid", false, false)
            .unwrap();
        app.project
            .entries
            .resize(260, app.project.entries[1].clone());
        finish(&mut app, M::Traffic(E::Scope(true)));
        finish(&mut app, M::Search("q=1".into()));
        assert_eq!(
            finish(&mut app, send(Action::References(true))),
            [0, 128, 256]
        );
        let map = app.traffic.index.references(&app).unwrap().unwrap();
        assert_eq!(map.sources()[0].links, ["https://docs.invalid/logo"]);
        let mut actual = app.project.entries[1].clone();
        actual.url.set_path("/logo");
        actual.request = "GET /logo HTTP/1.1\r\nHost: docs.invalid\r\n\r\n".into();
        app.project.entries.push(actual);
        assert_eq!(finish(&mut app, M::Ignore), [260]);
        assert!(!app.filtered().contains(&260));
        assert_site_labels(&app, &["Requested", "https://docs.invalid/logo"]);
        finish(&mut app, M::Traffic(E::Scope(false)));
        assert_site_labels(&app, &["Seen only", "https://cdn.invalid/logo"]);
    }

    #[test]
    fn passive_oversize_body_is_not_reported_as_a_clean_empty_result() {
        let mut app = sample();
        app.project.entries.truncate(1);
        let padding = " ".repeat(kibo::target::link_finder::MAX_CHARS);
        app.project.entries[0].response =
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<img src='/logo'>{padding}");
        finish(&mut app, send(Action::References(true)));
        assert_site_labels(
            &app,
            &["Results limited", "No references in processed HTML."],
        );
        assert_eq!(app.project.entries.len(), 1);
    }

    #[test]
    fn passive_references_reject_an_outdated_response_and_allow_retry_after_error() {
        use iced::futures::StreamExt;
        let mut app = sample();
        app.project.entries.truncate(1);
        let response = "HTTP/1.1 200 OK\nContent-Type: text/html\n\n";
        app.project.entries[0].response = format!("{response}<img src='/old'>");
        let task = app.update(send(Action::References(true)));
        let runtime = iced::executor::Default::new().unwrap();
        let result = |task| {
            let mut stream = iced_runtime::task::into_stream(task).unwrap();
            loop {
                if let iced_runtime::Action::Output(msg @ M::HistoryBatch(..)) =
                    runtime.block_on(stream.next()).unwrap()
                {
                    break msg;
                }
            }
        };
        assert_eq!(app.traffic.index.progress(), Some(0));
        app.project.entries[0].response = format!("{response}<img src='/new'>");
        app.traffic.index.update_row(0, &app.project);
        assert_eq!(finish(&mut app, result(task)), [0]);
        let map = app.traffic.index.references(&app).unwrap().unwrap();
        assert_eq!(map.sources()[0].links, ["https://docs.invalid/new"]);

        app.project.entries.push(app.project.entries[0].clone());
        let M::HistoryBatch(id, _) = result(app.update(M::Ignore)) else {
            unreachable!()
        };
        finish(&mut app, M::HistoryBatch(id, Err("fixture worker error")));
        assert_eq!(app.traffic.index.progress(), None);
        assert_site_labels(
            &app,
            &["Could not read passive references. Toggle References to retry."],
        );
        finish(&mut app, send(Action::References(false)));
        assert_eq!(finish(&mut app, send(Action::References(true))), [0]);
        assert_site_labels(&app, &["2 responses · 2 references · 2 sources"]);
    }

    #[test]
    fn manual_site_add_uses_the_same_incremental_path_as_capture() {
        let mut app = sample();
        app.project
            .entries
            .resize(260, app.project.entries[1].clone());
        finish(&mut app, M::Ignore);
        finish(&mut app, M::Traffic(E::Select(2)));
        let mut entry = app.project.entries[1].clone();
        entry.url.set_path("/b/manual");
        let _ = app.record_site_map_item(entry);
        assert!(app.dirty);
        assert_eq!(finish(&mut app, M::Ignore), [260]);
        assert_eq!(app.message_selection(), Some(2));
    }

    #[test]
    fn sibling_append_keeps_open_folder_capture_and_both_panes() {
        let mut app = sample();
        app.project
            .entries
            .resize(260, app.project.entries[1].clone());
        app.project.entries[2].response.push_str("chosen body");
        let host = Node::host("https://docs.invalid".into());
        let a = Node {
            path: "/a".into(),
            ..host.clone()
        };
        assert_eq!(finish(&mut app, send(Action::Fold(host))), [0, 128, 256]);
        finish(&mut app, send(Action::Fold(a.clone())));
        finish(&mut app, send(Action::Choose(Some(a.clone()))));
        finish(&mut app, M::Traffic(E::Select(2)));
        let before = app.filtered();
        let mut other = app.project.entries[1].clone();
        other.url.set_path("/b/new");
        app.project.entries.push(other);
        assert_eq!(finish(&mut app, M::Ignore), [260]);
        assert!(app.traffic.tree.open.contains(&a));
        assert_eq!(app.filtered(), before);
        assert_eq!(app.message_selection(), Some(2));
        for (response, needle) in [(false, "/a/b?q=2"), (true, "chosen body")] {
            finish(
                &mut app,
                M::Pane(response, crate::message_view::Action::Find(needle.into())),
            );
            assert_eq!(app.panes[usize::from(response)].matches.ranges.len(), 1);
        }
        drop(app.sites());
    }

    #[test]
    fn contents_search_uses_visible_capture_and_pins_auto_selection() {
        let mut app = sample();
        let host = Node::host("https://docs.invalid".into());
        finish(&mut app, M::Search("q=2".into()));
        finish(&mut app, send(Action::Choose(Some(host.clone()))));
        assert_eq!(app.filtered(), [2]);
        assert_eq!(app.message_selection(), Some(2));
        finish(
            &mut app,
            send(Action::Choose(Some(Node::host(
                "http://docs.invalid".into(),
            )))),
        );
        assert!(app.filtered().is_empty());
        assert_eq!(app.message_selection(), None);
        finish(&mut app, send(Action::Choose(Some(host))));
        let mut other = app.project.entries[2].clone();
        other.url.set_path("/b/new");
        app.project.entries.push(other);
        finish(&mut app, M::Ignore);
        assert_eq!(app.filtered(), [6, 2]);
        assert_eq!(app.message_selection(), Some(2));
    }

    #[test]
    fn command_click_unions_overlapping_branches_and_right_click_preserves_them() {
        let mut app = sample();
        let host = Node::host("https://docs.invalid".into());
        let a = Node {
            path: "/a".into(),
            ..host.clone()
        };
        finish(&mut app, send(Action::Choose(Some(a))));
        app.dock.modifiers = iced::keyboard::Modifiers::COMMAND;
        finish(&mut app, send(Action::Choose(Some(host.clone()))));
        let http = Node::host("http://docs.invalid".into());
        finish(&mut app, send(Action::Choose(Some(http))));
        assert_eq!(app.filtered(), [5, 4, 3, 2, 1]);
        app.dock.modifiers = Default::default();
        finish(&mut app, M::Traffic(E::Select(3)));
        finish(&mut app, M::Traffic(E::NodeMenu(host)));
        assert_eq!(app.filtered(), [5, 4, 3, 2, 1]);
        assert_eq!(app.message_selection(), Some(3));
    }

    #[tokio::test]
    async fn detached_site_map_tracks_ram_without_moving_main_selection() {
        use iced::futures::StreamExt;
        let mut app = sample();
        let _ = app.update(M::Traffic(E::Select(3)));
        let mut task = app.update(M::OpenSiteWindow);
        while let Some(mut stream) = iced_runtime::task::into_stream(task) {
            task = iced::Task::none();
            while let Some(action) = stream.next().await {
                match action {
                    iced_runtime::Action::Window(iced_runtime::window::Action::Open(
                        id,
                        _,
                        ready,
                    )) => {
                        ready.send(id).unwrap();
                    }
                    iced_runtime::Action::Output(message) => {
                        task = iced::Task::batch([task, app.update(message)]);
                    }
                    _ => {}
                }
            }
        }
        let id = app.project_windows().next().unwrap();
        let _ = app.update(M::SiteWindow(id, Box::new(M::Traffic(E::Select(2)))));
        assert_eq!(app.traffic.site_window.as_ref().unwrap().selected, Some(2));
        assert_eq!(app.message_selection(), Some(3));
        drop(app.window_view(id));
        let _ = app.update(M::Close(id));
        assert!(app.project_windows().next().is_none());
    }

    #[test]
    fn folders_use_path_boundaries_and_flat_rows_keep_method_and_query() {
        let mut app = sample();
        finish(&mut app, M::Ignore);
        let entries = &app.project.entries;
        let map = &app.traffic.index.navigation;
        let mut tree = Tree::default();
        let host = Node::host("https://docs.invalid".into());
        tree.update(Action::Fold(host.clone()));
        let rows = tree.rows(map);
        assert_eq!(rows.len(), 4);
        let a = rows
            .iter()
            .find(|r| r.text(tree.flat) == "a")
            .unwrap()
            .node
            .clone();
        assert!(!a.matches(&entries[1]));
        assert!(a.matches(&entries[2]));
        tree.update(Action::Fold(a.clone()));
        let b = tree
            .rows(map)
            .into_iter()
            .find(|r| r.text(tree.flat) == "b")
            .unwrap()
            .node;
        tree.update(Action::Fold(b.clone()));
        assert_eq!(
            tree.rows(map)
                .iter()
                .filter(|r| r.node.variant.is_some())
                .count(),
            3
        );
        tree.update(Action::Choose(Some(a)));
        tree.update(Action::Flat(true));
        assert_eq!(tree.selected, [host]);
        let flat = tree.rows(map);
        let post = &flat
            .iter()
            .find(|r| r.text(tree.flat) == "POST /a/b?q=1")
            .unwrap()
            .node;
        assert!(post.matches(&entries[3]));
        assert!(!post.matches(&entries[4]));
        assert!(!post.matches(&entries[5]));
    }

    #[test]
    fn deeply_nested_paths_fold_at_depth_limit() {
        let mut app = sample();
        let e = &mut app.project.entries[0];
        e.url.set_path(&"/part".repeat(100_000));
        e.url.set_query(None);
        let entries = &app.project.entries;
        let mut map = SiteTree::default();
        map.update(&Node::resource(&entries[0]), Some(0));
        let mut tree = Tree::default();
        for _ in 0..MAX_DEPTH {
            let rows = tree.rows(&map);
            tree.update(Action::Fold(rows.last().unwrap().node.clone()));
        }
        let rows = tree.rows(&map);
        assert_eq!(MAX_DEPTH, 512);
        assert_eq!(rows.len(), MAX_DEPTH + 1);
        assert_eq!(rows.last().unwrap().node.path, entries[0].url.path());
        assert_eq!(rows.last().unwrap().depth, MAX_DEPTH);
    }

    #[test]
    fn pretty_icon_free_nodes_render_pills_counts_and_expand_collapse_all() {
        let mut app = sample();
        finish(&mut app, M::Ignore);
        check_site_labels(
            &app,
            &["All sites", "Expand all", "Collapse all", "docs.invalid"],
            &[
                "HTTPS",
                "HTTP",
                "URL view",
                "Crawl paths view",
                "References",
                "Next ›",
                "‹ Previous",
            ],
        );
        // Expand all opens hosts and branches cleanly through App::update.
        finish(&mut app, send(Action::ExpandAll));
        assert!(!app.traffic.tree.open.is_empty());
        assert_site_labels(&app, &["GET", "POST"]);
        // Collapse all closes every expanded node.
        finish(&mut app, send(Action::CollapseAll));
        assert!(app.traffic.tree.open.is_empty());
    }

    #[test]
    fn target_contents_scroll_continuously_without_paging_buttons() {
        let mut app = sample();
        app.project.entries[0].url.set_path("/tail-item");
        app.project.entries[0].url.set_query(None);
        app.project
            .entries
            .resize(260, app.project.entries[1].clone());
        finish(&mut app, M::Ignore);
        assert_eq!(app.continuous_history_id(), Some("target-contents-history"));
        assert_eq!(app.history_range(app.project.entries.len(), 0), 0..260);
        check_site_labels(&app, &["Contents"], &["Next ›", "‹ Previous"]);
    }


    #[test]
    fn site_map_filter_summary_matches_burp_detail_wording() {
        use kibo::core::history_filter::{HistoryFilter, Mime, Status};

        assert_eq!(
            site_map_filter_summary(&HistoryFilter::default(), false),
            "Showing all items"
        );

        let burp_like = HistoryFilter {
            hide_not_found: true,
            hidden_mime: vec![Mime::Css, Mime::Image, Mime::Binary],
            hidden_status: vec![Status::ClientError],
            ..Default::default()
        };
        assert_eq!(
            site_map_filter_summary(&burp_like, false),
            "Hiding not found items; hiding CSS, image and general binary content; hiding 4xx responses; hiding empty folders"
        );
    }

    #[test]
    fn site_node_icon_classifies_hosts_folders_and_endpoints() {
        let https_host = Node::host("https://business.facebook.com".into());
        assert_eq!(
            classify_node_icon(&https_host, true, false),
            NodeIconKind::HostHttps
        );

        let http_host = Node::host("http://internal.local".into());
        assert_eq!(
            classify_node_icon(&http_host, true, false),
            NodeIconKind::HostHttp
        );

        let folder = Node {
            origin: "https://business.facebook.com".into(),
            path: "/browser_reporting".into(),
            variant: None,
        };
        assert_eq!(
            classify_node_icon(&folder, true, true),
            NodeIconKind::Folder { expanded: true }
        );

        let gear_endpoint = Node {
            origin: "https://business.facebook.com".into(),
            path: "/".into(),
            variant: Some(("GET".into(), Some("x=1".into()))),
        };
        assert_eq!(
            classify_node_icon(&gear_endpoint, false, false),
            NodeIconKind::EndpointGear
        );

        let page_endpoint = Node {
            origin: "https://business.facebook.com".into(),
            path: "/docs/index.html".into(),
            variant: None,
        };
        assert_eq!(
            classify_node_icon(&page_endpoint, false, false),
            NodeIconKind::EndpointPage
        );
    }
}
