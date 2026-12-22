//! Source port of ui.WindowSnapTest.
use kibo::ui::{
    title_bar::{Monitor, WindowState},
    window_snap::{Bounds, Target, pulled, target},
};

const SCREEN: Bounds = Bounds::new(0, 0, 1920, 1080);
const USABLE: Bounds = Bounds::new(0, 0, 1920, 1040);
#[test]
fn away_from_edges_and_middle_of_bottom_stay_put() {
    assert_eq!(target([900, 500], SCREEN, USABLE), None);
    assert_eq!(target([900, 1079], SCREEN, USABLE), None);
}
#[test]
fn top_maximises_sides_tile() {
    assert_eq!(target([900, 0], SCREEN, USABLE), Some(Target::Maximise));
    assert_eq!(
        target([0, 500], SCREEN, USABLE),
        Some(Target::Tile(Bounds::new(0, 0, 960, 1040)))
    );
    assert_eq!(
        target([1919, 500], SCREEN, USABLE),
        Some(Target::Tile(Bounds::new(960, 0, 960, 1040)))
    );
}
#[test]
fn four_quarters() {
    for (at, x, y) in [
        ([0, 0], 0, 0),
        ([1919, 3], 960, 0),
        ([10, 1079], 0, 520),
        ([1919, 1079], 960, 520),
    ] {
        assert_eq!(
            target(at, SCREEN, USABLE),
            Some(Target::Tile(Bounds::new(x, y, 960, 520)))
        );
    }
}
#[test]
fn second_monitor_has_no_gap_at_odd_width() {
    let screen = Bounds::new(1920, 0, 1367, 768);
    let usable = Bounds::new(1920, 0, 1367, 728);
    assert_eq!(
        target([1920, 300], screen, usable),
        Some(Target::Tile(Bounds::new(1920, 0, 683, 728)))
    );
    assert_eq!(
        target([3286, 300], screen, usable),
        Some(Target::Tile(Bounds::new(2603, 0, 684, 728)))
    );
}
#[test]
fn pulled_window_preserves_the_grab_fraction() {
    assert_eq!(
        pulled(
            [1440, 30],
            [1440, 12],
            USABLE,
            Bounds::new(300, 200, 1000, 700)
        ),
        Bounds::new(690, 18, 1000, 700)
    );
}
#[test]
fn title_bar_drag_snap_pull_and_maximise() {
    let monitors = [Monitor {
        screen: SCREEN,
        usable: USABLE,
    }];
    let start = Bounds::new(200, 100, 800, 500);
    let mut window = WindowState::new(start);
    window.snapping = true;
    window.press([500, 110]);
    window.move_to([0, 540]);
    assert_eq!(window.bounds, Bounds::new(-300, 530, 800, 500));
    window.release([0, 540], &monitors);
    assert_eq!(window.bounds, Bounds::new(0, 0, 960, 1040));
    window.press([480, 10]);
    window.move_to([960, 540]);
    assert_eq!(window.bounds, Bounds::new(560, 530, 800, 500));
    window.release([960, 540], &monitors);
    assert_eq!(window.bounds, Bounds::new(560, 530, 800, 500));
    window.press([660, 540]);
    window.move_to([960, 0]);
    window.release([960, 0], &monitors);
    assert!(window.maximised);
    let mut other = WindowState::new(start);
    other.snapping = false;
    other.press([500, 110]);
    other.move_to([0, 540]);
    other.release([0, 540], &monitors);
    assert_eq!(other.bounds, Bounds::new(-300, 530, 800, 500));
}
