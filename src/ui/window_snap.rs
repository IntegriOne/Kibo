//! Desktop-pixel geometry from ui.WindowSnap.
pub const REACH: i32 = 2;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bounds {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}
impl Bounds {
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Maximise,
    Tile(Bounds),
}
pub fn target([x, y]: [i32; 2], screen: Bounds, usable: Bounds) -> Option<Target> {
    if screen.width <= 0 || screen.height <= 0 || usable.width <= 0 || usable.height <= 0 {
        return None;
    }
    let x = x.saturating_sub(screen.x);
    let y = y.saturating_sub(screen.y);
    let left = x < REACH;
    let right = x >= screen.width - REACH;
    let top = y < REACH;
    let bottom = y >= screen.height - REACH;
    if !(left || right || top || bottom) {
        return None;
    }
    let cx = REACH.max(screen.width / 25);
    let cy = REACH.max(screen.height / 12);
    let west = left || (top || bottom) && x < cx;
    let east = right || (top || bottom) && x >= screen.width - cx;
    let north = top || (left || right) && y < cy;
    let south = bottom || (left || right) && y >= screen.height - cy;
    if !west && !east {
        return top.then_some(Target::Maximise);
    }
    let mut tile = usable;
    let half_w = usable.width / 2;
    if west {
        tile.width = half_w;
    } else {
        tile.x += half_w;
        tile.width -= half_w;
    }
    let half_h = usable.height / 2;
    if north {
        tile.height = half_h;
    } else if south {
        tile.y += half_h;
        tile.height -= half_h;
    }
    Some(Target::Tile(tile))
}
pub fn pulled([x, y]: [i32; 2], pressed: [i32; 2], now: Bounds, before: Bounds) -> Bounds {
    let across = if now.width <= 0 {
        0.5
    } else {
        ((f64::from(pressed[0]) - f64::from(now.x)) / f64::from(now.width)).clamp(0., 1.)
    };
    Bounds {
        x: x.saturating_sub((f64::from(before.width) * across).round() as i32),
        y: y.saturating_sub(pressed[1].saturating_sub(now.y).max(0)),
        ..before
    }
}
