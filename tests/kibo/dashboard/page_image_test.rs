//! Source port of dashboard.PageImageTest.
use kibo::dashboard::{
    crawl_graph::{HOLD_MS, held},
    page_image::{Color32, ColorImage, PageImage, fit_size},
};
use std::sync::Arc;

#[test]
fn fit_preserves_proportions_and_caps_enlargement() {
    let size = [2732, 1536];
    assert_eq!(fit_size(size, 1366, 1492, 1.), [1492, 839]);
    assert_eq!(fit_size(size, 1366, 1000, 1.), [1000, 562]);
    assert_eq!(fit_size(size, 1366, 2600, 1.)[0], 1708);
    assert_eq!(fit_size(size, 1366, 4000, 2.)[0], 2732);
    assert_eq!(fit_size([800, 600], 0, 4000, 1.)[0], 800);
}

#[test]
fn average_each_pixel_area_and_reuse_unscaled_source() {
    let row = [Color32::BLACK, Color32::WHITE, Color32::RED, Color32::RED];
    let source = Arc::new(ColorImage {
        size: [4, 2],
        pixels: row.repeat(2),
    });
    let mut scaler = PageImage::default();
    let reduced = scaler.scaled(&source, [2, 1]).unwrap();
    assert_eq!(reduced.size, [2, 1]);
    assert_eq!(reduced.pixels, [Color32::from_gray(127), Color32::RED]);
    assert!(Arc::ptr_eq(
        &source,
        &scaler.scaled(&source, [4, 2]).unwrap()
    ));
}

#[test]
fn only_a_different_page_waits() {
    assert!(held("http://a/1", "http://a/1", 1000, 1100));
    assert!(!held("http://a/1", "http://a/2", 1000, 1100));
    assert!(held("http://a/1", "http://a/2", 1000, 1000 + HOLD_MS));
}
