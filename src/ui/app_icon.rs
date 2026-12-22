//! Window, dialog and installer artwork from ui.AppIcon.
use image::{
    Rgba, RgbaImage,
    imageops::{self, FilterType},
};
use std::{fs, path::Path};

pub struct IconData {
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

const ICONS: &[(u32, &[u8])] = &[
    (16, include_bytes!("../../assets/kibo_16.png")),
    (24, include_bytes!("../../assets/kibo_24.png")),
    (32, include_bytes!("../../assets/kibo_32.png")),
    (48, include_bytes!("../../assets/kibo_48.png")),
    (64, include_bytes!("../../assets/kibo_64.png")),
    (128, include_bytes!("../../assets/kibo_128.png")),
    (256, include_bytes!("../../assets/kibo_256.png")),
];

fn load(data: &[u8]) -> Option<RgbaImage> {
    image::load_from_memory_with_format(data, image::ImageFormat::Png)
        .ok()
        .map(|img| img.into_rgba8())
}
fn icon_data(image: RgbaImage) -> IconData {
    IconData {
        width: image.width(),
        height: image.height(),
        rgba: image.into_raw(),
    }
}
fn fallback(size: u32, accent: [u8; 3]) -> RgbaImage {
    let s = size as f32;
    RgbaImage::from_fn(size, size, |x, y| {
        let x = x as f32 + 0.5;
        let y = y as f32 + 0.5;
        let dx = x - x.clamp(0.2 * s, 0.8 * s);
        let dy = (y - 0.38 * s).abs().min((y - 0.62 * s).abs());
        let coverage = (s * 0.07 + 0.5 - dx.hypot(dy)).clamp(0., 1.);
        Rgba([
            accent[0],
            accent[1],
            accent[2],
            (coverage * 255.).round() as u8,
        ])
    })
}
pub fn images(accent: [u8; 3]) -> Vec<IconData> {
    let mut result: Vec<_> = ICONS
        .iter()
        .filter_map(|(_, bytes)| load(bytes))
        .map(icon_data)
        .collect();
    if result.is_empty() {
        result.push(icon_data(fallback(64, accent)));
    }
    result
}
pub fn icon(size: u32, accent: [u8; 3]) -> IconData {
    let image = ICONS
        .iter()
        .filter(|(s, _)| *s >= size)
        .find_map(|(_, data)| load(data));
    icon_data(match image {
        Some(image) if image.dimensions() == (size, size) => image,
        Some(image) => imageops::resize(&image, size, size, FilterType::CatmullRom),
        None => fallback(size, accent),
    })
}
pub fn export(directory: &Path, accent: [u8; 3]) -> image::ImageResult<()> {
    fs::create_dir_all(directory)?;
    for &(size, data) in ICONS {
        let image = load(data).unwrap_or_else(|| fallback(size, accent));
        image.save_with_format(
            directory.join(format!("kibo_{size}.png")),
            image::ImageFormat::Png,
        )?;
    }
    Ok(())
}
