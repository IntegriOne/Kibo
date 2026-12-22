//! Pixel sizing and resampling of stored page images from dashboard.PageImage.
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Color32([u8; 4]);

impl Color32 {
    pub const TRANSPARENT: Self = Self([0, 0, 0, 0]);
    pub const BLACK: Self = Self([0, 0, 0, 255]);
    pub const WHITE: Self = Self([255, 255, 255, 255]);
    pub const RED: Self = Self([255, 0, 0, 255]);

    #[inline]
    pub const fn from_rgb(r: u8, g: u8, b: u8) -> Self {
        Self([r, g, b, 255])
    }

    #[inline]
    pub const fn from_rgba_unmultiplied(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self([r, g, b, a])
    }

    #[inline]
    pub const fn from_gray(l: u8) -> Self {
        Self([l, l, l, 255])
    }

    #[inline]
    pub const fn to_srgba_unmultiplied(self) -> [u8; 4] {
        self.0
    }

    #[inline]
    pub const fn to_array(self) -> [u8; 4] {
        self.0
    }

    #[inline]
    pub const fn r(self) -> u8 {
        self.0[0]
    }

    #[inline]
    pub const fn g(self) -> u8 {
        self.0[1]
    }

    #[inline]
    pub const fn b(self) -> u8 {
        self.0[2]
    }

    #[inline]
    pub const fn a(self) -> u8 {
        self.0[3]
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ColorImage {
    pub size: [usize; 2],
    pub pixels: Vec<Color32>,
}

impl ColorImage {
    pub fn new(size: [usize; 2], fill: Color32) -> Self {
        let count = size[0].saturating_mul(size[1]);
        Self {
            size,
            pixels: vec![fill; count],
        }
    }

    pub fn from_rgba_unmultiplied(size: [usize; 2], rgba: &[u8]) -> Self {
        assert_eq!(
            size[0].checked_mul(size[1]).and_then(|n| n.checked_mul(4)),
            Some(rgba.len())
        );
        let pixels = rgba
            .chunks_exact(4)
            .map(|px| Color32::from_rgba_unmultiplied(px[0], px[1], px[2], px[3]))
            .collect();
        Self { size, pixels }
    }

    #[inline]
    pub fn width(&self) -> usize {
        self.size[0]
    }

    #[inline]
    pub fn height(&self) -> usize {
        self.size[1]
    }
}

/// Convert a [`ColorImage`] into raw unmultiplied RGBA bytes suitable for Iced image handles.
pub fn color_image_to_rgba8(image: &ColorImage) -> Vec<u8> {
    let mut out = Vec::with_capacity(image.pixels.len().saturating_mul(4));
    for px in &image.pixels {
        out.extend_from_slice(&px.to_srgba_unmultiplied());
    }
    out
}

const MAX_PNG_BYTES: usize = 72 * 1024 * 1024;
const MAX_PNG_SIDE: u32 = 32_768;
const MAX_PNG_PIXELS: u64 = 16 * 1024 * 1024;

/// Import a stored PNG from bytes, without opening files or URLs.
/// Returns `None` for unreadable data or images exceeding the input,
/// dimension or pixel limits (72 MiB, 32,768 per side, 16 Mi pixels).
pub fn decode_png(data: &[u8]) -> Option<ColorImage> {
    use image::ImageDecoder;

    if data.len() > MAX_PNG_BYTES {
        return None;
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_PNG_SIDE);
    limits.max_image_height = Some(MAX_PNG_SIDE);
    limits.max_alloc = Some(8 * MAX_PNG_PIXELS);
    let decoder =
        image::codecs::png::PngDecoder::with_limits(std::io::Cursor::new(data), limits).ok()?;
    let (w, h) = decoder.dimensions();
    if u64::from(w) * u64::from(h) > MAX_PNG_PIXELS {
        return None;
    }
    let rgba = image::DynamicImage::from_decoder(decoder)
        .ok()?
        .into_rgba8();
    Some(ColorImage::from_rgba_unmultiplied(
        [w as usize, h as usize],
        rgba.as_raw(),
    ))
}

/// Export a page as PNG bytes for the caller to store. No destination is opened.
///
/// # Errors
/// Returns an error for invalid pixel data, exceeded PNG limits or encoder failures.
pub fn encode_png(picture: &ColorImage) -> image::ImageResult<Vec<u8>> {
    use image::error::{
        ImageError, LimitError, LimitErrorKind, ParameterError, ParameterErrorKind,
    };
    use image::{ExtendedColorType, ImageEncoder};

    if !valid_pixels(picture) {
        return Err(ImageError::Parameter(ParameterError::from_kind(
            ParameterErrorKind::DimensionMismatch,
        )));
    }
    let [w, h] = picture.size;
    let limit_error = || ImageError::Limits(LimitError::from_kind(LimitErrorKind::DimensionError));
    if w > MAX_PNG_SIDE as usize
        || h > MAX_PNG_SIDE as usize
        || picture.pixels.len() > MAX_PNG_PIXELS as usize
    {
        return Err(limit_error());
    }
    let mut png = Vec::new();
    image::codecs::png::PngEncoder::new(&mut png).write_image(
        &color_image_to_rgba8(picture),
        w as u32,
        h as u32,
        ExtendedColorType::Rgba8,
    )?;
    if png.len() > MAX_PNG_BYTES {
        return Err(ImageError::Limits(LimitError::from_kind(
            LimitErrorKind::InsufficientMemory,
        )));
    }
    Ok(png)
}

pub(super) fn valid_pixels(picture: &ColorImage) -> bool {
    let [w, h] = picture.size;
    w != 0 && h != 0 && w.checked_mul(h) == Some(picture.pixels.len())
}

pub const MAX_ENLARGE: f64 = 1.25;

pub fn fit_size([w, h]: [usize; 2], css_width: usize, room: usize, scale: f64) -> [usize; 2] {
    if w == 0 || h == 0 || room == 0 {
        return [0, 0];
    }
    let cap = if css_width == 0 {
        w
    } else {
        (css_width as f64 * scale.max(1.) * MAX_ENLARGE).round() as usize
    };
    let width = w.min(room).min(cap).max(1);
    let height = (width as f64 * h as f64 / w as f64).round() as usize;
    [width, height.max(1)]
}

fn average(colors: impl Iterator<Item = Color32>) -> Color32 {
    let mut sums = [0u64; 3];
    let mut count = 0u64;
    for color in colors {
        let [r, g, b, _] = color.to_srgba_unmultiplied();
        sums[0] += u64::from(r);
        sums[1] += u64::from(g);
        sums[2] += u64::from(b);
        count += 1;
    }
    if count == 0 {
        return Color32::BLACK;
    }
    let [r, g, b] = sums.map(|c| (c / count) as u8);
    Color32::from_rgb(r, g, b)
}

fn span(i: usize, src: usize, dst: usize) -> std::ops::Range<usize> {
    let at = |k: usize| ((k as u128 * src as u128) / dst as u128) as usize;
    let start = at(i).min(src.saturating_sub(1));
    let end = at(i + 1).max(start + 1).min(src);
    start..end
}

// Four samples of the cubic convolution kernel at a destination pixel center.
fn taps(i: usize, src: usize, dst: usize) -> [(usize, f64); 4] {
    let pos = (i as f64 + 0.5) * src as f64 / dst as f64 - 0.5;
    let base = pos.floor() as isize;
    let t = pos - pos.floor();
    let weights = [
        -0.5 * t * (1. - t) * (1. - t),
        1. - 2.5 * t * t + 1.5 * t * t * t,
        0.5 * t + 2. * t * t - 1.5 * t * t * t,
        -0.5 * t * t * (1. - t),
    ];
    std::array::from_fn(|k| {
        (
            ((base + k as isize - 1).clamp(0, src as isize - 1)) as usize,
            weights[k],
        )
    })
}

fn bicubic(src: &ColorImage, size: [usize; 2], pixels: &mut Vec<Color32>) {
    let [sw, sh] = src.size;
    let [w, h] = size;
    for y in 0..h {
        let vertical = taps(y, sh, h);
        for x in 0..w {
            let horizontal = taps(x, sw, w);
            let mut sums = [0.; 3];
            for (row, wy) in vertical {
                for (col, wx) in horizontal {
                    let rgb = src.pixels[row * sw + col].to_array();
                    for channel in 0..3 {
                        sums[channel] += f64::from(rgb[channel]) * wx * wy;
                    }
                }
            }
            let [r, g, b] = sums.map(|n| n.round().clamp(0., 255.) as u8);
            pixels.push(Color32::from_rgb(r, g, b));
        }
    }
}

#[derive(Default)]
pub struct PageImage {
    // Separate scratch storage for each renderer or background worker.
    intermediate: Vec<Color32>,
    columns: Vec<std::ops::Range<usize>>,
}

impl PageImage {
    pub fn scaled(&mut self, image: &Arc<ColorImage>, size: [usize; 2]) -> Option<Arc<ColorImage>> {
        let [sw, sh] = image.size;
        let [w, h] = size;
        if w == 0 || h == 0 || !valid_pixels(image) {
            return None;
        }
        if image.size == size {
            return Some(Arc::clone(image));
        }
        let mut pixels = Vec::new();
        pixels.try_reserve_exact(w.checked_mul(h)?).ok()?;
        if w > sw || h > sh {
            bicubic(image, size, &mut pixels);
        } else {
            self.columns.clear();
            self.columns.try_reserve(w).ok()?;
            self.columns.extend((0..w).map(|x| span(x, sw, w)));
            self.intermediate.clear();
            self.intermediate.try_reserve(w.checked_mul(sh)?).ok()?;
            for row in image.pixels.chunks_exact(sw) {
                for range in &self.columns {
                    self.intermediate
                        .push(average(row[range.clone()].iter().copied()));
                }
            }
            // Round down after each pass, including the intermediate one.
            for y in 0..h {
                let rows = span(y, sh, h);
                for x in 0..w {
                    pixels.push(average(rows.clone().map(|r| self.intermediate[r * w + x])));
                }
            }
        }
        Some(Arc::new(ColorImage { size, pixels }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_preserves_proportions_and_caps_enlargement() {
        let size = [2732, 1536];
        assert_eq!(fit_size(size, 1366, 1492, 1.), [1492, 839]);
        assert_eq!(fit_size(size, 1366, 1000, 1.), [1000, 562]);
        assert_eq!(fit_size(size, 1366, 2600, 1.)[0], 1708);
        assert_eq!(fit_size(size, 1366, 4000, 2.)[0], 2732);
        assert_eq!(fit_size([800, 600], 0, 4000, 1.)[0], 800);
        assert_eq!(fit_size([0, 600], 800, 1000, 1.), [0, 0]);
    }

    #[test]
    fn png_export_round_trips_pixels_and_rejects_inconsistent_shape() {
        let source = ColorImage::from_rgba_unmultiplied([2, 1], &[255, 0, 0, 255, 0, 0, 0, 128]);
        let png = encode_png(&source).unwrap();
        let parsed = image::load_from_memory_with_format(&png, image::ImageFormat::Png).unwrap();
        assert_eq!(
            parsed.into_rgba8().as_raw(),
            &[255, 0, 0, 255, 0, 0, 0, 128]
        );
        assert_eq!(decode_png(&png).unwrap().pixels, source.pixels);
        assert!(decode_png(b"not a PNG").is_none());

        let invalid = ColorImage {
            size: [2, 1],
            pixels: vec![Color32::RED],
        };
        assert!(encode_png(&invalid).is_err());
    }

    #[test]
    fn png_decode_rejects_oversized_dimensions() {
        use image::ImageEncoder;

        let mut data = Vec::new();
        let width = 32_769;
        image::codecs::png::PngEncoder::new(&mut data)
            .write_image(
                &vec![42; width as usize],
                width,
                1,
                image::ExtendedColorType::L8,
            )
            .unwrap();

        assert!(decode_png(&data).is_none());
    }

    #[test]
    fn average_downscale_bicubic_upscale_and_png_decode_work() {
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

        let enlarged = scaler.scaled(&source, [6, 3]).unwrap();
        assert_eq!(enlarged.size, [6, 3]);
        assert_eq!(color_image_to_rgba8(&enlarged).len(), 6 * 3 * 4);

        let png = include_bytes!("../../assets/kibo_16.png");
        let decoded = decode_png(png).expect("valid embedded PNG");
        assert_eq!(decoded.size, [16, 16]);
    }
}
