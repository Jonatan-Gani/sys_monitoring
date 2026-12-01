use std::fs;

use anyhow::{Context, Result};
use chrono::{Local, TimeZone, Utc};
use fontdue::{Font, FontSettings};
use tiny_skia::{
    Color, FillRule, GradientStop, LineCap, LineJoin, LinearGradient, Paint, Path, PathBuilder,
    Pixmap, Point, PremultipliedColorU8, Rect, SpreadMode, Stroke, StrokeDash, Transform,
};

use crate::config::ThresholdsConfig;
use crate::models::{MetricKey, SeriesPoint};

// ---------------------------------------------------------------------------
// Palette (GitHub Dark Observability Theme)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Rgba(u8, u8, u8, u8);

impl Rgba {
    const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self(r, g, b, 255)
    }

    const fn with_alpha(self, a: u8) -> Self {
        Self(self.0, self.1, self.2, a)
    }

    fn to_skia(self) -> Color {
        Color::from_rgba8(self.0, self.1, self.2, self.3)
    }
}

const BG_CANVAS: Rgba = Rgba::rgb(0x0d, 0x11, 0x17); // #0d1117
const BG_CARD: Rgba = Rgba::rgb(0x16, 0x1b, 0x22); // #161b22
const BG_PLOT: Rgba = Rgba::rgb(0x0f, 0x14, 0x1b); // #0f141b
const BG_BADGE: Rgba = Rgba::rgb(0x21, 0x26, 0x2d); // #21262d
const BORDER_SUBTLE: Rgba = Rgba::rgb(0x30, 0x36, 0x3d); // #30363d
const GRID_LINE: Rgba = Rgba::rgb(0x21, 0x26, 0x2d); // #21262d
const TEXT_PRIMARY: Rgba = Rgba::rgb(0xe6, 0xed, 0xf3); // #e6edf3
const TEXT_SECONDARY: Rgba = Rgba::rgb(0x8b, 0x94, 0x9e); // #8b949e
const TEXT_MUTED: Rgba = Rgba::rgb(0x6e, 0x76, 0x81); // #6e7681

const COLOR_CPU: Rgba = Rgba::rgb(0x58, 0xa6, 0xff); // #58a6ff electric blue
const COLOR_RAM: Rgba = Rgba::rgb(0xa3, 0x71, 0xf7); // #a371f7 violet
const COLOR_DISK_USAGE: Rgba = Rgba::rgb(0xd2, 0x99, 0x22); // #d29922 amber
const COLOR_LOAD: Rgba = Rgba::rgb(0x79, 0xc0, 0xff); // #79c0ff sky blue
const COLOR_DISK_READ: Rgba = Rgba::rgb(0x3f, 0xb9, 0x50); // #3fb950 emerald
const COLOR_DISK_WRITE: Rgba = Rgba::rgb(0xf0, 0x88, 0x3e); // #f0883e orange
const COLOR_NET_RX: Rgba = Rgba::rgb(0x39, 0xc5, 0xcf); // #39c5cf cyan
const COLOR_NET_TX: Rgba = Rgba::rgb(0xf7, 0x78, 0xba); // #f778ba pink
const COLOR_CORAL: Rgba = Rgba::rgb(0xf8, 0x51, 0x49); // #f85149 coral (PSI/Temp/Threshold)
const COLOR_SWAP: Rgba = Rgba::rgb(0xd2, 0xa8, 0xff); // #d2a8ff lavender
const COLOR_PROCS: Rgba = Rgba::rgb(0x56, 0xd3, 0x64); // #56d364 green
const COLOR_FDS: Rgba = Rgba::rgb(0x79, 0xc0, 0xff); // #79c0ff sky

fn metric_color(metric: MetricKey) -> Rgba {
    match metric {
        MetricKey::Cpu => COLOR_CPU,
        MetricKey::Ram => COLOR_RAM,
        MetricKey::Disk => COLOR_DISK_USAGE,
        MetricKey::Load => COLOR_LOAD,
        MetricKey::PsiCpu | MetricKey::PsiMem | MetricKey::PsiIo => COLOR_CORAL,
        MetricKey::DiskRead => COLOR_DISK_READ,
        MetricKey::DiskWrite => COLOR_DISK_WRITE,
        MetricKey::NetRx => COLOR_NET_RX,
        MetricKey::NetTx => COLOR_NET_TX,
        MetricKey::Temp => COLOR_CORAL,
        MetricKey::Swap => COLOR_SWAP,
        MetricKey::Procs => COLOR_PROCS,
        MetricKey::OpenFds => COLOR_FDS,
    }
}

// ---------------------------------------------------------------------------
// Font Loading (Lazy OnceLock + Pure-Rust 5x7 Bitmap Fallback)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FontStyle {
    Regular,
    Bold,
    Mono,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextAlign {
    Left,
    Center,
    Right,
}

struct FontBank {
    regular: Option<Font>,
    bold: Option<Font>,
    mono: Option<Font>,
}

fn load_first_font(paths: &[&str]) -> Option<Font> {
    let settings = FontSettings {
        scale: 20.0,
        ..FontSettings::default()
    };
    for path in paths {
        if let Ok(bytes) = fs::read(path) {
            if let Ok(font) = Font::from_bytes(bytes, settings) {
                return Some(font);
            }
        }
    }
    None
}

fn load_system_fonts() -> FontBank {
    let regular = load_first_font(&[
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
    ]);
    let bold = load_first_font(&[
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
    ]);
    let mono = load_first_font(&[
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    ]);
    FontBank {
        regular,
        bold,
        mono,
    }
}

struct TextRenderer {
    bank: Option<FontBank>,
}

impl Drop for TextRenderer {
    fn drop(&mut self) {
        self.bank.take();
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        unsafe {
            libc::malloc_trim(0);
        }
    }
}

impl TextRenderer {
    fn system() -> Self {
        Self {
            bank: Some(load_system_fonts()),
        }
    }

    #[cfg(test)]
    fn bitmap_only() -> Self {
        Self { bank: None }
    }

    fn font_for(&self, style: FontStyle) -> Option<&Font> {
        let bank = self.bank.as_ref()?;
        match style {
            FontStyle::Regular => bank.regular.as_ref().or(bank.bold.as_ref()),
            FontStyle::Bold => bank.bold.as_ref().or(bank.regular.as_ref()),
            FontStyle::Mono => bank.mono.as_ref().or(bank.regular.as_ref()),
        }
    }

    fn measure_width(&self, text: &str, size: f32, style: FontStyle) -> f32 {
        if text.is_empty() {
            return 0.0;
        }
        if let Some(font) = self.font_for(style) {
            let mut width = 0.0_f32;
            let mut prev: Option<char> = None;
            for ch in text.chars() {
                if let Some(p) = prev {
                    if let Some(kern) = font.horizontal_kern(p, ch, size) {
                        width += kern;
                    }
                }
                width += font.metrics(ch, size).advance_width;
                prev = Some(ch);
            }
            width
        } else {
            let scale = bitmap_scale(size) as f32;
            let count = text.chars().count();
            if count == 0 {
                0.0
            } else {
                (count as f32 * 6.0 - 1.0) * scale
            }
        }
    }

    fn draw_text(
        &self,
        pixmap: &mut Pixmap,
        text: &str,
        x: f32,
        baseline_y: f32,
        size: f32,
        style: FontStyle,
        color: Rgba,
        align: TextAlign,
    ) {
        if text.is_empty() {
            return;
        }
        let width = self.measure_width(text, size, style);
        let start_x = match align {
            TextAlign::Left => x,
            TextAlign::Center => x - width * 0.5,
            TextAlign::Right => x - width,
        };

        if let Some(font) = self.font_for(style) {
            let mut pen_x = start_x;
            let mut prev: Option<char> = None;
            for ch in text.chars() {
                if let Some(p) = prev {
                    if let Some(kern) = font.horizontal_kern(p, ch, size) {
                        pen_x += kern;
                    }
                }
                let (metrics, bitmap) = font.rasterize(ch, size);
                if metrics.width > 0 && metrics.height > 0 {
                    let gx = pen_x.round() as i32 + metrics.xmin;
                    let gy = baseline_y.round() as i32 - metrics.height as i32 - metrics.ymin;
                    blit_alpha_mask(
                        pixmap,
                        gx,
                        gy,
                        metrics.width,
                        metrics.height,
                        &bitmap,
                        color,
                    );
                }
                pen_x += metrics.advance_width;
                prev = Some(ch);
            }
        } else {
            draw_bitmap_text(
                pixmap,
                text,
                start_x.round() as i32,
                baseline_y.round() as i32,
                size,
                style == FontStyle::Bold,
                color,
            );
        }
    }
}

fn bitmap_scale(size: f32) -> i32 {
    (size / 8.5).round().clamp(1.0, 4.0) as i32
}

fn blend_pixel(pixmap: &mut Pixmap, x: i32, y: i32, color: Rgba, coverage: u8) {
    if coverage == 0 || color.3 == 0 {
        return;
    }
    if x < 0 || y < 0 {
        return;
    }
    let ux = x as u32;
    let uy = y as u32;
    if ux >= pixmap.width() || uy >= pixmap.height() {
        return;
    }

    let eff_alpha = ((color.3 as u32 * coverage as u32) + 127) / 255;
    if eff_alpha == 0 {
        return;
    }

    let idx = (uy * pixmap.width() + ux) as usize;
    let pixels = pixmap.pixels_mut();
    let dst = pixels[idx];

    let sa = eff_alpha as f32 / 255.0;
    let inv_sa = 1.0 - sa;

    let sr = (color.0 as f32 / 255.0) * sa;
    let sg = (color.1 as f32 / 255.0) * sa;
    let sb = (color.2 as f32 / 255.0) * sa;

    let da = dst.alpha() as f32 / 255.0;
    let dr = dst.red() as f32 / 255.0;
    let dg = dst.green() as f32 / 255.0;
    let db = dst.blue() as f32 / 255.0;

    let out_a = (sa + da * inv_sa).clamp(0.0, 1.0);
    let out_r = (sr + dr * inv_sa).clamp(0.0, out_a);
    let out_g = (sg + dg * inv_sa).clamp(0.0, out_a);
    let out_b = (sb + db * inv_sa).clamp(0.0, out_a);

    let oa = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
    let or = ((out_r * 255.0).round().clamp(0.0, 255.0) as u8).min(oa);
    let og = ((out_g * 255.0).round().clamp(0.0, 255.0) as u8).min(oa);
    let ob = ((out_b * 255.0).round().clamp(0.0, 255.0) as u8).min(oa);

    if let Some(pm) = PremultipliedColorU8::from_rgba(or, og, ob, oa) {
        pixels[idx] = pm;
    }
}

fn blit_alpha_mask(
    pixmap: &mut Pixmap,
    x: i32,
    y: i32,
    width: usize,
    height: usize,
    mask: &[u8],
    color: Rgba,
) {
    let pw = pixmap.width() as i32;
    let ph = pixmap.height() as i32;

    for row in 0..height {
        let py = y + row as i32;
        if py < 0 || py >= ph {
            continue;
        }
        let row_offset = row * width;
        for col in 0..width {
            let px = x + col as i32;
            if px < 0 || px >= pw {
                continue;
            }
            let cov = mask[row_offset + col];
            if cov > 0 {
                blend_pixel(pixmap, px, py, color, cov);
            }
        }
    }
}

fn draw_bitmap_text(
    pixmap: &mut Pixmap,
    text: &str,
    x: i32,
    baseline_y: i32,
    size: f32,
    bold: bool,
    color: Rgba,
) {
    let scale = bitmap_scale(size);
    let top_y = baseline_y - 7 * scale;
    let mut cursor_x = x;

    for ch in text.chars() {
        let glyph = bitmap_glyph_5x7(ch);
        for (row_idx, &bits) in glyph.iter().enumerate() {
            for col_idx in 0..5 {
                if (bits >> (4 - col_idx)) & 1 != 0 {
                    let bx = cursor_x + col_idx * scale;
                    let by = top_y + row_idx as i32 * scale;
                    for dy in 0..scale {
                        for dx in 0..scale {
                            blend_pixel(pixmap, bx + dx, by + dy, color, 255);
                            if bold {
                                blend_pixel(pixmap, bx + dx + 1, by + dy, color, 180);
                            }
                        }
                    }
                }
            }
        }
        cursor_x += 6 * scale;
    }
}

/// Pure-Rust 5×7 pixel bitmap font covering printable ASCII and common symbols.
/// Each row uses bits 4..=0 (bit 4 is leftmost pixel).
fn bitmap_glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '"' => [0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00],
        '#' => [0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00],
        '$' => [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04],
        '%' => [0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03],
        '&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        '\'' => [0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '*' => [0x00, 0x04, 0x15, 0x0E, 0x15, 0x04, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        '-' | '–' | '—' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        '/' => [0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x0E, 0x11, 0x01, 0x06, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        ';' => [0x00, 0x0C, 0x0C, 0x00, 0x04, 0x04, 0x08],
        '<' => [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        '>' => [0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08],
        '?' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04],
        '@' => [0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E],
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        '\\' => [0x10, 0x10, 0x08, 0x04, 0x02, 0x01, 0x01],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '^' => [0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '`' => [0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00],
        'a' => [0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F],
        'b' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x1E],
        'c' => [0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E],
        'd' => [0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F],
        'e' => [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E],
        'f' => [0x06, 0x08, 0x1C, 0x08, 0x08, 0x08, 0x08],
        'g' => [0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x0E],
        'h' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x11],
        'i' => [0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E],
        'j' => [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C],
        'k' => [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12],
        'l' => [0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'm' => [0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11],
        'n' => [0x00, 0x00, 0x1E, 0x11, 0x11, 0x11, 0x11],
        'o' => [0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E],
        'p' => [0x00, 0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10],
        'q' => [0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x01],
        'r' => [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10],
        's' => [0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E],
        't' => [0x08, 0x08, 0x1C, 0x08, 0x08, 0x09, 0x06],
        'u' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D],
        'v' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'w' => [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A],
        'x' => [0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11],
        'y' => [0x00, 0x11, 0x11, 0x11, 0x0F, 0x01, 0x0E],
        'z' => [0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F],
        '{' => [0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '}' => [0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08],
        '~' => [0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00],
        '°' => [0x06, 0x09, 0x09, 0x06, 0x00, 0x00, 0x00],
        '•' => [0x00, 0x00, 0x0E, 0x0E, 0x0E, 0x00, 0x00],
        '…' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x15, 0x00],
        '↑' => [0x04, 0x0E, 0x15, 0x04, 0x04, 0x04, 0x04],
        '↓' => [0x04, 0x04, 0x04, 0x04, 0x15, 0x0E, 0x04],
        _ => [0x1F, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1F],
    }
}

// ---------------------------------------------------------------------------
// Geometry & Drawing Primitives
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct PlotRect {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

impl PlotRect {
    fn right(&self) -> f32 {
        self.x + self.w
    }

    fn bottom(&self) -> f32 {
        self.y + self.h
    }
}

fn rounded_rect_path(x: f32, y: f32, w: f32, h: f32, radius: f32) -> Option<Path> {
    if w <= 0.0 || h <= 0.0 {
        return None;
    }
    let r = radius.clamp(0.0, (w * 0.5).min(h * 0.5));
    let k = 0.552_284_8 * r;
    let x1 = x + w;
    let y1 = y + h;

    let mut pb = PathBuilder::new();
    pb.move_to(x + r, y);
    pb.line_to(x1 - r, y);
    if r > 0.0 {
        pb.cubic_to(x1 - r + k, y, x1, y + r - k, x1, y + r);
    }
    pb.line_to(x1, y1 - r);
    if r > 0.0 {
        pb.cubic_to(x1, y1 - r + k, x1 - r + k, y1, x1 - r, y1);
    }
    pb.line_to(x + r, y1);
    if r > 0.0 {
        pb.cubic_to(x + r - k, y1, x, y1 - r + k, x, y1 - r);
    }
    pb.line_to(x, y + r);
    if r > 0.0 {
        pb.cubic_to(x, y + r - k, x + r - k, y, x + r, y);
    }
    pb.close();
    pb.finish()
}

fn circle_path(cx: f32, cy: f32, r: f32) -> Option<Path> {
    if r <= 0.0 {
        return None;
    }
    let k = 0.552_284_8 * r;
    let mut pb = PathBuilder::new();
    pb.move_to(cx, cy - r);
    pb.cubic_to(cx + k, cy - r, cx + r, cy - k, cx + r, cy);
    pb.cubic_to(cx + r, cy + k, cx + k, cy + r, cx, cy + r);
    pb.cubic_to(cx - k, cy + r, cx - r, cy + k, cx - r, cy);
    pb.cubic_to(cx - r, cy - k, cx - k, cy - r, cx, cy - r);
    pb.close();
    pb.finish()
}

fn fill_rounded_rect(
    pixmap: &mut Pixmap,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    radius: f32,
    fill: Rgba,
    border: Option<Rgba>,
) {
    if let Some(path) = rounded_rect_path(x, y, w, h, radius) {
        let mut paint = Paint::default();
        paint.set_color(fill.to_skia());
        paint.anti_alias = true;
        pixmap.fill_path(&path, &paint, FillRule::Winding, Transform::identity(), None);

        if let Some(border_color) = border {
            let mut stroke_paint = Paint::default();
            stroke_paint.set_color(border_color.to_skia());
            stroke_paint.anti_alias = true;
            let stroke = Stroke {
                width: 1.0,
                ..Stroke::default()
            };
            pixmap.stroke_path(
                &path,
                &stroke_paint,
                &stroke,
                Transform::identity(),
                None,
            );
        }
    }
}

fn draw_line(
    pixmap: &mut Pixmap,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    color: Rgba,
    width: f32,
    dash: Option<&[f32]>,
) {
    let mut pb = PathBuilder::new();
    pb.move_to(x0, y0);
    pb.line_to(x1, y1);
    if let Some(path) = pb.finish() {
        let mut paint = Paint::default();
        paint.set_color(color.to_skia());
        paint.anti_alias = true;
        let stroke = Stroke {
            width,
            line_cap: LineCap::Butt,
            line_join: LineJoin::Miter,
            dash: dash.and_then(|d| StrokeDash::new(d.to_vec(), 0.0)),
            ..Stroke::default()
        };
        pixmap.stroke_path(&path, &paint, &stroke, Transform::identity(), None);
    }
}

fn draw_circle(pixmap: &mut Pixmap, cx: f32, cy: f32, r: f32, color: Rgba) {
    if let Some(path) = circle_path(cx, cy, r) {
        let mut paint = Paint::default();
        paint.set_color(color.to_skia());
        paint.anti_alias = true;
        pixmap.fill_path(&path, &paint, FillRule::Winding, Transform::identity(), None);
    }
}

fn draw_pill_badge(
    pixmap: &mut Pixmap,
    text_renderer: &TextRenderer,
    right_x: f32,
    y: f32,
    height: f32,
    label: &str,
    text_color: Rgba,
    bg_color: Rgba,
    border_color: Rgba,
    font_size: f32,
) -> f32 {
    let pad_x = 9.0;
    let tw = text_renderer.measure_width(label, font_size, FontStyle::Regular);
    let w = (tw + pad_x * 2.0).max(28.0);
    let x = right_x - w;
    fill_rounded_rect(pixmap, x, y, w, height, 6.0, bg_color, Some(border_color));
    let baseline = y + height * 0.5 + font_size * 0.34;
    text_renderer.draw_text(
        pixmap,
        label,
        x + w * 0.5,
        baseline,
        font_size,
        FontStyle::Regular,
        text_color,
        TextAlign::Center,
    );
    x
}

// ---------------------------------------------------------------------------
// Series Sanitization, Statistics, Downsampling, & Scaling
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct SeriesStats {
    count: usize,
    now: f64,
    min: f64,
    avg: f64,
    p95: f64,
    max: f64,
}

fn sanitize_series(points: &[SeriesPoint]) -> Vec<SeriesPoint> {
    let mut clean: Vec<SeriesPoint> = points
        .iter()
        .filter(|p| p.value.is_finite())
        .map(|p| {
            let max_value = p
                .max_value
                .filter(|m| m.is_finite())
                .map(|m| m.max(p.value));
            SeriesPoint {
                ts: p.ts,
                value: p.value,
                max_value,
            }
        })
        .collect();
    clean.sort_by_key(|p| p.ts);
    clean
}

fn compute_stats(clean: &[SeriesPoint]) -> Option<SeriesStats> {
    if clean.is_empty() {
        return None;
    }
    let count = clean.len();
    let now = clean[count - 1].value;
    let mut min = f64::INFINITY;
    let mut max = f64::NEG_INFINITY;
    let mut sum = 0.0_f64;
    let mut vals = Vec::with_capacity(count);

    for p in clean {
        if p.value < min {
            min = p.value;
        }
        let hi = p.max_value.unwrap_or(p.value);
        if hi > max {
            max = hi;
        }
        sum += p.value;
        vals.push(p.value);
    }

    vals.sort_by(|a, b| a.total_cmp(b));
    let p95_idx = (((count - 1) as f64) * 0.95).round() as usize;
    let p95 = vals[p95_idx.min(count - 1)];

    Some(SeriesStats {
        count,
        now,
        min,
        avg: sum / count as f64,
        p95,
        max,
    })
}

fn downsample_series(clean: &[SeriesPoint], max_buckets: usize) -> Vec<SeriesPoint> {
    if clean.len() <= max_buckets || max_buckets < 4 {
        return clean.to_vec();
    }
    let first_ts = clean[0].ts;
    let last_ts = clean[clean.len() - 1].ts;
    let span = (last_ts - first_ts).max(1) as f64;

    let mut buckets: Vec<(i128, f64, f64, usize, bool)> =
        vec![(0, 0.0, f64::NEG_INFINITY, 0, false); max_buckets];

    for p in clean {
        let norm = ((p.ts - first_ts) as f64 / span).clamp(0.0, 1.0);
        let idx = ((norm * (max_buckets - 1) as f64).round() as usize).min(max_buckets - 1);
        let b = &mut buckets[idx];
        b.0 += p.ts as i128;
        b.1 += p.value;
        let hi = p.max_value.unwrap_or(p.value);
        if hi > b.2 {
            b.2 = hi;
        }
        if p.max_value.is_some() {
            b.4 = true;
        }
        b.3 += 1;
    }

    let mut out = Vec::with_capacity(max_buckets);
    for (ts_sum, val_sum, max_hi, cnt, had_max) in buckets {
        if cnt == 0 {
            continue;
        }
        let avg = val_sum / cnt as f64;
        let ts = (ts_sum / cnt as i128) as i64;
        let max_value = if had_max || (cnt > 1 && max_hi > avg + 1e-6) {
            Some(max_hi.max(avg))
        } else {
            None
        };
        out.push(SeriesPoint {
            ts,
            value: avg,
            max_value,
        });
    }
    out
}

#[derive(Debug, Clone)]
struct NiceScale {
    min: f64,
    max: f64,
    ticks: Vec<f64>,
}

fn nice_step(range: f64, target_intervals: usize) -> f64 {
    if !range.is_finite() || range <= 0.0 {
        return 1.0;
    }
    let intervals = target_intervals.max(1) as f64;
    let rough = range / intervals;
    let exp = rough.log10().floor();
    let mag = 10_f64.powf(exp);
    let norm = rough / mag;
    let nice = if norm <= 1.0 {
        1.0
    } else if norm <= 2.0 {
        2.0
    } else if norm <= 2.5 {
        2.5
    } else if norm <= 5.0 {
        5.0
    } else {
        10.0
    };
    nice * mag
}

fn compute_y_scale(
    metric: Option<MetricKey>,
    data_min: f64,
    data_max: f64,
    threshold: Option<f64>,
    target_intervals: usize,
) -> NiceScale {
    let thresh = threshold.filter(|t| t.is_finite() && *t >= 0.0);

    // Fixed 0..100% for core percentage utilization metrics (CPU, RAM, Disk)
    if let Some(m) = metric {
        if matches!(m, MetricKey::Cpu | MetricKey::Ram | MetricKey::Disk) {
            let hi = data_max.max(thresh.unwrap_or(0.0));
            if hi <= 100.0 {
                let ticks = if target_intervals <= 4 {
                    vec![0.0, 25.0, 50.0, 75.0, 100.0]
                } else {
                    vec![0.0, 20.0, 40.0, 60.0, 80.0, 100.0]
                };
                return NiceScale {
                    min: 0.0,
                    max: 100.0,
                    ticks,
                };
            }
        }
        // PSI percentage: 0..nice ceiling (capped at 100 unless data > 100)
        if matches!(m, MetricKey::PsiCpu | MetricKey::PsiMem | MetricKey::PsiIo) {
            let hi = data_max.max(thresh.unwrap_or(0.0)).max(10.0);
            if hi >= 55.0 && hi <= 100.0 {
                return NiceScale {
                    min: 0.0,
                    max: 100.0,
                    ticks: vec![0.0, 25.0, 50.0, 75.0, 100.0],
                };
            }
            let padded = (hi * 1.15).min(100.0);
            let step = nice_step(padded, target_intervals);
            let max = ((padded / step).ceil() * step).min(100.0);
            return build_ticks(0.0, max, step);
        }
        // Temperature: pad cleanly around observed range (may not start at 0)
        if m == MetricKey::Temp {
            let mut lo = data_min;
            let mut hi = data_max;
            if let Some(t) = thresh {
                hi = hi.max(t);
            }
            if (hi - lo).abs() < 4.0 {
                lo -= 5.0;
                hi += 5.0;
            } else {
                let pad = (hi - lo) * 0.15;
                lo -= pad;
                hi += pad;
            }
            if data_min >= 0.0 {
                lo = lo.max(0.0);
            }
            let step = nice_step((hi - lo).max(1.0), target_intervals);
            let min = (lo / step).floor() * step;
            let max = (hi / step).ceil() * step;
            return build_ticks(min, max, step);
        }
    }

    // General non-negative metrics (MB/s, Load, Swap MB, Procs, OpenFds)
    let mut hi = data_max.max(0.0);
    if let Some(t) = thresh {
        hi = hi.max(t);
    }
    if hi <= 1e-9 {
        return NiceScale {
            min: 0.0,
            max: 1.0,
            ticks: vec![0.0, 0.25, 0.5, 0.75, 1.0],
        };
    }
    let padded = hi * 1.15;
    let step = nice_step(padded, target_intervals);
    let max = (padded / step).ceil() * step;
    build_ticks(0.0, max.max(step), step)
}

fn build_ticks(min: f64, max: f64, step: f64) -> NiceScale {
    let mut ticks = Vec::new();
    let safe_step = if step > 0.0 && step.is_finite() {
        step
    } else {
        1.0
    };
    let mut v = min;
    let limit = max + safe_step * 0.001;
    let mut guard = 0;
    while v <= limit && guard < 12 {
        let clean_v = if v.abs() < 1e-9 { 0.0 } else { v };
        ticks.push(clean_v);
        v += safe_step;
        guard += 1;
    }
    if ticks.len() < 2 {
        ticks = vec![min, max];
    }
    let actual_max = *ticks.last().unwrap_or(&max);
    NiceScale {
        min,
        max: actual_max,
        ticks,
    }
}

// ---------------------------------------------------------------------------
// Formatting Helpers
// ---------------------------------------------------------------------------

fn format_stat_value(metric: MetricKey, v: f64) -> String {
    if !v.is_finite() {
        return "--".to_string();
    }
    match metric {
        MetricKey::Cpu
        | MetricKey::Ram
        | MetricKey::Disk
        | MetricKey::PsiCpu
        | MetricKey::PsiMem
        | MetricKey::PsiIo => {
            if v >= 100.0 {
                format!("{:.0}%", v)
            } else {
                format!("{:.1}%", v)
            }
        }
        MetricKey::DiskRead | MetricKey::DiskWrite | MetricKey::NetRx | MetricKey::NetTx => {
            format_rate_mbs(v)
        }
        MetricKey::Load => format!("{:.2}", v),
        MetricKey::Temp => format!("{:.1}°C", v),
        MetricKey::Swap => {
            if v >= 1024.0 {
                format!("{:.2} GB", v / 1024.0)
            } else {
                format!("{:.0} MB", v)
            }
        }
        MetricKey::Procs | MetricKey::OpenFds => {
            if v >= 10_000.0 {
                format!("{:.1}k", v / 1000.0)
            } else {
                format!("{:.0}", v)
            }
        }
    }
}

fn format_rate_mbs(v: f64) -> String {
    if !v.is_finite() {
        return "--".to_string();
    }
    if v.abs() < 1e-9 {
        "0.00 MB/s".to_string()
    } else if v < 0.01 {
        format!("{:.3} MB/s", v)
    } else if v < 10.0 {
        format!("{:.2} MB/s", v)
    } else if v < 100.0 {
        format!("{:.1} MB/s", v)
    } else {
        format!("{:.0} MB/s", v)
    }
}

fn format_rate_compact(v: f64) -> String {
    if !v.is_finite() {
        return "--".to_string();
    }
    if v.abs() < 1e-9 {
        "0.00".to_string()
    } else if v < 10.0 {
        format!("{:.2}", v)
    } else if v < 100.0 {
        format!("{:.1}", v)
    } else {
        format!("{:.0}", v)
    }
}

fn format_y_tick(metric: Option<MetricKey>, v: f64, step: f64) -> String {
    match metric {
        Some(m) if m.is_percentage() => {
            if step < 1.0 {
                format!("{:.1}%", v)
            } else {
                format!("{:.0}%", v)
            }
        }
        Some(MetricKey::Temp) => format!("{:.0}°C", v),
        Some(MetricKey::Swap) => {
            if v >= 1024.0 {
                format!("{:.1}G", v / 1024.0)
            } else {
                format!("{:.0}", v)
            }
        }
        Some(MetricKey::Procs | MetricKey::OpenFds) => {
            if v >= 1000.0 {
                if (v % 1000.0).abs() < 1.0 {
                    format!("{:.0}k", v / 1000.0)
                } else {
                    format!("{:.1}k", v / 1000.0)
                }
            } else {
                format!("{:.0}", v)
            }
        }
        _ => {
            if v.abs() < 1e-9 {
                "0".to_string()
            } else if step < 0.001 {
                format!("{:.4}", v)
            } else if step < 0.01 {
                format!("{:.3}", v)
            } else if step < 0.1 {
                format!("{:.2}", v)
            } else if step < 1.0 {
                format!("{:.1}", v)
            } else if v >= 1000.0 {
                format!("{:.1}k", v / 1000.0)
            } else {
                format!("{:.0}", v)
            }
        }
    }
}

fn format_ts_local(ts: i64, span_secs: i64, compact: bool) -> String {
    let dt_local = Local
        .timestamp_opt(ts, 0)
        .single()
        .map(|d| d.naive_local())
        .or_else(|| Utc.timestamp_opt(ts, 0).single().map(|d| d.naive_utc()));

    let Some(naive) = dt_local else {
        return "--:--".to_string();
    };

    if span_secs <= 180 {
        naive.format("%H:%M:%S").to_string()
    } else if span_secs <= 24 * 3600 + 60 {
        naive.format("%H:%M").to_string()
    } else if compact || span_secs > 5 * 24 * 3600 {
        naive.format("%m-%d").to_string()
    } else {
        naive.format("%m-%d %H:%M").to_string()
    }
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else if max_chars <= 1 {
        ".".to_string()
    } else {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}

// ---------------------------------------------------------------------------
// Monotone Cubic Spline Curve + Gradient Area + Peak Band Rendering
// ---------------------------------------------------------------------------

/// Compute Fritsch-Carlson monotone cubic tangents so smoothed curves never overshoot.
fn compute_monotone_tangents(pts: &[(f32, f32)]) -> Vec<f32> {
    let n = pts.len();
    if n < 2 {
        return vec![0.0; n];
    }
    let mut d = vec![0.0_f32; n - 1];
    for i in 0..(n - 1) {
        let dx = pts[i + 1].0 - pts[i].0;
        d[i] = if dx.abs() > 1e-4 {
            (pts[i + 1].1 - pts[i].1) / dx
        } else {
            0.0
        };
    }

    let mut m = vec![0.0_f32; n];
    m[0] = d[0];
    m[n - 1] = d[n - 2];
    for i in 1..(n - 1) {
        if d[i - 1] * d[i] <= 0.0 {
            m[i] = 0.0;
        } else {
            m[i] = 0.5 * (d[i - 1] + d[i]);
        }
    }

    for i in 0..(n - 1) {
        if d[i].abs() < 1e-6 {
            m[i] = 0.0;
            m[i + 1] = 0.0;
        } else {
            let alpha = m[i] / d[i];
            let beta = m[i + 1] / d[i];
            let h = (alpha * alpha + beta * beta).sqrt();
            if h > 3.0 {
                let tau = 3.0 / h;
                m[i] = tau * alpha * d[i];
                m[i + 1] = tau * beta * d[i];
            }
        }
    }
    m
}

fn append_smooth_polyline(pb: &mut PathBuilder, pts: &[(f32, f32)], move_first: bool) {
    if pts.is_empty() {
        return;
    }
    if move_first {
        pb.move_to(pts[0].0, pts[0].1);
    } else {
        pb.line_to(pts[0].0, pts[0].1);
    }
    if pts.len() == 2 {
        pb.line_to(pts[1].0, pts[1].1);
        return;
    }
    let tangents = compute_monotone_tangents(pts);
    for i in 0..(pts.len() - 1) {
        let (x0, y0) = pts[i];
        let (x1, y1) = pts[i + 1];
        let dx = x1 - x0;
        if dx.abs() < 1e-3 {
            pb.line_to(x1, y1);
        } else {
            let c1x = x0 + dx / 3.0;
            let c1y = y0 + tangents[i] * dx / 3.0;
            let c2x = x1 - dx / 3.0;
            let c2y = y1 - tangents[i + 1] * dx / 3.0;
            pb.cubic_to(c1x, c1y, c2x, c2y, x1, y1);
        }
    }
}

fn map_series_to_screen(
    series: &[SeriesPoint],
    plot: PlotRect,
    t_min: i64,
    t_max: i64,
    y_min: f64,
    y_max: f64,
) -> (Vec<(f32, f32)>, Option<Vec<(f32, f32)>>) {
    let t_span = (t_max - t_min).max(1) as f64;
    let y_span = (y_max - y_min).max(1e-9);

    let mut main_pts = Vec::with_capacity(series.len());
    let mut has_peak_diff = false;
    let diff_eps = y_span * 0.004;

    for p in series {
        if let Some(m) = p.max_value {
            if m - p.value > diff_eps {
                has_peak_diff = true;
            }
        }
    }

    let mut peak_pts = if has_peak_diff {
        Some(Vec::with_capacity(series.len()))
    } else {
        None
    };

    for p in series {
        let tx = ((p.ts - t_min) as f64 / t_span).clamp(0.0, 1.0);
        let x = plot.x + (tx as f32) * plot.w;

        let vy = ((p.value - y_min) / y_span).clamp(0.0, 1.0);
        let y = plot.bottom() - (vy as f32) * plot.h;
        main_pts.push((x, y));

        if let Some(ref mut peaks) = peak_pts {
            let hi = p.max_value.unwrap_or(p.value).max(p.value);
            let py = ((hi - y_min) / y_span).clamp(0.0, 1.0);
            let sy = plot.bottom() - (py as f32) * plot.h;
            peaks.push((x, sy));
        }
    }

    (main_pts, peak_pts)
}

fn draw_series_curve(
    pixmap: &mut Pixmap,
    plot: PlotRect,
    main_pts: &[(f32, f32)],
    peak_pts: Option<&[(f32, f32)]>,
    color: Rgba,
    stroke_width: f32,
    fill_top_alpha: u8,
    draw_peak_dot: bool,
) {
    if main_pts.len() < 2 {
        return;
    }

    // 1. Translucent vertical gradient area fill beneath the main curve
    let mut area_pb = PathBuilder::new();
    append_smooth_polyline(&mut area_pb, main_pts, true);
    if let (Some(first), Some(last)) = (main_pts.first(), main_pts.last()) {
        area_pb.line_to(last.0, plot.bottom());
        area_pb.line_to(first.0, plot.bottom());
        area_pb.close();
    }
    if let Some(area_path) = area_pb.finish() {
        let mut paint = Paint::default();
        paint.anti_alias = true;
        if let Some(grad) = LinearGradient::new(
            Point::from_xy(0.0, plot.y),
            Point::from_xy(0.0, plot.bottom()),
            vec![
                GradientStop::new(0.0, color.with_alpha(fill_top_alpha).to_skia()),
                GradientStop::new(0.75, color.with_alpha(fill_top_alpha / 4).to_skia()),
                GradientStop::new(1.0, color.with_alpha(4).to_skia()),
            ],
            SpreadMode::Pad,
            Transform::identity(),
        ) {
            paint.shader = grad;
        } else {
            paint.set_color(color.with_alpha(fill_top_alpha / 2).to_skia());
        }
        pixmap.fill_path(
            &area_path,
            &paint,
            FillRule::Winding,
            Transform::identity(),
            None,
        );
    }

    // 2. Rollup peak band + translucent upper envelope (if max_value differs from value)
    if let Some(peaks) = peak_pts {
        if peaks.len() == main_pts.len() && peaks.len() >= 2 {
            let mut band_pb = PathBuilder::new();
            append_smooth_polyline(&mut band_pb, peaks, true);
            let rev_main: Vec<(f32, f32)> = main_pts.iter().rev().copied().collect();
            append_smooth_polyline(&mut band_pb, &rev_main, false);
            band_pb.close();
            if let Some(band_path) = band_pb.finish() {
                let mut band_paint = Paint::default();
                band_paint.set_color(color.with_alpha(42).to_skia());
                band_paint.anti_alias = true;
                pixmap.fill_path(
                    &band_path,
                    &band_paint,
                    FillRule::Winding,
                    Transform::identity(),
                    None,
                );
            }

            let mut peak_line_pb = PathBuilder::new();
            append_smooth_polyline(&mut peak_line_pb, peaks, true);
            if let Some(peak_path) = peak_line_pb.finish() {
                let mut peak_paint = Paint::default();
                peak_paint.set_color(color.with_alpha(145).to_skia());
                peak_paint.anti_alias = true;
                let peak_stroke = Stroke {
                    width: 1.2,
                    line_cap: LineCap::Round,
                    line_join: LineJoin::Round,
                    dash: StrokeDash::new(vec![3.0, 3.0], 0.0),
                    ..Stroke::default()
                };
                pixmap.stroke_path(
                    &peak_path,
                    &peak_paint,
                    &peak_stroke,
                    Transform::identity(),
                    None,
                );
            }
        }
    }

    // 3. Crisp anti-aliased main curve stroke
    let mut line_pb = PathBuilder::new();
    append_smooth_polyline(&mut line_pb, main_pts, true);
    if let Some(line_path) = line_pb.finish() {
        let mut line_paint = Paint::default();
        line_paint.set_color(color.to_skia());
        line_paint.anti_alias = true;
        let stroke = Stroke {
            width: stroke_width,
            line_cap: LineCap::Round,
            line_join: LineJoin::Round,
            ..Stroke::default()
        };
        pixmap.stroke_path(
            &line_path,
            &line_paint,
            &stroke,
            Transform::identity(),
            None,
        );
    }

    // 4. Peak highlight dot + latest value dot
    if draw_peak_dot {
        let source = peak_pts.unwrap_or(main_pts);
        if let Some(&(px, py)) = source
            .iter()
            .min_by(|a, b| a.1.total_cmp(&b.1)) // smallest screen Y = highest metric value
        {
            draw_circle(pixmap, px, py, 6.2, color.with_alpha(65));
            draw_circle(pixmap, px, py, 3.8, BG_CARD);
            draw_circle(pixmap, px, py, 2.5, color);
        }
    }

    if let Some(&(lx, ly)) = main_pts.last() {
        draw_circle(pixmap, lx, ly, 4.0, color.with_alpha(75));
        draw_circle(pixmap, lx, ly, 2.3, TEXT_PRIMARY);
    }
}

fn draw_grid_and_axes(
    pixmap: &mut Pixmap,
    text_renderer: &TextRenderer,
    plot: PlotRect,
    y_scale: &NiceScale,
    metric: Option<MetricKey>,
    t_range: Option<(i64, i64)>,
    x_tick_count: usize,
    compact_x: bool,
    font_size: f32,
) {
    // Plot inner background
    if let Some(r) = Rect::from_xywh(plot.x, plot.y, plot.w, plot.h) {
        let mut paint = Paint::default();
        paint.set_color(BG_PLOT.to_skia());
        pixmap.fill_rect(r, &paint, Transform::identity(), None);
    }

    // Horizontal gridlines & Y-axis labels
    let y_span = (y_scale.max - y_scale.min).max(1e-9);
    let step = if y_scale.ticks.len() >= 2 {
        (y_scale.ticks[1] - y_scale.ticks[0]).abs()
    } else {
        y_span
    };

    for &tick in &y_scale.ticks {
        let norm = ((tick - y_scale.min) / y_span).clamp(0.0, 1.0);
        let y = plot.bottom() - (norm as f32) * plot.h;
        let is_bottom = norm <= 0.001;
        draw_line(
            pixmap,
            plot.x,
            y,
            plot.right(),
            y,
            if is_bottom { BORDER_SUBTLE } else { GRID_LINE },
            1.0,
            if is_bottom { None } else { Some(&[3.0, 4.0]) },
        );

        let label = format_y_tick(metric, tick, step);
        text_renderer.draw_text(
            pixmap,
            &label,
            plot.x - 8.0,
            y + font_size * 0.34,
            font_size,
            FontStyle::Mono,
            TEXT_SECONDARY,
            TextAlign::Right,
        );
    }

    // Vertical gridlines & X-axis local time labels
    if let Some((t_min, t_max)) = t_range {
        let span = (t_max - t_min).max(1);
        let ticks = x_tick_count.max(2);
        for i in 0..ticks {
            let frac = i as f64 / (ticks - 1) as f64;
            let x = plot.x + (frac as f32) * plot.w;
            if i > 0 && i < ticks - 1 {
                draw_line(
                    pixmap,
                    x,
                    plot.y,
                    x,
                    plot.bottom(),
                    GRID_LINE,
                    1.0,
                    Some(&[3.0, 4.0]),
                );
            }
            let ts = t_min + (span as f64 * frac).round() as i64;
            let label = format_ts_local(ts, span, compact_x);
            let align = if i == 0 {
                TextAlign::Left
            } else if i == ticks - 1 {
                TextAlign::Right
            } else {
                TextAlign::Center
            };
            text_renderer.draw_text(
                pixmap,
                &label,
                x,
                plot.bottom() + font_size + 5.0,
                font_size,
                FontStyle::Mono,
                TEXT_SECONDARY,
                align,
            );
        }
    }

    // Subtle plot frame border (left + bottom + top/right faint)
    draw_line(
        pixmap,
        plot.x,
        plot.y,
        plot.x,
        plot.bottom(),
        BORDER_SUBTLE.with_alpha(150),
        1.0,
        None,
    );
    draw_line(
        pixmap,
        plot.x,
        plot.bottom(),
        plot.right(),
        plot.bottom(),
        BORDER_SUBTLE,
        1.0,
        None,
    );
}

fn draw_threshold_line(
    pixmap: &mut Pixmap,
    text_renderer: &TextRenderer,
    plot: PlotRect,
    y_scale: &NiceScale,
    threshold: f64,
    label_text: &str,
    font_size: f32,
) {
    if !threshold.is_finite() || threshold < y_scale.min || threshold > y_scale.max {
        return;
    }
    let y_span = (y_scale.max - y_scale.min).max(1e-9);
    let norm = ((threshold - y_scale.min) / y_span).clamp(0.0, 1.0);
    let y = plot.bottom() - (norm as f32) * plot.h;

    draw_line(
        pixmap,
        plot.x,
        y,
        plot.right(),
        y,
        COLOR_CORAL.with_alpha(215),
        1.5,
        Some(&[6.0, 4.0]),
    );

    let tw = text_renderer.measure_width(label_text, font_size, FontStyle::Bold);
    let pill_w = tw + 10.0;
    let pill_h = font_size + 6.0;
    let pill_x = plot.right() - pill_w - 4.0;
    let pill_y = if y - pill_h - 3.0 >= plot.y + 2.0 {
        y - pill_h - 3.0
    } else {
        y + 3.0
    };

    fill_rounded_rect(
        pixmap,
        pill_x,
        pill_y,
        pill_w,
        pill_h,
        4.0,
        BG_CARD.with_alpha(230),
        Some(COLOR_CORAL.with_alpha(180)),
    );
    text_renderer.draw_text(
        pixmap,
        label_text,
        pill_x + pill_w * 0.5,
        pill_y + pill_h * 0.5 + font_size * 0.34,
        font_size,
        FontStyle::Bold,
        COLOR_CORAL,
        TextAlign::Center,
    );
}

fn draw_empty_placeholder(
    pixmap: &mut Pixmap,
    text_renderer: &TextRenderer,
    plot: PlotRect,
    sample_count: usize,
    compact: bool,
) {
    let cx = plot.x + plot.w * 0.5;
    let cy = plot.y + plot.h * 0.5;

    let box_w: f32 = if compact { 210.0_f32 } else { 280.0_f32 }.min(plot.w - 24.0);
    let box_h = if compact { 52.0 } else { 64.0 };
    fill_rounded_rect(
        pixmap,
        cx - box_w * 0.5,
        cy - box_h * 0.5,
        box_w,
        box_h,
        8.0,
        BG_CARD.with_alpha(235),
        Some(BORDER_SUBTLE),
    );

    let title_sz = if compact { 13.0 } else { 15.0 };
    let sub_sz = if compact { 10.5 } else { 11.5 };

    text_renderer.draw_text(
        pixmap,
        "Collecting data...",
        cx,
        cy - 4.0,
        title_sz,
        FontStyle::Bold,
        TEXT_PRIMARY,
        TextAlign::Center,
    );

    let sub = if sample_count == 1 {
        "1 sample recorded — waiting for next tick"
    } else {
        "Waiting for sufficient telemetry samples"
    };
    text_renderer.draw_text(
        pixmap,
        sub,
        cx,
        cy + 15.0,
        sub_sz,
        FontStyle::Regular,
        TEXT_SECONDARY,
        TextAlign::Center,
    );
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Render a high-resolution dark-mode single-metric PNG chart (`860×440`).
pub fn render_metric_chart(
    metric: MetricKey,
    points: &[SeriesPoint],
    threshold: Option<f64>,
    window_label: &str,
    host_label: &str,
) -> Result<Vec<u8>> {
    render_metric_chart_with_renderer(
        metric,
        points,
        threshold,
        window_label,
        host_label,
        &TextRenderer::system(),
    )
}

fn render_metric_chart_with_renderer(
    metric: MetricKey,
    points: &[SeriesPoint],
    threshold: Option<f64>,
    window_label: &str,
    host_label: &str,
    text_renderer: &TextRenderer,
) -> Result<Vec<u8>> {
    const WIDTH: u32 = 860;
    const HEIGHT: u32 = 440;

    let mut pixmap = Pixmap::new(WIDTH, HEIGHT).context("failed to allocate chart pixmap")?;
    pixmap.fill(BG_CANVAS.to_skia());

    let accent = metric_color(metric);
    let clean = sanitize_series(points);
    let stats = compute_stats(&clean);

    // Outer rounded card
    let card_x = 16.0;
    let card_y = 16.0;
    let card_w = WIDTH as f32 - 32.0;
    let card_h = HEIGHT as f32 - 32.0;
    fill_rounded_rect(
        &mut pixmap,
        card_x,
        card_y,
        card_w,
        card_h,
        12.0,
        BG_CARD,
        Some(BORDER_SUBTLE),
    );

    // Accent pill bar next to title
    fill_rounded_rect(&mut pixmap, 32.0, 31.0, 4.5, 24.0, 2.2, accent, None);

    // Title
    let title = if metric.unit().is_empty() {
        metric.label().to_string()
    } else {
        format!("{} ({})", metric.label(), metric.unit())
    };
    text_renderer.draw_text(
        &mut pixmap,
        &title,
        46.0,
        49.5,
        19.0,
        FontStyle::Bold,
        TEXT_PRIMARY,
        TextAlign::Left,
    );

    // Top-right pills: Window badge & Host badge
    let mut right_cursor = card_x + card_w - 18.0;
    let win_txt = truncate_label(
        if window_label.trim().is_empty() {
            "Window"
        } else {
            window_label.trim()
        },
        20,
    );
    right_cursor = draw_pill_badge(
        &mut pixmap,
        text_renderer,
        right_cursor,
        30.0,
        24.0,
        &win_txt,
        accent,
        BG_BADGE,
        BORDER_SUBTLE,
        11.5,
    ) - 8.0;

    let host_txt = truncate_label(
        if host_label.trim().is_empty() {
            "localhost"
        } else {
            host_label.trim()
        },
        24,
    );
    draw_pill_badge(
        &mut pixmap,
        text_renderer,
        right_cursor,
        30.0,
        24.0,
        &host_txt,
        TEXT_PRIMARY,
        BG_BADGE,
        BORDER_SUBTLE,
        11.5,
    );

    // Stats strip: NOW | AVG | P95 | MAX | MIN
    let strip_y = 66.0;
    let strip_h = 34.0;
    fill_rounded_rect(
        &mut pixmap,
        32.0,
        strip_y,
        card_w - 32.0,
        strip_h,
        7.0,
        BG_PLOT,
        Some(GRID_LINE),
    );

    let stat_items: [(&str, String, Rgba); 5] = match stats {
        Some(st) => {
            let max_col = if threshold.is_some_and(|t| t.is_finite() && st.max >= t) {
                COLOR_CORAL
            } else {
                TEXT_PRIMARY
            };
            [
                ("NOW", format_stat_value(metric, st.now), accent),
                ("AVG", format_stat_value(metric, st.avg), TEXT_PRIMARY),
                ("P95", format_stat_value(metric, st.p95), TEXT_PRIMARY),
                ("MAX", format_stat_value(metric, st.max), max_col),
                ("MIN", format_stat_value(metric, st.min), TEXT_SECONDARY),
            ]
        }
        None => [
            ("NOW", "--".to_string(), TEXT_MUTED),
            ("AVG", "--".to_string(), TEXT_MUTED),
            ("P95", "--".to_string(), TEXT_MUTED),
            ("MAX", "--".to_string(), TEXT_MUTED),
            ("MIN", "--".to_string(), TEXT_MUTED),
        ],
    };

    let col_w = (card_w - 32.0) / 5.0;
    for (idx, (k, v, val_color)) in stat_items.iter().enumerate() {
        let cell_x = 32.0 + idx as f32 * col_w;
        if idx > 0 {
            draw_line(
                &mut pixmap,
                cell_x,
                strip_y + 6.0,
                cell_x,
                strip_y + strip_h - 6.0,
                GRID_LINE,
                1.0,
                None,
            );
        }
        text_renderer.draw_text(
            &mut pixmap,
            k,
            cell_x + 12.0,
            strip_y + 21.5,
            10.5,
            FontStyle::Bold,
            TEXT_MUTED,
            TextAlign::Left,
        );
        text_renderer.draw_text(
            &mut pixmap,
            v,
            cell_x + 48.0,
            strip_y + 22.0,
            13.5,
            FontStyle::Bold,
            *val_color,
            TextAlign::Left,
        );
    }

    // Plot area
    let plot = PlotRect {
        x: 78.0,
        y: 116.0,
        w: card_x + card_w - 18.0 - 78.0,
        h: 262.0,
    };

    let valid_thresh = threshold.filter(|t| t.is_finite() && *t >= 0.0);
    let y_scale = match stats {
        Some(st) => compute_y_scale(Some(metric), st.min, st.max, valid_thresh, 4),
        None => compute_y_scale(Some(metric), 0.0, 100.0, valid_thresh, 4),
    };

    let t_range = if clean.len() >= 2 {
        let t0 = clean[0].ts;
        let t1 = clean[clean.len() - 1].ts;
        Some((t0, if t1 > t0 { t1 } else { t0 + 60 }))
    } else {
        None
    };

    draw_grid_and_axes(
        &mut pixmap,
        text_renderer,
        plot,
        &y_scale,
        Some(metric),
        t_range,
        6,
        false,
        11.0,
    );

    let mut showed_peak_band = false;

    if clean.len() < 2 {
        if let Some(t) = valid_thresh {
            let lbl = format!("WARN {}", format_stat_value(metric, t));
            draw_threshold_line(&mut pixmap, text_renderer, plot, &y_scale, t, &lbl, 10.0);
        }
        draw_empty_placeholder(&mut pixmap, text_renderer, plot, clean.len(), false);
    } else {
        let max_buckets = ((plot.w * 0.45) as usize).clamp(120, 360);
        let sampled = downsample_series(&clean, max_buckets);
        let (t_min, t_max) = t_range.unwrap_or((0, 60));
        let (main_pts, peak_pts) =
            map_series_to_screen(&sampled, plot, t_min, t_max, y_scale.min, y_scale.max);
        showed_peak_band = peak_pts.is_some();

        draw_series_curve(
            &mut pixmap,
            plot,
            &main_pts,
            peak_pts.as_deref(),
            accent,
            2.2,
            84,
            true,
        );

        if let Some(t) = valid_thresh {
            let lbl = format!("WARN {}", format_stat_value(metric, t));
            draw_threshold_line(&mut pixmap, text_renderer, plot, &y_scale, t, &lbl, 10.0);
        }
    }

    // Footer bar inside card
    let footer_y = card_y + card_h - 10.0;
    let footer_left = match stats {
        Some(st) => format!("sysmon  •  {} samples", st.count),
        None => "sysmon  •  0 samples".to_string(),
    };
    text_renderer.draw_text(
        &mut pixmap,
        &footer_left,
        32.0,
        footer_y,
        10.5,
        FontStyle::Regular,
        TEXT_MUTED,
        TextAlign::Left,
    );

    if showed_peak_band {
        let rx = card_x + card_w - 20.0;
        text_renderer.draw_text(
            &mut pixmap,
            "Peak band",
            rx,
            footer_y,
            10.5,
            FontStyle::Regular,
            TEXT_SECONDARY,
            TextAlign::Right,
        );
        let pw = text_renderer.measure_width("Peak band", 10.5, FontStyle::Regular);
        fill_rounded_rect(
            &mut pixmap,
            rx - pw - 16.0,
            footer_y - 8.5,
            11.0,
            8.0,
            2.0,
            accent.with_alpha(90),
            Some(accent.with_alpha(180)),
        );
    }

    pixmap.encode_png().context("failed to encode chart PNG")
}

/// Render a crisp 2×2 4-panel dark-mode system overview PNG (`960×620`):
/// - Panel 1: CPU Usage (%)
/// - Panel 2: RAM Usage (%)
/// - Panel 3: Disk I/O Read/Write (MB/s)
/// - Panel 4: Network Down/Up (MB/s)
#[allow(clippy::too_many_arguments)]
pub fn render_overview_chart(
    host_label: &str,
    window_label: &str,
    cpu: &[SeriesPoint],
    ram: &[SeriesPoint],
    disk_read: &[SeriesPoint],
    disk_write: &[SeriesPoint],
    net_rx: &[SeriesPoint],
    net_tx: &[SeriesPoint],
    thresholds: &ThresholdsConfig,
) -> Result<Vec<u8>> {
    render_overview_chart_with_renderer(
        host_label,
        window_label,
        cpu,
        ram,
        disk_read,
        disk_write,
        net_rx,
        net_tx,
        thresholds,
        &TextRenderer::system(),
    )
}

#[allow(clippy::too_many_arguments)]
fn render_overview_chart_with_renderer(
    host_label: &str,
    window_label: &str,
    cpu: &[SeriesPoint],
    ram: &[SeriesPoint],
    disk_read: &[SeriesPoint],
    disk_write: &[SeriesPoint],
    net_rx: &[SeriesPoint],
    net_tx: &[SeriesPoint],
    thresholds: &ThresholdsConfig,
    text_renderer: &TextRenderer,
) -> Result<Vec<u8>> {
    const WIDTH: u32 = 960;
    const HEIGHT: u32 = 620;

    let mut pixmap = Pixmap::new(WIDTH, HEIGHT).context("failed to allocate overview pixmap")?;
    pixmap.fill(BG_CANVAS.to_skia());

    // Top Header Bar
    let header_x = 16.0;
    let header_y = 12.0;
    let header_w = WIDTH as f32 - 32.0;
    let header_h = 42.0;
    fill_rounded_rect(
        &mut pixmap,
        header_x,
        header_y,
        header_w,
        header_h,
        10.0,
        BG_CARD,
        Some(BORDER_SUBTLE),
    );

    draw_circle(&mut pixmap, 34.0, header_y + header_h * 0.5, 5.0, COLOR_CPU);
    text_renderer.draw_text(
        &mut pixmap,
        "System Overview",
        48.0,
        header_y + 27.0,
        17.0,
        FontStyle::Bold,
        TEXT_PRIMARY,
        TextAlign::Left,
    );

    let now_str = Local::now().format("%H:%M").to_string();
    let mut rx = header_x + header_w - 14.0;
    rx = draw_pill_badge(
        &mut pixmap,
        text_renderer,
        rx,
        header_y + 9.0,
        24.0,
        &now_str,
        TEXT_SECONDARY,
        BG_BADGE,
        BORDER_SUBTLE,
        11.0,
    ) - 8.0;

    let win_txt = truncate_label(
        if window_label.trim().is_empty() {
            "Window"
        } else {
            window_label.trim()
        },
        18,
    );
    rx = draw_pill_badge(
        &mut pixmap,
        text_renderer,
        rx,
        header_y + 9.0,
        24.0,
        &win_txt,
        COLOR_CPU,
        BG_BADGE,
        BORDER_SUBTLE,
        11.0,
    ) - 8.0;

    let host_txt = truncate_label(
        if host_label.trim().is_empty() {
            "localhost"
        } else {
            host_label.trim()
        },
        24,
    );
    draw_pill_badge(
        &mut pixmap,
        text_renderer,
        rx,
        header_y + 9.0,
        24.0,
        &host_txt,
        TEXT_PRIMARY,
        BG_BADGE,
        BORDER_SUBTLE,
        11.0,
    );

    // 2×2 Panel Layout
    let gap = 14.0;
    let grid_top = header_y + header_h + 12.0;
    let grid_bottom = HEIGHT as f32 - 14.0;
    let panel_w = (header_w - gap) * 0.5;
    let panel_h = (grid_bottom - grid_top - gap) * 0.5;

    let p1 = PlotRect {
        x: header_x,
        y: grid_top,
        w: panel_w,
        h: panel_h,
    };
    let p2 = PlotRect {
        x: header_x + panel_w + gap,
        y: grid_top,
        w: panel_w,
        h: panel_h,
    };
    let p3 = PlotRect {
        x: header_x,
        y: grid_top + panel_h + gap,
        w: panel_w,
        h: panel_h,
    };
    let p4 = PlotRect {
        x: header_x + panel_w + gap,
        y: grid_top + panel_h + gap,
        w: panel_w,
        h: panel_h,
    };

    let cpu_thresh = (thresholds.cpu_load.is_finite() && thresholds.cpu_load > 0.0)
        .then_some(thresholds.cpu_load);
    let ram_thresh = (thresholds.ram_usage.is_finite() && thresholds.ram_usage > 0.0)
        .then_some(thresholds.ram_usage);

    render_overview_single_panel(
        &mut pixmap,
        text_renderer,
        p1,
        MetricKey::Cpu,
        "CPU Usage",
        COLOR_CPU,
        cpu,
        cpu_thresh,
    );
    render_overview_single_panel(
        &mut pixmap,
        text_renderer,
        p2,
        MetricKey::Ram,
        "RAM Usage",
        COLOR_RAM,
        ram,
        ram_thresh,
    );
    render_overview_dual_panel(
        &mut pixmap,
        text_renderer,
        p3,
        "Disk I/O (MB/s)",
        ("Read", COLOR_DISK_READ, disk_read),
        ("Write", COLOR_DISK_WRITE, disk_write),
    );
    render_overview_dual_panel(
        &mut pixmap,
        text_renderer,
        p4,
        "Network (MB/s)",
        ("Down", COLOR_NET_RX, net_rx),
        ("Up", COLOR_NET_TX, net_tx),
    );

    pixmap.encode_png().context("failed to encode overview PNG")
}

#[allow(clippy::too_many_arguments)]
fn render_overview_single_panel(
    pixmap: &mut Pixmap,
    text_renderer: &TextRenderer,
    card: PlotRect,
    metric: MetricKey,
    title: &str,
    accent: Rgba,
    points: &[SeriesPoint],
    threshold: Option<f64>,
) {
    fill_rounded_rect(
        pixmap,
        card.x,
        card.y,
        card.w,
        card.h,
        10.0,
        BG_CARD,
        Some(BORDER_SUBTLE),
    );

    // Accent bar & Title
    fill_rounded_rect(
        pixmap,
        card.x + 14.0,
        card.y + 13.0,
        3.5,
        17.0,
        1.7,
        accent,
        None,
    );
    text_renderer.draw_text(
        pixmap,
        title,
        card.x + 25.0,
        card.y + 26.5,
        14.0,
        FontStyle::Bold,
        TEXT_PRIMARY,
        TextAlign::Left,
    );

    let clean = sanitize_series(points);
    let stats = compute_stats(&clean);

    // Compact right-aligned KPI summary in panel header
    if let Some(st) = stats {
        let right = card.right() - 14.0;
        let summary = format!(
            "AVG {}  MAX {}",
            format_stat_value(metric, st.avg),
            format_stat_value(metric, st.max)
        );
        text_renderer.draw_text(
            pixmap,
            &summary,
            right,
            card.y + 26.0,
            10.5,
            FontStyle::Mono,
            TEXT_SECONDARY,
            TextAlign::Right,
        );
        let sw = text_renderer.measure_width(&summary, 10.5, FontStyle::Mono);
        let now_str = format_stat_value(metric, st.now);
        text_renderer.draw_text(
            pixmap,
            &now_str,
            right - sw - 10.0,
            card.y + 26.5,
            13.0,
            FontStyle::Bold,
            accent,
            TextAlign::Right,
        );
    }

    let plot = PlotRect {
        x: card.x + 52.0,
        y: card.y + 42.0,
        w: card.w - 66.0,
        h: card.h - 70.0,
    };

    let y_scale = match stats {
        Some(st) => compute_y_scale(Some(metric), st.min, st.max, threshold, 4),
        None => compute_y_scale(Some(metric), 0.0, 100.0, threshold, 4),
    };

    let t_range = if clean.len() >= 2 {
        let t0 = clean[0].ts;
        let t1 = clean[clean.len() - 1].ts;
        Some((t0, if t1 > t0 { t1 } else { t0 + 60 }))
    } else {
        None
    };

    draw_grid_and_axes(
        pixmap,
        text_renderer,
        plot,
        &y_scale,
        Some(metric),
        t_range,
        5,
        true,
        10.0,
    );

    if clean.len() < 2 {
        if let Some(t) = threshold {
            let lbl = format!("WARN {:.0}%", t);
            draw_threshold_line(pixmap, text_renderer, plot, &y_scale, t, &lbl, 9.5);
        }
        draw_empty_placeholder(pixmap, text_renderer, plot, clean.len(), true);
        return;
    }

    let max_buckets = ((plot.w * 0.48) as usize).clamp(90, 220);
    let sampled = downsample_series(&clean, max_buckets);
    let (t_min, t_max) = t_range.unwrap_or((0, 60));
    let (main_pts, peak_pts) =
        map_series_to_screen(&sampled, plot, t_min, t_max, y_scale.min, y_scale.max);

    draw_series_curve(
        pixmap,
        plot,
        &main_pts,
        peak_pts.as_deref(),
        accent,
        2.0,
        74,
        true,
    );

    if let Some(t) = threshold {
        let lbl = format!("WARN {:.0}%", t);
        draw_threshold_line(pixmap, text_renderer, plot, &y_scale, t, &lbl, 9.5);
    }
}

fn render_overview_dual_panel(
    pixmap: &mut Pixmap,
    text_renderer: &TextRenderer,
    card: PlotRect,
    title: &str,
    series_a: (&str, Rgba, &[SeriesPoint]),
    series_b: (&str, Rgba, &[SeriesPoint]),
) {
    fill_rounded_rect(
        pixmap,
        card.x,
        card.y,
        card.w,
        card.h,
        10.0,
        BG_CARD,
        Some(BORDER_SUBTLE),
    );

    // Dual-color indicator pill & Title
    fill_rounded_rect(
        pixmap,
        card.x + 14.0,
        card.y + 13.0,
        3.5,
        8.0,
        1.5,
        series_a.1,
        None,
    );
    fill_rounded_rect(
        pixmap,
        card.x + 14.0,
        card.y + 22.0,
        3.5,
        8.0,
        1.5,
        series_b.1,
        None,
    );
    text_renderer.draw_text(
        pixmap,
        title,
        card.x + 25.0,
        card.y + 26.5,
        14.0,
        FontStyle::Bold,
        TEXT_PRIMARY,
        TextAlign::Left,
    );

    let clean_a = sanitize_series(series_a.2);
    let clean_b = sanitize_series(series_b.2);
    let stats_a = compute_stats(&clean_a);
    let stats_b = compute_stats(&clean_b);

    // Legend in header right: ● LabelA valA   ● LabelB valB
    let legend_y = card.y + 26.0;
    let mut rx = card.right() - 14.0;

    let b_txt = match stats_b {
        Some(s) => format!("{} {}", series_b.0, format_rate_compact(s.now)),
        None => series_b.0.to_string(),
    };
    text_renderer.draw_text(
        pixmap,
        &b_txt,
        rx,
        legend_y,
        10.5,
        FontStyle::Mono,
        TEXT_PRIMARY,
        TextAlign::Right,
    );
    let bw = text_renderer.measure_width(&b_txt, 10.5, FontStyle::Mono);
    draw_circle(pixmap, rx - bw - 7.0, legend_y - 3.5, 3.5, series_b.1);
    rx = rx - bw - 22.0;

    let a_txt = match stats_a {
        Some(s) => format!("{} {}", series_a.0, format_rate_compact(s.now)),
        None => series_a.0.to_string(),
    };
    text_renderer.draw_text(
        pixmap,
        &a_txt,
        rx,
        legend_y,
        10.5,
        FontStyle::Mono,
        TEXT_PRIMARY,
        TextAlign::Right,
    );
    let aw = text_renderer.measure_width(&a_txt, 10.5, FontStyle::Mono);
    draw_circle(pixmap, rx - aw - 7.0, legend_y - 3.5, 3.5, series_a.1);

    let plot = PlotRect {
        x: card.x + 52.0,
        y: card.y + 42.0,
        w: card.w - 66.0,
        h: card.h - 70.0,
    };

    let combined_max = stats_a
        .map(|s| s.max)
        .unwrap_or(0.0)
        .max(stats_b.map(|s| s.max).unwrap_or(0.0));
    let y_scale = compute_y_scale(None, 0.0, combined_max, None, 4);

    let mut t_min = i64::MAX;
    let mut t_max = i64::MIN;
    for s in [&clean_a, &clean_b] {
        if let (Some(f), Some(l)) = (s.first(), s.last()) {
            t_min = t_min.min(f.ts);
            t_max = t_max.max(l.ts);
        }
    }
    let has_any_plottable = clean_a.len() >= 2 || clean_b.len() >= 2;
    let t_range = if has_any_plottable && t_min <= t_max {
        Some((t_min, if t_max > t_min { t_max } else { t_min + 60 }))
    } else {
        None
    };

    draw_grid_and_axes(
        pixmap,
        text_renderer,
        plot,
        &y_scale,
        None,
        t_range,
        5,
        true,
        10.0,
    );

    if !has_any_plottable {
        let count = clean_a.len().max(clean_b.len());
        draw_empty_placeholder(pixmap, text_renderer, plot, count, true);
        return;
    }

    let max_buckets = ((plot.w * 0.48) as usize).clamp(90, 220);
    let (tmin, tmax) = t_range.unwrap_or((0, 60));

    if clean_a.len() >= 2 {
        let sampled_a = downsample_series(&clean_a, max_buckets);
        let (pts_a, _) = map_series_to_screen(&sampled_a, plot, tmin, tmax, y_scale.min, y_scale.max);
        draw_series_curve(pixmap, plot, &pts_a, None, series_a.1, 2.0, 48, false);
    }
    if clean_b.len() >= 2 {
        let sampled_b = downsample_series(&clean_b, max_buckets);
        let (pts_b, _) = map_series_to_screen(&sampled_b, plot, tmin, tmax, y_scale.min, y_scale.max);
        draw_series_curve(pixmap, plot, &pts_b, None, series_b.1, 2.0, 42, false);
    }
}

/// Render a compact Unicode block sparkline (`▁▂▃▄▅▆▇█`) for text cards.
pub fn unicode_sparkline(values: &[f64], width: usize) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

    if width == 0 {
        return String::new();
    }

    let clean: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if clean.is_empty() {
        return String::new();
    }

    let resampled: Vec<f64> = if clean.len() <= width {
        clean
    } else {
        let mut buckets = Vec::with_capacity(width);
        let n = clean.len();
        for i in 0..width {
            let start = (i * n) / width;
            let end = (((i + 1) * n) / width).max(start + 1).min(n);
            let slice = &clean[start..end];
            let avg = slice.iter().sum::<f64>() / slice.len() as f64;
            buckets.push(avg);
        }
        buckets
    };

    let mut min = f64::INFINITY;
    let mut max = f64::NEG_INFINITY;
    for &v in &resampled {
        if v < min {
            min = v;
        }
        if v > max {
            max = v;
        }
    }

    let span = max - min;
    let mut out = String::with_capacity(resampled.len() * 3);
    for &v in &resampled {
        let idx = if span.abs() < 1e-12 {
            if max.abs() < 1e-12 {
                0
            } else {
                3
            }
        } else {
            (((v - min) / span) * 7.0).round().clamp(0.0, 7.0) as usize
        };
        out.push(BARS[idx]);
    }
    out
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";

    fn sample_series(n: usize, base_ts: i64, step_secs: i64, with_peaks: bool) -> Vec<SeriesPoint> {
        (0..n)
            .map(|i| {
                let x = i as f64;
                let value = 35.0 + 25.0 * (x * 0.18).sin() + 10.0 * (x * 0.05).cos();
                let max_value = if with_peaks && i % 5 == 0 {
                    Some((value + 14.0).min(99.0))
                } else if with_peaks {
                    Some(value + 2.0)
                } else {
                    None
                };
                SeriesPoint {
                    ts: base_ts + (i as i64) * step_secs,
                    value: value.clamp(0.0, 100.0),
                    max_value,
                }
            })
            .collect()
    }

    fn assert_valid_png(bytes: &[u8], expected_w: u32, expected_h: u32) {
        assert!(
            bytes.len() > 1_000,
            "expected non-trivial PNG size, got {} bytes",
            bytes.len()
        );
        assert_eq!(&bytes[..8], PNG_MAGIC, "invalid PNG magic header");
        // IHDR chunk starts at byte 16: width (4 bytes BE), height (4 bytes BE)
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        assert_eq!(w, expected_w, "unexpected PNG width");
        assert_eq!(h, expected_h, "unexpected PNG height");
    }

    #[test]
    fn test_single_metric_chart_with_peaks_and_threshold() {
        let base = 1_733_000_000;
        let pts = sample_series(120, base, 60, true);
        let png = render_metric_chart(MetricKey::Cpu, &pts, Some(85.0), "Last 2h", "prod-node-01")
            .expect("render cpu chart");
        assert_valid_png(&png, 860, 440);
    }

    #[test]
    fn test_single_metric_all_metric_types() {
        let base = 1_733_000_000;
        let pts = sample_series(60, base, 300, false);
        for metric in [
            MetricKey::Cpu,
            MetricKey::Ram,
            MetricKey::Disk,
            MetricKey::Load,
            MetricKey::PsiCpu,
            MetricKey::PsiMem,
            MetricKey::PsiIo,
            MetricKey::DiskRead,
            MetricKey::DiskWrite,
            MetricKey::NetRx,
            MetricKey::NetTx,
            MetricKey::Temp,
            MetricKey::Swap,
            MetricKey::Procs,
            MetricKey::OpenFds,
        ] {
            let png = render_metric_chart(metric, &pts, Some(70.0), "Last 5h", "srv")
                .expect("render metric");
            assert_valid_png(&png, 860, 440);
        }
    }

    #[test]
    fn test_overview_chart_4_panel() {
        let base = 1_733_000_000;
        let cpu = sample_series(180, base, 120, true);
        let ram = sample_series(180, base, 120, false);
        let disk_r: Vec<SeriesPoint> = (0..180)
            .map(|i| SeriesPoint {
                ts: base + i * 120,
                value: ((i as f64 * 0.1).sin().abs()) * 42.0,
                max_value: None,
            })
            .collect();
        let disk_w: Vec<SeriesPoint> = (0..180)
            .map(|i| SeriesPoint {
                ts: base + i * 120,
                value: ((i as f64 * 0.13 + 1.0).cos().abs()) * 18.0,
                max_value: None,
            })
            .collect();
        let net_rx: Vec<SeriesPoint> = (0..180)
            .map(|i| SeriesPoint {
                ts: base + i * 120,
                value: ((i as f64 * 0.08).sin().abs()) * 12.5,
                max_value: None,
            })
            .collect();
        let net_tx: Vec<SeriesPoint> = (0..180)
            .map(|i| SeriesPoint {
                ts: base + i * 120,
                value: ((i as f64 * 0.09).cos().abs()) * 4.2,
                max_value: None,
            })
            .collect();

        let png = render_overview_chart(
            "prod-edge-01",
            "Last 6h",
            &cpu,
            &ram,
            &disk_r,
            &disk_w,
            &net_rx,
            &net_tx,
            &ThresholdsConfig::default(),
        )
        .expect("render overview chart");

        assert_valid_png(&png, 960, 620);
    }

    #[test]
    fn test_edge_cases_empty_single_constant_nan_and_dense() {
        let base = 1_733_000_000;

        // 1. Empty series -> clean placeholder, no panic/error
        let empty = render_metric_chart(MetricKey::Ram, &[], Some(85.0), "Last 1h", "host")
            .expect("empty chart");
        assert_valid_png(&empty, 860, 440);

        // 2. Single point -> clean placeholder, no panic/error
        let one = vec![SeriesPoint {
            ts: base,
            value: 42.5,
            max_value: None,
        }];
        let one_png = render_metric_chart(MetricKey::Cpu, &one, None, "Last 1h", "host")
            .expect("single-point chart");
        assert_valid_png(&one_png, 860, 440);

        // 3. Constant zero & constant non-zero series
        let zeros: Vec<SeriesPoint> = (0..30)
            .map(|i| SeriesPoint {
                ts: base + i * 60,
                value: 0.0,
                max_value: Some(0.0),
            })
            .collect();
        let zero_png = render_metric_chart(MetricKey::DiskRead, &zeros, None, "Last 30m", "host")
            .expect("zero chart");
        assert_valid_png(&zero_png, 860, 440);

        let flat_temp: Vec<SeriesPoint> = (0..30)
            .map(|i| SeriesPoint {
                ts: base + i * 60,
                value: 52.0,
                max_value: None,
            })
            .collect();
        let flat_png =
            render_metric_chart(MetricKey::Temp, &flat_temp, Some(75.0), "Last 30m", "host")
                .expect("flat temp chart");
        assert_valid_png(&flat_png, 860, 440);

        // 4. NaN & Inf filtering (all NaN -> placeholder; mixed NaN -> renders valid subset)
        let all_nan = vec![
            SeriesPoint {
                ts: base,
                value: f64::NAN,
                max_value: Some(f64::INFINITY),
            },
            SeriesPoint {
                ts: base + 60,
                value: f64::NEG_INFINITY,
                max_value: None,
            },
        ];
        let nan_png = render_metric_chart(MetricKey::Load, &all_nan, None, "Last 1h", "host")
            .expect("all-nan chart");
        assert_valid_png(&nan_png, 860, 440);

        let mixed = vec![
            SeriesPoint {
                ts: base,
                value: 10.0,
                max_value: Some(f64::NAN),
            },
            SeriesPoint {
                ts: base + 60,
                value: f64::NAN,
                max_value: None,
            },
            SeriesPoint {
                ts: base + 120,
                value: 35.0,
                max_value: Some(50.0),
            },
            SeriesPoint {
                ts: base + 180,
                value: f64::INFINITY,
                max_value: None,
            },
            SeriesPoint {
                ts: base + 240,
                value: 22.0,
                max_value: None,
            },
        ];
        let mixed_png = render_metric_chart(MetricKey::Cpu, &mixed, Some(90.0), "Last 5m", "host")
            .expect("mixed nan chart");
        assert_valid_png(&mixed_png, 860, 440);

        // 5. Very dense series (5,000 points) -> downsampled smoothly
        let dense = sample_series(5_000, base, 5, true);
        let dense_png =
            render_metric_chart(MetricKey::Cpu, &dense, Some(90.0), "Last 7h", "host")
                .expect("dense chart");
        assert_valid_png(&dense_png, 860, 440);

        // 6. Overview with empty panels
        let empty_overview = render_overview_chart(
            "host",
            "Last 1h",
            &[],
            &one,
            &[],
            &[],
            &[],
            &[],
            &ThresholdsConfig::default(),
        )
        .expect("empty overview");
        assert_valid_png(&empty_overview, 960, 620);
    }

    #[test]
    fn test_bitmap_font_fallback_renders_clean_pngs() {
        let base = 1_733_000_000;
        let pts = sample_series(80, base, 120, true);
        let bitmap_renderer = TextRenderer::bitmap_only();

        let single = render_metric_chart_with_renderer(
            MetricKey::Temp,
            &pts,
            Some(75.0),
            "Last 2h",
            "minimal-alpine",
            &bitmap_renderer,
        )
        .expect("bitmap single chart");
        assert_valid_png(&single, 860, 440);

        let overview = render_overview_chart_with_renderer(
            "minimal-alpine",
            "Last 2h",
            &pts,
            &pts,
            &pts,
            &pts,
            &pts,
            &pts,
            &ThresholdsConfig::default(),
            &bitmap_renderer,
        )
        .expect("bitmap overview chart");
        assert_valid_png(&overview, 960, 620);

        // Verify bitmap renderer actually modifies pixels for ASCII + degree symbol
        let mut pm = Pixmap::new(200, 40).expect("pixmap");
        pm.fill(BG_CANVAS.to_skia());
        bitmap_renderer.draw_text(
            &mut pm,
            "CPU 42.5% 58°C",
            10.0,
            26.0,
            14.0,
            FontStyle::Bold,
            TEXT_PRIMARY,
            TextAlign::Left,
        );
        let bg_pixel = BG_CANVAS.to_skia().premultiply().to_color_u8();
        let non_bg = pm.pixels().iter().filter(|&&p| p != bg_pixel).count();
        assert!(non_bg > 50, "expected bitmap text to draw visible pixels");
    }

    #[test]
    fn test_unicode_sparkline() {
        assert_eq!(unicode_sparkline(&[], 10), "");
        assert_eq!(unicode_sparkline(&[1.0, 2.0, 3.0], 0), "");
        assert_eq!(unicode_sparkline(&[f64::NAN, f64::INFINITY], 8), "");

        let ramp = unicode_sparkline(&[0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0], 8);
        assert_eq!(ramp, "▁▂▃▄▅▆▇█");

        // Constant zero -> low bar; constant non-zero -> mid bar
        assert_eq!(unicode_sparkline(&[0.0, 0.0, 0.0, 0.0], 4), "▁▁▁▁");
        assert_eq!(unicode_sparkline(&[42.0, 42.0, 42.0], 3), "▄▄▄");

        // Downsampling to target width
        let dense: Vec<f64> = (0..100).map(|i| i as f64).collect();
        let spark = unicode_sparkline(&dense, 12);
        assert_eq!(spark.chars().count(), 12);
        assert_eq!(spark.chars().next(), Some('▁'));
        assert_eq!(spark.chars().last(), Some('█'));
    }
}
