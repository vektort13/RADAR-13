//! The tray and window icon: the brand mark of `ui/brand/`, drawn in code.
//!
//! An `.ico` cannot be produced from the SVG without an external tool, so
//! the mark's five primitives are copied into [`MARK`] (32-unit drawing,
//! `mark.svg`) and [`FAVICON`] (16-unit drawing with heavier strokes,
//! `favicon.svg`), and rasterised here:
//!
//! 1. Each pixel is sampled 4 × 4 times ([`SUPERSAMPLE`]).
//! 2. Each sample is painted like the SVG, back to front: the peony tile
//!    (a rounded square), the white ring (a circle stroke), the white sweep
//!    (a segment with round caps), the white centre dot, the citron point
//!    with its ink outline (fill inside `r - w/2`, stroke up to `r + w/2`).
//! 3. The samples are averaged with premultiplied alpha and stored as
//!    straight BGRA, which is what a 32-bit icon bitmap holds.
//!
//! Sizes up to 20 px use the 16-unit drawing, larger ones the 32-unit one,
//! as the brand folder intends.
//!
//! A test compares the numbers here with the attributes of the two SVG
//! files, so a change of the brand mark that is not repeated here fails the
//! build's tests instead of drifting silently.

/// Samples per pixel along each axis.
pub const SUPERSAMPLE: u32 = 4;

/// Largest icon edge produced, in pixels.
pub const MAX_ICON_PX: u32 = 256;

/// An RGB colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

pub const PEONY: Rgb = Rgb(0xF4, 0x3B, 0x8E);
pub const WHITE: Rgb = Rgb(0xFF, 0xFF, 0xFF);
pub const CITRON: Rgb = Rgb(0xEE, 0xFF, 0x41);
pub const INK: Rgb = Rgb(0x16, 0x18, 0x4A);

/// One drawing of the mark, in its own units.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Mark {
    /// Edge of the square tile (the viewBox).
    pub size: f32,
    /// Corner radius of the tile.
    pub tile_rx: f32,
    /// Ring: centre x, centre y, radius, stroke width.
    pub ring: [f32; 4],
    /// Sweep: x1, y1, x2, y2, stroke width (round caps).
    pub sweep: [f32; 5],
    /// Centre dot: centre x, centre y, radius.
    pub dot: [f32; 3],
    /// Citron point: centre x, centre y, radius, outline width.
    pub point: [f32; 4],
}

/// `ui/brand/mark.svg`.
pub const MARK: Mark = Mark {
    size: 32.0,
    tile_rx: 8.0,
    ring: [16.0, 16.0, 10.5, 2.6],
    sweep: [16.0, 16.0, 23.4, 8.6, 2.6],
    dot: [16.0, 16.0, 2.6],
    point: [11.4, 11.0, 3.5, 1.7],
};

/// `ui/brand/favicon.svg`.
pub const FAVICON: Mark = Mark {
    size: 16.0,
    tile_rx: 3.5,
    ring: [8.0, 8.0, 5.6, 1.6],
    sweep: [8.0, 8.0, 12.0, 4.0, 1.6],
    dot: [8.0, 8.0, 1.4],
    point: [5.4, 5.3, 2.1, 1.0],
};

/// The drawing used for an icon of `px` pixels.
pub fn mark_for(px: u32) -> &'static Mark {
    if px <= 20 { &FAVICON } else { &MARK }
}

fn distance(ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    ((ax - bx).powi(2) + (ay - by).powi(2)).sqrt()
}

fn segment_distance(px: f32, py: f32, s: &[f32; 5]) -> f32 {
    let (dx, dy) = (s[2] - s[0], s[3] - s[1]);
    let length2 = dx * dx + dy * dy;
    let t = if length2 > 0.0 { (((px - s[0]) * dx + (py - s[1]) * dy) / length2).clamp(0.0, 1.0) } else { 0.0 };
    distance(px, py, s[0] + t * dx, s[1] + t * dy)
}

fn in_rounded_square(x: f32, y: f32, size: f32, r: f32) -> bool {
    if !(0.0..=size).contains(&x) || !(0.0..=size).contains(&y) {
        return false;
    }
    let cx = x.clamp(r, size - r);
    let cy = y.clamp(r, size - r);
    distance(x, y, cx, cy) <= r
}

/// The colour of the mark at a point, `None` outside the tile.
pub fn sample(mark: &Mark, x: f32, y: f32) -> Option<Rgb> {
    if !in_rounded_square(x, y, mark.size, mark.tile_rx) {
        return None;
    }
    let mut colour = PEONY;
    let [rx, ry, rr, rw] = mark.ring;
    if (distance(x, y, rx, ry) - rr).abs() <= rw / 2.0 {
        colour = WHITE;
    }
    if segment_distance(x, y, &mark.sweep) <= mark.sweep[4] / 2.0 {
        colour = WHITE;
    }
    let [dx, dy, dr] = mark.dot;
    if distance(x, y, dx, dy) <= dr {
        colour = WHITE;
    }
    let [px, py, pr, pw] = mark.point;
    let d = distance(x, y, px, py);
    if d <= pr + pw / 2.0 {
        colour = if d >= pr - pw / 2.0 { INK } else { CITRON };
    }
    Some(colour)
}

/// The mark as `px × px` straight-alpha BGRA pixels, top row first.
pub fn rasterize(px: u32) -> Vec<[u8; 4]> {
    let px = px.clamp(1, MAX_ICON_PX);
    let mark = mark_for(px);
    let scale = mark.size / px as f32;
    let n = SUPERSAMPLE;
    let samples = (n * n) as f32;
    let mut out = Vec::with_capacity((px * px) as usize);
    for row in 0..px {
        for col in 0..px {
            let (mut r, mut g, mut b, mut a) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
            for sy in 0..n {
                for sx in 0..n {
                    let x = (col as f32 + (sx as f32 + 0.5) / n as f32) * scale;
                    let y = (row as f32 + (sy as f32 + 0.5) / n as f32) * scale;
                    if let Some(Rgb(cr, cg, cb)) = sample(mark, x, y) {
                        r += f32::from(cr);
                        g += f32::from(cg);
                        b += f32::from(cb);
                        a += 1.0;
                    }
                }
            }
            if a == 0.0 {
                out.push([0, 0, 0, 0]);
            } else {
                let to_byte = |v: f32| v.round().clamp(0.0, 255.0) as u8;
                out.push([to_byte(b / a), to_byte(g / a), to_byte(r / a), to_byte(a / samples * 255.0)]);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(pixels: &[[u8; 4]], px: u32, x: u32, y: u32) -> [u8; 4] {
        pixels[(y * px + x) as usize]
    }

    fn bgra(c: Rgb) -> [u8; 4] {
        [c.2, c.1, c.0, 255]
    }

    #[test]
    fn the_32_px_icon_shows_the_mark() {
        let pixels = rasterize(32);
        assert_eq!(pixels.len(), 32 * 32);
        assert_eq!(pixel(&pixels, 32, 0, 0)[3], 0, "the rounded corner is transparent");
        assert_eq!(pixel(&pixels, 32, 16, 16), bgra(WHITE), "centre dot");
        assert_eq!(pixel(&pixels, 32, 16, 5), bgra(WHITE), "ring at the top");
        assert_eq!(pixel(&pixels, 32, 28, 28), bgra(PEONY), "tile");
        assert_eq!(pixel(&pixels, 32, 16, 29), bgra(PEONY), "tile below the ring");
        assert_eq!(pixel(&pixels, 32, 11, 10), bgra(CITRON), "citron point");
        assert_eq!(pixel(&pixels, 32, 22, 9), bgra(WHITE), "sweep");
    }

    #[test]
    fn small_sizes_use_the_favicon_drawing() {
        assert_eq!(mark_for(16), &FAVICON);
        assert_eq!(mark_for(20), &FAVICON);
        assert_eq!(mark_for(24), &MARK);
        let pixels = rasterize(16);
        assert_eq!(pixel(&pixels, 16, 8, 8), bgra(WHITE));
        assert_eq!(pixel(&pixels, 16, 0, 0)[3], 0);
        assert_eq!(rasterize(0).len(), 1, "sizes are clamped");
        assert_eq!(rasterize(10_000).len(), (MAX_ICON_PX * MAX_ICON_PX) as usize);
    }

    /// The numbers above must be the ones of `ui/brand/`.
    #[test]
    fn the_drawings_match_the_brand_files() {
        let brand = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/brand");
        for (file, mark) in [("mark.svg", &MARK), ("favicon.svg", &FAVICON)] {
            let svg = std::fs::read_to_string(brand.join(file)).expect("brand file");
            let [rx, ry, rr, rw] = mark.ring;
            let [x1, y1, x2, y2, sw] = mark.sweep;
            let [dx, dy, dr] = mark.dot;
            let [px, py, pr, pw] = mark.point;
            let size = mark.size;
            for snippet in [
                format!(r#"viewBox="0 0 {size} {size}""#),
                format!(r##"rx="{}" fill="#F43B8E""##, mark.tile_rx),
                format!(r##"cx="{rx}" cy="{ry}" r="{rr}" fill="none" stroke="#FFFFFF" stroke-width="{rw}""##),
                format!(
                    r##"d="M{x1} {y1} {x2} {y2}" fill="none" stroke="#FFFFFF" stroke-width="{sw}" stroke-linecap="round""##
                ),
                format!(r##"cx="{dx}" cy="{dy}" r="{dr}" fill="#FFFFFF""##),
                format!(r##"cx="{px}" cy="{py}" r="{pr}" fill="#EEFF41" stroke="#16184A" stroke-width="{pw}""##),
            ] {
                assert!(svg.contains(&snippet), "{file} no longer contains {snippet}");
            }
        }
    }
}
