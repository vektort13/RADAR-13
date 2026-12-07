//! The sizes of the host's windows and where a window goes on its monitor.
//! Pure arithmetic; the Win32 calls that read a window's DPI, frame and
//! work area are in [`crate::win`], the placement itself in `app`.
//!
//! # Units
//!
//! The host is per-monitor DPI aware (v2, `main.rs`): every size Win32 takes
//! or returns is in physical pixels of the window's monitor. The sizes below
//! are LOGICAL pixels (1/96 inch) of the CLIENT area, which is the page's
//! viewport in CSS pixels (WebView2 follows the monitor's scale). They are
//! turned into a physical outer size with the window's DPI and frame
//! ([`outer`]) and are never used as physical pixels: at 150 % a client of
//! 1024 × 640 logical pixels is 1536 × 960 physical ones plus the frame.
//!
//! | window | at start | smallest the user can make it |
//! |---|---|---|
//! | main | [`MAIN_CLIENT`] 1280 × 800 | [`MAIN_MIN_CLIENT`] 1024 × 640, the narrowest layout the page is checked at (`tools/ui/shots.mjs`) |
//! | prompt | [`POPUP_CLIENT`] 440 × 640, at the bottom right of the work area, [`POPUP_MARGIN`] 16 from its edges | [`POPUP_MIN_CLIENT`] 360 × 420 |
//!
//! Every size is clamped to the work area of the window's monitor (the
//! screen without the taskbar): on a screen smaller than the size (1366 ×
//! 768 at 125 % is about 1093 × 576 logical pixels without the taskbar) the
//! window takes the whole work area, and the page falls back to its layout
//! for a smaller viewport. When the monitor's scale changes, or the window
//! moves to a monitor with another scale (`WM_DPICHANGED`), the window takes
//! the rectangle Windows suggests, so its logical size stays.

/// Client area of the main window at start, logical pixels.
pub const MAIN_CLIENT: (i32, i32) = (1280, 800);
/// Smallest client area of the main window, logical pixels.
pub const MAIN_MIN_CLIENT: (i32, i32) = (1024, 640);
/// Client area of the prompt window, logical pixels.
pub const POPUP_CLIENT: (i32, i32) = (440, 640);
/// Smallest client area of the prompt window, logical pixels.
pub const POPUP_MIN_CLIENT: (i32, i32) = (360, 420);
/// Distance of the prompt window from the edges of the work area, logical pixels.
pub const POPUP_MARGIN: i32 = 16;

/// The DPI of 100 %.
pub const BASE_DPI: u32 = 96;

/// A rectangle in physical pixels (left, top, right, bottom), as Win32 gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Area {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Area {
    pub fn width(self) -> i32 {
        self.right.saturating_sub(self.left).max(0)
    }

    pub fn height(self) -> i32 {
        self.bottom.saturating_sub(self.top).max(0)
    }
}

/// What the frame of a window adds to its client area, physical pixels
/// (outer width minus client width, outer height minus client height).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    pub width: i32,
    pub height: i32,
}

/// Where a window goes: its outer rectangle in physical pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// Logical pixels at `dpi`, rounded to the nearest physical pixel. A DPI of
/// 0 (unknown) counts as [`BASE_DPI`].
pub fn physical(logical: i32, dpi: u32) -> i32 {
    let dpi = if dpi == 0 { BASE_DPI } else { dpi };
    let scaled = (i64::from(logical) * i64::from(dpi) + i64::from(BASE_DPI / 2)).div_euclid(i64::from(BASE_DPI));
    i32::try_from(scaled).unwrap_or(if scaled < 0 { i32::MIN } else { i32::MAX })
}

/// The outer size of a window whose client area is `client` logical pixels.
pub fn outer(client: (i32, i32), dpi: u32, frame: Frame) -> (i32, i32) {
    (physical(client.0, dpi).saturating_add(frame.width), physical(client.1, dpi).saturating_add(frame.height))
}

/// `size` made no larger than the work area (and never negative).
pub fn clamp_to(size: (i32, i32), work: Area) -> (i32, i32) {
    (size.0.clamp(0, work.width().max(0)), size.1.clamp(0, work.height().max(0)))
}

/// The smallest outer size the user may give a window: its smallest client
/// area with the frame, but never more than the work area (else the window
/// could not fit on its screen at all).
pub fn min_track(min_client: (i32, i32), dpi: u32, frame: Frame, work: Area) -> (i32, i32) {
    clamp_to(outer(min_client, dpi, frame), work)
}

/// A window of the outer size for `client` (clamped to the work area), at
/// `at` moved just enough to lie inside the work area.
pub fn keep_inside(client: (i32, i32), dpi: u32, frame: Frame, at: (i32, i32), work: Area) -> Placement {
    let (width, height) = clamp_to(outer(client, dpi, frame), work);
    let x = at.0.clamp(work.left, work.right.saturating_sub(width).max(work.left));
    let y = at.1.clamp(work.top, work.bottom.saturating_sub(height).max(work.top));
    Placement { x, y, width, height }
}

/// A window of the outer size for `client` (clamped to the work area minus
/// the margins) in the bottom right corner of the work area, `margin`
/// logical pixels from its edges.
pub fn bottom_right(client: (i32, i32), dpi: u32, frame: Frame, margin: i32, work: Area) -> Placement {
    let gap = physical(margin, dpi).max(0);
    let room = Area {
        left: work.left.saturating_add(gap),
        top: work.top.saturating_add(gap),
        right: work.right.saturating_sub(gap),
        bottom: work.bottom.saturating_sub(gap),
    };
    let (width, height) = clamp_to(outer(client, dpi, frame), room);
    Placement {
        x: room.right.saturating_sub(width).max(room.left.min(room.right)),
        y: room.bottom.saturating_sub(height).max(room.top.min(room.bottom)),
        width,
        height,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 1920 × 1080 screen with a 48-pixel taskbar at the bottom.
    const FULL_HD: Area = Area { left: 0, top: 0, right: 1920, bottom: 1032 };
    /// The frame of an overlapped window at 150 % (borders and caption).
    const FRAME_150: Frame = Frame { width: 22, height: 67 };

    #[test]
    fn logical_pixels_scale_with_the_dpi() {
        assert_eq!(physical(1024, 96), 1024);
        assert_eq!(physical(1024, 120), 1280);
        assert_eq!(physical(1024, 144), 1536);
        assert_eq!(physical(640, 144), 960);
        assert_eq!(physical(16, 144), 24);
        assert_eq!(physical(1024, 0), 1024, "an unknown DPI is 100 %");
        assert_eq!(physical(1, 120), 1, "1.25 rounds to 1");
    }

    #[test]
    fn the_page_gets_its_logical_size_at_150_percent() {
        // The defect this module exists for: the sizes were physical pixels, so at 150 % the
        // page got 840 × 524 CSS pixels of a "1280 × 840" window.
        let (w, h) = outer(MAIN_MIN_CLIENT, 144, FRAME_150);
        assert_eq!((w - FRAME_150.width, h - FRAME_150.height), (1536, 960));
        let placed = keep_inside(MAIN_CLIENT, 144, FRAME_150, (26, 26), FULL_HD);
        // 1280 × 800 logical is 1920 × 1200 + frame: more than the screen, so the work area.
        assert_eq!((placed.x, placed.y, placed.width, placed.height), (0, 0, 1920, 1032));
        // At 100 % it fits as asked.
        let placed = keep_inside(MAIN_CLIENT, 96, Frame { width: 16, height: 39 }, (26, 26), FULL_HD);
        assert_eq!((placed.x, placed.y, placed.width, placed.height), (26, 26, 1296, 839));
    }

    #[test]
    fn the_smallest_size_never_exceeds_the_screen() {
        assert_eq!(min_track(MAIN_MIN_CLIENT, 144, FRAME_150, FULL_HD), (1558, 1027));
        // 1366 × 768 at 125 %: the minimum of 1024 × 640 logical does not fit; the work area is the limit.
        let small = Area { left: 0, top: 0, right: 1366, bottom: 728 };
        assert_eq!(min_track(MAIN_MIN_CLIENT, 120, Frame { width: 18, height: 56 }, small), (1298, 728));
    }

    #[test]
    fn a_window_is_moved_inside_its_work_area() {
        let placed = keep_inside((400, 300), 96, Frame::default(), (1800, 900), FULL_HD);
        assert_eq!((placed.x, placed.y), (1520, 732));
        let placed = keep_inside((400, 300), 96, Frame::default(), (-50, -10), FULL_HD);
        assert_eq!((placed.x, placed.y), (0, 0));
        // A second monitor left of the primary one has negative coordinates.
        let left = Area { left: -1280, top: 0, right: 0, bottom: 984 };
        let placed = keep_inside((400, 300), 96, Frame::default(), (-200, 100), left);
        assert_eq!((placed.x, placed.y), (-400, 100));
    }

    #[test]
    fn the_prompt_window_sits_in_the_bottom_right_corner() {
        let frame = Frame { width: 22, height: 67 };
        let placed = bottom_right(POPUP_CLIENT, 144, frame, POPUP_MARGIN, FULL_HD);
        // 660 × 960 + the frame is taller than the work area minus two margins of 24: 984 high.
        assert_eq!((placed.width, placed.height), (660 + 22, 1032 - 2 * 24));
        assert_eq!(placed.x + placed.width, 1920 - 24);
        assert_eq!(placed.y, 24, "clamped to the work area minus the margins");
        let placed = bottom_right(POPUP_CLIENT, 96, Frame { width: 16, height: 39 }, POPUP_MARGIN, FULL_HD);
        assert_eq!((placed.x, placed.y, placed.width, placed.height), (1920 - 16 - 456, 1032 - 16 - 679, 456, 679));
    }

    #[test]
    fn a_degenerate_work_area_gives_an_empty_window_not_a_panic() {
        let none = Area { left: 10, top: 10, right: 10, bottom: 10 };
        let placed = keep_inside(MAIN_CLIENT, 96, Frame::default(), (0, 0), none);
        assert_eq!((placed.width, placed.height), (0, 0));
        let placed = bottom_right(POPUP_CLIENT, 96, Frame::default(), POPUP_MARGIN, none);
        assert_eq!((placed.width, placed.height), (0, 0));
        assert_eq!(physical(i32::MAX, 400), i32::MAX);
    }
}
