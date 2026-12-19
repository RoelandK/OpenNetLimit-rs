//! Window sizing rules ported from `WindowFit.cs`: keep the window inside the work area it opens
//! on, and let the live chart step aside on short screens so the app list keeps room for its rows.

/// The size and minimum size a window gets on a work area of the given size.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Fitted {
    pub width: f64,
    pub height: f64,
    pub min_width: f64,
    pub min_height: f64,
}

/// Shrinks the size, and the minimum size with it, to the work area. A size that already fits is
/// left alone, and an empty work area (zero or negative) changes nothing.
pub fn fit(width: f64, height: f64, min_width: f64, min_height: f64, work_width: f64, work_height: f64) -> Fitted {
    if work_width <= 0.0 || work_height <= 0.0 {
        return Fitted { width, height, min_width, min_height };
    }
    Fitted {
        width: width.min(work_width),
        height: height.min(work_height),
        min_width: min_width.min(work_width),
        min_height: min_height.min(work_height),
    }
}

/// The Real-time tab's row of stat cards, its margin included.
pub const STAT_CARDS_HEIGHT: f64 = 104.0;
/// The least the live chart gets when it shows, its margin included.
pub const CHART_MIN_HEIGHT: f64 = 160.0;
/// What the Applications card needs for its header, column headings and five apps.
pub const APP_LIST_MIN_HEIGHT: f64 = 315.0;

/// Whether a Real-time tab this tall has room for the live chart as well as five apps.
pub fn shows_chart(realtime_height: f64) -> bool {
    realtime_height >= STAT_CARDS_HEIGHT + CHART_MIN_HEIGHT + APP_LIST_MIN_HEIGHT
}

pub const DEFAULT_WIDTH: f32 = 1120.0;
pub const DEFAULT_HEIGHT: f32 = 860.0;
pub const MIN_WIDTH: f32 = 860.0;
pub const MIN_HEIGHT: f32 = 560.0;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fits_window_to_1080p_at_150_percent() {
        let f = fit(1120.0, 860.0, 980.0, 680.0, 1280.0, 690.0);
        assert_eq!(f, Fitted { width: 1120.0, height: 690.0, min_width: 980.0, min_height: 680.0 });
    }

    #[test]
    fn lowers_minimum_on_screens_shorter_than_it() {
        // 1366x768 at 125%: about 1093x582 once the taskbar is off it. The width shrinks too.
        let f = fit(1120.0, 860.0, 980.0, 680.0, 1093.0, 582.0);
        assert_eq!(f, Fitted { width: 1093.0, height: 582.0, min_width: 980.0, min_height: 582.0 });
        let f = fit(1120.0, 860.0, 980.0, 680.0, 900.0, 1000.0);
        assert_eq!(f, Fitted { width: 900.0, height: 860.0, min_width: 900.0, min_height: 680.0 });
    }

    #[test]
    fn keeps_designed_size_when_there_is_room_and_ignores_missing_area() {
        let f = fit(1120.0, 860.0, 980.0, 680.0, 2560.0, 1400.0);
        assert_eq!(f, Fitted { width: 1120.0, height: 860.0, min_width: 980.0, min_height: 680.0 });
        let f = fit(1120.0, 860.0, 980.0, 680.0, 0.0, 0.0);
        assert_eq!(f, Fitted { width: 1120.0, height: 860.0, min_width: 980.0, min_height: 680.0 });
    }

    #[test]
    fn chart_steps_aside_on_short_tabs() {
        assert!(shows_chart(610.0));
        assert!(!shows_chart(400.0));
    }
}
