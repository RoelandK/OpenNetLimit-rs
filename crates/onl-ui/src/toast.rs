//! The one-line toast beside the tabs: how something the user did turned out.
//!
//! Ported from `NoticeViewModel`: the latest message takes the place of the one before. One that
//! only confirms something leaves by itself after 10 seconds; an error, or one that offers Undo,
//! waits until dismissed. A delete's Undo that another message covered comes back once that
//! message goes, while the undo still works.

use std::time::{Duration, Instant};

/// How long a plain confirmation stays up.
pub const TOAST_SHOWN_FOR: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Toast {
    pub text: String,
    /// Longer wording for the tooltip, when there's more to say than fits.
    pub detail: Option<String>,
    pub is_error: bool,
    /// Offers the Undo button while the undo pipeline has an entry to restore.
    pub has_undo: bool,
}

impl Toast {
    pub fn info(text: impl Into<String>) -> Self {
        Self { text: text.into(), detail: None, is_error: false, has_undo: false }
    }

    pub fn error(text: impl Into<String>) -> Self {
        Self { text: text.into(), detail: None, is_error: true, has_undo: false }
    }

    pub fn with_undo(mut self) -> Self {
        self.has_undo = true;
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

#[derive(Clone, Debug, Default)]
pub struct ToastState {
    current: Option<Toast>,
    covered: Option<Toast>,
    shown_at: Option<Instant>,
}

impl ToastState {
    /// Puts a new toast up. Only the latest delete can be undone, so a new undo toast replaces
    /// everything; another message hides an undo toast but remembers it to bring back later.
    pub fn show(&mut self, toast: Toast, now: Instant) {
        if toast.has_undo {
            self.covered = None;
        } else if self.current.as_ref().is_some_and(|t| t.has_undo) {
            self.covered = self.current.take();
        }
        self.current = Some(toast);
        self.shown_at = Some(now);
    }

    pub fn current(&self) -> Option<&Toast> {
        self.current.as_ref()
    }

    /// Whether the toast should show its Undo button right now.
    pub fn shows_undo(&self, undo_available: bool) -> bool {
        self.current.as_ref().is_some_and(|t| t.has_undo) && undo_available
    }

    /// Whether the current toast stays until dismissed (error, or an undo still to offer).
    pub fn stays(&self, undo_available: bool) -> bool {
        self.current
            .as_ref()
            .is_some_and(|t| t.is_error || (t.has_undo && undo_available))
    }

    /// Takes the line away. A delete's Undo that it covered comes back while that undo still works.
    pub fn dismiss(&mut self, now: Instant, undo_available: bool) {
        self.covered = self.covered.take().filter(|t| t.has_undo && undo_available);
        self.current = self.covered.take();
        self.shown_at = self.current.as_ref().map(|_| now);
    }

    /// Dismisses the current toast only if its Undo button actually did something (so the
    /// outcome message the undo produces can take its place).
    pub fn clear(&mut self, now: Instant, undo_available: bool) {
        self.covered = None;
        self.current = None;
        self.shown_at = None;
        let _ = (now, undo_available);
    }

    /// Advances the auto-dismiss timer; returns true when the toast went away.
    pub fn tick(&mut self, now: Instant, undo_available: bool) -> bool {
        let Some(shown_at) = self.shown_at else { return false };
        let leaves = self.current.is_some() && !self.stays(undo_available)
            && now.duration_since(shown_at) >= TOAST_SHOWN_FOR;
        if leaves {
            self.dismiss(now, undo_available);
            return true;
        }
        false
    }

    /// True when there is anything to draw.
    pub fn is_visible(&self) -> bool {
        self.current.is_some()
    }

    /// Forgets any covered undo, once the undo can't apply anymore.
    pub fn withdraw_undo(&mut self, now: Instant) {
        self.covered = None;
        if self.current.as_ref().is_some_and(|t| t.has_undo) {
            self.current = None;
            self.shown_at = None;
            let _ = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_notice_leaves_by_itself_errors_stay() {
        let start = Instant::now();
        let mut state = ToastState::default();
        state.show(Toast::info("Rule saved"), start);
        assert_eq!(state.current().unwrap().text, "Rule saved");
        assert!(!state.stays(false));
        assert!(!state.tick(start + Duration::from_secs(5), false));
        assert!(state.is_visible());
        assert!(state.tick(start + TOAST_SHOWN_FOR, false));
        assert!(!state.is_visible());

        state.show(Toast::error("Couldn't save"), start);
        assert!(state.stays(false));
        assert!(!state.tick(start + Duration::from_secs(600), false));
        assert!(state.is_visible());
        state.dismiss(start + Duration::from_secs(600), false);
        assert!(!state.is_visible());
    }

    #[test]
    fn undo_notice_stays_while_undo_exists_and_comes_back_after_another_message() {
        let start = Instant::now();
        let mut state = ToastState::default();
        state.show(Toast::info("Deleted steam").with_undo(), start);
        assert!(state.shows_undo(true));
        assert!(state.stays(true));
        assert!(!state.tick(start + Duration::from_secs(60), true), "undo waits for the user");
        // Without an undo entry left it behaves like a plain notice again.
        assert!(!state.stays(false));
        assert!(state.tick(start + TOAST_SHOWN_FOR, false));

        let start = Instant::now();
        state.show(Toast::info("Deleted steam").with_undo(), start);
        state.show(Toast::info("Rule saved"), start + Duration::from_secs(1));
        assert_eq!(state.current().unwrap().text, "Rule saved");
        state.dismiss(start + Duration::from_secs(2), true);
        assert_eq!(state.current().unwrap().text, "Deleted steam");
        assert!(state.shows_undo(true));
        // With the undo no longer available the covered notice doesn't come back.
        state.show(Toast::info("Deleted steam").with_undo(), start);
        state.show(Toast::info("Rule saved"), start);
        state.dismiss(start, false);
        assert!(!state.is_visible());

        // A newer delete replaces the earlier undo notice for good; the newer Undo comes back
        // after another message covered it.
        state.show(Toast::info("Deleted steam").with_undo(), start);
        state.show(Toast::info("Deleted zoom").with_undo(), start);
        state.show(Toast::info("Rule saved"), start);
        state.dismiss(start, true);
        assert_eq!(state.current().unwrap().text, "Deleted zoom");
        assert!(state.shows_undo(true));
    }
}
