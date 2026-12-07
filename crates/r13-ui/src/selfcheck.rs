//! `--self-check OUT.png`: load the page once, let it render, save a PNG,
//! print one JSON line, exit.
//!
//! # Steps
//!
//! 1. The window is created off-screen (left of the virtual screen) with
//!    `WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE` and shown without activation;
//!    the browser gets `--disable-features=CalculateNativeWinOcclusion` so
//!    it renders although nobody can see it. No instance mutex, no tray, no
//!    settings are written, and the user data folder is a fresh folder in
//!    the OS temporary directory that is deleted at the end.
//! 2. **Ready**: with the bridge, the page's `ready` envelope; in demo mode
//!    (no bridge) the document: after a successful navigation the host asks
//!    every [`DOM_POLL_MS`] (200 ms) whether `document.readyState` is
//!    `complete`, the fonts are loaded and the body has content. Not ready
//!    within [`READY_TIMEOUT_MS`] (30 s) is a failure.
//! 3. **Settle**: the page runs for `--self-check-ms` more (default 1.5 s);
//!    in service mode the link events keep flowing to the page meanwhile.
//! 4. **Report**: a script reads what the page shows (title, address,
//!    whether the bridge is visible, the amount of text, the body's
//!    background colour, the colour scheme, and `window.__r13Probe` if a
//!    test page set it).
//! 5. **Capture**: `CapturePreview` (PNG) into the output file.
//! 6. The JSON line ([`Run::report`]) is printed; the exit code is 0 when
//!    the page was ready, the PNG was written, the page report could be read
//!    and no browser process failed; otherwise 1.
//!
//! Everything is bounded: the whole run ends after `wait + 60 s` whatever
//! happens ([`HARD_LIMIT_EXTRA_MS`]).
//!
//! # What it does not prove
//!
//! * The PNG shows what the browser rendered, not how the window looks on
//!   a screen (title bar, scaling).
//! * Console errors come from the DevTools protocol; messages the browser
//!   does not report there are not seen.

use serde_json::{Value, json};

/// Longest wait for the page to become ready.
pub const READY_TIMEOUT_MS: u64 = 30_000;
/// Interval of the readiness question in demo mode.
pub const DOM_POLL_MS: u64 = 200;
/// The run ends at the latest this long after the settle time.
pub const HARD_LIMIT_EXTRA_MS: u64 = 60_000;
/// Console errors kept.
pub const MAX_CONSOLE_LINES: usize = 20;
/// Posted envelopes kept in the trace (runs of the same kind count as one).
pub const MAX_TRACE: usize = 512;

/// Asks the document whether it has finished loading (JSON `true`/`false`).
pub const DOM_READY_SCRIPT: &str = "(document.readyState === 'complete') && !!document.fonts && \
     (document.fonts.status === 'loaded') && !!document.body && document.body.children.length > 0";

/// Reads what the page shows (JSON text inside a JSON string).
pub const PAGE_REPORT_SCRIPT: &str = "(() => { const b = document.body; return JSON.stringify({ \
     title: document.title, href: location.href, ready_state: document.readyState, \
     bridge_visible: !!(window.chrome && window.chrome.webview), \
     text_chars: b ? b.innerText.length : 0, \
     background: b ? getComputedStyle(b).backgroundColor : null, \
     color_scheme: matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light', \
     probe: (window.__r13Probe === undefined) ? null : window.__r13Probe }); })()";

/// What the window side must do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    PollDom,
    CollectReport,
    Capture,
    Finish,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Loading,
    Settling,
    Collecting,
    Capturing,
    Done,
}

/// One posted envelope kind, with how many came in a row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEntry {
    pub kind: String,
    pub count: u32,
    pub first_ms: u64,
}

/// The state of one self-check run; times are milliseconds since its start.
#[derive(Debug)]
pub struct Run {
    pub wait_ms: u64,
    pub demo: bool,
    phase: Phase,
    navigated: bool,
    dom_pending: bool,
    last_poll_ms: Option<u64>,
    pub ready_source: Option<&'static str>,
    pub ready_ms: Option<u64>,
    pub failures: Vec<String>,
    pub console: Vec<String>,
    pub console_dropped: u64,
    pub trace: Vec<TraceEntry>,
    pub trace_dropped: u64,
    pub page_report: Option<Value>,
    pub png_written: bool,
}

impl Run {
    pub fn new(wait_ms: u64, demo: bool) -> Self {
        Self {
            wait_ms,
            demo,
            phase: Phase::Loading,
            navigated: false,
            dom_pending: false,
            last_poll_ms: None,
            ready_source: None,
            ready_ms: None,
            failures: Vec::new(),
            console: Vec::new(),
            console_dropped: 0,
            trace: Vec::new(),
            trace_dropped: 0,
            page_report: None,
            png_written: false,
        }
    }

    #[cfg(test)]
    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    pub fn fail(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        if !self.failures.contains(&reason) {
            self.failures.push(reason);
        }
    }

    fn become_ready(&mut self, source: &'static str, now: u64) {
        if self.phase == Phase::Loading {
            self.phase = Phase::Settling;
            self.ready_source = Some(source);
            self.ready_ms = Some(now);
        }
    }

    pub fn on_navigation_completed(&mut self, success: bool) {
        if success {
            self.navigated = true;
        } else if !self.navigated {
            // Only the first load decides. Once the page is there, a failed
            // completion is a navigation the guard cancelled (and counted).
            self.fail("navigation failed");
        }
    }

    /// The page sent `ready` through the bridge.
    pub fn on_bridge_ready(&mut self, now: u64) {
        if !self.demo {
            self.become_ready("bridge", now);
        }
    }

    pub fn on_dom_result(&mut self, now: u64, result: Result<String, String>) {
        self.dom_pending = false;
        if matches!(result.as_deref(), Ok("true")) {
            self.become_ready("dom", now);
        }
    }

    pub fn on_console(&mut self, line: String) {
        if self.console.len() < MAX_CONSOLE_LINES {
            self.console.push(line);
        } else {
            self.console_dropped = self.console_dropped.saturating_add(1);
        }
    }

    /// Records one envelope posted to the page.
    pub fn record_post(&mut self, now: u64, json: &str) {
        let kind = envelope_kind(json);
        if let Some(last) = self.trace.last_mut()
            && last.kind == kind
        {
            last.count = last.count.saturating_add(1);
            return;
        }
        if self.trace.len() < MAX_TRACE {
            self.trace.push(TraceEntry { kind, count: 1, first_ms: now });
        } else {
            self.trace_dropped = self.trace_dropped.saturating_add(1);
        }
    }

    /// Timer: what to do now, if anything.
    pub fn on_tick(&mut self, now: u64) -> Option<Step> {
        if self.phase != Phase::Done && now > READY_TIMEOUT_MS + self.wait_ms + HARD_LIMIT_EXTRA_MS {
            self.fail("the self-check did not finish in time");
            self.phase = Phase::Done;
            return Some(Step::Finish);
        }
        match self.phase {
            Phase::Loading if now > READY_TIMEOUT_MS => {
                self.fail("the page did not become ready");
                self.phase = Phase::Collecting;
                Some(Step::CollectReport)
            }
            Phase::Loading => {
                let due = self.last_poll_ms.is_none_or(|last| now.saturating_sub(last) >= DOM_POLL_MS);
                if self.demo && self.navigated && !self.dom_pending && due {
                    self.dom_pending = true;
                    self.last_poll_ms = Some(now);
                    Some(Step::PollDom)
                } else {
                    None
                }
            }
            Phase::Settling if now >= self.ready_ms.unwrap_or(0).saturating_add(self.wait_ms) => {
                self.phase = Phase::Collecting;
                Some(Step::CollectReport)
            }
            Phase::Settling | Phase::Collecting | Phase::Capturing | Phase::Done => None,
        }
    }

    /// The page report arrived (the JSON result of [`PAGE_REPORT_SCRIPT`]).
    pub fn on_report(&mut self, result: Result<String, String>) -> Option<Step> {
        if self.phase != Phase::Collecting {
            return None;
        }
        match result.ok().and_then(|outer| serde_json::from_str::<String>(&outer).ok()) {
            Some(inner) => match serde_json::from_str::<Value>(&inner) {
                Ok(report) => self.page_report = Some(report),
                Err(_) => self.fail("the page report is not JSON"),
            },
            None => self.fail("the page report could not be read"),
        }
        self.phase = Phase::Capturing;
        Some(Step::Capture)
    }

    pub fn on_capture(&mut self, result: Result<(), String>) -> Option<Step> {
        if self.phase != Phase::Capturing {
            return None;
        }
        match result {
            Ok(()) => self.png_written = true,
            Err(error) => self.fail(format!("capture failed: {error}")),
        }
        self.phase = Phase::Done;
        Some(Step::Finish)
    }

    /// Whether the run passed.
    pub fn ok(&self) -> bool {
        self.ready_source.is_some() && self.png_written && self.page_report.is_some() && self.failures.is_empty()
    }

    /// The JSON line; `facts` adds what the window side knows (counters,
    /// hardening steps, capture exclusion …).
    pub fn report(&self, facts: Value) -> Value {
        let trace: Vec<Value> = self
            .trace
            .iter()
            .map(|entry| json!({ "kind": entry.kind, "count": entry.count, "at_ms": entry.first_ms }))
            .collect();
        let mut out = json!({
            "ok": self.ok(),
            "ready": self.ready_source.is_some(),
            "ready_source": self.ready_source,
            "ready_ms": self.ready_ms,
            "png_written": self.png_written,
            "console_errors": self.console,
            "console_errors_dropped": self.console_dropped,
            "page_report": self.page_report,
            "posted": trace,
            "posted_dropped": self.trace_dropped,
            "failures": self.failures,
        });
        if let (Some(target), Value::Object(extra)) = (out.as_object_mut(), facts) {
            for (key, value) in extra {
                target.insert(key, value);
            }
        }
        out
    }
}

/// `hello`, `link:<state>`, `fresh:<reason>`, `msg:<type>` or `?`.
pub fn envelope_kind(json: &str) -> String {
    let Ok(value) = serde_json::from_str::<Value>(json) else {
        return "?".to_string();
    };
    let field = |pointer: &str| value.pointer(pointer).and_then(Value::as_str).unwrap_or("?").to_string();
    match value.get("t").and_then(Value::as_str) {
        Some("hello") => "hello".to_string(),
        Some("link") => format!("link:{}", field("/state")),
        Some("fresh") => format!("fresh:{}", field("/reason")),
        Some("msg") => format!("msg:{}", field("/message/type")),
        _ => "?".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_mode_waits_for_ready_then_settles() {
        let mut run = Run::new(1_500, false);
        run.on_navigation_completed(true);
        assert_eq!(run.on_tick(100), None, "no DOM polling with the bridge");
        run.on_bridge_ready(800);
        assert_eq!(run.on_tick(2_299), None);
        assert_eq!(run.on_tick(2_300), Some(Step::CollectReport));
        let report = serde_json::to_string(&r#"{"title":"RADAR-13"}"#).unwrap();
        assert_eq!(run.on_report(Ok(report)), Some(Step::Capture));
        assert_eq!(run.on_capture(Ok(())), Some(Step::Finish));
        assert!(run.ok() && run.is_done());
        let out = run.report(json!({ "png": "x.png" }));
        assert_eq!(out["ready_source"], "bridge");
        assert_eq!(out["page_report"]["title"], "RADAR-13");
        assert_eq!(out["png"], "x.png");
    }

    #[test]
    fn demo_mode_polls_the_document() {
        let mut run = Run::new(0, true);
        assert_eq!(run.on_tick(100), None, "not before the navigation completed");
        run.on_bridge_ready(150);
        assert_eq!(run.ready_source, None, "a bridge ready does not count in demo mode");
        run.on_navigation_completed(true);
        assert_eq!(run.on_tick(200), Some(Step::PollDom));
        assert_eq!(run.on_tick(500), None, "one question at a time");
        run.on_dom_result(520, Ok("false".to_string()));
        assert_eq!(run.on_tick(520), Some(Step::PollDom));
        run.on_dom_result(600, Ok("true".to_string()));
        assert_eq!(run.ready_source, Some("dom"));
        assert_eq!(run.on_tick(600), Some(Step::CollectReport));
    }

    #[test]
    fn only_the_first_load_can_fail_the_navigation() {
        let mut failed = Run::new(0, false);
        failed.on_navigation_completed(false);
        assert_eq!(failed.failures, ["navigation failed"]);

        let mut loaded = Run::new(0, false);
        loaded.on_navigation_completed(true);
        loaded.on_navigation_completed(false);
        assert!(loaded.failures.is_empty(), "a cancelled navigation later is not a failure");
    }

    #[test]
    fn failures_are_reported() {
        let mut run = Run::new(0, false);
        assert_eq!(run.on_tick(READY_TIMEOUT_MS + 1), Some(Step::CollectReport));
        assert_eq!(run.on_report(Err("gone".to_string())), Some(Step::Capture));
        assert_eq!(run.on_capture(Err("no".to_string())), Some(Step::Finish));
        assert!(!run.ok());
        assert_eq!(run.failures.len(), 3, "{:?}", run.failures);

        let mut stuck = Run::new(1_000, false);
        stuck.on_bridge_ready(10);
        stuck.on_tick(2_000);
        assert_eq!(stuck.on_tick(READY_TIMEOUT_MS + 1_000 + HARD_LIMIT_EXTRA_MS + 1), Some(Step::Finish));
        assert!(stuck.is_done() && !stuck.ok());
    }

    #[test]
    fn trace_merges_runs_and_is_capped() {
        let mut run = Run::new(0, false);
        run.record_post(1, r#"{"t":"hello"}"#);
        run.record_post(2, r#"{"t":"fresh","reason":"ok"}"#);
        run.record_post(3, r#"{"t":"fresh","reason":"ok"}"#);
        run.record_post(4, r#"{"t":"msg","message":{"type":"event"}}"#);
        run.record_post(5, "not json");
        let kinds: Vec<(&str, u32)> = run.trace.iter().map(|e| (e.kind.as_str(), e.count)).collect();
        assert_eq!(kinds, [("hello", 1), ("fresh:ok", 2), ("msg:event", 1), ("?", 1)]);
        for index in 0..(MAX_TRACE * 2) {
            run.record_post(10, if index % 2 == 0 { r#"{"t":"hello"}"# } else { r#"{"t":"link","state":"lost"}"# });
        }
        assert_eq!(run.trace.len(), MAX_TRACE);
        assert!(run.trace_dropped > 0);
    }

    #[test]
    fn console_lines_are_capped() {
        let mut run = Run::new(0, false);
        for index in 0..(MAX_CONSOLE_LINES + 3) {
            run.on_console(format!("e{index}"));
        }
        assert_eq!(run.console.len(), MAX_CONSOLE_LINES);
        assert_eq!(run.console_dropped, 3);
    }
}
