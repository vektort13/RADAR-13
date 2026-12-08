//! One native sound source for the main window, prompts and notification area.
//!
//! Only verified, live pipe pushes are considered. A connection starts at the
//! Welcome's journal sequence, so replayed questions and history stay silent.
//! Qualifying records are consumed even while muted, stale or rate-limited;
//! enabling sound never replays old alerts. Memory and work are bounded.
//!
//! Playback uses a fixed embedded PCM wave, never a path from the page/service.
//! `SND_ASYNC | SND_MEMORY` returns without waiting and requires the bytes to
//! outlive playback; the buffer below is static and aligned. Muting calls
//! `PlaySoundW(NULL, NULL, 0)` to stop the current sound immediately.
//! https://learn.microsoft.com/previous-versions/dd743680(v=vs.85)

use std::collections::BTreeSet;

use r13_journal::freshness::DEFAULT_STALE_AFTER_MS;
use r13_model::{BootId, Heartbeat, LinkFreshness, RecordBody, RiskLevel, ServerMessage};

use crate::bridge::LinkState;
use crate::link::{Audience, HostEvent};

/// One alert per burst; skipped alerts are not queued for later playback.
const ALERT_GAP_MS: u64 = 5_000;
const PREVIEW_GAP_MS: u64 = 1_000;
/// Old entries are discarded behind a sequence floor, so they cannot replay.
const MAX_SEEN_ALERTS: usize = 256;

#[derive(Debug, PartialEq, Eq)]
struct Identity {
    boot: BootId,
    generation: u64,
}

impl Identity {
    fn of(heartbeat: &Heartbeat) -> Self {
        Self { boot: heartbeat.boot.clone(), generation: heartbeat.generation }
    }
}

/// Policy only: no clock reads, threads or audio API calls.
#[derive(Debug)]
pub(crate) struct AlertGate {
    enabled: bool,
    connected: bool,
    identity: Option<Identity>,
    floor: u64,
    seen: BTreeSet<u64>,
    fresh: Option<(u64, u64)>,
    last_alert: Option<u64>,
    last_preview: Option<u64>,
}

impl AlertGate {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            connected: false,
            identity: None,
            floor: 0,
            seen: BTreeSet::new(),
            fresh: None,
            last_alert: None,
            last_preview: None,
        }
    }

    fn baseline(&mut self, heartbeat: &Heartbeat) {
        self.identity = Some(Identity::of(heartbeat));
        self.floor = heartbeat.journal_seq;
        self.seen.clear();
    }

    pub(crate) fn is_fresh(&self, now: u64) -> bool {
        self.connected
            && self.fresh.is_some_and(|(observed, age)| {
                now >= observed && age.saturating_add(now.saturating_sub(observed)) <= DEFAULT_STALE_AFTER_MS
            })
    }

    #[cfg(test)]
    pub(crate) fn observe(&mut self, event: &HostEvent, now: u64) -> bool {
        self.observe_muted(event, now, false)
    }

    pub(crate) fn observe_muted(&mut self, event: &HostEvent, now: u64, muted: bool) -> bool {
        let message = match event {
            HostEvent::Link(update) => {
                self.connected = update.state == LinkState::Connected;
                self.fresh = None;
                if !self.connected {
                    self.identity = None;
                    self.seen.clear();
                }
                return false;
            }
            HostEvent::Fresh(summary) => {
                self.fresh = (self.connected && summary.fresh && summary.reason == LinkFreshness::Ok)
                    .then_some((now, summary.age_ms.unwrap_or(DEFAULT_STALE_AFTER_MS + 1)));
                return false;
            }
            HostEvent::Message { message, to: Audience::All } if self.connected => message,
            HostEvent::Message { .. } => return false,
        };
        let seq = match message {
            ServerMessage::Welcome { heartbeat, .. } => {
                self.baseline(heartbeat);
                self.fresh = None;
                return false;
            }
            ServerMessage::Status { heartbeat, .. } | ServerMessage::Heartbeat { heartbeat } => {
                if self.identity.as_ref() != Some(&Identity::of(heartbeat)) {
                    self.baseline(heartbeat);
                    self.fresh = None;
                }
                // Same-generation heartbeats never move the baseline: a live
                // event can arrive after the heartbeat that already counts it.
                return false;
            }
            ServerMessage::Event { record }
                if self.identity.as_ref().is_some_and(|identity| {
                    identity.boot == record.boot && identity.generation == record.generation
                }) && matches!(&record.body, RecordBody::Observation { risk: Some(risk), .. }
                    if risk.level == RiskLevel::Suspicious)
                    && !matches!(&record.body, RecordBody::Observation { observation, .. }
                        if matches!(&observation.kind, r13_model::ObservationKind::Security { event } if !event.notify)) =>
            {
                record.seq
            }
            ServerMessage::Prompt { prompt }
                if self.identity.is_some()
                    && prompt.risk.as_ref().is_some_and(|risk| risk.level >= RiskLevel::Attention) =>
            {
                prompt.seq
            }
            _ => return false,
        };
        if seq <= self.floor || !self.seen.insert(seq) {
            return false;
        }
        while self.seen.len() > MAX_SEEN_ALERTS {
            if let Some(oldest) = self.seen.pop_first() {
                self.floor = self.floor.max(oldest);
            }
        }
        let fresh = self.is_fresh(now);
        if muted
            || !self.enabled
            || !fresh
            || self.last_alert.is_some_and(|last| now.saturating_sub(last) < ALERT_GAP_MS)
        {
            return false;
        }
        self.last_alert = Some(now);
        true
    }

    fn preview(&mut self, now: u64) -> bool {
        if !self.enabled || self.last_preview.is_some_and(|last| now.saturating_sub(last) < PREVIEW_GAP_MS) {
            return false;
        }
        self.last_preview = Some(now);
        true
    }
}

/// Host-owned sound policy and playback. No WebView autoplay permissions are
/// needed, and opening a second page cannot create a second audio source.
#[derive(Debug)]
pub struct AlertSounds {
    gate: AlertGate,
    runtime_allowed: bool,
    requests: u64,
    played: u64,
    failures: u64,
}

impl AlertSounds {
    pub fn new(enabled: bool, runtime_allowed: bool) -> Self {
        Self { gate: AlertGate::new(enabled), runtime_allowed, requests: 0, played: 0, failures: 0 }
    }

    pub fn observe(&mut self, event: &HostEvent, now: u64) {
        self.observe_muted(event, now, false);
    }

    pub fn observe_muted(&mut self, event: &HostEvent, now: u64, muted: bool) {
        // Always consume the live sequence, including during an exception.
        // Removing an exception cannot replay a previously silenced alert.
        if self.gate.observe_muted(event, now, muted) {
            self.play();
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.gate.enabled = enabled;
        if !enabled {
            self.stop();
        }
    }

    pub fn preview(&mut self, now: u64) {
        if self.gate.preview(now) {
            self.play();
        }
    }

    fn play(&mut self) {
        if !self.runtime_allowed {
            return;
        }
        self.requests = self.requests.saturating_add(1);
        if play_wave() {
            self.played = self.played.saturating_add(1);
        } else {
            // Device unavailable/muted by Windows: no fallback beep, retry,
            // error dialog or impact on detection and decision processing.
            self.failures = self.failures.saturating_add(1);
        }
    }

    pub fn stop(&self) {
        if self.runtime_allowed {
            stop_wave();
        }
    }

    pub fn report(&self) -> serde_json::Value {
        serde_json::json!({
            "enabled": self.gate.enabled,
            "runtime_allowed": self.runtime_allowed,
            "requests": self.requests,
            "played": self.played,
            "failures": self.failures,
        })
    }
}

#[repr(align(4))]
struct Wave<const N: usize>([u8; N]);

static ALERT_WAVE: Wave<{ include_bytes!("../assets/threat-alert.wav").len() }> =
    Wave(*include_bytes!("../assets/threat-alert.wav"));

#[cfg(not(test))]
fn play_wave() -> bool {
    use windows::Win32::Media::Audio::{PlaySoundW, SND_ASYNC, SND_MEMORY, SND_NODEFAULT, SND_SENTRY};
    // SAFETY: SND_MEMORY treats the pointer as a complete WAVE image. The
    // aligned, embedded bytes live for the entire process, including playback.
    unsafe {
        PlaySoundW(
            windows::core::PCWSTR(ALERT_WAVE.0.as_ptr().cast()),
            None,
            SND_ASYNC | SND_MEMORY | SND_NODEFAULT | SND_SENTRY,
        )
        .as_bool()
    }
}

#[cfg(not(test))]
fn stop_wave() {
    use windows::Win32::Media::Audio::{PlaySoundW, SND_FLAGS};
    // SAFETY: NULL with no flags stops only this process's asynchronous sound.
    let _ = unsafe { PlaySoundW(windows::core::PCWSTR::null(), None, SND_FLAGS(0)) };
}

// Automated tests exercise the exact playback-request path without touching
// an audio device. Integration/self-check runs have runtime_allowed = false.
#[cfg(test)]
fn play_wave() -> bool {
    true
}

#[cfg(test)]
fn stop_wave() {}

#[cfg(test)]
mod tests;
