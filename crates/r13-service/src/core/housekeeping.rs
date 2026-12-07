//! What happens every second, and at shutdown.
//!
//! # The tick, in order
//!
//! 1. The health monitor ages its sources (stale sources, overdue
//!    self-tests); its transitions and closed gaps are journaled. The
//!    process sensor's own state is looked at for the proof of table
//!    attributions (`super::procs`, *What an answer does not prove*).
//! 2. The clipboard normaliser releases the records whose burst ended before
//!    the watermark `now - RECOMMENDED_TICK_LAG` (3 s: ETW delivers real-time
//!    events up to 1–2 s late).
//! 3. Observations that waited [`super::IDENTITY_WAIT_MS`] for an identity
//!    are journaled with what is known (a path-only identity, signature
//!    unknown, or none); a network attempt that waited as long for its
//!    process is attributed if exactly one instance of its image is known
//!    by now, and journaled with `process: None` otherwise.
//! 4. Observations the flood limiter dropped are journaled as one
//!    `CoverageGap` per source and quiet period; idle budgets are forgotten.
//!    (Each drop has already made its source `partial` for the freshness
//!    window when it happened: `super::flood`.)
//! 5. Self-tests that are due are started; overdue ones fail.
//! 6. Rules whose term ended are removed: `RuleExpired` is journaled, the
//!    policy persisted, the block list recomputed.
//! 7. Prompts that expired are closed (`PromptClosed { expired }`).
//! 8. Every [`CHECKPOINT_INTERVAL_MS`] a checkpoint record is appended.
//! 9. Retention, at the first tick, then every [`PRUNE_INTERVAL_MS`] (one
//!    hour), and at the first tick after [`PRUNE_EVERY_RECORDS`] records
//!    were appended since the last run (so that a flood of records cannot
//!    grow the journal for an hour unchecked): while the stored journal is
//!    larger than [`MAX_JOURNAL_BYTES`] (1 GiB), whole segments are
//!    removed, oldest first, never the newest one and never the one holding
//!    the newest checkpoint ([`super::RecordSink::prune`]). When anything
//!    was removed, `JournalPruned` is journaled with the sequence numbers
//!    removed and the first kept record's number and hash, from which the
//!    chain verifies; that holds too for a run that stopped on an error
//!    after removing segments (`PruneReport::stopped_by`), which is also
//!    counted (`CoreStats::prune_errors`). A run refused or failed before
//!    any removal is counted and journals nothing; the next run is due as
//!    above. Nothing is removed without a record unless the record's own
//!    append failed. There is no floor of free disk space: a full disk
//!    makes appends fail, which the journal's health reports. When
//!    the prune removed the record the history knew as the journal start,
//!    the first kept record is read back and becomes the start
//!    (`Activity.journal_start`); a failed read is counted
//!    (`CoreStats::source_errors`) and leaves the start unknown.
//! 10. The process table forgets instances that exited long enough ago.
//! 11. Minutes of inbound drops that ended at least
//!     [`super::SUMMARY_GRACE_MS`] ago are journaled as `InboundSummary`
//!     (see the `inbound` module).
//! 12. Clients that connected [`super::HELLO_TIMEOUT_MS`] or longer ago and
//!     have not had a `Hello` accepted are forgotten and disconnected
//!     ([`super::DisconnectReason::HelloTimeout`]), in id order; nothing is
//!     sent to them.
//! 13. Every greeted client gets a `Heartbeat`; all of them carry the same,
//!     newly numbered beat.
//!
//! # Shutdown, in order
//!
//! The normaliser is flushed, held observations are journaled, dropped
//! observations are reported, every open minute of inbound drops is
//! journaled as `InboundSummary`, open prompts are withdrawn
//! (`PromptClosed { withdrawn }`), `ServiceStop` is journaled with the code
//! of the [`super::StopReason`] (one of `reason::SERVICE_STOP_*`, nothing
//! else), the policy is persisted, and [`super::Effect::Stop`] ends the list.
//! Every later input is ignored.

use r13_etw::clipboard::RECOMMENDED_TICK_LAG;
use r13_journal::PageLimit;
use r13_model::{JournalRecord, JournalStart, RecordBody, ServerMessage, Timestamp, unix_ms_to_filetime};

use super::io::{DisconnectReason, Effect, StopReason};
use super::{Core, send};

/// Interval between periodic checkpoint records (15 minutes, monotonic clock).
pub const CHECKPOINT_INTERVAL_MS: u64 = 15 * 60 * 1000;
/// Size above which retention removes the oldest journal segments: 1 GiB.
/// A choice, not a measurement (a setting is planned); at a few hundred
/// bytes per record it keeps millions of records.
pub const MAX_JOURNAL_BYTES: u64 = 1 << 30;
/// Retention runs this often (one hour, monotonic clock), at the first tick
/// of a run, and sooner after [`PRUNE_EVERY_RECORDS`] appended records.
pub const PRUNE_INTERVAL_MS: u64 = 60 * 60 * 1000;
/// Retention also runs at the first tick after this many records were
/// appended since it last ran (65 536). A choice, not a measurement: at
/// about a kilobyte per record, the journal grows by at most some 64 MiB
/// beyond [`MAX_JOURNAL_BYTES`] between two runs, however fast records come.
pub const PRUNE_EVERY_RECORDS: u64 = 1 << 16;
/// Largest number of sessions kept from one WTS snapshot; sessions with the
/// highest ids are left out.
pub const MAX_SESSIONS: usize = 256;
/// A gap since the start of the service shorter than this is not journaled:
/// every source is "not subscribed" for a moment while the runtime starts
/// it. Longer start-up gaps are journaled as `CoverageGap`.
pub const START_GAP_IGNORE_MS: i64 = 5_000;

const NS_PER_MS: u64 = 1_000_000;

impl Core {
    pub(super) fn on_tick(&mut self, now: Timestamp, fx: &mut Vec<Effect>) {
        // 1.
        let events = self.monitor.tick(now);
        self.apply_health(events, now, fx);
        self.note_process_sensor(now);
        // 2.
        let watermark = unix_ms_to_filetime(now.utc_ms).saturating_sub(RECOMMENDED_TICK_LAG);
        let mut released = Vec::new();
        self.normalizer.tick(watermark, &mut released);
        for observation in released {
            self.on_observation(observation, false, now, fx);
        }
        // 3.
        for held in self.pending.expired(now.mono_ns) {
            self.release(held, None, now, fx);
        }
        // 4.
        for report in self.flood.reports(now.utc_ms, false) {
            self.journal_flood(report, now, fx);
        }
        self.flood.forget_idle(now.mono_ns);
        // 5.
        let tests = self.selftests.tick(now.mono_ns);
        self.apply_tests(tests, now, fx);
        // 6.
        if let Ok(changes) = self.store.expire(now.utc_ms, &self.config.boot) {
            self.policy_changed(changes, now, fx);
        }
        // 7.
        self.sweep_prompts(now, fx);
        // 8.
        if now.mono_ns.saturating_sub(self.last_checkpoint_mono_ns) >= CHECKPOINT_INTERVAL_MS * NS_PER_MS {
            self.last_checkpoint_mono_ns = now.mono_ns;
            match self.sink.checkpoint(now, self.store.version()) {
                Ok(Some(record)) => {
                    self.after_append(&record, fx);
                }
                Ok(None) => {}
                Err(error) => self.journal_error(&error, now),
            }
        }
        // 9.
        let prune_due = self
            .last_prune_mono_ns
            .is_none_or(|last| now.mono_ns.saturating_sub(last) >= PRUNE_INTERVAL_MS * NS_PER_MS)
            || self.appended_since_prune >= PRUNE_EVERY_RECORDS;
        if prune_due {
            self.last_prune_mono_ns = Some(now.mono_ns);
            self.appended_since_prune = 0;
            self.prune_journal(now, fx);
        }
        // 10.
        self.processes.prune(now.mono_ns);
        // 11.
        self.flush_inbound(now, false, fx);
        // 12.
        for client in self.clients.hello_overdue(now.mono_ns) {
            self.drop_client(client);
            fx.push(Effect::Disconnect { client, reason: DisconnectReason::HelloTimeout });
        }
        // 13.
        if self.clients.iter().any(|(_, client)| client.greeted) {
            let heartbeat = self.heartbeat(now);
            let greeted: Vec<_> = self.clients.iter().filter(|(_, c)| c.greeted).map(|(id, _)| id).collect();
            for client in greeted {
                send(fx, client, ServerMessage::Heartbeat { heartbeat: heartbeat.clone() });
            }
        }
    }

    /// Step 9: retention, and the record of what it removed.
    fn prune_journal(&mut self, now: Timestamp, fx: &mut Vec<Effect>) {
        let report = match self.sink.prune(MAX_JOURNAL_BYTES) {
            Ok(Some(report)) if report.deleted_segments > 0 => report,
            Ok(_) => return,
            Err(_) => {
                self.stats.prune_errors = self.stats.prune_errors.saturating_add(1);
                return;
            }
        };
        self.stats.journal_prunes = self.stats.journal_prunes.saturating_add(1);
        // A run that stopped after removing segments: what it removed is
        // journaled, and the stop is counted.
        if report.stopped_by.is_some() {
            self.stats.prune_errors = self.stats.prune_errors.saturating_add(1);
        }
        let (from_seq, to_seq) = report.removed_seqs.unwrap_or_default();
        let (first_kept_seq, first_kept_hash) = match report.first_kept {
            Some(anchor) => (Some(anchor.seq), Some(anchor.hash)),
            None => (None, None),
        };
        let body = RecordBody::JournalPruned {
            from_seq,
            to_seq,
            segments: u64::try_from(report.deleted_segments).unwrap_or(u64::MAX),
            bytes: report.deleted_bytes,
            first_kept_seq,
            first_kept_hash,
        };
        self.journal(body, now, fx);
        // The activity chart's journal start is now the first kept record.
        if self.history.journal_start().is_none()
            && let Some(seq) = first_kept_seq
        {
            let mut only = |record: &JournalRecord| record.seq == seq;
            match self.source.page(Some(seq.saturating_add(1)), PageLimit::records(1), &mut only) {
                Ok(page) => {
                    if let Some(first) = page.records.first() {
                        self.history.set_journal_start(JournalStart { seq, utc_ms: first.at.utc_ms });
                    }
                }
                Err(_) => self.stats.source_errors = self.stats.source_errors.saturating_add(1),
            }
        }
    }

    pub(super) fn on_shutdown(&mut self, reason: StopReason, now: Timestamp, fx: &mut Vec<Effect>) {
        let mut released = Vec::new();
        self.normalizer.flush(&mut released);
        for observation in released {
            self.on_observation(observation, false, now, fx);
        }
        for held in self.pending.drain() {
            self.release(held, None, now, fx);
        }
        for report in self.flood.reports(now.utc_ms, true) {
            self.journal_flood(report, now, fx);
        }
        self.flush_inbound(now, true, fx);
        self.sweep_prompts(now, fx);
        self.withdraw_all(fx);
        self.journal(RecordBody::ServiceStop { reason: reason.code().to_string() }, now, fx);
        self.persist_policy(fx);
        self.stopped = true;
        fx.push(Effect::Stop);
    }
}

#[cfg(test)]
mod tests {
    use super::StopReason;
    use r13_model::reason;

    #[test]
    fn stop_reasons_are_the_model_codes_and_known() {
        let codes: Vec<&str> = StopReason::ALL.iter().map(|stop| stop.code()).collect();
        assert_eq!(
            codes,
            vec![
                reason::SERVICE_STOP_REQUESTED,
                reason::SERVICE_STOP_CONSOLE,
                reason::SERVICE_STOP_SCM,
                reason::SERVICE_STOP_SYSTEM_SHUTDOWN,
                reason::SERVICE_STOP_FATAL,
            ]
        );
        assert!(codes.iter().all(|code| reason::ALL.contains(code)));
    }
}
