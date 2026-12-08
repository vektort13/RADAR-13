//! Native read-only protection, persistence and structured Windows security sensors.
pub mod drivers;
mod eventlog;
mod files;
pub mod launches;
mod native;
mod process_access;
mod runners;
mod snapshots;
pub(crate) use native::local_guard;
pub use runners::{run_access, run_files, run_logs, run_os, run_persistence, run_sysmon};

use super::supervise::{BoardState, RunEnd, SensorContext};
use crate::core::{Input, SensorSignal};
use r13_model::{
    Evidence, Observation, ObservationKind, SecurityCheckState, SecurityEvent, SecurityEventKind, SecurityOrigin,
    SecurityStatus, SourceId,
};
use snapshots::{DiffBook, Item, Snapshot};
use std::collections::{BTreeMap, VecDeque};
use std::sync::mpsc::TrySendError;
use std::time::{Duration, Instant};

const MAX_PENDING: usize = 2048;

#[derive(Default)]
struct Delivery {
    pending: VecDeque<(SourceId, SecurityEvent)>,
    controls: VecDeque<Input>,
    lost: BTreeMap<SourceId, u64>,
    health: BTreeMap<SourceId, Option<String>>,
}
impl Delivery {
    fn events(&mut self, source: SourceId, events: Vec<SecurityEvent>) {
        for e in events {
            if self.pending.len() < MAX_PENDING {
                self.pending.push_back((source, e));
            } else {
                let n = self.lost.entry(source).or_default();
                *n = n.saturating_add(1);
            }
        }
    }
    fn status(&mut self, ctx: &SensorContext, source: SourceId, reason: Option<String>) {
        let previous = self.health.get(&source).cloned();
        let changed = previous.as_ref() != Some(&reason);
        if changed {
            self.health.insert(source, reason.clone());
            if previous.is_none() {
                self.controls.push_back(Input::Sensor { source, signal: SensorSignal::Subscribed });
            }
            if reason.is_none() && matches!(previous, Some(Some(_))) {
                self.controls
                    .push_back(Input::Sensor { source, signal: SensorSignal::Partial { reason: String::new() } });
            }
            match reason {
                Some(reason) => {
                    self.controls
                        .push_back(Input::Sensor { source, signal: SensorSignal::Partial { reason: reason.clone() } });
                    ctx.board.set(source, BoardState::Working { detail: format!("partial: {reason}") });
                }
                None => ctx.board.set(source, BoardState::Working { detail: "native read-only inspection".into() }),
            }
        }
        if self.controls.len() < 64 {
            self.controls.push_back(Input::Sensor { source, signal: SensorSignal::Alive });
        }
    }
    fn flush(&mut self, ctx: &SensorContext) -> bool {
        while let Some(input) = self.controls.pop_front() {
            match ctx.tx.try_send(input) {
                Ok(()) => {}
                Err(TrySendError::Full(input)) => {
                    self.controls.push_front(input);
                    return true;
                }
                Err(TrySendError::Disconnected(_)) => return false,
            }
        }
        while let Some((source, event)) = self.pending.pop_front() {
            let mut now = r13_winsec::clock::now();
            if let Some(reported) = event.reported_utc_ms {
                now.utc_ms = reported;
            }
            let observation = Observation {
                at: now,
                source,
                evidence: if matches!(event.origin, SecurityOrigin::EventLog) {
                    Evidence::Observed
                } else {
                    Evidence::Derived
                },
                kind: ObservationKind::Security { event: event.clone() },
            };
            match ctx.tx.try_send(Input::Sensor { source, signal: SensorSignal::Observation(observation) }) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    self.pending.push_front((source, event));
                    break;
                }
                Err(TrySendError::Disconnected(_)) => return false,
            }
        }
        for (source, total) in &self.lost {
            let _ =
                ctx.tx.try_send(Input::Sensor { source: *source, signal: SensorSignal::EventsLost { total: *total } });
        }
        true
    }
}

fn protection_snapshot(status: &SecurityStatus) -> Snapshot {
    let mut snapshot =
        Snapshot::new("os.protection", SecurityOrigin::RegistrySnapshot, SecurityEventKind::ProtectionChanged);
    for c in &status.checks {
        if matches!(c.state, SecurityCheckState::Unknown | SecurityCheckState::NotApplicable) {
            continue;
        }
        let mut flags = vec![if c.state == SecurityCheckState::Enabled {
            r13_model::SecurityFlag::Enabled
        } else {
            r13_model::SecurityFlag::Disabled
        }];
        if c.id == "defender.exclusions" && c.state == SecurityCheckState::Disabled {
            flags.push(r13_model::SecurityFlag::BroadScope)
        }
        let state = if c.state == SecurityCheckState::Enabled { "enabled" } else { "disabled" };
        snapshot.insert(
            c.id.clone(),
            Item { value: format!("{state};{}", c.value.as_deref().unwrap_or("")), image: None, flags },
        );
    }
    snapshot
}

/// Compatibility entry point for OS protection.
pub fn run(ctx: &SensorContext) -> RunEnd {
    run_os(ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn queue_remains_bounded_and_reports_exact_overflow() {
        let mut d = Delivery::default();
        let e = SecurityEvent::new(SecurityEventKind::LogCleared, "security", SecurityOrigin::EventLog);
        d.events(SourceId::WindowsSecurity, vec![e; MAX_PENDING + 7]);
        assert_eq!(d.pending.len(), MAX_PENDING);
        assert_eq!(d.lost[&SourceId::WindowsSecurity], 7);
    }
    #[test]
    #[ignore = "read-only native security inspection; requires local Windows WMI"]
    fn windows_protection_and_persistence_read_only_smoke() {
        let _com = native::Apartment::new().unwrap();
        let status = native::os_status();
        for check in &status.checks {
            eprintln!("check={} state={:?} reason={:?}", check.id, check.state, check.reason);
        }
        assert!(status.checks.len() >= 12);
        let snap = native::service_snapshot();
        eprintln!("scm items={} errors={:?}", snap.items.len(), snap.errors);
        assert!(!snap.items.is_empty(), "SCM inspection did not deliver an inventory: {:?}", snap.errors);
        let task = native::task_snapshot();
        eprintln!("tasks items={} errors={:?}", task.items.len(), task.errors);
        let wmi = native::wmi_snapshot();
        eprintln!("wmi items={} errors={:?}", wmi.items.len(), wmi.errors);
        assert!(task.items.len() <= snapshots::MAX_ITEMS);
    }
}
