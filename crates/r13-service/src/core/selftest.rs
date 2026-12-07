//! Self-test scheduling and canary recognition.
//!
//! # Schedule
//!
//! For every sensor in `StartConfig::selftest_sources`:
//!
//! 1. Right after the sensor reports `Subscribed`, a self-test is due (the
//!    health monitor calls a freshly subscribed sensor `Working` only until
//!    its freshness window passes without a passed self-test).
//! 2. Then one every [`SELFTEST_INTERVAL_MS`] = 60 s after the previous one
//!    ended, matching the health monitor's default interval (60 s, plus 15 s
//!    grace). `StartConfig::selftest_interval_ms` replaces the 60 s (the
//!    developer console's `--selftest-interval-s`); the health monitor is
//!    configured with the same interval.
//! 3. At most one test per sensor is in flight. A test fails when
//!    * the runtime does not report the canary within
//!      [`SELFTEST_REPORT_TIMEOUT_MS`] = 20 s of the request (the clipboard
//!      canary starts a child process and waits for it), or
//!    * the runtime reports the canary performed, and no matching event
//!      arrives within [`SELFTEST_DELIVERY_MS`] = 6 s. A real-time ETW
//!      session delivers 1–2 s after the action (flush timer 1 s); 6 s
//!      leaves room for a loaded machine without letting a dead sensor look
//!      alive for long.
//! 4. A failed or stopped sensor cancels its test; nothing is scheduled until
//!    it is subscribed again.
//!
//! # Canaries
//!
//! A process instance is a canary when it is the service itself, when the
//! runtime named it in a self-test report (remembered for
//! [`CANARY_RETENTION_MS`] = 120 s, at most [`MAX_CANARIES`] = 64), or when
//! the process table says that the service created it. Observations of
//! canaries are never journaled as user events: a matching one passes the
//! sensor's test, the others are dropped.
//!
//! A matching event: for the clipboard sensor any clipboard call or record
//! of a canary; for the keyboard sensor a raw-input registration of a canary
//! (the canary removes a keyboard registration it does not have). Other
//! sensors are tested by `Verified` reports only.

use std::collections::VecDeque;

use r13_model::{ObservationKind, ProcessKey, SourceId};

use super::io::SelfTestReport;

/// Time between the end of one self-test and the start of the next.
pub const SELFTEST_INTERVAL_MS: u64 = 60_000;
/// Longest wait for the runtime's report of a canary.
pub const SELFTEST_REPORT_TIMEOUT_MS: u64 = 20_000;
/// Longest wait for the event of a performed canary.
pub const SELFTEST_DELIVERY_MS: u64 = 6_000;
/// How long a reported canary stays recognised.
pub const CANARY_RETENTION_MS: u64 = 120_000;
/// Largest number of reported canaries remembered.
pub const MAX_CANARIES: usize = 64;

const NS_PER_MS: u64 = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
struct InFlight {
    test: u64,
    requested_mono_ns: u64,
    performed_mono_ns: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SensorTests {
    expected: bool,
    subscribed: bool,
    in_flight: Option<InFlight>,
    last_end_mono_ns: Option<u64>,
}

/// A decision of the scheduler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestEvent {
    /// Ask the runtime to run test `test` for `source`.
    Run {
        /// The sensor.
        source: SourceId,
        /// Test id.
        test: u64,
    },
    /// A test ended.
    Result {
        /// The sensor.
        source: SourceId,
        /// Whether it passed.
        passed: bool,
    },
}

/// See the [module documentation](self).
#[derive(Clone, Debug)]
pub struct SelfTests {
    service: ProcessKey,
    sensors: [SensorTests; SourceId::ALL.len()],
    canaries: VecDeque<(ProcessKey, u64)>,
    next_test: u64,
    interval_ms: u64,
}

impl SelfTests {
    /// Tests for `expected` sensors; `service` is the service's own process.
    /// `interval_ms` is the time between tests; 0 selects
    /// [`SELFTEST_INTERVAL_MS`].
    pub fn new(service: ProcessKey, expected: &[SourceId], interval_ms: u64) -> Self {
        let mut sensors: [SensorTests; SourceId::ALL.len()] = Default::default();
        for source in expected {
            if let Some(sensor) = sensors.get_mut(source.index()) {
                sensor.expected = true;
            }
        }
        let interval_ms = if interval_ms == 0 { SELFTEST_INTERVAL_MS } else { interval_ms };
        Self { service, sensors, canaries: VecDeque::new(), next_test: 1, interval_ms }
    }

    /// The time between tests in milliseconds.
    pub fn interval_ms(&self) -> u64 {
        self.interval_ms
    }

    /// The sensor was subscribed: a test is due now.
    pub fn subscribed(&mut self, source: SourceId, now_mono_ns: u64) -> Vec<TestEvent> {
        let Some(sensor) = self.sensors.get_mut(source.index()) else { return Vec::new() };
        sensor.subscribed = true;
        sensor.in_flight = None;
        sensor.last_end_mono_ns = None;
        self.due(now_mono_ns)
    }

    /// The sensor failed or stopped: its test is cancelled.
    pub fn unsubscribed(&mut self, source: SourceId) {
        if let Some(sensor) = self.sensors.get_mut(source.index()) {
            sensor.subscribed = false;
            sensor.in_flight = None;
        }
    }

    /// The runtime's report for test `test`.
    pub fn report(
        &mut self,
        source: SourceId,
        test: u64,
        canaries: &[ProcessKey],
        report: &SelfTestReport,
        now_mono_ns: u64,
    ) -> Vec<TestEvent> {
        for canary in canaries.iter().filter(|k| k.is_exact()) {
            self.canaries.retain(|(known, _)| known != canary);
            self.canaries.push_back((*canary, now_mono_ns));
            while self.canaries.len() > MAX_CANARIES {
                self.canaries.pop_front();
            }
        }
        let Some(sensor) = self.sensors.get_mut(source.index()) else { return Vec::new() };
        let Some(flight) = sensor.in_flight.as_mut().filter(|f| f.test == test) else { return Vec::new() };
        match report {
            SelfTestReport::Performed => {
                flight.performed_mono_ns.get_or_insert(now_mono_ns);
                Vec::new()
            }
            SelfTestReport::ActionFailed { .. } => self.end(source, false, now_mono_ns),
            SelfTestReport::Verified { passed } => self.end(source, *passed, now_mono_ns),
        }
    }

    fn end(&mut self, source: SourceId, passed: bool, now_mono_ns: u64) -> Vec<TestEvent> {
        let Some(sensor) = self.sensors.get_mut(source.index()) else { return Vec::new() };
        if sensor.in_flight.take().is_none() {
            return Vec::new();
        }
        sensor.last_end_mono_ns = Some(now_mono_ns);
        vec![TestEvent::Result { source, passed }]
    }

    /// Whether `process` is a canary. `created_by_service` is the process
    /// table's answer to "did the service create it?".
    pub fn is_canary(&self, process: &ProcessKey, created_by_service: bool) -> bool {
        process.is_exact()
            && (*process == self.service || created_by_service || self.canaries.iter().any(|(k, _)| k == process))
    }

    /// The service's own process.
    pub fn service(&self) -> ProcessKey {
        self.service
    }

    /// A canary of `source` was seen doing what the test does: the test
    /// passes if one is in flight. `kind` is `None` for a raw clipboard call.
    pub fn canary_seen(
        &mut self,
        source: SourceId,
        kind: Option<&ObservationKind>,
        now_mono_ns: u64,
    ) -> Vec<TestEvent> {
        let matches = match source {
            SourceId::Win32kClipboard => matches!(
                kind,
                None | Some(ObservationKind::ClipboardRead { .. } | ObservationKind::ClipboardWrite { .. })
            ),
            SourceId::Win32kKeyboard => matches!(kind, Some(ObservationKind::RawInputRegistration { .. })),
            _ => false,
        };
        if matches { self.end(source, true, now_mono_ns) } else { Vec::new() }
    }

    /// Deadlines and the schedule at `now_mono_ns`.
    pub fn tick(&mut self, now_mono_ns: u64) -> Vec<TestEvent> {
        let retention_ns = CANARY_RETENTION_MS * NS_PER_MS;
        self.canaries.retain(|(_, at)| now_mono_ns.saturating_sub(*at) < retention_ns);
        let mut out = Vec::new();
        for source in SourceId::ALL {
            let Some(sensor) = self.sensors.get(source.index()) else { continue };
            let Some(flight) = &sensor.in_flight else { continue };
            let overdue = match flight.performed_mono_ns {
                Some(performed) => now_mono_ns.saturating_sub(performed) >= SELFTEST_DELIVERY_MS * NS_PER_MS,
                None => now_mono_ns.saturating_sub(flight.requested_mono_ns) >= SELFTEST_REPORT_TIMEOUT_MS * NS_PER_MS,
            };
            if overdue {
                out.extend(self.end(source, false, now_mono_ns));
            }
        }
        out.extend(self.due(now_mono_ns));
        out
    }

    /// Starts the tests that are due.
    fn due(&mut self, now_mono_ns: u64) -> Vec<TestEvent> {
        let interval_ns = self.interval_ms.saturating_mul(NS_PER_MS);
        let mut out = Vec::new();
        for source in SourceId::ALL {
            let Some(sensor) = self.sensors.get_mut(source.index()) else { continue };
            if !sensor.expected || !sensor.subscribed || sensor.in_flight.is_some() {
                continue;
            }
            let due = sensor.last_end_mono_ns.is_none_or(|end| now_mono_ns.saturating_sub(end) >= interval_ns);
            if due {
                let test = self.next_test;
                self.next_test = self.next_test.saturating_add(1);
                sensor.in_flight = Some(InFlight { test, requested_mono_ns: now_mono_ns, performed_mono_ns: None });
                out.push(TestEvent::Run { source, test });
            }
        }
        out
    }

    /// Canaries remembered.
    pub fn canary_count(&self) -> usize {
        self.canaries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = NS_PER_MS;
    const CLIP: SourceId = SourceId::Win32kClipboard;

    fn tests() -> SelfTests {
        SelfTests::new(ProcessKey::new(100, 1), &[CLIP, SourceId::Win32kKeyboard], 0)
    }

    #[test]
    fn a_configured_interval_replaces_the_default() {
        let mut t = SelfTests::new(ProcessKey::new(100, 1), &[CLIP], 5_000);
        assert_eq!(t.interval_ms(), 5_000);
        assert_eq!(tests().interval_ms(), SELFTEST_INTERVAL_MS, "0 selects the default");
        t.subscribed(CLIP, 0);
        t.canary_seen(CLIP, None, 0);
        assert!(t.tick(5_000 * MS - 1).is_empty());
        assert_eq!(t.tick(5_000 * MS), vec![TestEvent::Run { source: CLIP, test: 2 }]);
    }

    #[test]
    fn first_test_right_after_subscription_then_every_interval() {
        let mut t = tests();
        assert_eq!(t.subscribed(CLIP, 0), vec![TestEvent::Run { source: CLIP, test: 1 }]);
        assert!(t.tick(1).is_empty(), "one test in flight");
        assert!(t.report(CLIP, 1, &[ProcessKey::new(5, 5)], &SelfTestReport::Performed, 10 * MS).is_empty());
        assert_eq!(t.canary_seen(CLIP, None, 20 * MS), vec![TestEvent::Result { source: CLIP, passed: true }]);
        assert!(t.tick(20 * MS + SELFTEST_INTERVAL_MS * MS - 1).is_empty());
        assert_eq!(t.tick(20 * MS + SELFTEST_INTERVAL_MS * MS), vec![TestEvent::Run { source: CLIP, test: 2 }]);
    }

    #[test]
    fn a_performed_canary_without_an_event_fails_at_the_delivery_deadline() {
        let mut t = tests();
        t.subscribed(CLIP, 0);
        t.report(CLIP, 1, &[], &SelfTestReport::Performed, 0);
        assert!(t.tick(SELFTEST_DELIVERY_MS * MS - 1).is_empty());
        assert_eq!(t.tick(SELFTEST_DELIVERY_MS * MS), vec![TestEvent::Result { source: CLIP, passed: false }]);
    }

    #[test]
    fn a_missing_report_fails_at_the_report_timeout() {
        let mut t = tests();
        t.subscribed(CLIP, 0);
        assert!(t.tick(SELFTEST_REPORT_TIMEOUT_MS * MS - 1).is_empty());
        assert_eq!(t.tick(SELFTEST_REPORT_TIMEOUT_MS * MS), vec![TestEvent::Result { source: CLIP, passed: false }]);
    }

    #[test]
    fn reports_for_other_tests_and_failed_actions() {
        let mut t = tests();
        t.subscribed(CLIP, 0);
        assert!(t.report(CLIP, 99, &[], &SelfTestReport::ActionFailed { reason: "x".into() }, 1).is_empty());
        assert_eq!(
            t.report(CLIP, 1, &[], &SelfTestReport::ActionFailed { reason: "x".into() }, 1),
            vec![TestEvent::Result { source: CLIP, passed: false }]
        );
        assert!(t.canary_seen(CLIP, None, 2).is_empty(), "nothing in flight");
    }

    #[test]
    fn keyboard_tests_pass_on_a_raw_input_registration_only() {
        let mut t = tests();
        t.subscribed(SourceId::Win32kKeyboard, 0);
        let hook = ObservationKind::KeyStatePolling {
            process: ProcessKey::new(100, 1),
            background_calls: 1,
            ms_since_last_key: Some(1),
        };
        assert!(t.canary_seen(SourceId::Win32kKeyboard, Some(&hook), 1).is_empty());
        let raw = ObservationKind::RawInputRegistration {
            process: ProcessKey::new(100, 1),
            usage_page: 1,
            usage: 6,
            flags: 1,
            windows: 0,
            visible_windows: 0,
            succeeded: true,
        };
        assert_eq!(
            t.canary_seen(SourceId::Win32kKeyboard, Some(&raw), 1),
            vec![TestEvent::Result { source: SourceId::Win32kKeyboard, passed: true }]
        );
    }

    #[test]
    fn canaries_are_bounded_and_expire() {
        let mut t = tests();
        let keys: Vec<ProcessKey> = (0..=MAX_CANARIES as u32).map(|pid| ProcessKey::new(pid + 1, 7)).collect();
        t.report(CLIP, 1, &keys, &SelfTestReport::Performed, 0);
        assert_eq!(t.canary_count(), MAX_CANARIES);
        assert!(!t.is_canary(&ProcessKey::new(1, 7), false), "the oldest was forgotten");
        assert!(t.is_canary(&ProcessKey::new(2, 7), false));
        assert!(t.is_canary(&ProcessKey::new(100, 1), false), "the service itself");
        assert!(t.is_canary(&ProcessKey::new(555, 1), true), "created by the service");
        assert!(!t.is_canary(&ProcessKey::weak(100), true), "weak keys never");
        t.tick(CANARY_RETENTION_MS * MS - 1);
        assert_eq!(t.canary_count(), MAX_CANARIES);
        t.tick(CANARY_RETENTION_MS * MS);
        assert_eq!(t.canary_count(), 0);
    }

    #[test]
    fn unsubscribed_sensors_are_not_tested() {
        let mut t = tests();
        t.subscribed(CLIP, 0);
        t.unsubscribed(CLIP);
        assert!(t.tick(SELFTEST_REPORT_TIMEOUT_MS * MS * 10).is_empty());
        assert!(t.subscribed(SourceId::Wfp, 0).is_empty(), "not expected");
    }
}
