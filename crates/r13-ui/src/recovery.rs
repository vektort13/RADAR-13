//! Bounded recovery of the browser engine, independent of COM and window messages.
//! A generation is retired before closing its controllers. Late completions and
//! page commands from that generation cannot reach the replacement page.

use std::time::{Duration, Instant};

const START_TIMEOUT: Duration = Duration::from_secs(30);
const HEALTHY_RESET: Duration = Duration::from_secs(60);
const RETRY_DELAYS: [Duration; 3] = [Duration::from_millis(250), Duration::from_secs(1), Duration::from_secs(3)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessFailure {
    BrowserExited,
    RendererExited,
    RendererUnresponsive,
    /// GPU, utility and other auxiliary processes recover inside WebView2.
    Auxiliary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureAction {
    Scheduled,
    AlreadyWaiting,
    Exhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tick {
    None,
    Restart,
    TimedOut,
}

#[derive(Clone, Copy, Debug)]
enum Phase {
    Starting(Instant),
    Running,
    Waiting(Instant),
    Failed,
}

#[derive(Debug)]
pub struct Recovery {
    generation: u64,
    attempts: usize,
    healthy_since: Option<Instant>,
    phase: Phase,
}

impl Recovery {
    pub fn new(now: Instant) -> Self {
        Self { generation: 1, attempts: 0, healthy_since: None, phase: Phase::Starting(now + START_TIMEOUT) }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn accepts(&self, generation: u64) -> bool {
        generation == self.generation && matches!(self.phase, Phase::Starting(_) | Phase::Running)
    }

    /// A newly opened popup or allowed navigation must also finish loading.
    /// Repeated Loading notifications cannot extend an existing deadline.
    pub fn loading(&mut self, now: Instant) {
        if matches!(self.phase, Phase::Running) {
            self.phase = Phase::Starting(now + START_TIMEOUT);
            self.healthy_since = None;
        }
    }

    pub fn healthy(&mut self, now: Instant) {
        if matches!(self.phase, Phase::Starting(_) | Phase::Running) {
            self.phase = Phase::Running;
            self.healthy_since.get_or_insert(now);
        }
    }

    pub fn failed(&mut self, now: Instant) -> FailureAction {
        if matches!(self.phase, Phase::Waiting(_)) {
            return FailureAction::AlreadyWaiting;
        }
        if self.healthy_since.is_some_and(|since| now.saturating_duration_since(since) >= HEALTHY_RESET) {
            self.attempts = 0;
        }
        self.healthy_since = None;
        let Some(delay) = RETRY_DELAYS.get(self.attempts) else {
            self.phase = Phase::Failed;
            return FailureAction::Exhausted;
        };
        self.attempts += 1;
        self.generation = self.generation.wrapping_add(1);
        self.phase = Phase::Waiting(now + *delay);
        FailureAction::Scheduled
    }

    pub fn tick(&mut self, now: Instant) -> Tick {
        match self.phase {
            Phase::Waiting(at) if now >= at => {
                self.phase = Phase::Starting(now + START_TIMEOUT);
                Tick::Restart
            }
            Phase::Starting(deadline) if now >= deadline => Tick::TimedOut,
            _ => Tick::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_retires_all_old_callbacks_before_restarting() {
        let now = Instant::now();
        let mut recovery = Recovery::new(now);
        let old = recovery.generation();
        assert!(recovery.accepts(old));
        assert_eq!(recovery.failed(now), FailureAction::Scheduled);
        assert!(!recovery.accepts(old));
        assert!(!recovery.accepts(recovery.generation()), "nothing may post while waiting");
        assert_eq!(recovery.failed(now), FailureAction::AlreadyWaiting, "one engine failure may affect both windows");
        assert_eq!(recovery.tick(now), Tick::None);
        assert_eq!(recovery.tick(now + RETRY_DELAYS[0]), Tick::Restart);
        assert!(recovery.accepts(recovery.generation()));
        assert!(!recovery.accepts(old));
    }

    #[test]
    fn repeated_startup_failure_is_bounded_even_if_navigation_briefly_succeeds() {
        let mut now = Instant::now();
        let mut recovery = Recovery::new(now);
        for delay in RETRY_DELAYS {
            recovery.healthy(now);
            assert_eq!(recovery.failed(now), FailureAction::Scheduled);
            now += delay;
            assert_eq!(recovery.tick(now), Tick::Restart);
        }
        recovery.healthy(now);
        assert_eq!(recovery.failed(now), FailureAction::Exhausted);
        assert!(!recovery.accepts(recovery.generation()));
        assert_eq!(recovery.tick(now + START_TIMEOUT), Tick::None);
    }

    #[test]
    fn healthy_operation_replenishes_the_retry_budget() {
        let now = Instant::now();
        let mut recovery = Recovery::new(now);
        assert_eq!(recovery.failed(now), FailureAction::Scheduled);
        let restarted = now + RETRY_DELAYS[0];
        assert_eq!(recovery.tick(restarted), Tick::Restart);
        recovery.healthy(restarted);
        let later = restarted + HEALTHY_RESET;
        assert_eq!(recovery.failed(later), FailureAction::Scheduled);
        assert_eq!(recovery.tick(later + RETRY_DELAYS[0]), Tick::Restart);
    }

    #[test]
    fn a_hung_creation_or_navigation_cannot_wait_forever() {
        let now = Instant::now();
        let mut recovery = Recovery::new(now);
        recovery.loading(now + Duration::from_secs(25));
        assert_eq!(recovery.tick(now + START_TIMEOUT), Tick::TimedOut);
        assert_eq!(recovery.failed(now + START_TIMEOUT), FailureAction::Scheduled);
        let restarted = now + START_TIMEOUT + RETRY_DELAYS[0];
        assert_eq!(recovery.tick(restarted), Tick::Restart);
        recovery.healthy(restarted);
        assert_eq!(recovery.tick(restarted + START_TIMEOUT), Tick::None);
        recovery.loading(restarted + START_TIMEOUT);
        assert_eq!(recovery.tick(restarted + START_TIMEOUT * 2), Tick::TimedOut);
    }

    #[test]
    fn loading_time_does_not_count_as_a_healthy_reset_interval() {
        let mut now = Instant::now();
        let mut recovery = Recovery::new(now);
        for delay in RETRY_DELAYS {
            assert_eq!(recovery.failed(now), FailureAction::Scheduled);
            now += delay;
            assert_eq!(recovery.tick(now), Tick::Restart);
            recovery.healthy(now);
        }
        recovery.loading(now + Duration::from_secs(40));
        assert_eq!(recovery.failed(now + HEALTHY_RESET), FailureAction::Exhausted);
    }
}
