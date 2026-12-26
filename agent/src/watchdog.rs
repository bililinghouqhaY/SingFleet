use std::time::{Duration, Instant};

const BACKOFF_SECS: &[u64] = &[30, 60, 120, 300];
const WEDGED_THRESHOLD: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreHealth {
    Healthy,
    Dead,
    Wedged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchdogAction {
    None,
    WaitMore,
    Backoff,
    Recover { reason: &'static str },
}

#[derive(Debug, Default)]
pub struct CoreWatchdog {
    unhealthy_cycles: u32,
    consecutive_failures: u32,
    next_attempt_at: Option<Instant>,
}

impl CoreWatchdog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe_healthy(&mut self) {
        self.reset();
    }

    pub fn reset(&mut self) {
        self.unhealthy_cycles = 0;
        self.consecutive_failures = 0;
        self.next_attempt_at = None;
    }

    pub fn evaluate(&mut self, now: Instant, health: CoreHealth) -> WatchdogAction {
        match health {
            CoreHealth::Healthy => {
                self.observe_healthy();
                WatchdogAction::None
            }
            CoreHealth::Dead => {
                self.unhealthy_cycles = 0;
                if self.in_backoff(now) {
                    WatchdogAction::Backoff
                } else {
                    WatchdogAction::Recover {
                        reason: "sing-box process not running",
                    }
                }
            }
            CoreHealth::Wedged => {
                self.unhealthy_cycles = self.unhealthy_cycles.saturating_add(1);
                if self.unhealthy_cycles < WEDGED_THRESHOLD {
                    WatchdogAction::WaitMore
                } else if self.in_backoff(now) {
                    WatchdogAction::Backoff
                } else {
                    WatchdogAction::Recover {
                        reason: "sing-box stats endpoint unresponsive",
                    }
                }
            }
        }
    }

    pub fn record_success(&mut self, now: Instant) {
        self.unhealthy_cycles = 0;
        // Keep exponential cooldown until a later cycle confirms sing-box stayed healthy,
        // preventing tight restart loops if sing-box crashes immediately after startup.
        self.schedule_backoff(now);
    }

    pub fn record_failure(&mut self, now: Instant) {
        self.schedule_backoff(now);
    }

    fn in_backoff(&self, now: Instant) -> bool {
        self.next_attempt_at.is_some_and(|deadline| now < deadline)
    }

    fn schedule_backoff(&mut self, now: Instant) {
        let idx = (self.consecutive_failures as usize).min(BACKOFF_SECS.len() - 1);
        self.next_attempt_at = Some(now + Duration::from_secs(BACKOFF_SECS[idx]));
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dead_process_recovers_immediately_and_backs_off_exponentially() {
        let mut wd = CoreWatchdog::new();
        let t0 = Instant::now();

        assert_eq!(
            wd.evaluate(t0, CoreHealth::Dead),
            WatchdogAction::Recover {
                reason: "sing-box process not running"
            }
        );
        wd.record_failure(t0);

        // Still inside 30s backoff
        assert_eq!(
            wd.evaluate(t0 + Duration::from_secs(29), CoreHealth::Dead),
            WatchdogAction::Backoff
        );
        // After 30s -> second attempt, then 60s backoff
        let t1 = t0 + Duration::from_secs(30);
        assert_eq!(
            wd.evaluate(t1, CoreHealth::Dead),
            WatchdogAction::Recover {
                reason: "sing-box process not running"
            }
        );
        wd.record_failure(t1);
        assert_eq!(
            wd.evaluate(t1 + Duration::from_secs(59), CoreHealth::Dead),
            WatchdogAction::Backoff
        );

        // After 60s -> third attempt, then 120s backoff
        let t2 = t1 + Duration::from_secs(60);
        assert_eq!(
            wd.evaluate(t2, CoreHealth::Dead),
            WatchdogAction::Recover {
                reason: "sing-box process not running"
            }
        );
        wd.record_failure(t2);
        assert_eq!(
            wd.evaluate(t2 + Duration::from_secs(119), CoreHealth::Dead),
            WatchdogAction::Backoff
        );

        // After 120s -> fourth attempt, then capped at 300s backoff
        let t3 = t2 + Duration::from_secs(120);
        assert_eq!(
            wd.evaluate(t3, CoreHealth::Dead),
            WatchdogAction::Recover {
                reason: "sing-box process not running"
            }
        );
        wd.record_failure(t3);
        assert_eq!(
            wd.evaluate(t3 + Duration::from_secs(299), CoreHealth::Dead),
            WatchdogAction::Backoff
        );
        let t4 = t3 + Duration::from_secs(300);
        assert_eq!(
            wd.evaluate(t4, CoreHealth::Dead),
            WatchdogAction::Recover {
                reason: "sing-box process not running"
            }
        );

        // Healthy cycle resets backoff completely
        assert_eq!(wd.evaluate(t4, CoreHealth::Healthy), WatchdogAction::None);
        assert_eq!(
            wd.evaluate(t4, CoreHealth::Dead),
            WatchdogAction::Recover {
                reason: "sing-box process not running"
            }
        );
    }

    #[test]
    fn wedged_process_requires_two_consecutive_cycles() {
        let mut wd = CoreWatchdog::new();
        let t0 = Instant::now();

        assert_eq!(
            wd.evaluate(t0, CoreHealth::Wedged),
            WatchdogAction::WaitMore
        );
        // Transient blip cleared by healthy cycle resets counter
        assert_eq!(
            wd.evaluate(t0 + Duration::from_secs(1), CoreHealth::Healthy),
            WatchdogAction::None
        );
        assert_eq!(
            wd.evaluate(t0 + Duration::from_secs(2), CoreHealth::Wedged),
            WatchdogAction::WaitMore
        );
        assert_eq!(
            wd.evaluate(t0 + Duration::from_secs(3), CoreHealth::Wedged),
            WatchdogAction::Recover {
                reason: "sing-box stats endpoint unresponsive"
            }
        );
    }

    #[test]
    fn crash_loop_after_successful_start_still_backs_off() {
        let mut wd = CoreWatchdog::new();
        let t0 = Instant::now();

        assert_eq!(
            wd.evaluate(t0, CoreHealth::Dead),
            WatchdogAction::Recover {
                reason: "sing-box process not running"
            }
        );
        wd.record_success(t0);

        // If sing-box dies immediately within 30s without an intervening healthy cycle, back off.
        assert_eq!(
            wd.evaluate(t0 + Duration::from_secs(10), CoreHealth::Dead),
            WatchdogAction::Backoff
        );
        let t1 = t0 + Duration::from_secs(30);
        assert_eq!(
            wd.evaluate(t1, CoreHealth::Dead),
            WatchdogAction::Recover {
                reason: "sing-box process not running"
            }
        );
        wd.record_success(t1);
        // Escalates to 60s if still crash-looping.
        assert_eq!(
            wd.evaluate(t1 + Duration::from_secs(59), CoreHealth::Dead),
            WatchdogAction::Backoff
        );
    }
}
