//! Failed-attempt lockout shared by rbw-unlockd and the remote API.
//!
//! Pure and time-injected: callers pass `now`, so the schedule is testable
//! without sleeping. After `free` failures the next attempt waits `base`,
//! every further failure doubles the wait, and the wait never exceeds `max`.

use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schedule {
    /// Failures after which the first lockout starts.
    pub free: u32,
    /// Length of the first lockout.
    pub base: Duration,
    /// Longest lockout.
    pub max: Duration,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Failures {
    pub count: u32,
    pub last: Option<Instant>,
}

impl Failures {
    /// How much longer attempts must wait, if at all.
    pub fn locked_for(
        &self,
        now: Instant,
        schedule: &Schedule,
    ) -> Option<Duration> {
        let excess = self.count.checked_sub(schedule.free)?;
        let lockout = schedule
            .base
            .saturating_mul(1 << excess.min(10))
            .min(schedule.max);
        let elapsed = now.duration_since(self.last?);
        lockout.checked_sub(elapsed).filter(|wait| !wait.is_zero())
    }

    pub fn record(&mut self, now: Instant) {
        self.count = self.count.saturating_add(1);
        self.last = Some(now);
    }

    /// Takes one recorded failure back (an attempt that did not test a
    /// password after all).
    pub fn refund(&mut self) {
        self.count = self.count.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEDULE: Schedule = Schedule {
        free: 3,
        base: Duration::from_secs(30),
        max: Duration::from_secs(300),
    };

    #[test]
    fn lockout_grows_expires_and_caps() {
        let now = Instant::now();
        let failures = |count| Failures {
            count,
            last: Some(now),
        };
        assert!(failures(2).locked_for(now, &SCHEDULE).is_none());
        assert_eq!(
            failures(3).locked_for(now, &SCHEDULE),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            failures(4).locked_for(now, &SCHEDULE),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            failures(3).locked_for(now + Duration::from_secs(10), &SCHEDULE),
            Some(Duration::from_secs(20))
        );
        assert!(failures(3)
            .locked_for(now + Duration::from_secs(30), &SCHEDULE)
            .is_none());
        assert_eq!(
            failures(40).locked_for(now, &SCHEDULE),
            Some(SCHEDULE.max)
        );
    }

    #[test]
    fn record_and_refund_balance() {
        let now = Instant::now();
        let mut failures = Failures::default();
        failures.record(now);
        failures.record(now);
        failures.refund();
        assert_eq!(failures.count, 1);
        failures.refund();
        failures.refund();
        assert_eq!(failures.count, 0);
    }
}
