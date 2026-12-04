//! Attempt limit for the remote API's master-password unlock.
//!
//! `/v1/unlock` verifies the master password, so a client certificate with
//! unlock permission could otherwise be used to guess it online. Every
//! attempt counts as a failure until it succeeds, which also covers attempts
//! that run concurrently. Failures are tracked per client (certificate
//! fingerprint or browser key) and across all clients; both back off like
//! rbw-unlockd's fingerprint lockout. State lives in memory for the life of
//! the agent process and holds no secrets.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::lockout::{Failures, Schedule};

/// One client: three wrong passwords, then 30 s, doubling up to 15 min.
pub const CLIENT_SCHEDULE: Schedule = Schedule {
    free: 3,
    base: Duration::from_secs(30),
    max: Duration::from_mins(15),
};

/// All clients together, against an attacker spreading guesses over several
/// certificates: ten wrong passwords, then the same backoff.
pub const GLOBAL_SCHEDULE: Schedule = Schedule {
    free: 10,
    base: Duration::from_secs(30),
    max: Duration::from_mins(15),
};

#[derive(Debug, Default)]
pub struct UnlockLimiter {
    clients: HashMap<String, Failures>,
    global: Failures,
}

impl UnlockLimiter {
    /// Admits an attempt by `client`, or says how long to wait. An admitted
    /// attempt counts as a failure until `succeeded`; use `refunded` when it
    /// never tested the password.
    pub fn begin(
        &mut self,
        client: &str,
        now: Instant,
    ) -> Result<(), Duration> {
        let own = self
            .clients
            .get(client)
            .and_then(|failures| failures.locked_for(now, &CLIENT_SCHEDULE));
        let all = self.global.locked_for(now, &GLOBAL_SCHEDULE);
        if let Some(wait) = own.into_iter().chain(all).max() {
            return Err(wait);
        }
        self.clients
            .entry(client.to_owned())
            .or_default()
            .record(now);
        self.global.record(now);
        Ok(())
    }

    /// The password was right: forget the failures.
    pub fn succeeded(&mut self, client: &str) {
        self.clients.remove(client);
        self.global = Failures::default();
    }

    /// The attempt did not test the password (the agent was unavailable).
    pub fn refunded(&mut self, client: &str) {
        if let Some(failures) = self.clients.get_mut(client) {
            failures.refund();
        }
        self.global.refund();
    }
}

/// The limiter every listener of this process shares, so that restarting a
/// listener (a config change, certificate rotation) does not reset a lockout.
pub fn shared() -> Arc<Mutex<UnlockLimiter>> {
    static SHARED: OnceLock<Arc<Mutex<UnlockLimiter>>> = OnceLock::new();
    SHARED.get_or_init(Arc::default).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fail(limiter: &mut UnlockLimiter, client: &str, now: Instant) {
        limiter.begin(client, now).unwrap();
    }

    #[test]
    fn locks_a_client_after_free_failures_and_unlocks_with_time() {
        let now = Instant::now();
        let mut limiter = UnlockLimiter::default();
        for _ in 0..CLIENT_SCHEDULE.free {
            fail(&mut limiter, "a", now);
        }
        assert_eq!(limiter.begin("a", now), Err(Duration::from_secs(30)));
        // Waiting out the lockout admits one more attempt.
        let later = now + Duration::from_secs(31);
        fail(&mut limiter, "a", later);
        // That failure doubles the wait.
        assert_eq!(limiter.begin("a", later), Err(Duration::from_secs(60)));
    }

    #[test]
    fn a_rejected_attempt_does_not_extend_the_lockout() {
        let now = Instant::now();
        let mut limiter = UnlockLimiter::default();
        for _ in 0..CLIENT_SCHEDULE.free {
            fail(&mut limiter, "a", now);
        }
        let _ = limiter.begin("a", now + Duration::from_secs(10));
        assert_eq!(
            limiter.begin("a", now + Duration::from_secs(10)),
            Err(Duration::from_secs(20))
        );
    }

    #[test]
    fn clients_are_limited_independently_until_the_global_limit() {
        let now = Instant::now();
        let mut limiter = UnlockLimiter::default();
        for _ in 0..CLIENT_SCHEDULE.free {
            fail(&mut limiter, "a", now);
        }
        assert!(limiter.begin("a", now).is_err());
        assert!(limiter.begin("b", now).is_ok());
        // Spreading guesses over many certificates still hits the global
        // limit.
        let mut limiter = UnlockLimiter::default();
        for index in 0..GLOBAL_SCHEDULE.free {
            fail(&mut limiter, &format!("client-{index}"), now);
        }
        assert_eq!(limiter.begin("fresh", now), Err(GLOBAL_SCHEDULE.base));
    }

    #[test]
    fn success_and_refund_clear_the_count() {
        let now = Instant::now();
        let mut limiter = UnlockLimiter::default();
        fail(&mut limiter, "a", now);
        fail(&mut limiter, "a", now);
        limiter.refunded("a");
        fail(&mut limiter, "a", now);
        // Two failures remain counted: still below the limit.
        assert!(limiter.begin("a", now).is_ok());
        limiter.succeeded("a");
        for _ in 0..CLIENT_SCHEDULE.free {
            fail(&mut limiter, "a", now);
        }
        assert!(limiter.begin("a", now).is_err());
    }

    #[test]
    fn concurrent_attempts_are_counted_before_they_finish() {
        let now = Instant::now();
        let mut limiter = UnlockLimiter::default();
        let admitted =
            (0..100).filter(|_| limiter.begin("a", now).is_ok()).count();
        assert_eq!(admitted, usize::try_from(CLIENT_SCHEDULE.free).unwrap());
    }
}
