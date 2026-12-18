use std::time::Duration;

#[derive(Clone, Copy, Debug)]
pub struct ReconnectPolicy {
    pub initial: Duration,
    pub max: Duration,
    pub jitter: f64,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        ReconnectPolicy {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(60),
            jitter: 0.2,
        }
    }
}

impl ReconnectPolicy {
    #[must_use]
    pub fn base_delay(&self, failures: u32) -> Duration {
        if failures == 0 {
            return Duration::ZERO;
        }
        let initial_ms = u64::try_from(self.initial.as_millis()).unwrap_or(u64::MAX);
        let max_ms = u64::try_from(self.max.as_millis()).unwrap_or(u64::MAX);
        let shift = failures - 1;
        let delay_ms = if shift >= 63 {
            max_ms
        } else {
            initial_ms.saturating_mul(1u64 << shift).min(max_ms)
        };
        Duration::from_millis(delay_ms)
    }

    #[must_use]
    pub fn jittered(&self, base: Duration, roll: f64) -> Duration {
        let unit = |x: f64| if x.is_nan() { 0.0 } else { x.clamp(0.0, 1.0) };
        let jitter = unit(self.jitter);
        let roll = unit(roll);
        let factor = 1.0 - jitter * roll;
        base.mul_f64(factor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> ReconnectPolicy {
        ReconnectPolicy {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(60),
            jitter: 0.0,
        }
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let p = policy();
        assert_eq!(p.base_delay(0), Duration::ZERO);
        assert_eq!(p.base_delay(1), Duration::from_secs(1));
        assert_eq!(p.base_delay(2), Duration::from_secs(2));
        assert_eq!(p.base_delay(3), Duration::from_secs(4));
        assert_eq!(p.base_delay(7), Duration::from_secs(60));
        assert_eq!(p.base_delay(1000), Duration::from_secs(60));
        assert_eq!(p.base_delay(u32::MAX), Duration::from_secs(60));
    }

    #[test]
    fn jitter_only_shortens_and_stays_bounded() {
        let p = ReconnectPolicy {
            jitter: 0.5,
            ..policy()
        };
        let base = Duration::from_secs(10);
        assert_eq!(p.jittered(base, 0.0), base);
        assert_eq!(p.jittered(base, 1.0), Duration::from_secs(5));
        let mid = p.jittered(base, 0.5);
        assert!(mid <= base && mid >= Duration::from_secs(5));
        assert_eq!(p.jittered(base, -1.0), base);
        assert_eq!(p.jittered(base, 5.0), Duration::from_secs(5));
        assert!(p.jittered(base, f64::NAN) <= base);
    }

    #[test]
    fn a_nan_jitter_is_no_jitter_not_a_panic() {
        let p = ReconnectPolicy {
            jitter: f64::NAN,
            ..policy()
        };
        let base = Duration::from_secs(10);
        assert_eq!(p.jittered(base, 0.5), base);
        assert_eq!(p.jittered(base, f64::NAN), base);
        let p = ReconnectPolicy {
            jitter: 7.0,
            ..policy()
        };
        assert_eq!(p.jittered(base, 1.0), Duration::ZERO);
        let p = ReconnectPolicy {
            jitter: -1.0,
            ..policy()
        };
        assert_eq!(p.jittered(base, 1.0), base);
    }

    #[test]
    fn no_thundering_herd_with_jitter() {
        let p = ReconnectPolicy {
            jitter: 0.5,
            ..policy()
        };
        let base = p.base_delay(4);
        assert_ne!(
            p.jittered(base, 0.1),
            p.jittered(base, 0.9),
            "different rolls must de-sync retries"
        );
    }

    #[test]
    fn the_default_policy_is_sane() {
        let p = ReconnectPolicy::default();
        assert!(p.base_delay(1) >= Duration::from_millis(500));
        assert!(p.base_delay(100) <= p.max);
        assert!(
            p.jitter > 0.0,
            "the default must de-sync concurrent daemons"
        );
    }
}
