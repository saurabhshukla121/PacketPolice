// SPDX-License-Identifier: GPL-3.0-only
//! When the guard must step in. `now` is time since Windows started, excluding sleep,
//! so a PC that wakes up is not mistaken for a service that hung.
use std::time::Duration;

pub const SILENCE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Seen {
    pub driver_loaded: bool,
    pub service_alive: bool,
    /// The service says it works without the driver.
    pub idle: bool,
    /// Goes up with every heartbeat.
    pub seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Reason {
    Died,
    Hung,
    /// The service is healthy but does not look after the loaded driver.
    Unattended,
}

#[derive(Debug)]
pub struct Watch {
    seq: Option<u64>,
    changed: Duration,
    idle_since: Option<Duration>,
}

impl Watch {
    pub fn new(now: Duration) -> Self {
        Self { seq: None, changed: now, idle_since: None }
    }

    pub fn check(&mut self, now: Duration, seen: Seen) -> Option<Reason> {
        if !seen.driver_loaded {
            *self = Self::new(now);
            return None;
        }
        if !seen.service_alive {
            return Some(Reason::Died);
        }
        if self.seq != Some(seen.seq) {
            (self.seq, self.changed) = (Some(seen.seq), now);
        }
        self.idle_since = if seen.idle { self.idle_since.or(Some(now)) } else { None };
        if now.saturating_sub(self.changed) >= SILENCE { return Some(Reason::Hung); }
        self.idle_since.filter(|&since| now.saturating_sub(since) >= SILENCE).map(|_| Reason::Unattended)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: f64) -> Duration { Duration::from_secs_f64(s) }
    fn beating(seq: u64) -> Seen { Seen { driver_loaded: true, service_alive: true, idle: false, seq } }

    #[test]
    fn dead_service_is_reported_at_once() {
        let mut w = Watch::new(at(0.0));
        assert_eq!(w.check(at(0.0), Seen { service_alive: false, ..beating(1) }), Some(Reason::Died));
    }

    #[test]
    fn silence_counts_from_the_last_new_beat() {
        let mut w = Watch::new(at(0.0));
        assert_eq!(w.check(at(0.0), beating(1)), None);
        assert_eq!(w.check(at(4.9), beating(1)), None);
        assert_eq!(w.check(at(5.0), beating(1)), Some(Reason::Hung));
    }

    #[test]
    fn a_new_beat_resets_the_clock() {
        let mut w = Watch::new(at(0.0));
        w.check(at(0.0), beating(1));
        assert_eq!(w.check(at(4.0), beating(2)), None);
        assert_eq!(w.check(at(8.9), beating(2)), None);
        assert_eq!(w.check(at(9.0), beating(2)), Some(Reason::Hung));
    }

    #[test]
    fn nothing_to_do_without_the_driver() {
        let mut w = Watch::new(at(0.0));
        let seen = Seen { driver_loaded: false, service_alive: false, ..beating(0) };
        assert_eq!(w.check(at(60.0), seen), None);
    }

    #[test]
    fn time_without_the_driver_does_not_count_as_silence() {
        let mut w = Watch::new(at(0.0));
        w.check(at(0.0), beating(1));
        w.check(at(60.0), Seen { driver_loaded: false, ..beating(1) });
        assert_eq!(w.check(at(60.25), beating(1)), None);
    }

    #[test]
    fn healthy_service_that_ignores_a_loaded_driver_is_reported() {
        let mut w = Watch::new(at(0.0));
        let idle = |seq| Seen { idle: true, ..beating(seq) };
        assert_eq!(w.check(at(0.0), idle(1)), None, "it may be about to remove the driver");
        assert_eq!(w.check(at(4.9), idle(5)), None);
        assert_eq!(w.check(at(5.0), idle(6)), Some(Reason::Unattended));
        assert_eq!(w.check(at(6.0), beating(7)), None);
        assert_eq!(w.check(at(7.0), idle(8)), None, "the count starts again");
    }

    #[test]
    fn guard_started_late_waits_for_a_beat() {
        let mut w = Watch::new(at(100.0));
        assert_eq!(w.check(at(100.0), beating(7)), None);
        assert_eq!(w.check(at(104.9), beating(7)), None);
        assert_eq!(w.check(at(105.0), beating(7)), Some(Reason::Hung));
    }
}
