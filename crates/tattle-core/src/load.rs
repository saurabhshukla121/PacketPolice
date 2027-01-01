// SPDX-License-Identifier: GPL-3.0-only
//! Whether the driver may be loaded.
use std::time::{Duration, SystemTime};

const WINDOW: Duration = Duration::from_secs(10 * 60);
const LIMIT: usize = 3;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LoadState {
    /// The driver was loaded and never cleanly unloaded.
    pub marker: bool,
    /// Windows has not restarted since the marker was set.
    pub same_session: bool,
    /// The user switched Tattle off.
    pub held: bool,
    pub failures: Vec<SystemTime>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Load {
    Yes,
    AfterCrash,
    AfterFailures,
    HeldByUser,
}

pub fn may_load(state: &LoadState, now: SystemTime) -> Load {
    // A failure dated in the future means the clock was set back; count it, to be safe.
    let recent = |t: &&SystemTime| now.duration_since(**t).map_or(true, |age| age <= WINDOW);
    if state.held {
        Load::HeldByUser
    } else if state.marker && !state.same_session {
        Load::AfterCrash
    } else if state.failures.iter().filter(recent).count() >= LIMIT {
        Load::AfterFailures
    } else {
        Load::Yes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    const NOW: Duration = Duration::from_secs(1_800_000_000);
    fn now() -> SystemTime { UNIX_EPOCH + NOW }
    fn minutes_ago(list: &[u64]) -> Vec<SystemTime> {
        list.iter().map(|m| now() - Duration::from_secs(m * 60)).collect()
    }

    #[test]
    fn clean_state_loads() {
        assert_eq!(may_load(&LoadState::default(), now()), Load::Yes);
    }

    #[test]
    fn service_crash_in_same_session_loads() {
        let s = LoadState { marker: true, same_session: true, ..Default::default() };
        assert_eq!(may_load(&s, now()), Load::Yes);
    }

    #[test]
    fn windows_stopped_uncleanly() {
        let s = LoadState { marker: true, same_session: false, ..Default::default() };
        assert_eq!(may_load(&s, now()), Load::AfterCrash);
    }

    #[test]
    fn three_failures_in_ten_minutes_hold() {
        let s = LoadState { failures: minutes_ago(&[9, 5, 1]), ..Default::default() };
        assert_eq!(may_load(&s, now()), Load::AfterFailures);
    }

    #[test]
    fn old_failures_do_not_count() {
        let s = LoadState { failures: minutes_ago(&[11, 5, 1]), ..Default::default() };
        assert_eq!(may_load(&s, now()), Load::Yes);
    }

    #[test]
    fn off_switch_wins_over_everything() {
        let s = LoadState { marker: true, same_session: false, held: true, failures: minutes_ago(&[3, 2, 1]) };
        assert_eq!(may_load(&s, now()), Load::HeldByUser);
    }

    #[test]
    fn clock_moved_backwards() {
        let mut failures = minutes_ago(&[5, 1]);
        failures.push(now() + Duration::from_secs(3600));
        assert_eq!(may_load(&LoadState { failures, ..Default::default() }, now()), Load::AfterFailures);
    }
}
