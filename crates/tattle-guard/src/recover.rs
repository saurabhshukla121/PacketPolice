// SPDX-License-Identifier: GPL-3.0-only
//! What the guard does when the service fails, in which order.
use tattle_core::watch::Reason;
use tattle_win::clock::ProcId;

/// What recovery needs from Windows. Tests record the calls instead.
pub trait Actions {
    /// The process behind the latest heartbeat, if it still runs.
    fn owner(&mut self) -> Option<ProcId>;
    /// Whether the latest heartbeat says the service works without the driver.
    fn idle(&mut self) -> bool;
    /// Lets all traffic through. False if the driver did not accept it.
    fn shutdown_driver(&mut self) -> bool;
    /// Has Windows keep up the permanent blocks. Must be quick.
    fn apply_fallback(&mut self);
    fn terminate(&mut self, p: ProcId);
    fn lock(&mut self) -> bool;
    fn release(&mut self);
    fn unload(&mut self) -> bool;
    fn clear_loaded(&mut self);
    fn add_failure(&mut self);
    fn set_note(&mut self, text: &str);
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Recovered,
    /// A new service is already looking after the driver, or is about to.
    AlreadyReplaced,
    StillLoaded { traffic_flows: bool },
}

/// For a driver that is loaded although no service ever reported.
pub const NOBODY: ProcId = ProcId { pid: 0, started: 0 };
pub const STUCK: &str = "Driver could not be removed. Restart the PC.";

pub fn recover(a: &mut dyn Actions, target: ProcId, why: Reason) -> Outcome {
    let attended = |a: &mut dyn Actions| {
        a.owner().is_some_and(|o| o != target) || (why == Reason::Unattended && !a.idle())
    };
    if attended(a) { return Outcome::AlreadyReplaced; }
    // First, or programs that are always blocked would get through in between.
    a.apply_fallback();
    // Before anything that could wait: this gives the internet back.
    let traffic_flows = a.shutdown_driver();
    if why == Reason::Hung { a.terminate(target); }
    if !a.lock() { return Outcome::AlreadyReplaced; }
    let outcome = if attended(a) {
        Outcome::AlreadyReplaced // it removes the old driver itself once we release the lock
    } else if a.unload() {
        a.clear_loaded();
        if why == Reason::Unattended { a.set_note(r#"Driver off: run "tattle-guard on" to try again."#); }
        Outcome::Recovered
    } else {
        a.set_note(STUCK);
        Outcome::StillLoaded { traffic_flows: traffic_flows || a.shutdown_driver() }
    };
    if why != Reason::Unattended { a.add_failure(); }
    a.release();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: ProcId = ProcId { pid: 10, started: 1 };
    const OTHER: ProcId = ProcId { pid: 20, started: 2 };

    struct Fake {
        calls: Vec<&'static str>, owners: Vec<Option<ProcId>>, idle: Vec<bool>, opens: bool, locks: bool, unloads: bool, note: String,
    }
    /// `owners` are the answers to "which live process owns the heartbeat", one per question.
    fn fake(owners: &[Option<ProcId>]) -> Fake {
        Fake { calls: vec![], owners: owners.to_vec(), idle: vec![], opens: true, locks: true, unloads: true, note: String::new() }
    }
    impl Actions for Fake {
        fn owner(&mut self) -> Option<ProcId> { self.owners.remove(0) }
        fn idle(&mut self) -> bool { self.idle.remove(0) }
        fn shutdown_driver(&mut self) -> bool { self.calls.push("shutdown"); self.opens }
        fn apply_fallback(&mut self) { self.calls.push("blocks") }
        fn terminate(&mut self, p: ProcId) { assert_eq!(p, TARGET); self.calls.push("terminate") }
        fn lock(&mut self) -> bool { self.calls.push("lock"); self.locks }
        fn release(&mut self) { self.calls.push("release") }
        fn unload(&mut self) -> bool { self.calls.push("unload"); self.unloads }
        fn clear_loaded(&mut self) { self.calls.push("clear") }
        fn add_failure(&mut self) { self.calls.push("failure") }
        fn set_note(&mut self, text: &str) { self.note = text.into() }
    }

    #[test]
    fn blocks_come_before_the_shutdown() {
        for why in [Reason::Died, Reason::Hung] {
            let mut a = fake(&[None, None]);
            recover(&mut a, TARGET, why);
            assert_eq!(a.calls[..2], ["blocks", "shutdown"]);
        }
    }

    #[test]
    fn dead_service_order() {
        let mut a = fake(&[None, None]);
        assert_eq!(recover(&mut a, TARGET, Reason::Died), Outcome::Recovered);
        assert_eq!(a.calls, ["blocks", "shutdown", "lock", "unload", "clear", "failure", "release"]);
    }

    #[test]
    fn hung_service_is_ended_after_the_shutdown() {
        let mut a = fake(&[Some(TARGET), None]);
        assert_eq!(recover(&mut a, TARGET, Reason::Hung), Outcome::Recovered);
        assert_eq!(a.calls, ["blocks", "shutdown", "terminate", "lock", "unload", "clear", "failure", "release"]);
    }

    #[test]
    fn replaced_service_is_left_alone() {
        let mut a = fake(&[Some(OTHER)]);
        assert_eq!(recover(&mut a, TARGET, Reason::Died), Outcome::AlreadyReplaced);
        assert!(a.calls.is_empty());
    }

    #[test]
    fn replaced_while_waiting_for_the_lock() {
        let mut a = fake(&[None, Some(OTHER)]);
        assert_eq!(recover(&mut a, TARGET, Reason::Died), Outcome::AlreadyReplaced);
        assert_eq!(a.calls, ["blocks", "shutdown", "lock", "failure", "release"], "it did fail, so it counts");
    }

    #[test]
    fn busy_lock_is_tried_again_later() {
        let mut a = Fake { locks: false, ..fake(&[None]) };
        assert_eq!(recover(&mut a, TARGET, Reason::Died), Outcome::AlreadyReplaced);
        assert_eq!(a.calls, ["blocks", "shutdown", "lock"]);
    }

    #[test]
    fn failed_unload_keeps_the_marker() {
        let mut a = Fake { unloads: false, ..fake(&[None, None]) };
        assert_eq!(recover(&mut a, TARGET, Reason::Died), Outcome::StillLoaded { traffic_flows: true });
        assert!(!a.calls.contains(&"clear") && a.calls.ends_with(&["release"]));
        assert_eq!(a.note, "Driver could not be removed. Restart the PC.");
    }

    #[test]
    fn refused_shutdown_is_tried_again_and_reported() {
        let mut a = Fake { opens: false, unloads: false, ..fake(&[None, None]) };
        assert_eq!(recover(&mut a, TARGET, Reason::Died), Outcome::StillLoaded { traffic_flows: false });
        assert_eq!(a.calls, ["blocks", "shutdown", "lock", "unload", "shutdown", "failure", "release"]);
    }

    #[test]
    fn idle_service_keeps_running_while_its_leftover_driver_is_removed() {
        let mut a = Fake { idle: vec![true, true], ..fake(&[Some(TARGET), Some(TARGET)]) };
        assert_eq!(recover(&mut a, TARGET, Reason::Unattended), Outcome::Recovered);
        assert_eq!(a.calls, ["blocks", "shutdown", "lock", "unload", "clear", "release"], "not a failure of the driver");
        assert_eq!(a.note, r#"Driver off: run "tattle-guard on" to try again."#);
    }

    #[test]
    fn service_that_began_filtering_meanwhile_is_left_alone() {
        let mut a = Fake { idle: vec![false], ..fake(&[Some(TARGET)]) };
        assert_eq!(recover(&mut a, TARGET, Reason::Unattended), Outcome::AlreadyReplaced);
        assert!(a.calls.is_empty());
        let mut a = Fake { idle: vec![true, false], ..fake(&[Some(TARGET), Some(TARGET)]) };
        assert_eq!(recover(&mut a, TARGET, Reason::Unattended), Outcome::AlreadyReplaced);
        assert_eq!(a.calls, ["blocks", "shutdown", "lock", "release"]);
    }

    #[test]
    fn missing_beat_with_driver_loaded_recovers() {
        let mut a = fake(&[None, None]);
        assert_eq!(recover(&mut a, NOBODY, Reason::Died), Outcome::Recovered);
        assert!(a.calls.contains(&"unload"));
    }
}
