// SPDX-License-Identifier: GPL-3.0-only
//! In which order the driver is loaded, checked and removed.
use std::io;
use std::time::SystemTime;
use tattle_core::load::{may_load, Load, LoadState};
use tattle_win::driver::{LoadError, VERSION};
use tattle_win::state::Phase;

/// What these steps need from Windows. Tests record the calls instead.
pub trait Platform {
    /// Waits for the other service to finish with the driver. False if it does not.
    fn lock(&mut self) -> bool;
    fn release(&mut self);
    fn loaded(&mut self) -> bool;
    /// Lets all traffic through. Does nothing if no driver is loaded.
    fn shutdown_driver(&mut self);
    fn unload(&mut self) -> bool;
    fn load_state(&mut self) -> io::Result<LoadState>;
    fn mark_loaded(&mut self) -> io::Result<()>;
    fn clear_loaded(&mut self);
    fn beat(&mut self, phase: Phase);
    fn load(&mut self) -> Result<(), LoadError>;
    fn start_pump(&mut self);
    fn version(&mut self) -> io::Result<[u8; 4]>;
    fn add_failure(&mut self, at: SystemTime);
    fn set_note(&mut self, text: &str);
    /// Has Windows keep up the permanent blocks. Must be quick.
    fn apply_fallback(&mut self);
    fn remove_fallback(&mut self);
}

#[derive(Debug, PartialEq)]
pub enum Started {
    Filtering,
    /// Running without the driver, so traffic flows. Carries the reason shown by `status`.
    Idle(String),
    /// Someone else has the driver. The service must be started again.
    Busy,
}

const HELD: &str = "Driver off: you turned it off.";
const STUCK: &str = "Driver could not be removed. Restart the PC.";

pub fn start(p: &mut dyn Platform, now: SystemTime) -> Started {
    if !p.lock() {
        p.apply_fallback();
        // Whoever has it may be stuck, and then nobody answers the driver.
        p.shutdown_driver();
        p.set_note("Driver off: another part of Tattle is still using it. Trying again.");
        return Started::Busy;
    }
    let result = match bring_up(p, now) {
        Ok(()) => {
            p.remove_fallback();
            p.set_note("Driver on.");
            Started::Filtering
        }
        Err(why) => idle(p, why),
    };
    p.release();
    result
}

fn idle(p: &mut dyn Platform, why: String) -> Started {
    if why != HELD { p.apply_fallback(); }
    p.set_note(&why);
    Started::Idle(why)
}

fn bring_up(p: &mut dyn Platform, now: SystemTime) -> Result<(), String> {
    if p.loaded() && !remove(p) { return Err(STUCK.into()); }
    let state = p.load_state().map_err(|e| describe(e.into()))?;
    match may_load(&state, now) {
        Load::Yes => {}
        Load::AfterCrash => return Err(r#"Driver off: Windows stopped unexpectedly last time. Run "tattle-guard on" to try again."#.into()),
        Load::AfterFailures => return Err(r#"Driver off: it failed 3 times in 10 minutes. Run "tattle-guard on" to try again."#.into()),
        Load::HeldByUser => return Err(HELD.into()),
    }
    p.mark_loaded().map_err(|e| describe(e.into()))?;
    p.beat(Phase::Loading);
    if let Err(e) = load_and_check(p) {
        let removed = remove(p);
        p.beat(Phase::Off);
        return Err(if removed { describe(e) } else { STUCK.into() });
    }
    p.beat(Phase::Running);
    Ok(())
}

fn load_and_check(p: &mut dyn Platform) -> Result<(), LoadError> {
    p.load()?;
    p.start_pump(); // before anything else: new connections wait until someone answers
    match p.version()? {
        VERSION => Ok(()),
        other => Err(LoadError::WrongVersion(other)),
    }
}

/// The marker goes only when the driver really is gone.
fn remove(p: &mut dyn Platform) -> bool {
    let gone = p.unload();
    if gone { p.clear_loaded(); }
    gone
}

pub fn stop(p: &mut dyn Platform, was: &Started) {
    if *was == Started::Filtering {
        p.lock(); // go on without it: Windows may be shutting down
        let gone = remove(p);
        p.set_note(if gone { "Driver off: Tattle is stopped." } else { STUCK });
    }
    p.beat(Phase::Off);
    p.release();
}

/// The driver stopped talking to us. Returns the exit code that makes Windows restart the service.
pub fn failed(p: &mut dyn Platform, now: SystemTime) -> i32 {
    p.apply_fallback(); // before the driver goes and lets everything through
    p.lock();
    p.add_failure(now);
    if !remove(p) { p.set_note(STUCK); }
    p.release();
    1
}

fn describe(e: LoadError) -> String {
    match e {
        LoadError::Missing => "Driver off: the driver file is missing.".into(),
        LoadError::WrongFile | LoadError::WrongVersion(_) => "Driver off: the driver file is not the expected version.".into(),
        LoadError::PortmasterPresent => "Driver off: Portmaster is installed. Uninstall it to use Tattle.".into(),
        LoadError::Windows(e) => format!("Driver off: Windows refused to load it ({e})."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    struct Fake {
        calls: Vec<String>,
        locks: bool,
        leftover: bool,
        unloads: bool,
        state: LoadState,
        load: Option<LoadError>,
        version: [u8; 4],
        note: String,
    }
    impl Default for Fake {
        fn default() -> Self {
            Fake { calls: vec![], locks: true, leftover: false, unloads: true, state: LoadState::default(),
                load: None, version: [2, 1, 2, 0], note: String::new() }
        }
    }
    impl Fake {
        fn did(&mut self, what: &str) { self.calls.push(what.into()); }
        fn has(&self, what: &str) -> bool { self.calls.iter().any(|c| c == what) }
    }
    impl Platform for Fake {
        fn lock(&mut self) -> bool { self.did("lock"); self.locks }
        fn release(&mut self) { self.did("release") }
        fn loaded(&mut self) -> bool { self.leftover }
        fn unload(&mut self) -> bool { self.did("unload"); self.unloads }
        fn shutdown_driver(&mut self) { self.did("shutdown") }
        fn load_state(&mut self) -> io::Result<LoadState> { Ok(self.state.clone()) }
        fn mark_loaded(&mut self) -> io::Result<()> { self.did("mark"); Ok(()) }
        fn clear_loaded(&mut self) { self.did("clear") }
        fn beat(&mut self, phase: Phase) { self.did(&format!("beat {phase:?}")) }
        fn load(&mut self) -> Result<(), LoadError> { self.did("load"); self.load.take().map_or(Ok(()), Err) }
        fn start_pump(&mut self) { self.did("pump") }
        fn version(&mut self) -> io::Result<[u8; 4]> { self.did("version"); Ok(self.version) }
        fn add_failure(&mut self, _: SystemTime) { self.did("failure") }
        fn apply_fallback(&mut self) { self.did("blocks") }
        fn remove_fallback(&mut self) { self.did("no blocks") }
        fn set_note(&mut self, text: &str) { self.note = text.into() }
    }

    const NOW: SystemTime = UNIX_EPOCH;

    #[test]
    fn start_follows_the_decided_order() {
        let mut p = Fake::default();
        assert_eq!(start(&mut p, NOW), Started::Filtering);
        assert_eq!(p.calls, ["lock", "mark", "beat Loading", "load", "pump", "version", "beat Running", "no blocks", "release"]);
        assert_eq!(p.note, "Driver on.");
    }

    #[test]
    fn filters_go_only_after_the_driver_answers() {
        let mut p = Fake::default();
        start(&mut p, NOW);
        let at = |what: &str| p.calls.iter().position(|c| c == what).unwrap();
        assert!(at("no blocks") > at("version") && !p.has("blocks"));
        let mut p = Fake { version: [2, 1, 1, 0], ..Default::default() };
        start(&mut p, NOW);
        assert!(p.has("blocks") && !p.has("no blocks"));
    }

    #[test]
    fn idle_after_a_crash_applies_blocks() {
        for state in [LoadState { marker: true, ..Default::default() }, LoadState { failures: vec![NOW; 3], ..Default::default() }] {
            let mut p = Fake { state, ..Default::default() };
            start(&mut p, NOW);
            assert_eq!(p.calls, ["lock", "blocks", "release"]);
        }
    }

    #[test]
    fn switched_off_by_the_user_applies_nothing() {
        let mut p = Fake { state: LoadState { held: true, ..Default::default() }, ..Default::default() };
        start(&mut p, NOW);
        assert_eq!(p.calls, ["lock", "release"]);
        let mut p = Fake::default();
        stop(&mut p, &Started::Filtering);
        assert!(!p.has("blocks"));
    }

    #[test]
    fn leftover_driver_is_removed_first() {
        let mut p = Fake { leftover: true, ..Default::default() };
        assert_eq!(start(&mut p, NOW), Started::Filtering);
        assert_eq!(p.calls[..4], ["lock", "unload", "clear", "mark"]);
    }

    #[test]
    fn stuck_leftover_is_not_loaded_over() {
        let mut p = Fake { leftover: true, unloads: false, ..Default::default() };
        assert_eq!(start(&mut p, NOW), Started::Idle("Driver could not be removed. Restart the PC.".into()));
        assert!(!p.has("load") && !p.has("clear") && p.has("blocks") && p.has("release"));
    }

    #[test]
    fn busy_lock_restores_traffic_and_asks_for_another_try() {
        let mut p = Fake { locks: false, leftover: true, ..Default::default() };
        assert_eq!(start(&mut p, NOW), Started::Busy);
        assert_eq!(p.calls, ["lock", "blocks", "shutdown"]);
        assert_eq!(p.note, "Driver off: another part of Tattle is still using it. Trying again.");
    }

    #[test]
    fn refused_load_leaves_no_marker() {
        let refused = io::Error::other("code 5");
        for (error, text) in [
            (LoadError::Missing, "Driver off: the driver file is missing."),
            (LoadError::WrongFile, "Driver off: the driver file is not the expected version."),
            (LoadError::PortmasterPresent, "Driver off: Portmaster is installed. Uninstall it to use Tattle."),
            (LoadError::Windows(refused), "Driver off: Windows refused to load it (code 5)."),
        ] {
            let mut p = Fake { load: Some(error), ..Default::default() };
            assert_eq!(start(&mut p, NOW), Started::Idle(text.into()));
            assert_eq!(p.note, text);
            assert_eq!(p.calls, ["lock", "mark", "beat Loading", "load", "unload", "clear", "beat Off", "blocks", "release"]);
        }
    }

    #[test]
    fn wrong_version_is_unloaded_again() {
        let mut p = Fake { version: [2, 1, 1, 0], ..Default::default() };
        assert_eq!(start(&mut p, NOW), Started::Idle("Driver off: the driver file is not the expected version.".into()));
        assert_eq!(p.calls[4..], ["pump", "version", "unload", "clear", "beat Off", "blocks", "release"]);
    }

    #[test]
    fn holds_never_touch_the_driver() {
        let unclean = LoadState { marker: true, ..Default::default() };
        let failing = LoadState { failures: vec![NOW; 3], ..Default::default() };
        let held = LoadState { held: true, ..Default::default() };
        for (state, text) in [
            (unclean, r#"Driver off: Windows stopped unexpectedly last time. Run "tattle-guard on" to try again."#),
            (failing, r#"Driver off: it failed 3 times in 10 minutes. Run "tattle-guard on" to try again."#),
            (held, "Driver off: you turned it off."),
        ] {
            let mut p = Fake { state, ..Default::default() };
            assert_eq!(start(&mut p, NOW), Started::Idle(text.into()));
            assert_eq!(p.note, text);
            assert!(!p.calls.iter().any(|c| ["mark", "load", "unload"].contains(&c.as_str())), "{text}");
        }
    }

    #[test]
    fn pump_ending_without_a_stop_is_a_failure() {
        let mut p = Fake::default();
        assert_eq!(failed(&mut p, NOW), 1);
        assert_eq!(p.calls, ["blocks", "lock", "failure", "unload", "clear", "release"]);
    }

    #[test]
    fn stop_clears_the_marker_only_after_unload() {
        let mut p = Fake::default();
        stop(&mut p, &Started::Filtering);
        assert_eq!(p.calls, ["lock", "unload", "clear", "beat Off", "release"]);
        let mut p = Fake { unloads: false, ..Default::default() };
        stop(&mut p, &Started::Filtering);
        assert!(!p.has("clear"));
        assert_eq!(p.note, "Driver could not be removed. Restart the PC.");
    }

    #[test]
    fn stopping_while_idle_keeps_the_crash_warning() {
        let mut p = Fake { note: "why it is off".into(), ..Default::default() };
        stop(&mut p, &Started::Idle(String::new()));
        assert_eq!(p.calls, ["beat Off", "release"]);
        assert_eq!(p.note, "why it is off");
    }
}
