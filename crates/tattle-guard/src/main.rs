// SPDX-License-Identifier: GPL-3.0-only
//! Watches the filtering service and gives the internet back when it fails.
mod recover;
mod switch;

use recover::{recover, Actions, Outcome, NOBODY};
use std::ffi::OsString;
use std::sync::mpsc;
use std::time::{Duration, SystemTime};
use tattle_core::watch::{Seen, Watch};
use tattle_win::clock::{awake, ProcId};
use tattle_win::data::DataDir;
use tattle_win::host::Host;
use tattle_win::state::{DriverLock, Phase, StateDir};
use tattle_win::{driver, wfp, GUARD};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

const TICK: Duration = Duration::from_millis(250);

define_windows_service!(ffi_main, service_main);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.iter().map(String::as_str).collect::<Vec<_>>();
    if command.is_empty() {
        if service_dispatcher::start(GUARD, ffi_main).is_ok() { return; }
        fail("Use: tattle-guard on | off | status");
    }
    if !matches!(command[..], ["on" | "off" | "status"]) { fail("Use: tattle-guard on | off | status"); }
    if unsafe { IsUserAnAdmin() } == 0 { fail("Run this as administrator."); }
    let result = match command[0] {
        "on" => switch::on(),
        "off" => if switch::off() { Ok(()) } else { std::process::exit(1) },
        _ => switch::status(),
    };
    if let Err(e) = result { fail(&e); }
}

fn fail(text: &str) -> ! {
    eprintln!("{text}");
    std::process::exit(1);
}

fn service_main(_: Vec<OsString>) {
    let (tell, stop) = mpsc::channel();
    let Ok(host) = Host::register(GUARD, move || { let _ = tell.send(()); }) else { return };
    let _ = host.starting();
    let Ok(state) = StateDir::installed() else { let _ = host.stopped(1); return };
    let _ = host.running();
    state.log("guard: watching");

    let mut watch = Watch::new(awake());
    let mut windows = Windows { state, lock: None };
    let mut pause = TICK;
    while let Err(mpsc::RecvTimeoutError::Timeout) = stop.recv_timeout(pause) {
        pause = TICK;
        let beat = windows.state.read_beat();
        let seen = Seen {
            driver_loaded: driver::loaded(),
            service_alive: beat.is_some_and(|b| b.service.alive()),
            idle: beat.is_some_and(|b| b.phase == Phase::Off),
            seq: beat.map_or(0, |b| b.seq),
        };
        let Some(why) = watch.check(awake(), seen) else { continue };
        windows.state.log(&format!("guard: service {why:?}, stepping in"));
        let outcome = recover(&mut windows, beat.map_or(NOBODY, |b| b.service), why);
        windows.state.log(&format!("guard: {outcome:?}"));
        // Once traffic flows there is no hurry to try again.
        if outcome == (Outcome::StillLoaded { traffic_flows: true }) { pause = Duration::from_secs(10); }
        watch = Watch::new(awake());
    }
    windows.state.log("guard: stopped");
    let _ = host.stopped(0);
}

struct Windows {
    state: StateDir,
    lock: Option<DriverLock>,
}

impl Windows {
    /// True if there was none.
    fn note_problem(&self, what: &str, r: std::io::Result<()>) -> bool {
        if let Err(e) = &r { self.state.log(&format!("guard: {what}: {e}")); }
        r.is_ok()
    }
}

impl Actions for Windows {
    fn owner(&mut self) -> Option<ProcId> { self.state.read_beat().map(|b| b.service).filter(ProcId::alive) }
    fn idle(&mut self) -> bool { self.state.read_beat().is_some_and(|b| b.phase == Phase::Off) }
    fn shutdown_driver(&mut self) -> bool { self.note_problem("shutting the driver down", driver::request_shutdown()) }
    fn apply_fallback(&mut self) {
        // The user wants it off, with working internet.
        if self.state.load_state().is_ok_and(|s| s.held) { return; }
        self.state.log(&format!("guard: {}", wfp::apply_saved(&DataDir::installed())));
    }
    fn terminate(&mut self, p: ProcId) { self.note_problem("ending the service", p.terminate()); }
    fn lock(&mut self) -> bool {
        self.lock = self.state.lock(Duration::from_secs(8)).unwrap_or_default();
        self.lock.is_some()
    }
    fn release(&mut self) { self.lock = None; }
    fn unload(&mut self) -> bool { driver::unload(&|t| self.state.log(&format!("guard: {t}"))) }
    fn clear_loaded(&mut self) { self.note_problem("clearing the marker", self.state.clear_loaded()); }
    fn add_failure(&mut self) { self.note_problem("recording the failure", self.state.add_failure(SystemTime::now())); }
    fn set_note(&mut self, text: &str) { let _ = self.state.set_note(text); }
}
