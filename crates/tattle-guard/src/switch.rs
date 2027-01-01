// SPDX-License-Identifier: GPL-3.0-only
//! The commands `on`, `off` and `status`.
use crate::recover::STUCK;
use std::io;
use std::thread::sleep;
use std::time::{Duration, Instant};
use tattle_win::clock::ProcId;
use tattle_win::state::{Phase, StateDir};
use tattle_win::{driver, GUARD, SERVICE};
use windows_service::service::{Service, ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const PATIENCE: Duration = Duration::from_secs(5);

/// Restores the internet. Carries on past every problem, because this is the last resort.
pub fn off() -> bool {
    let state = StateDir::installed();
    if let Ok(s) = &state {
        report("remembering that Tattle is off", s.hold());
        s.log("switch: off");
    }
    // The guard first, or it would bring the service back.
    let forced = [stop(GUARD), stop(SERVICE)];
    if forced.contains(&true) {
        // Windows restarts what was ended by force. The service then sees the hold and stays idle.
        sleep(Duration::from_millis(1500));
        stop(GUARD);
        stop(SERVICE);
    }
    let was_loaded = driver::loaded();
    let gone = driver::unload();
    if let Ok(s) = &state {
        // Without a loaded driver the marker is the warning from a blue screen; keep that.
        if was_loaded && gone { report("clearing the marker", s.clear_loaded()); }
        let _ = s.set_note(if gone { "Driver off: you turned it off." } else { STUCK });
    }
    println!("{}", if gone { "Internet restored. Tattle is off." } else { STUCK });
    gone
}

pub fn on() -> Result<(), String> {
    let state = StateDir::installed().map_err(|_| "Tattle is not installed.".to_string())?;
    if filtering(&state) {
        state.forgive().map_err(|e| e.to_string())?;
    } else {
        stop(SERVICE); // it may be running without the driver
        if driver::loaded() && !driver::unload() { return Err(STUCK.into()); }
        state.clear_holds().map_err(|e| e.to_string())?;
    }
    for name in [GUARD, SERVICE] { start(name).map_err(|e| format!("{name} did not start: {e}"))?; }
    let begun = Instant::now();
    while !filtering(&state) && state_of(SERVICE) != Some(ServiceState::Running) && begun.elapsed() < 2 * PATIENCE {
        sleep(Duration::from_millis(100));
    }
    status()
}

pub fn status() -> Result<(), String> {
    let state = StateDir::installed().map_err(|_| "Tattle is not installed.".to_string())?;
    for (label, name) in [("Service", SERVICE), ("Guard", GUARD)] {
        let text = match state_of(name) {
            None => "not installed",
            Some(ServiceState::Running) => "running",
            Some(ServiceState::Stopped) => "stopped",
            Some(_) => "changing",
        };
        println!("{label}: {text}");
    }
    println!("Driver: {}", if driver::loaded() { "loaded" } else { "not loaded" });
    println!("{}", state.note());
    Ok(())
}

fn filtering(state: &StateDir) -> bool {
    driver::loaded() && state.read_beat().is_some_and(|b| b.phase == Phase::Running && b.service.alive())
}

fn service(name: &str) -> windows_service::Result<Service> {
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP;
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?.open_service(name, access)
}

fn state_of(name: &str) -> Option<ServiceState> { Some(service(name).ok()?.query_status().ok()?.current_state) }

fn start(name: &str) -> windows_service::Result<()> {
    if state_of(name) == Some(ServiceState::Running) { return Ok(()); }
    service(name)?.start::<&str>(&[])
}

/// Stops a service. True if it had to be ended by force.
fn stop(name: &str) -> bool {
    let Ok(s) = service(name) else { return false };
    let begun = Instant::now();
    let mut asked = false;
    loop {
        let Ok(now) = s.query_status() else { return false };
        if now.current_state == ServiceState::Stopped { return false; }
        // A service that is still starting refuses, so ask again.
        if !asked { asked = s.stop().is_ok(); }
        if begun.elapsed() > PATIENCE {
            let ended = now.process_id.and_then(ProcId::of).map_or(Ok(()), |p| p.terminate());
            report(&format!("ending {name}"), ended);
            return true;
        }
        sleep(Duration::from_millis(100));
    }
}

fn report(what: &str, r: io::Result<()>) {
    if let Err(e) = r { eprintln!("Problem while {what}: {e}"); }
}
