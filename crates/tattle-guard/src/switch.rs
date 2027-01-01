// SPDX-License-Identifier: GPL-3.0-only
//! The commands `on`, `off` and `status`.
use crate::recover::STUCK;
use std::io;
use std::sync::mpsc;
use std::thread::sleep;
use std::time::{Duration, Instant};
use tattle_win::clock::ProcId;
use tattle_win::state::StateDir;
use tattle_win::{driver, wfp, GUARD, SERVICE};
use windows_service::service::{Service, ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const PATIENCE: Duration = Duration::from_secs(5);

const STILL_BLOCKING: &str = "Tattle is off, but Windows still blocks what your rules block. Restart the PC.";

const RESCUE_AFTER: Duration = Duration::from_millis(1500);

/// Restores the internet. Carries on past every problem, because this is the last resort.
pub fn off() -> bool {
    let state = StateDir::installed().ok();
    let log = |t: &str| if let Some(s) = &state { s.log(&format!("switch: {t}")) };
    if let Some(s) = &state { report("remembering that Tattle is off", s.hold()); }
    log("off");
    // The guard first, or it would bring the service back.
    with_rescue(|| stop_all(&[GUARD, SERVICE]), RESCUE_AFTER, || {
        log("stopping takes long, restoring the internet first");
        if let Err(e) = driver::request_shutdown() { log(&format!("shutting the driver down: {e}")); }
    });
    // Without the lock too: nothing may keep the internet off.
    let _lock = state.as_ref().and_then(|s| s.lock(Duration::from_secs(3)).ok().flatten());
    let was_loaded = driver::loaded();
    let gone = driver::unload(&log);
    // Only now, because the guard or the service could have set them until they stopped.
    let open = wfp::remove();
    if let Err(e) = &open { log(&format!("removing the permanent blocks: {e}")); }
    let open = open.is_ok();
    if let Some(s) = &state {
        // Without a loaded driver the marker is the warning from a blue screen; keep that.
        if was_loaded && gone { report("clearing the marker", s.clear_loaded()); }
        let _ = s.set_note(match (gone, open) { (false, _) => STUCK, (_, false) => STILL_BLOCKING, _ => "Driver off: you turned it off." });
    }
    println!("{}", match (gone, open) { (false, _) => STUCK, (_, false) => STILL_BLOCKING, _ => "Internet restored. Tattle is off." });
    gone && open
}

/// Does `work`, and if that takes longer than `wait`, does `rescue` meanwhile.
/// Not at once, because a healthy service would count the rescue as a failure.
fn with_rescue<T: Send>(work: impl FnOnce() -> T + Send, wait: Duration, rescue: impl FnOnce()) -> T {
    std::thread::scope(|s| {
        let (tell, done) = mpsc::channel();
        let worker = s.spawn(move || { let r = work(); let _ = tell.send(()); r });
        if done.recv_timeout(wait) == Err(mpsc::RecvTimeoutError::Timeout) { rescue(); }
        worker.join().unwrap_or_else(|p| std::panic::resume_unwind(p))
    })
}

pub fn on() -> Result<(), String> {
    let state = StateDir::installed().map_err(|_| "Tattle is not installed.".to_string())?;
    if !state.filtering() { stop_all(&[SERVICE]); } // it may be running without the driver
    let lock = state.lock(Duration::from_secs(8)).map_err(|e| e.to_string())?
        .ok_or("Another part of Tattle is still using the driver. Try again in a moment.")?;
    if state.filtering() {
        state.forgive().map_err(|e| e.to_string())?;
    } else {
        if !driver::unload(&|t| state.log(&format!("switch: {t}"))) { return Err(STUCK.into()); }
        state.clear_holds().map_err(|e| e.to_string())?;
    }
    drop(lock); // the service needs it
    // The driver must never load without the guard watching.
    for (name, wait) in [(GUARD, PATIENCE), (SERVICE, 2 * PATIENCE)] {
        let started = start(name);
        let begun = Instant::now();
        while state_of(name) != Some(ServiceState::Running) {
            if begun.elapsed() > wait {
                return Err(format!("{name} did not start. {}", started.err().map_or(state.note(), |e| e.to_string())));
            }
            sleep(Duration::from_millis(100));
        }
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

fn service(name: &str) -> windows_service::Result<Service> {
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP;
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?.open_service(name, access)
}

fn state_of(name: &str) -> Option<ServiceState> { Some(service(name).ok()?.query_status().ok()?.current_state) }

fn start(name: &str) -> windows_service::Result<()> {
    if state_of(name) == Some(ServiceState::Running) { return Ok(()); }
    service(name)?.start::<&str>(&[])
}

fn stop_all(names: &[&'static str]) {
    let forced = names.iter().filter(|n| stop(n)).count() > 0;
    if forced {
        // Windows restarts what was ended by force, so stop that too.
        sleep(Duration::from_millis(1500));
        for n in names { stop(n); }
    }
}

/// Stops a service within [`PATIENCE`]. True if it had to be ended by force.
fn stop(name: &'static str) -> bool {
    let Ok(s) = service(name) else { return false };
    let begun = Instant::now();
    let (finished, asking) = mpsc::channel::<()>();
    // On a thread of its own, because Windows waits up to 30 s for a frozen service to react.
    std::thread::spawn(move || {
        let Ok(s) = service(name) else { return };
        // A service that is still starting refuses, so ask again. Never once we are finished here:
        // that would stop a service that was started since.
        while asking.try_recv() == Err(mpsc::TryRecvError::Empty) && s.stop().is_err() {
            sleep(Duration::from_millis(100));
        }
    });
    let forced = loop {
        let Ok(now) = s.query_status() else { break false };
        if now.current_state == ServiceState::Stopped { break false; }
        if begun.elapsed() > PATIENCE {
            let ended = now.process_id.and_then(ProcId::of).map_or(Ok(()), |p| p.terminate());
            report(&format!("ending {name}"), ended);
            break true;
        }
        sleep(Duration::from_millis(100));
    };
    drop(finished);
    forced
}

fn report(what: &str, r: io::Result<()>) {
    if let Err(e) = r { eprintln!("Problem while {what}: {e}"); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    #[test]
    fn traffic_is_restored_while_a_stop_is_still_stuck() {
        let (stopped, opened_early) = (AtomicBool::new(false), AtomicBool::new(false));
        let work = || { sleep(Duration::from_millis(400)); stopped.store(true, SeqCst); 7 };
        let result = with_rescue(work, Duration::from_millis(50), || opened_early.store(!stopped.load(SeqCst), SeqCst));
        assert_eq!(result, 7);
        assert!(opened_early.load(SeqCst));
    }

    #[test]
    fn quick_stop_needs_no_rescue() {
        assert_eq!(with_rescue(|| 7, Duration::from_secs(5), || panic!("a healthy service would count this as a failure")), 7);
    }
}
