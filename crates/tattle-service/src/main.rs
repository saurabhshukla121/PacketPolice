// SPDX-License-Identifier: GPL-3.0-only
//! The filtering service. In this step it loads the driver and allows everything.
mod lifecycle;
mod platform;
mod pump;

use lifecycle::{failed, start, stop, Started};
use platform::Windows;
use std::ffi::OsString;
use std::sync::{mpsc, Arc};
use std::time::{Duration, SystemTime};
use tattle_core::message::{NewConn, Verdict};
use tattle_win::host::Host;
use tattle_win::state::StateDir;
use tattle_win::SERVICE;
use windows_service::service::ServiceAccess;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub enum Message {
    Stop,
    PumpEnded(Result<(), String>),
}

define_windows_service!(ffi_main, service_main);

fn main() {
    if service_dispatcher::start(SERVICE, ffi_main).is_err() {
        eprintln!("This is a Windows service. Start it with \"tattle-guard on\".");
        std::process::exit(1);
    }
}

fn service_main(_: Vec<OsString>) {
    let (tell, messages) = mpsc::channel();
    let on_stop = tell.clone();
    let Ok(host) = Host::register(SERVICE, move || { let _ = on_stop.send(Message::Stop); }) else { return };
    let _ = host.starting();
    let state = match StateDir::installed() {
        Ok(s) => Arc::new(s),
        Err(_) => { let _ = host.stopped(1); return } // not installed properly; restarting would not help
    };
    state.log("service: starting");
    allow_time_at_shutdown();

    let mut windows = Windows::new(state.clone(), Arc::new(decide), tell);
    let started = start(&mut windows, SystemTime::now());
    let _ = host.running();
    // Leaving without saying "stopped" makes Windows restart the service.
    if started == Started::Busy { std::process::exit(1); }
    loop {
        match next(&messages, &state, &windows) {
            Message::PumpEnded(why) if started == Started::Filtering => {
                state.log(&format!("service: the driver stopped answering: {why:?}"));
                std::process::exit(failed(&mut windows, SystemTime::now()));
            }
            Message::PumpEnded(_) => {} // an expected end, after a driver that was refused
            Message::Stop => break,
        }
    }
    let _ = host.stopping();
    stop(&mut windows, &started);
    let _ = host.stopped(0);
}

/// Unloading must finish before Windows turns off, or the next start looks like one after a blue screen.
fn allow_time_at_shutdown() {
    let _ = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(SERVICE, ServiceAccess::CHANGE_CONFIG))
        .and_then(|s| s.set_preshutdown_timeout(Duration::from_secs(15)));
}

#[cfg(not(feature = "livecheck"))]
fn decide(_: &NewConn) -> Option<Verdict> { Some(Verdict::Accept) }

#[cfg(not(feature = "livecheck"))]
fn next(messages: &mpsc::Receiver<Message>, _: &StateDir, _: &Windows) -> Message {
    messages.recv().unwrap_or(Message::Stop)
}

#[cfg(feature = "livecheck")]
#[link(name = "ntdll")]
extern "system" {
    fn NtSuspendProcess(process: *mut std::ffi::c_void) -> i32;
}

/// Port 47999 is held forever, port 47998 freezes the event loop, port 47997 the whole service.
#[cfg(feature = "livecheck")]
fn decide(c: &NewConn) -> Option<Verdict> {
    if c.flow.protocol == 6 && !c.inbound {
        match c.flow.remote.port() {
            47999 => return None,
            47997 => unsafe { NtSuspendProcess(-1isize as _); }, // -1 is this process
            47998 => loop { std::thread::sleep(Duration::from_secs(3600)) },
            _ => {}
        }
    }
    Some(Verdict::Accept)
}

/// Adds the answer times to the note once a second.
#[cfg(feature = "livecheck")]
fn next(messages: &mpsc::Receiver<Message>, state: &StateDir, windows: &Windows) -> Message {
    loop {
        match messages.recv_timeout(Duration::from_secs(1)) {
            Ok(m) => return m,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Message::Stop,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let (Some(half), Some(most)) = (windows.speed.percentile(0.5), windows.speed.percentile(0.95)) {
                    let _ = state.set_note(&format!("Driver on. Answer time us: 50%={} 95%={}", half.as_micros(), most.as_micros()));
                }
            }
        }
    }
}
