// SPDX-License-Identifier: GPL-3.0-only
//! The filtering service: loads the driver and answers it by the user's rules.
mod asker;
mod blocks;
mod engine;
mod lifecycle;
mod platform;
mod pump;
mod recorder;
mod world;

use asker::Asker;
use blocks::Blocks;
use engine::Engine;
use lifecycle::{failed, start, stop, Started};
use platform::Windows;
use recorder::Recorder;
use std::ffi::OsString;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, SystemTime};
use tattle_core::message::{NewConn, Verdict};
use tattle_core::ruleset::Ruleset;
use tattle_win::clock::boot_id;
use tattle_win::data::{DataDir, Watch};
use tattle_win::dnslog::{clear_dns_cache, DnsLog};
use tattle_win::host::Host;
use tattle_win::signature::Signatures;
use tattle_win::state::StateDir;
use tattle_win::{wfp, SERVICE};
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

    let data = DataDir::installed();
    let watch = Watch::new(&data);
    let (rules, complaint) = data.load_rules();
    let signatures = Arc::new(Signatures::open(&data));
    let world = Arc::new(world::Windows::new(signatures.clone()));
    let s = state.clone();
    let recorder = Arc::new(Recorder::start(&data, move |t| s.log(&format!("service: {t}"))));
    let r = recorder.clone();
    let engine = Arc::new(Engine::new(world.clone(), rules.clone(), boot_id(), move |n| r.tell(n)));
    let e = engine.clone();
    match DnsLog::start(move |pid, answer, at| e.learn(&answer, Some(pid), at)) {
        Ok(dns) => world.listen(Some(dns)),
        Err(e) => state.log(&format!("service: no DNS events from Windows: {e}")),
    }
    clear_dns_cache();
    world::check_running(&signatures, &rules, Duration::from_secs(3));
    let mut blocks = Blocks::new(&data, signatures.clone());
    if let Err(e) = blocks.update(&rules) { state.log(&format!("service: saving the permanent blocks: {e}")); }
    let _asker = Asker::start(engine.clone());

    let e = engine.clone();
    let mut windows = Windows::new(state.clone(), Arc::new(move |c: &NewConn| decide(&e, c)), engine.clone(), tell);
    let started = start(&mut windows, SystemTime::now());
    if let Some(text) = complaint {
        state.log(&format!("service: {text}"));
        let _ = state.set_note(&format!("{} {text}", state.note()));
    }
    let filtering = started == Started::Filtering;
    look_after(engine, rules, watch, blocks, filtering, signatures.clone(), state.clone());
    let _ = host.running();
    // Leaving without saying "stopped" makes Windows restart the service.
    if started == Started::Busy { std::process::exit(1); }
    loop {
        match next(&messages, &state, &windows) {
            Message::PumpEnded(why) if started == Started::Filtering => {
                state.log(&format!("service: the driver stopped answering: {why:?}"));
                let code = failed(&mut windows, SystemTime::now());
                recorder.stop();
                std::process::exit(code);
            }
            Message::PumpEnded(_) => {} // an expected end, after a driver that was refused
            Message::Stop => break,
        }
    }
    let _ = host.stopping();
    stop(&mut windows, &started);
    world.listen(None);
    signatures.save();
    recorder.stop();
    let _ = host.stopped(0);
}

/// Every second: notices new rules, ends temporary ones and tidies up.
fn look_after(engine: Arc<Engine>, mut rules: Ruleset, mut watch: Watch, mut blocks: Blocks, filtering: bool,
    signatures: Arc<Signatures>, state: Arc<StateDir>) {
    thread::spawn(move || for second in 1u64.. {
        thread::sleep(Duration::from_secs(1));
        let mut changed = false;
        match watch.look() {
            Some(Ok(new)) => {
                rules = new;
                changed = true;
                engine.send(&engine.set_rules(rules.clone()));
            }
            Some(Err(e)) => state.log(&format!("service: the new rules cannot be used, the old ones stay: {e}")),
            None => {}
        }
        engine.tick();
        // Programs that were checked since can add paths to the blocks.
        if changed || second % 10 == 0 {
            match blocks.update(&rules) {
                Ok(true) if !filtering && state.load_state().is_ok_and(|s| !s.held) => {
                    state.log(&format!("service: {}", wfp::apply_saved(&DataDir::installed())));
                }
                Ok(_) => {}
                // The next round tries again, but the log must not fill up.
                Err(e) => if changed { state.log(&format!("service: saving the permanent blocks: {e}")); }
            }
        }
        // The guard may have set them while this service was starting.
        if second == 10 && filtering { let _ = wfp::remove(); }
        if second % 30 == 0 { signatures.save(); }
    });
}

/// Unloading must finish before Windows turns off, or the next start looks like one after a blue screen.
fn allow_time_at_shutdown() {
    let _ = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(SERVICE, ServiceAccess::CHANGE_CONFIG))
        .and_then(|s| s.set_preshutdown_timeout(Duration::from_secs(15)));
}

#[cfg(not(feature = "livecheck"))]
fn decide(engine: &Engine, c: &NewConn) -> Option<Verdict> { engine.decide(c) }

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
fn decide(engine: &Engine, c: &NewConn) -> Option<Verdict> {
    if c.flow.protocol == 6 && !c.inbound {
        match c.flow.remote.port() {
            47999 => return None,
            47997 => unsafe { NtSuspendProcess(-1isize as _); }, // -1 is this process
            47998 => loop { std::thread::sleep(Duration::from_secs(3600)) },
            _ => {}
        }
    }
    engine.decide(c)
}

/// Adds the answer times to the note once a second.
#[cfg(feature = "livecheck")]
fn next(messages: &mpsc::Receiver<Message>, state: &StateDir, windows: &Windows) -> Message {
    loop {
        match messages.recv_timeout(Duration::from_secs(1)) {
            Ok(m) => return m,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Message::Stop,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(note) = pump::speed_note(&windows.speed) { let _ = state.set_note(&note); }
            }
        }
    }
}
