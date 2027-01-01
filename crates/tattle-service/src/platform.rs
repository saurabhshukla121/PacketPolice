// SPDX-License-Identifier: GPL-3.0-only
//! The real driver and state folder behind [`Platform`].
use crate::engine::Engine;
use crate::lifecycle::Platform;
use crate::pump::{housekeeping, pump, Busy, Decide, Speed};
use crate::Message;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};
use tattle_core::load::LoadState;
use tattle_win::clock::{self, awake, ProcId};
use tattle_win::data::DataDir;
use tattle_win::device::{Device, DriverLink};
use tattle_win::driver::{self, LoadError};
use tattle_win::state::{Beat, DriverLock, Phase, StateDir};
use tattle_win::{wfp, INSTALL_DIR};

const LOCK_WAIT: Duration = Duration::from_secs(8);
const EVENT_STUCK: Duration = Duration::from_secs(2);
const LOADING_STUCK: Duration = Duration::from_secs(3);

/// No beat while something is stuck, so that the guard steps in.
fn may_beat(event_waiting: Duration, phase: Phase, in_phase: Duration) -> bool {
    event_waiting <= EVENT_STUCK && (phase != Phase::Loading || in_phase < LOADING_STUCK)
}

pub struct Windows {
    state: Arc<StateDir>,
    heart: Arc<Heart>,
    busy: Arc<Busy>,
    pub speed: Arc<Speed>,
    decide: Arc<Decide>,
    engine: Arc<Engine>,
    tell: Sender<Message>,
    lock: Option<DriverLock>,
    running: Option<Running>,
}

struct Running {
    device: Arc<Device>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Windows {
    pub fn new(state: Arc<StateDir>, decide: Arc<Decide>, engine: Arc<Engine>, tell: Sender<Message>) -> Self {
        let busy = Arc::new(Busy::default());
        let heart = Arc::new(Heart { state: state.clone(), now: Mutex::new((0, Phase::Off, awake())) });
        let (h, b, e) = (heart.clone(), busy.clone(), engine.clone());
        thread::spawn(move || loop {
            h.regular(b.waiting(awake()).max(e.longest_wait(awake())));
            thread::sleep(Duration::from_secs(1));
        });
        Self { state, heart, busy, speed: Arc::default(), decide, engine, tell, lock: None, running: None }
    }
}

/// The phase can change on one thread while another sends the regular beat.
struct Heart {
    state: Arc<StateDir>,
    now: Mutex<(u64, Phase, Duration)>, // sequence, phase, when the phase began
}

impl Heart {
    fn regular(&self, event_waiting: Duration) {
        let mut now = self.now.lock().unwrap();
        if may_beat(event_waiting, now.1, awake().saturating_sub(now.2)) { self.write(&mut now); }
    }

    fn enter(&self, phase: Phase) {
        let mut now = self.now.lock().unwrap();
        (now.1, now.2) = (phase, awake());
        self.write(&mut now);
    }

    fn write(&self, now: &mut (u64, Phase, Duration)) {
        now.0 += 1;
        self.state.write_beat(&Beat { service: ProcId::current(), seq: now.0, phase: now.1 });
    }
}

impl Platform for Windows {
    fn lock(&mut self) -> bool {
        self.lock = self.state.lock(LOCK_WAIT).unwrap_or_default();
        self.lock.is_some()
    }
    fn release(&mut self) { self.lock = None; }
    fn loaded(&mut self) -> bool { driver::loaded() }
    fn shutdown_driver(&mut self) {
        if let Err(e) = driver::request_shutdown() { self.state.log(&format!("service: shutting the driver down: {e}")); }
    }

    fn unload(&mut self) -> bool {
        if let Some(r) = self.running.take() {
            r.stop.store(true, SeqCst);
            self.engine.disconnect();
            let _ = r.device.shutdown(); // ends the waiting read
            let start = Instant::now();
            for t in &r.threads { t.thread().unpark(); }
            while r.threads.iter().any(|t| !t.is_finished()) && start.elapsed() < Duration::from_secs(3) {
                thread::sleep(Duration::from_millis(10));
            }
            // Our handle closes here. Windows cannot unload the driver while it is open.
        }
        driver::unload(&|t| self.state.log(&format!("service: {t}")))
    }

    fn load_state(&mut self) -> io::Result<LoadState> { self.state.load_state() }
    fn mark_loaded(&mut self) -> io::Result<()> { self.state.mark_loaded() }
    fn clear_loaded(&mut self) {
        if let Err(e) = self.state.clear_loaded() { self.state.log(&format!("service: clearing the marker: {e}")); }
    }
    fn beat(&mut self, phase: Phase) { self.heart.enter(phase) }

    fn load(&mut self) -> Result<(), LoadError> {
        let device = driver::load(&Path::new(INSTALL_DIR).join("driver").join(driver::FILE_NAME),
            &|t| self.state.log(&format!("service: {t}")))?;
        self.running = Some(Running { device: Arc::new(device), stop: Arc::default(), threads: vec![] });
        Ok(())
    }

    fn start_pump(&mut self) {
        let Some(r) = &mut self.running else { return };
        let (link, decide, busy, speed, tell) =
            (r.device.clone(), self.decide.clone(), self.busy.clone(), self.speed.clone(), self.tell.clone());
        self.engine.connect(r.device.clone());
        let engine = self.engine.clone();
        r.threads.push(thread::spawn(move || {
            clock::go_first();
            let run = std::panic::AssertUnwindSafe(|| pump(&*link, &*decide, &|e| engine.on_event(e), &busy, &speed));
            let end = std::panic::catch_unwind(run).unwrap_or_else(|_| Err("the event loop crashed".into()));
            drop(link);
            let _ = tell.send(Message::PumpEnded(end));
        }));
        let (link, stop) = (r.device.clone(), r.stop.clone());
        r.threads.push(thread::spawn(move || {
            let (mut second, mut next) = (0, Instant::now());
            while !stop.load(SeqCst) {
                let now = Instant::now();
                if now < next {
                    thread::park_timeout(next - now);
                    continue;
                }
                second += 1;
                next = now + Duration::from_secs(1);
                for c in housekeeping(second) { let _ = link.send(&c); }
            }
        }));
    }

    fn version(&mut self) -> io::Result<[u8; 4]> {
        self.running.as_ref().ok_or(io::ErrorKind::NotConnected)?.device.version()
    }
    fn add_failure(&mut self, at: SystemTime) {
        if let Err(e) = self.state.add_failure(at) { self.state.log(&format!("service: recording a failure: {e}")); }
    }
    fn set_note(&mut self, text: &str) {
        self.state.log(&format!("service: {text}"));
        let _ = self.state.set_note(text);
    }
    fn apply_fallback(&mut self) { self.state.log(&format!("service: {}", wfp::apply_saved(&DataDir::installed()))); }
    fn remove_fallback(&mut self) {
        if let Err(e) = wfp::remove() { self.state.log(&format!("service: removing the permanent blocks: {e}")); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beats_stop_when_an_event_or_the_loading_is_stuck() {
        let s = Duration::from_secs;
        assert!(may_beat(s(0), Phase::Running, s(3600)));
        assert!(may_beat(s(2), Phase::Running, s(3600)));
        assert!(!may_beat(s(3), Phase::Running, s(3600)));
        assert!(may_beat(s(0), Phase::Loading, s(2)));
        assert!(!may_beat(s(0), Phase::Loading, s(3)), "with 5 s of silence this must stay under 10 s");
        assert!(may_beat(s(0), Phase::Off, s(3600)));
    }
}
