// SPDX-License-Identifier: GPL-3.0-only
//! THROWAWAY SPIKE. Loads Portmaster's signed driver for about a minute, allows all normal traffic,
//! and pauses or blocks only connections made by its own test processes.
//!
//! Safety: a separate guard process switches the driver off if this one dies, hangs or overruns.
mod proto;
mod win;

use proto::{verdict, Conn, Parser, ACCEPT, BLOCK};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{atomic::{AtomicBool, AtomicU64, Ordering::SeqCst}, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

type Res<T> = Result<T, String>;
const DEADLINE: Duration = Duration::from_secs(120);
const SILENCE: Duration = Duration::from_secs(5);
const STUCK_MS: u64 = 3000;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let r = match a.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["run", driver] => run(driver),
        ["guard", mode] => { guard(mode == "dry"); Ok(()) }
        ["probe", addr] => { probe(addr); Ok(()) }
        ["selftest"] => selftest(),
        ["off"] => { switch_off(); Ok(()) }
        _ => Err("usage: kexttest run <driver.sys> | selftest | off".into()),
    };
    if let Err(e) = r { println!("FAILED   {e}"); std::process::exit(1); }
}

// ---------------------------------------------------------------- guard

/// Beats arrive on stdin once a second. 'q' means finished cleanly; a closed pipe means the parent died.
fn guard(dry: bool) {
    let last = Arc::new(Mutex::new(Instant::now()));
    let state = Arc::new(AtomicU64::new(0)); // 0 running, 1 finished, 2 parent gone
    let (l, s) = (last.clone(), state.clone());
    thread::spawn(move || {
        let mut b = [0u8; 1];
        let mut input = std::io::stdin();
        loop {
            match input.read(&mut b) {
                Ok(1) if b[0] == b'q' => return s.store(1, SeqCst),
                Ok(1) => *l.lock().unwrap() = Instant::now(),
                _ => return s.store(2, SeqCst),
            }
        }
    });
    let start = Instant::now();
    let why = loop {
        if let Some(w) = trigger(state.load(SeqCst), last.lock().unwrap().elapsed(), start.elapsed()) { break w; }
        thread::sleep(Duration::from_millis(100));
    };
    if why.is_empty() { return; }
    println!("GUARD    {why}: switching the driver off");
    if !dry { switch_off(); }
}

fn trigger(state: u64, silent: Duration, total: Duration) -> Option<&'static str> {
    match state {
        1 => Some(""),
        2 => Some("test program died"),
        _ if silent > SILENCE => Some("test program stopped responding"),
        _ if total > DEADLINE => Some("time limit reached"),
        _ => None,
    }
}

fn switch_off() {
    // The shutdown command first: it makes the driver pass traffic even if unloading has to wait.
    match win::Device::open().and_then(|d| d.shutdown()) {
        Ok(()) => println!("OFF      driver told to let all traffic through"),
        Err(e) => println!("OFF      driver not reachable ({e})"),
    }
    println!("OFF      driver removed: {}", win::stop_and_remove());
}

struct Guard { child: Child, pipe: Arc<Mutex<Option<ChildStdin>>> }

impl Guard {
    fn start(mode: &str, busy_ms: Arc<dyn Fn() -> u64 + Send + Sync>) -> Res<Self> {
        let mut child = me().args(["guard", mode]).stdin(Stdio::piped()).spawn().map_err(|e| format!("guard did not start: {e}"))?;
        let pipe = Arc::new(Mutex::new(child.stdin.take()));
        let p = pipe.clone();
        thread::spawn(move || loop {
            // No beat while the event loop is stuck, so the guard steps in.
            if busy_ms() < STUCK_MS {
                match p.lock().unwrap().as_mut() { Some(w) => if w.write_all(b".").and_then(|_| w.flush()).is_err() { return }, None => return }
            }
            thread::sleep(Duration::from_secs(1));
        });
        Ok(Self { child, pipe })
    }
    fn finish(mut self) {
        if let Some(mut w) = self.pipe.lock().unwrap().take() { let _ = w.write_all(b"q"); }
        let _ = self.child.wait();
    }
}

fn me() -> Command { Command::new(std::env::current_exe().unwrap()) }

// ---------------------------------------------------------------- driver session

#[derive(Clone, Copy)]
enum Plan { Hold(Duration, u8), Now(u8) }

#[derive(Default)]
struct Shared {
    plans: Mutex<HashMap<u64, Plan>>,
    release: Mutex<HashMap<u64, Instant>>,       // per test process
    held: Mutex<Vec<(Instant, u64, u8)>>,        // when, connection, verdict
    seen: Mutex<Vec<(Conn, Instant)>>,
    busy_since: AtomicU64,                       // ms since t0, 0 when idle
    stop: AtomicBool,
    error: Mutex<Option<String>>,
}

struct Session { dev: Arc<win::Device>, sh: Arc<Shared>, threads: Vec<thread::JoinHandle<()>> }

impl Session {
    fn start(dev: win::Device, sh: Arc<Shared>, t0: Instant) -> Self {
        let dev = Arc::new(dev);
        let (d, s) = (dev.clone(), sh.clone());
        let reader = thread::spawn(move || {
            let (mut buf, mut parser) = (vec![0u8; 256 * 1024], Parser::default());
            loop {
                let n = match d.read(&mut buf) {
                    Ok(n) => n,
                    Err(e) => { if !s.stop.load(SeqCst) { *s.error.lock().unwrap() = Some(format!("reading events: {e}")); } return; }
                };
                s.busy_since.store(t0.elapsed().as_millis() as u64 + 1, SeqCst);
                match parser.push(&buf[..n]) {
                    Ok(conns) => for c in conns { s.decide(&d, c); },
                    Err(e) => { *s.error.lock().unwrap() = Some(e); let _ = d.shutdown(); return; }
                }
                s.busy_since.store(0, SeqCst);
            }
        });
        let (d, s) = (dev.clone(), sh.clone());
        let releaser = thread::spawn(move || while !s.stop.load(SeqCst) {
            let now = Instant::now();
            let due: Vec<_> = { let mut h = s.held.lock().unwrap(); let (due, rest) = h.drain(..).partition(|x| x.0 <= now); *h = rest; due };
            for (_, id, v) in due { let _ = d.write(&verdict(id, v)); }
            thread::sleep(Duration::from_millis(20));
        });
        Self { dev, sh, threads: vec![reader, releaser] }
    }
}

impl Shared {
    fn decide(&self, d: &win::Device, c: Conn) {
        let plan = if c.pid != 0 && c.protocol == 6 && !c.inbound { self.plans.lock().unwrap().get(&c.pid).copied() } else { None };
        match plan {
            Some(Plan::Hold(t, v)) => {
                let at = *self.release.lock().unwrap().entry(c.pid).or_insert_with(|| Instant::now() + t);
                self.held.lock().unwrap().push((at, c.id, v));
            }
            p => { let _ = d.write(&verdict(c.id, if let Some(Plan::Now(v)) = p { v } else { ACCEPT })); }
        }
        self.seen.lock().unwrap().push((c, Instant::now()));
    }
}

/// Runs on every exit path, including panics on the main thread.
impl Drop for Session {
    fn drop(&mut self) {
        self.sh.stop.store(true, SeqCst);
        let ok = self.dev.shutdown();
        println!("INFO     driver shutdown command: {}", if ok.is_ok() { "accepted" } else { "FAILED" });
        for t in self.threads.drain(..) { let _ = t.join(); }
    }
}

// ---------------------------------------------------------------- probes

struct Probe { ok: bool, ms: u128, text: String }

/// A child process, so the driver sees a process of its own to pause or block.
fn probe(addr: &str) {
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line); // wait for "go"
    let t = Instant::now();
    match TcpStream::connect(addr) {
        Err(e) => println!("no|{}|{e}", t.elapsed().as_millis()),
        Ok(mut s) => {
            let ms = t.elapsed().as_millis();
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = s.write_all(b"HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n");
            let mut reply = String::new();
            let _ = BufReader::new(s).read_line(&mut reply);
            println!("{}|{ms}|{}", if reply.starts_with("HTTP/") { "yes" } else { "no" }, reply.trim());
        }
    }
}

fn run_probe(addr: SocketAddr, before: impl FnOnce(u64)) -> Res<(u64, Probe)> {
    let mut c = me().args(["probe", &addr.to_string()]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    let pid = c.id() as u64;
    before(pid);
    c.stdin.take().unwrap().write_all(b"go\n").map_err(|e| e.to_string())?;
    let out = c.wait_with_output().map_err(|e| e.to_string())?;
    let out = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let mut p = out.splitn(3, '|');
    let (ok, ms, text) = (p.next() == Some("yes"), p.next().and_then(|x| x.parse().ok()).ok_or("probe gave no answer")?, p.next().unwrap_or("").to_string());
    Ok((pid, Probe { ok, ms, text }))
}

fn median_connect(addr: SocketAddr) -> Res<u128> {
    let mut t = Vec::new();
    for _ in 0..7 { let (_, p) = run_probe(addr, |_| {})?; if !p.ok { return Err(format!("normal connection failed: {}", p.text)); } t.push(p.ms); }
    t.sort();
    Ok(t[3])
}

/// Sends a burst on a brand-new UDP flow and counts arrivals (Portmaster issue 2322).
fn udp_burst() -> Res<usize> {
    let io = |e: std::io::Error| e.to_string();
    let rx = UdpSocket::bind("127.0.0.1:0").map_err(io)?;
    rx.set_read_timeout(Some(Duration::from_millis(1500))).map_err(io)?;
    let tx = UdpSocket::bind("127.0.0.1:0").map_err(io)?;
    for i in 0..6u8 { tx.send_to(&[i], rx.local_addr().map_err(io)?).map_err(io)?; }
    let mut b = [0; 8];
    Ok((0..6).take_while(|_| rx.recv(&mut b).is_ok()).count())
}

fn target() -> Res<SocketAddr> {
    "example.com:80".to_socket_addrs().map_err(|e| format!("could not look up example.com: {e}"))?.find(|a| a.is_ipv4()).ok_or("example.com has no IPv4 address".into())
}

// ---------------------------------------------------------------- the test

fn report(pass: bool, name: &str, detail: String) { println!("{}     {name}: {detail}", if pass { "PASS" } else { "FAIL" }); }

fn run(driver: &str) -> Res<()> {
    if !win::is_admin() { return Err("needs administrator rights".into()); }
    if win::service_exists() { return Err("a PortmasterKext service already exists; not touching it".into()); }
    if !std::path::Path::new(driver).is_absolute() { return Err("driver path must be absolute".into()); }
    let addr = target()?;
    let (base_ms, base_udp) = (median_connect(addr)?, udp_burst()?);
    println!("INFO     without driver: connect {base_ms} ms, UDP burst {base_udp}/6");

    let t0 = Instant::now();
    let sh = Arc::new(Shared::default());
    let s = sh.clone();
    let guard = Guard::start("live", Arc::new(move || match s.busy_since.load(SeqCst) { 0 => 0, b => (t0.elapsed().as_millis() as u64 + 1).saturating_sub(b) }))?;

    if let Err(e) = win::install_and_start(driver) {
        guard.finish();
        return Err(format!("Windows refused to load the driver: {e}"));
    }
    println!("PASS     driver loaded");
    let result = tests(addr, sh, t0, base_ms, base_udp);
    let removed = win::stop_and_remove();
    report(removed, "driver unloaded and removed", removed.to_string());
    guard.finish();
    let after = run_probe(addr, |_| {})?.1;
    report(after.ok, "internet works after removal", format!("{} ms, {}", after.ms, after.text));
    result
}

fn tests(addr: SocketAddr, sh: Arc<Shared>, t0: Instant, base_ms: u128, base_udp: usize) -> Res<()> {
    let dev = win::Device::open().map_err(|e| format!("could not open the driver: {e}"))?;
    let session = Session::start(dev, sh.clone(), t0); // start answering first, everything else second
    let v = session.dev.version().map_err(|e| format!("version request: {e}"))?;
    if v != [2, 1, 2, 0] { return Err(format!("unexpected driver version {v:?}")); }
    let second = win::Device::open().and_then(|d| d.version());
    if second.is_err() { return Err("the guard could not reach the driver, stopping early".into()); }
    report(true, "version and guard access", format!("{v:?}"));

    let ms = median_connect(addr)?;
    report(ms < base_ms + 100, "normal traffic", format!("connect {ms} ms, was {base_ms} ms"));

    // Each check has its own process and plan, so they can run side by side.
    let cases = [
        (Plan::Hold(Duration::from_secs(5), ACCEPT), 5u128, "pause 5 s, then allow"),
        (Plan::Hold(Duration::from_secs(25), ACCEPT), 25, "pause 25 s, then allow"),
        (Plan::Hold(Duration::from_secs(3), BLOCK), 3, "pause 3 s, then deny"),
        (Plan::Now(BLOCK), 0, "deny at once"),
    ];
    let results: Vec<_> = thread::scope(|t| {
        let running: Vec<_> = cases.iter().map(|&(plan, ..)| {
            let sh = &sh;
            t.spawn(move || run_probe(addr, |pid| { sh.plans.lock().unwrap().insert(pid, plan); }))
        }).collect();
        running.into_iter().map(|h| h.join().unwrap_or_else(|_| Err("probe crashed".into()))).collect()
    });
    for ((plan, secs, name), r) in cases.iter().zip(results) {
        let (pid, p) = r?;
        let allow = matches!(plan, Plan::Hold(_, ACCEPT));
        let on_time = p.ms + 100 >= secs * 1000 && p.ms < secs * 1000 + 5000;
        report(p.ok == allow && on_time, name, format!("{} after {} ms, \"{}\"", if p.ok { "connected" } else { "refused" }, p.ms, p.text));
        let named = sh.seen.lock().unwrap().iter().any(|(c, _)| c.pid == pid && c.at_connect && c.remote == addr.ip() && c.remote_port == addr.port());
        report(named, "  right app identified", named.to_string());
    }
    check(&sh)?;
    let udp = udp_burst()?;
    report(udp == base_udp, "UDP burst (known driver bug)", format!("{udp}/6 arrived, was {base_udp}/6"));

    let seen = sh.seen.lock().unwrap();
    let out: Vec<_> = seen.iter().filter(|(c, _)| c.at_connect).collect();
    let apps: std::collections::HashSet<_> = out.iter().map(|(c, _)| c.pid).collect();
    println!("INFO     {} events, {} connection attempts from {} processes, {} without a process", seen.len(), out.len(), apps.len(), out.iter().filter(|(c, _)| c.pid == 0).count());
    Ok(())
}

fn check(sh: &Shared) -> Res<()> { match sh.error.lock().unwrap().take() { Some(e) => Err(e), None => Ok(()) } }

/// Everything that can be checked without the driver or administrator rights.
fn selftest() -> Res<()> {
    let addr = target()?;
    println!("INFO     connect {} ms, UDP burst {}/6", median_connect(addr)?, udp_burst()?);
    let t = Instant::now();
    Guard::start("dry", Arc::new(|| 0))?.finish();
    report(t.elapsed() < Duration::from_secs(2), "guard leaves quietly after a clean finish", format!("{} ms", t.elapsed().as_millis()));
    let t = Instant::now();
    let mut g = Guard::start("dry", Arc::new(|| STUCK_MS))?;
    let _ = g.child.wait();
    let s = t.elapsed();
    report(s >= SILENCE && s < SILENCE * 2, "guard acts when the program hangs", format!("{} ms", s.as_millis()));
    let mut g = Guard::start("dry", Arc::new(|| 0))?;
    let t = Instant::now();
    g.pipe.lock().unwrap().take();
    let _ = g.child.wait();
    report(t.elapsed() < Duration::from_secs(2), "guard acts when the program dies", format!("{} ms", t.elapsed().as_millis()));
    Ok(())
}

#[cfg(test)]
mod tests_guard {
    use super::*;
    #[test]
    fn guard_triggers() {
        let s = Duration::from_secs;
        assert_eq!(trigger(0, s(1), s(10)), None);
        assert_eq!(trigger(1, s(99), s(999)), Some(""));
        assert!(trigger(2, s(0), s(0)).unwrap().contains("died"));
        assert!(trigger(0, s(6), s(10)).unwrap().contains("responding"));
        assert!(trigger(0, s(1), s(121)).unwrap().contains("time limit"));
    }
}
