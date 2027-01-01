// SPDX-License-Identifier: GPL-3.0-only
//! Developer-only live checks. All but `baseline` need an install made with
//! `install-dev.ps1 -LiveCheck`, a service built with the feature `livecheck`, and administrator rights.
mod recovery;
mod rules;
mod speed;

use speed::{answer_ms, judge_speed, measure, Run};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tattle_win::state::StateDir;
use tattle_win::INSTALL_DIR;

pub type Res<T> = Result<T, String>;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["baseline"] => measure().map(|r| { println!("{r}"); true }).map_err(|e| e.to_string()),
        ["connect", to] => Ok(TcpStream::connect(to).is_ok()),
        ["speed"] => check_speed(),
        ["recovery"] => recovery::check(),
        ["rules"] => rules::check_rules(),
        ["blocks"] => rules::check_blocks(),
        ["own-dns", name] => Ok(rules::own_dns(name)),
        ["named", to, ref steps @ ..] => Ok(rules::named(to, steps)),
        ["stay", host] => Ok(rules::stay(host)),
        ["loop", to, seconds] => Ok(rules::again_and_again(to, seconds.parse().unwrap_or(10))),
        ["listen", ref ports @ ..] => Ok(rules::listen(ports)),
        ["burst"] => Ok(rules::many()),
        _ => Err("Use: tattle-livecheck baseline | speed | recovery | rules | blocks".into()),
    };
    match result {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(e) => { println!("STOPPED  {e}"); std::process::exit(1) }
    }
}

fn check_speed() -> Res<bool> {
    let state = StateDir::installed().map_err(|e| format!("Tattle is not installed: {e}"))?;
    guard("off")?;
    let base = measure_apart()?;
    println!("INFO     without driver: {base}");
    guard("on")?;
    if !state.filtering() { return Err(state.note()); }
    let with = measure_apart()?;
    std::thread::sleep(Duration::from_millis(1500)); // the note is written once a second
    let note = state.note();
    println!("INFO     with driver:    {with}");
    println!("INFO     {note}");
    println!("INFO     connecting within the PC: {:+.2} ms", with.local_ms - base.local_ms);
    println!("INFO     DNS burst on a new connection (known bug): {}/6, was {}/6", with.burst, base.burst);
    let results = judge_speed(&base, &with, answer_ms(&note));
    for (text, ok) in &results { report(*ok, text); }
    guard("off")?;
    Ok(results.iter().all(|(_, ok)| *ok))
}

pub fn report(ok: bool, text: &str) { println!("{}     {text}", if ok { "PASS" } else { "FAIL" }); }

pub fn guard(command: &str) -> Res<()> {
    let exe = Path::new(INSTALL_DIR).join("tattle-guard.exe");
    let out = Command::new(exe).arg(command).output().map_err(|e| format!("tattle-guard: {e}"))?;
    if out.status.success() { return Ok(()); }
    Err(format!("tattle-guard {command}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

/// Connections run in processes of their own. One that waits in the driver cannot be ended,
/// and must not take this program with it.
fn apart(args: &[&str]) -> Res<Child> {
    Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
        .args(args).stdin(Stdio::null()).stdout(Stdio::piped()).spawn().map_err(|e| e.to_string())
}

fn measure_apart() -> Res<Run> {
    let mut child = apart(&["baseline"])?;
    if finished(&mut child, Duration::from_secs(60)).is_none() { return Err("the measurement did not finish".into()); }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    Run::parse(&text).ok_or_else(|| format!("measurement failed: {text}"))
}

/// Some(success) once it ends, None if it still runs after `wait`.
pub fn finished(child: &mut Child, wait: Duration) -> Option<bool> {
    let begun = Instant::now();
    loop {
        if let Ok(Some(s)) = child.try_wait() { return Some(s.success()); }
        if begun.elapsed() > wait { return None; }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Starts connecting to a local port that the live check build treats specially.
pub fn connect_local(port: u16) -> Res<(TcpListener, Child)> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("port {port}: {e}"))?;
    Ok((listener, apart(&["connect", &format!("127.0.0.1:{port}")])?))
}

pub fn connect_remote() -> Res<Child> { apart(&["connect", speed::REMOTE]) }
