// SPDX-License-Identifier: GPL-3.0-only
//! Check B: the services are killed and frozen on purpose. The internet must always come back.
use crate::{connect_local, connect_remote, finished, guard, report, Res};
use std::fs;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};
use tattle_win::clock::ProcId;
use tattle_win::state::{Phase, StateDir};
use tattle_win::{driver, GUARD, INSTALL_DIR, SERVICE};
use windows_service::service::ServiceAccess;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const LIMIT: Duration = Duration::from_secs(10);
const HELD: u16 = 47999;
const FREEZE: u16 = 47998;
const FREEZE_ALL: u16 = 47997;

type Case = (&'static str, fn(&StateDir) -> Res<()>);
const CASES: [Case; 8] = [
    ("service killed during a hold", killed),
    ("service frozen", frozen),
    ("switched off while the whole service is frozen", frozen_switch),
    ("guard killed", guard_killed),
    ("both killed", both_killed),
    ("three failures", three_failures),
    ("blue screen, simulated", blue_screen),
    ("clean stop", clean_stop),
];

pub fn check() -> Res<bool> {
    let state = StateDir::installed().map_err(|e| format!("Tattle is not installed: {e}"))?;
    let mut all = true;
    for (name, case) in CASES {
        let begun = Instant::now();
        let result = guard("on").and_then(|_| case(&state));
        all &= result.is_ok();
        report(result.is_ok(), &format!("{name} ({:.1} s){}", begun.elapsed().as_secs_f64(),
            result.err().map_or(String::new(), |e| format!(": {e}"))));
    }
    guard("off")?;
    Ok(all)
}

fn killed(s: &StateDir) -> Res<()> {
    let old = service(s)?;
    let (_port, mut held) = hold()?;
    end(old)?;
    let failed_at = Instant::now();
    internet_back(failed_at)?;
    finished(&mut held, LIMIT).ok_or("the held program was never released")?;
    filtering_again(s, old)
}

fn frozen(s: &StateDir) -> Res<()> {
    let old = service(s)?;
    let (_port, _child) = connect_local(FREEZE)?;
    let failed_at = Instant::now();
    sleep(Duration::from_millis(500)); // let the event arrive
    internet_back(failed_at)?;
    filtering_again(s, old)
}

fn frozen_switch(s: &StateDir) -> Res<()> {
    service(s)?;
    let (_port, _child) = connect_local(FREEZE_ALL)?;
    sleep(Duration::from_millis(500)); // let the event arrive
    let asked_at = Instant::now();
    let switch = std::thread::spawn(|| guard("off"));
    let back = internet_back(asked_at);
    switch.join().map_err(|_| "the switch crashed")??;
    back
}

fn guard_killed(s: &StateDir) -> Res<()> {
    let (old, service_before) = (process(GUARD)?, service(s)?);
    end(old)?;
    let begun = Instant::now();
    let mut back = None;
    while begun.elapsed() < Duration::from_secs(5) {
        if finished(&mut connect_remote()?, Duration::from_secs(2)) != Some(true) {
            return Err("the internet stopped".into());
        }
        if back.is_none() && process(GUARD).is_ok_and(|p| p != old) { back = Some(begun.elapsed()); }
        sleep(Duration::from_millis(200));
    }
    back.ok_or("the guard did not come back within 5 s")?;
    if service(s)? != service_before { return Err("the new guard replaced a healthy service".into()); }
    Ok(())
}

fn both_killed(s: &StateDir) -> Res<()> {
    let (old, old_guard) = (service(s)?, process(GUARD)?);
    let (_port, mut held) = hold()?;
    end(old_guard)?;
    end(old)?;
    let failed_at = Instant::now();
    internet_back(failed_at)?;
    finished(&mut held, LIMIT).ok_or("the held program was never released")?;
    filtering_again(s, old)?;
    until("the guard to return", || process(GUARD).is_ok_and(|p| p != old_guard))
}

fn three_failures(s: &StateDir) -> Res<()> {
    for n in 1..=3 {
        let old = service(s)?;
        end(old)?;
        if n < 3 { filtering_again(s, old)?; }
    }
    until("the service to give up", || s.note().contains("it failed 3 times in 10 minutes"))?;
    if driver::loaded() { return Err("the driver is still loaded".into()); }
    internet_back(Instant::now())
}

fn blue_screen(s: &StateDir) -> Res<()> {
    guard("off")?;
    let folder = Path::new(INSTALL_DIR).join("state");
    fs::write(folder.join("loaded"), "").map_err(|e| e.to_string())?;
    fs::remove_file(folder.join("hold")).map_err(|e| e.to_string())?;
    if s.load_state().map_err(|e| e.to_string())?.same_session { return Err("the session key was left behind".into()); }
    manager(SERVICE, ServiceAccess::START)?.start::<&str>(&[]).map_err(|e| e.to_string())?;
    until("the crash note", || s.note().contains("Windows stopped unexpectedly last time"))?;
    sleep(Duration::from_secs(1));
    if driver::loaded() { return Err("the driver was loaded anyway".into()); }
    internet_back(Instant::now())
}

fn clean_stop(s: &StateDir) -> Res<()> {
    guard("off")?;
    if driver::loaded() { return Err("the driver is still loaded".into()); }
    if s.load_state().map_err(|e| e.to_string())?.marker { return Err("the marker was left behind".into()); }
    internet_back(Instant::now())
}

/// A program whose connection is waiting in the driver.
fn hold() -> Res<(std::net::TcpListener, std::process::Child)> {
    let (port, mut child) = connect_local(HELD)?;
    match finished(&mut child, Duration::from_secs(1)) {
        None => Ok((port, child)),
        Some(_) => Err("the connection was not held".into()),
    }
}

fn internet_back(failed_at: Instant) -> Res<()> {
    loop {
        // Each try is its own program; one that started too early may stay stuck for a while.
        if finished(&mut connect_remote()?, Duration::from_secs(1)) == Some(true) {
            println!("INFO       internet back after {:.1} s", failed_at.elapsed().as_secs_f64());
            return if failed_at.elapsed() <= LIMIT { Ok(()) } else { Err("the internet took more than 10 s".into()) };
        }
        if failed_at.elapsed() > 2 * LIMIT { return Err("the internet did not come back".into()); }
    }
}

pub fn filtering_again(s: &StateDir, old: ProcId) -> Res<()> {
    until("filtering to resume", || s.filtering() && s.read_beat().is_some_and(|b| b.service != old))
}

pub fn until(what: &str, done: impl Fn() -> bool) -> Res<()> {
    let begun = Instant::now();
    while begun.elapsed() < LIMIT {
        if done() { return Ok(()); }
        sleep(Duration::from_millis(50));
    }
    Err(format!("waited 10 s for {what}"))
}

pub fn service(s: &StateDir) -> Res<ProcId> {
    s.read_beat().filter(|b| b.phase == Phase::Running && b.service.alive()).map(|b| b.service)
        .ok_or_else(|| format!("the service is not filtering: {}", s.note()))
}

fn manager(name: &str, access: ServiceAccess) -> Res<windows_service::service::Service> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(name, access)).map_err(|e| format!("{name}: {e}"))
}

fn process(name: &str) -> Res<ProcId> {
    let status = manager(name, ServiceAccess::QUERY_STATUS)?.query_status().map_err(|e| e.to_string())?;
    status.process_id.and_then(ProcId::of).ok_or_else(|| format!("{name} is not running"))
}

pub fn end(p: ProcId) -> Res<()> { p.terminate().map_err(|e| format!("ending process {}: {e}", p.pid)) }
