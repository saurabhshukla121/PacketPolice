// SPDX-License-Identifier: GPL-3.0-only
//! The engine's view of the real Windows.
use crate::engine::World;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;
use tattle_core::message::Flow;
use tattle_core::rule::{App, Fact, Facts, Need, Program, Publisher};
use tattle_core::ruleset::Ruleset;
use tattle_win::clock::{awake, ProcId};
use tattle_win::dnslog::DnsLog;
use tattle_win::program::{all_processes, process, services_of, started_by, Process, Sockets};
use tattle_win::signature::Signatures;

pub struct Windows {
    signatures: Arc<Signatures>,
    dns: Mutex<Option<DnsLog>>,
    /// Reading the lists takes about as long as answering, so they are used for a while.
    sockets: Mutex<(Duration, Sockets)>,
}

impl Windows {
    pub fn new(signatures: Arc<Signatures>) -> Self { Self { signatures, dns: Mutex::default(), sockets: Mutex::default() } }

    /// None ends the listening.
    pub fn listen(&self, dns: Option<DnsLog>) {
        let before = std::mem::replace(&mut *self.dns.lock().unwrap(), dns);
        drop(before);
    }
}

impl World for Windows {
    fn process(&self, pid: u32) -> Option<Process> { process(pid) }
    fn known_publisher(&self, p: &Process) -> Option<Publisher> { self.signatures.known(p) }

    fn fill(&self, need: Need, f: &Facts) -> Facts {
        let mut f = f.clone();
        let id = ProcId { pid: f.pid, started: f.started };
        match need {
            Need::Name => if let Some(dns) = &*self.dns.lock().unwrap() { dns.flush(); },
            Need::Services => f.services = Fact::Known(services_of(f.pid)),
            Need::Publisher => if let Some(path) = f.path.clone() {
                let p = Process { id, path, package: None, parent: None };
                f.publisher = Fact::Known(self.signatures.check_process(&p));
            },
            Need::Parent => f.parent = Fact::Known(process(f.pid).filter(|p| p.id == id).and_then(|p| started_by(&p)).map(|by| {
                let publisher = self.signatures.check_process(&by);
                App { path: by.path, publisher }
            })),
        }
        f
    }

    fn owner_of(&self, flow: &Flow) -> Option<u32> {
        let now = awake();
        let mut known = self.sockets.lock().unwrap();
        let age = now.saturating_sub(known.0);
        if age < Duration::from_secs(1) {
            let owner = known.1.owner_of(flow);
            if owner.is_some() || age < Duration::from_millis(50) { return owner; }
        }
        *known = (now, Sockets::now());
        known.1.owner_of(flow)
    }
}

/// Checks the running programs that rules name, so that their first connections need not wait.
pub fn check_running(signatures: &Arc<Signatures>, rules: &Ruleset, most: Duration) {
    let apps: Vec<App> = rules.rules.iter().flat_map(|r| match &r.program {
        Program::App(a) => vec![a.clone()],
        Program::Via(a, by) => vec![a.clone(), by.clone()],
        _ => vec![],
    }).collect();
    if apps.is_empty() { return; }
    let (signatures, (tell, done)) = (signatures.clone(), mpsc::channel::<()>());
    thread::spawn(move || {
        for p in all_processes().into_iter().filter_map(process) {
            if apps.iter().any(|a| a.has_path(&p.path)) { signatures.check_process(&p); }
        }
        drop(tell);
    });
    let _ = done.recv_timeout(most);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use tattle_core::rule::{same_program_path, Action, Rule};
    use tattle_win::data::DataDir;

    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("tattle-world-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn signatures(&self) -> Arc<Signatures> { Arc::new(Signatures::open(&DataDir::for_test(&self.0))) }
    }
    impl Drop for Temp { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

    #[test]
    fn facts_about_this_program() {
        let t = Temp::new("facts");
        let w = Windows::new(t.signatures());
        let me = w.process(std::process::id()).unwrap();
        assert_eq!(w.known_publisher(&me), None);
        let asked = Facts {
            path: Some(me.path.clone()), publisher: Fact::Missing, parent: Fact::Missing, services: Fact::Missing, package: None,
            pid: me.id.pid, started: me.id.started, name: Fact::Missing, direction: tattle_core::rule::Direction::Out,
            flow: Flow { protocol: 6, local: "10.0.0.2:1".parse().unwrap(), remote: "10.0.0.3:1".parse().unwrap() },
        };
        assert_eq!(w.fill(Need::Publisher, &asked).publisher, Fact::Known(Publisher::Unsigned));
        assert_eq!(w.known_publisher(&me), Some(Publisher::Unsigned));
        assert_eq!(w.fill(Need::Services, &asked).services, Fact::Known(vec![]));
        assert!(matches!(w.fill(Need::Parent, &asked).parent, Fact::Known(_)));
        assert_eq!(w.fill(Need::Name, &asked), asked, "without the DNS events there is nothing to hurry");
    }

    #[test]
    fn a_port_opened_just_now_is_found_although_the_lists_are_kept() {
        let t = Temp::new("ports");
        let w = Windows::new(t.signatures());
        let at = |port| Flow { protocol: 6, local: ([127, 0, 0, 1], port).into(), remote: ([127, 0, 0, 1], 9).into() };
        w.owner_of(&at(1));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        thread::sleep(Duration::from_millis(100));
        assert_eq!(w.owner_of(&at(listener.local_addr().unwrap().port())), Some(std::process::id()));
    }

    #[test]
    fn programs_named_by_rules_are_checked_before_they_connect() {
        let t = Temp::new("running");
        let (signatures, me) = (t.signatures(), process(std::process::id()).unwrap());
        check_running(&signatures, &Ruleset::default(), Duration::from_secs(3));
        assert_eq!(signatures.known(&me), None, "no rule names it");
        let app = App { path: same_program_path(&me.path), publisher: Publisher::Unsigned };
        let rule = Rule { program: Program::App(app), ..Rule::new(1, Action::Deny) };
        check_running(&signatures, &Ruleset { rules: vec![rule], ..Default::default() }, Duration::from_secs(3));
        assert_eq!(signatures.known(&me), Some(Publisher::Unsigned));
    }
}
