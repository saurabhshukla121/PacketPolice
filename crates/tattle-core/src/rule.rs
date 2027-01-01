// SPDX-License-Identifier: GPL-3.0-only
//! Rules, whether one fits a connection, and which one wins.
use crate::message::Flow;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::net::IpAddr;
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Allow,
    Deny,
    Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Tcp,
    Udp,
    /// For IPv4 and IPv6.
    Icmp,
    Other(u8),
}

impl Protocol {
    pub fn of(number: u8) -> Self {
        match number { 6 => Self::Tcp, 17 => Self::Udp, 1 | 58 => Self::Icmp, n => Self::Other(n) }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    Out,
    In,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Publisher {
    Signed(String),
    Unsigned,
}

/// In a rule, the path is one from [`same_program_path`] if the program is signed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub path: String,
    pub publisher: Publisher,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Program {
    Any,
    App(App),
    /// A program started by another one.
    Via(App, App),
    /// Fits every connection of a process that hosts this Windows service.
    Service(String),
    Package(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Server {
    Any,
    ThisPc,
    Local,
    /// Includes its subdomains.
    Domain(String),
    Host(String),
    Range(IpAddr, u8),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum Lasts {
    Forever,
    /// Carries what identifies the current run of Windows.
    UntilRestart(u64),
    UntilQuit { pid: u32, started: u64 },
    Until(SystemTime),
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Origin {
    User,
    BuiltIn,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Rule {
    pub id: u64,
    pub enabled: bool,
    pub action: Action,
    pub program: Program,
    pub server: Server,
    /// The server's port for outgoing, ours for incoming connections.
    pub ports: Option<(u16, u16)>,
    pub protocol: Option<Protocol>,
    pub direction: Option<Direction>,
    pub lasts: Lasts,
    pub high: bool,
    pub origin: Origin,
    pub note: String,
}

impl Rule {
    /// For every connection, forever.
    pub fn new(id: u64, action: Action) -> Self {
        Rule { id, enabled: true, action, program: Program::Any, server: Server::Any, ports: None, protocol: None,
            direction: None, lasts: Lasts::Forever, high: false, origin: Origin::User, note: String::new() }
    }

    pub fn expired(&self, now: SystemTime, boot: u64) -> bool {
        match self.lasts {
            Lasts::Until(end) => now >= end,
            Lasts::UntilRestart(b) => b != boot,
            Lasts::Forever | Lasts::UntilQuit { .. } => false,
        }
    }
}

/// Something that may take too long to find out while a connection waits.
#[derive(Debug, Clone, PartialEq)]
pub enum Fact<T> {
    Known(T),
    Missing,
}

/// What is known about a connection.
#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    /// None if the program is unknown.
    pub path: Option<String>,
    pub publisher: Fact<Publisher>,
    /// The program that started this one, with its real path.
    pub parent: Fact<Option<App>>,
    pub services: Fact<Vec<String>>,
    pub package: Option<String>,
    pub pid: u32,
    pub started: u64,
    pub name: Fact<Option<String>>,
    pub flow: Flow,
    pub direction: Direction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Need {
    Publisher,
    Parent,
    Services,
    Name,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Found {
    Rule(u64, Action),
    NoRule,
    /// The answer depends on a missing fact.
    Need(Need),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Patience {
    Wait,
    /// Decide without the missing facts: what might be blocked is blocked, what might be allowed is not.
    GiveUp,
}

enum Fit { Yes, No, Unsure(Need) }

/// The first rule that fits, in the order of [`sort`].
pub fn find(sorted: &[Rule], f: &Facts, now: SystemTime, boot: u64, patience: Patience) -> Found {
    for r in sorted {
        if !r.enabled || r.expired(now, boot) { continue; }
        match r.fits(f) {
            Fit::No => {}
            Fit::Yes => return Found::Rule(r.id, r.action),
            Fit::Unsure(need) if patience == Patience::Wait => return Found::Need(need),
            Fit::Unsure(_) if r.action == Action::Deny => return Found::Rule(r.id, r.action),
            Fit::Unsure(_) => {}
        }
    }
    Found::NoRule
}

/// Puts the rule that wins first.
pub fn sort(rules: &mut [Rule]) {
    rules.sort_by_cached_key(|r| {
        let server = match &r.server {
            Server::Range(ip, bits) => (5, 128 - width(*ip).saturating_sub(*bits) as usize),
            Server::Host(_) => (4, 0),
            Server::Domain(d) => (3, plain(d).len()),
            Server::ThisPc => (2, 0),
            Server::Local => (1, 0),
            Server::Any => (0, 0),
        };
        let ports = r.ports.map_or(65536, |(from, to)| to.saturating_sub(from) as u32);
        let action = match r.action { Action::Deny => 2, Action::Allow => 1, Action::Ask => 0 };
        Reverse((r.high, server, Reverse(ports), r.protocol.is_some(), r.program != Program::Any,
            matches!(r.program, Program::Via(..)), r.direction.is_some(), action, r.origin == Origin::User, Reverse(r.id)))
    });
}

impl Rule {
    /// Quick comparisons first, so that a missing fact only counts when everything else fits.
    fn fits(&self, f: &Facts) -> Fit {
        let protocol = Protocol::of(f.flow.protocol);
        let port = if f.direction == Direction::Out { f.flow.remote.port() } else { f.flow.local.port() };
        let quick = self.direction.is_none_or(|d| d == f.direction)
            && self.protocol.is_none_or(|p| p == protocol)
            && self.ports.is_none_or(|(from, to)| matches!(protocol, Protocol::Tcp | Protocol::Udp) && (from..=to).contains(&port))
            && !matches!(self.lasts, Lasts::UntilQuit { pid, started } if (pid, started) != (f.pid, f.started));
        if !quick { return Fit::No; }
        let (server, program) = (self.server.fits(f), self.program.fits(f));
        match (server, program) {
            (Fit::No, _) | (_, Fit::No) => Fit::No,
            (_, Fit::Unsure(n)) | (Fit::Unsure(n), _) => Fit::Unsure(n),
            _ => Fit::Yes,
        }
    }
}

impl Server {
    fn fits(&self, f: &Facts) -> Fit {
        let ip = f.flow.remote.ip().to_canonical();
        let named = |fits: &dyn Fn(&str) -> bool| match &f.name {
            Fact::Missing => Fit::Unsure(Need::Name),
            Fact::Known(name) => yes(name.as_deref().is_some_and(|n| fits(&plain(n)))),
        };
        match self {
            Server::Any => Fit::Yes,
            Server::ThisPc => yes(ip.is_loopback() || ip == f.flow.local.ip().to_canonical()),
            Server::Local => yes(is_local(ip)),
            Server::Range(net, bits) => yes(within(ip, *net, *bits)),
            Server::Host(h) => named(&|n| n == plain(h)),
            Server::Domain(d) => named(&|n| {
                let d = plain(d);
                n.strip_suffix(d.as_str()).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            }),
        }
    }
}

impl Program {
    fn fits(&self, f: &Facts) -> Fit {
        match self {
            Program::Any => Fit::Yes,
            Program::App(a) => a.fits(f.path.as_deref(), &f.publisher),
            Program::Via(a, by) => match a.fits(f.path.as_deref(), &f.publisher) {
                Fit::Yes => match &f.parent {
                    Fact::Missing => Fit::Unsure(Need::Parent),
                    Fact::Known(None) => Fit::No,
                    Fact::Known(Some(p)) => yes(by.is(&p.path, &p.publisher)),
                },
                other => other,
            },
            Program::Service(s) => match &f.services {
                Fact::Missing => Fit::Unsure(Need::Services),
                Fact::Known(all) => yes(all.iter().any(|x| x.eq_ignore_ascii_case(s))),
            },
            Program::Package(p) => yes(f.package.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(p))),
        }
    }
}

impl App {
    fn fits(&self, path: Option<&str>, publisher: &Fact<Publisher>) -> Fit {
        match (path, publisher) {
            (Some(path), _) if !self.has_path(path) => Fit::No,
            (None, _) => Fit::No,
            (Some(_), Fact::Missing) => Fit::Unsure(Need::Publisher),
            (Some(path), Fact::Known(p)) => yes(self.is(path, p)),
        }
    }

    pub fn has_path(&self, path: &str) -> bool {
        self.path.to_lowercase() == if self.path.contains('*') { same_program_path(path) } else { path.to_lowercase() }
    }

    /// Whether this rule entry means the program at a real path.
    pub fn is(&self, path: &str, publisher: &Publisher) -> bool {
        // Anyone could put an unsigned file into a folder that looks like an update.
        self.publisher == *publisher && self.has_path(path) && !(self.path.contains('*') && *publisher == Publisher::Unsigned)
    }
}

/// The same for all versions of a program: version numbers and random folder names become `*`.
pub fn same_program_path(path: &str) -> String {
    let path = path.to_lowercase();
    let Some((folders, file)) = path.rsplit_once('\\') else { return path };
    let folders: Vec<_> = folders.split('\\').map(|name| {
        if name.len() >= 12 && name.bytes().all(|b| b.is_ascii_hexdigit()) { "*".into() } else { without_version(name) }
    }).collect();
    format!("{}\\{file}", folders.join("\\"))
}

/// Replaces numbers like `1.0.9` by `*`. A number without a dot stays.
fn without_version(name: &str) -> String {
    let (mut out, mut rest) = (String::new(), name);
    while let Some(at) = rest.find(|c: char| c.is_ascii_digit()) {
        let end = rest[at..].find(|c: char| !c.is_ascii_digit() && c != '.').map_or(rest.len(), |n| at + n);
        let number = rest[at..end].trim_end_matches('.');
        out += &rest[..at];
        out += if number.contains('.') && !number.contains("..") { "*" } else { number };
        rest = &rest[at + number.len()..];
    }
    out + rest
}

const LOCAL: [(&str, u8); 9] = [("10.0.0.0", 8), ("172.16.0.0", 12), ("192.168.0.0", 16), ("169.254.0.0", 16),
    ("224.0.0.0", 4), ("255.255.255.255", 32), ("fc00::", 7), ("fe80::", 10), ("ff00::", 8)];

/// The ranges that [`Server::Local`] means.
pub fn local_ranges() -> Vec<(IpAddr, u8)> { LOCAL.iter().map(|(ip, bits)| (ip.parse().unwrap(), *bits)).collect() }

/// Whether an address belongs to the local network.
pub fn is_local(ip: IpAddr) -> bool { LOCAL.iter().any(|(net, bits)| within(ip, net.parse().unwrap(), *bits)) }

/// The first address of a network, whichever of its addresses was typed.
pub fn first_address(ip: IpAddr, bits: u8) -> IpAddr {
    let mask = |width: u8| if bits == 0 { 0 } else { u128::MAX << width.saturating_sub(bits) };
    match ip {
        IpAddr::V4(a) => IpAddr::V4((a.to_bits() & mask(32) as u32).into()),
        IpAddr::V6(a) => IpAddr::V6((a.to_bits() & mask(128)).into()),
    }
}

fn within(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    let number = |ip| match ip { IpAddr::V4(a) => (a.to_bits() as u128) << 96, IpAddr::V6(a) => a.to_bits() };
    let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits.min(128) as u32) };
    ip.is_ipv4() == net.is_ipv4() && number(ip) & mask == number(net) & mask
}

fn width(ip: IpAddr) -> u8 { if ip.is_ipv4() { 32 } else { 128 } }
fn yes(fits: bool) -> Fit { if fits { Fit::Yes } else { Fit::No } }
/// Names compare without case and final dot.
fn plain(name: &str) -> String { name.trim_end_matches('.').to_lowercase() }

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const NOW: SystemTime = SystemTime::UNIX_EPOCH;
    const BOOT: u64 = 7;
    const EXAMPLE: &str = "Example Ltd";

    fn signed(path: &str) -> App { App { path: path.into(), publisher: Publisher::Signed(EXAMPLE.into()) } }
    fn rule(id: u64, action: Action) -> Rule { Rule::new(id, action) }
    fn deny(server: Server) -> Rule { Rule { server, ..rule(1, Action::Deny) } }

    /// A signed program connecting out to www.example.com, 93.184.216.34:443.
    fn facts() -> Facts {
        Facts {
            path: Some(r"C:\Apps\X\app-1.0.9\x.exe".into()),
            publisher: Fact::Known(Publisher::Signed(EXAMPLE.into())),
            parent: Fact::Known(Some(signed(r"C:\Apps\Code\code.exe"))),
            services: Fact::Known(vec!["Dnscache".into()]),
            package: Some("Example.App_abc".into()),
            pid: 10,
            started: 20,
            name: Fact::Known(Some("www.example.com".into())),
            flow: flow(6, "10.0.0.2:50000", "93.184.216.34:443"),
            direction: Direction::Out,
        }
    }
    fn flow(protocol: u8, local: &str, remote: &str) -> Flow {
        Flow { protocol, local: local.parse().unwrap(), remote: remote.parse().unwrap() }
    }
    fn to(remote: &str) -> Facts { Facts { flow: flow(6, "10.0.0.2:50000", remote), ..facts() } }

    fn find_in(rules: &[Rule], f: &Facts, p: Patience) -> Found {
        let mut rules = rules.to_vec();
        sort(&mut rules);
        find(&rules, f, NOW, BOOT, p)
    }
    fn fits(r: &Rule, f: &Facts) -> bool { find_in(std::slice::from_ref(r), f, Patience::Wait) == Found::Rule(r.id, r.action) }

    /// Each rule fits the same connection; earlier ones must win, whatever their id and place in the list.
    #[track_caller]
    fn in_order(rules: Vec<Rule>, f: &Facts) {
        let n = rules.len() as u64;
        let numbered: Vec<_> = rules.into_iter().enumerate().map(|(i, r)| Rule { id: n - i as u64, ..r }).collect();
        for r in &numbered { assert!(fits(r, f), "must fit at all: {r:?}"); }
        for (i, r) in numbered.iter().enumerate() {
            let mut rest = numbered[i..].to_vec();
            rest.reverse();
            assert_eq!(find_in(&rest, f, Patience::Wait), Found::Rule(r.id, r.action), "{i}");
        }
    }

    fn address(ip: &str, bits: u8) -> Server { Server::Range(ip.parse().unwrap(), bits) }

    #[test]
    fn high_priority_beats_a_more_specific_server() {
        in_order(vec![Rule { high: true, ..rule(0, Action::Ask) }, deny(address("93.184.216.34", 32))], &facts());
    }

    #[test]
    fn server_order() {
        in_order([
            address("93.184.216.34", 32), address("93.184.216.0", 24), Server::Host("www.example.com".into()),
            Server::Domain("www.example.com".into()), Server::Domain("example.com".into()), Server::Any,
        ].map(|server| Rule { server, ..rule(0, Action::Ask) }).into(), &facts());
        // an address of this PC can count as local too
        in_order([address("192.168.1.5", 32), Server::ThisPc, Server::Local, Server::Any]
            .map(|server| Rule { server, ..rule(0, Action::Ask) }).into(),
            &Facts { flow: flow(6, "192.168.1.5:1", "192.168.1.5:443"), ..facts() });
    }

    #[test]
    fn narrower_ports_then_protocol_then_program_then_via_then_direction() {
        let app = signed(r"c:\apps\x\app-*\x.exe");
        let base = rule(0, Action::Ask);
        in_order(vec![
            Rule { ports: Some((443, 443)), ..base.clone() },
            Rule { ports: Some((400, 500)), ..base.clone() },
            Rule { protocol: Some(Protocol::Tcp), ..base.clone() },
            Rule { program: Program::Via(app.clone(), signed(r"c:\apps\code\code.exe")), ..base.clone() },
            Rule { program: Program::App(app), ..base.clone() },
            Rule { direction: Some(Direction::Out), ..base.clone() },
            Rule { action: Action::Deny, ..base.clone() },
        ], &facts());
    }

    #[test]
    fn deny_beats_allow_beats_ask() {
        in_order(vec![rule(0, Action::Deny), rule(0, Action::Allow), rule(0, Action::Ask)], &facts());
    }

    #[test]
    fn user_rule_beats_an_equal_built_in_one() {
        in_order(vec![rule(0, Action::Allow), Rule { origin: Origin::BuiltIn, ..rule(0, Action::Allow) }], &facts());
    }

    #[test]
    fn domain_matches_whole_labels_only() {
        let r = deny(Server::Domain("Example.com.".into()));
        for (name, want) in [("example.com", true), ("a.EXAMPLE.com", true), ("a.b.example.com.", true),
            ("badexample.com", false), ("example.com.evil.net", false), ("com", false)] {
            assert_eq!(fits(&r, &Facts { name: Fact::Known(Some(name.into())), ..facts() }), want, "{name}");
        }
        assert!(!fits(&r, &Facts { name: Fact::Known(None), ..facts() }));
        assert!(!fits(&deny(Server::Host("example.com".into())), &facts()), "a host is not its subdomains");
    }

    #[test]
    fn networks() {
        let local = deny(Server::Local);
        for (remote, want) in [("10.1.2.3:1", true), ("172.31.0.1:1", true), ("172.32.0.1:1", false), ("192.168.0.9:1", true),
            ("169.254.1.1:1", true), ("224.0.0.251:1", true), ("255.255.255.255:1", true), ("8.8.8.8:1", false),
            ("[fd00::1]:1", true), ("[fe80::1]:1", true), ("[ff02::fb]:1", true), ("[2606:4700::1]:1", false)] {
            assert_eq!(fits(&local, &to(remote)), want, "{remote}");
        }
        let this = deny(Server::ThisPc);
        assert!(fits(&this, &to("127.0.2.2:53")) && fits(&this, &to("[::1]:1")) && fits(&this, &to("10.0.0.2:1")));
        assert!(!fits(&this, &to("10.0.0.3:1")));
        let range = deny(address("2001:db8::", 32));
        assert!(fits(&range, &to("[2001:db8:ffff::1]:1")) && !fits(&range, &to("[2001:db9::1]:1")) && !fits(&range, &facts()));
        assert!(fits(&deny(address("0.0.0.0", 0)), &facts()) && !fits(&deny(address("0.0.0.0", 0)), &to("[2001:db8::1]:1")));
    }

    #[test]
    fn version_folders() {
        for (path, want) in [
            (r"C:\Apps\X\app-1.0.9\X.exe", r"c:\apps\x\app-*\x.exe"),
            (r"C:\Python312\python.exe", r"c:\python312\python.exe"),
            (r"C:\a\2.1.358\30b9c0b19dc4\a.exe", r"c:\a\*\*\a.exe"),
            (r"C:\W\Ex.App_20.1.0.0_x64__abc\a-1.2.exe", r"c:\w\ex.app_*_x64__abc\a-1.2.exe"),
            (r"C:\a\facade\v1\b.exe", r"c:\a\facade\v1\b.exe"),
        ] { assert_eq!(same_program_path(path), want); }
    }

    fn for_x() -> Rule { Rule { program: Program::App(signed(r"c:\apps\x\app-*\x.exe")), ..rule(1, Action::Allow) } }

    #[test]
    fn update_keeps_the_rule() {
        assert!(fits(&for_x(), &Facts { path: Some(r"C:\Apps\X\app-1.0.10\x.exe".into()), ..facts() }));
    }

    #[test]
    fn swapped_file_loses_the_rule() {
        for other in [Publisher::Unsigned, Publisher::Signed("Someone Else".into())] {
            assert!(!fits(&for_x(), &Facts { publisher: Fact::Known(other), ..facts() }));
        }
    }

    #[test]
    fn unsigned_programs_need_the_exact_path() {
        let f = Facts { publisher: Fact::Known(Publisher::Unsigned), ..facts() };
        let with = |path: &str| Rule { program: Program::App(App { path: path.into(), publisher: Publisher::Unsigned }), ..rule(1, Action::Allow) };
        assert!(fits(&with(r"c:\apps\x\app-1.0.9\x.exe"), &f));
        assert!(!fits(&with(r"c:\apps\x\app-*\x.exe"), &f));
    }

    #[test]
    fn missing_publisher_is_only_asked_for_when_it_matters() {
        let f = Facts { publisher: Fact::Missing, ..facts() };
        let ask = |r: Rule| find_in(&[r], &f, Patience::Wait);
        assert_eq!(ask(for_x()), Found::Need(Need::Publisher));
        assert_eq!(ask(Rule { program: Program::App(signed(r"c:\other.exe")), ..for_x() }), Found::NoRule);
        assert_eq!(ask(Rule { ports: Some((80, 80)), ..for_x() }), Found::NoRule);
        assert_eq!(ask(Rule { server: address("1.1.1.1", 32), ..for_x() }), Found::NoRule);
    }

    #[test]
    fn a_winner_above_the_gap_is_enough() {
        let f = Facts { publisher: Fact::Missing, ..facts() };
        assert_eq!(find_in(&[for_x(), Rule { high: true, ..rule(2, Action::Deny) }], &f, Patience::Wait), Found::Rule(2, Action::Deny));
    }

    #[test]
    fn every_kind_of_gap_is_named() {
        let f = Facts { publisher: Fact::Missing, parent: Fact::Missing, services: Fact::Missing, name: Fact::Missing, ..facts() };
        let via = Program::Via(signed(r"c:\apps\x\app-*\x.exe"), signed(r"c:\apps\code\code.exe"));
        assert_eq!(find_in(&[deny(Server::Domain("example.com".into()))], &f, Patience::Wait), Found::Need(Need::Name));
        let by = |program: Program| Rule { program, ..rule(1, Action::Deny) };
        assert_eq!(find_in(&[by(Program::Service("Dnscache".into()))], &f, Patience::Wait), Found::Need(Need::Services));
        let known = Facts { publisher: facts().publisher, ..f };
        assert_eq!(find_in(&[by(via)], &known, Patience::Wait), Found::Need(Need::Parent));
    }

    #[test]
    fn giving_up_denies_but_never_allows() {
        let f = Facts { publisher: Fact::Missing, ..facts() };
        assert_eq!(find_in(&[for_x()], &f, Patience::GiveUp), Found::NoRule);
        assert_eq!(find_in(&[Rule { action: Action::Deny, ..for_x() }], &f, Patience::GiveUp), Found::Rule(1, Action::Deny));
        assert_eq!(find_in(&[Rule { action: Action::Ask, ..for_x() }], &f, Patience::GiveUp), Found::NoRule);
    }

    #[test]
    fn program_kinds() {
        let by = |program: Program| Rule { program, ..rule(1, Action::Deny) };
        assert!(fits(&by(Program::Service("dnscache".into())), &facts()));
        assert!(!fits(&by(Program::Service("Dhcp".into())), &facts()));
        assert!(fits(&by(Program::Package("Example.App_abc".into())), &facts()));
        assert!(!fits(&by(Program::Package("Other_abc".into())), &facts()));
        let via = by(Program::Via(signed(r"c:\apps\x\app-*\x.exe"), signed(r"c:\apps\code\code.exe")));
        assert!(fits(&via, &facts()));
        assert!(!fits(&via, &Facts { parent: Fact::Known(None), ..facts() }));
    }

    #[test]
    fn expired_rules_do_not_match() {
        let with = |lasts: Lasts| Rule { lasts, ..rule(1, Action::Deny) };
        for (lasts, want) in [
            (Lasts::Forever, true),
            (Lasts::Until(NOW + Duration::from_secs(1)), true),
            (Lasts::Until(NOW), false),
            (Lasts::UntilRestart(BOOT), true),
            (Lasts::UntilRestart(BOOT - 1), false),
            (Lasts::UntilQuit { pid: 10, started: 20 }, true),
            (Lasts::UntilQuit { pid: 10, started: 21 }, false),
            (Lasts::UntilQuit { pid: 11, started: 20 }, false),
        ] { assert_eq!(fits(&with(lasts.clone()), &facts()), want, "{lasts:?}"); }
    }

    #[test]
    fn disabled_rules_do_not_match() {
        assert!(!fits(&Rule { enabled: false, ..rule(1, Action::Deny) }, &facts()));
    }

    #[test]
    fn incoming_rules_compare_the_local_port() {
        let f = Facts { direction: Direction::In, flow: flow(6, "10.0.0.2:8080", "10.0.0.9:50123"), ..facts() };
        let port = |p| Rule { ports: Some((p, p)), ..rule(1, Action::Deny) };
        assert!(fits(&port(8080), &f) && !fits(&port(50123), &f));
        assert!(fits(&Rule { direction: Some(Direction::In), ..rule(1, Action::Deny) }, &f));
        assert!(!fits(&Rule { direction: Some(Direction::Out), ..rule(1, Action::Deny) }, &f));
    }

    #[test]
    fn protocols() {
        let with = |p| Rule { protocol: Some(p), ..rule(1, Action::Deny) };
        let over = |n| Facts { flow: flow(n, "10.0.0.2:0", "10.0.0.9:0"), ..facts() };
        assert!(fits(&with(Protocol::Icmp), &over(1)) && fits(&with(Protocol::Icmp), &over(58)));
        assert!(fits(&with(Protocol::Other(2)), &over(2)) && !fits(&with(Protocol::Other(2)), &over(1)));
        assert!(fits(&with(Protocol::Udp), &over(17)) && !fits(&with(Protocol::Tcp), &over(17)));
        assert!(!fits(&Rule { ports: Some((0, 65535)), ..rule(1, Action::Deny) }, &over(1)), "ICMP has no ports");
    }

    #[test]
    fn unknown_program_matches_only_any() {
        let f = Facts { path: None, publisher: Fact::Known(Publisher::Unsigned), parent: Fact::Known(None),
            services: Fact::Known(vec![]), package: None, ..facts() };
        assert!(fits(&rule(1, Action::Deny), &f));
        assert!(!fits(&for_x(), &f) && !fits(&Rule { program: Program::Service("Dhcp".into()), ..for_x() }, &f));
    }
}
