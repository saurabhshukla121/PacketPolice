// SPDX-License-Identifier: GPL-3.0-only
//! The rules file and the rules Tattle brings along.
use crate::rule::{sort, Action, App, Origin, Program, Protocol, Publisher, Rule, Server};
use serde::{Deserialize, Serialize};

/// Rules of the user have lower numbers.
pub const FIRST_BUILT_IN: u64 = 1_000_000;

/// What happens to connections without a rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    SilentAllow,
    SilentDeny,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Ruleset {
    pub mode: Mode,
    pub rules: Vec<Rule>,
    pub built_in_off: Vec<u64>,
}

impl Ruleset {
    /// Refuses the whole file if any part is not understood. Skipping a rule could lose a block.
    pub fn parse(json: &str) -> Result<Self, String> {
        let set: Self = serde_json::from_str(json).map_err(|e| e.to_string())?;
        for (i, r) in set.rules.iter().enumerate() {
            let wrong = |what: &str| Err(format!("rule {}: {what}", r.id));
            if r.id >= FIRST_BUILT_IN || r.origin != Origin::User { return wrong("only built-in rules look like this"); }
            if set.rules[..i].iter().any(|other| other.id == r.id) { return wrong("its number is used twice"); }
            if r.ports.is_some_and(|(from, to)| from > to) { return wrong("the ports are the wrong way round"); }
            match &r.server {
                Server::Range(ip, bits) if *bits > if ip.is_ipv4() { 32 } else { 128 } => return wrong("too many address bits"),
                Server::Domain(n) | Server::Host(n) if n.trim_matches('.').is_empty() => return wrong("the server has no name"),
                _ => {}
            }
        }
        Ok(set)
    }

    pub fn to_json(&self) -> String { serde_json::to_string_pretty(self).expect("rules always have a JSON form") }

    /// All rules with the built-in ones, winner first. Some may be switched off.
    pub fn sorted(&self) -> Vec<Rule> {
        let mut all = self.rules.clone();
        all.extend(built_in().into_iter().map(|r| Rule { enabled: !self.built_in_off.contains(&r.id), ..r }));
        sort(&mut all);
        all
    }
}

/// What Windows needs to stay connected and up to date. The numbers must never change their meaning,
/// because the user's file remembers which ones are switched off.
pub fn built_in() -> Vec<Rule> {
    use Protocol::{Icmp, Other, Tcp, Udp};
    let service = |s: &str| Program::Service(s.into());
    let app = |path: &str, publisher: &str| Program::App(App { path: path.into(), publisher: Publisher::Signed(publisher.into()) });
    let defender = |file: &str| app(&format!(r"c:\programdata\microsoft\windows defender\platform\*-0\{file}"), "Microsoft Corporation");
    let rule = |number: u64, program: Program, server: Server, protocol: Option<Protocol>, ports: Option<(u16, u16)>, note: &str| Rule {
        program, server, protocol, ports, origin: Origin::BuiltIn, note: note.into(), ..Rule::new(FIRST_BUILT_IN + number, Action::Allow)
    };
    let mut all = vec![
        rule(1, Program::Any, Server::ThisPc, None, None, "Traffic within this PC"),
        rule(2, service("Dhcp"), Server::Any, Some(Udp), Some((67, 68)), "Address assignment"),
        rule(3, service("Dhcp"), Server::Any, Some(Udp), Some((546, 547)), "Address assignment, IPv6"),
        rule(4, service("Dnscache"), Server::Any, None, Some((53, 53)), "Name lookup by Windows"),
        rule(5, service("Dnscache"), Server::Any, Some(Tcp), Some((443, 443)), "Encrypted name lookup by Windows"),
        rule(6, service("Dnscache"), Server::Any, Some(Tcp), Some((853, 853)), "Encrypted name lookup by Windows"),
        rule(7, service("W32Time"), Server::Any, Some(Udp), Some((123, 123)), "Time sync"),
        rule(8, defender("msmpeng.exe"), Server::Any, Some(Tcp), Some((443, 443)), "Microsoft Defender"),
        rule(9, defender("mpdefendercoreservice.exe"), Server::Any, Some(Tcp), Some((443, 443)), "Microsoft Defender"),
        rule(10, app(r"c:\program files\cloudflare\cloudflare warp\warp-svc.exe", "Cloudflare, Inc."), Server::Any, None, None,
            "Cloudflare WARP"),
        rule(11, Program::Any, Server::Any, Some(Icmp), None, "Network housekeeping"),
        rule(12, Program::Any, Server::Local, Some(Other(2)), None, "Network housekeeping"),
    ];
    for (i, name) in ["wuauserv", "UsoSvc", "DoSvc", "BITS"].into_iter().enumerate() {
        for (j, port) in [80, 443].into_iter().enumerate() {
            all.push(rule(20 + (i * 2 + j) as u64, service(name), Server::Any, Some(Tcp), Some((port, port)), "Windows Update"));
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Flow;
    use crate::rule::{find, Direction, Fact, Facts, Found, Lasts, Need, Patience, Publisher};
    use std::time::{Duration, SystemTime};

    fn some_rules() -> Ruleset {
        let app = |p: &str| App { path: p.into(), publisher: Publisher::Signed("Example Ltd".into()) };
        let base = Rule::new(0, Action::Deny);
        let mut rules = vec![
            Rule { program: Program::App(app(r"c:\a\*\a.exe")), server: Server::Domain("example.com".into()), ..base.clone() },
            Rule { program: Program::Via(app(r"c:\a.exe"), App { path: r"c:\b.exe".into(), publisher: Publisher::Unsigned }),
                server: Server::Host("www.example.com".into()), high: true, ..base.clone() },
            Rule { program: Program::Service("Dhcp".into()), server: Server::Range("10.0.0.0".parse().unwrap(), 8),
                ports: Some((80, 443)), protocol: Some(Protocol::Tcp), ..base.clone() },
            Rule { program: Program::Package("A_b".into()), server: Server::Local, protocol: Some(Protocol::Other(47)),
                direction: Some(Direction::In), action: Action::Ask, ..base.clone() },
            Rule { server: Server::ThisPc, lasts: Lasts::UntilRestart(5), action: Action::Allow, enabled: false, ..base.clone() },
            Rule { lasts: Lasts::UntilQuit { pid: 1, started: 2 }, note: "a \"note\"".into(), ..base.clone() },
            Rule { lasts: Lasts::Until(SystemTime::UNIX_EPOCH + Duration::from_millis(1500)), ..base },
        ];
        for (i, r) in rules.iter_mut().enumerate() { r.id = i as u64 + 1; }
        Ruleset { mode: Mode::SilentDeny, rules, built_in_off: vec![1_000_001] }
    }

    #[test]
    fn rules_survive_being_saved() {
        let r = some_rules();
        assert_eq!(Ruleset::parse(&r.to_json()).unwrap(), r);
        assert_eq!(Ruleset::parse(&Ruleset::default().to_json()).unwrap(), Ruleset::default());
    }

    #[test]
    fn what_we_do_not_understand_is_refused() {
        let good = some_rules().to_json();
        for (from, to) in [("\"deny\"", "\"maybe\""), ("\"high\"", "\"hihg\""), ("\"silent-deny\"", "\"alert\""),
            ("\"id\": 2", "\"id\": 1"), ("\"id\": 2", "\"id\": 1000000"), ("\"user\"", "\"built-in\"")] {
            assert!(good.contains(from), "{from}");
            assert!(Ruleset::parse(&good.replacen(from, to, 1)).is_err(), "{from} → {to}");
        }
        let bad = |change: fn(&mut Rule)| { let mut r = some_rules(); change(&mut r.rules[2]); Ruleset::parse(&r.to_json()) };
        assert!(bad(|r| r.ports = Some((90, 80))).is_err());
        assert!(bad(|r| r.server = Server::Range("10.0.0.0".parse().unwrap(), 33)).is_err());
        assert!(bad(|r| r.server = Server::Domain(".".into())).is_err());
        assert!(Ruleset::parse("").is_err() && Ruleset::parse(&good[..good.len() / 2]).is_err());
    }

    #[test]
    fn built_in_rules_are_numbered_once_and_can_be_turned_off() {
        let all = built_in();
        let mut ids: Vec<_> = all.iter().map(|r| r.id).collect();
        ids.dedup();
        assert_eq!(ids.len(), all.len());
        assert!(all.iter().all(|r| r.id >= FIRST_BUILT_IN && r.origin == Origin::BuiltIn && !r.note.is_empty()));
        let set = Ruleset { built_in_off: vec![ids[0]], ..Default::default() };
        let off: Vec<_> = set.sorted().into_iter().filter(|r| !r.enabled).map(|r| r.id).collect();
        assert_eq!(off, [ids[0]]);
    }

    fn by(service: Option<&str>, protocol: u8, local: &str, remote: &str, direction: Direction) -> Facts {
        Facts {
            path: Some(if service.is_some() { r"C:\Windows\System32\svchost.exe" } else { r"C:\x.exe" }.into()),
            publisher: Fact::Known(Publisher::Unsigned), parent: Fact::Known(None),
            services: Fact::Known(service.map(String::from).into_iter().collect()),
            package: None, pid: 1, started: 1, name: Fact::Known(None), direction,
            flow: Flow { protocol, local: local.parse().unwrap(), remote: remote.parse().unwrap() },
        }
    }

    fn the_network_stays_alive(set: Ruleset) {
        use Direction::{In, Out};
        let rules = set.sorted();
        let ask = |f: &Facts| find(&rules, f, SystemTime::UNIX_EPOCH, 0, Patience::Wait);
        for (what, f) in [
            ("address request", by(Some("Dhcp"), 17, "0.0.0.0:68", "255.255.255.255:67", Out)),
            ("address offer", by(Some("Dhcp"), 17, "10.0.0.2:68", "10.0.0.1:67", In)),
            ("address request, IPv6", by(Some("Dhcp"), 17, "[fe80::2]:546", "[ff02::1:2]:547", Out)),
            ("name lookup", by(Some("Dnscache"), 17, "10.0.0.2:5000", "1.1.1.1:53", Out)),
            ("neighbour discovery", Facts { path: None, ..by(None, 58, "[fe80::2]:0", "[ff02::1:ff00:1]:0", Out) }),
            ("neighbour answer", Facts { path: None, ..by(None, 58, "[2001:db8::2]:0", "[2001:db8::1]:0", In) }),
            ("within this PC", by(None, 6, "127.0.0.1:5000", "127.0.0.1:80", Out)),
        ] { assert!(matches!(ask(&f), Found::Rule(id, Action::Allow) if id >= FIRST_BUILT_IN), "{what}: {:?}", ask(&f)); }
        let other = ask(&by(None, 6, "10.0.0.2:5000", "1.1.1.1:443", Out));
        assert!(matches!(other, Found::NoRule | Found::Rule(1, Action::Deny)), "{other:?}");
    }

    #[test]
    fn silent_deny_keeps_the_network_alive() {
        the_network_stays_alive(Ruleset { mode: Mode::SilentDeny, ..Default::default() });
    }

    #[test]
    fn deny_everything_rule_keeps_the_network_alive() {
        the_network_stays_alive(Ruleset { rules: vec![Rule::new(1, Action::Deny)], ..Default::default() });
    }

    #[test]
    fn built_in_rules_never_ask_for_a_slow_fact_of_an_ordinary_program() {
        let rules = Ruleset::default().sorted();
        let f = Facts { publisher: Fact::Missing, parent: Fact::Missing, name: Fact::Missing,
            ..by(None, 6, "10.0.0.2:5000", "1.1.1.1:443", Direction::Out) };
        assert_eq!(find(&rules, &f, SystemTime::UNIX_EPOCH, 0, Patience::Wait), Found::NoRule);
        let service = Facts { services: Fact::Missing, ..f };
        assert_eq!(find(&rules, &service, SystemTime::UNIX_EPOCH, 0, Patience::Wait), Found::Need(Need::Services));
    }
}
