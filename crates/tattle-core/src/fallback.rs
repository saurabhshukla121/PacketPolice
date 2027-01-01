// SPDX-License-Identifier: GPL-3.0-only
//! The part of the rules that Windows can keep up by itself when Tattle fails.
use crate::rule::{first_address, local_ranges, Action, App, Direction, Lasts, Origin, Program, Protocol, Rule, Server};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// The program that runs Windows' services.
pub const SERVICE_HOST: &str = r"%SystemRoot%\System32\svchost.exe";

/// What is None or empty fits everything.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub block: bool,
    pub program: Option<String>,
    pub remote: Vec<(IpAddr, u8)>,
    /// The remote port for outgoing, ours for incoming connections.
    pub ports: Option<(u16, u16)>,
    pub protocol: Option<Protocol>,
    pub direction: Option<Direction>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Fallback {
    /// Strongest first.
    pub filters: Vec<Filter>,
    /// Rules that do not work while Tattle cannot filter.
    pub left_out: Vec<u64>,
}

/// `sorted` is from [`crate::ruleset::Ruleset::sorted`]. `seen` gives the real paths of checked programs
/// that a rule entry means.
pub fn fallback(sorted: &[Rule], seen: &dyn Fn(&App) -> Vec<String>) -> Fallback {
    let mut out = Fallback::default();
    for r in sorted.iter().filter(|r| r.enabled) {
        match filters(r, seen) {
            Some(all) => out.filters.extend(all),
            None => out.left_out.push(r.id),
        }
    }
    if !out.filters.iter().any(|f| f.block) { out.filters.clear(); }
    out
}

/// None if Windows' filters cannot do what the rule says.
fn filters(r: &Rule, seen: &dyn Fn(&App) -> Vec<String>) -> Option<Vec<Filter>> {
    if r.lasts != Lasts::Forever { return None; }
    let block = r.action == Action::Deny;
    let remote = match &r.server {
        Server::Any => vec![],
        Server::ThisPc => vec![([127, 0, 0, 0].into(), 8), (std::net::Ipv6Addr::LOCALHOST.into(), 128)],
        Server::Local => local_ranges(),
        Server::Range(ip, bits) => vec![(first_address(*ip, *bits), *bits)],
        Server::Domain(_) | Server::Host(_) => return None,
    };
    let programs = match &r.program {
        Program::Any => vec![None],
        Program::App(a) => {
            let mut paths = seen(a);
            // Windows' filters do not check publishers. For a block that only means blocking a swapped file as well.
            if block && !a.path.contains('*') && !paths.iter().any(|p| p.eq_ignore_ascii_case(&a.path)) { paths.push(a.path.clone()); }
            paths.sort(); // the same rules give the same filters
            paths.into_iter().map(Some).collect()
        }
        // Too much is allowed here, but without it a rule that denies everything would stop Windows' name lookup.
        Program::Service(_) if r.origin == Origin::BuiltIn => vec![Some(SERVICE_HOST.into())],
        Program::Service(_) | Program::Package(_) | Program::Via(..) => return None,
    };
    Some(programs.into_iter().map(|program| Filter {
        block, program, remote: remote.clone(), ports: r.ports, protocol: r.protocol, direction: r.direction,
    }).collect())
}

pub fn to_json(filters: &[Filter]) -> String { serde_json::to_string_pretty(filters).expect("filters always have a JSON form") }
pub fn parse(json: &str) -> Result<Vec<Filter>, String> { serde_json::from_str(json).map_err(|e| e.to_string()) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_begin_at_their_first_address() {
        for (typed, bits, first) in [("10.0.0.5", 8, "10.0.0.0"), ("10.0.0.5", 32, "10.0.0.5"), ("10.0.0.5", 0, "0.0.0.0"), ("2001:db8::5", 32, "2001:db8::")] {
            let rule = Rule { server: Server::Range(typed.parse().unwrap(), bits), ..Rule::new(1, Action::Deny) };
            assert_eq!(run(vec![rule], &[]).filters[0].remote, [(first.parse().unwrap(), bits)]);
        }
    }
    use crate::rule::{sort, Publisher};
    use crate::ruleset::Ruleset;
    use std::time::SystemTime;

    const GAME: &str = r"c:\game.exe";

    fn app(path: &str) -> Program { Program::App(App { path: path.into(), publisher: Publisher::Unsigned }) }
    fn deny(program: Program) -> Rule { Rule { program, ..Rule::new(1, Action::Deny) } }
    fn allow(program: Program, server: Server) -> Rule { Rule { program, server, ..Rule::new(2, Action::Allow) } }
    fn blocked(program: Option<&str>) -> Filter {
        Filter { block: true, program: program.map(String::from), remote: vec![], ports: None, protocol: None, direction: None }
    }
    fn run(mut rules: Vec<Rule>, seen: &[&str]) -> Fallback {
        sort(&mut rules);
        fallback(&rules, &|a| seen.iter().filter(|p| a.is(p, &a.publisher)).map(|p| p.to_string()).collect())
    }

    #[test]
    fn program_address_and_port_blocks_are_kept() {
        let net = ("10.0.0.0".parse().unwrap(), 8);
        let rule = Rule { server: Server::Range(net.0, net.1), ports: Some((80, 90)), protocol: Some(Protocol::Tcp),
            direction: Some(Direction::In), ..deny(app(GAME)) };
        let want = Filter { block: true, program: Some(GAME.into()), remote: vec![net], ports: Some((80, 90)),
            protocol: Some(Protocol::Tcp), direction: Some(Direction::In) };
        for seen in [&[][..], &[GAME]] { assert_eq!(run(vec![rule.clone()], seen), Fallback { filters: vec![want.clone()], left_out: vec![] }); }
    }

    #[test]
    fn local_servers_become_their_addresses() {
        let of = |server| run(vec![Rule { server, ..deny(Program::Any) }], &[]).filters.remove(0).remote;
        assert_eq!(of(Server::Local), local_ranges());
        assert_eq!(of(Server::ThisPc), [("127.0.0.0".parse().unwrap(), 8), ("::1".parse().unwrap(), 128)]);
    }

    #[test]
    fn allow_exception_by_address_comes_before_the_block() {
        let exception = ("1.2.3.4".parse().unwrap(), 32);
        let f = run(vec![deny(app(GAME)), allow(app(GAME), Server::Range(exception.0, 32))], &[GAME]).filters;
        assert_eq!(f, [Filter { block: false, remote: vec![exception], ..blocked(Some(GAME)) }, blocked(Some(GAME))]);
        let other = run(vec![deny(app(GAME)), allow(app(r"c:\swapped.exe"), Server::Range(exception.0, 32))], &[GAME]).filters;
        assert_eq!(other, [blocked(Some(GAME))], "an exception needs a program that was checked");
    }

    #[test]
    fn allow_exception_by_domain_leaves_the_program_blocked() {
        let f = run(vec![deny(app(GAME)), allow(app(GAME), Server::Domain("example.com".into()))], &[GAME]);
        assert_eq!(f, Fallback { filters: vec![blocked(Some(GAME))], left_out: vec![2] });
    }

    #[test]
    fn names_services_packages_and_via_are_left_out() {
        let of = |path: &str| App { path: path.into(), publisher: Publisher::Unsigned };
        for r in [
            deny(Program::Service("Dhcp".into())), deny(Program::Package("A_b".into())), deny(Program::Via(of(GAME), of(r"c:\b.exe"))),
            Rule { server: Server::Domain("example.com".into()), ..deny(Program::Any) },
            Rule { server: Server::Host("example.com".into()), ..deny(Program::Any) },
        ] { assert_eq!(run(vec![r.clone()], &[GAME]), Fallback { filters: vec![], left_out: vec![1] }, "{r:?}"); }
    }

    #[test]
    fn version_folder_becomes_the_paths_seen() {
        let publisher = Publisher::Signed("Example Ltd".into());
        let rule = deny(Program::App(App { path: r"c:\a\*\a.exe".into(), publisher }));
        let seen = [r"c:\a\1.0\a.exe", r"c:\a\1.1\a.exe", r"c:\b.exe"];
        let other_way_round = [seen[2], seen[1], seen[0]];
        assert_eq!(run(vec![rule.clone()], &seen), run(vec![rule.clone()], &other_way_round), "or it would be saved again and again");
        assert_eq!(run(vec![rule.clone()], &seen).filters, [blocked(Some(seen[0])), blocked(Some(seen[1]))]);
        assert_eq!(run(vec![rule], &[]), Fallback::default());
    }

    #[test]
    fn temporary_and_disabled_rules_are_left_out() {
        let temporary = Rule { lasts: Lasts::Until(SystemTime::UNIX_EPOCH), ..deny(app(GAME)) };
        assert_eq!(run(vec![temporary], &[GAME]), Fallback { filters: vec![], left_out: vec![1] });
        assert_eq!(run(vec![Rule { enabled: false, ..deny(app(GAME)) }], &[GAME]), Fallback::default());
    }

    #[test]
    fn no_blocks_means_no_filters() {
        assert_eq!(run(vec![allow(app(GAME), Server::Any), Rule::new(3, Action::Ask)], &[GAME]), Fallback::default());
        assert!(fallback(&Ruleset::default().sorted(), &|_| vec![GAME.into()]).filters.is_empty());
    }

    #[test]
    fn deny_everything_keeps_windows_name_lookup() {
        let rules = Ruleset { rules: vec![Rule::new(1, Action::Deny)], ..Default::default() }.sorted();
        let f = fallback(&rules, &|_| vec![]);
        assert_eq!(f.left_out, [0u64; 0], "built-in service rules become rules for their host");
        let (last, others) = f.filters.split_last().unwrap();
        assert_eq!(*last, blocked(None));
        let dns = Filter { block: false, ports: Some((53, 53)), ..blocked(Some(SERVICE_HOST)) };
        let dhcp = Filter { ports: Some((67, 68)), protocol: Some(Protocol::Udp), ..dns.clone() };
        let icmp = Filter { block: false, protocol: Some(Protocol::Icmp), ..blocked(None) };
        for want in [dns, dhcp, icmp] { assert!(others.contains(&want), "{want:?}"); }
        assert!(others.iter().all(|f| !f.block));
    }

    #[test]
    fn saved_filters_come_back() {
        let f = run(vec![Rule { server: Server::Local, ..deny(app(GAME)) }], &[]).filters;
        assert_eq!(parse(&to_json(&f)).unwrap(), f);
        assert!(parse("[{}]").is_err());
    }
}
