// SPDX-License-Identifier: GPL-3.0-only
//! Changes the rules, and says in words what they do.
use crate::args::{Add, Command, For, Who};
use std::time::SystemTime;
use tattle_core::fallback::fallback;
use tattle_core::rule::{same_program_path, Action, App, Direction, Lasts, Origin, Program, Protocol, Publisher, Rule, Server};
use tattle_core::ruleset::{built_in, Mode, Ruleset, FIRST_BUILT_IN};

/// What has to be looked up on this PC.
pub trait Look {
    /// The real path and the publisher of an existing file.
    fn program(&self, path: &str) -> Result<App, String>;
    fn has_service(&self, name: &str) -> bool;
    /// Whether this user has the app with this family name.
    fn has_package(&self, family: &str) -> bool;
}

/// Changes nothing if it returns an error. Otherwise it says what was done.
pub fn change(set: &mut Ruleset, c: &Command, look: &dyn Look, now: SystemTime, boot: u64) -> Result<String, String> {
    let mut new = set.clone();
    new.rules.retain(|r| !r.expired(now, boot));
    let text = match c {
        Command::Add(a) => {
            let id = set.rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
            let rule = rule(id, a, look, now, boot)?;
            let text = format!("Added {id}: {}", sentence(&rule, now));
            new.rules.push(rule);
            text
        }
        Command::Remove(id) if built_in().iter().any(|r| r.id == *id) => return Err("Built-in rules can only be disabled.".into()),
        Command::Remove(id) => {
            let at = new.rules.iter().position(|r| r.id == *id).ok_or_else(|| missing(*id))?;
            format!("Removed {id}: {}", sentence(&new.rules.remove(at), now))
        }
        Command::Enable(id) | Command::Disable(id) => {
            let on = matches!(c, Command::Enable(_));
            if let Some(r) = new.rules.iter_mut().find(|r| r.id == *id) { r.enabled = on; }
            else if built_in().iter().any(|r| r.id == *id) {
                new.built_in_off.retain(|n| n != id);
                if !on { new.built_in_off.push(*id); }
            } else { return Err(missing(*id)); }
            format!("Rule {id} is {}.", if on { "enabled" } else { "disabled" })
        }
        Command::Mode(Some(mode)) => {
            new.mode = *mode;
            format!("Connections without a rule are now {}.", result(*mode))
        }
        Command::Mode(None) | Command::Rules | Command::History { .. } => return Err("This changes nothing.".into()),
    };
    *set = new;
    Ok(text)
}

fn missing(id: u64) -> String { format!("There is no rule {id}. See: tattle rules") }
pub fn result(m: Mode) -> &'static str { match m { Mode::SilentAllow => "allowed", Mode::SilentDeny => "blocked" } }

fn rule(id: u64, a: &Add, look: &dyn Look, now: SystemTime, boot: u64) -> Result<Rule, String> {
    let app = |path: &str| look.program(path).map(|found| App {
        // Without a publisher, a pattern could fit anybody's file.
        path: if found.publisher == Publisher::Unsigned { found.path.to_lowercase() } else { same_program_path(&found.path) },
        ..found
    });
    let program = match (&a.who, &a.via) {
        (Who::Any, _) => Program::Any,
        (Who::Program(p), Some(by)) => Program::Via(app(p)?, app(by)?),
        (Who::Program(p), None) => Program::App(app(p)?),
        (Who::Service(s), _) if !look.has_service(s) => {
            return Err(format!("Windows has no service called \"{s}\". Use its short name, such as Dnscache."));
        }
        (Who::Service(s), _) => Program::Service(s.clone()),
        (Who::Package(p), _) if !look.has_package(p) && !a.yes => {
            return Err(format!("You have no app with the family name \"{p}\". PowerShell shows it as PackageFamilyName: \
                Get-AppxPackage *name*. If another user has the app, add --yes."));
        }
        (Who::Package(p), _) => Program::Package(p.clone()),
    };
    if program == Program::Any && a.server == Server::Any && !a.yes {
        return Err("This rule fits every program and every server. Add --yes if you mean it.".into());
    }
    let lasts = match a.lasts { For::Ever => Lasts::Forever, For::Restart => Lasts::UntilRestart(boot), For::Time(t) => Lasts::Until(now + t) };
    Ok(Rule { program, server: a.server.clone(), ports: a.ports, protocol: a.protocol, direction: a.direction, lasts, high: a.high,
        note: a.note.clone(), ..Rule::new(id, a.action) })
}

/// For example "deny game.exe (Example Ltd) to example.com and its subdomains, forever."
pub fn sentence(r: &Rule, now: SystemTime) -> String {
    let app = |a: &App| {
        let publisher = match &a.publisher { Publisher::Signed(name) => name, Publisher::Unsigned => "unsigned" };
        format!("{} ({publisher})", a.path.rsplit('\\').next().unwrap_or_default())
    };
    let action = match r.action { Action::Allow => "allow", Action::Deny => "deny", Action::Ask => "ask about" };
    let program = match &r.program {
        Program::Any => "every program".into(),
        Program::App(a) => app(a),
        Program::Via(a, by) => format!("{}, started by {},", app(a), app(by)),
        Program::Service(s) => format!("the Windows service {s}"),
        Program::Package(p) => format!("the app {p}"),
    };
    let server = match &r.server {
        Server::Any => "every server".into(),
        Server::ThisPc => "this PC".into(),
        Server::Local => "the local network".into(),
        Server::Domain(d) => format!("{d} and its subdomains"),
        Server::Host(h) => h.clone(),
        Server::Range(ip, bits) if *bits == if ip.is_ipv4() { 32 } else { 128 } => ip.to_string(),
        Server::Range(ip, bits) => format!("{ip}/{bits}"),
    };
    let incoming = r.direction == Some(Direction::In);
    let mut text = format!("{action} {program} {} {server}", if incoming { "from" } else { "to" });
    match r.ports {
        Some((from, to)) if from == to => text += &format!(" on port {from}"),
        Some((from, to)) => text += &format!(" on ports {from} to {to}"),
        None => {}
    }
    if incoming && r.ports.is_some() { text += " of this PC"; }
    match r.protocol {
        Some(Protocol::Tcp) => text += " using TCP",
        Some(Protocol::Udp) => text += " using UDP",
        Some(Protocol::Icmp) => text += " using ICMP",
        Some(Protocol::Other(n)) => text += &format!(" using protocol {n}"),
        None => {}
    }
    if r.direction == Some(Direction::Out) { text += ", outgoing only"; }
    text += &match r.lasts {
        Lasts::Forever => ", forever".into(),
        Lasts::UntilRestart(_) => ", until Windows restarts".into(),
        Lasts::UntilQuit { .. } => ", until it quits".into(),
        Lasts::Until(end) => match end.duration_since(now) { Ok(left) => format!(", for another {}", time(left.as_secs())), Err(_) => String::new() },
    };
    if r.high { text += ", with high priority"; }
    text + "."
}

/// Rounded up, in the largest unit that makes at least 2, or exactly 1.
fn time(seconds: u64) -> String {
    let (n, unit) = [(24 * 3600, "day"), (3600, "hour"), (60, "minute")].into_iter()
        .find(|(size, _)| seconds >= 2 * size || seconds == *size).map_or((1, "minute"), |(size, unit)| (seconds.div_ceil(size), unit));
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// What `tattle rules` prints, winner first.
pub fn list(set: &Ruleset, now: SystemTime, boot: u64) -> Vec<String> {
    let sorted = set.sorted();
    let left_out = fallback(&sorted, &|_| vec![]).left_out;
    let mut out = vec![format!("Connections without a rule are {}.", result(set.mode))];
    for r in &sorted {
        let expired = r.expired(now, boot);
        let marks = [
            (r.origin == Origin::BuiltIn, "built-in"),
            (!r.enabled, "disabled"),
            (expired, "expired"),
            (left_out.contains(&r.id) && !expired, "not during fallback"),
        ];
        let marks: String = marks.iter().filter(|(on, _)| *on).map(|(_, mark)| format!(" [{mark}]")).collect();
        let note = if r.note.is_empty() { String::new() } else { format!("  {}", r.note) };
        let width = FIRST_BUILT_IN.to_string().len();
        out.push(format!("{:>width$}  {}{marks}{note}", r.id, sentence(r, now)));
        let paths = match &r.program { Program::App(a) => vec![a], Program::Via(a, by) => vec![a, by], _ => vec![] };
        out.extend(paths.iter().map(|a| format!("{:width$}  {}", "", a.path)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::parse;
    use std::time::UNIX_EPOCH;

    const NOW: SystemTime = UNIX_EPOCH;
    const BOOT: u64 = 7;

    /// Knows two programs, one signed.
    struct Pc;
    impl Look for Pc {
        fn program(&self, path: &str) -> Result<App, String> {
            match path {
                r"C:\Game\1.2\Game.exe" => Ok(App { path: path.into(), publisher: Publisher::Signed("Example Ltd".into()) }),
                r"C:\Tool-1.2\Tool.exe" => Ok(App { path: path.into(), publisher: Publisher::Unsigned }),
                _ => Err("There is no such file".into()),
            }
        }
        fn has_service(&self, name: &str) -> bool { name == "Dhcp" }
        fn has_package(&self, family: &str) -> bool { family == "Example.App_abc" }
    }

    fn run(set: &mut Ruleset, line: &str) -> Result<String, String> {
        let words = line.split(' ').map(String::from).collect::<Vec<_>>();
        change(set, &parse(&words).unwrap(), &Pc, NOW, BOOT)
    }
    #[test]
    fn package_must_be_installed_or_meant() {
        let mut set = Ruleset::default();
        let error = run(&mut set, "add deny --package Example").unwrap_err();
        assert!(error.contains("PackageFamilyName") && set.rules.is_empty(), "{error}");
        run(&mut set, "add deny --package Other.App_xyz --yes").unwrap();
    }

    fn said(line: &str) -> String { run(&mut Ruleset::default(), line).unwrap() }

    #[test]
    fn finished_rules_are_said_in_words() {
        for (line, text) in [
            (r"add deny --program C:\Game\1.2\Game.exe --server domain:example.com",
                "Added 1: deny game.exe (Example Ltd) to example.com and its subdomains, forever."),
            (r"add allow --program C:\Tool-1.2\Tool.exe --via C:\Game\1.2\Game.exe --port 80-90 --protocol tcp --for 15m",
                "Added 1: allow tool.exe (unsigned), started by game.exe (Example Ltd), to every server on ports 80 to 90 using TCP, for another 15 minutes."),
            ("add deny --service Dhcp --direction in --server local --port 67 --protocol udp --for restart",
                "Added 1: deny the Windows service Dhcp from the local network on port 67 of this PC using UDP, until Windows restarts."),
            ("add allow --package Example.App_abc --server 10.0.0.0/8 --direction out --high",
                "Added 1: allow the app Example.App_abc to 10.0.0.0/8, outgoing only, forever, with high priority."),
            ("add deny --server host:example.com --protocol icmp --for 1h", "Added 1: deny every program to example.com using ICMP, for another 1 hour."),
            ("add deny --server 1.2.3.4 --for 2d", "Added 1: deny every program to 1.2.3.4, for another 2 days."),
            ("add deny --yes", "Added 1: deny every program to every server, forever."),
        ] { assert_eq!(said(line), text); }
    }

    #[test]
    fn a_signed_program_keeps_its_rule_after_an_update_and_an_unsigned_one_its_exact_path() {
        let mut set = Ruleset::default();
        run(&mut set, r"add deny --program C:\Game\1.2\Game.exe").unwrap();
        run(&mut set, r"add deny --program C:\Tool-1.2\Tool.exe").unwrap();
        let paths: Vec<_> = set.rules.iter().map(|r| match &r.program { Program::App(a) => a.path.as_str(), _ => panic!() }).collect();
        assert_eq!(paths, [r"c:\game\*\game.exe", r"c:\tool-1.2\tool.exe"]);
    }

    #[test]
    fn refused_rules_change_nothing() {
        let mut set = Ruleset::default();
        for (line, part) in [
            (r"add deny --program C:\missing.exe", "no such file"),
            (r"add deny --program C:\Game\1.2\Game.exe --via C:\missing.exe", "no such file"),
            ("add deny --service Nonsense", "no service"),
            ("add deny", "--yes"),
            ("add deny --port 25", "--yes"),
            ("remove 1", "no rule 1"),
            ("enable 9", "no rule 9"),
            ("disable 1000999", "no rule 1000999"),
            ("remove 1000004", "only be disabled"),
        ] {
            let text = run(&mut set, line).expect_err(line);
            assert!(text.contains(part), "{line}: {text}");
        }
        assert_eq!(set, Ruleset::default());
    }

    #[test]
    fn rules_are_switched_and_removed() {
        let mut set = Ruleset::default();
        run(&mut set, "add deny --server 1.2.3.4").unwrap();
        run(&mut set, "add deny --server 1.2.3.5").unwrap();
        run(&mut set, "disable 1").unwrap();
        assert!(!set.rules[0].enabled);
        run(&mut set, "enable 1").unwrap();
        assert!(set.rules[0].enabled);
        for _ in 0..2 { run(&mut set, "disable 1000004").unwrap(); }
        assert_eq!(set.built_in_off, [1_000_004]);
        run(&mut set, "enable 1000004").unwrap();
        assert!(set.built_in_off.is_empty());
        run(&mut set, "remove 1").unwrap();
        assert_eq!(set.rules.iter().map(|r| r.id).collect::<Vec<_>>(), [2]);
        run(&mut set, "add deny --server 1.2.3.6").unwrap();
        assert_eq!(set.rules[1].id, 3);
        assert_eq!(run(&mut set, "mode deny").unwrap(), "Connections without a rule are now blocked.");
        assert_eq!(set.mode, Mode::SilentDeny);
        assert_eq!(Ruleset::parse(&set.to_json()).unwrap(), set, "the service must be able to read it");
    }

    #[test]
    fn saving_drops_expired_rules() {
        let mut set = Ruleset::default();
        run(&mut set, "add deny --server 1.2.3.4 --for 15m").unwrap();
        run(&mut set, "add deny --server 1.2.3.5 --for restart").unwrap();
        run(&mut set, "add deny --server 1.2.3.6").unwrap();
        let words = ["mode", "deny"].map(String::from);
        change(&mut set, &parse(&words).unwrap(), &Pc, NOW + std::time::Duration::from_secs(900), BOOT + 1).unwrap();
        assert_eq!(set.rules.iter().map(|r| r.id).collect::<Vec<_>>(), [3]);
    }

    #[test]
    fn the_list_shows_the_winner_first_and_what_is_special() {
        let mut set = Ruleset::default();
        run(&mut set, "add deny --yes --note Test").unwrap();
        run(&mut set, r"add allow --program C:\Game\1.2\Game.exe --server domain:example.com").unwrap();
        run(&mut set, "add deny --server 1.2.3.4 --for 15m").unwrap();
        run(&mut set, "disable 1000004").unwrap();
        let list = list(&set, NOW + std::time::Duration::from_secs(900), BOOT);
        let line = |id: u64| list.iter().position(|l| l.trim_start().starts_with(&format!("{id} "))).unwrap_or_else(|| panic!("{id}: {list:#?}"));
        assert_eq!(list[0], "Connections without a rule are allowed.");
        assert!(line(3) < line(2) && line(2) < line(1));
        assert!(list[line(3)].contains("[expired]"));
        assert!(list[line(2)].contains("[not during fallback]"));
        assert!(list[line(2) + 1].contains(r"c:\game\*\game.exe"), "the file name alone could be another program");
        assert!(list[line(1)].ends_with("Test") && !list[line(1)].contains('['), "{}", list[line(1)]);
        assert!(list[line(1_000_004)].contains("[built-in] [disabled]"));
    }
}
