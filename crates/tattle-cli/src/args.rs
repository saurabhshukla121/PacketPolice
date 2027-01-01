// SPDX-License-Identifier: GPL-3.0-only
//! Reads what was typed.
use std::net::IpAddr;
use std::time::Duration;
use tattle_core::rule::{Action, Direction, Protocol, Server};
use tattle_core::ruleset::Mode;

pub const USAGE: &str = "Use:
  tattle rules
  tattle add <allow|deny> [--program <path> | --service <name> | --package <name>] [--via <path>]
             [--server any|local|domain:<name>|host:<name>|<address>[/<bits>]] [--port <n>[-<m>]]
             [--protocol tcp|udp|icmp] [--direction in|out] [--for 15m|1h|2d|restart] [--high] [--note <text>]
  tattle remove <number>     tattle enable <number>     tattle disable <number>
  tattle mode [allow|deny]
  tattle history [--since 1h] [--program <part>] [--blocked]";

#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Rules,
    Add(Add),
    Remove(u64),
    Enable(u64),
    Disable(u64),
    Mode(Option<Mode>),
    History { since: Duration, program: Option<String>, blocked: bool },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Add {
    pub action: Action,
    pub who: Who,
    pub via: Option<String>,
    pub server: Server,
    pub ports: Option<(u16, u16)>,
    pub protocol: Option<Protocol>,
    pub direction: Option<Direction>,
    pub lasts: For,
    pub high: bool,
    pub note: String,
    /// The user means it, although it fits everything.
    pub yes: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Who { Any, Program(String), Service(String), Package(String) }

#[derive(Debug, Clone, PartialEq)]
pub enum For { Ever, Restart, Time(Duration) }

pub fn parse(args: &[String]) -> Result<Command, String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let number = |rest: &[&str]| match rest {
        [n] => n.parse().map_err(|_| format!("\"{n}\" is not the number of a rule. See: tattle rules")),
        [] => Err("The number of the rule is missing. See: tattle rules".into()),
        [_, extra, ..] => Err(unknown(extra)),
    };
    match words[..] {
        ["rules"] => Ok(Command::Rules),
        ["add", ref rest @ ..] => add(rest).map(Command::Add),
        ["remove", ref rest @ ..] => number(rest).map(Command::Remove),
        ["enable", ref rest @ ..] => number(rest).map(Command::Enable),
        ["disable", ref rest @ ..] => number(rest).map(Command::Disable),
        ["mode"] => Ok(Command::Mode(None)),
        ["mode", "allow"] => Ok(Command::Mode(Some(Mode::SilentAllow))),
        ["mode", "deny"] => Ok(Command::Mode(Some(Mode::SilentDeny))),
        ["mode", ..] => Err("Say allow or deny after \"mode\".".into()),
        ["history", ref rest @ ..] => history(rest),
        ["rules", extra, ..] => Err(unknown(extra)),
        _ => Err(USAGE.into()),
    }
}

fn unknown(word: &str) -> String { format!("\"{word}\" is not understood here.\n{USAGE}") }

/// The options behind a command, each with its value if it has one.
fn options<'a>(words: &[&'a str], with_value: &[&str], without: &[&str]) -> Result<Vec<(&'a str, &'a str)>, String> {
    let (mut all, mut words) = (Vec::<(&str, &str)>::new(), words.iter().copied());
    while let Some(name) = words.next() {
        if all.iter().any(|(n, _)| *n == name) { return Err(format!("{name} is given twice.")); }
        let value = if without.contains(&name) { "" } else if with_value.contains(&name) {
            words.next().filter(|v| !v.starts_with("--")).ok_or(format!("{name} needs a value."))?
        } else { return Err(unknown(name)) };
        all.push((name, value));
    }
    Ok(all)
}

fn add(words: &[&str]) -> Result<Add, String> {
    let action = match words.first() {
        Some(&"allow") => Action::Allow,
        Some(&"deny") => Action::Deny,
        _ => return Err("Say allow or deny after \"add\".".into()),
    };
    let mut a = Add { action, who: Who::Any, via: None, server: Server::Any, ports: None, protocol: None, direction: None,
        lasts: For::Ever, high: false, note: String::new(), yes: false };
    let with_value = ["--program", "--service", "--package", "--via", "--server", "--port", "--protocol", "--direction", "--for", "--note"];
    for (name, value) in options(&words[1..], &with_value, &["--high", "--yes"])? {
        let wrong = |allowed: &str| format!("{name} must be {allowed}, not \"{value}\".");
        match name {
            "--program" | "--service" | "--package" => {
                if a.who != Who::Any { return Err("Give only one of --program, --service and --package.".into()); }
                let v = value.to_string();
                a.who = match name { "--program" => Who::Program(v), "--service" => Who::Service(v), _ => Who::Package(v) };
            }
            "--via" => a.via = Some(value.into()),
            "--server" => a.server = server(value)?,
            "--port" => {
                let (from, to) = value.split_once('-').unwrap_or((value, value));
                let (Ok(from), Ok(to)) = (from.parse::<u16>(), to.parse::<u16>()) else { return Err(wrong("a port such as 443 or 80-90")) };
                if from > to { return Err(format!("--port: {from} is greater than {to}.")); }
                a.ports = Some((from, to));
            }
            "--protocol" => a.protocol = Some(match value {
                "tcp" => Protocol::Tcp,
                "udp" => Protocol::Udp,
                "icmp" => Protocol::Icmp,
                _ => return Err(wrong("tcp, udp or icmp")),
            }),
            "--direction" => a.direction = Some(match value {
                "in" => Direction::In,
                "out" => Direction::Out,
                _ => return Err(wrong("in or out")),
            }),
            "--for" => a.lasts = if value == "restart" { For::Restart } else {
                For::Time(duration(value).ok_or_else(|| wrong("a time such as 15m, 1h or 2d, or restart"))?)
            },
            "--note" => a.note = value.into(),
            "--high" => a.high = true,
            _ => a.yes = true,
        }
    }
    if a.via.is_some() && !matches!(a.who, Who::Program(_)) { return Err("--via needs --program as well.".into()); }
    if a.ports.is_some() && a.protocol == Some(Protocol::Icmp) { return Err("ICMP has no ports.".into()); }
    Ok(a)
}

fn history(words: &[&str]) -> Result<Command, String> {
    let (mut since, mut program, mut blocked) = (Duration::from_secs(24 * 3600), None, false);
    for (name, value) in options(words, &["--since", "--program"], &["--blocked"])? {
        match name {
            "--since" => since = duration(value).ok_or(format!("--since must be a time such as 15m, 1h or 2d, not \"{value}\"."))?,
            "--program" => program = Some(value.into()),
            _ => blocked = true,
        }
    }
    Ok(Command::History { since, program, blocked })
}

/// At most 100 years, so that nobody has to think about overflows later.
fn duration(text: &str) -> Option<Duration> {
    let unit = match text.chars().last()? { 'm' => 60, 'h' => 3600, 'd' => 24 * 3600, _ => return None };
    let n: u64 = text[..text.len() - 1].parse().ok()?;
    let seconds = n.checked_mul(unit)?;
    (1..=100 * 366 * 24 * 3600).contains(&seconds).then(|| Duration::from_secs(seconds))
}

fn server(text: &str) -> Result<Server, String> {
    match text.split_once(':') {
        Some(("domain", n)) => return name(n).map(Server::Domain),
        Some(("host", n)) => return name(n).map(Server::Host),
        _ => {}
    }
    match text { "any" => return Ok(Server::Any), "local" => return Ok(Server::Local), _ => {} }
    let (ip, bits) = text.split_once('/').map_or((text, None), |(ip, bits)| (ip, Some(bits)));
    let Ok(ip) = ip.parse::<IpAddr>() else {
        return Err(format!("--server: \"{text}\" is no address. For a name, write domain:{text} or host:{text}."));
    };
    let most = if ip.is_ipv4() { 32 } else { 128 };
    match bits.map_or(Ok(most), str::parse::<u8>) {
        Ok(bits) if bits <= most => Ok(Server::Range(ip, bits)),
        _ => Err(format!("--server: after the / comes a number of at most {most}.")),
    }
}

fn name(text: &str) -> Result<String, String> {
    if let Some(rest) = text.strip_prefix("*.") { return Err(format!("--server: domain:{rest} includes everything below it already.")); }
    if !text.is_ascii() { return Err("--server: write names with special letters in their xn-- form.".into()); }
    let name = text.trim_end_matches('.').to_lowercase();
    let good = name.split('.').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    if good { Ok(name) } else { Err(format!("--server: \"{text}\" is not the name of a server, such as example.com.")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(line: &str) -> Result<Command, String> { parse(&line.split(' ').map(String::from).collect::<Vec<_>>()) }
    fn add(line: &str) -> Add {
        match read(&format!("add {line}")) { Ok(Command::Add(a)) => a, other => panic!("{line}: {other:?}") }
    }
    fn error(line: &str) -> String { read(line).expect_err(line) }
    fn plain() -> Add {
        Add { action: Action::Deny, who: Who::Any, via: None, server: Server::Any, ports: None, protocol: None, direction: None,
            lasts: For::Ever, high: false, note: String::new(), yes: false }
    }

    #[test]
    fn simple_commands() {
        assert_eq!(read("rules"), Ok(Command::Rules));
        assert_eq!(read("remove 12"), Ok(Command::Remove(12)));
        assert_eq!(read("enable 1000004"), Ok(Command::Enable(1_000_004)));
        assert_eq!(read("disable 3"), Ok(Command::Disable(3)));
        assert_eq!(read("mode"), Ok(Command::Mode(None)));
        assert_eq!(read("mode deny"), Ok(Command::Mode(Some(Mode::SilentDeny))));
        assert_eq!(read("mode allow"), Ok(Command::Mode(Some(Mode::SilentAllow))));
        let day = Duration::from_secs(24 * 3600);
        assert_eq!(read("history"), Ok(Command::History { since: day, program: None, blocked: false }));
        assert_eq!(read("history --since 2h --program game --blocked"),
            Ok(Command::History { since: day / 12, program: Some("game".into()), blocked: true }));
    }

    #[test]
    fn rules_of_each_kind() {
        assert_eq!(add("deny --server local"), Add { server: Server::Local, ..plain() });
        let full = r"allow --program C:\a.exe --via C:\b.exe --server domain:Example.COM. --port 80-90 --protocol tcp --direction out --for 15m --high --note why --yes";
        assert_eq!(add(full), Add {
            action: Action::Allow, who: Who::Program(r"C:\a.exe".into()), via: Some(r"C:\b.exe".into()),
            server: Server::Domain("example.com".into()), ports: Some((80, 90)), protocol: Some(Protocol::Tcp), direction: Some(Direction::Out),
            lasts: For::Time(Duration::from_secs(900)), high: true, note: "why".into(), yes: true,
        });
        assert_eq!(add("deny --service Dhcp --port 67 --for restart --direction in"), Add {
            who: Who::Service("Dhcp".into()), ports: Some((67, 67)), lasts: For::Restart, direction: Some(Direction::In), ..plain() });
        assert_eq!(add("deny --package A_b --server host:example.com").server, Server::Host("example.com".into()));
        assert_eq!(add("deny --server 10.0.0.0/8").server, Server::Range("10.0.0.0".parse().unwrap(), 8));
        assert_eq!(add("deny --server 1.2.3.4").server, Server::Range("1.2.3.4".parse().unwrap(), 32));
        assert_eq!(add("deny --server 2001:db8::1 --protocol icmp").server, Server::Range("2001:db8::1".parse().unwrap(), 128));
    }

    #[test]
    fn mistakes_are_explained() {
        for (line, part) in [
            ("add", "allow or deny"),
            ("add block", "allow or deny"),
            ("add deny --port 90-80", "90 is greater than 80"),
            ("add deny --port x", "--port"),
            ("add deny --port 70000", "--port"),
            ("add deny --port 80 --protocol icmp", "ICMP has no ports"),
            ("add deny --server 10.0.0.0/33", "at most 32"),
            ("add deny --server 2001:db8::/129", "at most 128"),
            ("add deny --server example.com", "domain:example.com"),
            ("add deny --server domain:", "name"),
            ("add deny --server domain:*.example.com", "domain:example.com"),
            ("add deny --server host:https://example.com/a", "name"),
            ("add deny --server domain:bücher.example", "xn--"),
            ("add deny --protocol sctp", "--protocol"),
            ("add deny --direction up", "--direction"),
            ("add deny --for ever", "--for"),
            ("add deny --for 0m", "--for"),
            ("add deny --for 99999999999999999999d", "--for"),
            ("add deny --for 9999999999999999d", "--for"),
            (r"add deny --service Dhcp --program c:\a.exe", "only one"),
            (r"add deny --via c:\a.exe", "--program"),
            ("add deny --high --high", "twice"),
            ("add deny --program", "value"),
            ("add deny --program --high", "value"),
            ("add deny --colour red", "--colour"),
            ("remove", "number"),
            ("remove x", "number"),
            ("remove 1 2", "2"),
            ("mode ask", "allow or deny"),
            ("history --since yesterday", "--since"),
            ("rules now", "now"),
            ("explode", "tattle rules"),
        ] {
            let text = error(line);
            assert!(text.contains(part), "{line}: {text}");
        }
        assert!(parse(&[]).unwrap_err().contains("tattle rules"));
    }
}
