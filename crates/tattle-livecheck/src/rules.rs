// SPDX-License-Identifier: GPL-3.0-only
//! Check C: whether rules do what they say, also while the service is down.
use crate::recovery::{end, filtering_again, service, until};
use crate::speed::{median, question};
use crate::{finished, guard, Res};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tattle_core::dns::answer_in_packet;
use tattle_core::ruleset::Mode;
use tattle_win::data::DataDir;
use tattle_win::dnslog::DnsLog;
use tattle_win::state::StateDir;
use tattle_win::{wfp, INSTALL_DIR};

/// Two copies of this tool, to have two programs.
const ONE: &str = "app-one.exe";
const TWO: &str = "app-two.exe";
const SITE: &str = "example.com";
const OTHER: &str = "www.wikipedia.org";
/// Has the addresses of [`SITE`].
const SISTER: &str = "www.example.com";
/// The script opens this port for app-one in Windows Firewall. Having a rule for it also keeps
/// Windows from asking the user about the program.
const FREE: u16 = 47990;
/// Windows Firewall has no rule for this one.
const CLOSED: u16 = 47991;
/// The service looks for new rules once a second.
const SETTLE: Duration = Duration::from_millis(1500);
const TRY: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, PartialEq)]
enum Judged { Pass, Fail(String), NotTested(String) }

impl From<Result<(), String>> for Judged {
    fn from(r: Result<(), String>) -> Self { r.map_or_else(Judged::Fail, |()| Judged::Pass) }
}

type Case = (&'static str, fn(&StateDir) -> Res<Judged>);

pub fn check_rules() -> Res<bool> {
    guard("off")?; // the delays need Windows' DNS events for themselves
    dns_delays()?;
    run(&[
        ("names in history", names),
        ("one address, each program its own name", own_names),
        ("one address, one program with two names", two_names),
        ("deny by program", deny_program),
        ("deny by domain", deny_domain),
        ("allow by domain over a denied program", allow_domain),
        ("new deny rule during an open connection", cut),
    ])
}

pub fn check_blocks() -> Res<bool> {
    run(&[
        ("silent deny for 20 s", silent_deny),
        ("service killed with permanent blocks", killed),
        ("permanent blocks after three failures", three_failures),
        ("incoming connections and Windows Firewall", incoming),
        ("200 connections in 5 s", burst),
    ])
}

fn run(cases: &[Case]) -> Res<bool> {
    let state = StateDir::installed().map_err(|e| format!("Tattle is not installed: {e}"))?;
    let set = DataDir::installed().load_rules().0;
    if !set.rules.is_empty() || set.mode != Mode::SilentAllow { return Err("There are rules already, or the mode is not allow. This check would change that.".into()); }
    fs::create_dir_all(folder()).map_err(|e| e.to_string())?;
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    for name in [ONE, TWO] { fs::copy(&me, folder().join(name)).map_err(|e| format!("{name}: {e}"))?; }
    let mut all = true;
    for (name, case) in cases {
        let begun = Instant::now();
        let judged = guard("on").and_then(|()| case(&state)).unwrap_or_else(Judged::Fail);
        let (mark, why) = match &judged {
            Judged::Pass => ("PASS", String::new()),
            Judged::Fail(why) => ("FAIL", format!(": {why}")),
            Judged::NotTested(why) => ("SKIP", format!(": not tested, {why}")),
        };
        println!("{mark}     {name} ({:.1} s){why}", begun.elapsed().as_secs_f64());
        all &= !matches!(judged, Judged::Fail(_));
        clear()?;
    }
    guard("off")?;
    let _ = fs::remove_dir_all(folder());
    Ok(all)
}

fn folder() -> PathBuf { Path::new(INSTALL_DIR).join("live") }

fn tattle(args: &[&str]) -> Res<String> {
    let out = Command::new(Path::new(INSTALL_DIR).join("tattle.exe")).args(args).output().map_err(|e| format!("tattle: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() { Ok(text) } else { Err(format!("tattle {}: {text}{}", args.join(" "), String::from_utf8_lossy(&out.stderr))) }
}

/// Adds a rule for one of the two programs, or for all if `app` is empty.
fn add(action: &str, app: &str, more: &[&str]) -> Res<()> {
    let path = folder().join(app).display().to_string();
    let mut args = vec!["add", action];
    if !app.is_empty() { args.extend(["--program", &path]); }
    args.extend(more);
    let text = tattle(&args)?;
    added(&text).map(|_| ()).ok_or(format!("unexpected answer: {text}"))
}

fn clear() -> Res<()> {
    for r in DataDir::installed().load_rules().0.rules { tattle(&["remove", &r.id.to_string()])?; }
    tattle(&["mode", "allow"]).map(|_| ())
}

fn start(app: &str, args: &[&str]) -> Res<Child> {
    Command::new(folder().join(app)).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).spawn().map_err(|e| format!("{app}: {e}"))
}

/// Whether each of these programs could do what it was told, all at the same time.
fn each(runs: &[(&str, &[&str])]) -> Res<Vec<bool>> {
    let children: Vec<_> = runs.iter().map(|(app, args)| start(app, args)).collect::<Res<_>>()?;
    let begun = Instant::now();
    Ok(children.into_iter().map(|mut c| {
        let done = finished(&mut c, TRY.saturating_sub(begun.elapsed())) == Some(true);
        let _ = c.kill();
        done
    }).collect())
}

/// Ends it if it still runs, and returns what it wrote.
fn output(mut c: Child) -> Res<String> {
    let _ = c.kill();
    c.wait_with_output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).map_err(|e| e.to_string())
}

fn expect(got: &[bool], want: &[bool], what: &[&str]) -> Judged {
    let wrong: Vec<_> = got.iter().zip(want).zip(what).filter(|((g, w), _)| g != w)
        .map(|((g, _), what)| format!("{what}: {}", if *g { "connected" } else { "did not connect" })).collect();
    if wrong.is_empty() { Judged::Pass } else { Judged::Fail(wrong.join("; ")) }
}

fn https(name: &str) -> String { format!("{name}:443") }

fn names(_: &StateDir) -> Res<Judged> {
    let seen = || tattle(&["history", "--since", "1h", "--program", ONE]);
    let before = seen()?; // an earlier run may have left some
    let got = each(&[(ONE, &["connect", &https(SITE)]), (ONE, &["own-dns", OTHER])])?;
    if got != [true, true] { return Ok(expect(&got, &[true, true], &["through Windows", "own DNS query"])); }
    let begun = Instant::now();
    loop {
        let text = seen()?;
        let missing: Vec<_> = [(SITE, "through Windows"), (OTHER, "own DNS query")].into_iter().filter(|(name, _)| in_history(&text, ONE, name) <= in_history(&before, ONE, name)).collect();
        if missing.is_empty() {
            println!("INFO       in history after {:.1} s", begun.elapsed().as_secs_f64());
            return Ok(Judged::Pass);
        }
        if begun.elapsed() > Duration::from_secs(20) { return Ok(Judged::Fail(format!("history lacks {missing:?}, it says:\n{text}"))); }
        sleep(Duration::from_millis(500));
    }
}

/// An address that both names have. Asked directly, so that Windows does not know the answers already.
fn shared_address() -> Option<IpAddr> { shared(&addresses_by_own_query(SITE), &addresses_by_own_query(SISTER)) }

/// The last to ask Windows was app-two. Only Windows' DNS events can tell that app-one meant another name.
fn own_names(_: &StateDir) -> Res<Judged> {
    let Some(ip) = shared_address() else { return Ok(Judged::NotTested("the two names have no common address today".into())) };
    add("deny", "", &["--server", &format!("host:{SISTER}")])?;
    sleep(SETTLE);
    let to = ip.to_string();
    let got = each(&[(ONE, &["named", &to, SITE, "2500"]), (TWO, &["named", &to, "1500", SISTER])])?;
    Ok(expect(&got, &[true, false], &[ONE, TWO]))
}

fn two_names(_: &StateDir) -> Res<Judged> {
    let Some(ip) = shared_address() else { return Ok(Judged::NotTested("the two names have no common address today".into())) };
    add("deny", "", &["--server", &format!("host:{SISTER}")])?;
    sleep(SETTLE);
    let got = each(&[(ONE, &["named", &ip.to_string(), SITE, "1500", SISTER])])?;
    Ok(expect(&got, &[false], &["the name asked for last"]))
}

fn deny_program(_: &StateDir) -> Res<Judged> {
    add("deny", ONE, &[])?;
    sleep(SETTLE);
    let got = each(&[(ONE, &["connect", &https(SITE)]), (TWO, &["connect", &https(SITE)])])?;
    Ok(expect(&got, &[false, true], &[ONE, TWO]))
}

fn deny_domain(_: &StateDir) -> Res<Judged> {
    add("deny", "", &["--server", &format!("domain:{SITE}")])?;
    sleep(SETTLE);
    let got = each(&[(ONE, &["connect", &https(SITE)]), (ONE, &["connect", &https(OTHER)])])?;
    Ok(expect(&got, &[false, true], &[SITE, OTHER]))
}

fn allow_domain(_: &StateDir) -> Res<Judged> {
    add("deny", ONE, &[])?;
    add("allow", ONE, &["--server", &format!("domain:{SITE}")])?;
    sleep(SETTLE);
    let got = each(&[(ONE, &["connect", &https(SITE)]), (ONE, &["connect", &https(OTHER)])])?;
    Ok(expect(&got, &[true, false], &[SITE, OTHER]))
}

fn cut(_: &StateDir) -> Res<Judged> {
    let (mut one, mut two) = (start(ONE, &["stay", SITE])?, start(TWO, &["stay", SITE])?);
    sleep(Duration::from_secs(2));
    let added_at = unix_ms();
    add("deny", ONE, &[])?;
    let ended = finished(&mut one, Duration::from_secs(5)).is_some();
    let goes_on = finished(&mut two, Duration::ZERO).is_none();
    let last = read_samples(&output(one)?).last().map_or(0, |s| s.at);
    output(two)?;
    Ok(judge_cut(added_at, ended.then_some(last), goes_on).into())
}

fn silent_deny(_: &StateDir) -> Res<Judged> {
    let warp_before = warp_connected();
    add("allow", ONE, &[])?;
    tattle(&["mode", "deny"])?;
    sleep(SETTLE);
    let (one, two) = (start(ONE, &["loop", &https(SITE), "18"])?, start(TWO, &["loop", &https(SITE), "18"])?);
    sleep(Duration::from_secs(20));
    let (one, two) = (read_samples(&output(one)?), read_samples(&output(two)?));
    let warp = warp_connected();
    println!("INFO       WARP connected before: {}, after: {}", said(warp_before), said(warp));
    let connected = |all: &[Sample]| all.iter().filter(|s| s.connected).count();
    Ok(if one.is_empty() || connected(&one) < one.len() { Judged::Fail(format!("{ONE} connected {} of {} times", connected(&one), one.len())) }
        else if two.is_empty() || connected(&two) > 0 { Judged::Fail(format!("{TWO} connected {} of {} times", connected(&two), two.len())) }
        else if warp_before == Some(true) && warp != Some(true) { Judged::Fail("WARP lost its connection".into()) }
        else { Judged::Pass })
}

fn said(known: Option<bool>) -> &'static str { match known { Some(true) => "yes", Some(false) => "no", None => "unknown" } }

/// None if WARP is not installed or does not answer.
fn warp_connected() -> Option<bool> {
    let out = Command::new(r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe").arg("status").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
    text.contains("connected").then(|| !text.contains("disconnected"))
}

fn killed(s: &StateDir) -> Res<Judged> {
    add("deny", ONE, &[])?;
    sleep(SETTLE);
    let (one, two) = (start(ONE, &["loop", &https(SITE), "20"])?, start(TWO, &["loop", &https(SITE), "20"])?);
    sleep(Duration::from_secs(1));
    let old = service(s)?;
    let at = unix_ms();
    end(old)?;
    filtering_again(s, old)?;
    let back = unix_ms();
    println!("INFO       filtering again after {:.1} s", (back - at) as f64 / 1000.0);
    sleep(Duration::from_secs(2));
    let (one, two) = (read_samples(&output(one)?), read_samples(&output(two)?));
    judge_outage(&one, &two, at, back)?;
    no_filters()
}

fn no_filters() -> Res<Judged> {
    let left = wfp::count().map_err(|e| e.to_string())?;
    Ok(if left == 0 { Judged::Pass } else { Judged::Fail(format!("{left} of our Windows filters are left")) })
}

fn three_failures(s: &StateDir) -> Res<Judged> {
    add("deny", ONE, &[])?;
    sleep(SETTLE);
    for n in 1..=3 {
        let old = service(s)?;
        end(old)?;
        if n < 3 { filtering_again(s, old)?; }
    }
    until("the service to give up", || s.note().contains("it failed 3 times in 10 minutes"))?;
    let runs: [(&str, &[&str]); 2] = [(ONE, &["connect", &https(SITE)]), (TWO, &["connect", &https(SITE)])];
    let during = expect(&each(&runs)?, &[false, true], &["app-one without the driver", "app-two without the driver"]);
    guard("off")?;
    let after = expect(&each(&runs)?, &[true, true], &["app-one after off", "app-two after off"]);
    if during != Judged::Pass { return Ok(during); }
    if after != Judged::Pass { return Ok(after); }
    no_filters()
}

fn incoming(_: &StateDir) -> Res<Judged> {
    guard("off")?;
    let Some(host) = wsl("ip route show default").and_then(|t| t.split_whitespace().skip_while(|w| *w != "via").nth(1)?.parse::<IpAddr>().ok())
        else { return Ok(Judged::NotTested("WSL does not say how it reaches this PC".into())) };
    let listener = start(ONE, &["listen", &FREE.to_string(), &CLOSED.to_string()])?;
    sleep(Duration::from_millis(500));
    let result = incoming_from(host);
    output(listener)?;
    result
}

fn incoming_from(host: IpAddr) -> Res<Judged> {
    let reach = |port: u16| wsl(&format!("timeout 3 bash -c 'exec 3<>/dev/tcp/{host}/{port}' && echo yes")).is_some_and(|t| t.contains("yes"));
    let both = || std::thread::scope(|s| {
        let free = s.spawn(|| reach(FREE));
        (free.join().unwrap_or(false), reach(CLOSED))
    });
    let (free_off, closed_off) = both();
    guard("on")?;
    let (free_on, closed_on) = both();
    add("deny", ONE, &["--direction", "in"])?;
    sleep(SETTLE);
    Ok(judge_incoming(&Incoming { free_off, closed_off, free_on, closed_on, free_denied: reach(FREE) }))
}

fn wsl(command: &str) -> Option<String> {
    let mut c = Command::new("wsl.exe").args(["-e", "bash", "-c", command])
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let done = finished(&mut c, Duration::from_secs(20));
    let text = output(c).ok()?;
    done.filter(|ok| *ok).map(|_| text)
}

fn burst(s: &StateDir) -> Res<Judged> {
    let mut c = start(TWO, &["burst"])?;
    let done = finished(&mut c, Duration::from_secs(15));
    let text = output(c)?;
    sleep(SETTLE); // the note is written once a second
    println!("INFO       {} connected. {}", text.trim(), s.note());
    Ok(if done == Some(true) { Judged::Pass } else { Judged::Fail("not all of them connected".into()) })
}

/// How long Windows' DNS events take to arrive, which decides how long a connection waits for its name.
fn dns_delays() -> Res<()> {
    let (tell, seen) = mpsc::channel();
    let me = std::process::id();
    let log = DnsLog::start(move |pid, answer, _| if pid == me { let _ = tell.send((answer.name, Instant::now())); })
        .map_err(|e| format!("Windows' DNS events: {e}"))?;
    sleep(Duration::from_millis(500));
    for flush in [false, true] {
        let mut all = vec![];
        for _ in 0..5 {
            while seen.try_recv().is_ok() {}
            if https(SITE).to_socket_addrs().is_err() { continue; }
            let asked = Instant::now();
            if flush { log.flush(); }
            let arrived = std::iter::from_fn(|| seen.recv_timeout(Duration::from_millis(1500)).ok()).find(|(name, _)| name == SITE);
            all.extend(arrived.map(|(_, at)| at.saturating_duration_since(asked).as_secs_f64() * 1000.0));
        }
        println!("INFO     DNS events {}: {}", if flush { "when hurried" } else { "on their own" }, delays(&all));
    }
    Ok(())
}

// What the copies do:

pub fn own_dns(name: &str) -> bool {
    addresses_by_own_query(name).into_iter().find(IpAddr::is_ipv4).is_some_and(|ip| TcpStream::connect((ip, 443)).is_ok())
}

/// Looks up names through Windows and waits for milliseconds, in the given order, and then connects to this address.
pub fn named(to: &str, steps: &[&str]) -> bool {
    for step in steps {
        match step.parse() {
            Ok(ms) => sleep(Duration::from_millis(ms)),
            Err(_) => if https(step).to_socket_addrs().is_err() { return false; },
        }
    }
    to.parse::<IpAddr>().is_ok_and(|ip| TcpStream::connect((ip, 443)).is_ok())
}

fn addresses_by_own_query(name: &str) -> Vec<IpAddr> { own_query(name).unwrap_or_default() }

fn own_query(name: &str) -> Option<Vec<IpAddr>> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:53").ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    socket.send(&question(7, name)).ok()?;
    let mut buf = [0; 1500];
    let n = socket.recv(&mut buf).ok()?;
    // The reader wants the packet around the answer: an IPv4 header and UDP from port 53.
    let mut packet = vec![0; 28];
    (packet[0], packet[9], packet[21]) = (0x45, 17, 53);
    packet.extend(&buf[..n]);
    Some(answer_in_packet(&packet)?.addresses)
}

/// Keeps one connection busy and prints the time of every answer, until there are no more.
pub fn stay(host: &str) -> bool {
    let Ok(mut c) = TcpStream::connect((host, 80)) else { return false };
    let _ = c.set_read_timeout(Some(Duration::from_secs(1)));
    let mut buf = [0; 4096];
    loop {
        if write!(c, "HEAD / HTTP/1.1\r\nHost: {host}\r\n\r\n").is_err() { return true; }
        match c.read(&mut buf) { Ok(n) if n > 0 => say(true), _ => return true }
        sleep(Duration::from_millis(250));
    }
}

/// Connects again and again, and prints when it worked and when not.
pub fn again_and_again(to: &str, seconds: u64) -> bool {
    let begun = Instant::now();
    while begun.elapsed() < Duration::from_secs(seconds) {
        let to = to.to_socket_addrs().ok().and_then(|mut all| all.find(SocketAddr::is_ipv4));
        say(to.is_some_and(|a| TcpStream::connect_timeout(&a, Duration::from_secs(1)).is_ok()));
        sleep(Duration::from_millis(250));
    }
    true
}

fn say(connected: bool) {
    println!("{}", Sample { at: unix_ms(), connected });
    let _ = std::io::stdout().flush();
}

/// Until it is ended.
pub fn listen(ports: &[&str]) -> bool {
    let all: Vec<_> = ports.iter().filter_map(|p| TcpListener::bind(("0.0.0.0", p.parse().ok()?)).ok()).collect();
    if all.len() < ports.len() { return false; }
    sleep(Duration::from_secs(120));
    true
}

pub fn many() -> bool {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else { return false };
    let Ok(to) = listener.local_addr() else { return false };
    std::thread::spawn(move || { let _keep: Vec<_> = listener.incoming().collect(); });
    let threads: Vec<_> = (0..200).map(|_| {
        sleep(Duration::from_millis(25));
        std::thread::spawn(move || TcpStream::connect_timeout(&to, Duration::from_secs(5)).is_ok())
    }).collect();
    let connected = threads.into_iter().filter_map(|t| t.join().ok()).filter(|ok| *ok).count();
    println!("{connected} of 200");
    connected == 200
}

// What counts as passed:

/// One try to connect, at a time in milliseconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Sample { at: u64, connected: bool }

impl fmt::Display for Sample {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "{} {}", self.at, if self.connected { "yes" } else { "no" }) }
}

fn read_samples(text: &str) -> Vec<Sample> {
    text.lines().filter_map(|l| {
        let (at, connected) = l.trim().split_once(' ')?;
        Some(Sample { at: at.parse().ok()?, connected: match connected { "yes" => true, "no" => false, _ => return None } })
    }).collect()
}

fn unix_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64 }
fn after(at: u64, from: u64) -> String { format!("{:.1} s after", (at - from) as f64 / 1000.0) }

/// From one second after the kill, app-one must stay blocked, and app-two must get through before filtering is back.
fn judge_outage(one: &[Sample], two: &[Sample], killed: u64, back: u64) -> Result<(), String> {
    let (from, outage) = (killed + 1000, |s: &&Sample| (killed + 1000..=back).contains(&s.at));
    if back < from { return Err("the outage was too short to test anything".into()); }
    if let Some(s) = one.iter().find(|s| s.at >= from && s.connected) { return Err(format!("app-one connected {} the kill", after(s.at, killed))); }
    if !one.iter().any(|s| outage(&s)) { return Err("app-one has not tried during the outage".into()); }
    if !two.iter().filter(outage).any(|s| s.connected) { return Err("app-two did not connect during the outage".into()); }
    Ok(())
}

/// `last` is the last answer on the connection, None if it goes on.
fn judge_cut(added: u64, last: Option<u64>, other_goes_on: bool) -> Result<(), String> {
    match last {
        _ if !other_goes_on => Err("the connection of app-two stopped as well".into()),
        None => Err("the connection never stopped".into()),
        Some(at) if at < added => Err("the connection ended before the rule came".into()),
        Some(at) if at - added > 3000 => Err(format!("the last answer came {} the rule", after(at, added))),
        Some(_) => Ok(()),
    }
}

/// Whether WSL reached app-one. The port `free` has a rule in Windows Firewall, `closed` has none.
#[derive(Debug, Clone, Copy)]
struct Incoming { free_off: bool, closed_off: bool, free_on: bool, closed_on: bool, free_denied: bool }

fn judge_incoming(i: &Incoming) -> Judged {
    if !i.free_off { return Judged::NotTested("WSL cannot reach this PC even without the driver".into()); }
    if i.closed_off { return Judged::NotTested("Windows Firewall lets WSL through without a rule".into()); }
    if i.closed_on { return Judged::Fail("the driver let a connection past Windows Firewall".into()); }
    if !i.free_on { return Judged::Fail("an allowed connection was lost".into()); }
    if i.free_denied { return Judged::Fail("our deny rule did not block".into()); }
    Judged::Pass
}

/// How many connections of this program to this server the history shows.
fn in_history(text: &str, program: &str, name: &str) -> u64 {
    text.lines().filter(|l| l.contains(&format!("{program} to {name}:")))
        .filter_map(|l| l.split(", ").find_map(|part| part.strip_suffix(" times").or(part.strip_suffix(" time"))?.parse::<u64>().ok())).sum()
}

fn shared(one: &[IpAddr], two: &[IpAddr]) -> Option<IpAddr> { one.iter().find(|ip| ip.is_ipv4() && two.contains(ip)).copied() }

/// The number of the new rule.
fn added(text: &str) -> Option<u64> { text.trim().strip_prefix("Added ")?.split_once(':')?.0.parse().ok() }

fn delays(ms: &[f64]) -> String {
    if ms.is_empty() { return "none arrived".into(); }
    format!("median {:.0} ms, longest {:.0} ms", median(ms.to_vec()), ms.iter().copied().fold(0.0, f64::max))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples(all: &[(u64, bool)]) -> Vec<Sample> { all.iter().map(|&(at, connected)| Sample { at, connected }).collect() }

    #[test]
    fn samples_survive_being_printed() {
        let all = samples(&[(5, true), (1_800_000_000_000, false)]);
        let text: String = all.iter().map(|s| format!("{s}\n")).collect();
        assert_eq!(read_samples(&text), all);
        assert_eq!(read_samples("what\n5 maybe\n"), []);
    }

    #[test]
    fn a_block_must_hold_from_one_second_after_the_kill() {
        // Killed at 1000, filtering again at 5000.
        let two = samples(&[(500, true), (1100, false), (2500, true), (5500, true)]);
        let judge = |one: &[(u64, bool)], two: &[Sample]| judge_outage(&samples(one), two, 1000, 5000);
        assert_eq!(judge(&[(500, false), (1900, true), (2100, false), (4900, false)], &two), Ok(()));
        assert!(judge(&[(2100, false), (4000, true)], &two).unwrap_err().contains("3.0 s after"));
        assert!(judge(&[(5100, true), (3000, false)], &two).is_err(), "filtering again must block as well");
        assert!(judge(&[(500, false), (1500, false), (5500, false)], &two).unwrap_err().contains("not tried"));
        assert!(judge_outage(&samples(&[(2100, false)]), &two, 1000, 1900).unwrap_err().contains("too short"));
        let never = samples(&[(500, true), (2500, false), (5500, true)]);
        assert!(judge(&[(2100, false)], &never).unwrap_err().contains("app-two"));
    }

    #[test]
    fn an_open_connection_must_stop_within_three_seconds() {
        assert_eq!(judge_cut(1000, Some(4000), true), Ok(()));
        assert!(judge_cut(1000, Some(4001), true).unwrap_err().contains("3.0 s"));
        assert!(judge_cut(1000, None, true).unwrap_err().contains("never stopped"));
        assert!(judge_cut(1000, Some(900), true).unwrap_err().contains("before"));
        assert!(judge_cut(1000, Some(2000), false).unwrap_err().contains("app-two"));
    }

    #[test]
    fn incoming_needs_the_control_to_mean_anything() {
        let good = Incoming { free_off: true, closed_off: false, free_on: true, closed_on: false, free_denied: false };
        assert_eq!(judge_incoming(&good), Judged::Pass);
        assert!(matches!(judge_incoming(&Incoming { free_off: false, ..good }), Judged::NotTested(_)));
        assert!(matches!(judge_incoming(&Incoming { closed_off: true, ..good }), Judged::NotTested(_)), "then Windows Firewall does not block here");
        let why = |i| match judge_incoming(&i) { Judged::Fail(t) => t, other => panic!("{other:?}") };
        assert!(why(Incoming { closed_on: true, ..good }).contains("past Windows Firewall"));
        assert!(why(Incoming { free_on: false, ..good }).contains("lost"));
        assert!(why(Incoming { free_denied: true, ..good }).contains("deny rule"));
    }

    #[test]
    fn history_and_rule_numbers_are_read() {
        let text = "2027-01-02 10:00:00  allowed  app-one.exe to example.com:443 TCP, 1 time, 2 KB sent, 5 KB received, no rule\n\
                    2027-01-02 10:00:00  allowed  app-two.exe to www.wikipedia.org:443 TCP, 1 time, 0 bytes sent, 0 bytes received, no rule";
        let more = text.replace("1 time,", "12 times,") + "\n" + text;
        assert_eq!((in_history(text, "app-one.exe", "example.com"), in_history(&more, "app-one.exe", "example.com")), (1, 13));
        assert_eq!(in_history(text, "app-two.exe", "example.com"), 0);
        assert_eq!(in_history(text, "app-one.exe", "www.wikipedia.org"), 0);
        assert_eq!(added("Added 12: deny app-one.exe (unsigned) to every server, forever.\r\n"), Some(12));
        assert_eq!(added("Nothing"), None);
    }

    #[test]
    fn a_shared_address_is_one_that_both_names_have() {
        let all = |t: &[&str]| t.iter().map(|ip| ip.parse().unwrap()).collect::<Vec<IpAddr>>();
        assert_eq!(shared(&all(&["1.1.1.1", "1.1.1.2"]), &all(&["1.1.1.3", "1.1.1.2"])), Some("1.1.1.2".parse().unwrap()));
        assert_eq!(shared(&all(&["1.1.1.1", "2001:db8::1"]), &all(&["2001:db8::1"])), None, "the test connects by IPv4");
    }

    #[test]
    fn delays_are_summed_up() {
        assert_eq!(delays(&[3.0, 1.0, 2.0]), "median 2 ms, longest 3 ms");
        assert_eq!(delays(&[]), "none arrived");
    }
}
