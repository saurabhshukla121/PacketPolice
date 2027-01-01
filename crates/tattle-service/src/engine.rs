// SPDX-License-Identifier: GPL-3.0-only
//! Decides what happens to each connection and remembers the open ones.
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime};
use tattle_core::dns::{answer_in_packet, Answer};
use tattle_core::message::{Command, Ended, Event, Flow, NewConn, Traffic, Verdict};
use tattle_core::names::Names;
use tattle_core::rule::{find, is_local, same_program_path, Action, App, Direction, Fact, Facts, Found, Need, Patience, Publisher, Rule};
use tattle_core::ruleset::{Mode, Ruleset};
use tattle_win::clock::{awake, ProcId};
use tattle_win::device::DriverLink;
use tattle_win::program::Process;

const TCP: u8 = 6;
const UDP: u8 = 17;
const DNS: u16 = 53;

/// The longest a program waits for an automatic answer.
const DEADLINE: Duration = Duration::from_secs(1);
const NAME_WAIT: Duration = Duration::from_millis(300);
/// How long an address counts as nameless after waiting for its name in vain.
const NAMELESS: Duration = Duration::from_secs(600);
/// A change is repeated after this time, because an earlier answer may have been on its way.
const CONFIRM: Duration = Duration::from_millis(200);
/// Two clocks are compared to tell whether a lookup came before a connection.
const CLOCKS: Duration = Duration::from_millis(1);
/// A process can start to host another service.
const SERVICES_VALID: Duration = Duration::from_secs(30);
/// Traffic counts of an ended connection can still arrive.
const KEEP_ENDED: Duration = Duration::from_secs(10);
/// The driver itself forgets a connection after this time without packets.
const IDLE: Duration = Duration::from_secs(600);
const MAX_OPEN: usize = 50_000;
const MAX_PROGRAMS: usize = 5_000;
/// Checks nobody waits for leave this many of the asker's threads free.
const BACKGROUND: usize = 2;

/// What the engine asks of Windows. Everything but `fill` must be quick.
pub trait World: Send + Sync {
    fn process(&self, pid: u32) -> Option<Process>;
    fn known_publisher(&self, p: &Process) -> Option<Publisher>;
    /// Finds out one missing fact. For [`Need::Name`], makes Windows hand over its DNS events.
    fn fill(&self, need: Need, f: &Facts) -> Facts;
    fn owner_of(&self, flow: &Flow) -> Option<u32>;
}

/// A running program and what became known about it so far.
#[derive(Debug)]
pub struct Running {
    pub process: Process,
    pub publisher: OnceLock<Publisher>,
    pub started_by: OnceLock<Option<App>>,
    /// With the time of asking. Only looked up if Windows started it as a service.
    services: Mutex<Option<(Duration, Vec<String>)>>,
    is_service: bool,
}

impl Running {
    pub fn new(process: Process, is_service: bool) -> Self {
        Self { process, publisher: OnceLock::new(), started_by: OnceLock::new(), services: Mutex::default(), is_service }
    }

    /// Whether everything that can be found out about it is known.
    pub fn complete(&self) -> bool {
        self.publisher.get().is_some() && self.started_by.get().is_some() && (!self.is_service || lock(&self.services).is_some())
    }

    /// The Windows services in this process, as far as known.
    pub fn services(&self) -> Vec<String> { lock(&self.services).as_ref().map(|(_, s)| s.clone()).unwrap_or_default() }
}

#[derive(Debug, Clone)]
pub struct Open {
    pub flow: Flow,
    pub direction: Direction,
    pub program: Option<Arc<Running>>,
    pub name: Option<String>,
    pub allowed: bool,
    pub rule: Option<u64>,
    /// No rule decided yet whether the user wants it.
    pub review: bool,
    /// It is older than Tattle, so nobody decided about its beginning.
    pub already_open: bool,
}

/// For the recorder.
#[derive(Debug, Clone)]
pub enum Note {
    Opened(Open),
    Changed(Open),
    Traffic(Vec<Traffic>),
    Ended(Flow),
}

/// What the asker has to find out.
#[derive(Clone)]
pub struct Job { pub need: Need, program: Option<Arc<Running>>, pub facts: Facts, urgent: bool }

impl Job {
    fn id(&self) -> (Need, Option<ProcId>) { (self.need, self.program.as_ref().map(|p| p.process.id)) }
    fn same_file(&self, other: &Job) -> bool { self.need == other.need && self.facts.path == other.facts.path }
}

pub struct Engine {
    world: Arc<dyn World>,
    tell: Box<dyn Fn(Note) + Send + Sync>,
    /// Identifies the current run of Windows.
    boot: u64,
    link: Mutex<Option<Arc<dyn DriverLink>>>,
    inner: Mutex<Inner>,
    new_job: Condvar,
    new_wait: Condvar,
}

#[derive(Default)]
struct Inner {
    mode: Mode,
    rules: Vec<Rule>,
    /// Numbers of the rules that are in force.
    active: Vec<u64>,
    names: Names,
    nameless: HashMap<IpAddr, Duration>,
    open: HashMap<Flow, Conn>,
    waiting: HashSet<Flow>,
    by_address: HashMap<IpAddr, HashSet<Flow>>,
    programs: HashMap<ProcId, Known>,
    jobs: Vec<Job>,
    running: Vec<Job>,
    confirm: VecDeque<(Duration, Flow)>,
    stopped: bool,
}

struct Known { program: Arc<Running>, flows: HashSet<Flow> }

struct Conn {
    about: Open,
    /// Events that wait for the answer, and since when.
    waiting: Option<(Duration, Vec<u64>)>,
    begun: Duration,
    /// It has waited for its name long enough.
    name_done: bool,
    /// When its own program asked for its name. None if that is a guess.
    name_from: Option<Duration>,
    /// Has a new name that the recorder does not know yet.
    renamed: bool,
    last: Duration,
    ended: Option<Duration>,
}

impl Conn {
    fn verdict(&self) -> Verdict {
        let f = &self.about.flow;
        match self.about.allowed {
            false => Verdict::Block,
            // One packet at a time, so that we can read the answers.
            true if f.protocol == UDP && f.remote.port() == DNS && self.about.direction == Direction::Out => Verdict::AcceptPacket,
            true => Verdict::Accept,
        }
    }

    /// Nobody looks up the names of these.
    fn nameless(&self) -> bool {
        let (o, ip) = (&self.about, self.about.flow.remote.ip().to_canonical());
        o.direction == Direction::In || o.already_open || o.flow.remote.port() == DNS || ip.is_loopback() || is_local(ip)
    }
}

/// What the driver reports besides programs that connect.
enum Kind {
    New(Direction),
    AlreadyOpen(Direction),
    /// Belongs to no connection, such as ICMP.
    Packet,
}

fn kind(c: &NewConn) -> Kind {
    let packet = if c.inbound { Direction::In } else { Direction::Out };
    match c.flow.protocol {
        TCP | UDP if c.at_connect => Kind::New(packet),
        TCP if c.inbound && only_syn(&c.payload) => Kind::New(Direction::In),
        // The side that connected nearly always has the higher port.
        TCP => Kind::AlreadyOpen(if c.flow.local.port() < c.flow.remote.port() { Direction::In } else { Direction::Out }),
        UDP if c.inbound => Kind::New(Direction::In),
        UDP => Kind::AlreadyOpen(Direction::Out),
        _ => Kind::Packet,
    }
}

/// True for the first packet of a TCP connection.
fn only_syn(packet: &[u8]) -> bool {
    let header = match packet.first().map(|b| b >> 4) { Some(4) => (packet[0] & 15) as usize * 4, _ => 40 };
    packet.get(header + 13).is_some_and(|flags| flags & 0x12 == 0x02)
}

fn is_named(path: &str, name: &str) -> bool { path.to_lowercase().ends_with(name) }

/// A crash elsewhere must not stop the filtering, so a poisoned lock is used all the same.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(|e| e.into_inner()) }

impl Engine {
    pub fn new(world: Arc<dyn World>, rules: Ruleset, boot: u64, tell: impl Fn(Note) + Send + Sync + 'static) -> Self {
        let engine = Self { world, tell: Box::new(tell), boot, link: Mutex::default(), inner: Mutex::default(),
            new_job: Condvar::new(), new_wait: Condvar::new() };
        engine.set_rules(rules);
        engine
    }

    /// From now on, late answers go to this driver.
    pub fn connect(&self, link: Arc<dyn DriverLink>) { *lock(&self.link) = Some(link); }

    /// The driver is going, and with it everything it asked.
    pub fn disconnect(&self) {
        *lock(&self.link) = None;
        let mut inner = lock(&self.inner);
        for flow in inner.open.keys().cloned().collect::<Vec<_>>() { self.forget(&mut inner, &flow); }
        inner.confirm.clear();
    }

    pub fn send(&self, commands: &[Command]) {
        let Some(link) = lock(&self.link).clone() else { return };
        for c in commands { let _ = link.send(c); } // the connection may be gone already
    }

    /// For the driver loop. None if the answer comes later.
    pub fn decide(&self, c: &NewConn) -> Option<Verdict> {
        let now = awake();
        if c.inbound && !c.at_connect && c.flow.protocol == UDP && c.flow.remote.port() == DNS {
            // Anyone can send us a packet that looks like an answer.
            let asked = |c: &&Conn| c.about.direction == Direction::Out && c.about.allowed && c.ended.is_none();
            let asker = lock(&self.inner).open.get(&c.flow).filter(asked).map(|c| c.about.program.clone());
            if let Some((asker, a)) = asker.and_then(|p| Some((p, answer_in_packet(&c.payload)?))) {
                // Windows asks for others, and its DNS events tell later for whom.
                let asker = asker.map(|p| p.process.path.clone()).filter(|p| !is_named(p, r"\svchost.exe"));
                self.learn_for(&a, asker.as_deref(), now);
            }
        }
        let (direction, already_open) = match kind(c) {
            Kind::New(d) => (d, false),
            Kind::AlreadyOpen(d) => (d, true),
            Kind::Packet => return Some(self.decide_packet(c)),
        };
        if let Some(answer) = self.decide_known(c, already_open, now) { return answer; }

        let pid = if c.pid != 0 { Some(c.pid as u32) } else { self.world.owner_of(&c.flow) };
        // Its program may just be opening the port, so this must not be the answer for all packets to come.
        if pid.is_none() && direction == Direction::In && !already_open { return Some(self.decide_packet(c)); }
        let program = pid.and_then(|pid| self.world.process(pid)).map(|p| self.running(p));
        let mut inner = lock(&self.inner);
        if inner.open.len() >= MAX_OPEN { self.make_room(&mut inner); }
        let about = Open { flow: c.flow.clone(), direction, program, name: None, allowed: true, rule: None, review: true, already_open };
        self.remember(&mut inner, Conn { about, waiting: Some((now, vec![c.id])), begun: now, name_done: false, name_from: None, renamed: false, last: now, ended: None });
        let mut commands = Vec::new();
        self.review(&mut inner, &c.flow, now, Patience::Wait, &mut commands);
        // The pump sends this one itself.
        match commands.pop() {
            Some(Command::Verdict(_, verdict)) => Some(verdict),
            _ => { self.new_wait.notify_all(); None }
        }
    }

    /// Answers further events of a connection we know. None if it is a new one.
    fn decide_known(&self, c: &NewConn, already_open: bool, now: Duration) -> Option<Option<Verdict>> {
        let mut inner = lock(&self.inner);
        let conn = inner.open.get_mut(&c.flow)?;
        let same_program = c.pid == 0 || conn.about.program.as_ref().is_some_and(|p| p.process.id.pid == c.pid as u32);
        // The other side may have sent first. Now the program itself wants to send.
        let turned = c.at_connect && !c.inbound && conn.about.direction == Direction::In;
        if already_open || (same_program && conn.ended.is_none() && !turned) {
            conn.last = now;
            if let Some((_, ids)) = &mut conn.waiting { ids.push(c.id); return Some(None); }
            return Some(Some(conn.verdict()));
        }
        // The port was given to another program or connection.
        let left: Vec<_> = conn.waiting.take().map(|(_, ids)| ids).unwrap_or_default();
        let ended = conn.ended.is_some();
        self.forget(&mut inner, &c.flow);
        drop(inner);
        if !ended { (self.tell)(Note::Ended(c.flow.clone())); }
        self.send(&left.into_iter().map(|id| Command::Verdict(id, Verdict::Block)).collect::<Vec<_>>());
        None
    }

    fn decide_packet(&self, c: &NewConn) -> Verdict {
        let direction = if c.inbound { Direction::In } else { Direction::Out };
        let facts = facts(&c.flow, direction, None, Fact::Known(None), None);
        let allowed = lock(&self.inner).judge(&facts, Patience::GiveUp, false, self.boot).is_ok_and(|(allowed, ..)| allowed);
        if allowed { Verdict::AcceptPacket } else { Verdict::BlockPacket }
    }

    /// The entry for this process, made on its first connection.
    fn running(&self, p: Process) -> Arc<Running> {
        if let Some(k) = lock(&self.inner).programs.get(&p.id) { return k.program.clone(); }
        let is_service = is_named(&p.path, r"\svchost.exe")
            || p.parent.and_then(|by| self.world.process(by.pid)).is_some_and(|by| is_named(&by.path, r"\services.exe"));
        let program = Running::new(p, is_service);
        if let Some(known) = self.world.known_publisher(&program.process) { let _ = program.publisher.set(known); }
        if program.process.parent.is_none() { let _ = program.started_by.set(None); }
        let program = Arc::new(program);
        let mut inner = lock(&self.inner);
        inner.programs.insert(program.process.id, Known { program: program.clone(), flows: HashSet::new() });
        // Useful for history and for later rules, but nobody waits for it.
        for need in [Need::Publisher, Need::Parent, Need::Services] { self.look_up(&mut inner, need, &program, false); }
        program
    }

    /// Replaces the rules. Returns what has to change for open connections.
    pub fn set_rules(&self, r: Ruleset) -> Vec<Command> {
        let mut inner = lock(&self.inner);
        inner.rules = r.sorted();
        inner.mode = r.mode;
        inner.active = self.active(&inner.rules);
        self.review_all(&mut inner)
    }

    fn active(&self, rules: &[Rule]) -> Vec<u64> {
        let now = SystemTime::now();
        rules.iter().filter(|r| r.enabled && !r.expired(now, self.boot)).map(|r| r.id).collect()
    }

    fn review_all(&self, inner: &mut Inner) -> Vec<Command> {
        let (now, mut commands) = (awake(), Vec::new());
        for flow in inner.open.keys().cloned().collect::<Vec<_>>() { self.review(inner, &flow, now, Patience::Wait, &mut commands); }
        commands
    }

    /// A program with this number, if known, was told these addresses at this time.
    pub fn learn(&self, a: &Answer, pid: Option<u32>, at: Duration) {
        let program = pid.and_then(|pid| self.world.process(pid));
        self.learn_for(a, program.map(|p| p.path).as_deref(), at);
    }

    fn learn_for(&self, a: &Answer, program: Option<&str>, at: Duration) {
        let (now, mut commands, mut inner) = (awake(), Vec::new(), lock(&self.inner));
        inner.names.learn(a, program, at);
        let program = program.map(same_program_path);
        for ip in &a.addresses {
            let ip = ip.to_canonical();
            inner.nameless.remove(&ip);
            for flow in inner.by_address.get(&ip).cloned().unwrap_or_default() {
                let conn = inner.open.get_mut(&flow).expect("forgotten in both places");
                if conn.waiting.is_none() {
                    // Only the last lookup of the same program before the connection says more than we knew.
                    if at > conn.begun + CLOCKS || conn.name_from.is_some_and(|from| from >= at) || conn.nameless() { continue; }
                    let own = conn.about.program.as_ref().map(|p| same_program_path(&p.process.path));
                    if own.is_none() || own != program { continue; }
                    conn.name_from = Some(at);
                    if conn.about.name.as_ref() == Some(&a.name) { continue; }
                    (conn.about.name, conn.renamed) = (Some(a.name.clone()), true);
                }
                self.review(&mut inner, &flow, now, Patience::Wait, &mut commands);
            }
        }
        drop(inner);
        self.send(&commands);
    }

    pub fn on_event(&self, e: &Event) {
        let now = awake();
        match e {
            Event::Ended(Ended { flow, .. }) => {
                let mut inner = lock(&self.inner);
                let Some(conn) = inner.open.get_mut(flow).filter(|c| c.ended.is_none()) else { return };
                conn.ended = Some(now);
                (self.tell)(Note::Ended(flow.clone()));
            }
            Event::Traffic(all) => {
                let mut inner = lock(&self.inner);
                for t in all { if let Some(c) = inner.open.get_mut(&t.flow) { c.last = now; } }
                drop(inner);
                (self.tell)(Note::Traffic(all.clone()));
            }
            Event::New(_) | Event::Log(..) => {}
        }
    }

    /// How long the oldest unanswered connection has been waiting.
    pub fn longest_wait(&self, now: Duration) -> Duration {
        let inner = lock(&self.inner);
        inner.waits().map(|(_, since)| now.saturating_sub(since)).max().unwrap_or_default()
    }

    /// Once a second: temporary rules end, and old entries go.
    pub fn tick(&self) {
        let mut inner = lock(&self.inner);
        let active = self.active(&inner.rules);
        let commands = if active != inner.active { inner.active = active; self.review_all(&mut inner) } else { vec![] };
        drop(inner);
        self.send(&commands);
        self.forget_old(awake());
    }

    fn forget_old(&self, now: Duration) {
        let mut inner = lock(&self.inner);
        let old = |c: &Conn| match c.ended {
            _ if c.waiting.is_some() => false,
            Some(at) => now.saturating_sub(at) > KEEP_ENDED,
            // Nobody may report the end of these. But the driver keeps blocking without a word, so blocked ones stay.
            None => c.about.flow.protocol == UDP && c.about.allowed && now.saturating_sub(c.last) > IDLE,
        };
        let gone: Vec<_> = inner.open.values().filter(|c| old(c)).map(|c| (c.about.flow.clone(), c.ended.is_some())).collect();
        for (flow, ended) in gone {
            self.forget(&mut inner, &flow);
            if !ended { (self.tell)(Note::Ended(flow)); }
        }
        inner.nameless.retain(|_, until| *until > now);
        if inner.programs.len() > MAX_PROGRAMS { inner.programs.retain(|_, k| !k.flows.is_empty()); }
    }

    /// Drops a tenth at once, ended and then longest idle connections first.
    fn make_room(&self, inner: &mut Inner) {
        let mut all: Vec<_> = inner.open.values().filter(|c| c.waiting.is_none())
            .map(|c| (c.ended.is_none(), c.last, c.about.flow.clone())).collect();
        let few = (MAX_OPEN / 10).min(all.len());
        if few < all.len() { all.select_nth_unstable_by_key(few, |(open, last, _)| (*open, *last)); }
        for (open, _, flow) in all.into_iter().take(few) {
            self.forget(inner, &flow);
            if open { (self.tell)(Note::Ended(flow)); }
        }
    }

    fn remember(&self, inner: &mut Inner, conn: Conn) {
        let flow = conn.about.flow.clone();
        if let Some(p) = &conn.about.program {
            let known = || Known { program: p.clone(), flows: HashSet::new() };
            inner.programs.entry(p.process.id).or_insert_with(known).flows.insert(flow.clone());
        }
        inner.by_address.entry(flow.remote.ip().to_canonical()).or_default().insert(flow.clone());
        inner.waiting.insert(flow.clone());
        inner.open.insert(flow, conn);
    }

    fn forget(&self, inner: &mut Inner, flow: &Flow) {
        let Some(conn) = inner.open.remove(flow) else { return };
        inner.waiting.remove(flow);
        let ip = flow.remote.ip().to_canonical();
        if let Some(flows) = inner.by_address.get_mut(&ip) {
            flows.remove(flow);
            if flows.is_empty() { inner.by_address.remove(&ip); }
        }
        if let Some(k) = conn.about.program.and_then(|p| inner.programs.get_mut(&p.process.id)) { k.flows.remove(flow); }
    }

    /// Decides again with what is known now, and answers or changes the connection if that made a difference.
    fn review(&self, inner: &mut Inner, flow: &Flow, now: Duration, patience: Patience, commands: &mut Vec<Command>) {
        let Some(conn) = inner.open.get(flow).filter(|c| c.ended.is_none() || c.waiting.is_some()) else { return };
        let (about, waits) = (&conn.about, conn.waiting.is_some());
        let (name, name_from) = inner.name(conn, now);
        let found = match &name { Fact::Known(n) => Some((n.clone(), name_from)), Fact::Missing => None };
        let facts = facts(flow, about.direction, about.program.as_deref(), name, waits.then_some(now));
        let judged = inner.judge(&facts, patience, about.already_open, self.boot);
        let (program, already_open) = (about.program.clone(), about.already_open);

        let missing = judged.as_ref().err().copied();
        if let Some(need) = missing {
            match &program {
                Some(p) if need != Need::Name => self.look_up(inner, need, p, true),
                _ => self.hurry_names(inner, facts),
            }
        }
        let conn = inner.open.get_mut(flow).expect("still there");
        if let Some((name, from)) = found { (conn.about.name, conn.name_from) = (name, from); }
        let named = std::mem::take(&mut conn.renamed);
        let (allowed, rule, review) = match judged {
            Ok(answer) => answer,
            // It was there before us, so it may go on until we know better.
            Err(_) if waits && already_open => (true, None, true),
            Err(_) => {
                if named && !waits { (self.tell)(Note::Changed(conn.about.clone())); }
                return;
            }
        };
        let before = (conn.about.allowed, conn.about.rule);
        (conn.about.allowed, conn.about.rule, conn.about.review) = (allowed, rule, review);
        if let Some((_, ids)) = conn.waiting.take() {
            commands.extend(ids.into_iter().map(|id| Command::Verdict(id, conn.verdict())));
            (self.tell)(Note::Opened(conn.about.clone()));
            inner.waiting.remove(flow);
            return;
        }
        if before.0 != allowed {
            commands.push(Command::Update(flow.clone(), conn.verdict()));
            inner.confirm.push_back((now + CONFIRM, flow.clone()));
            self.new_wait.notify_all();
        }
        if named || before != (allowed, rule) { (self.tell)(Note::Changed(conn.about.clone())); }
    }

    fn look_up(&self, inner: &mut Inner, need: Need, program: &Arc<Running>, urgent: bool) {
        let known = match need {
            Need::Publisher => program.publisher.get().is_some(),
            Need::Parent => program.started_by.get().is_some(),
            Need::Services => !program.is_service,
            Need::Name => true,
        };
        if known { return; }
        let id = (need, Some(program.process.id));
        if let Some(job) = inner.jobs.iter_mut().find(|j| j.id() == id) {
            if urgent && !job.urgent {
                job.urgent = true;
                self.new_job.notify_one(); // more threads may do it now
            }
            return;
        }
        if inner.running.iter().any(|j| j.id() == id) { return; }
        let nowhere: SocketAddr = ([0, 0, 0, 0], 0).into();
        let flow = Flow { protocol: 0, local: nowhere, remote: nowhere };
        let facts = facts(&flow, Direction::Out, Some(program), Fact::Known(None), None);
        inner.jobs.push(Job { need, program: Some(program.clone()), facts, urgent });
        self.new_job.notify_one();
    }

    fn hurry_names(&self, inner: &mut Inner, facts: Facts) {
        if inner.jobs.iter().any(|j| j.need == Need::Name) { return; }
        inner.jobs.push(Job { need: Need::Name, program: None, facts, urgent: true });
        self.new_job.notify_one();
    }

    // For the asker:

    /// Waits for work. None when there will be no more.
    pub fn next_job(&self) -> Option<Job> {
        let mut inner = lock(&self.inner);
        loop {
            if inner.stopped { return None; }
            let background = inner.running.iter().filter(|j| !j.urgent).count();
            // Of two checks of the same file, the second finds the result of the first.
            let can = |j: &Job| (j.urgent || background < BACKGROUND)
                && !inner.running.iter().any(|r| r.need == Need::Publisher && r.same_file(j));
            let next = inner.jobs.iter().position(|j| j.urgent && can(j)).or_else(|| inner.jobs.iter().position(can));
            if let Some(i) = next {
                let job = inner.jobs.remove(i);
                inner.running.push(job.clone());
                return Some(job);
            }
            inner = self.new_job.wait(inner).unwrap_or_else(|e| e.into_inner());
        }
    }

    pub fn look(&self, job: &Job) -> Facts { self.world.fill(job.need, &job.facts) }

    /// `found` is None if looking it up failed. Then the deadline decides.
    pub fn finish(&self, job: &Job, found: Option<Facts>) {
        let (now, mut commands, mut inner) = (awake(), Vec::new(), lock(&self.inner));
        inner.running.retain(|j| j.id() != job.id());
        if let (Some(f), Some(p)) = (found, &job.program) {
            match (job.need, f) {
                (Need::Publisher, Facts { publisher: Fact::Known(x), .. }) => { let _ = p.publisher.set(x); }
                (Need::Parent, Facts { parent: Fact::Known(x), .. }) => { let _ = p.started_by.set(x); }
                (Need::Services, Facts { services: Fact::Known(x), .. }) => *lock(&p.services) = Some((now, x)),
                _ => {}
            }
            let flows = inner.programs.get(&p.process.id).map(|k| k.flows.clone()).unwrap_or_default();
            for flow in flows { self.review(&mut inner, &flow, now, Patience::Wait, &mut commands); }
        }
        drop(inner);
        self.new_job.notify_all(); // others may have waited for this file
        self.send(&commands);
    }

    /// Waits until a deadline may have passed. False when there will be no more.
    pub fn watch_deadlines(&self) -> bool {
        let mut inner = lock(&self.inner);
        if inner.waiting.is_empty() && inner.confirm.is_empty() && !inner.stopped {
            inner = self.new_wait.wait(inner).unwrap_or_else(|e| e.into_inner());
        } else {
            drop(inner);
            std::thread::sleep(Duration::from_millis(10));
            inner = lock(&self.inner);
        }
        if inner.stopped { return false; }
        let (now, mut commands) = (awake(), Vec::new());
        for (flow, since) in inner.waits().map(|(f, s)| (f.clone(), now.saturating_sub(s))).collect::<Vec<_>>() {
            if since >= DEADLINE {
                self.review(&mut inner, &flow, now, Patience::GiveUp, &mut commands);
                continue;
            }
            let conn = inner.open.get_mut(&flow).expect("it waits");
            if since < NAME_WAIT || std::mem::replace(&mut conn.name_done, true) { continue; }
            let ip = flow.remote.ip().to_canonical();
            if inner.names.find(ip, None, now).is_none() { inner.nameless.insert(ip, now + NAMELESS); }
            self.review(&mut inner, &flow, now, Patience::Wait, &mut commands);
        }
        while inner.confirm.front().is_some_and(|(due, _)| *due <= now) {
            let (_, flow) = inner.confirm.pop_front().expect("just seen");
            if let Some(c) = inner.open.get(&flow).filter(|c| c.waiting.is_none()) { commands.push(Command::Update(flow, c.verdict())); }
        }
        drop(inner);
        self.send(&commands);
        true
    }

    pub fn stop(&self) {
        lock(&self.inner).stopped = true;
        self.new_job.notify_all();
        self.new_wait.notify_all();
    }
}

impl Inner {
    /// Allowed or not, by which rule, and whether the user should look at it, or what has to be found out first.
    fn judge(&self, f: &Facts, patience: Patience, already_open: bool, boot: u64) -> Result<(bool, Option<u64>, bool), Need> {
        match find(&self.rules, f, SystemTime::now(), boot, patience) {
            Found::Rule(id, action) => Ok((action != Action::Deny, Some(id), action == Action::Ask)), // asking comes with the alerts
            Found::NoRule => Ok((already_open || self.mode == Mode::SilentAllow, None, true)),
            Found::Need(need) => Err(need),
        }
    }

    /// The name, and when its own program asked for it. Once answered, only [`Engine::learn_for`] changes it.
    fn name(&self, c: &Conn, now: Duration) -> (Fact<Option<String>>, Option<Duration>) {
        if c.waiting.is_none() { return (Fact::Known(c.about.name.clone()), c.name_from); }
        let ip = c.about.flow.remote.ip().to_canonical();
        let wait = !c.name_done && !c.nameless();
        match self.names.find(ip, c.about.program.as_ref().map(|p| p.process.path.as_str()), c.begun + CLOCKS) {
            Some(n) if !n.doubted || !wait => (Fact::Known(Some(n.name.into())), n.own),
            None if !wait || self.is_nameless(ip, now) => (Fact::Known(None), None),
            _ => (Fact::Missing, None),
        }
    }

    fn is_nameless(&self, ip: IpAddr, now: Duration) -> bool { self.nameless.get(&ip).is_some_and(|until| *until > now) }

    fn waits(&self) -> impl Iterator<Item = (&Flow, Duration)> {
        self.waiting.iter().filter_map(|f| Some((f, self.open.get(f)?.waiting.as_ref()?.0)))
    }
}

/// `waits_at` is the time if the connection can still wait for facts.
fn facts(flow: &Flow, direction: Direction, program: Option<&Running>, name: Fact<Option<String>>, waits_at: Option<Duration>) -> Facts {
    let mut f = Facts { path: None, publisher: Fact::Known(Publisher::Unsigned), parent: Fact::Known(None), services: Fact::Known(vec![]),
        package: None, pid: 0, started: 0, name, flow: flow.clone(), direction };
    let Some(p) = program else { return f };
    f.path = Some(p.process.path.clone());
    f.package = p.process.package.clone();
    (f.pid, f.started) = (p.process.id.pid, p.process.id.started);
    f.publisher = p.publisher.get().cloned().map_or(Fact::Missing, Fact::Known);
    f.parent = p.started_by.get().cloned().map_or(Fact::Missing, Fact::Known);
    if p.is_service {
        f.services = match &*lock(&p.services) {
            Some((at, all)) if waits_at.is_none_or(|now| now.saturating_sub(*at) < SERVICES_VALID) => Fact::Known(all.clone()),
            _ => Fact::Missing,
        };
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asker::Asker;
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::thread::sleep;
    use std::time::Instant;
    use tattle_core::rule::{Action, App, Program, Protocol, Server};

    const MS: Duration = Duration::from_millis(1);
    const WEB: &str = "93.184.216.34:443";

    /// Programs are `C:\<pid>.exe`, signed by "Example Ltd". Every check takes `slow`.
    #[derive(Default)]
    struct Fake {
        slow: Duration,
        known: bool,
        broken: bool,
        owner: Option<u32>,
        checks: Mutex<Vec<(Need, u32)>>,
        at_once: AtomicUsize,
        most_at_once: AtomicUsize,
    }
    impl World for Fake {
        fn process(&self, pid: u32) -> Option<Process> {
            (pid != 0).then(|| Process { id: ProcId { pid, started: 1 }, path: format!(r"C:\{}.exe", pid % 100), package: None, parent: None })
        }
        fn known_publisher(&self, _: &Process) -> Option<Publisher> { self.known.then(signed) }
        fn fill(&self, need: Need, f: &Facts) -> Facts {
            self.checks.lock().unwrap().push((need, f.pid));
            if need != Need::Publisher { return Facts { parent: Fact::Known(None), ..f.clone() }; }
            self.most_at_once.fetch_max(self.at_once.fetch_add(1, SeqCst) + 1, SeqCst);
            sleep(self.slow);
            self.at_once.fetch_sub(1, SeqCst);
            assert!(!self.broken, "this lookup fails on purpose");
            Facts { publisher: Fact::Known(signed()), ..f.clone() }
        }
        fn owner_of(&self, _: &Flow) -> Option<u32> { self.owner }
    }
    fn signed() -> Publisher { Publisher::Signed("Example Ltd".into()) }

    struct Link { begun: Instant, sent: Mutex<Vec<(Duration, Command)>> }
    impl DriverLink for Link {
        fn read(&self, _: &mut [u8]) -> io::Result<usize> { unreachable!() }
        fn send(&self, c: &Command) -> io::Result<()> {
            self.sent.lock().unwrap().push((self.begun.elapsed(), c.clone()));
            Ok(())
        }
    }

    struct Run { engine: Arc<Engine>, link: Arc<Link>, notes: Arc<Mutex<Vec<Note>>>, world: Arc<Fake>, _asker: Asker }
    impl Run {
        fn new(world: Fake, mode: Mode, rules: Vec<Rule>) -> Self {
            let (world, notes) = (Arc::new(world), Arc::new(Mutex::new(vec![])));
            let n = notes.clone();
            let engine = Arc::new(Engine::new(world.clone(), set(mode, rules), 0, move |x| n.lock().unwrap().push(x)));
            let link = Arc::new(Link { begun: Instant::now(), sent: Mutex::default() });
            engine.connect(link.clone());
            Self { _asker: Asker::start(engine.clone()), engine, link, notes, world }
        }
        fn ask(&self, id: u64, pid: u32, remote: &str) -> Option<Verdict> { self.engine.decide(&connect(id, pid, remote)) }
        fn sent(&self) -> Vec<Command> { self.link.sent.lock().unwrap().iter().map(|(_, c)| c.clone()).collect() }
        fn answers(&self) -> Vec<(u64, Verdict)> {
            self.sent().into_iter().filter_map(|c| if let Command::Verdict(id, v) = c { Some((id, v)) } else { None }).collect()
        }
        /// When the first command like this was sent.
        #[track_caller]
        fn wait_for(&self, want: &Command, most: Duration) -> Duration {
            let begun = Instant::now();
            loop {
                if let Some((at, _)) = self.link.sent.lock().unwrap().iter().find(|(_, c)| c == want) { return *at; }
                assert!(begun.elapsed() < most, "{want:?} never came, but {:?}", self.sent());
                sleep(5 * MS);
            }
        }
        fn opened(&self) -> Vec<Open> {
            self.notes.lock().unwrap().iter().filter_map(|n| if let Note::Opened(o) = n { Some(o.clone()) } else { None }).collect()
        }
    }

    fn set(mode: Mode, mut rules: Vec<Rule>) -> Ruleset {
        for (i, r) in rules.iter_mut().enumerate() { r.id = i as u64 + 1; }
        Ruleset { mode, rules, built_in_off: vec![] }
    }
    fn rule(action: Action) -> Rule { Rule::new(0, action) }
    fn program(pid: u32, action: Action) -> Rule {
        Rule { program: Program::App(App { path: format!(r"c:\{pid}.exe"), publisher: signed() }), ..rule(action) }
    }
    fn domain(name: &str, action: Action) -> Rule { Rule { server: Server::Domain(name.into()), ..rule(action) } }
    fn flow(protocol: u8, local_port: u16, remote: &str) -> Flow {
        let remote: SocketAddr = remote.parse().unwrap();
        let local = if remote.is_ipv4() { "10.0.0.2" } else { "2001:db8::2" };
        Flow { protocol, local: (local.parse::<IpAddr>().unwrap(), local_port).into(), remote }
    }
    fn local_port(id: u64) -> u16 { 50000 + id as u16 }
    fn connect(id: u64, pid: u32, remote: &str) -> NewConn {
        NewConn { id, pid: pid as u64, inbound: false, at_connect: true, payload: vec![], flow: flow(6, local_port(id), remote) }
    }
    fn packet(id: u64, flow: Flow, inbound: bool, payload: Vec<u8>) -> NewConn {
        NewConn { id, pid: 0, inbound, at_connect: false, payload, flow }
    }
    /// An IPv4 packet with nothing but the TCP flags filled in.
    fn tcp(flags: u8) -> Vec<u8> {
        let mut p = vec![0; 40];
        p[0] = 0x45;
        p[9] = 6;
        p[33] = flags;
        p
    }
    /// www.example.com is at the address of [`WEB`].
    fn dns_reply() -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 1, 1, 1, 1, 10, 0, 0, 2, 0, 53, 0, 0, 0, 0, 0, 0];
        p.extend([0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 3]);
        p.extend(b"www\x07example\x03com\0\0\x01\0\x01\xC0\x0C\0\x01\0\x01\0\0\0\x3C\0\x04");
        p.extend([93, 184, 216, 34]);
        p
    }
    fn answer(name: &str, ip: &str) -> Answer { Answer { name: name.into(), addresses: vec![ip.parse().unwrap()] } }
    fn quick() -> Fake { Fake { known: true, ..Default::default() } }

    #[test]
    fn what_no_rule_decided_is_marked_for_review() {
        for (rules, review) in [(vec![], true), (vec![rule(Action::Ask)], true), (vec![rule(Action::Allow)], false)] {
            let r = Run::new(quick(), Mode::SilentAllow, rules);
            assert_eq!(r.ask(1, 7, WEB), Some(Verdict::Accept));
            assert_eq!(r.opened()[0].review, review);
        }
    }

    #[test]
    fn no_rule_allows_or_denies_by_mode() {
        for (mode, want) in [(Mode::SilentAllow, Verdict::Accept), (Mode::SilentDeny, Verdict::Block)] {
            let r = Run::new(quick(), mode, vec![]);
            assert_eq!(r.ask(1, 7, WEB), Some(want));
            let o = &r.opened()[0];
            assert_eq!((o.allowed, o.rule, o.already_open, o.direction), (want == Verdict::Accept, None, false, Direction::Out));
            assert_eq!(o.program.as_ref().unwrap().process.path, r"C:\7.exe");
        }
    }

    #[test]
    fn known_program_is_answered_without_the_asker() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![program(7, Action::Deny)]);
        assert_eq!(r.ask(1, 7, WEB), Some(Verdict::Block));
        assert_eq!(r.ask(2, 8, WEB), Some(Verdict::Accept));
        assert_eq!(r.opened()[0].rule, Some(1));
    }

    #[test]
    fn rule_for_another_program_never_waits_for_a_signature() {
        let r = Run::new(Fake { slow: 1000 * MS, ..Default::default() }, Mode::SilentAllow, vec![program(7, Action::Deny)]);
        assert_eq!(r.ask(1, 8, WEB), Some(Verdict::Accept));
    }

    #[test]
    fn large_program_waits_one_second_at_most() {
        let slow = || Fake { slow: 3000 * MS, ..Default::default() };
        let allow = Run::new(slow(), Mode::SilentDeny, vec![program(7, Action::Allow)]);
        let deny = Run::new(slow(), Mode::SilentAllow, vec![program(7, Action::Deny)]);
        assert_eq!((allow.ask(1, 7, WEB), deny.ask(1, 7, WEB)), (None, None));
        let mut longest = Duration::ZERO;
        while allow.link.begun.elapsed() < 3300 * MS {
            longest = longest.max(allow.engine.longest_wait(awake())).max(deny.engine.longest_wait(awake()));
            sleep(10 * MS);
        }
        assert!(longest >= 900 * MS && longest < 1500 * MS, "{longest:?}");
        for r in [&allow, &deny] {
            let at = r.wait_for(&Command::Verdict(1, Verdict::Block), MS);
            assert!(at >= 950 * MS && at < 1300 * MS, "{at:?}");
        }
        let at = allow.wait_for(&Command::Update(connect(1, 7, WEB).flow, Verdict::Accept), MS);
        assert!(at >= 2900 * MS, "{at:?}");
        assert_eq!(deny.sent(), [Command::Verdict(1, Verdict::Block)], "the check confirmed the block");
        assert!(matches!(allow.notes.lock().unwrap().last(), Some(Note::Changed(o)) if o.allowed && o.rule == Some(1)));
    }

    #[test]
    fn two_connections_share_one_signature_check() {
        let r = Run::new(Fake { slow: 200 * MS, ..Default::default() }, Mode::SilentAllow, vec![program(7, Action::Deny)]);
        assert_eq!((r.ask(1, 7, WEB), r.ask(2, 7, WEB)), (None, None));
        assert_eq!(r.ask(3, 107, WEB), None, "another process of the same program");
        for id in 1..=3 { r.wait_for(&Command::Verdict(id, Verdict::Block), 900 * MS); }
        let checks: Vec<_> = r.world.checks.lock().unwrap().iter().filter(|(n, _)| *n == Need::Publisher).map(|(_, pid)| *pid).collect();
        assert_eq!(checks, [7, 107]);
        assert_eq!(r.world.most_at_once.load(SeqCst), 1, "the second finds the result of the first");
    }

    #[test]
    fn dns_answer_is_learned_before_it_is_passed_on() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![domain("example.com", Action::Deny)]);
        let mut query = connect(1, 7, "1.1.1.1:53");
        query.flow.protocol = 17;
        assert_eq!(r.engine.decide(&query), Some(Verdict::AcceptPacket), "so that the answer comes past us");
        assert_eq!(r.engine.decide(&packet(2, query.flow.clone(), true, dns_reply())), Some(Verdict::AcceptPacket));
        assert_eq!(r.ask(3, 8, WEB), Some(Verdict::Block));
        assert_eq!(r.opened().last().unwrap().name.as_deref(), Some("www.example.com"));
        assert_eq!(r.opened().len(), 2, "the answer is part of the question's connection");
    }

    #[test]
    fn name_wait_ends_and_is_not_repeated() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![domain("example.com", Action::Deny)]);
        assert_eq!(r.ask(1, 7, WEB), None);
        let at = r.wait_for(&Command::Verdict(1, Verdict::Accept), 900 * MS);
        assert!(at >= 250 * MS && at < 600 * MS, "{at:?}");
        assert!(r.world.checks.lock().unwrap().iter().any(|(n, _)| *n == Need::Name), "Windows was asked to hurry");
        assert_eq!(r.ask(2, 7, WEB), Some(Verdict::Accept));
        for remote in ["192.168.1.1:80", "127.0.0.1:80", "1.1.1.1:53"] {
            assert_eq!(r.ask(3, 7, remote), Some(Verdict::Accept), "nobody looks up {remote}");
        }
        r.engine.learn(&answer("example.com", "93.184.216.34"), None, awake());
        assert_eq!(r.ask(4, 7, WEB), Some(Verdict::Block), "now it has a name");
    }

    #[test]
    fn name_wait_is_just_as_short_after_ten_minutes() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![domain("example.com", Action::Deny)]);
        r.engine.inner.lock().unwrap().nameless.insert("93.184.216.34".parse().unwrap(), Duration::ZERO);
        assert_eq!(r.ask(1, 7, WEB), None);
        r.wait_for(&Command::Verdict(1, Verdict::Accept), 600 * MS);
    }

    #[test]
    fn name_that_comes_in_time_or_late_is_applied() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![domain("example.com", Action::Deny)]);
        let asked = awake();
        assert_eq!(r.ask(1, 7, WEB), None);
        r.engine.learn(&answer("example.com", "93.184.216.34"), Some(7), asked);
        assert_eq!(r.sent(), [Command::Verdict(1, Verdict::Block)]);
        let asked = awake();
        assert_eq!(r.ask(2, 7, "93.184.216.35:443"), None);
        r.wait_for(&Command::Verdict(2, Verdict::Accept), 900 * MS);
        r.engine.learn(&answer("example.com", "93.184.216.35"), Some(7), asked);
        r.wait_for(&Command::Update(connect(2, 7, "93.184.216.35:443").flow, Verdict::Block), 5 * MS);
    }

    #[test]
    fn dns_answers_nobody_asked_for_are_not_believed() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![domain("example.com", Action::Deny), Rule { server: Server::Range("9.9.9.9".parse().unwrap(), 32), ..rule(Action::Deny) }]);
        assert_eq!(r.engine.decide(&NewConn { flow: flow(17, 5001, "9.9.9.9:53"), ..connect(1, 7, WEB) }), Some(Verdict::Block));
        for (port, from) in [(5000, "1.1.1.1:53"), (5001, "9.9.9.9:53")] { r.engine.decide(&packet(2, flow(17, port, from), true, dns_reply())); }
        assert_eq!(r.ask(3, 7, WEB), None, "the name is still unknown");
    }

    /// Two names share the address, and Windows tells late who asked for the second.
    #[test]
    fn the_name_asked_for_last_decides_on_a_shared_address() {
        let host = |name: &str, action| Rule { server: Server::Host(name.into()), ..rule(action) };
        let r = Run::new(quick(), Mode::SilentAllow, vec![host("ads.com", Action::Deny)]);
        let ip = "93.184.216.34";
        r.engine.learn(&answer("good.com", ip), Some(7), awake());
        assert_eq!(r.ask(1, 7, WEB), Some(Verdict::Accept));
        sleep(10 * MS);
        r.engine.learn(&answer("ads.com", ip), None, awake());
        let asked = awake();
        assert_eq!(r.ask(2, 7, WEB), None, "it may have been this program");
        r.engine.learn(&answer("ads.com", ip), Some(7), asked);
        assert_eq!(r.sent(), [Command::Verdict(2, Verdict::Block)], "and the first connection goes on");
    }

    #[test]
    fn doubt_about_a_name_ends_after_the_name_wait() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![domain("ads.com", Action::Deny)]);
        r.engine.learn(&answer("good.com", "93.184.216.34"), Some(7), awake());
        r.engine.learn(&answer("ads.com", "93.184.216.34"), None, awake());
        assert_eq!(r.ask(1, 7, WEB), None);
        let at = r.wait_for(&Command::Verdict(1, Verdict::Accept), 900 * MS);
        assert!(at >= 250 * MS && at < 600 * MS, "{at:?}");
        assert_eq!(r.opened()[0].name.as_deref(), Some("good.com"));
        assert_eq!(r.ask(2, 7, WEB), None, "the address did not become nameless");
    }

    /// Windows had the answer already, so nothing hinted at the lookup.
    #[test]
    fn a_wrong_name_is_corrected_when_windows_tells_who_asked() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![domain("ads.com", Action::Deny)]);
        r.engine.learn(&answer("good.com", "93.184.216.34"), Some(7), awake());
        let asked = awake();
        assert_eq!(r.ask(1, 7, WEB), Some(Verdict::Accept));
        r.engine.learn(&answer("ads.com", "93.184.216.34"), Some(7), asked);
        r.wait_for(&Command::Update(connect(1, 7, WEB).flow, Verdict::Block), 5 * MS);
        assert!(matches!(r.notes.lock().unwrap().last(), Some(Note::Changed(o)) if o.name.as_deref() == Some("ads.com")));
    }

    #[test]
    fn later_lookups_leave_open_connections_alone() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![domain("ads.com", Action::Deny)]);
        r.engine.inner.lock().unwrap().nameless.insert("93.184.216.34".parse().unwrap(), Duration::MAX);
        assert_eq!(r.ask(1, 7, WEB), Some(Verdict::Accept));
        sleep(20 * MS);
        for pid in [None, Some(8), Some(7)] { r.engine.learn(&answer("ads.com", "93.184.216.34"), pid, awake()); }
        assert!(r.sent().is_empty(), "{:?}", r.sent());
        r.engine.set_rules(set(Mode::SilentAllow, vec![domain("ads.com", Action::Deny)])).iter().for_each(|c| panic!("{c:?}"));
    }

    #[test]
    fn blocked_udp_is_remembered_as_long_as_the_driver_blocks_it() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![program(7, Action::Deny)]);
        let udp = |id, pid| NewConn { flow: flow(17, local_port(id), WEB), ..connect(id, pid, WEB) };
        assert_eq!((r.engine.decide(&udp(1, 7)), r.engine.decide(&udp(2, 8))), (Some(Verdict::Block), Some(Verdict::Accept)));
        r.engine.forget_old(awake() + Duration::from_secs(3600));
        assert!(!r.engine.inner.lock().unwrap().open.contains_key(&udp(2, 8).flow), "an idle allowed one goes");
        assert_eq!(r.engine.set_rules(set(Mode::SilentAllow, vec![])), [Command::Update(udp(1, 7).flow, Verdict::Accept)]);
    }

    #[test]
    fn incoming_packet_without_a_known_program_is_answered_for_itself_only() {
        for (mode, want) in [(Mode::SilentAllow, Verdict::AcceptPacket), (Mode::SilentDeny, Verdict::BlockPacket)] {
            let r = Run::new(quick(), mode, vec![]);
            for (protocol, payload) in [(17, vec![]), (6, tcp(0x02))] {
                assert_eq!(r.engine.decide(&packet(1, flow(protocol, 68, "93.184.216.34:67"), true, payload)), Some(want));
            }
            assert!(r.engine.inner.lock().unwrap().open.is_empty() && r.opened().is_empty());
        }
    }

    #[test]
    fn udp_that_turns_outgoing_is_judged_again() {
        let out = Rule { direction: Some(Direction::Out), ..program(7, Action::Deny) };
        let r = Run::new(Fake { owner: Some(7), ..quick() }, Mode::SilentAllow, vec![out]);
        let f = flow(17, 5000, WEB);
        assert_eq!(r.engine.decide(&packet(1, f.clone(), true, vec![])), Some(Verdict::Accept));
        assert_eq!(r.engine.decide(&NewConn { flow: f, ..connect(2, 7, WEB) }), Some(Verdict::Block));
    }

    #[test]
    fn a_waiting_check_that_becomes_urgent_starts_at_once() {
        let r = Run::new(Fake { slow: 400 * MS, ..Default::default() }, Mode::SilentAllow, vec![Rule { ports: Some((443, 443)), ..program(3, Action::Deny) }]);
        for pid in [1, 2, 3] { // nobody waits for these checks, and the first two take all threads there are for that
            assert_eq!(r.ask(pid as u64, pid, "192.168.1.1:80"), Some(Verdict::Accept));
            sleep(30 * MS);
        }
        assert_eq!(r.ask(4, 3, "192.168.1.1:443"), None);
        let at = r.wait_for(&Command::Verdict(4, Verdict::Block), 1200 * MS);
        assert!(at < 600 * MS, "{at:?}");
    }

    #[test]
    fn packets_without_a_program() {
        let r = Run::new(Fake { owner: Some(7), ..quick() }, Mode::SilentDeny, vec![]);
        let far = "93.184.216.34:50123";
        let ask = |id, f: Flow, inbound, payload| r.engine.decide(&packet(id, f, inbound, payload));
        assert_eq!(ask(1, flow(6, 80, far), true, tcp(0x02)), Some(Verdict::Block), "new incoming");
        assert_eq!(ask(2, flow(6, 81, far), true, tcp(0x12)), Some(Verdict::Accept), "SYN and ACK answer a connection that exists");
        assert_eq!(ask(3, flow(6, 50001, WEB), false, tcp(0x10)), Some(Verdict::Accept), "already open");
        assert_eq!(ask(4, flow(17, 5000, far), true, vec![]), Some(Verdict::Block), "incoming UDP");
        assert_eq!(ask(5, flow(17, 50002, WEB), false, vec![]), Some(Verdict::Accept), "already open");
        assert_eq!(ask(6, flow(1, 0, "93.184.216.34:0"), true, vec![]), Some(Verdict::AcceptPacket), "built-in rule");
        assert_eq!(ask(7, flow(47, 0, "93.184.216.34:0"), true, vec![]), Some(Verdict::BlockPacket));
        let seen: Vec<_> = r.opened().iter().map(|o| (o.direction, o.already_open, o.program.is_some())).collect();
        let (i, o) = (Direction::In, Direction::Out);
        assert_eq!(seen, [(i, false, true), (i, true, true), (o, true, true), (i, false, true), (o, true, true)]);
    }

    #[test]
    fn already_open_connection_is_not_held_up() {
        let world = Fake { owner: Some(7), slow: 100 * MS, ..Default::default() };
        let r = Run::new(world, Mode::SilentAllow, vec![program(7, Action::Deny)]);
        let f = flow(6, 50001, WEB);
        assert_eq!(r.engine.decide(&packet(1, f.clone(), false, tcp(0x10))), Some(Verdict::Accept));
        r.wait_for(&Command::Update(f, Verdict::Block), 900 * MS);
    }

    #[test]
    fn repeated_events_all_get_an_answer() {
        let r = Run::new(Fake { slow: 100 * MS, ..Default::default() }, Mode::SilentAllow, vec![program(7, Action::Deny)]);
        for id in [1, 2, 3] {
            assert_eq!(r.engine.decide(&NewConn { id, ..connect(1, 7, WEB) }), None);
        }
        for id in [1, 2, 3] { r.wait_for(&Command::Verdict(id, Verdict::Block), 900 * MS); }
        assert_eq!(r.engine.decide(&NewConn { id: 4, ..connect(1, 7, WEB) }), Some(Verdict::Block));
        assert_eq!(r.opened().len(), 1, "one connection");
    }

    #[test]
    fn reused_port_is_a_new_connection() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![program(7, Action::Deny)]);
        let f = connect(1, 8, WEB).flow;
        assert_eq!(r.ask(1, 8, WEB), Some(Verdict::Accept));
        assert_eq!(r.engine.decide(&NewConn { id: 2, ..connect(1, 7, WEB) }), Some(Verdict::Block), "another program");
        r.engine.on_event(&Event::Ended(Ended { pid: 7, inbound: false, flow: f.clone() }));
        assert_eq!(r.engine.decide(&packet(3, f.clone(), false, tcp(0x04))), Some(Verdict::Block), "a last packet");
        assert_eq!(r.opened().len(), 2);
        assert_eq!(r.engine.decide(&NewConn { id: 4, ..connect(1, 7, WEB) }), Some(Verdict::Block));
        assert_eq!(r.opened().len(), 3);
    }

    #[test]
    fn new_deny_rule_cuts_open_connections() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![]);
        for (id, pid) in [(1, 7), (2, 8), (3, 7)] { assert_eq!(r.ask(id, pid, WEB), Some(Verdict::Accept)); }
        r.engine.on_event(&Event::Ended(Ended { pid: 7, inbound: false, flow: connect(3, 7, WEB).flow }));
        let cut = Command::Update(connect(1, 7, WEB).flow, Verdict::Block);
        assert_eq!(r.engine.set_rules(set(Mode::SilentAllow, vec![program(7, Action::Deny)])), [cut.clone()]);
        assert!(r.sent().is_empty(), "the caller sends them");
        // An answer that was on its way could undo it, so it is said again.
        r.wait_for(&cut, 500 * MS);
    }

    #[test]
    fn removed_rule_allows_again() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![program(7, Action::Deny)]);
        assert_eq!(r.ask(1, 7, WEB), Some(Verdict::Block));
        let f = connect(1, 7, WEB).flow;
        assert_eq!(r.engine.set_rules(set(Mode::SilentAllow, vec![])), [Command::Update(f, Verdict::Accept)]);
        assert!(r.engine.set_rules(set(Mode::SilentAllow, vec![])).is_empty());
    }

    #[test]
    fn expired_rule_allows_again() {
        let until = SystemTime::now() + 200 * MS;
        let r = Run::new(quick(), Mode::SilentAllow, vec![Rule { lasts: tattle_core::rule::Lasts::Until(until), ..program(7, Action::Deny) }]);
        assert_eq!(r.ask(1, 7, WEB), Some(Verdict::Block));
        r.engine.tick();
        assert!(r.sent().is_empty());
        sleep(250 * MS);
        r.engine.tick();
        assert_eq!(r.sent(), [Command::Update(connect(1, 7, WEB).flow, Verdict::Accept)]);
    }

    #[test]
    fn incoming_deny_rule_finds_the_program_by_port() {
        let deny = Rule { direction: Some(Direction::In), ports: Some((8080, 8080)), protocol: Some(Protocol::Tcp), ..program(7, Action::Deny) };
        let r = Run::new(Fake { owner: Some(7), ..quick() }, Mode::SilentAllow, vec![deny]);
        let far = "192.168.1.9:50123";
        assert_eq!(r.engine.decide(&packet(1, flow(6, 8080, far), true, tcp(0x02))), Some(Verdict::Block));
        assert_eq!(r.engine.decide(&packet(2, flow(6, 8081, far), true, tcp(0x02))), Some(Verdict::Accept));
    }

    #[test]
    fn panicking_lookup_does_not_lose_a_connection() {
        let r = Run::new(Fake { broken: true, ..Default::default() }, Mode::SilentAllow, vec![program(7, Action::Deny), domain("x.com", Action::Deny)]);
        assert_eq!(r.ask(1, 7, WEB), None);
        r.wait_for(&Command::Verdict(1, Verdict::Block), 1300 * MS);
        assert_eq!(r.engine.longest_wait(awake()), Duration::ZERO);
        assert_eq!(r.ask(2, 8, "93.184.216.35:443"), None, "and the asker still works");
        r.wait_for(&Command::Verdict(2, Verdict::Accept), 900 * MS);
    }

    #[test]
    fn ten_thousand_connections_at_once() {
        let r = Run::new(Fake { slow: 300 * MS, ..Default::default() }, Mode::SilentAllow, vec![program(7, Action::Deny)]);
        let begun = Instant::now();
        for id in 1..=10_000 { assert_eq!(r.ask(id, 7, WEB), None); }
        assert!(begun.elapsed() < 2000 * MS, "{:?}", begun.elapsed());
        r.wait_for(&Command::Verdict(10_000, Verdict::Block), 3000 * MS);
        while r.answers().len() < 10_000 { assert!(begun.elapsed() < 5000 * MS); sleep(5 * MS); }
        for n in 0..MAX_OPEN as u32 + 100 {
            r.ask(1, 8, &format!("{}:443", std::net::Ipv4Addr::from(0x0100_0000 + n)));
            assert!(r.engine.inner.lock().unwrap().open.len() <= MAX_OPEN);
        }
        assert!(r.engine.inner.lock().unwrap().open.contains_key(&flow(6, local_port(1), &format!("{}:443", std::net::Ipv4Addr::from(0x0100_0000 + MAX_OPEN as u32 + 99)))));
    }

    #[test]
    fn ended_connections_are_forgotten_after_their_last_traffic() {
        let r = Run::new(quick(), Mode::SilentAllow, vec![]);
        r.ask(1, 7, WEB);
        let f = connect(1, 7, WEB).flow;
        r.engine.on_event(&Event::Ended(Ended { pid: 7, inbound: false, flow: f.clone() }));
        r.engine.on_event(&Event::Traffic(vec![Traffic { flow: f.clone(), sent: 1, received: 2 }]));
        let now = awake();
        r.engine.forget_old(now + 9000 * MS);
        assert_eq!(r.engine.inner.lock().unwrap().open.len(), 1);
        r.engine.forget_old(now + 11_000 * MS);
        let inner = r.engine.inner.lock().unwrap();
        assert!(inner.open.is_empty() && inner.by_address.is_empty() && inner.programs.values().all(|k| k.flows.is_empty()));
        let notes = r.notes.lock().unwrap();
        assert!(matches!(&notes[1..], [Note::Ended(a), Note::Traffic(b)] if *a == f && b[0].received == 2), "{notes:?}");
    }

    #[test]
    fn service_rules_look_up_only_programs_that_windows_started_as_services() {
        struct Services(Fake);
        impl World for Services {
            fn process(&self, pid: u32) -> Option<Process> {
                let p = self.0.process(pid)?;
                Some(match pid {
                    1 => Process { path: r"C:\Windows\System32\services.exe".into(), ..p },
                    2 => Process { parent: Some(ProcId { pid: 1, started: 1 }), ..p },
                    _ => p,
                })
            }
            fn known_publisher(&self, p: &Process) -> Option<Publisher> { self.0.known_publisher(p) }
            fn fill(&self, need: Need, f: &Facts) -> Facts {
                if need != Need::Services { return f.clone(); }
                Facts { services: Fact::Known(vec!["Example".into()]), ..f.clone() }
            }
            fn owner_of(&self, f: &Flow) -> Option<u32> { self.0.owner_of(f) }
        }
        let deny = Rule { program: Program::Service("Example".into()), ..rule(Action::Deny) };
        let engine = Arc::new(Engine::new(Arc::new(Services(quick())), set(Mode::SilentAllow, vec![deny]), 0, |_| {}));
        let link = Arc::new(Link { begun: Instant::now(), sent: Mutex::default() });
        engine.connect(link.clone());
        let _asker = Asker::start(engine.clone());
        assert_eq!(engine.decide(&connect(1, 7, WEB)), Some(Verdict::Accept));
        assert_eq!(engine.decide(&connect(2, 2, WEB)), None);
        while link.sent.lock().unwrap().is_empty() { assert!(link.begun.elapsed() < 900 * MS); sleep(5 * MS); }
        assert_eq!(link.sent.lock().unwrap()[0].1, Command::Verdict(2, Verdict::Block));
        assert_eq!(engine.decide(&connect(3, 2, WEB)), Some(Verdict::Block), "remembered");
    }
}
