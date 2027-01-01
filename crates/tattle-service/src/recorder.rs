// SPDX-License-Identifier: GPL-3.0-only
//! Writes history to disk, on a thread of its own. Nobody waits for it.
use crate::engine::{Note, Open, Running};
use rusqlite::{params, Connection, ErrorCode};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tattle_core::message::Flow;
use tattle_core::rule::{Direction, Publisher};
use tattle_win::data::DataDir;

const QUEUE: usize = 10_000;
const WRITE_EVERY: Duration = Duration::from_secs(5);
const CLEAN_EVERY: Duration = Duration::from_secs(3600);
const STOP_WITHIN: Duration = Duration::from_secs(2);
/// A row waits this many seconds for publisher, starting program and services.
const FACTS_WAIT: i64 = 15;
/// Traffic counts can come this many seconds after the end.
const KEEP_ENDED: i64 = 10;
const KEEP_MINUTES: i64 = 30 * 24 * 60;
const SIZE_LIMIT: u64 = 500 << 20;
const FREE_LIMIT: u64 = 500 << 20;
const FILE: &str = "history.db";
const DAMAGED: &str = "history-damaged-";

/// Unknown is 0 or '', because SQLite takes every NULL as different in a UNIQUE list.
/// A publisher is NULL if it was not checked and '' if there is none. Times are seconds since 1970.
const TABLES: &str = "
CREATE TABLE IF NOT EXISTS program (id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, publisher TEXT, package TEXT);
CREATE TABLE IF NOT EXISTS peer (id INTEGER PRIMARY KEY, program INTEGER, via INTEGER, service TEXT, server TEXT NOT NULL,
  port INTEGER, protocol INTEGER, incoming INTEGER, allowed INTEGER, rule INTEGER, review INTEGER,
  first INTEGER, last INTEGER, count INTEGER,
  UNIQUE (program, via, service, server, port, protocol, incoming, allowed));
CREATE TABLE IF NOT EXISTS minute (minute INTEGER, peer INTEGER, opened INTEGER, sent INTEGER, received INTEGER,
  PRIMARY KEY (minute, peer)) WITHOUT ROWID;
PRAGMA user_version = 1;";

enum Message { Note(Note), Stop(Sender<()>) }

pub struct Recorder { queue: SyncSender<Message>, lost: Arc<AtomicU64> }

impl Recorder {
    pub fn start(d: &DataDir, log: impl Fn(&str) + Send + 'static) -> Self {
        let (recorder, notes) = Self::queue(QUEUE);
        let (data, lost) = (d.clone(), recorder.lost.clone());
        thread::spawn(move || {
            let folder = data.clone();
            let mut book = Book::new(&data, Box::new(log), Box::new(move || folder.free_space().unwrap_or(u64::MAX)));
            work(&mut book, &notes, &lost);
        });
        recorder
    }

    fn queue(length: usize) -> (Self, Receiver<Message>) {
        let (queue, notes) = sync_channel(length);
        (Self { queue, lost: Arc::default() }, notes)
    }

    /// Never waits. If the queue is full, the note is lost.
    pub fn tell(&self, n: Note) {
        if let Err(TrySendError::Full(_)) = self.queue.try_send(Message::Note(n)) { self.lost.fetch_add(1, SeqCst); }
    }

    /// Writes what is left, unless that takes more than 2 s.
    pub fn stop(&self) {
        let begun = Instant::now();
        let (tell, done) = mpsc::channel();
        let mut message = Message::Stop(tell);
        while let Err(TrySendError::Full(m)) = self.queue.try_send(message) {
            if begun.elapsed() > STOP_WITHIN { return; }
            message = m;
            thread::sleep(Duration::from_millis(10));
        }
        let _ = done.recv_timeout(STOP_WITHIN.saturating_sub(begun.elapsed()));
    }
}

fn work(book: &mut Book, notes: &Receiver<Message>, lost: &AtomicU64) {
    let mut write = Instant::now() + WRITE_EVERY;
    let mut clean = write;
    loop {
        match notes.recv_timeout(write.saturating_duration_since(Instant::now())) {
            Ok(Message::Note(n)) => book.note(n, SystemTime::now()),
            Ok(Message::Stop(done)) => {
                book.hurry = true;
                book.write(SystemTime::now());
                let _ = done.send(());
                return;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        // Checked after every note, or a steady stream of them would keep it from writing.
        if Instant::now() < write { continue; }
        book.write(SystemTime::now());
        let n = lost.swap(0, SeqCst);
        if n > 0 { (book.log)(&format!("history: {n} events are missing, there were too many at once")); }
        if Instant::now() >= clean {
            book.clean(SystemTime::now());
            clean = Instant::now() + CLEAN_EVERY;
        }
        write = Instant::now() + WRITE_EVERY;
    }
}

fn seconds(t: SystemTime) -> i64 { t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64 }

/// What makes a row of `peer`.
#[derive(Debug, Clone, PartialEq)]
struct Key { path: Option<String>, via: Option<String>, service: String, server: String, allowed: bool }

impl Key {
    fn of(o: &Open) -> Self {
        Self {
            path: o.program.as_ref().map(|p| p.process.path.clone()),
            via: o.program.as_ref().and_then(|p| Some(p.started_by.get()?.as_ref()?.path.clone())),
            service: o.program.as_ref().map(|p| p.services().join(", ")).unwrap_or_default(),
            server: o.name.clone().unwrap_or_else(|| o.flow.remote.ip().to_canonical().to_string()),
            allowed: o.allowed,
        }
    }
}

struct Conn {
    about: Open,
    opened: i64,
    /// When `about` changed, and that is not written yet.
    changed: Option<i64>,
    last: i64,
    ended: Option<i64>,
    /// Minute, sent, received. Not written yet.
    traffic: Vec<(i64, i64, i64)>,
    /// Where it was counted last.
    counted: Option<Key>,
    row: Option<i64>,
}

impl Conn {
    fn ready(&self, now: i64) -> bool {
        now - self.opened >= FACTS_WAIT || self.about.program.as_ref().is_none_or(|p| p.complete())
    }

    /// Writes what is new. Returns the row, if there is one.
    fn write(&self, db: &Connection) -> rusqlite::Result<Option<(Option<Key>, i64)>> {
        let mut minute = db.prepare_cached("INSERT INTO minute VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO UPDATE SET
            opened = opened + excluded.opened, sent = sent + excluded.sent, received = received + excluded.received")?;
        let (mut key, mut row) = (self.counted.clone(), self.row);
        if self.changed.is_some() || (row.is_none() && !self.traffic.is_empty()) {
            let now = Key::of(&self.about);
            let new = key.as_ref() != Some(&now);
            let since = self.changed.unwrap_or(self.last);
            let id = self.write_peer(db, &now, new, since)?;
            if new { minute.execute(params![since / 60, id, 1, 0, 0])?; }
            (key, row) = (Some(now), Some(id));
        }
        let Some(id) = row else { return Ok(None) };
        for (at, sent, received) in &self.traffic { minute.execute(params![at, id, 0, sent, received])?; }
        if !self.traffic.is_empty() {
            db.prepare_cached("UPDATE peer SET last = max(last, ?2) WHERE id = ?1")?.execute(params![id, self.last])?;
        }
        Ok(Some((key, id)))
    }

    fn write_peer(&self, db: &Connection, key: &Key, new: bool, since: i64) -> rusqlite::Result<i64> {
        let mut program = db.prepare_cached("INSERT INTO program (path, publisher, package) VALUES (?1, ?2, ?3) ON CONFLICT DO UPDATE SET
            publisher = coalesce(excluded.publisher, publisher), package = coalesce(excluded.package, package) RETURNING id")?;
        let mut id_of = |path: &str, publisher: Option<&Publisher>, package: Option<&str>| {
            let publisher = publisher.map(|p| match p { Publisher::Signed(name) => name.as_str(), Publisher::Unsigned => "" });
            program.query_row(params![path, publisher, package], |r| r.get::<_, i64>(0))
        };
        let (mut path, mut via) = (0, 0);
        if let Some(p) = &self.about.program {
            path = id_of(&p.process.path, p.publisher.get(), p.process.package.as_deref())?;
            if let Some(Some(by)) = p.started_by.get() { via = id_of(&by.path, Some(&by.publisher), None)?; }
        }
        let (o, f) = (&self.about, &self.about.flow);
        let incoming = o.direction == Direction::In;
        let port = if incoming { f.local.port() } else { f.remote.port() };
        db.prepare_cached("INSERT INTO peer (program, via, service, server, port, protocol, incoming, allowed, rule, review, first, last, count)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?12) ON CONFLICT DO UPDATE SET
            rule = excluded.rule, review = excluded.review, first = min(first, excluded.first), last = max(last, excluded.last),
            count = count + excluded.count RETURNING id")?
            .query_row(params![path, via, key.service, key.server, port, f.protocol, incoming, key.allowed,
                o.rule.map(|n| n as i64), o.review, since, new], |r| r.get(0))
    }
}

/// The database, and what is not in it yet.
struct Book {
    data: DataDir,
    log: Box<dyn Fn(&str) + Send>,
    free: Box<dyn Fn() -> u64 + Send>,
    limit: u64,
    db: Option<Connection>,
    live: HashMap<Flow, Conn>,
    /// Another connection has their ports now.
    done: Vec<Conn>,
    /// Nothing waits for facts any more.
    hurry: bool,
    /// The last problem, which is logged only once.
    problem: Option<String>,
}

impl Book {
    fn new(data: &DataDir, log: Box<dyn Fn(&str) + Send>, free: Box<dyn Fn() -> u64 + Send>) -> Self {
        Self { data: data.clone(), log, free, limit: SIZE_LIMIT, db: None, live: HashMap::new(), done: vec![], hurry: false, problem: None }
    }

    fn note(&mut self, n: Note, now: SystemTime) {
        let now = seconds(now);
        match n {
            Note::Opened(about) => {
                let flow = about.flow.clone();
                let conn = Conn { about, opened: now, changed: Some(now), last: now, ended: None, traffic: vec![], counted: None, row: None };
                self.done.extend(self.live.insert(flow, conn));
            }
            Note::Changed(about) => if let Some(c) = self.live.get_mut(&about.flow) {
                c.changed.get_or_insert(now);
                c.about = about;
            },
            Note::Traffic(all) => for t in all {
                let Some(c) = self.live.get_mut(&t.flow) else { continue };
                c.last = now;
                let (sent, received) = (t.sent as i64, t.received as i64);
                match c.traffic.last_mut() {
                    Some(l) if l.0 == now / 60 => { l.1 += sent; l.2 += received; }
                    _ => c.traffic.push((now / 60, sent, received)),
                }
            },
            Note::Ended(flow) => if let Some(c) = self.live.get_mut(&flow) { c.ended = Some(now); },
        }
    }

    fn write(&mut self, now: SystemTime) {
        let now = seconds(now);
        if (self.free)() < FREE_LIMIT {
            self.give_up("nothing is recorded, because the drive has less than 500 MB left", now);
            return;
        }
        let mut result = self.try_write(now);
        if result.as_ref().is_err_and(damaged) {
            self.set_aside();
            result = self.try_write(now);
        }
        match result {
            Ok(()) => self.problem = None,
            Err(e) => self.give_up(&format!("nothing is recorded: {e}"), now),
        }
    }

    /// Forgets what it should have written. Otherwise it would pile up in memory.
    fn give_up(&mut self, why: &str, now: i64) {
        if self.problem.as_deref() != Some(why) { (self.log)(&format!("history: {why}")); }
        self.problem = Some(why.into());
        self.done.clear();
        self.live.retain(|_, c| c.ended.is_none_or(|at| now - at <= KEEP_ENDED));
        for c in self.live.values_mut() { c.traffic.clear(); }
    }

    fn try_write(&mut self, now: i64) -> rusqlite::Result<()> {
        if self.db.is_none() { self.db = Some(connect(&self.data.file(FILE))?); }
        let db = self.db.as_mut().expect("just opened");
        let change = db.transaction()?;
        let mut written = Vec::with_capacity(self.done.len() + self.live.len());
        for c in self.done.iter().chain(self.live.values()) {
            written.push(if self.hurry || c.ready(now) { Some(c.write(&change)?) } else { None });
        }
        change.commit()?;
        // Only now, because a failed change must leave everything as it was.
        for (c, w) in self.done.iter_mut().chain(self.live.values_mut()).zip(written) {
            let Some(row) = w else { continue };
            c.changed = None;
            c.traffic.clear();
            if let Some((key, id)) = row { (c.counted, c.row) = (key, Some(id)); }
        }
        self.done.retain(|c| c.changed.is_some());
        self.live.retain(|_, c| c.changed.is_some() || c.ended.is_none_or(|at| now - at <= KEEP_ENDED));
        Ok(())
    }

    /// Removes what is too old or too much.
    fn clean(&mut self, now: SystemTime) {
        let Some(db) = &mut self.db else { return };
        match clean(db, seconds(now) / 60 - KEEP_MINUTES, self.limit) {
            // A connection whose row is gone gets a new one with its next traffic.
            Ok(true) => for c in self.live.values_mut() { c.row = None; },
            Ok(false) => {}
            Err(e) => (self.log)(&format!("history: removing old entries: {e}")),
        }
    }

    fn set_aside(&mut self) {
        self.db = None;
        for c in self.live.values_mut() {
            (c.counted, c.row) = (None, None);
            c.changed.get_or_insert(c.last);
        }
        let result = set_aside(&self.data);
        (self.log)(&match result {
            Ok(name) => format!("history: it was damaged and is now {name}. A new one is started."),
            Err(e) => format!("history: it is damaged and cannot be set aside: {e}"),
        });
    }
}

fn damaged(e: &rusqlite::Error) -> bool {
    matches!(e.sqlite_error_code(), Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt))
}

fn connect(file: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open(file)?;
    db.busy_timeout(Duration::from_secs(2))?;
    db.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
    let found: String = db.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    if found != "ok" {
        return Err(rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT), Some(found)));
    }
    db.execute_batch(TABLES)?;
    Ok(db)
}

/// Renames the database and removes the one set aside before. Returns the new name.
fn set_aside(data: &DataDir) -> std::io::Result<String> {
    let date: String = Connection::open_in_memory().and_then(|db| db.query_row("SELECT date('now')", [], |r| r.get(0))).unwrap_or_default();
    let name = format!("{DAMAGED}{date}.db");
    for f in std::fs::read_dir(data.file(""))?.flatten() {
        if f.file_name().to_string_lossy().starts_with(DAMAGED) { let _ = std::fs::remove_file(f.path()); }
    }
    std::fs::rename(data.file(FILE), data.file(&name))?;
    // These belong to the damaged one, and SQLite would read them into the new one.
    for end in ["-wal", "-shm"] { let _ = std::fs::remove_file(data.file(&format!("{FILE}{end}"))); }
    Ok(name)
}

/// Deletes everything before `minute`, and more until the file is small enough. True if something was deleted.
fn clean(db: &mut Connection, minute: i64, limit: u64) -> rusqlite::Result<bool> {
    let mut any = delete_before(db, minute)?;
    let number = |db: &Connection, sql: &str| db.query_row(sql, [], |r| r.get::<_, Option<i64>>(0)).map(Option::unwrap_or_default);
    let size = |db: &Connection| -> rusqlite::Result<u64> {
        let pages = number(db, "PRAGMA page_count")? - number(db, "PRAGMA freelist_count")?;
        Ok((pages * number(db, "PRAGMA page_size")?) as u64)
    };
    while size(db)? > limit {
        let oldest = number(db, "SELECT min(at) FROM (SELECT min(last) / 60 AS at FROM peer UNION SELECT min(minute) FROM minute)")?;
        let newest = number(db, "SELECT max(last) / 60 FROM peer")?;
        if !delete_before(db, oldest + (newest - oldest) / 10 + 1)? { break; }
        any = true;
    }
    // Each step gives back one page.
    let mut vacuum = db.prepare("PRAGMA incremental_vacuum")?;
    let mut steps = vacuum.query([])?;
    while steps.next()?.is_some() {}
    drop(steps);
    drop(vacuum);
    db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
    Ok(any)
}

fn delete_before(db: &mut Connection, minute: i64) -> rusqlite::Result<bool> {
    let change = db.transaction()?;
    let mut n = change.execute("DELETE FROM minute WHERE minute < ?1", [minute])?;
    n += change.execute("DELETE FROM peer WHERE last < ?1", [minute * 60])?;
    change.execute("DELETE FROM program WHERE id NOT IN (SELECT program FROM peer UNION SELECT via FROM peer)", [])?;
    change.commit()?;
    Ok(n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use tattle_core::message::Traffic;
    use tattle_core::rule::App;
    use tattle_win::clock::ProcId;
    use tattle_win::program::Process;

    const DAY: u64 = 24 * 3600;
    const START: u64 = 1_000_000 * 60; // the beginning of a minute
    fn at(seconds: u64) -> SystemTime { UNIX_EPOCH + Duration::from_secs(START + seconds) }

    struct Run { dir: std::path::PathBuf, book: Book, log: Arc<Mutex<Vec<String>>>, free: Arc<AtomicU64> }
    impl Run {
        fn new(name: &str) -> Self { Self::with(name, |_| {}) }
        fn with(name: &str, before: impl FnOnce(&Path)) -> Self {
            let dir = std::env::temp_dir().join(format!("tattle-history-{}-{name}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            before(&dir);
            let (log, free) = (Arc::new(Mutex::new(vec![])), Arc::new(AtomicU64::new(u64::MAX)));
            let (l, f) = (log.clone(), free.clone());
            let book = Book::new(&DataDir::for_test(&dir), Box::new(move |t| l.lock().unwrap().push(t.into())), Box::new(move || f.load(SeqCst)));
            Self { dir, book, log, free }
        }
        fn rows<T: rusqlite::types::FromSql>(&self, sql: &str) -> Vec<T> {
            let db = Connection::open(self.dir.join("history.db")).unwrap();
            let mut s = db.prepare(sql).unwrap();
            let all = s.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
            all
        }
        fn row(&self, sql: &str) -> Vec<String> {
            self.rows::<String>(&format!("SELECT concat_ws(' ', {sql}) AS line FROM peer ORDER BY line"))
        }
        fn open(&mut self, o: &Open, second: u64) { self.book.note(Note::Opened(o.clone()), at(second)); }
        fn traffic(&mut self, o: &Open, sent: u64, received: u64, second: u64) {
            self.book.note(Note::Traffic(vec![Traffic { flow: o.flow.clone(), sent, received }]), at(second));
        }
    }
    impl Drop for Run {
        fn drop(&mut self) {
            self.book.db = None;
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn program(path: &str) -> Arc<Running> {
        let p = Running::new(Process { id: ProcId { pid: 7, started: 1 }, path: path.into(), package: None, parent: None }, false);
        p.publisher.set(Publisher::Signed("Example Ltd".into())).unwrap();
        p.started_by.set(None).unwrap();
        Arc::new(p)
    }
    fn open(port: u16, name: Option<&str>) -> Open {
        let (local, remote): (SocketAddr, _) = (([10, 0, 0, 2], port).into(), ([93, 184, 216, 34], 443).into());
        Open { flow: Flow { protocol: 6, local, remote }, direction: Direction::Out, program: Some(program(r"c:\a.exe")),
            name: name.map(String::from), allowed: true, rule: Some(3), review: false, already_open: false }
    }

    #[test]
    fn repeated_connections_share_a_row() {
        let mut r = Run::new("repeated");
        for (port, second) in [(1, 0), (2, 100)] { r.open(&open(port, Some("example.com")), second); }
        for (port, second) in [(3, 10), (4, 20)] { r.open(&Open { program: None, ..open(port, None) }, second); }
        r.book.write(at(200));
        assert_eq!(r.row("program, via, service, server, port, protocol, incoming, allowed, rule, review, first, last, count"), [
            format!("0 0  93.184.216.34 443 6 0 1 3 0 {} {} 2", START + 10, START + 20),
            format!("1 0  example.com 443 6 0 1 3 0 {} {} 2", START, START + 100),
        ]);
        assert_eq!(r.rows::<String>("SELECT concat_ws(' ', path, publisher) FROM program"), [r"c:\a.exe Example Ltd"]);
        r.open(&open(5, Some("example.com")), 300);
        r.book.write(at(300));
        assert_eq!(r.row("server, count, last"), [format!("93.184.216.34 2 {}", START + 20), format!("example.com 3 {}", START + 300)]);
    }

    #[test]
    fn blocked_and_allowed_are_separate() {
        let mut r = Run::new("blocked");
        let first = open(1, None);
        r.open(&first, 0);
        r.open(&Open { allowed: false, rule: None, review: true, ..open(2, None) }, 0);
        r.book.write(at(5));
        assert_eq!(r.row("allowed, count, rule, review"), ["0 1 1", "1 1 3 0"]);
        // A new rule cuts a connection that was counted already.
        r.book.note(Note::Changed(Open { allowed: false, rule: Some(9), ..first }), at(6));
        r.book.write(at(10));
        assert_eq!(r.row("allowed, count, rule"), ["0 2 9", "1 1 3"]);
    }

    #[test]
    fn traffic_reaches_the_right_connection() {
        let mut r = Run::new("traffic");
        let (a, b) = (open(1, Some("a.example")), open(2, Some("b.example")));
        r.open(&a, 0);
        r.open(&b, 0);
        r.traffic(&a, 10, 100, 1);
        r.book.write(at(5));
        r.traffic(&a, 1, 2, 6);
        r.traffic(&b, 5, 50, 61);
        r.book.note(Note::Ended(b.flow.clone()), at(62));
        r.traffic(&b, 5, 50, 63); // the last counts come after the end
        r.book.write(at(65));
        // The same port again, for another server.
        r.open(&Open { name: Some("c.example".into()), ..b.clone() }, 66);
        r.traffic(&b, 7, 70, 67);
        r.traffic(&open(99, None), 1, 1, 67); // never heard of
        r.book.write(at(70));
        assert_eq!(r.rows::<String>("SELECT concat_ws(' ', server, minute - 1000000, opened, sent, received)
            FROM minute JOIN peer ON peer = id ORDER BY 1"),
            ["a.example 0 1 11 102", "b.example 0 1 0 0", "b.example 1 0 10 100", "c.example 1 1 7 70"]);
        r.book.write(at(200));
        assert_eq!(r.book.live.len(), 2, "ended connections are let go");
    }

    #[test]
    fn incoming_callers_share_a_row() {
        let mut r = Run::new("incoming");
        for port in [1000, 2000] {
            let flow = Flow { protocol: 6, local: ([10, 0, 0, 2], 80).into(), remote: ([10, 0, 0, 3], port).into() };
            r.open(&Open { flow, direction: Direction::In, ..open(1, None) }, 0);
        }
        r.book.write(at(5));
        assert_eq!(r.row("server, port, incoming, count"), ["10.0.0.3 80 1 2"]);
    }

    #[test]
    fn a_row_waits_for_the_facts_but_not_forever() {
        let mut r = Run::new("facts");
        let process = program(r"c:\b.exe").process.clone();
        let slow = Arc::new(Running::new(process, false));
        let o = Open { program: Some(slow.clone()), ..open(1, None) };
        r.open(&o, 0);
        r.book.write(at(5));
        assert!(r.row("count").is_empty());
        slow.publisher.set(Publisher::Unsigned).unwrap();
        slow.started_by.set(Some(App { path: r"c:\starter.exe".into(), publisher: Publisher::Unsigned })).unwrap();
        r.book.write(at(10));
        assert_eq!(r.rows::<String>("SELECT path FROM peer JOIN program ON via = program.id"), [r"c:\starter.exe"]);
        let never = Arc::new(Running::new(Process { path: r"c:\never.exe".into(), ..slow.process.clone() }, true));
        r.open(&Open { program: Some(never), ..open(2, None) }, 10);
        r.book.write(at(30));
        assert_eq!(r.row("count").len(), 2);
    }

    #[test]
    fn old_rows_go_after_30_days() {
        let mut r = Run::new("old");
        for (port, name, day) in [(1, "old.example", 0), (2, "new.example", 20)] {
            let o = Open { program: Some(program(&format!(r"c:\{name}.exe"))), ..open(port, Some(name)) };
            r.open(&o, day * DAY);
            r.traffic(&o, 1, 1, day * DAY);
            r.book.write(at(day * DAY));
        }
        r.book.clean(at(31 * DAY));
        assert_eq!(r.row("server"), ["new.example"]);
        assert_eq!(r.rows::<i64>("SELECT count(*) FROM minute"), [1]);
        assert_eq!(r.rows::<String>("SELECT path FROM program"), [r"c:\new.example.exe"]);
        // A connection that is still open comes back with its next traffic.
        r.traffic(&open(1, None), 4, 4, 31 * DAY);
        r.book.write(at(31 * DAY));
        assert_eq!(r.rows::<i64>("SELECT sent FROM minute JOIN peer ON peer = id WHERE server = 'old.example'"), [4]);
    }

    #[test]
    fn size_limit_removes_the_oldest() {
        let mut r = Run::new("size");
        for day in 0..10 {
            for port in 0..200 { r.open(&open(port, Some(&format!("day{day}.{port}.example"))), day * DAY); }
            r.book.write(at(day * DAY));
        }
        r.book.clean(at(10 * DAY)); // nothing to remove yet, but everything goes into the main file
        assert_eq!(r.row("server").len(), 2000);
        let before = fs::metadata(r.dir.join("history.db")).unwrap().len();
        r.book.limit = before / 2;
        r.book.clean(at(10 * DAY));
        let after = fs::metadata(r.dir.join("history.db")).unwrap().len();
        assert!(after <= before / 2 && after > before / 8, "{before} → {after}");
        let left = r.rows::<String>("SELECT DISTINCT substr(server, 1, 4) FROM peer ORDER BY 1");
        assert_eq!(left.last().unwrap(), "day9");
        assert!(!left.contains(&"day0".into()) && left.len() > 1, "{left:?}");
    }

    #[test]
    fn damaged_database_is_set_aside() {
        let mut r = Run::with("damaged", |dir| {
            fs::write(dir.join("history.db"), "this is not a database, and long enough to be noticed".repeat(100)).unwrap();
            fs::write(dir.join("history-damaged-2001-01-01.db"), "an older one").unwrap();
        });
        r.open(&open(1, None), 0);
        r.book.write(at(5));
        assert_eq!(r.row("count"), ["1"]);
        let aside = || fs::read_dir(&r.dir).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.starts_with("history-damaged-")).collect::<Vec<_>>();
        assert!(aside().len() == 1 && aside()[0] != "history-damaged-2001-01-01.db", "{:?}", aside());
        assert_eq!(r.log.lock().unwrap().len(), 1);
    }

    #[test]
    fn full_disk_and_full_queue_do_not_block() {
        let mut r = Run::new("full");
        r.free.store(0, SeqCst);
        for (port, second) in [(1, 0), (2, 5)] {
            r.open(&open(port, None), second);
            r.book.write(at(second));
        }
        r.book.note(Note::Ended(open(1, None).flow), at(6));
        r.book.write(at(100));
        assert_eq!(r.log.lock().unwrap().len(), 1, "said once");
        assert_eq!(r.book.live.len(), 1, "nothing piles up");
        r.free.store(u64::MAX, SeqCst);
        r.book.write(at(105));
        assert_eq!(r.row("count"), ["1"]);

        let (recorder, _notes) = Recorder::queue(10);
        for port in 0..15 { recorder.tell(Note::Opened(open(port, None))); }
        assert_eq!(recorder.lost.load(SeqCst), 5);
        let begun = Instant::now();
        recorder.stop();
        assert!(begun.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn stopping_writes_the_rest() {
        let r = Run::new("stopping");
        let recorder = Recorder::start(&DataDir::for_test(&r.dir), |_| {});
        // Even what still waits for facts.
        let slow = Arc::new(Running::new(program(r"c:\b.exe").process.clone(), false));
        recorder.tell(Note::Opened(Open { program: Some(slow), ..open(1, None) }));
        recorder.stop();
        assert_eq!(r.row("count"), ["1"]);
    }
}
