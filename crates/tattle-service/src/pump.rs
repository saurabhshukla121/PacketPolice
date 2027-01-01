// SPDX-License-Identifier: GPL-3.0-only
//! Reads events from the driver and answers them. Nothing here may wait for the disk,
//! the network or the user: new UDP connections lose packets until they are answered.
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tattle_core::message::{Command, Event, NewConn, Parser, Verdict};
use tattle_win::clock::awake;
use tattle_win::device::DriverLink;

/// None holds the connection until someone answers it later.
pub type Decide = dyn Fn(&NewConn) -> Option<Verdict> + Send + Sync;

const FAILED_SENDS: u32 = 10;

/// How long the current batch of events has been waiting. The heartbeat depends on it.
#[derive(Default)]
pub struct Busy(AtomicU64); // milliseconds awake when it began, plus one; 0 when idle

impl Busy {
    fn begin(&self, now: Duration) { self.0.store(now.as_millis() as u64 + 1, SeqCst) }
    fn end(&self) { self.0.store(0, SeqCst) }
    pub fn waiting(&self, now: Duration) -> Duration {
        match self.0.load(SeqCst) {
            0 => Duration::ZERO,
            began => Duration::from_millis((now.as_millis() as u64 + 1).saturating_sub(began)),
        }
    }
}

/// Where the time of one answer went.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Times {
    /// From reading the event until its turn came.
    pub queued: Duration,
    pub decide: Duration,
    /// The driver lets the connection go within this call.
    pub send: Duration,
}

impl Times {
    fn total(&self) -> Duration { self.queued + self.decide + self.send }
}

/// The latest answer times, from reading an event to having sent its verdict.
#[derive(Default)]
pub struct Speed(Mutex<VecDeque<Times>>);

impl Speed {
    const KEEP: usize = 4096;

    pub fn add(&self, t: Times) {
        let mut all = self.0.lock().unwrap();
        if all.len() == Self::KEEP { all.pop_front(); }
        all.push_back(t);
    }

    /// The answer that is slower than this share of all answers.
    #[cfg_attr(not(any(test, feature = "livecheck")), allow(dead_code))]
    pub fn percentile(&self, p: f64) -> Option<Times> {
        let mut all: Vec<_> = self.0.lock().unwrap().iter().copied().collect();
        all.sort_by_key(Times::total);
        let rank = (all.len() as f64 * p).ceil() as usize;
        all.get(rank.max(1) - 1).copied()
    }

    #[cfg_attr(not(any(test, feature = "livecheck")), allow(dead_code))]
    pub fn total(&self, p: f64) -> Option<Duration> { Some(self.percentile(p)?.total()) }
}

#[cfg(any(test, feature = "livecheck"))]
pub fn speed_note(speed: &Speed) -> Option<String> {
    let (half, most, us) = (speed.total(0.5)?, speed.percentile(0.95)?, |d: Duration| d.as_micros());
    Some(format!("Driver on. Answer time us: 50%={} 95%={} queued={} decide={} send={}",
        us(half), us(most.total()), us(most.queued), us(most.decide), us(most.send)))
}

/// Runs until the driver is shut down (`Ok`) or cannot be understood or reached (`Err`).
/// `other` gets everything that needs no answer.
pub fn pump(link: &dyn DriverLink, decide: &Decide, other: &dyn Fn(&Event), busy: &Busy, speed: &Speed) -> Result<(), String> {
    let (mut buf, mut parser, mut failed) = (vec![0u8; 256 * 1024], Parser::default(), 0);
    loop {
        let n = link.read(&mut buf).map_err(|e| format!("reading events: {e}"))?;
        if n == 0 { return Ok(()); }
        let read_at = Instant::now(); // `awake` only moves every few milliseconds
        busy.begin(awake());
        let result = (|| {
            for event in parser.push(&buf[..n])? {
                let Event::New(conn) = event else { other(&event); continue };
                let queued = read_at.elapsed();
                let Some(verdict) = decide(&conn) else { continue };
                let decided = read_at.elapsed();
                match link.send(&Command::Verdict(conn.id, verdict)) {
                    Ok(()) => failed = 0,
                    Err(e) => {
                        failed += 1; // one alone is normal: the connection may be gone already
                        if failed == FAILED_SENDS { return Err(format!("sending verdicts: {e}")); }
                    }
                }
                speed.add(Times { queued, decide: decided - queued, send: read_at.elapsed() - decided });
            }
            Ok(())
        })();
        busy.end();
        result?;
    }
}

/// What to ask of the driver each second. It keeps traffic counts and ended connections
/// in memory until told otherwise.
pub fn housekeeping(second: u64) -> Vec<Command> {
    if second % 60 == 0 { vec![Command::GetTraffic, Command::CleanEnded] } else { vec![Command::GetTraffic] }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::Arc;

    /// Returns scripted chunks, then reports that the driver was shut down.
    #[derive(Default)]
    struct Fake {
        chunks: Mutex<VecDeque<Vec<u8>>>,
        sent: Mutex<Vec<Command>>,
        failing_sends: AtomicU64,
    }
    impl Fake {
        fn new(bytes: &[u8], chunk: usize) -> Self {
            Self { chunks: Mutex::new(bytes.chunks(chunk).map(Vec::from).collect()), ..Default::default() }
        }
        fn answered(&self) -> Vec<u64> {
            self.sent.lock().unwrap().iter().map(|c| match c { Command::Verdict(id, _) => *id, c => panic!("{c:?}") }).collect()
        }
    }
    impl DriverLink for Fake {
        fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            let Some(c) = self.chunks.lock().unwrap().pop_front() else { return Ok(0) };
            buf[..c.len()].copy_from_slice(&c);
            Ok(c.len())
        }
        fn send(&self, c: &Command) -> io::Result<()> {
            if self.failing_sends.load(SeqCst) > 0 {
                self.failing_sends.fetch_sub(1, SeqCst);
                return Err(io::Error::other("gone"));
            }
            self.sent.lock().unwrap().push(c.clone());
            Ok(())
        }
    }

    fn connections(ids: std::ops::RangeInclusive<u64>) -> Vec<u8> {
        let mut all = Vec::new();
        for id in ids {
            all.push(1);
            all.extend(35u32.to_le_bytes());
            all.extend(id.to_le_bytes());
            all.extend(77u64.to_le_bytes());
            all.extend([0, 6, 10, 0, 0, 2, 1, 1, 1, 1]);
            all.extend([0x50, 0xC3, 0xBB, 0x01, 4, 0, 0, 0, 0]);
        }
        all
    }

    fn run(link: &Fake, decide: &Decide) -> Result<(), String> {
        pump(link, decide, &|_| {}, &Busy::default(), &Speed::default())
    }

    #[test]
    fn answers_every_connection_once() {
        let link = Fake::new(&connections(1..=10_000), 4093);
        let speed = Speed::default();
        pump(&link, &|_| Some(Verdict::Accept), &|_| {}, &Busy::default(), &speed).unwrap();
        assert_eq!(link.answered(), (1..=10_000).collect::<Vec<_>>());
        assert!(speed.total(0.95).unwrap() < Duration::from_secs(1));
    }

    #[test]
    fn held_connection_gets_no_verdict() {
        let link = Fake::new(&connections(1..=3), 1000);
        run(&link, &|c| (c.id != 2).then_some(Verdict::Accept)).unwrap();
        assert_eq!(link.answered(), [1, 3]);
    }

    #[test]
    fn other_events_are_passed_on_in_order() {
        let mut bytes = connections(1..=1);
        bytes.extend([0, 2, 0, 0, 0, 1, b'x']); // a log line
        bytes.extend(connections(2..=2));
        let seen = Mutex::new(vec![]);
        let link = Fake::new(&bytes, 1000);
        pump(&link, &|_| Some(Verdict::Accept), &|e: &Event| seen.lock().unwrap().push((e.clone(), link.answered().len())),
            &Busy::default(), &Speed::default()).unwrap();
        assert_eq!(*seen.lock().unwrap(), [(Event::Log(1, "x".into()), 1)]);
    }

    #[test]
    fn holding_does_not_count_as_busy() {
        let busy = Busy::default();
        pump(&Fake::new(&connections(1..=3), 1000), &|_| None, &|_| {}, &busy, &Speed::default()).unwrap();
        assert_eq!(busy.waiting(awake() + Duration::from_secs(60)), Duration::ZERO);
    }

    #[test]
    fn slow_decision_counts_as_busy() {
        let busy = Arc::new(Busy::default());
        let (b, longest) = (busy.clone(), Arc::new(Mutex::new(Duration::ZERO)));
        let l = longest.clone();
        pump(&Fake::new(&connections(1..=1), 1000), &move |_| {
            std::thread::sleep(Duration::from_millis(50));
            *l.lock().unwrap() = b.waiting(awake());
            None
        }, &|_| {}, &busy, &Speed::default()).unwrap();
        assert!(*longest.lock().unwrap() >= Duration::from_millis(30));
    }

    #[test]
    fn driver_shutdown_ends_the_pump_quietly() {
        assert_eq!(run(&Fake::default(), &|_| None), Ok(()));
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(run(&Fake::new(&[9, 0, 0, 0, 0], 5), &|_| None).is_err());
    }

    #[test]
    fn verdict_for_a_vanished_connection_is_ignored() {
        let link = Fake::new(&connections(1..=3), 1000);
        link.failing_sends.store(1, SeqCst);
        run(&link, &|_| Some(Verdict::Accept)).unwrap();
        assert_eq!(link.answered(), [2, 3]);
    }

    #[test]
    fn ten_failed_sends_in_a_row_is_an_error() {
        for (failures, ok) in [(9, true), (10, false)] {
            let link = Fake::new(&connections(1..=20), 1000);
            link.failing_sends.store(failures, SeqCst);
            assert_eq!(run(&link, &|_| Some(Verdict::Accept)).is_ok(), ok, "{failures} failures");
        }
    }

    #[test]
    fn later_events_in_a_batch_count_as_queued() {
        let speed = Speed::default();
        let slow = |_: &NewConn| { std::thread::sleep(Duration::from_millis(5)); Some(Verdict::Accept) };
        pump(&Fake::new(&connections(1..=3), 1000), &slow, &|_| {}, &Busy::default(), &speed).unwrap();
        let last = speed.percentile(1.0).unwrap();
        assert!(last.queued >= Duration::from_millis(10) && last.decide >= Duration::from_millis(5), "{last:?}");
    }

    #[test]
    fn total_is_the_sum_of_one_answer() {
        let (speed, ms) = (Speed::default(), Duration::from_millis);
        speed.add(Times { queued: ms(9), decide: ms(0), send: ms(1) }); // 10 in all
        speed.add(Times { queued: ms(0), decide: ms(1), send: ms(7) }); // 8 in all
        assert_eq!(speed.total(1.0), Some(ms(10)), "not 9 + 1 + 7");
        assert_eq!(speed.total(0.5), Some(ms(8)));
    }

    #[test]
    fn speed_note_names_all_parts() {
        let (speed, us) = (Speed::default(), Duration::from_micros);
        assert_eq!(speed_note(&speed), None);
        speed.add(Times { queued: us(300), decide: us(100), send: us(1500) });
        assert_eq!(speed_note(&speed).unwrap(), "Driver on. Answer time us: 50%=1900 95%=1900 queued=300 decide=100 send=1500");
    }

    #[test]
    fn answer_times_are_finer_than_a_millisecond() {
        let speed = Speed::default();
        let spin = |_: &NewConn| {
            let t = std::time::Instant::now();
            while t.elapsed() < Duration::from_micros(300) {}
            Some(Verdict::Accept)
        };
        for _ in 0..20 { pump(&Fake::new(&connections(1..=1), 1000), &spin, &|_| {}, &Busy::default(), &speed).unwrap(); }
        assert!(speed.total(0.05).unwrap() >= Duration::from_micros(300), "{:?}", speed.total(0.05));
    }

    #[test]
    fn percentiles_come_from_the_answers() {
        let speed = Speed::default();
        assert_eq!(speed.total(0.5), None);
        for ms in 1..=100 { speed.add(Times { send: Duration::from_millis(ms), ..Default::default() }); }
        assert_eq!(speed.total(0.5), Some(Duration::from_millis(50)));
        assert_eq!(speed.total(0.95), Some(Duration::from_millis(95)));
    }

    #[test]
    fn housekeeping_empties_what_the_driver_collects() {
        assert_eq!(housekeeping(1), [Command::GetTraffic]);
        assert_eq!(housekeeping(60), [Command::GetTraffic, Command::CleanEnded]);
        assert_eq!(housekeeping(61), [Command::GetTraffic]);
    }
}
