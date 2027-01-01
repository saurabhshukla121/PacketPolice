// SPDX-License-Identifier: GPL-3.0-only
//! Check A: what the driver costs.
use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

const CONNECTIONS: usize = 30;
const DNS_RUNS: usize = 5;
const DNS_SERVER: &str = "1.1.1.1:53";
const DNS_WAIT: Duration = Duration::from_millis(1200);
pub const REMOTE: &str = "example.com:443";

/// Medians. The last three count answers to 6 DNS queries.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Run {
    pub remote_ms: f64,
    pub local_ms: f64,
    /// 50 ms apart on a new socket.
    pub spaced: u32,
    /// Back to back on a new socket, where the driver is known to lose packets.
    pub burst: u32,
    /// Back to back on a socket that already got an answer.
    pub warm: u32,
}

impl fmt::Display for Run {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let Run { remote_ms, local_ms, spaced, burst, warm } = self;
        write!(f, "remote_ms={remote_ms} local_ms={local_ms} spaced={spaced} burst={burst} warm={warm}")
    }
}

impl Run {
    pub fn parse(line: &str) -> Option<Run> {
        let get = |name: &str| line.split_whitespace().find_map(|p| p.strip_prefix(name)?.strip_prefix('='));
        Some(Run {
            remote_ms: get("remote_ms")?.parse().ok()?,
            local_ms: get("local_ms")?.parse().ok()?,
            spaced: get("spaced")?.parse().ok()?,
            burst: get("burst")?.parse().ok()?,
            warm: get("warm")?.parse().ok()?,
        })
    }
}

pub fn judge_speed(base: &Run, with: &Run, answer95_ms: Option<f64>) -> Vec<(String, bool)> {
    let added = with.remote_ms - base.remote_ms;
    let shown = answer95_ms.map_or("not measured".into(), |ms| format!("{ms:.2} ms"));
    vec![
        (format!("95% of answers within 2 ms: {shown}"), answer95_ms.is_some_and(|ms| ms <= 2.0)),
        (format!("connecting takes at most 20 ms longer: {added:+.1} ms"), added <= 20.0),
        (format!("spaced DNS queries: {}/6, was {}/6", with.spaced, base.spaced), with.spaced >= base.spaced),
        (format!("DNS burst on a known connection: {}/6, was {}/6", with.warm, base.warm), with.warm >= base.warm),
    ]
}

/// Reads the 95% answer time from the note that the live check build writes.
pub fn answer_ms(note: &str) -> Option<f64> {
    let us: f64 = note.split("95%=").nth(1)?.split_whitespace().next()?.parse().ok()?;
    Some(us / 1000.0)
}

pub fn measure() -> io::Result<Run> {
    let remote = REMOTE.to_socket_addrs()?.find(SocketAddr::is_ipv4).ok_or(io::ErrorKind::NotFound)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(Run {
        remote_ms: connect_ms(remote)?,
        local_ms: connect_ms(listener.local_addr()?)?,
        spaced: dns(Duration::from_millis(50), false)?,
        burst: dns(Duration::ZERO, false)?,
        warm: dns(Duration::ZERO, true)?,
    })
}

fn connect_ms(to: SocketAddr) -> io::Result<f64> {
    let mut times = Vec::new();
    for _ in 0..CONNECTIONS {
        let t = Instant::now();
        TcpStream::connect(to)?;
        times.push(t.elapsed());
    }
    Ok(median(times).as_secs_f64() * 1000.0)
}

fn dns(gap: Duration, warm: bool) -> io::Result<u32> {
    let mut counts = Vec::new();
    for run in 0..DNS_RUNS as u16 {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.connect(DNS_SERVER)?;
        if warm {
            socket.send(&question(0xFF00 | run, "example.com"))?;
            answers(&socket, 1)?;
        }
        for id in 0..6 {
            socket.send(&question(run << 4 | id, "example.com"))?;
            std::thread::sleep(gap);
        }
        counts.push(answers(&socket, 6)?);
    }
    Ok(median(counts))
}

/// Waits for `want` replies, but not longer than [`DNS_WAIT`].
fn answers(socket: &UdpSocket, want: u32) -> io::Result<u32> {
    let (begun, mut got, mut buf) = (Instant::now(), 0, [0; 1500]);
    while got < want {
        let left = DNS_WAIT.saturating_sub(begun.elapsed());
        if left.is_zero() { break; }
        socket.set_read_timeout(Some(left))?;
        match socket.recv(&mut buf) {
            Ok(_) => got += 1,
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

pub fn question(id: u16, name: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // one question, recursion wanted
    for part in name.split('.') {
        q.push(part.len() as u8);
        q.extend(part.bytes());
    }
    q.extend([0, 0, 1, 0, 1]); // an IPv4 address
    q
}

pub fn median<T: PartialOrd + Copy>(mut all: Vec<T>) -> T {
    all.sort_by(|a, b| a.partial_cmp(b).unwrap());
    all[all.len() / 2]
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: Run = Run { remote_ms: 15.0, local_ms: 0.2, spaced: 6, burst: 6, warm: 6 };

    fn passes(with: Run, answer_ms: Option<f64>) -> Vec<bool> {
        judge_speed(&BASE, &with, answer_ms).into_iter().map(|(_, ok)| ok).collect()
    }

    #[test]
    fn everything_at_its_limit_passes() {
        assert_eq!(passes(Run { remote_ms: 35.0, ..BASE }, Some(2.0)), [true; 4]);
    }

    #[test]
    fn slow_answers_fail() {
        assert_eq!(passes(BASE, Some(2.1)), [false, true, true, true]);
        assert_eq!(passes(BASE, None), [false, true, true, true], "not measured is not a pass");
    }

    #[test]
    fn added_delay_over_20_ms_fails() {
        assert_eq!(passes(Run { remote_ms: 36.0, ..BASE }, Some(1.0)), [true, false, true, true]);
    }

    #[test]
    fn lost_answers_fail_unless_they_are_the_known_bug() {
        assert_eq!(passes(Run { spaced: 5, ..BASE }, Some(1.0)), [true, true, false, true]);
        assert_eq!(passes(Run { warm: 5, ..BASE }, Some(1.0)), [true, true, true, false]);
        assert_eq!(passes(Run { burst: 1, ..BASE }, Some(1.0)), [true; 4]);
    }

    #[test]
    fn answer_time_is_read_from_the_note() {
        assert_eq!(answer_ms("Driver on. Answer time us: 50%=120 95%=1900"), Some(1.9));
        assert_eq!(answer_ms("Driver on. Answer time us: 50%=120 95%=1900 queued=300 decide=100 send=1500"), Some(1.9));
        assert_eq!(answer_ms("Driver on."), None);
    }

    #[test]
    fn question_is_a_valid_dns_query() {
        let q = question(0x1234, "example.com");
        assert_eq!(q[..12], [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&q[12..], b"\x07example\x03com\x00\x00\x01\x00\x01");
    }

    #[test]
    fn a_run_survives_being_printed() {
        assert_eq!(Run::parse(&BASE.to_string()), Some(BASE));
        assert_eq!(Run::parse("remote_ms=1"), None);
    }

    #[test]
    fn median_of_the_middle() {
        assert_eq!(median(vec![5, 1, 3]), 3);
    }
}
