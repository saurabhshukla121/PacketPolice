// SPDX-License-Identifier: GPL-3.0-only
//! Messages exchanged with Portmaster's driver, interface version 2.1.2.
//! Every event is `type u8, size u32, body`. Numbers are little-endian, addresses in network order.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const MAX_BODY: usize = 16 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Flow {
    pub protocol: u8,
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewConn {
    pub id: u64,
    /// 0 when the driver does not know the program, as for every incoming connection.
    pub pid: u64,
    pub inbound: bool,
    pub flow: Flow,
    /// True when the program itself is waiting to connect, false for a single captured packet.
    pub at_connect: bool,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Ended {
    pub pid: u64,
    pub inbound: bool,
    pub flow: Flow,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Traffic {
    pub flow: Flow,
    pub sent: u64,
    pub received: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    New(NewConn),
    Ended(Ended),
    Traffic(Vec<Traffic>),
    Log(u8, String),
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Verdict {
    /// This packet only; the driver asks again for the next one.
    AcceptPacket = 2,
    Accept = 3,
    Block = 5,
    /// This packet only.
    BlockPacket = 4,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Shutdown,
    Verdict(u64, Verdict),
    /// Changes the verdict of an open connection, from its next packet on.
    Update(Flow, Verdict),
    GetTraffic,
    CleanEnded,
}

impl Command {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Command::Shutdown => vec![0],
            Command::Verdict(id, verdict) => {
                let mut b = vec![1];
                b.extend(id.to_le_bytes());
                b.push(*verdict as u8);
                b
            }
            Command::Update(f, verdict) => {
                let mut b = vec![if f.local.is_ipv4() { 2 } else { 3 }, f.protocol];
                for end in [f.local, f.remote] {
                    match end.ip() { IpAddr::V4(a) => b.extend(a.octets()), IpAddr::V6(a) => b.extend(a.octets()) }
                    b.extend(end.port().to_le_bytes());
                }
                b.push(*verdict as u8);
                b
            }
            Command::GetTraffic => vec![6],
            Command::CleanEnded => vec![8],
        }
    }
}

/// Events can be split across reads, so an incomplete one is kept until the rest arrives.
#[derive(Default)]
pub struct Parser {
    pending: Vec<u8>,
}

impl Parser {
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Event>, String> {
        self.pending.extend_from_slice(data);
        let (mut at, mut events) = (0, Vec::new());
        while let Some(header) = self.pending.get(at..at + 5) {
            let kind = header[0];
            let size = u32::from_le_bytes(header[1..5].try_into().unwrap()) as usize;
            if kind > 6 || size > MAX_BODY {
                return Err(format!("unexpected message: type {kind}, {size} bytes"));
            }
            let Some(body) = self.pending.get(at + 5..at + 5 + size) else { break };
            events.push(event(kind, body).ok_or_else(|| format!("damaged message: type {kind}, {size} bytes"))?);
            at += 5 + size;
        }
        self.pending.drain(..at);
        Ok(events)
    }
}

/// None when the body is shorter than its own contents claim.
fn event(kind: u8, body: &[u8]) -> Option<Event> {
    let mut b = Body(body);
    let v6 = kind != 0 && kind % 2 == 0;
    Some(match kind {
        0 => Event::Log(b.u8()?, String::from_utf8_lossy(b.0).into_owned()),
        1 | 2 => {
            let (id, pid, inbound, protocol) = (b.u64()?, b.u64()?, b.u8()? == 1, b.u8()?);
            let flow = b.flow(protocol, v6)?;
            let at_connect = b.u8()? == 4;
            let size = b.u32()? as usize;
            Event::New(NewConn { id, pid, inbound, flow, at_connect, payload: b.take(size)?.to_vec() })
        }
        3 | 4 => {
            let (pid, inbound, protocol) = (b.u64()?, b.u8()? == 1, b.u8()?);
            Event::Ended(Ended { pid, inbound, flow: b.flow(protocol, v6)? })
        }
        _ => {
            let (protocol, count) = (b.u8()?, b.u32()?);
            let mut list = Vec::new(); // no reserve: the count is not trusted
            for _ in 0..count {
                let (local_ip, local_port) = (b.ip(v6)?, b.u16()?);
                let (remote_ip, remote_port) = (b.ip(v6)?, b.u16()?);
                let flow = Flow { protocol, local: (local_ip, local_port).into(), remote: (remote_ip, remote_port).into() };
                list.push(Traffic { flow, sent: b.u64()?, received: b.u64()? });
            }
            Event::Traffic(list)
        }
    })
}

struct Body<'a>(&'a [u8]);

impl<'a> Body<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = rest;
        Some(head)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> { self.take(N)?.try_into().ok() }
    fn u8(&mut self) -> Option<u8> { Some(self.array::<1>()?[0]) }
    fn u16(&mut self) -> Option<u16> { self.array().map(u16::from_le_bytes) }
    fn u32(&mut self) -> Option<u32> { self.array().map(u32::from_le_bytes) }
    fn u64(&mut self) -> Option<u64> { self.array().map(u64::from_le_bytes) }
    fn ip(&mut self, v6: bool) -> Option<IpAddr> {
        Some(if v6 { Ipv6Addr::from(self.array::<16>()?).into() } else { Ipv4Addr::from(self.array::<4>()?).into() })
    }
    /// Both addresses, then both ports.
    fn flow(&mut self, protocol: u8, v6: bool) -> Option<Flow> {
        let (local, remote) = (self.ip(v6)?, self.ip(v6)?);
        let (local_port, remote_port) = (self.u16()?, self.u16()?);
        Some(Flow { protocol, local: (local, local_port).into(), remote: (remote, remote_port).into() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![kind];
        m.extend((body.len() as u32).to_le_bytes());
        m.extend(body);
        m
    }

    fn new_v4(id: u64, pid: u64, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(id.to_le_bytes());
        b.extend(pid.to_le_bytes());
        b.extend([0, 6, 10, 0, 0, 2, 93, 184, 216, 34]);
        b.extend(50000u16.to_le_bytes());
        b.extend(443u16.to_le_bytes());
        b.push(4);
        b.extend((payload.len() as u32).to_le_bytes());
        b.extend(payload);
        message(1, &b)
    }

    fn flow(protocol: u8, local: &str, remote: &str) -> Flow {
        Flow { protocol, local: local.parse().unwrap(), remote: remote.parse().unwrap() }
    }

    fn ids(events: &[Event]) -> Vec<u64> {
        events.iter().filter_map(|e| if let Event::New(c) = e { Some(c.id) } else { None }).collect()
    }

    #[test]
    fn reads_ipv4_connection() {
        let got = Parser::default().push(&new_v4(7, 1234, b"")).unwrap();
        let want = NewConn {
            id: 7, pid: 1234, inbound: false, at_connect: true, payload: vec![],
            flow: flow(6, "10.0.0.2:50000", "93.184.216.34:443"),
        };
        assert_eq!(got, [Event::New(want)]);
    }

    #[test]
    fn reads_ipv6_connection() {
        let mut b = Vec::new();
        b.extend(8u64.to_le_bytes());
        b.extend(9u64.to_le_bytes());
        b.extend([1, 17]);
        b.extend("fe80::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        b.extend("2606:4700::1111".parse::<std::net::Ipv6Addr>().unwrap().octets());
        b.extend(5353u16.to_le_bytes());
        b.extend(443u16.to_le_bytes());
        b.push(3);
        b.extend(3u32.to_le_bytes());
        b.extend(b"abc");
        let want = NewConn {
            id: 8, pid: 9, inbound: true, at_connect: false, payload: b"abc".to_vec(),
            flow: flow(17, "[fe80::1]:5353", "[2606:4700::1111]:443"),
        };
        assert_eq!(Parser::default().push(&message(2, &b)).unwrap(), [Event::New(want)]);
    }

    #[test]
    fn reads_ended_v4_and_v6() {
        let mut v4 = 5u64.to_le_bytes().to_vec();
        v4.extend([0, 6, 10, 0, 0, 2, 1, 1, 1, 1]);
        v4.extend(50000u16.to_le_bytes());
        v4.extend(443u16.to_le_bytes());
        assert_eq!(v4.len(), 22);
        let mut v6 = 6u64.to_le_bytes().to_vec();
        v6.extend([1, 17]);
        v6.extend([0; 15]);
        v6.push(1);
        v6.extend([0; 15]);
        v6.push(2);
        v6.extend(1u16.to_le_bytes());
        v6.extend(2u16.to_le_bytes());
        assert_eq!(v6.len(), 46);
        let mut all = message(3, &v4);
        all.extend(message(4, &v6));
        assert_eq!(Parser::default().push(&all).unwrap(), [
            Event::Ended(Ended { pid: 5, inbound: false, flow: flow(6, "10.0.0.2:50000", "1.1.1.1:443") }),
            Event::Ended(Ended { pid: 6, inbound: true, flow: flow(17, "[::1]:1", "[::2]:2") }),
        ]);
    }

    #[test]
    fn reads_traffic_list() {
        let mut v4 = vec![6];
        v4.extend(2u32.to_le_bytes());
        for n in 1..=2u8 {
            let before = v4.len();
            v4.extend([10, 0, 0, n]);
            v4.extend(1000u16.to_le_bytes());
            v4.extend([1, 1, 1, n]);
            v4.extend(443u16.to_le_bytes());
            v4.extend((n as u64 * 10).to_le_bytes());
            v4.extend((n as u64 * 100).to_le_bytes());
            assert_eq!(v4.len() - before, 28);
        }
        let mut v6 = vec![17];
        v6.extend(1u32.to_le_bytes());
        v6.extend([0; 15]);
        v6.push(1);
        v6.extend(7u16.to_le_bytes());
        v6.extend([0; 15]);
        v6.push(2);
        v6.extend(8u16.to_le_bytes());
        v6.extend(3u64.to_le_bytes());
        v6.extend(4u64.to_le_bytes());
        assert_eq!(v6.len() - 5, 52);
        let mut all = message(5, &v4);
        all.extend(message(6, &v6));
        assert_eq!(Parser::default().push(&all).unwrap(), [
            Event::Traffic(vec![
                Traffic { flow: flow(6, "10.0.0.1:1000", "1.1.1.1:443"), sent: 10, received: 100 },
                Traffic { flow: flow(6, "10.0.0.2:1000", "1.1.1.2:443"), sent: 20, received: 200 },
            ]),
            Event::Traffic(vec![Traffic { flow: flow(17, "[::1]:7", "[::2]:8"), sent: 3, received: 4 }]),
        ]);
    }

    #[test]
    fn reads_log_lines_even_when_damaged() {
        let got = Parser::default().push(&message(0, &[5, b'h', b'i', 0xFF])).unwrap();
        assert_eq!(got, [Event::Log(5, "hi\u{FFFD}".into())]);
    }

    #[test]
    fn survives_any_split_between_reads() {
        let mut all = new_v4(1, 10, b"abc");
        all.extend(message(0, &[1, b'x']));
        all.extend(new_v4(2, 20, b""));
        for cut in 0..=all.len() {
            let mut p = Parser::default();
            let mut got = p.push(&all[..cut]).unwrap();
            got.extend(p.push(&all[cut..]).unwrap());
            assert_eq!(ids(&got), [1, 2], "cut at {cut}");
        }
    }

    #[test]
    fn rejects_garbage_instead_of_waiting_forever() {
        assert!(Parser::default().push(&[9, 1, 0, 0, 0, 0]).is_err(), "unknown type");
        assert!(Parser::default().push(&[1, 1, 0, 0, 1]).is_err(), "larger than 16 MiB");
        assert!(Parser::default().push(&[1, 2, 0, 0, 0, 0, 0]).is_err(), "too short for a connection");
        assert!(Parser::default().push(&[3, 2, 0, 0, 0, 0, 0]).is_err(), "too short for an ended connection");
        assert!(Parser::default().push(&[0, 0, 0, 0, 0]).is_err(), "log without a severity");
    }

    #[test]
    fn traffic_count_larger_than_body_is_an_error() {
        let mut b = vec![6];
        b.extend(u32::MAX.to_le_bytes());
        b.extend([0; 28]);
        assert!(Parser::default().push(&message(5, &b)).is_err());
    }

    #[test]
    fn payload_length_larger_than_body_is_an_error() {
        let mut m = new_v4(1, 1, b"abc");
        let at = m.len() - 3 - 4;
        m[at] = 4;
        assert!(Parser::default().push(&m).is_err());
    }

    #[test]
    fn commands_encode() {
        assert_eq!(Command::Shutdown.encode(), [0]);
        assert_eq!(Command::Verdict(0x0102, Verdict::Block).encode(), [1, 2, 1, 0, 0, 0, 0, 0, 0, 5]);
        assert_eq!(Command::GetTraffic.encode(), [6]);
        assert_eq!(Command::CleanEnded.encode(), [8]);
    }

    #[test]
    fn update_command_bytes() {
        let v4 = Command::Update(flow(6, "10.0.0.2:50000", "93.184.216.34:443"), Verdict::Block).encode();
        assert_eq!(v4, [2, 6, 10, 0, 0, 2, 0x50, 0xC3, 93, 184, 216, 34, 0xBB, 0x01, 5]);
        let v6 = Command::Update(flow(17, "[fe80::1]:1", "[2001:db8::2]:443"), Verdict::Accept).encode();
        let mut want = vec![3, 17, 0xFE, 0x80];
        want.extend([0; 13]);
        want.extend([1, 1, 0, 0x20, 0x01, 0x0D, 0xB8]);
        want.extend([0; 11]);
        want.extend([2, 0xBB, 0x01, 3]);
        assert_eq!((v6.len(), v6), (39, want));
    }
}
