// SPDX-License-Identifier: GPL-3.0-only
//! Messages exchanged with the driver (interface version 2.1.2).
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const ACCEPT: u8 = 3; // permanent for this connection
pub const BLOCK: u8 = 5; // permanent for this connection

#[derive(Debug, Clone, PartialEq)]
pub struct Conn {
    pub id: u64,
    pub pid: u64,
    pub inbound: bool,
    pub protocol: u8,
    pub remote: IpAddr,
    pub remote_port: u16,
    /// True when the app's connect() itself is waiting, false for a single captured packet.
    pub at_connect: bool,
}

pub fn verdict(id: u64, v: u8) -> [u8; 10] {
    let mut b = [0u8; 10];
    b[0] = 1;
    b[1..9].copy_from_slice(&id.to_le_bytes());
    b[9] = v;
    b
}

/// Events can be split across reads, so unread bytes are kept until the rest arrives.
#[derive(Default)]
pub struct Parser { buf: Vec<u8> }

impl Parser {
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Conn>, String> {
        self.buf.extend_from_slice(data);
        let (mut at, mut out) = (0, Vec::new());
        while self.buf.len() - at >= 5 {
            let kind = self.buf[at];
            let size = u32::from_le_bytes(self.buf[at + 1..at + 5].try_into().unwrap()) as usize;
            if kind > 6 || size > 16 << 20 { return Err(format!("unexpected message: type {kind}, {size} bytes")); }
            if self.buf.len() - at < 5 + size { break; }
            let body = &self.buf[at + 5..at + 5 + size];
            if kind == 1 || kind == 2 { out.push(conn(body, kind == 2)?); }
            at += 5 + size;
        }
        self.buf.drain(..at);
        Ok(out)
    }
}

fn conn(b: &[u8], v6: bool) -> Result<Conn, String> {
    let ip = if v6 { 16 } else { 4 };
    let ports = 18 + 2 * ip;
    if b.len() < ports + 5 { return Err(format!("connection message too short: {} bytes", b.len())); }
    let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    let r = &b[18 + ip..18 + 2 * ip];
    Ok(Conn {
        id: u64_at(0),
        pid: u64_at(8),
        inbound: b[16] == 1,
        protocol: b[17],
        remote: if v6 { Ipv6Addr::from(<[u8; 16]>::try_from(r).unwrap()).into() } else { Ipv4Addr::from(<[u8; 4]>::try_from(r).unwrap()).into() },
        remote_port: u16::from_le_bytes([b[ports + 2], b[ports + 3]]),
        at_connect: b[ports + 4] == 4,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(id: u64, pid: u64, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(id.to_le_bytes());
        b.extend(pid.to_le_bytes());
        b.extend([0, 6, 10, 0, 0, 2, 93, 184, 216, 34]);
        b.extend(50000u16.to_le_bytes());
        b.extend(443u16.to_le_bytes());
        b.push(4);
        b.extend((payload.len() as u32).to_le_bytes());
        b.extend(payload);
        let mut m = vec![1];
        m.extend((b.len() as u32).to_le_bytes());
        m.extend(b);
        m
    }

    #[test]
    fn reads_an_ipv4_connection() {
        let c = Parser::default().push(&v4(7, 1234, b"")).unwrap();
        assert_eq!(c, [Conn { id: 7, pid: 1234, inbound: false, protocol: 6, remote: "93.184.216.34".parse().unwrap(), remote_port: 443, at_connect: true }]);
    }

    #[test]
    fn survives_any_split_between_reads() {
        let mut all = v4(1, 10, b"abc");
        all.extend([0, 3, 0, 0, 0, 1, 2, 3]); // a log line, ignored
        all.extend(v4(2, 20, b""));
        for cut in 0..all.len() {
            let mut p = Parser::default();
            let mut got = p.push(&all[..cut]).unwrap();
            got.extend(p.push(&all[cut..]).unwrap());
            assert_eq!(got.iter().map(|c| c.id).collect::<Vec<_>>(), [1, 2], "cut at {cut}");
        }
    }

    #[test]
    fn rejects_garbage_instead_of_waiting_forever() {
        assert!(Parser::default().push(&[9, 1, 0, 0, 0, 0]).is_err());
        assert!(Parser::default().push(&[1, 2, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn verdict_layout() {
        assert_eq!(verdict(0x0102, BLOCK), [1, 2, 1, 0, 0, 0, 0, 0, 0, 5]);
    }
}
