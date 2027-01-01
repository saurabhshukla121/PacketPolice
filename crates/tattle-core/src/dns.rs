// SPDX-License-Identifier: GPL-3.0-only
//! Reads which addresses a name was answered with. The data comes from the network, and we run as
//! LocalSystem, so everything is checked and nothing is trusted.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// The name that was asked for, in lower case, even if it is an alias for another one.
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

const A: u16 = 1;
const AAAA: u16 = 28;

/// Reads a whole IP packet that comes from a DNS server.
pub fn answer_in_packet(packet: &[u8]) -> Option<Answer> {
    let udp = match packet.first()? >> 4 {
        4 if *packet.get(9)? == 17 => packet.get((packet[0] & 15) as usize * 4..)?,
        6 if *packet.get(6)? == 17 => packet.get(40..)?,
        _ => return None,
    };
    if u16_at(udp, 0)? != 53 { return None; }
    answer(udp.get(8..)?)
}

fn answer(d: &[u8]) -> Option<Answer> {
    let (flags, questions, records) = (u16_at(d, 2)?, u16_at(d, 4)?, u16_at(d, 6)?);
    if flags & 0x800F != 0x8000 || questions != 1 { return None; } // not a reply, or an error
    let (name, mut at) = name(d, 12)?;
    at += 4;
    let mut addresses = Vec::new();
    for _ in 0..records {
        at = self::name(d, at)?.1;
        let (kind, size) = (u16_at(d, at)?, u16_at(d, at + 8)? as usize);
        let data = d.get(at + 10..at + 10 + size)?;
        match kind {
            A => addresses.push(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).into()),
            AAAA => addresses.push(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).into()),
            _ => {}
        }
        at += 10 + size;
    }
    (!addresses.is_empty() && !name.is_empty()).then_some(Answer { name, addresses })
}

/// The name at `at`, and where the data after it starts.
fn name(d: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut out, mut after, mut jumps) = (String::new(), None, 0);
    loop {
        let size = *d.get(at)? as usize;
        match size {
            0 => return Some((out, after.unwrap_or(at + 1))),
            1..=63 => {
                let label = d.get(at + 1..at + 1 + size)?;
                // A dot inside a label would read like another name.
                if !label.iter().all(|b| b.is_ascii_graphic() && *b != b'.') || out.len() + size > 254 { return None; }
                if !out.is_empty() { out.push('.'); }
                out.extend(label.iter().map(|b| b.to_ascii_lowercase() as char));
                at += 1 + size;
            }
            192.. => {
                after.get_or_insert(at + 2);
                jumps += 1;
                if jumps > 32 { return None; }
                at = u16_at(d, at)? as usize & 0x3FFF;
            }
            _ => return None,
        }
    }
}

/// Reads the data of Windows' DNS client event 3008, "query completed".
pub fn answer_in_event(data: &[u8]) -> Option<Answer> {
    let (name, rest) = text(data)?;
    let status = u32::from_le_bytes(rest.get(12..16)?.try_into().ok()?); // after type u32 and options u64
    let (results, _) = text(&rest[16..])?;
    let addresses: Vec<_> = results.split(';').filter_map(|r| r.trim().parse::<IpAddr>().ok()).map(|ip| ip.to_canonical()).collect();
    let name = name.trim_end_matches('.').to_lowercase();
    (status == 0 && !addresses.is_empty() && !name.is_empty()).then_some(Answer { name, addresses })
}

/// A zero-terminated UTF-16 text, and what follows it.
fn text(data: &[u8]) -> Option<(String, &[u8])> {
    let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
    let rest = data.get(units.len() * 2 + 2..)?;
    Some((String::from_utf16_lossy(&units), rest))
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> { Some(u16::from_be_bytes(d.get(at..at + 2)?.try_into().ok()?)) }

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn name(n: &str) -> Vec<u8> {
        let mut b = Vec::new();
        for label in n.split('.') { b.push(label.len() as u8); b.extend(label.bytes()); }
        b.push(0);
        b
    }

    /// Records after the question; each is (type, data) and named by a pointer to the question.
    pub fn reply(asked: &str, kind: u16, records: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut d = vec![0x12, 0x34, 0x81, 0x80, 0, 1];
        d.extend((records.len() as u16).to_be_bytes());
        d.extend([0, 0, 0, 0]);
        d.extend(name(asked));
        d.extend(kind.to_be_bytes());
        d.extend([0, 1]);
        for (kind, data) in records {
            d.extend([0xC0, 12]);
            d.extend(kind.to_be_bytes());
            d.extend([0, 1, 0, 0, 0, 60]);
            d.extend((data.len() as u16).to_be_bytes());
            d.extend(data);
        }
        d
    }

    fn udp(data: &[u8]) -> Vec<u8> {
        let mut u = vec![0, 53, 0xC3, 0x50];
        u.extend((8 + data.len() as u16).to_be_bytes());
        u.extend([0, 0]);
        u.extend(data);
        u
    }

    pub fn packet_v4(data: &[u8]) -> Vec<u8> {
        let u = udp(data);
        let mut p = vec![0x45, 0];
        p.extend((20 + u.len() as u16).to_be_bytes());
        p.extend([0, 0, 0, 0, 64, 17, 0, 0, 1, 1, 1, 1, 10, 0, 0, 2]);
        p.extend(u);
        p
    }

    fn packet_v6(data: &[u8]) -> Vec<u8> {
        let u = udp(data);
        let mut p = vec![0x60, 0, 0, 0];
        p.extend((u.len() as u16).to_be_bytes());
        p.extend([17, 64]);
        p.extend([0; 32]);
        p.extend(u);
        p
    }

    fn answer(name: &str, addresses: &[&str]) -> Option<Answer> {
        Some(Answer { name: name.into(), addresses: addresses.iter().map(|a| a.parse().unwrap()).collect() })
    }

    #[test]
    fn reads_a_and_aaaa_answers() {
        let a = reply("www.Example.com", 1, &[(1, vec![1, 2, 3, 4]), (1, vec![1, 2, 3, 5])]);
        assert_eq!(answer_in_packet(&packet_v4(&a)), answer("www.example.com", &["1.2.3.4", "1.2.3.5"]));
        let mut six = vec![0x20, 1]; six.extend([0; 13]); six.push(9);
        let aaaa = reply("example.com", 28, &[(28, six)]);
        assert_eq!(answer_in_packet(&packet_v6(&aaaa)), answer("example.com", &["2001::9"]));
    }

    #[test]
    fn alias_chain_gives_the_asked_name() {
        let d = reply("www.example.com", 1, &[(5, name("edge.cdn.net")), (1, vec![1, 2, 3, 4])]);
        assert_eq!(answer_in_packet(&packet_v4(&d)), answer("www.example.com", &["1.2.3.4"]));
    }

    #[test]
    fn compression_loop_ends() {
        let mut d = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        d.extend([0xC0, 12, 0, 1, 0, 1]); // a question whose name points at itself
        assert_eq!(answer_in_packet(&packet_v4(&d)), None);
    }

    #[test]
    fn every_cut_off_packet_is_harmless() {
        let p = packet_v4(&reply("www.example.com", 1, &[(1, vec![1, 2, 3, 4])]));
        assert!(answer_in_packet(&p).is_some());
        for n in 0..p.len() { assert_eq!(answer_in_packet(&p[..n]), None, "{n}"); }
    }

    #[test]
    fn every_changed_byte_is_harmless() {
        for p in [packet_v4(&reply("www.example.com", 1, &[(5, name("a.net")), (1, vec![1, 2, 3, 4])])),
                  packet_v6(&reply("www.example.com", 1, &[(1, vec![1, 2, 3, 4])]))] {
            for i in 0..p.len() {
                for v in [0, 1, 0x3F, 0x40, 0x7F, 0xC0, 0xFF] {
                    let mut q = p.clone();
                    q[i] = v;
                    let _ = answer_in_packet(&q);
                }
            }
        }
    }

    #[test]
    fn question_or_error_reply_is_not_an_answer() {
        let good = reply("example.com", 1, &[(1, vec![1, 2, 3, 4])]);
        let (mut question, mut error) = (good.clone(), good.clone());
        question[2] = 0x01;
        error[3] = 0x83;
        assert_eq!(answer_in_packet(&packet_v4(&question)), None);
        assert_eq!(answer_in_packet(&packet_v4(&error)), None);
        assert_eq!(answer_in_packet(&packet_v4(&reply("example.com", 1, &[]))), None, "no address");
        let mut other_port = packet_v4(&good);
        other_port[21] = 54;
        assert_eq!(answer_in_packet(&other_port), None);
    }

    #[test]
    fn a_dot_inside_a_label_cannot_fake_another_name() {
        let mut d = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        d.push(8); d.extend(b"good.com"); d.push(0);
        d.extend([0, 1, 0, 1, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert_eq!(answer_in_packet(&packet_v4(&d)), None);
    }

    fn event(name: &str, status: u32, results: &str) -> Vec<u8> {
        let wide = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        let mut d = wide(name);
        d.extend(1u32.to_le_bytes());
        d.extend(0u64.to_le_bytes());
        d.extend(status.to_le_bytes());
        d.extend(wide(results));
        d
    }

    #[test]
    fn reads_event_3008() {
        let d = event("WWW.example.com", 0, "93.184.216.34;::ffff:1.1.1.1;type: 5 x.example.net;2001:db8::1;");
        assert_eq!(answer_in_event(&d), answer("www.example.com", &["93.184.216.34", "1.1.1.1", "2001:db8::1"]));
        assert_eq!(answer_in_event(&event("example.com", 9003, "")), None, "no such name");
        for n in 0..d.len() - 2 { assert_eq!(answer_in_event(&d[..n]), None, "{n}"); }
    }
}
