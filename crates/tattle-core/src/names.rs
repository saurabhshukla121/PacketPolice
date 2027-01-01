// SPDX-License-Identifier: GPL-3.0-only
//! Which server name belongs to an address. One address can serve many names.
use crate::dns::Answer;
use crate::rule::same_program_path;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

const MAX_ADDRESSES: usize = 50_000;
const MAX_LOOKUPS: usize = 32;

#[derive(Default)]
pub struct Names(HashMap<IpAddr, Vec<Lookup>>);

struct Lookup { name: String, program: Option<String>, at: Duration }

impl Names {
    /// `program` is the one that asked, if known.
    pub fn learn(&mut self, a: &Answer, program: Option<&str>, now: Duration) {
        let program = program.map(same_program_path);
        for ip in &a.addresses {
            let ip = ip.to_canonical();
            if self.0.len() >= MAX_ADDRESSES && !self.0.contains_key(&ip) { self.make_room(); }
            let lookups = self.0.entry(ip).or_default();
            // The latest stays last.
            lookups.retain(|l| l.name != a.name || l.program != program);
            if lookups.len() == MAX_LOOKUPS { lookups.remove(0); }
            lookups.push(Lookup { name: a.name.clone(), program: program.clone(), at: now });
        }
    }

    /// The latest name this program asked for, or else the latest anyone asked for.
    pub fn find(&self, ip: IpAddr, program: Option<&str>) -> Option<&str> {
        let lookups = self.0.get(&ip.to_canonical())?;
        let program = program.map(same_program_path);
        let own = lookups.iter().rev().find(|l| program.is_some() && l.program == program);
        own.or(lookups.last()).map(|l| l.name.as_str())
    }

    /// Drops the oldest tenth at once, because finding the oldest means looking at all.
    fn make_room(&mut self) {
        let latest = |l: &Vec<Lookup>| l.last().map_or(Duration::ZERO, |l| l.at);
        let mut times: Vec<_> = self.0.values().map(latest).collect();
        let (_, limit, _) = times.select_nth_unstable(MAX_ADDRESSES / 10);
        let limit = *limit;
        self.0.retain(|_, l| latest(l) > limit);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: &str = "1.2.3.4";
    fn s(n: u64) -> Duration { Duration::from_secs(n) }
    fn ip(text: &str) -> IpAddr { text.parse().unwrap() }
    fn answer(name: &str, address: &str) -> Answer { Answer { name: name.into(), addresses: vec![ip(address)] } }

    #[test]
    fn own_lookup_beats_a_newer_one_by_another_program() {
        let mut n = Names::default();
        n.learn(&answer("mine.com", IP), Some(r"C:\a\app-1.0\a.exe"), s(1));
        n.learn(&answer("theirs.com", IP), Some(r"C:\b.exe"), s(2));
        n.learn(&answer("anyone.com", IP), None, s(3));
        assert_eq!(n.find(ip(IP), Some(r"c:\a\app-1.1\A.exe")), Some("mine.com"), "also after an update");
        assert_eq!(n.find(ip(IP), Some(r"C:\b.exe")), Some("theirs.com"));
    }

    #[test]
    fn newest_lookup_wins_without_an_own_one() {
        let mut n = Names::default();
        n.learn(&answer("new.com", IP), None, s(1));
        n.learn(&answer("old.com", IP), Some(r"C:\b.exe"), s(2));
        n.learn(&answer("new.com", IP), None, s(3)); // asked again
        for program in [None, Some(r"C:\other.exe")] { assert_eq!(n.find(ip(IP), program), Some("new.com")); }
        assert_eq!(n.find(ip("9.9.9.9"), None), None);
    }

    #[test]
    fn mapped_addresses_are_the_same() {
        let mut n = Names::default();
        n.learn(&answer("x.com", "::ffff:1.2.3.4"), None, s(1));
        assert_eq!(n.find(ip(IP), None), Some("x.com"));
    }

    #[test]
    fn store_stays_within_its_limits() {
        let mut n = Names::default();
        for i in 0..MAX_ADDRESSES as u32 + 1000 {
            n.learn(&answer("x.com", &std::net::Ipv4Addr::from(i).to_string()), None, s(i as u64));
        }
        assert!(n.0.len() <= MAX_ADDRESSES);
        assert_eq!(n.find(ip("0.0.0.1"), None), None, "the oldest went");
        assert!(n.find(std::net::Ipv4Addr::from(MAX_ADDRESSES as u32 + 999).into(), None).is_some());
        for i in 0..100 { n.learn(&answer(&format!("{i}.com"), IP), None, s(1_000_000 + i)); }
        assert!(n.0[&ip(IP)].len() <= MAX_LOOKUPS);
        assert_eq!(n.find(ip(IP), None), Some("99.com"));
    }
}
