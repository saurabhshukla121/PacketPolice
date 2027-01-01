// SPDX-License-Identifier: GPL-3.0-only
//! Which server name belongs to an address. One address can serve many names.
use crate::dns::Answer;
use crate::rule::same_program_path;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

const MAX_ADDRESSES: usize = 50_000;
const MAX_LOOKUPS: usize = 32;
/// Windows tells within this time who asked.
const TOLD: Duration = Duration::from_secs(2);

#[derive(Default)]
pub struct Names(HashMap<IpAddr, Vec<Lookup>>);

#[derive(Debug, PartialEq)]
pub struct Found<'a> {
    pub name: &'a str,
    /// When the program itself asked for it. None if only others did.
    pub own: Option<Duration>,
    /// Somebody has just asked Windows for another name of this address. It may have been this program.
    pub doubted: bool,
}

struct Lookup { name: String, program: Option<String>, at: Duration }

impl Names {
    /// `program` is the one that asked at that time, if known.
    pub fn learn(&mut self, a: &Answer, program: Option<&str>, at: Duration) {
        let program = program.map(same_program_path);
        for ip in &a.addresses {
            let ip = ip.to_canonical();
            if self.0.len() >= MAX_ADDRESSES && !self.0.contains_key(&ip) { self.make_room(); }
            let lookups = self.0.entry(ip).or_default();
            // A repeated lookup replaces the older one, unless a connection in between may still need that.
            lookups.retain(|l| l.name != a.name || l.program != program || l.at + TOLD > at);
            if lookups.len() == MAX_LOOKUPS { lookups.remove(0); }
            let place = lookups.partition_point(|l| l.at <= at);
            lookups.insert(place, Lookup { name: a.name.clone(), program: program.clone(), at });
        }
    }

    /// The latest name this program asked for until then, or else the latest anyone asked for.
    pub fn find(&self, ip: IpAddr, program: Option<&str>, by: Duration) -> Option<Found<'_>> {
        let lookups = self.0.get(&ip.to_canonical())?;
        let lookups = &lookups[..lookups.partition_point(|l| l.at <= by)];
        let program = program.map(same_program_path);
        let own = lookups.iter().rev().find(|l| program.is_some() && l.program == program);
        let doubted = own.is_some_and(|own| lookups.iter().rev().take_while(|l| l.at > own.at && l.at + TOLD > by)
            .any(|l| l.program.is_none() && l.name != own.name));
        own.or(lookups.last()).map(|l| Found { name: &l.name, own: own.map(|l| l.at), doubted })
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
    /// The name in use at second `by`.
    fn name<'a>(n: &'a Names, program: Option<&str>, by: u64) -> Option<&'a str> { n.find(ip(IP), program, s(by)).map(|f| f.name) }
    fn answer(name: &str, address: &str) -> Answer { Answer { name: name.into(), addresses: vec![ip(address)] } }

    #[test]
    fn own_lookup_beats_a_newer_one_by_another_program() {
        let mut n = Names::default();
        n.learn(&answer("mine.com", IP), Some(r"C:\a\app-1.0\a.exe"), s(1));
        n.learn(&answer("theirs.com", IP), Some(r"C:\b.exe"), s(2));
        n.learn(&answer("anyone.com", IP), None, s(3));
        assert_eq!(name(&n, Some(r"c:\a\app-1.1\A.exe"), 9), Some("mine.com"), "also after an update");
        assert_eq!(name(&n, Some(r"C:\b.exe"), 9), Some("theirs.com"));
    }

    #[test]
    fn another_name_asked_of_windows_just_now_raises_doubt() {
        let (me, mut n) = (Some(r"C:\a.exe"), Names::default());
        n.learn(&answer("old.com", IP), me, s(1));
        n.learn(&answer("theirs.com", IP), Some(r"C:\b.exe"), s(10));
        let doubted = |n: &Names, by| n.find(ip(IP), me, s(by)).unwrap().doubted;
        assert!(!doubted(&n, 10), "another program asked");
        n.learn(&answer("old.com", IP), None, s(20));
        assert!(!doubted(&n, 20), "the same name");
        n.learn(&answer("new.com", IP), None, s(30));
        assert!(!doubted(&n, 29), "not asked yet");
        assert!(doubted(&n, 31));
        assert!(!doubted(&n, 33), "Windows would have told us by now");
        assert!(!n.find(ip(IP), None, s(31)).unwrap().doubted, "the newest is the best guess");
        n.learn(&answer("new.com", IP), me, s(30)); // it was this program
        assert_eq!(n.find(ip(IP), me, s(31)), Some(Found { name: "new.com", own: Some(s(30)), doubted: false }));
    }

    #[test]
    fn later_lookups_do_not_name_earlier_connections() {
        let (me, mut n) = (Some(r"C:\a.exe"), Names::default());
        n.learn(&answer("first.com", IP), me, s(1));
        n.learn(&answer("second.com", IP), me, s(5));
        n.learn(&answer("third.com", IP), me, s(3)); // Windows told us late
        n.learn(&answer("second.com", IP), me, s(6)); // asked again
        for (by, want) in [(0, None), (2, Some("first.com")), (4, Some("third.com")), (5, Some("second.com")), (9, Some("second.com"))] {
            assert_eq!(name(&n, me, by), want, "at second {by}");
        }
    }

    #[test]
    fn newest_lookup_wins_without_an_own_one() {
        let mut n = Names::default();
        n.learn(&answer("new.com", IP), None, s(1));
        n.learn(&answer("old.com", IP), Some(r"C:\b.exe"), s(2));
        n.learn(&answer("new.com", IP), None, s(3)); // asked again
        for program in [None, Some(r"C:\other.exe")] { assert_eq!(name(&n, program, 9), Some("new.com")); }
        assert_eq!(n.find(ip("9.9.9.9"), None, s(9)), None);
    }

    #[test]
    fn mapped_addresses_are_the_same() {
        let mut n = Names::default();
        n.learn(&answer("x.com", "::ffff:1.2.3.4"), None, s(1));
        assert_eq!(name(&n, None, 9), Some("x.com"));
    }

    #[test]
    fn store_stays_within_its_limits() {
        let mut n = Names::default();
        for i in 0..MAX_ADDRESSES as u32 + 1000 {
            n.learn(&answer("x.com", &std::net::Ipv4Addr::from(i).to_string()), None, s(i as u64));
        }
        assert!(n.0.len() <= MAX_ADDRESSES);
        assert_eq!(n.find(ip("0.0.0.1"), None, Duration::MAX), None, "the oldest went");
        assert!(n.find(std::net::Ipv4Addr::from(MAX_ADDRESSES as u32 + 999).into(), None, Duration::MAX).is_some());
        for i in 0..100 { n.learn(&answer(&format!("{i}.com"), IP), None, s(1_000_000 + i)); }
        assert!(n.0[&ip(IP)].len() <= MAX_LOOKUPS);
        assert_eq!(name(&n, None, 2_000_000), Some("99.com"));
    }
}
