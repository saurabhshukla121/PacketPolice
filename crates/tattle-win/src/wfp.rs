// SPDX-License-Identifier: GPL-3.0-only
//! Blocks that Windows itself keeps up while Tattle cannot.
//! None of them is persistent, so a restart of Windows always removes them.
use crate::clock::at_most;
use crate::data::DataDir;
use crate::wide;
use std::io;
use std::net::IpAddr;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use tattle_core::fallback::Filter;
use tattle_core::rule::{Direction, Protocol};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

const PROVIDER: GUID = GUID::from_u128(0x507b7bc8_b3b5_4b36_9ffd_24509c020248);
const SUBLAYER: GUID = GUID::from_u128(0x1819507b_b96b_4d17_9fb6_42d3c6f48902);

/// Giving the internet back comes before blocking.
const PATIENCE: Duration = Duration::from_millis(500);

/// Where Windows asks whether a connection is allowed.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Layer { out: bool, v4: bool }

const LAYERS: [(Layer, GUID); 4] = [
    (Layer { out: true, v4: true }, FWPM_LAYER_ALE_AUTH_CONNECT_V4),
    (Layer { out: true, v4: false }, FWPM_LAYER_ALE_AUTH_CONNECT_V6),
    (Layer { out: false, v4: true }, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
    (Layer { out: false, v4: false }, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
];

/// Windows takes those of the same kind as alternatives and wants one of each kind to fit.
#[derive(Debug, Clone, PartialEq)]
enum Condition {
    Protocol(u8),
    Remote((IpAddr, u8)),
    Port { remote: bool, from: u16, to: u16 },
    Program(Vec<u8>),
}

/// Everything but the program. None if the filter cannot fit anything at this layer.
fn conditions(f: &Filter, l: Layer) -> Option<Vec<Condition>> {
    if f.direction.is_some_and(|d| (d == Direction::Out) != l.out) { return None; }
    let protocols = match (f.protocol, f.ports) {
        (None, None) => vec![],
        // Windows treats the type of an ICMP message as a port.
        (None, Some(_)) => vec![6, 17],
        (Some(Protocol::Tcp), _) => vec![6],
        (Some(Protocol::Udp), _) => vec![17],
        (Some(_), Some(_)) => return None,
        (Some(Protocol::Icmp), None) => vec![if l.v4 { 1 } else { 58 }],
        (Some(Protocol::Other(n)), None) => vec![n],
    };
    let mut all: Vec<_> = protocols.into_iter().map(Condition::Protocol).collect();
    let remote = f.remote.iter().filter(|(ip, _)| ip.is_ipv4() == l.v4).map(|r| Condition::Remote(*r));
    all.extend(remote);
    if !f.remote.is_empty() && !all.iter().any(|c| matches!(c, Condition::Remote(_))) { return None; }
    if let Some((from, to)) = f.ports { all.push(Condition::Port { remote: l.out, from, to }); }
    Some(all)
}

/// Windows' own name for a program file. None if there is no such file, and then it cannot run either.
fn app_id(path: &str) -> Option<Vec<u8>> {
    let path = path.replace("%SystemRoot%", &std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
    let mut blob: *mut FWP_BYTE_BLOB = null_mut();
    unsafe {
        if FwpmGetAppIdFromFileName0(wide(path).as_ptr(), &mut blob) != 0 || blob.is_null() { return None; }
        let id = std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec();
        FwpmFreeMemory0(&mut blob as *mut _ as _);
        Some(id)
    }
}

fn check(code: u32) -> io::Result<()> { if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) } }

/// All or nothing: without [`Change::commit`], Windows forgets everything when this is dropped.
struct Change(HANDLE);

impl Change {
    fn begin() -> io::Result<Self> {
        // A late change could undo what the next service does, so it must not wait for long.
        let session = FWPM_SESSION0 { txnWaitTimeoutInMSec: 400, ..unsafe { std::mem::zeroed() } };
        let mut engine = null_mut();
        check(unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) })?;
        let change = Self(engine);
        check(unsafe { FwpmTransactionBegin0(engine, 0) })?;
        Ok(change)
    }

    fn commit(self) -> io::Result<()> { check(unsafe { FwpmTransactionCommit0(self.0) }) }

    /// Numbers of the filters that belong to us.
    fn ours(&self) -> io::Result<Vec<u64>> {
        let (mut list, mut ours) = (null_mut(), vec![]);
        unsafe {
            check(FwpmFilterCreateEnumHandle0(self.0, null(), &mut list))?;
            let result = loop {
                let (mut found, mut count) = (null_mut(), 0);
                if let Err(e) = check(FwpmFilterEnum0(self.0, list, 500, &mut found, &mut count)) { break Err(e); }
                for i in 0..count as usize {
                    let f = &**found.add(i);
                    if !f.providerKey.is_null() && same(&*f.providerKey, &PROVIDER) { ours.push(f.filterId); }
                }
                FwpmFreeMemory0(&mut found as *mut _ as _);
                if count < 500 { break Ok(()); }
            };
            FwpmFilterDestroyEnumHandle0(self.0, list);
            result?;
        }
        Ok(ours)
    }

    fn remove_ours(&self) -> io::Result<()> {
        let gone = |code: u32, missing: i32| if code == missing as u32 { Ok(()) } else { check(code) };
        unsafe {
            for id in self.ours()? { gone(FwpmFilterDeleteById0(self.0, id), FWP_E_FILTER_NOT_FOUND)?; }
            gone(FwpmSubLayerDeleteByKey0(self.0, &SUBLAYER), FWP_E_SUBLAYER_NOT_FOUND)?;
            gone(FwpmProviderDeleteByKey0(self.0, &PROVIDER), FWP_E_PROVIDER_NOT_FOUND)
        }
    }

    fn add_ours(&self) -> io::Result<()> {
        let (mut name, mut key) = (wide("Tattle"), PROVIDER);
        let shown = FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() };
        unsafe {
            let provider = FWPM_PROVIDER0 { providerKey: PROVIDER, displayData: shown, ..std::mem::zeroed() };
            check(FwpmProviderAdd0(self.0, &provider, null_mut()))?;
            let sublayer = FWPM_SUBLAYER0 { subLayerKey: SUBLAYER, displayData: shown, providerKey: &mut key, weight: u16::MAX, ..std::mem::zeroed() };
            check(FwpmSubLayerAdd0(self.0, &sublayer, null_mut()))
        }
    }

    fn add(&self, layer: GUID, block: bool, mut weight: u64, conditions: &[Condition]) -> io::Result<()> {
        // Windows gets pointers into this, so it must not move until the call is done.
        let mut parts: Vec<Box<Part>> = conditions.iter().map(|c| Box::new(Part::of(c))).collect();
        let mut raw: Vec<_> = parts.iter_mut().zip(conditions).map(|(p, c)| p.condition(c)).collect();
        let (mut name, mut key) = (wide(if block { "Tattle: block" } else { "Tattle: allow" }), PROVIDER);
        let filter = unsafe { FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() },
            providerKey: &mut key,
            layerKey: layer,
            subLayerKey: SUBLAYER,
            weight: FWP_VALUE0 { r#type: FWP_UINT64, Anonymous: FWP_VALUE0_0 { uint64: &mut weight } },
            numFilterConditions: raw.len() as u32,
            filterCondition: raw.as_mut_ptr(),
            action: FWPM_ACTION0 { r#type: if block { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT }, ..std::mem::zeroed() },
            ..std::mem::zeroed()
        } };
        check(unsafe { FwpmFilterAdd0(self.0, &filter, null_mut(), null_mut()) })
    }
}

impl Drop for Change {
    fn drop(&mut self) { unsafe { FwpmEngineClose0(self.0); } }
}

fn same(a: &GUID, b: &GUID) -> bool { (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4) }

/// What a condition points to.
enum Part {
    None,
    V4(FWP_V4_ADDR_AND_MASK),
    V6(FWP_V6_ADDR_AND_MASK),
    Ports(FWP_RANGE0),
    Blob(FWP_BYTE_BLOB),
}

impl Part {
    fn of(c: &Condition) -> Self {
        let port = |p| FWP_VALUE0 { r#type: FWP_UINT16, Anonymous: FWP_VALUE0_0 { uint16: p } };
        match c {
            Condition::Protocol(_) => Part::None,
            Condition::Remote((IpAddr::V4(ip), bits)) => Part::V4(FWP_V4_ADDR_AND_MASK {
                addr: ip.to_bits(), mask: u32::MAX.checked_shl(32 - *bits as u32).unwrap_or(0),
            }),
            Condition::Remote((IpAddr::V6(ip), bits)) => Part::V6(FWP_V6_ADDR_AND_MASK { addr: ip.octets(), prefixLength: *bits }),
            Condition::Port { from, to, .. } => Part::Ports(FWP_RANGE0 { valueLow: port(*from), valueHigh: port(*to) }),
            // Windows only reads it.
            Condition::Program(id) => Part::Blob(FWP_BYTE_BLOB { size: id.len() as u32, data: id.as_ptr() as _ }),
        }
    }

    fn condition(&mut self, c: &Condition) -> FWPM_FILTER_CONDITION0 {
        use FWP_CONDITION_VALUE0_0 as Value;
        let (field, compare, r#type, value) = match (c, self) {
            (Condition::Port { remote, .. }, Part::Ports(r)) => (
                if *remote { FWPM_CONDITION_IP_REMOTE_PORT } else { FWPM_CONDITION_IP_LOCAL_PORT },
                FWP_MATCH_RANGE, FWP_RANGE_TYPE, Value { rangeValue: r }),
            (_, Part::V4(a)) => (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK, Value { v4AddrMask: a }),
            (_, Part::V6(a)) => (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK, Value { v6AddrMask: a }),
            (_, Part::Blob(b)) => (FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE, Value { byteBlob: b }),
            (Condition::Protocol(n), _) => (FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8, Value { uint8: *n }),
            _ => unreachable!("every condition has its own part"),
        };
        FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: compare, conditionValue: FWP_CONDITION_VALUE0 { r#type, Anonymous: value } }
    }
}

/// Replaces our filters by these, strongest first. After `by`, nothing changes any more.
fn apply(filters: &[Filter], by: Instant) -> io::Result<()> {
    // Looking up files can take a while, so it comes before the change.
    let ready: Vec<_> = filters.iter().enumerate().filter_map(|(i, f)| {
        let program = match &f.program { Some(path) => vec![Condition::Program(app_id(path)?)], None => vec![] };
        Some(((filters.len() - i) as u64, f, program))
    }).collect();
    let in_time = || if Instant::now() < by { Ok(()) } else { Err(io::Error::from(io::ErrorKind::TimedOut)) };
    in_time()?;
    let change = Change::begin()?;
    change.remove_ours()?;
    if !ready.is_empty() { change.add_ours()?; }
    for (weight, f, program) in ready {
        for (layer, key) in LAYERS {
            let Some(mut all) = conditions(f, layer) else { continue };
            all.extend(program.iter().cloned());
            change.add(key, f.block, weight, &all)?;
        }
    }
    in_time()?; // or the next service could find them after it removed ours
    change.commit()
}

/// Removes everything of ours.
pub fn remove() -> io::Result<()> {
    let change = Change::begin()?;
    change.remove_ours()?;
    change.commit()
}

/// How many filters of ours Windows has.
pub fn count() -> io::Result<usize> { Change::begin()?.ours().map(|all| all.len()) }

/// Applies the blocks the service saved last, if that is quick. Returns what to log.
pub fn apply_saved(data: &DataDir) -> String {
    let data = data.clone();
    let done = at_most(PATIENCE, move || {
        let filters = data.read_blocks()?;
        apply(&filters, Instant::now() + PATIENCE).map_err(|e| e.to_string()).map(|()| filters.len())
    });
    match done {
        None => "the permanent blocks took too long to apply".into(),
        Some(Err(e)) => format!("the permanent blocks could not be applied: {e}"),
        Some(Ok(n)) => format!("{n} filters keep the permanent blocks"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tattle_core::rule::Direction;

    fn block() -> Filter { Filter { block: true, program: None, remote: vec![], ports: None, protocol: None, direction: None } }
    const ALL: [Layer; 4] = [Layer { out: true, v4: true }, Layer { out: true, v4: false }, Layer { out: false, v4: true }, Layer { out: false, v4: false }];
    fn of(f: &Filter) -> Vec<Option<Vec<Condition>>> { ALL.iter().map(|l| conditions(f, *l)).collect() }

    #[test]
    fn plain_block_fits_everything() { assert_eq!(of(&block()), vec![Some(vec![]); 4]); }

    #[test]
    fn direction_picks_the_layers() {
        let used = |d| of(&Filter { direction: Some(d), ..block() }).iter().map(Option::is_some).collect::<Vec<_>>();
        assert_eq!(used(Direction::Out), [true, true, false, false]);
        assert_eq!(used(Direction::In), [false, false, true, true]);
    }

    #[test]
    fn addresses_go_to_the_layers_of_their_kind() {
        let (four, six) = (("10.0.0.0".parse().unwrap(), 8), ("fc00::".parse().unwrap(), 7));
        let got = of(&Filter { remote: vec![four, six], ..block() });
        for (l, c) in ALL.iter().zip(got) { assert_eq!(c, Some(vec![Condition::Remote(if l.v4 { four } else { six })])); }
        assert_eq!(of(&Filter { remote: vec![four], ..block() })[1], None, "no address left must not mean every address");
    }

    #[test]
    fn ports_are_those_of_the_serving_side() {
        let got = of(&Filter { ports: Some((80, 90)), protocol: Some(Protocol::Tcp), ..block() });
        for (l, c) in ALL.iter().zip(got) { assert_eq!(c.unwrap(), [Condition::Protocol(6), Condition::Port { remote: l.out, from: 80, to: 90 }]); }
        let any = of(&Filter { ports: Some((8, 8)), ..block() }).remove(0).unwrap();
        assert_eq!(any[..2], [Condition::Protocol(6), Condition::Protocol(17)], "or ICMP type 8 would count as port 8");
    }

    #[test]
    fn icmp_has_two_numbers() {
        let got = of(&Filter { protocol: Some(Protocol::Icmp), ..block() });
        for (l, c) in ALL.iter().zip(got) { assert_eq!(c.unwrap(), [Condition::Protocol(if l.v4 { 1 } else { 58 })]); }
    }

    #[test]
    fn windows_knows_programs_by_their_device_path() {
        let id = app_id(r"%SystemRoot%\System32\svchost.exe").unwrap();
        let text = String::from_utf16_lossy(&id.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>());
        assert!(text.starts_with(r"\device\") && text.trim_end_matches('\0').ends_with(r"\windows\system32\svchost.exe"), "{text}");
        assert!(app_id(r"C:\missing\x.exe").is_none());
    }

    #[test]
    fn late_blocks_are_not_applied() {
        assert_eq!(apply(&[], Instant::now()).unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    /// Applying nothing changes nothing, and without administrator rights it is refused.
    #[test]
    fn refused_change_is_an_error_not_a_crash() {
        for r in [apply(&[], Instant::now() + PATIENCE), remove(), count().map(|n| assert_eq!(n, 0))] { if let Err(e) = r { assert_eq!(e.raw_os_error(), Some(5), "{e}"); } }
    }
}
