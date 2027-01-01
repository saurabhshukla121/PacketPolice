// SPDX-License-Identifier: GPL-3.0-only
//! Which program a connection belongs to.
use crate::clock::{Opened, ProcId};
use crate::wide;
use std::ffi::c_void;
use std::mem::{size_of, size_of_val};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr::{null, null_mut};
use tattle_core::message::Flow;
use tattle_core::rule::same_program_path;
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_LISTEN,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Storage::Packaging::Appx::{GetPackageFamilyName, GetPackagesByPackageFamily};
use windows_sys::Win32::System::ProcessStatus::K32EnumProcesses;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{
    QueryFullProcessImageNameW, PROCESS_BASIC_INFORMATION, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Windows itself, which for example connects to shared folders. It has no file.
pub const SYSTEM: &str = "System";
const SYSTEM_PID: u32 = 4;

#[derive(Debug, Clone, PartialEq)]
pub struct Process {
    pub id: ProcId,
    pub path: String,
    /// The family name of a Store app.
    pub package: Option<String>,
    pub parent: Option<ProcId>,
}

/// None if there is no such running process. Does not touch the disk.
pub fn process(pid: u32) -> Option<Process> {
    let p = Opened::open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    if !p.running() { return None; }
    let id = ProcId { pid, started: p.started()? };
    let path = path(p.0).or_else(|| (pid == SYSTEM_PID).then(|| SYSTEM.into()))?;
    Some(Process { id, path, package: package(p.0), parent: real_parent(id.started, parent(p.0).and_then(ProcId::of)) })
}

/// Where the file of a running program is now.
pub(crate) fn path_of(id: ProcId) -> Option<String> {
    let p = Opened::open(id.pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    path(p.0).filter(|_| p.started() == Some(id.started))
}

fn path(process: HANDLE) -> Option<String> {
    let mut text = [0u16; 32768];
    let mut size = text.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, text.as_mut_ptr(), &mut size) } != 0;
    ok.then(|| String::from_utf16_lossy(&text[..size as usize]))
}

fn package(process: HANDLE) -> Option<String> {
    let mut text = [0u16; 256];
    let mut size = text.len() as u32; // with the final zero
    let ok = unsafe { GetPackageFamilyName(process, &mut size, text.as_mut_ptr()) } == 0;
    (ok && size > 1).then(|| String::from_utf16_lossy(&text[..size as usize - 1]))
}

fn parent(process: HANDLE) -> Option<u32> {
    let mut info: PROCESS_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let status = unsafe {
        NtQueryInformationProcess(process, ProcessBasicInformation, (&raw mut info).cast(), size_of_val(&info) as u32, null_mut())
    };
    (status == 0).then_some(info.InheritedFromUniqueProcessId as u32)
}

/// Windows records only the number of the parent, which may belong to a newer process by now.
fn real_parent(started: u64, parent: Option<ProcId>) -> Option<ProcId> { parent.filter(|p| p.started <= started) }

const SHELLS: [&str; 6] = ["cmd.exe", "powershell.exe", "pwsh.exe", "conhost.exe", "openconsole.exe", "bash.exe"];
/// Nearly everything is started by these, so they say nothing.
const DESKTOP: [&str; 4] = ["explorer.exe", "services.exe", "svchost.exe", "wininit.exe"];

/// The nearest other program that led to this one, seen through shells.
pub fn started_by(p: &Process) -> Option<Process> { first_other(p, |id| process(id.pid).filter(|q| q.id == id)) }

fn first_other(p: &Process, find: impl Fn(ProcId) -> Option<Process>) -> Option<Process> {
    let own = same_program_path(&p.path);
    let mut next = p.parent;
    for _ in 0..64 {
        let q = find(next?)?;
        let path = same_program_path(&q.path);
        let name = path.rsplit('\\').next().unwrap_or_default();
        if DESKTOP.contains(&name) { return None; }
        if path != own && !SHELLS.contains(&name) { return Some(q); }
        next = q.parent;
    }
    None
}

/// The Windows services that run in this process. Asks the service manager, which may take a while.
pub fn services_of(pid: u32) -> Vec<String> {
    running_services().into_iter().filter(|(p, _)| *p == pid).map(|(_, name)| name).collect()
}

fn running_services() -> Vec<(u32, String)> {
    let mut found = Vec::new();
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE);
        if manager.is_null() { return found; }
        let mut buffer = vec![0u64; 32 * 1024]; // the most Windows fills at once
        let mut resume = 0;
        loop {
            let (mut needed, mut count) = (0, 0);
            let ok = EnumServicesStatusExW(manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, buffer.as_mut_ptr().cast(),
                size_of_val(&buffer[..]) as u32, &mut needed, &mut count, &mut resume, null()) != 0;
            let more = !ok && GetLastError() == ERROR_MORE_DATA;
            if !ok && !more { break; }
            for s in std::slice::from_raw_parts(buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count as usize) {
                let status = &s.ServiceStatusProcess;
                found.push((status.dwProcessId, service_name(&text_at(s.lpServiceName), status.dwServiceType & PER_USER != 0)));
            }
            if !more || count == 0 { break; }
        }
        CloseServiceHandle(manager);
    }
    found
}

const PER_USER: u32 = 0x80;

/// Windows adds a different number to services of a user at each sign-in.
fn service_name(name: &str, per_user: bool) -> String {
    match name.rsplit_once('_') {
        Some((plain, number)) if per_user && number.bytes().all(|b| b.is_ascii_hexdigit()) => plain.into(),
        _ => name.into(),
    }
}

unsafe fn text_at(p: *const u16) -> String {
    let size = (0..).take_while(|i| *p.add(*i) != 0).count();
    String::from_utf16_lossy(std::slice::from_raw_parts(p, size))
}

/// Windows' lists of open ports.
#[derive(Default)]
pub struct Sockets { tcp: Vec<Socket>, udp: Vec<Socket> }

impl Sockets {
    pub fn now() -> Self { Self { tcp: tcp_sockets(), udp: udp_sockets() } }

    /// The process that holds our end of a connection.
    pub fn owner_of(&self, flow: &Flow) -> Option<u32> {
        let sockets = match flow.protocol { 6 => &self.tcp, 17 => &self.udp, _ => return None };
        let plain = |a: SocketAddr| (a.ip().to_canonical(), a.port());
        let (local, remote) = (plain(flow.local), plain(flow.remote));
        sockets.iter().filter_map(|s| {
            if s.pid == 0 || s.local.port() != local.1 { return None; }
            let ip = plain(s.local).0;
            let fit = match s.remote {
                Some(far) if ip == local.0 && plain(far) == remote => 4,
                Some(_) => return None,
                None if ip == local.0 => 3,
                None if ip.is_unspecified() && ip.is_ipv4() == local.0.is_ipv4() => 2,
                None if ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) => 1, // can serve IPv4 as well
                None => return None,
            };
            Some((fit, s.pid))
        }).max_by_key(|(fit, _)| *fit).map(|(_, pid)| pid)
    }
}

/// The numbers of all running processes.
pub fn all_processes() -> Vec<u32> {
    let mut all = vec![0u32; 16 * 1024];
    let mut size = 0;
    let ok = unsafe { K32EnumProcesses(all.as_mut_ptr(), size_of_val(&all[..]) as u32, &mut size) } != 0;
    all.truncate(if ok { size as usize / 4 } else { 0 });
    all
}

/// `remote` is None for a socket that takes packets from anywhere.
struct Socket { local: SocketAddr, remote: Option<SocketAddr>, pid: u32 }

fn tcp_sockets() -> Vec<Socket> {
    let read = |family: u16| move |data: *mut c_void, size: *mut u32| unsafe {
        GetExtendedTcpTable(data, size, 0, family as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    };
    let listens = |state: u32| state == MIB_TCP_STATE_LISTEN as u32;
    let mut all: Vec<_> = rows::<MIB_TCPROW_OWNER_PID>(read(AF_INET)).into_iter().map(|r| Socket {
        local: v4(r.dwLocalAddr, r.dwLocalPort), pid: r.dwOwningPid,
        remote: (!listens(r.dwState)).then(|| v4(r.dwRemoteAddr, r.dwRemotePort)),
    }).collect();
    all.extend(rows::<MIB_TCP6ROW_OWNER_PID>(read(AF_INET6)).into_iter().map(|r| Socket {
        local: v6(r.ucLocalAddr, r.dwLocalPort), pid: r.dwOwningPid,
        remote: (!listens(r.dwState)).then(|| v6(r.ucRemoteAddr, r.dwRemotePort)),
    }));
    all
}

fn udp_sockets() -> Vec<Socket> {
    let read = |family: u16| move |data: *mut c_void, size: *mut u32| unsafe {
        GetExtendedUdpTable(data, size, 0, family as u32, UDP_TABLE_OWNER_PID, 0)
    };
    let mut all: Vec<_> = rows::<MIB_UDPROW_OWNER_PID>(read(AF_INET)).into_iter()
        .map(|r| Socket { local: v4(r.dwLocalAddr, r.dwLocalPort), remote: None, pid: r.dwOwningPid }).collect();
    all.extend(rows::<MIB_UDP6ROW_OWNER_PID>(read(AF_INET6)).into_iter()
        .map(|r| Socket { local: v6(r.ucLocalAddr, r.dwLocalPort), remote: None, pid: r.dwOwningPid }));
    all
}

/// A table of Windows is a count and then that many rows, all made of 4-byte numbers.
fn rows<T: Copy>(read: impl Fn(*mut c_void, *mut u32) -> u32) -> Vec<T> {
    let mut buffer = vec![0u32; 4096];
    for _ in 0..8 {
        let mut size = size_of_val(&buffer[..]) as u32;
        match read(buffer.as_mut_ptr().cast(), &mut size) {
            0 => {
                let count = (buffer[0] as usize).min((size_of_val(&buffer[..]) - 4) / size_of::<T>());
                return unsafe { std::slice::from_raw_parts(buffer.as_ptr().add(1).cast::<T>(), count) }.to_vec();
            }
            // More may open until the next try.
            ERROR_INSUFFICIENT_BUFFER => buffer = vec![0; size as usize / 4 + 1024],
            _ => break,
        }
    }
    Vec::new()
}

/// Addresses and ports are in network order; a port fills the first half of its number.
fn v4(ip: u32, port: u32) -> SocketAddr { (Ipv4Addr::from(ip.to_ne_bytes()), u16::from_be(port as u16)).into() }
fn v6(ip: [u8; 16], port: u32) -> SocketAddr { (Ipv6Addr::from(ip), u16::from_be(port as u16)).into() }

/// Whether the current user has the app with this family name.
pub fn has_package(family: &str) -> bool {
    let (mut count, mut size) = (0, 0);
    // It asks for more room if there is anything to return.
    unsafe { GetPackagesByPackageFamily(wide(family).as_ptr(), &mut count, null_mut(), &mut size, null_mut()) };
    count > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_apps_are_found_by_their_family_name() {
        assert!(has_package("windows.immersivecontrolpanel_cw5n1h2txyewy"), "every Windows has the Settings app");
        for wrong in ["windows.immersivecontrolpanel", "Missing.App_cw5n1h2txyewy", ""] { assert!(!has_package(wrong), "{wrong}"); }
    }
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn finds_this_test_program() {
        let p = process(std::process::id()).unwrap();
        assert_eq!(p.id, ProcId::current());
        assert_eq!(p.path.to_lowercase(), std::env::current_exe().unwrap().to_string_lossy().to_lowercase());
        assert_eq!(p.package, None);
        assert!(p.parent.unwrap().started <= p.id.started, "cargo started us");
        assert_eq!(process(0), None);
        assert!(all_processes().contains(&p.id.pid));
    }

    #[test]
    fn finds_the_services_of_a_process() {
        assert_eq!(services_of(std::process::id()), [""; 0]);
        // The service manager itself always runs some services we can find again.
        let all = running_services();
        let (pid, name) = all.iter().find(|(pid, _)| *pid != 0).unwrap();
        assert!(services_of(*pid).contains(name));
    }

    #[test]
    fn user_services_lose_their_session_number() {
        assert_eq!(service_name("CDPUserSvc_1a2b3c", true), "CDPUserSvc");
        assert_eq!(service_name("CDPUserSvc_1a2b3c", false), "CDPUserSvc_1a2b3c");
        assert_eq!(service_name("My_Service", true), "My_Service");
    }

    fn owner_of(flow: &Flow) -> Option<u32> { Sockets::now().owner_of(flow) }
    fn flow(protocol: u8, local: SocketAddr, remote: SocketAddr) -> Flow { Flow { protocol, local, remote } }

    #[test]
    fn finds_the_owner_of_an_open_port() {
        let me = Some(std::process::id());
        for ip in ["127.0.0.1", "[::1]"] {
            let listener = TcpListener::bind(format!("{ip}:0")).unwrap();
            let port = listener.local_addr().unwrap();
            let far = if ip == "[::1]" { "[2001:db8::1]:5000" } else { "192.0.2.1:5000" }.parse().unwrap();
            assert_eq!(owner_of(&flow(6, port, far)), me, "listening on {port}");
            let client = TcpStream::connect(port).unwrap();
            assert_eq!(owner_of(&flow(6, client.local_addr().unwrap(), port)), me, "connected to {port}");
            assert_eq!(owner_of(&flow(6, client.local_addr().unwrap(), far)), None, "another connection");
            let udp = UdpSocket::bind(format!("{ip}:0")).unwrap();
            assert_eq!(owner_of(&flow(17, udp.local_addr().unwrap(), far)), me);
            assert_eq!(owner_of(&flow(1, udp.local_addr().unwrap(), far)), None, "ICMP has no ports");
        }
    }

    #[test]
    fn a_socket_for_every_address_is_found_too() {
        let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
        let local = SocketAddr::new("192.0.2.7".parse().unwrap(), udp.local_addr().unwrap().port());
        assert_eq!(owner_of(&flow(17, local, "192.0.2.1:53".parse().unwrap())), Some(std::process::id()));
    }

    /// Each program was started by the next one.
    fn starter(names: &[&str]) -> Option<String> {
        let all: Vec<_> = names.iter().enumerate().map(|(i, name)| {
            let id = |i: usize| ProcId { pid: 100 + i as u32, started: 1000 - i as u64 };
            Process { id: id(i), path: format!(r"C:\x\{name}.exe"), package: None, parent: (i + 1 < names.len()).then(|| id(i + 1)) }
        }).collect();
        let found = first_other(&all[0], |id| all.iter().find(|p| p.id == id).cloned())?;
        Some(found.path[5..].trim_end_matches(".exe").into())
    }

    #[test]
    fn parent_skips_shells_and_stops_at_the_desktop() {
        assert_eq!(starter(&["git", "code"]), Some("code".into()));
        assert_eq!(starter(&["git", "bash", "CMD", "pwsh", "powershell", "conhost", "OpenConsole", "code", "explorer"]), Some("code".into()));
        assert_eq!(starter(&["tab", "tab", "tab", "launcher"]), Some("launcher".into()), "the same program again");
        for desktop in ["explorer", "services", "svchost", "wininit"] { assert_eq!(starter(&["git", "cmd", desktop, "code"]), None); }
        assert_eq!(starter(&["git", "cmd"]), None);
        assert_eq!(starter(&["git"]), None);
    }

    #[test]
    fn younger_parent_is_not_a_parent() {
        let parent = |started| real_parent(100, Some(ProcId { pid: 1, started }));
        assert_eq!(parent(99), Some(ProcId { pid: 1, started: 99 }));
        assert_eq!(parent(101), None);
    }
}
