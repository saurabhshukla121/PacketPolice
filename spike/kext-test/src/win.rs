// SPDX-License-Identifier: GPL-3.0-only
//! The few Windows calls the spike needs, declared by hand so there are no dependencies.
#![allow(non_snake_case, clippy::upper_case_acronyms)]
use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};

type Handle = *mut c_void;
const INVALID: Handle = -1isize as Handle;
pub const DEVICE_PATH: &str = r"\\.\PortmasterKext";
pub const SERVICE: &str = "PortmasterKext";

#[repr(C)]
struct Overlapped { internal: usize, internal_high: usize, offset: u32, offset_high: u32, event: Handle }

#[repr(C)]
#[derive(Default)]
struct ServiceStatus { kind: u32, state: u32, accepted: u32, exit: u32, specific: u32, checkpoint: u32, wait_hint: u32 }

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(n: *const u16, a: u32, s: u32, sec: *const c_void, d: u32, f: u32, t: Handle) -> Handle;
    fn ReadFile(h: Handle, b: *mut u8, n: u32, r: *mut u32, o: *mut Overlapped) -> i32;
    fn WriteFile(h: Handle, b: *const u8, n: u32, w: *mut u32, o: *mut Overlapped) -> i32;
    fn DeviceIoControl(h: Handle, c: u32, i: *const u8, il: u32, o: *mut u8, ol: u32, r: *mut u32, ov: *mut Overlapped) -> i32;
    fn GetOverlappedResult(h: Handle, o: *mut Overlapped, n: *mut u32, wait: i32) -> i32;
    fn CreateEventW(s: *const c_void, manual: i32, init: i32, name: *const u16) -> Handle;
    fn CloseHandle(h: Handle) -> i32;
}
#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(m: *const u16, d: *const u16, a: u32) -> Handle;
    fn CreateServiceW(m: Handle, n: *const u16, dn: *const u16, a: u32, ty: u32, st: u32, er: u32, path: *const u16,
        g: *const u16, tag: *mut u32, dep: *const u16, user: *const u16, pw: *const u16) -> Handle;
    fn OpenServiceW(m: Handle, n: *const u16, a: u32) -> Handle;
    fn StartServiceW(s: Handle, n: u32, a: *const *const u16) -> i32;
    fn ControlService(s: Handle, c: u32, st: *mut ServiceStatus) -> i32;
    fn QueryServiceStatus(s: Handle, st: *mut ServiceStatus) -> i32;
    fn DeleteService(s: Handle) -> i32;
    fn CloseServiceHandle(s: Handle) -> i32;
}
#[link(name = "shell32")]
extern "system" { fn IsUserAnAdmin() -> i32; }

fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain([0]).collect() }
pub fn is_admin() -> bool { unsafe { IsUserAnAdmin() != 0 } }

pub struct Device(Handle);
// Every call uses its own OVERLAPPED, so reads and writes may run on different threads.
unsafe impl Send for Device {}
unsafe impl Sync for Device {}

impl Device {
    pub fn open() -> io::Result<Self> {
        // OVERLAPPED is essential: on a plain handle a blocked read would also block every verdict.
        let h = unsafe { CreateFileW(wide(DEVICE_PATH).as_ptr(), 0xC000_0000, 0, null(), 3, 0x4000_0080, null_mut()) };
        if h == INVALID { Err(io::Error::last_os_error()) } else { Ok(Self(h)) }
    }

    fn run(&self, f: impl FnOnce(*mut u32, *mut Overlapped) -> i32) -> io::Result<u32> {
        const PENDING: i32 = 997;
        unsafe {
            let event = CreateEventW(null(), 1, 0, null());
            if event.is_null() { return Err(io::Error::last_os_error()); }
            let mut o = Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event };
            let mut n = 0u32;
            let mut r = Ok(());
            if f(&mut n, &mut o) == 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(PENDING) { r = Err(e); }
                else if GetOverlappedResult(self.0, &mut o, &mut n, 1) == 0 { r = Err(io::Error::last_os_error()); }
            }
            CloseHandle(event);
            r.map(|_| n)
        }
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.run(|n, o| unsafe { ReadFile(self.0, buf.as_mut_ptr(), buf.len() as u32, n, o) }).map(|n| n as usize)
    }
    pub fn write(&self, buf: &[u8]) -> io::Result<()> {
        self.run(|n, o| unsafe { WriteFile(self.0, buf.as_ptr(), buf.len() as u32, n, o) }).map(|_| ())
    }
    fn ioctl(&self, function: u32, out: &mut [u8]) -> io::Result<()> {
        let code = (40000u32 << 16) | (3 << 14) | (function << 2);
        self.run(|n, o| unsafe { DeviceIoControl(self.0, code, null(), 0, out.as_mut_ptr(), out.len() as u32, n, o) }).map(|_| ())
    }
    pub fn version(&self) -> io::Result<[u8; 4]> { let mut v = [0; 4]; self.ioctl(0x800, &mut v)?; Ok(v) }
    /// After this the driver stops waiting for verdicts and lets traffic through.
    pub fn shutdown(&self) -> io::Result<()> { self.ioctl(0x801, &mut []) }
}
impl Drop for Device { fn drop(&mut self) { unsafe { CloseHandle(self.0); } } }

struct Svc(Handle);
impl Drop for Svc { fn drop(&mut self) { unsafe { CloseServiceHandle(self.0); } } }
impl Svc {
    fn manager() -> io::Result<Svc> { Self::ok(unsafe { OpenSCManagerW(null(), null(), 0xF003F) }) }
    fn ok(h: Handle) -> io::Result<Svc> { if h.is_null() { Err(io::Error::last_os_error()) } else { Ok(Svc(h)) } }
    fn open() -> io::Result<Svc> { let m = Self::manager()?; Self::ok(unsafe { OpenServiceW(m.0, wide(SERVICE).as_ptr(), 0xF01FF) }) }
    fn state(&self) -> u32 { let mut s = ServiceStatus::default(); unsafe { QueryServiceStatus(self.0, &mut s) }; s.state }
}

pub fn service_exists() -> bool { Svc::open().is_ok() }

/// Demand start on purpose: after a crash or restart Windows will not load the driver again.
pub fn install_and_start(path: &str) -> io::Result<()> {
    const KERNEL_DRIVER: u32 = 1;
    const DEMAND_START: u32 = 3;
    let m = Svc::manager()?;
    let (name, path) = (wide(SERVICE), wide(path));
    let s = Svc::ok(unsafe {
        CreateServiceW(m.0, name.as_ptr(), name.as_ptr(), 0xF01FF, KERNEL_DRIVER, DEMAND_START, 1, path.as_ptr(),
            null(), null_mut(), null(), null(), null())
    })?;
    if unsafe { StartServiceW(s.0, 0, null()) } == 0 {
        let e = io::Error::last_os_error();
        unsafe { DeleteService(s.0) };
        return Err(e);
    }
    Ok(())
}

/// Stops and removes the driver. Returns true once it is really gone.
pub fn stop_and_remove() -> bool {
    let Ok(s) = Svc::open() else { return true };
    let mut st = ServiceStatus::default();
    unsafe { ControlService(s.0, 1, &mut st) };
    for _ in 0..100 {
        if s.state() == 1 { break; }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let stopped = s.state() == 1;
    unsafe { DeleteService(s.0) };
    drop(s);
    stopped && !service_exists()
}
