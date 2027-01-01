// SPDX-License-Identifier: GPL-3.0-only
//! The open connection to the driver.
use crate::wide;
use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};
use tattle_core::message::Command;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_HANDLE_EOF, ERROR_IO_PENDING, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING};
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::Win32::System::IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED};

/// The driver creates this name itself, whatever its service entry is called.
pub(crate) const DEVICE_NAME: &str = "PortmasterKext";

/// What the service needs from the driver. Tests use a simulated one.
pub trait DriverLink: Send + Sync {
    /// Waits for events. 0 means the driver was shut down.
    fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn send(&self, c: &Command) -> io::Result<()>;
}

pub struct Device(HANDLE);

// Every call has its own OVERLAPPED, so reads and writes may run on different threads.
unsafe impl Send for Device {}
unsafe impl Sync for Device {}

impl Device {
    pub fn open() -> io::Result<Self> {
        // Without OVERLAPPED a waiting read would also block every verdict.
        let path = wide(format!(r"\\.\{DEVICE_NAME}"));
        let h = unsafe {
            CreateFileW(path.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, null(), OPEN_EXISTING, FILE_FLAG_OVERLAPPED, null_mut())
        };
        if h == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) } else { Ok(Self(h)) }
    }

    pub fn version(&self) -> io::Result<[u8; 4]> {
        let mut v = [0; 4];
        self.control(0x800, &mut v)?;
        Ok(v)
    }

    /// The driver stops asking, releases held connections and lets new ones through.
    /// Only unloading and loading it again makes it filter again.
    pub fn shutdown(&self) -> io::Result<()> { self.control(0x801, &mut []) }

    fn control(&self, function: u32, out: &mut [u8]) -> io::Result<()> {
        const DEVICE_TYPE: u32 = 40000;
        const READ_AND_WRITE: u32 = 3;
        let code = (DEVICE_TYPE << 16) | (READ_AND_WRITE << 14) | (function << 2);
        let (to, size) = (out.as_mut_ptr() as *mut c_void, out.len() as u32);
        self.wait(|n, o| unsafe { DeviceIoControl(self.0, code, null(), 0, to, size, n, o) }).map(|_| ())
    }

    /// Starts one request and waits until it is finished.
    fn wait(&self, start: impl FnOnce(*mut u32, *mut OVERLAPPED) -> i32) -> io::Result<u32> {
        unsafe {
            let event = CreateEventW(null(), 1, 0, null());
            if event.is_null() { return Err(io::Error::last_os_error()); }
            let mut o = OVERLAPPED { hEvent: event, ..Default::default() };
            let mut n = 0;
            let mut result = Ok(());
            if start(&mut n, &mut o) == 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                    result = Err(e);
                } else if GetOverlappedResult(self.0, &o, &mut n, 1) == 0 {
                    result = Err(io::Error::last_os_error());
                }
            }
            CloseHandle(event);
            result.map(|_| n)
        }
    }
}

impl DriverLink for Device {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self.wait(|n, o| unsafe { ReadFile(self.0, buf.as_mut_ptr(), buf.len() as u32, n, o) }) {
            Err(e) if e.raw_os_error() == Some(ERROR_HANDLE_EOF as i32) => Ok(0),
            r => r.map(|n| n as usize),
        }
    }

    fn send(&self, c: &Command) -> io::Result<()> {
        let b = c.encode();
        self.wait(|n, o| unsafe { WriteFile(self.0, b.as_ptr(), b.len() as u32, n, o) }).map(|_| ())
    }
}

impl Drop for Device {
    fn drop(&mut self) { unsafe { CloseHandle(self.0); } }
}
