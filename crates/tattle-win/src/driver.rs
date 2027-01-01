// SPDX-License-Identifier: GPL-3.0-only
//! Checks, loads and unloads the driver.
//!
//! Only the entry named [`DRIVER`] is ever touched, so a real Portmaster install is left alone.
use crate::device::{Device, DEVICE_NAME};
use crate::{wide, DRIVER};
use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::Duration;
use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
    StartServiceW, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS, SERVICE_CONTROL_STOP,
    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_KERNEL_DRIVER, SERVICE_QUERY_STATUS, SERVICE_STATUS,
    SERVICE_STOPPED,
};

pub const FILE_NAME: &str = "portmaster-kext_v2-1-2.sys";
pub const FILE_SIZE: u64 = 293_568;
pub const VERSION: [u8; 4] = [2, 1, 2, 0];
const SHA256: &str = "f05ebe81e799fd925a143c1ca44761275fef319c7b63fefb0c80f24101a6729c";

#[derive(Debug)]
pub enum LoadError {
    Missing,
    WrongFile,
    PortmasterPresent,
    WrongVersion([u8; 4]),
    Windows(io::Error),
}

impl From<io::Error> for LoadError {
    fn from(e: io::Error) -> Self { LoadError::Windows(e) }
}

pub fn check_file(path: &Path) -> Result<(), LoadError> {
    let bytes = match std::fs::metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(LoadError::Missing),
        Err(e) => return Err(e.into()),
        Ok(m) if m.len() != FILE_SIZE => return Err(LoadError::WrongFile),
        Ok(_) => std::fs::read(path)?,
    };
    let hash: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    if hash == SHA256 { Ok(()) } else { Err(LoadError::WrongFile) }
}

/// Loads the driver. From here on new connections wait until someone answers, so read at once.
/// Does not check the version; that needs a reader first.
pub fn load(path: &Path, log: &dyn Fn(&str)) -> Result<Device, LoadError> {
    check_file(path)?;
    if !unload(log) {
        return Err(io::Error::other("an earlier copy of the driver could not be removed").into());
    }
    if portmaster_present()? { return Err(LoadError::PortmasterPresent); }

    let manager = Entry::manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    // Demand start on purpose: after a blue screen Windows does not load it again by itself.
    let (name, file) = (wide(DRIVER), wide(path));
    let entry = patiently(|| Entry::new(unsafe {
        CreateServiceW(manager.0, name.as_ptr(), name.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
            SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, file.as_ptr(), null(), null_mut(), null(), null(), null())
    }))?;
    if unsafe { StartServiceW(entry.0, 0, null()) } == 0 {
        let e = io::Error::last_os_error();
        unsafe { DeleteService(entry.0) };
        return Err(e.into());
    }
    drop(entry);
    Device::open().map_err(|e| {
        unload(log);
        e.into()
    })
}

/// True while our driver is in memory, including while it is starting or stopping.
pub fn loaded() -> bool {
    Entry::open(DRIVER, SERVICE_QUERY_STATUS).is_ok_and(|e| e.is_some_and(|e| e.state() != SERVICE_STOPPED))
}

/// Tells our driver to let everything through. Does nothing if it is not loaded.
pub fn request_shutdown() -> io::Result<()> {
    if loaded() { Device::open()?.shutdown() } else { Ok(()) }
}

/// Removes our driver. True once it is out of memory. Problems go to `log`.
pub fn unload(log: &dyn Fn(&str)) -> bool {
    let entry = match Entry::open(DRIVER, SERVICE_ALL_ACCESS) {
        Ok(None) => return true,
        Ok(Some(e)) => e,
        Err(e) => { log(&format!("opening the driver entry: {e}")); return false }
    };
    if entry.state() != SERVICE_STOPPED {
        // First, so that traffic flows even if unloading has to wait.
        if let Err(e) = request_shutdown() { log(&format!("shutting the driver down: {e}")); }
        let mut status = SERVICE_STATUS::default();
        if unsafe { ControlService(entry.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
            log(&format!("unloading the driver: {}", io::Error::last_os_error()));
        }
        for _ in 0..100 {
            if entry.state() == SERVICE_STOPPED { break; }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let delete = || if unsafe { DeleteService(entry.0) } == 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
    finish(entry.state(), delete, log)
}

/// A stopped driver is out of memory, whatever becomes of its entry.
fn finish(state: u32, delete: impl FnOnce() -> io::Result<()>, log: &dyn Fn(&str)) -> bool {
    if state != SERVICE_STOPPED {
        log(&format!("the driver is still loaded (state {state})"));
        return false;
    }
    match delete() {
        Err(e) if !marked_for_delete(&e) => log(&format!("deleting the driver entry: {e}")),
        _ => {} // or someone else already deleted it
    }
    true
}

fn marked_for_delete(e: &io::Error) -> bool { e.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) }

/// A deleted entry lingers until every program has closed it, so wait for that up to 2 seconds.
fn patiently<T>(mut create: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..40 {
        match create() {
            Err(e) if marked_for_delete(&e) => std::thread::sleep(Duration::from_millis(50)),
            r => return r,
        }
    }
    create()
}

fn portmaster_present() -> io::Result<bool> {
    for name in ["PortmasterKext", "PortmasterCore"] {
        if Entry::open(name, SERVICE_QUERY_STATUS)?.is_some() { return Ok(true); }
    }
    // Asks for the name only. Opening the device would disturb whoever is using it.
    let mut target = [0u16; 260];
    Ok(unsafe { QueryDosDeviceW(wide(DEVICE_NAME).as_ptr(), target.as_mut_ptr(), target.len() as u32) } != 0)
}

/// An entry in the Windows service manager, or the manager itself.
struct Entry(SC_HANDLE);

impl Entry {
    fn new(h: SC_HANDLE) -> io::Result<Self> {
        if h.is_null() { Err(io::Error::last_os_error()) } else { Ok(Self(h)) }
    }
    fn manager(access: u32) -> io::Result<Self> { Self::new(unsafe { OpenSCManagerW(null(), null(), access) }) }
    fn open(name: &str, access: u32) -> io::Result<Option<Self>> {
        let manager = Self::manager(SC_MANAGER_CONNECT)?;
        match Self::new(unsafe { OpenServiceW(manager.0, wide(name).as_ptr(), access) }) {
            Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => Ok(None),
            r => r.map(Some),
        }
    }
    /// 0 if Windows will not say, which counts as not stopped.
    fn state(&self) -> u32 {
        let mut s = SERVICE_STATUS::default();
        unsafe { QueryServiceStatus(self.0, &mut s) };
        s.dwCurrentState
    }
}

impl Drop for Entry {
    fn drop(&mut self) { unsafe { CloseServiceHandle(self.0); } }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("tattle-driver-{}-{name}", std::process::id()))
    }

    #[test]
    fn missing_file_is_refused() {
        assert!(matches!(check_file(&file("missing")), Err(LoadError::Missing)));
    }

    #[test]
    fn altered_file_is_refused() {
        let short = file("short");
        std::fs::write(&short, [0; 10]).unwrap();
        let same_size = file("same-size");
        std::fs::write(&same_size, vec![0; FILE_SIZE as usize]).unwrap();
        let results = [check_file(&short), check_file(&same_size)];
        let _ = (std::fs::remove_file(short), std::fs::remove_file(same_size));
        assert!(results.iter().all(|r| matches!(r, Err(LoadError::WrongFile))), "{results:?}");
    }

    fn windows_error(code: u32) -> io::Error { io::Error::from_raw_os_error(code as i32) }

    #[test]
    fn stopped_driver_is_gone_even_if_its_entry_lingers() {
        let said = std::cell::RefCell::new(vec![]);
        let log = |t: &str| said.borrow_mut().push(t.to_string());
        assert!(finish(SERVICE_STOPPED, || Err(windows_error(ERROR_SERVICE_MARKED_FOR_DELETE)), &log));
        assert!(said.borrow().is_empty(), "someone else already deleted it");
        assert!(finish(SERVICE_STOPPED, || Err(windows_error(5)), &log));
        assert!(said.borrow()[0].contains("os error 5"));
        assert!(!finish(SERVICE_STOPPED + 2, || panic!("a loaded driver keeps its entry"), &log));
    }

    #[test]
    fn creating_waits_for_an_old_entry_to_disappear() {
        let mut left = 2;
        let r = patiently(|| { left -= 1; if left > 0 { Err(windows_error(ERROR_SERVICE_MARKED_FOR_DELETE)) } else { Ok(left) } });
        assert_eq!(r.unwrap(), 0);
        let mut tries = 0;
        assert!(patiently(|| -> io::Result<()> { tries += 1; Err(windows_error(5)) }).is_err());
        assert_eq!(tries, 1, "other errors are final");
    }

    #[test]
    fn nothing_loaded_means_nothing_to_unload() {
        assert!(!loaded());
        assert!(unload(&|t| panic!("{t}")));
        assert!(request_shutdown().is_ok());
    }
}
