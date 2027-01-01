// SPDX-License-Identifier: GPL-3.0-only
//! Time that excludes sleep, and a process identity that survives number reuse.
use crate::wide;
use std::io;
use std::ptr::{null, null_mut};
use std::sync::mpsc;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, FILETIME, HANDLE, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
    SetThreadPriority, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, THREAD_PRIORITY_HIGHEST,
};
use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTimePrecise;

const STILL_ACTIVE: u32 = 259;

/// Time since Windows started, not counting sleep.
pub fn awake() -> Duration {
    let mut ticks = 0u64; // of 100 ns
    unsafe { QueryUnbiasedInterruptTimePrecise(&mut ticks) };
    Duration::from_nanos(ticks * 100)
}

/// Differs for every start of Windows.
pub fn boot_id() -> u64 {
    // A page that Windows maps into every program at this place, with a documented layout (KUSER_SHARED_DATA).
    const BOOT_ID: *const u32 = 0x7FFE_02C4 as *const u32;
    unsafe { BOOT_ID.read_volatile() as u64 }
}

/// Windows runs the calling thread before most others. Every new connection waits for the driver loop.
pub fn go_first() { unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST) }; }

/// The result of `work`, or None if it takes longer than `most`. Then it goes on in the background.
pub fn at_most<T: Send + 'static>(most: Duration, work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tell, done) = mpsc::channel();
    std::thread::spawn(move || { let _ = tell.send(work()); });
    done.recv_timeout(most).ok()
}

/// Windows reuses process numbers, so the start time is part of the identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcId {
    pub pid: u32,
    pub started: u64,
}

impl ProcId {
    pub fn current() -> Self {
        Self::of(std::process::id()).expect("a process can always read its own start time")
    }

    /// None if there is no such running process.
    pub fn of(pid: u32) -> Option<Self> {
        let p = Opened::open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
        (p.running()).then_some(Self { pid, started: p.started()? })
    }

    pub fn alive(&self) -> bool { Self::of(self.pid) == Some(*self) }

    /// Ends the process, but only if it is still the same one.
    pub fn terminate(&self) -> io::Result<()> {
        let access = PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION;
        let p = Opened::open(self.pid, access).or_else(|e| {
            if e.raw_os_error() != Some(ERROR_ACCESS_DENIED as i32) { return Err(e); }
            // An administrator may end a system service only with this privilege switched on.
            enable_debug_privilege()?;
            Opened::open(self.pid, access)
        })?;
        if p.started() != Some(self.started) {
            return Err(io::Error::new(io::ErrorKind::NotFound, "that process is already gone"));
        }
        if unsafe { TerminateProcess(p.0, 1) } == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

/// Closes the handle when dropped.
pub(crate) struct Opened(pub HANDLE);

impl Opened {
    pub fn open(pid: u32, access: u32) -> io::Result<Self> {
        let h = unsafe { OpenProcess(access, 0, pid) };
        if h.is_null() { Err(io::Error::last_os_error()) } else { Ok(Self(h)) }
    }
    pub fn running(&self) -> bool {
        let mut code = 0;
        unsafe { GetExitCodeProcess(self.0, &mut code) != 0 && code == STILL_ACTIVE }
    }
    pub fn started(&self) -> Option<u64> {
        let mut t = [FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }; 4];
        let [a, b, c, d] = &mut t;
        let ok = unsafe { GetProcessTimes(self.0, a, b, c, d) } != 0;
        ok.then_some((t[0].dwHighDateTime as u64) << 32 | t[0].dwLowDateTime as u64)
    }
}

impl Drop for Opened {
    fn drop(&mut self) { unsafe { CloseHandle(self.0); } }
}

fn enable_debug_privilege() -> io::Result<()> {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Opened(token); // closes the handle
        let mut luid = LUID { LowPart: 0, HighPart: 0 };
        if LookupPrivilegeValueW(null(), wide("SeDebugPrivilege").as_ptr(), &mut luid) == 0 {
            return Err(io::Error::last_os_error());
        }
        let wanted = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
        };
        // Succeeds even when nothing was granted; the error code tells.
        if AdjustTokenPrivileges(token.0, 0, &wanted, 0, null_mut(), null_mut()) == 0 || GetLastError() != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_is_alive_and_a_reused_number_is_not() {
        let me = ProcId::current();
        assert_eq!(me.pid, std::process::id());
        assert!(me.alive());
        assert!(!ProcId { started: me.started + 1, ..me }.alive());
        assert!(!ProcId { pid: 0, started: 0 }.alive());
    }

    #[test]
    fn an_ended_process_is_not_alive_and_cannot_be_ended_by_mistake() {
        let mut child = std::process::Command::new("cmd").args(["/c", "pause"])
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).spawn().unwrap();
        let id = ProcId::of(child.id()).unwrap();
        assert!(id.alive());
        assert!(ProcId { started: id.started + 1, ..id }.terminate().is_err());
        assert!(id.alive(), "a mismatched identity must not end the process");
        id.terminate().unwrap();
        child.wait().unwrap();
        assert!(!id.alive());
    }

    #[test]
    fn boot_id_is_the_one_windows_counts() {
        let out = std::process::Command::new("reg").args(["query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "/v", "BootId"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(text.trim().ends_with(&format!("0x{:x}", boot_id())), "{text} {:#x}", boot_id());
    }

    #[test]
    fn stuck_filters_do_not_delay_the_internet() {
        let begun = std::time::Instant::now();
        assert_eq!(at_most(Duration::from_millis(500), || std::thread::sleep(Duration::from_secs(10))), None);
        assert!(begun.elapsed() < Duration::from_secs(1));
        assert_eq!(at_most(Duration::from_secs(10), || 7), Some(7));
        assert!(begun.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn awake_time_moves_forward() {
        let before = awake();
        std::thread::sleep(Duration::from_millis(50));
        let passed = awake() - before;
        assert!(passed >= Duration::from_millis(30) && passed < Duration::from_secs(5), "{passed:?}");
    }
}
