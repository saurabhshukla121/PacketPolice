// SPDX-License-Identifier: GPL-3.0-only
//! What the two services share: heartbeat, driver lock, loaded marker, failures and a status note.
//! The installer closes the folder to everyone but Windows and administrators. Even reading must be
//! refused: an open file is enough to block the lock or keep a marker from being deleted.
use crate::clock::{awake, ProcId};
use crate::{wide, INSTALL_DIR};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tattle_core::load::LoadState;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_SHARING_VIOLATION};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_READ, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS,
    PAGE_READWRITE,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
    KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE,
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Phase {
    Off = 0,
    Loading = 1,
    Running = 2,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Beat {
    pub service: ProcId,
    pub seq: u64,
    pub phase: Phase,
}

pub struct StateDir {
    dir: PathBuf,
    shared: Shared,
    session: Session,
}

/// Held while loading or unloading the driver. Windows releases it if the process dies.
pub struct DriverLock(#[allow(dead_code)] File);

impl StateDir {
    pub fn installed() -> io::Result<Self> {
        Self::open(&Path::new(INSTALL_DIR).join("state"), HKEY_LOCAL_MACHINE, r"SOFTWARE\Tattle".into())
    }

    /// Keeps the session key under the current user, so tests need no administrator rights.
    pub fn for_test(dir: &Path) -> io::Result<Self> {
        let name = dir.file_name().unwrap_or_default().to_string_lossy();
        Self::open(dir, HKEY_CURRENT_USER, format!(r"SOFTWARE\TattleTest-{name}"))
    }

    fn open(dir: &Path, root: HKEY, parent: String) -> io::Result<Self> {
        Ok(Self { dir: dir.into(), shared: Shared::open(&dir.join("beat"))?, session: Session { root, parent } })
    }

    fn file(&self, name: &str) -> PathBuf { self.dir.join(name) }

    pub fn write_beat(&self, b: &Beat) { self.shared.write(b) }
    pub fn read_beat(&self) -> Option<Beat> { self.shared.read() }

    /// True while a live service answers the loaded driver.
    pub fn filtering(&self) -> bool {
        crate::driver::loaded() && self.read_beat().is_some_and(|b| b.phase == Phase::Running && b.service.alive())
    }

    /// None if someone else still has it after `wait`. Sleep does not use up the wait.
    pub fn lock(&self, wait: Duration) -> io::Result<Option<DriverLock>> {
        let start = awake();
        loop {
            match OpenOptions::new().write(true).create(true).truncate(false).share_mode(0).open(self.file("driver.lock")) {
                Ok(f) => return Ok(Some(DriverLock(f))),
                Err(e) if e.raw_os_error() != Some(ERROR_SHARING_VIOLATION as i32) => return Err(e),
                Err(_) if awake() - start >= wait => return Ok(None),
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }

    /// Must be on disk before the driver loads, or a blue screen would go unnoticed.
    pub fn mark_loaded(&self) -> io::Result<()> {
        self.session.create()?;
        write_to_disk(&self.file("loaded"), b"")
    }

    pub fn clear_loaded(&self) -> io::Result<()> {
        remove(&self.file("loaded"))?;
        self.session.delete()
    }

    pub fn load_state(&self) -> io::Result<LoadState> {
        let marker = self.file("loaded").try_exists()?;
        Ok(LoadState {
            marker,
            same_session: marker && self.session.exists(),
            held: self.file("hold").try_exists()?,
            failures: self.failures(),
        })
    }

    fn failures(&self) -> Vec<SystemTime> {
        let text = fs::read_to_string(self.file("failures")).unwrap_or_default();
        text.lines().filter_map(|l| UNIX_EPOCH.checked_add(Duration::from_secs(l.parse().ok()?))).collect()
    }

    pub fn add_failure(&self, at: SystemTime) -> io::Result<()> {
        let mut all = self.failures();
        all.push(at);
        let recent = all.len().saturating_sub(10);
        let lines: String = all[recent..].iter()
            .map(|t| format!("{}\n", t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs())).collect();
        write_to_disk(&self.file("failures"), lines.as_bytes())
    }

    /// The user's own off switch.
    pub fn hold(&self) -> io::Result<()> { write_to_disk(&self.file("hold"), b"") }

    /// Forgets the off switch and past failures.
    pub fn forgive(&self) -> io::Result<()> {
        remove(&self.file("hold"))?;
        remove(&self.file("failures"))
    }

    /// Also forgets the loaded marker. Only for when the driver is not loaded.
    pub fn clear_holds(&self) -> io::Result<()> {
        self.forgive()?;
        self.clear_loaded()
    }

    /// Adds a dated line to `log.txt`, which starts over at 1 MB. Losing a line is harmless.
    pub fn log(&self, text: &str) {
        let path = self.file("log.txt");
        if fs::metadata(&path).is_ok_and(|m| m.len() > 1_000_000) { let _ = fs::remove_file(&path); }
        let at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        if let Ok(mut f) = OpenOptions::new().append(true).create(true).open(path) {
            let _ = f.write_all(format!("{}.{:03} {text}\n", at.as_secs(), at.subsec_millis()).as_bytes());
        }
    }

    pub fn set_note(&self, text: &str) -> io::Result<()> { fs::write(self.file("note"), text) }
    pub fn note(&self) -> String { fs::read_to_string(self.file("note")).unwrap_or_default() }
}

fn write_to_disk(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = File::create(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The heartbeat, in memory shared through a file so a busy disk cannot delay it.
/// Words: process number and phase, process start time, sequence.
struct Shared(MEMORY_MAPPED_VIEW_ADDRESS);

// The memory is only accessed as atomics.
unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

impl Shared {
    const SIZE: u64 = 32;

    fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        if file.metadata()?.len() != Self::SIZE { file.set_len(Self::SIZE)?; }
        unsafe {
            let mapping = CreateFileMappingW(file.as_raw_handle() as _, null(), PAGE_READWRITE, 0, Self::SIZE as u32, null());
            if mapping.is_null() { return Err(io::Error::last_os_error()); }
            let view = MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, Self::SIZE as usize);
            let error = io::Error::last_os_error();
            CloseHandle(mapping); // the view keeps it open
            if view.Value.is_null() { Err(error) } else { Ok(Self(view)) }
        }
    }

    fn words(&self) -> &[AtomicU64; 4] { unsafe { &*(self.0.Value as *const [AtomicU64; 4]) } }

    fn write(&self, b: &Beat) {
        let [who, started, seq, _] = self.words();
        let id = (b.phase as u64) << 32 | b.service.pid as u64;
        // While the owner changes, the process number is 0, so nobody reads a mixture.
        if who.load(SeqCst) as u32 != b.service.pid || started.load(SeqCst) != b.service.started {
            who.store(0, SeqCst);
            started.store(b.service.started, SeqCst);
        }
        seq.store(b.seq, SeqCst);
        who.store(id, SeqCst);
    }

    fn read(&self) -> Option<Beat> {
        let [who, started, seq, _] = self.words();
        for _ in 0..100 {
            let id = who.load(SeqCst);
            let (started, seq) = (started.load(SeqCst), seq.load(SeqCst));
            if id as u32 != 0 && who.load(SeqCst) == id {
                let phase = match id >> 32 { 0 => Phase::Off, 1 => Phase::Loading, _ => Phase::Running };
                return Some(Beat { service: ProcId { pid: id as u32, started }, seq, phase });
            }
            std::thread::yield_now();
        }
        None
    }
}

impl Drop for Shared {
    fn drop(&mut self) { unsafe { UnmapViewOfFile(self.0); } }
}

/// A registry key that Windows forgets when it restarts.
struct Session { root: HKEY, parent: String }

// The root is a fixed constant, not an open handle.
unsafe impl Send for Session {}
unsafe impl Sync for Session {}

impl Session {
    fn path(&self) -> Vec<u16> { wide(format!(r"{}\Session", self.parent)) }

    fn create(&self) -> io::Result<()> {
        for (path, kind) in [(wide(&self.parent), REG_OPTION_NON_VOLATILE), (self.path(), REG_OPTION_VOLATILE)] {
            let mut key: HKEY = null_mut();
            check(unsafe {
                RegCreateKeyExW(self.root, path.as_ptr(), 0, null(), kind, KEY_WRITE, null(), &mut key, null_mut())
            })?;
            unsafe { RegCloseKey(key) };
        }
        Ok(())
    }

    fn exists(&self) -> bool {
        let mut key: HKEY = null_mut();
        let found = unsafe { RegOpenKeyExW(self.root, self.path().as_ptr(), 0, KEY_READ, &mut key) } == 0;
        if found { unsafe { RegCloseKey(key) }; }
        found
    }

    fn delete(&self) -> io::Result<()> {
        match unsafe { RegDeleteKeyW(self.root, self.path().as_ptr()) } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            code => check(code),
        }
    }

    #[cfg(test)]
    fn delete_with_parent(&self) {
        let _ = self.delete();
        unsafe { RegDeleteKeyW(self.root, wide(&self.parent).as_ptr()) };
    }
}

fn check(code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Instant, UNIX_EPOCH};

    struct Temp { dir: PathBuf, state: StateDir }
    impl std::ops::Deref for Temp { type Target = StateDir; fn deref(&self) -> &StateDir { &self.state } }
    impl Temp {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("tattle-state-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let state = StateDir::for_test(&dir).unwrap();
            Temp { dir, state }
        }
        fn forget_session(&self) { self.state.session.delete().unwrap(); }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            self.state.session.delete_with_parent();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn beat_survives_a_round_trip() {
        let t = Temp::new("beat");
        let b = Beat { service: ProcId { pid: 1234, started: 0x0102030405060708 }, seq: 99, phase: Phase::Running };
        t.write_beat(&b);
        assert_eq!(t.read_beat(), Some(b));
        let other = StateDir::for_test(&t.dir).unwrap();
        assert_eq!(other.read_beat(), Some(b), "the other service sees it too");
    }

    #[test]
    fn no_beat_yet_reads_as_none() {
        assert_eq!(Temp::new("nobeat").read_beat(), None);
    }

    #[test]
    fn second_lock_waits_then_gives_up() {
        let t = Temp::new("lock");
        let first = t.lock(Duration::ZERO).unwrap();
        assert!(first.is_some());
        let start = Instant::now();
        assert!(t.lock(Duration::from_millis(200)).unwrap().is_none());
        assert!(start.elapsed() >= Duration::from_millis(200));
        drop(first);
        assert!(t.lock(Duration::ZERO).unwrap().is_some());
    }

    #[test]
    fn marker_in_this_session() {
        let t = Temp::new("marker");
        assert_eq!(t.load_state().unwrap(), LoadState::default());
        t.mark_loaded().unwrap();
        assert_eq!(t.load_state().unwrap(), LoadState { marker: true, same_session: true, ..Default::default() });
        t.clear_loaded().unwrap();
        assert_eq!(t.load_state().unwrap(), LoadState::default());
        t.clear_loaded().unwrap(); // a second time is fine
    }

    #[test]
    fn marker_after_restart() {
        let t = Temp::new("restart");
        t.mark_loaded().unwrap();
        t.forget_session();
        assert_eq!(t.load_state().unwrap(), LoadState { marker: true, same_session: false, ..Default::default() });
    }

    #[test]
    fn failures_are_kept_to_the_second() {
        let t = Temp::new("failures");
        let times = [100, 200].map(|s| UNIX_EPOCH + Duration::from_secs(s));
        for at in times { t.add_failure(at).unwrap(); }
        assert_eq!(t.load_state().unwrap().failures, times);
    }

    #[test]
    fn clear_holds_resets_everything() {
        let t = Temp::new("clear");
        t.mark_loaded().unwrap();
        t.hold().unwrap();
        for s in 1..=3 { t.add_failure(UNIX_EPOCH + Duration::from_secs(s)).unwrap(); }
        let s = t.load_state().unwrap();
        assert!(s.marker && s.held && s.failures.len() == 3, "{s:?}");
        t.forgive().unwrap();
        let s = t.load_state().unwrap();
        assert!(s.marker && !s.held && s.failures.is_empty(), "the marker belongs to the loaded driver: {s:?}");
        t.clear_holds().unwrap();
        assert_eq!(t.load_state().unwrap(), LoadState::default());
    }

    #[test]
    fn damaged_failures_file_reads_as_empty() {
        let t = Temp::new("damaged");
        std::fs::write(t.dir.join("failures"), [0xFF, 0x00, b'x', b'\n']).unwrap();
        assert_eq!(t.load_state().unwrap(), LoadState::default());
    }

    #[test]
    fn log_keeps_the_latest_lines_and_stays_small() {
        let t = Temp::new("log");
        t.log("first");
        t.log("second");
        let text = std::fs::read_to_string(t.dir.join("log.txt")).unwrap();
        assert!(text.lines().next().unwrap().ends_with(" first") && text.lines().nth(1).unwrap().ends_with(" second"));
        std::fs::write(t.dir.join("log.txt"), vec![b'x'; 2_000_000]).unwrap();
        t.log("third");
        assert!(std::fs::metadata(t.dir.join("log.txt")).unwrap().len() < 100);
    }

    #[test]
    fn note_is_empty_until_set() {
        let t = Temp::new("note");
        assert_eq!(t.note(), "");
        t.set_note("Driver off: you turned it off.").unwrap();
        assert_eq!(t.note(), "Driver off: you turned it off.");
    }
}
