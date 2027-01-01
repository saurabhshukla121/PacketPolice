// SPDX-License-Identifier: GPL-3.0-only
//! Who signed a program. Checking reads the whole file, so results are remembered.
use crate::clock::{Opened, ProcId};
use crate::data::DataDir;
use crate::program::Process;
use crate::wide;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use tattle_core::rule::{App, Publisher};
use windows_sys::core::PCSTR;
use windows_sys::Wdk::System::Threading::NtQueryInformationProcess;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    szOID_COMMON_NAME, szOID_ORGANIZATION_NAME, CertGetNameStringW, CERT_CONTEXT, CERT_NAME_ATTR_TYPE,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FileBasicInfo, FileIdInfo, GetDriveTypeW, GetFileInformationByHandleEx, FILE_BASIC_INFO, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_ID_INFO, FILE_INFO_BY_HANDLE_CLASS,
};
use windows_sys::Win32::System::Ioctl::{FSCTL_READ_FILE_USN_DATA, READ_FILE_USN_DATA, USN_RECORD_V2, USN_RECORD_V3};
use windows_sys::Win32::System::Threading::PROCESS_QUERY_INFORMATION;
use windows_sys::Win32::System::WindowsProgramming::DRIVE_REMOTE;
use windows_sys::Win32::System::IO::DeviceIoControl;

const STORE: &str = "signatures.json";

/// Who signed this file. Reads all of it, but never uses the network, which may be waiting for us.
pub fn publisher(path: &Path) -> io::Result<Publisher> {
    if !on_this_pc(&path.to_string_lossy()) { return Ok(Publisher::Unsigned); }
    Ok(publisher_of(&File::open(path)?, path))
}

/// Only `X:\…` on a drive of this PC.
fn on_this_pc(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\" && unsafe { GetDriveTypeW(wide(&path[..3]).as_ptr()) } != DRIVE_REMOTE
}

fn publisher_of(file: &File, path: &Path) -> Publisher {
    let path = wide(path.as_os_str());
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: path.as_ptr(), hFile: file.as_raw_handle() as _,
        pgKnownSubject: null_mut(),
    };
    verify(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut info })
        .or_else(|| catalog_publisher(file, &path)).map_or(Publisher::Unsigned, Publisher::Signed)
}

/// Most programs of Windows carry no signature. Their checksums are listed in signed catalogs.
fn catalog_publisher(file: &File, path: &[u16]) -> Option<String> {
    let file = file.as_raw_handle() as HANDLE;
    unsafe {
        let mut admin = 0;
        if CryptCATAdminAcquireContext2(&mut admin, null(), wide("SHA256").as_ptr(), null(), 0) == 0 { return None; }
        let (mut hash, mut size) = ([0u8; 64], 64);
        let hashed = CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut size, hash.as_mut_ptr(), 0) != 0;
        let catalog = if hashed { CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), size, 0, null_mut()) } else { 0 };
        let mut found = None;
        if catalog != 0 {
            let mut place = CATALOG_INFO { cbStruct: size_of::<CATALOG_INFO>() as u32, wszCatalogFile: [0; 260] };
            if CryptCATCatalogInfoFromContext(catalog, &mut place, 0) != 0 {
                let tag = wide(hash[..size as usize].iter().map(|b| format!("{b:02X}")).collect::<String>());
                let mut info = WINTRUST_CATALOG_INFO {
                    cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32, pcwszCatalogFilePath: place.wszCatalogFile.as_ptr(),
                    pcwszMemberTag: tag.as_ptr(), pcwszMemberFilePath: path.as_ptr(), hMemberFile: file,
                    pbCalculatedFileHash: hash.as_mut_ptr(), cbCalculatedFileHash: size, hCatAdmin: admin,
                    ..std::mem::zeroed()
                };
                found = verify(WTD_CHOICE_CATALOG, WINTRUST_DATA_0 { pCatalog: &mut info });
            }
            CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
        }
        CryptCATAdminReleaseContext(admin, 0);
        found
    }
}

/// The signer's name if Windows trusts the signature.
fn verify(kind: u32, what: WINTRUST_DATA_0) -> Option<String> {
    unsafe {
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32, dwUIChoice: WTD_UI_NONE, fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: kind, Anonymous: what, dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL, ..std::mem::zeroed()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let nobody = -1isize as _; // no window to ask anything in
        let trusted = WinVerifyTrust(nobody, &mut action, (&raw mut data).cast()) == 0;
        let name = if trusted { signer(data.hWVTStateData) } else { None };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nobody, &mut action, (&raw mut data).cast());
        name
    }
}

unsafe fn signer(state: HANDLE) -> Option<String> {
    let all = WTHelperProvDataFromStateData(state);
    if all.is_null() { return None; }
    let first = WTHelperGetProvSignerFromChain(all, 0, 0, 0);
    if first.is_null() { return None; }
    let cert = WTHelperGetProvCertFromChain(first, 0);
    if cert.is_null() { return None; }
    [szOID_ORGANIZATION_NAME, szOID_COMMON_NAME].into_iter().find_map(|part| name_in((*cert).pCert, part))
}

unsafe fn name_in(cert: *const CERT_CONTEXT, part: PCSTR) -> Option<String> {
    let mut text = [0u16; 512];
    let size = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, part.cast(), text.as_mut_ptr(), text.len() as u32);
    (size > 1).then(|| String::from_utf16_lossy(&text[..size as usize - 1]))
}

/// Differs whenever the file was changed. Programs can set the times of a file, but not its number in
/// the drive's change journal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Stamp { drive: u64, file: [u8; 16], size: u64, changed: i64, journal: i64 }

impl Stamp {
    /// None if the drive keeps no journal. Then nothing proves that the file is unchanged.
    fn of(file: &File) -> Option<Self> {
        let id: FILE_ID_INFO = info(file, FileIdInfo)?;
        let times: FILE_BASIC_INFO = info(file, FileBasicInfo)?;
        Some(Self { drive: id.VolumeSerialNumber, file: id.FileId.Identifier, size: file.metadata().ok()?.len(),
            changed: times.ChangeTime, journal: journal_number(file)? })
    }
}

fn info<T>(file: &File, kind: FILE_INFO_BY_HANDLE_CLASS) -> Option<T> {
    unsafe {
        let mut out: T = std::mem::zeroed();
        let ok = GetFileInformationByHandleEx(file.as_raw_handle() as _, kind, (&raw mut out).cast(), size_of::<T>() as u32) != 0;
        ok.then_some(out)
    }
}

fn journal_number(file: &File) -> Option<i64> {
    let (versions, mut out, mut size) = (READ_FILE_USN_DATA { MinMajorVersion: 2, MaxMajorVersion: 3 }, [0u64; 128], 0);
    unsafe {
        let ok = DeviceIoControl(file.as_raw_handle() as _, FSCTL_READ_FILE_USN_DATA, (&raw const versions).cast(),
            size_of_val(&versions) as u32, out.as_mut_ptr().cast(), size_of_val(&out) as u32, &mut size, null_mut()) != 0;
        if !ok || (size as usize) < size_of::<USN_RECORD_V2>() { return None; }
        let record = out.as_ptr().cast::<USN_RECORD_V2>();
        let number = if (*record).MajorVersion == 2 { (*record).Usn } else { (*out.as_ptr().cast::<USN_RECORD_V3>()).Usn };
        (number != 0).then_some(number)
    }
}

/// The file at this process's path, if the process was really started from it. A running program can
/// be moved away and another file put in its place.
fn started_from(p: &Process) -> Option<File> {
    const PROCESS_IMAGE_FILE_MAPPING: i32 = 44; // asks whether an open file is the one the process runs
    const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001_u32 as i32;
    let file = File::options().access_mode(FILE_GENERIC_READ | FILE_GENERIC_EXECUTE).open(&p.path).ok()?;
    let answer = Opened::open(p.id.pid, PROCESS_QUERY_INFORMATION).ok().map(|process| {
        let mut handle = file.as_raw_handle() as HANDLE;
        unsafe { NtQueryInformationProcess(process.0, PROCESS_IMAGE_FILE_MAPPING, (&raw mut handle).cast(), size_of::<HANDLE>() as u32, null_mut()) }
    });
    let same = match answer {
        Some(0) => true,
        Some(STATUS_UNSUCCESSFUL) => false,
        // Not for us to ask, as with protected programs. Windows still tells where the file is now.
        _ => crate::program::path_of(p.id).is_some_and(|now| now.eq_ignore_ascii_case(&p.path)),
    };
    same.then_some(file)
}

/// Remembers who signed which file, also on disk.
pub struct Signatures { data: DataDir, inner: Mutex<Inner> }

#[derive(Default)]
struct Inner {
    /// By path in lower case.
    files: HashMap<String, Checked>,
    processes: HashMap<ProcId, Publisher>,
    unsaved: bool,
}

#[derive(Serialize, Deserialize)]
struct Checked { stamp: Stamp, publisher: Publisher }

impl Signatures {
    pub fn open(d: &DataDir) -> Self {
        let saved = fs::read(d.file(STORE)).unwrap_or_default();
        let mut files: HashMap<String, Checked> = serde_json::from_slice(&saved).unwrap_or_default();
        files.retain(|path, _| Path::new(path).exists());
        Self { data: d.clone(), inner: Mutex::new(Inner { files, ..Default::default() }) }
    }

    /// From memory only, and only if [`Self::check_process`] has seen this very process. Windows lets
    /// nobody change the file of a running program.
    pub fn known(&self, p: &Process) -> Option<Publisher> {
        if !p.path.contains(":\\") { return Some(Publisher::Unsigned); }
        self.inner.lock().unwrap().processes.get(&p.id).cloned()
    }

    /// Slow unless the file is unchanged since the last check.
    pub fn check_process(&self, p: &Process) -> Publisher {
        let file = if on_this_pc(&p.path) { started_from(p) } else { None };
        let publisher = file.map_or(Publisher::Unsigned, |file| self.check_file(&p.path, &file));
        let mut inner = self.inner.lock().unwrap();
        inner.processes.insert(p.id, publisher.clone());
        if inner.processes.len() % 1024 == 0 { inner.processes.retain(|id, _| id.alive()); }
        publisher
    }

    /// Slow unless the file is unchanged. A file that cannot be read counts as unsigned.
    pub fn check(&self, path: &str) -> Publisher {
        let file = if on_this_pc(path) { File::open(path).ok() } else { None };
        file.map_or(Publisher::Unsigned, |file| self.check_file(path, &file))
    }

    fn check_file(&self, path: &str, file: &File) -> Publisher {
        let before = Stamp::of(file);
        if let Some(known) = self.unchanged(path, before.as_ref()) { return known; }
        let publisher = publisher_of(file, Path::new(path));
        if let Some(stamp) = before.filter(|b| Stamp::of(file).as_ref() == Some(b)) {
            let mut inner = self.inner.lock().unwrap();
            inner.files.insert(path.to_lowercase(), Checked { stamp, publisher: publisher.clone() });
            inner.unsaved = true;
        }
        publisher
    }

    fn unchanged(&self, path: &str, now: Option<&Stamp>) -> Option<Publisher> {
        let inner = self.inner.lock().unwrap();
        inner.files.get(&path.to_lowercase()).filter(|c| Some(&c.stamp) == now).map(|c| c.publisher.clone())
    }

    #[cfg(test)]
    fn remembered(&self, path: &str) -> Option<Publisher> { self.unchanged(path, Stamp::of(&File::open(path).unwrap()).as_ref()) }

    /// Paths of checked programs that this rule entry means, for filters that cannot do patterns.
    pub fn seen(&self, app: &App) -> Vec<String> {
        let inner = self.inner.lock().unwrap();
        inner.files.iter().filter(|(path, c)| app.is(path, &c.publisher)).map(|(path, _)| path.clone()).collect()
    }

    /// Writes new results to disk, if there are any. Losing them only costs time.
    pub fn save(&self) {
        let json = {
            let mut inner = self.inner.lock().unwrap();
            if !std::mem::take(&mut inner.unsaved) { return; }
            serde_json::to_vec(&inner.files)
        };
        if let Ok(json) = json { let _ = self.data.write_safely(STORE, &json); }
    }
}

impl Drop for Signatures { fn drop(&mut self) { self.save(); } }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::tests::Temp;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};
    use tattle_core::rule::same_program_path;

    fn system(name: &str) -> PathBuf { Path::new(&std::env::var("SystemRoot").unwrap()).join("System32").join(name) }
    fn text(path: &Path) -> String { path.to_string_lossy().into_owned() }
    fn microsoft() -> Publisher { Publisher::Signed("Microsoft Corporation".into()) }

    #[test]
    fn windows_program_is_signed_by_microsoft() {
        assert_eq!(publisher(&system("svchost.exe")).unwrap(), microsoft());
        assert_eq!(publisher(&system("sort.exe")).unwrap(), microsoft(), "signed by catalog only");
    }

    #[test]
    fn this_test_program_is_unsigned() {
        assert_eq!(publisher(&std::env::current_exe().unwrap()).unwrap(), Publisher::Unsigned);
    }

    #[test]
    fn changed_signed_file_is_unsigned() {
        let t = Temp::new("tampered");
        let file = t.dir.join("x.exe");
        let mut bytes = fs::read(system("sort.exe")).unwrap();
        fs::write(&file, &bytes).unwrap();
        assert_eq!(publisher(&file).unwrap(), microsoft());
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        fs::write(&file, &bytes).unwrap();
        assert_eq!(publisher(&file).unwrap(), Publisher::Unsigned);
    }

    #[test]
    fn changed_file_is_checked_again() {
        let t = Temp::new("changed");
        let (file, all) = (t.dir.join("x.exe"), Signatures::open(&t));
        fs::write(&file, "one").unwrap();
        let time = fs::metadata(&file).unwrap().modified().unwrap();
        all.check(&text(&file));
        assert_eq!(all.remembered(&text(&file)), Some(Publisher::Unsigned));
        fs::write(&file, "two").unwrap();
        File::options().write(true).open(&file).unwrap().set_modified(time).unwrap();
        assert_eq!(all.remembered(&text(&file)), None);
    }

    #[test]
    fn result_survives_a_restart() {
        let t = Temp::new("restart");
        let file = t.dir.join("X.exe");
        fs::copy(system("sort.exe"), &file).unwrap();
        assert_eq!(Signatures::open(&t).check(&text(&file)), microsoft());
        let again = Signatures::open(&t);
        assert_eq!(again.remembered(&text(&file)), Some(microsoft()));
        let rule = |publisher| App { path: same_program_path(&text(&file)), publisher };
        assert_eq!(again.seen(&rule(microsoft())), [text(&file).to_lowercase()]);
        assert_eq!(again.seen(&rule(Publisher::Unsigned)), [""; 0]);
        fs::write(t.dir.join("signatures.json"), "damaged").unwrap();
        assert_eq!(Signatures::open(&t).remembered(&text(&file)), None);
    }

    #[test]
    fn deleted_programs_are_forgotten_at_the_next_start() {
        let t = Temp::new("deleted");
        let file = t.dir.join("x.exe");
        fs::write(&file, "one").unwrap();
        Signatures::open(&t).check(&text(&file));
        fs::remove_file(&file).unwrap();
        assert!(Signatures::open(&t).inner.lock().unwrap().files.is_empty());
    }

    #[test]
    fn network_path_is_unsigned_without_being_opened() {
        let t = Temp::new("network");
        let begun = Instant::now();
        for path in [r"\\server.invalid\share\x.exe", r"\\?\UNC\server.invalid\share\x.exe", r"\Device\Mup\server\x.exe", "System"] {
            assert_eq!(publisher(Path::new(path)).unwrap(), Publisher::Unsigned);
            assert_eq!(Signatures::open(&t).check(path), Publisher::Unsigned);
        }
        assert!(begun.elapsed() < Duration::from_millis(50), "{:?}", begun.elapsed());
        assert_eq!(Signatures::open(&t).check(&text(&t.dir.join("missing.exe"))), Publisher::Unsigned);
    }

    /// Waits for input until it is ended.
    struct Running(Child);
    impl Running {
        fn start(path: &Path) -> Self { Self(Command::new(path).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap()) }
        fn process(&self) -> Process { crate::program::process(self.0.id()).unwrap() }
    }
    impl Drop for Running { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }

    #[test]
    fn known_only_once_this_process_was_checked() {
        let t = Temp::new("known");
        let (all, run) = (Signatures::open(&t), Running::start(&system("sort.exe")));
        assert_eq!(all.known(&run.process()), None);
        assert_eq!(all.check_process(&run.process()), microsoft());
        assert_eq!(all.known(&run.process()), Some(microsoft()));
        assert_eq!(all.known(&Running::start(&system("sort.exe")).process()), None, "another process");
    }

    /// Starts an unsigned program and then puts a signed one in its place.
    fn borrowed(name: &str, swap: fn(&Path)) {
        let t = Temp::new(name);
        let (folder, all) = (t.dir.join("app"), Signatures::open(&t));
        let path = folder.join("x.exe");
        fs::create_dir(&folder).unwrap();
        let mut bytes = fs::read(system("sort.exe")).unwrap();
        bytes.push(0); // no longer what Microsoft signed
        fs::write(&path, bytes).unwrap();
        let run = Running::start(&path);
        let asked_before = run.process();
        assert!(started_from(&asked_before).is_some());
        swap(&t.dir);
        fs::copy(system("sort.exe"), &path).unwrap();
        assert!(started_from(&asked_before).is_none());
        assert_eq!(all.check(&text(&path)), microsoft(), "the file itself is fine");
        assert_eq!(all.check_process(&asked_before), Publisher::Unsigned);
        assert_eq!(all.check_process(&run.process()), Publisher::Unsigned);
    }

    #[test]
    fn a_program_cannot_borrow_the_signature_of_a_file_put_in_its_place() {
        borrowed("borrowed-file", |dir| fs::rename(dir.join(r"app\x.exe"), dir.join("hidden.exe")).unwrap());
    }

    #[test]
    fn nor_that_of_a_folder_put_in_its_place() {
        borrowed("borrowed-folder", |dir| {
            fs::rename(dir.join("app"), dir.join("hidden")).unwrap();
            fs::create_dir(dir.join("app")).unwrap();
        });
    }
}
