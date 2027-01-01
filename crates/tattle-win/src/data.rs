// SPDX-License-Identifier: GPL-3.0-only
//! The user's rules and everything else Tattle keeps. The installer closes the folder to
//! everyone but Windows and administrators.
use crate::{wide, INSTALL_DIR};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tattle_core::fallback::{self, Filter};
use tattle_core::ruleset::Ruleset;
use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};

const RULES: &str = "rules.json";
const PREVIOUS: &str = "rules.previous.json";
const BLOCKS: &str = "fallback.json";

#[derive(Debug, Clone)]
pub struct DataDir(PathBuf);

impl DataDir {
    pub fn installed() -> Self { Self(Path::new(INSTALL_DIR).join("data")) }
    pub fn for_test(dir: &Path) -> Self { Self(dir.into()) }
    pub fn file(&self, name: &str) -> PathBuf { self.0.join(name) }

    /// For starting up: always gives rules to work with, and says so if they are not the saved ones.
    pub fn load_rules(&self) -> (Ruleset, Option<String>) {
        if let Ok(r) = self.read_rules() { return (r, None); }
        if let Ok(r) = self.read(PREVIOUS) { return (r, Some("Rules could not be read. Using the previous version.".into())); }
        if !self.file(RULES).exists() && !self.file(PREVIOUS).exists() { return (Ruleset::default(), None); }
        (Ruleset::default(), Some("Rules could not be read. Only built-in rules apply.".into()))
    }

    /// The saved rules, or why they cannot be used.
    pub fn read_rules(&self) -> Result<Ruleset, String> { self.read(RULES) }

    fn read(&self, name: &str) -> Result<Ruleset, String> {
        Ruleset::parse(&fs::read_to_string(self.file(name)).map_err(|e| e.to_string())?)
    }

    /// None if Windows does not say.
    pub fn free_space(&self) -> Option<u64> {
        let mut free = 0;
        let ok = unsafe { GetDiskFreeSpaceExW(wide(&self.0).as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) };
        (ok != 0).then_some(free)
    }

    /// Keeps the version before, unless that one is damaged.
    pub fn save_rules(&self, r: &Ruleset) -> io::Result<()> {
        if let Ok(old) = self.read_rules() { self.write_safely(PREVIOUS, old.to_json().as_bytes())?; }
        self.write_safely(RULES, r.to_json().as_bytes())
    }

    /// What Windows' filters have to do when Tattle fails.
    pub fn save_blocks(&self, filters: &[Filter]) -> io::Result<()> {
        self.write_safely(BLOCKS, fallback::to_json(filters).as_bytes())
    }

    /// Nothing saved means no blocks.
    pub fn read_blocks(&self) -> Result<Vec<Filter>, String> {
        match fs::read_to_string(self.file(BLOCKS)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(e.to_string()),
            Ok(json) => fallback::parse(&json),
        }
    }

    /// Changes whenever the rules are saved.
    pub fn stamp(&self) -> Option<(u64, SystemTime)> {
        let m = fs::metadata(self.file(RULES)).ok()?;
        Some((m.len(), m.modified().ok()?))
    }

    /// Whoever reads the file finds either all of the old or all of the new content, even after a power cut.
    pub fn write_safely(&self, name: &str, data: &[u8]) -> io::Result<()> {
        let new = self.file(&format!("{name}.new"));
        let mut f = File::create(&new)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        let ok = unsafe {
            MoveFileExW(wide(&new).as_ptr(), wide(self.file(name)).as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
        };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

/// Notices when the rules were saved.
pub struct Watch { data: DataDir, used: Option<(u64, SystemTime)>, refused: Option<(u64, SystemTime)> }

impl Watch {
    /// Call it before reading the rules for the first time.
    pub fn new(data: &DataDir) -> Self { Self { used: data.stamp(), refused: None, data: data.clone() } }

    /// New rules, or once why they cannot be used. None if there is nothing new.
    pub fn look(&mut self) -> Option<Result<Ruleset, String>> {
        let now = self.data.stamp();
        if now == self.used { return None; }
        match self.data.read_rules() {
            Ok(r) => {
                (self.used, self.refused) = (now, None);
                Some(Ok(r))
            }
            // It is tried again each time, as another program may just have the file open.
            Err(_) if now == self.refused => None,
            Err(e) => {
                self.refused = now;
                Some(Err(e))
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tattle_core::rule::{Action, Rule};

    pub struct Temp { pub dir: PathBuf, pub data: DataDir }
    impl std::ops::Deref for Temp { type Target = DataDir; fn deref(&self) -> &DataDir { &self.data } }
    impl Temp {
        pub fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("tattle-data-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Temp { data: DataDir::for_test(&dir), dir }
        }
    }
    impl Drop for Temp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.dir); } }

    fn with(id: u64) -> Ruleset { Ruleset { rules: vec![Rule::new(id, Action::Deny)], ..Default::default() } }

    #[test]
    fn no_file_means_no_rules_and_no_complaint() {
        assert_eq!(Temp::new("none").load_rules(), (Ruleset::default(), None));
    }

    #[test]
    fn saved_rules_come_back() {
        let t = Temp::new("save");
        let before = t.stamp();
        for id in [1, 2] {
            t.save_rules(&with(id)).unwrap();
            assert_eq!(t.load_rules(), (with(id), None));
            assert_eq!(t.read_rules(), Ok(with(id)));
        }
        assert_ne!(t.stamp(), before);
    }

    #[test]
    fn damaged_file_uses_the_previous_one() {
        let t = Temp::new("damaged");
        t.save_rules(&with(1)).unwrap();
        t.save_rules(&with(2)).unwrap();
        fs::write(t.dir.join("rules.json"), "{ not rules").unwrap();
        assert_eq!(t.load_rules(), (with(1), Some("Rules could not be read. Using the previous version.".into())));
        assert!(t.read_rules().is_err());
        t.save_rules(&with(3)).unwrap(); // must not replace the good copy by the damaged file
        fs::write(t.dir.join("rules.json"), "").unwrap();
        assert_eq!(t.load_rules().0, with(1));
    }

    #[test]
    fn both_damaged_leaves_the_built_in_rules() {
        let t = Temp::new("both");
        for f in ["rules.json", "rules.previous.json"] { fs::write(t.dir.join(f), [0xFF, 0]).unwrap(); }
        assert_eq!(t.load_rules(), (Ruleset::default(), Some("Rules could not be read. Only built-in rules apply.".into())));
    }

    #[test]
    fn missing_file_with_a_previous_one_is_not_normal() {
        let t = Temp::new("gone");
        t.save_rules(&with(1)).unwrap();
        t.save_rules(&with(2)).unwrap();
        fs::remove_file(t.dir.join("rules.json")).unwrap();
        assert_eq!(t.load_rules(), (with(1), Some("Rules could not be read. Using the previous version.".into())));
    }

    #[test]
    fn failed_save_keeps_the_old_file() {
        let t = Temp::new("failed");
        t.save_rules(&with(1)).unwrap();
        fs::create_dir(t.dir.join("rules.json.new")).unwrap();
        assert!(t.save_rules(&with(2)).is_err());
        assert_eq!(t.load_rules(), (with(1), None));
    }

    #[test]
    fn free_space_is_known() { assert!(Temp::new("space").free_space().is_some_and(|n| n > 0)); }

    #[test]
    fn saved_blocks_come_back_and_damaged_ones_are_an_error() {
        let t = Temp::new("blocks");
        assert_eq!(t.read_blocks(), Ok(vec![]));
        let block = Filter { block: true, program: None, remote: vec![], ports: Some((25, 25)), protocol: None, direction: None };
        t.save_blocks(&[block.clone()]).unwrap();
        assert_eq!(t.read_blocks(), Ok(vec![block]));
        fs::write(t.dir.join("fallback.json"), "{").unwrap();
        assert!(t.read_blocks().is_err());
    }

    #[test]
    fn new_rules_are_noticed_and_damaged_ones_reported_once() {
        let t = Temp::new("watch");
        let mut w = Watch::new(&t);
        assert_eq!(w.look(), None);
        t.save_rules(&with(1)).unwrap();
        assert_eq!(w.look(), Some(Ok(with(1))));
        assert_eq!(w.look(), None);
        fs::write(t.dir.join("rules.json"), "{ not rules").unwrap();
        assert!(matches!(w.look(), Some(Err(_))));
        assert_eq!(w.look(), None);
        t.save_rules(&with(22)).unwrap();
        assert_eq!(w.look(), Some(Ok(with(22))));
    }
}
