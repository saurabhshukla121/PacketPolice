// SPDX-License-Identifier: GPL-3.0-only
//! Everything both services need from Windows.
pub mod clock;
pub mod data;
pub mod device;
pub mod dnslog;
pub mod driver;
pub mod host;
pub mod program;
pub mod signature;
pub mod state;
pub mod wfp;

/// The names Windows knows our parts by.
pub const SERVICE: &str = "TattleService";
pub const GUARD: &str = "TattleGuard";
pub const DRIVER: &str = "TattleDriver";
pub const INSTALL_DIR: &str = r"C:\Program Files\Tattle";

pub(crate) fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_ref().encode_wide().chain([0]).collect()
}
