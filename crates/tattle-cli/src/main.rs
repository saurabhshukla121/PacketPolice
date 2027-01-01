// SPDX-License-Identifier: GPL-3.0-only
//! Shows and changes the rules, and shows history.
mod args;
mod history;
mod rules;

use args::Command;
use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::time::SystemTime;
use tattle_core::history::FILE;
use tattle_core::rule::App;
use tattle_win::clock::boot_id;
use tattle_win::data::DataDir;
use tattle_win::program::has_package;
use tattle_win::signature::publisher;
use windows_service::service::ServiceAccess;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = args::parse(&words).and_then(|c| run(&c)) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn run(c: &Command) -> Result<(), String> {
    if unsafe { IsUserAnAdmin() } == 0 { return Err("Run this as administrator.".into()); }
    let data = DataDir::installed();
    if !data.file("").is_dir() { return Err("Tattle is not installed.".into()); }
    let now = SystemTime::now();
    match c {
        Command::Rules => {
            let (set, complaint) = data.load_rules();
            if let Some(text) = complaint { println!("{text}"); }
            for line in rules::list(&set, now, boot_id()) { println!("{line}"); }
        }
        Command::Mode(None) => println!("Connections without a rule are {}.", rules::result(data.load_rules().0.mode)),
        Command::History { since, program, blocked } => {
            let file = data.file(FILE);
            if !file.exists() { return Err("There is no history yet.".into()); }
            let since = now.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().saturating_sub(*since).as_secs() as i64;
            let lines = history::open(&file).and_then(|db| history::lines(&db, since, program.as_deref(), *blocked))
                .map_err(|e| format!("The history cannot be read: {e}"))?;
            if lines.is_empty() { println!("Nothing found."); }
            for line in lines { println!("{line}"); }
        }
        change => {
            // Two changes at once would lose one of them. Windows lets go of the lock if we crash.
            let lock = File::create(data.file("rules.lock")).map_err(|e| e.to_string())?;
            lock.lock().map_err(|e| e.to_string())?;
            let (mut set, complaint) = data.load_rules();
            let text = rules::change(&mut set, change, &Windows, now, boot_id())?;
            if let Some(problem) = complaint {
                println!("{problem}");
                if data.file("rules.json").exists() {
                    fs::copy(data.file("rules.json"), data.file("rules.damaged.json")).map_err(|e| e.to_string())?;
                    println!("The damaged file is kept as rules.damaged.json.");
                }
            }
            data.save_rules(&set).map_err(|e| format!("The rules could not be saved, so nothing changed: {e}"))?;
            println!("{text}");
        }
    }
    Ok(())
}

struct Windows;

impl rules::Look for Windows {
    fn program(&self, path: &str) -> Result<App, String> {
        let real = real_path(Path::new(path)).map_err(|e| format!("There is no program file \"{path}\" ({e})."))?;
        let publisher = publisher(Path::new(&real)).map_err(|e| format!("\"{path}\" cannot be read ({e})."))?;
        Ok(App { path: real, publisher })
    }

    fn has_service(&self, name: &str) -> bool {
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .and_then(|m| m.open_service(name, ServiceAccess::QUERY_STATUS)).is_ok()
    }

    fn has_package(&self, family: &str) -> bool { has_package(family) }
}

/// The path as Windows reports it for the running program: full, and without links.
fn real_path(path: &Path) -> io::Result<String> {
    let real = fs::canonicalize(path)?;
    if !real.is_file() { return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a file")); }
    let real = real.to_string_lossy();
    Ok(match real.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => real.strip_prefix(r"\\?\").unwrap_or(&real).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rules::Look;

    #[test]
    fn a_program_is_found_under_the_path_it_runs_from() {
        let me = std::env::current_exe().unwrap();
        let dir = me.parent().unwrap();
        let typed = format!(r"{}\..\{}\{}", dir.display(), dir.file_name().unwrap().to_string_lossy(), me.file_name().unwrap().to_string_lossy());
        let running = tattle_win::program::process(std::process::id()).unwrap().path;
        assert_eq!(Windows.program(&typed).unwrap().path.to_lowercase(), running.to_lowercase());
        assert!(Windows.program(&dir.to_string_lossy()).is_err(), "a folder is no program");
        assert!(Windows.program(r"C:\missing\x.exe").unwrap_err().contains("no program file"));
    }

    #[test]
    fn only_real_services_are_found() {
        assert!(Windows.has_service("Dnscache") && Windows.has_service("dnscache"));
        assert!(!Windows.has_service("No such service"));
    }
}
