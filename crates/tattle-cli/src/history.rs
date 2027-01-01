// SPDX-License-Identifier: GPL-3.0-only
//! Shows what the service recorded.
use rusqlite::{params, Connection, OpenFlags, Row};
use std::path::Path;

pub fn open(file: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(db)
}

/// One line for each program, server and result since a time in seconds since 1970, newest last.
pub fn lines(db: &Connection, since: i64, program: Option<&str>, blocked: bool) -> rusqlite::Result<Vec<String>> {
    db.prepare("
        SELECT strftime('%Y-%m-%d %H:%M:%S', last, 'unixepoch', 'localtime') AS time, allowed, coalesce(path, '') AS path, service, server,
            port, protocol, incoming, rule, sum(opened) AS opened, sum(sent) AS sent, sum(received) AS received
        FROM peer JOIN minute ON peer = peer.id LEFT JOIN program ON program.id = peer.program
        WHERE minute >= ?1 / 60 AND (?2 IS NULL OR instr(lower(coalesce(path, '') || ' ' || service), lower(?2)))
            AND (allowed = 0 OR NOT ?3)
        GROUP BY peer.id ORDER BY last")?
        .query_map(params![since, program, blocked], line)?.collect()
}

fn line(r: &Row) -> rusqlite::Result<String> {
    let (path, service, server) = (r.get::<_, String>("path")?, r.get::<_, String>("service")?, r.get::<_, String>("server")?);
    let mut program = if path.is_empty() { "unknown program" } else { path.rsplit('\\').next().unwrap_or_default() }.to_string();
    if !service.is_empty() { program += &format!(" ({service})"); }
    let (port, protocol) = (r.get::<_, i64>("port")?, r.get::<_, i64>("protocol")?);
    let protocol = match protocol { 6 => "TCP".into(), 17 => "UDP".into(), n => format!("protocol {n}") };
    let server = if r.get("incoming")? { format!("from {server}, our port {port}") }
        else if server.contains(':') { format!("to [{server}]:{port}") } else { format!("to {server}:{port}") };
    let opened = r.get::<_, i64>("opened")?;
    let rule = r.get::<_, Option<i64>>("rule")?.map_or("no rule".into(), |n| format!("rule {n}"));
    Ok(format!("{}  {}  {program} {server} {protocol}, {opened} time{}, {} sent, {} received, {rule}",
        r.get::<_, String>("time")?, if r.get("allowed")? { "allowed" } else { "blocked" }, if opened == 1 { "" } else { "s" },
        size(r.get("sent")?), size(r.get("received")?)))
}

fn size(bytes: i64) -> String {
    let (size, unit) = [(1 << 30, "GB"), (1 << 20, "MB"), (1 << 10, "KB")].into_iter().find(|(s, _)| bytes >= *s).unwrap_or((1, "bytes"));
    let n = bytes as f64 / size as f64;
    if n < 10.0 && n.fract() >= 0.05 { format!("{n:.1} {unit}") } else { format!("{n:.0} {unit}") }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tattle_core::history::TABLES;

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(TABLES).unwrap();
        db.execute_batch(r"
            INSERT INTO program VALUES (1, 'C:\Game.exe', 'Example Ltd', NULL), (2, 'C:\svchost.exe', 'Microsoft Corporation', NULL);
            INSERT INTO peer VALUES (1, 1, 2, '', 'example.com', 443, 6, 0, 1, NULL, 1, 60, 6000, 9),
                (2, 1, 0, '', '2001:db8::1', 53, 17, 0, 0, 4, 0, 6000, 6060, 1),
                (3, 2, 0, 'Dhcp', '10.0.0.1', 67, 17, 1, 1, 1000002, 0, 6000, 6001, 1),
                (4, 0, 0, '', '1.2.3.4', 80, 6, 0, 1, NULL, 1, 60, 61, 1);
            INSERT INTO minute VALUES (1, 1, 7, 100, 100), (100, 1, 2, 2048, 5242880), (101, 2, 1, 0, 0), (100, 3, 1, 0, 0), (1, 4, 1, 0, 0);
        ").unwrap();
        db
    }

    #[test]
    fn rows_since_a_time_newest_last() {
        let all = lines(&db(), 6000, None, false).unwrap();
        let has = |i: usize, parts: &[&str]| for p in parts { assert!(all[i].contains(p), "{p}: {all:#?}"); };
        assert_eq!(all.len(), 3);
        has(0, &["allowed", "Game.exe", "to example.com:443 TCP", "2 times", "2 KB sent", "5 MB received", "no rule"]);
        has(1, &["allowed", "svchost.exe (Dhcp)", "from 10.0.0.1, our port 67 UDP", "1 time", "rule 1000002"]);
        has(2, &["blocked", "Game.exe", "to [2001:db8::1]:53 UDP", "rule 4"]);
        assert_eq!(lines(&db(), 0, None, false).unwrap().len(), 4);
        assert!(lines(&db(), 0, None, false).unwrap()[0].contains("unknown program"));
    }

    #[test]
    fn filters_by_program_and_result() {
        assert_eq!(lines(&db(), 0, Some("gAME"), false).unwrap().len(), 2);
        assert_eq!(lines(&db(), 0, Some("dhcp"), false).unwrap().len(), 1);
        assert_eq!(lines(&db(), 0, Some("game"), true).unwrap().len(), 1);
        assert_eq!(lines(&db(), 0, Some("%"), false).unwrap().len(), 0);
    }
}
