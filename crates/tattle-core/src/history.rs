// SPDX-License-Identifier: GPL-3.0-only
//! The form of the history database, for those who write and read it.

pub const FILE: &str = "history.db";

/// Unknown is 0 or '', because SQLite takes every NULL as different in a UNIQUE list.
/// A publisher is NULL if it was not checked and '' if there is none. Times are seconds since 1970.
pub const TABLES: &str = "
CREATE TABLE IF NOT EXISTS program (id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, publisher TEXT, package TEXT);
CREATE TABLE IF NOT EXISTS peer (id INTEGER PRIMARY KEY, program INTEGER, via INTEGER, service TEXT, server TEXT NOT NULL,
  port INTEGER, protocol INTEGER, incoming INTEGER, allowed INTEGER, rule INTEGER, review INTEGER,
  first INTEGER, last INTEGER, count INTEGER,
  UNIQUE (program, via, service, server, port, protocol, incoming, allowed));
CREATE TABLE IF NOT EXISTS minute (minute INTEGER, peer INTEGER, opened INTEGER, sent INTEGER, received INTEGER,
  PRIMARY KEY (minute, peer)) WITHOUT ROWID;
PRAGMA user_version = 1;";
