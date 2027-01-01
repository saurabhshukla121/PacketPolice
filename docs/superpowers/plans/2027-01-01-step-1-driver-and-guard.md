# Step 1: Driver and Guard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A background service that loads Portmaster's driver and allows everything, and a guard service that always gets the internet back if the first one fails.

**Architecture:** Pure decision logic lives in `tattle-core` and is tested without Windows. `tattle-win` wraps the driver, the Windows service manager and a small state folder shared by both services. `tattle-service` and `tattle-guard` are thin programs on top. A developer-only tool runs the live checks.

**Tech Stack:** Rust 1.99 (edition 2021), `windows-sys` 0.101, `windows-service` 0.8.1, `sha2` 0.11.3, PowerShell 5.1 scripts.

**Spec:** [2027-01-01-network-monitor-firewall-design.md](../specs/2027-01-01-network-monitor-firewall-design.md), phase 1 step 1, plus sections 3, 4, 6 and 11.

## Where this fits

Only step 1 is planned in detail, because its live checks decide whether the driver stays. Each later step gets its own plan when the one before it passes.

| Step | Result | Plan |
|---|---|---|
| **1. Driver and guard** | Everything allowed, recovery proven | This document |
| 2. Decisions | Programs, names, rules, history, fallback filters | After step 1 |
| 3. Monitor | Window, chart, tray | After step 2 |
| 4. Alerts and rules | Holding connections and asking | After step 3 |
| 5. Everyday use | Installer, start with Windows, day-long test | After step 4 |

Fallback filters belong to step 2. In step 1 nothing is ever blocked, so there are no blocks to preserve.

## Global Constraints

- Driver: `portmaster-kext_v2-1-2.sys`, 293,568 bytes, SHA-256 `f05ebe81e799fd925a143c1ca44761275fef319c7b63fefb0c80f24101a6729c`, interface version `[2, 1, 2, 0]`. Checked before every load. Any other version is refused.
- The driver file is never committed to the repository.
- Loading the driver needs the user's OK **each session**. So does installing the two services. Tasks 1 to 7 load nothing.
- Our driver entry is named `TattleDriver`, demand start. Never stop, delete or send commands to an entry named `PortmasterKext` or `PortmasterCore`.
- Services `TattleService` and `TattleGuard`: LocalSystem, **manual start** throughout this step, restarted by Windows after 1 second if they crash.
- Installed files live in `C:\Program Files\Tattle`, shared state in `C:\Program Files\Tattle\state`. Both are writable by administrators only. Services never run from the project folder.
- Heartbeat every 1 second; no beat once an event has waited more than 2 seconds for an automatic answer; the guard acts after 5 seconds of silence, or at once if the service process is gone.
- Three failures within 10 minutes: stop loading the driver until the user turns it on again.
- Internet back within 10 seconds of any failure.
- Every source file starts with `// SPDX-License-Identifier: GPL-3.0-only`.
- `cargo test --workspace` must pass without administrator rights and without the driver.
- The spike in `spike/` stays unchanged as a reference until Task 8 is done.

## Review Focus

1. **The PC sleeps and wakes.** The gap must not look like a hang. Timers ignore time spent asleep. → Task 2 tests the timing, Task 5 uses the right clock; a real sleep is tested in step 5
2. **Portmaster is installed.** Tattle says so and leaves it alone. → Task 3
3. **The driver file is missing or altered.** Internet keeps working and the status names the reason. → Task 3, Task 4
4. **Hundreds of connections at once**, with messages split across reads. Each is answered exactly once. → Task 4
5. **Windows restarts normally while the driver is loaded.** The next start must not mistake it for a blue screen. → Task 2, Task 4

## Files

```
Cargo.toml                            workspace
.gitignore                            target/, *.sys, spike/driver/, spike/result.txt
LICENSE                               GPL-3.0 text
crates/tattle-core/src/message.rs     driver messages in and out
crates/tattle-core/src/watch.rs       when the guard must act
crates/tattle-core/src/load.rs        whether the driver may be loaded
crates/tattle-win/src/device.rs       open, read, write, version, shutdown
crates/tattle-win/src/driver.rs       check, load, unload the driver
crates/tattle-win/src/state.rs        heartbeat, lock, loaded marker, failures
crates/tattle-win/src/clock.rs        time that excludes sleep; process identity
crates/tattle-service/src/pump.rs     read events, answer, housekeeping
crates/tattle-service/src/main.rs     Windows service lifecycle
crates/tattle-guard/src/recover.rs    recovery sequence
crates/tattle-guard/src/main.rs       service, and commands: on, off, status
crates/tattle-livecheck/src/main.rs   developer-only measurements
scripts/fetch-driver.ps1  scripts/install-dev.ps1  scripts/uninstall-dev.ps1
scripts/live-a-speed.ps1  scripts/live-b-recovery.ps1
```

---

### Task 1: Workspace and driver messages

**Files:** Create `Cargo.toml`, `.gitignore`, `LICENSE`, `crates/tattle-core/{Cargo.toml,src/lib.rs,src/message.rs}`. Tests are inside `message.rs`. Start from `spike/kext-test/src/proto.rs`.

**Interfaces — Produces:**

```rust
pub struct Flow { pub protocol: u8, pub local: SocketAddr, pub remote: SocketAddr }
pub struct NewConn { pub id: u64, pub pid: u64, pub inbound: bool, pub flow: Flow,
                     pub at_connect: bool, pub payload: Vec<u8> }
pub struct Ended { pub pid: u64, pub inbound: bool, pub flow: Flow }
pub struct Traffic { pub flow: Flow, pub sent: u64, pub received: u64 }
pub enum Event { New(NewConn), Ended(Ended), Traffic(Vec<Traffic>), Log(u8, String) }
#[repr(u8)] pub enum Verdict { AcceptPacket = 2, Accept = 3, Block = 5 }
pub enum Command { Shutdown, Verdict(u64, Verdict), GetTraffic, CleanEnded }
impl Command { pub fn encode(&self) -> Vec<u8> }
#[derive(Default)] pub struct Parser;
impl Parser { pub fn push(&mut self, data: &[u8]) -> Result<Vec<Event>, String> }
```

All types derive `Debug, Clone, PartialEq`.

**Wire format** (numbers little-endian, addresses in network order, `ip` is 4 or 16 bytes). Every event is `type u8, size u32, body`.

| Type | Body |
|---|---|
| 0 log | severity u8, text |
| 1 / 2 new, IPv4 / IPv6 | id u64, pid u64, direction u8 (1 = in), protocol u8, local ip, remote ip, local port u16, remote port u16, layer u8 (4 = at connect, 3 = single packet), payload length u32, payload |
| 3 / 4 ended | pid u64, direction u8, protocol u8, local ip, remote ip, local port u16, remote port u16 |
| 5 / 6 traffic | protocol u8, count u32, then count × (local ip, local port u16, remote ip, remote port u16, sent u64, received u64) |

Commands: shutdown `[0]`; verdict `[1, id u64, verdict u8]`; traffic `[6]`; clean ended `[8]`.

- [ ] **Step 1:** `git init` in the project root, then write the workspace files. Members: `crates/*`; `spike` excluded. `git status` must not list any `.sys` file.
- [ ] **Step 2: Write failing tests.** Carry over the spike's four tests, adjusted to the new types, and add:

```rust
#[test] fn reads_ipv6_connection()           // [2606:4700::1111]:443, pid 9, layer 3, payload b"abc"
#[test] fn reads_ended_v4_and_v6()           // body sizes 22 and 46
#[test] fn reads_traffic_list()              // two IPv4 entries of 28 bytes; one IPv6 entry of 52 bytes
#[test] fn traffic_count_larger_than_body_is_an_error()
#[test] fn payload_length_larger_than_body_is_an_error()
#[test] fn commands_encode() {
    assert_eq!(Command::Shutdown.encode(), [0]);
    assert_eq!(Command::Verdict(0x0102, Verdict::Block).encode(), [1, 2, 1, 0, 0, 0, 0, 0, 0, 5]);
    assert_eq!(Command::GetTraffic.encode(), [6]);
    assert_eq!(Command::CleanEnded.encode(), [8]);
}
```

- [ ] **Step 3:** Run `cargo test -p tattle-core`. Expected: compile errors for the missing types.
- [ ] **Step 4:** Implement `message.rs`. An unknown type, or a size above 16 MiB, is an error. Invalid UTF-8 in a log line is replaced, not an error.
- [ ] **Step 5:** Run `cargo test -p tattle-core`. Expected: all pass.
- [ ] **Step 6:** Commit: `add workspace and driver messages`

### Task 2: Deciding when to act and when to load

**Files:** Create `crates/tattle-core/src/{watch.rs,load.rs}`.

**Interfaces — Produces:**

```rust
// watch.rs. `now` is time since start, excluding sleep.
pub const SILENCE: Duration = Duration::from_secs(5);
pub struct Seen { pub driver_loaded: bool, pub service_alive: bool, pub seq: u64 }
pub enum Reason { Died, Hung }
pub struct Watch;
impl Watch {
    pub fn new(now: Duration) -> Self;
    pub fn check(&mut self, now: Duration, seen: Seen) -> Option<Reason>;
}

// load.rs
pub struct LoadState { pub marker: bool, pub same_session: bool, pub held: bool, pub failures: Vec<SystemTime> }
pub enum Load { Yes, AfterCrash, AfterFailures, HeldByUser }
pub fn may_load(state: &LoadState, now: SystemTime) -> Load;
```

`marker` means the driver was loaded and never cleanly unloaded. `same_session` means Windows has not restarted since. `held` is the user's own off switch.

- [ ] **Step 1: Write failing tests.**

```rust
#[test] fn dead_service_is_reported_at_once()      // driver_loaded, !service_alive, at 0 s → Died
#[test] fn silence_counts_from_the_last_new_beat() // seq 1 at 0 s; 4.9 s → None; 5 s → Hung
#[test] fn a_new_beat_resets_the_clock()           // seq 2 at 4 s; 8.9 s → None; 9 s → Hung
#[test] fn nothing_to_do_without_the_driver()      // !driver_loaded, !service_alive → None
#[test] fn guard_started_late_waits_for_a_beat()   // Watch::new(100 s), alive, seq 7 → None until 105 s

#[test] fn clean_state_loads()                     // all false, no failures → Yes
#[test] fn service_crash_in_same_session_loads()   // marker, same_session → Yes
#[test] fn windows_stopped_uncleanly()             // marker, !same_session → AfterCrash
#[test] fn three_failures_in_ten_minutes_hold()    // at -9, -5, -1 min → AfterFailures
#[test] fn old_failures_do_not_count()             // at -11, -5, -1 min → Yes
#[test] fn off_switch_wins_over_everything()       // held + marker + 3 failures → HeldByUser
#[test] fn clock_moved_backwards()                 // failure dated in the future counts as recent
```

- [ ] **Step 2:** Run `cargo test -p tattle-core`. Expected: compile errors.
- [ ] **Step 3:** Implement both files.
- [ ] **Step 4:** Run `cargo test -p tattle-core`. Expected: all pass.
- [ ] **Step 5:** Commit: `add guard timing and load decisions`

### Task 3: Windows layer

**Files:** Create `crates/tattle-win/{Cargo.toml,src/lib.rs,src/clock.rs,src/device.rs,src/driver.rs,src/state.rs}`. Start from `spike/kext-test/src/win.rs`, replacing the hand-written declarations with `windows-sys`.

**Interfaces — Consumes:** `Command`, `LoadState` from `tattle-core`.

**Interfaces — Produces:**

```rust
// clock.rs
pub fn awake() -> Duration;                       // QueryUnbiasedInterruptTime, excludes sleep
#[derive(Clone, Copy, PartialEq)] pub struct ProcId { pub pid: u32, pub started: u64 }
impl ProcId { pub fn current() -> Self; pub fn alive(&self) -> bool; pub fn terminate(&self) -> io::Result<()>; }

// device.rs
pub trait DriverLink: Send + Sync {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize>;    // 0 means the driver was shut down
    fn send(&self, c: &Command) -> io::Result<()>;
}
pub struct Device;                                // implements DriverLink
impl Device { pub fn open() -> io::Result<Self>; pub fn version(&self) -> io::Result<[u8; 4]>;
              pub fn shutdown(&self) -> io::Result<()>; }

// driver.rs
pub enum LoadError { Missing, WrongFile, PortmasterPresent, WrongVersion([u8; 4]), Windows(io::Error) }
pub fn check_file(path: &Path) -> Result<(), LoadError>;
pub fn load(path: &Path) -> Result<Device, LoadError>;      // does not check the version, see Task 4
pub fn loaded() -> bool;                          // TattleDriver is not stopped
pub fn unload() -> bool;                          // true once it is gone

// state.rs
pub enum Phase { Off = 0, Loading = 1, Running = 2 }
pub struct Beat { pub service: ProcId, pub seq: u64, pub phase: Phase }
pub struct StateDir;
impl StateDir {
    pub fn installed() -> io::Result<Self>;                 // C:\Program Files\Tattle\state
    pub fn for_test(dir: &Path) -> io::Result<Self>;        // session key under HKEY_CURRENT_USER
    pub fn write_beat(&self, b: &Beat) -> io::Result<()>;
    pub fn read_beat(&self) -> io::Result<Option<Beat>>;
    pub fn lock(&self, wait: Duration) -> io::Result<Option<DriverLock>>;  // None on timeout
    pub fn mark_loaded(&self) -> io::Result<()>;
    pub fn clear_loaded(&self) -> io::Result<()>;
    pub fn load_state(&self) -> io::Result<LoadState>;
    pub fn add_failure(&self, at: SystemTime) -> io::Result<()>;
    pub fn hold(&self) -> io::Result<()>;
    pub fn clear_holds(&self) -> io::Result<()>;            // hold, failures and marker
    pub fn set_note(&self, text: &str) -> io::Result<()>;   // shown by `status`
    pub fn note(&self) -> io::Result<String>;
}
```

**Decisions**

- **Same-session check:** `mark_loaded` writes the file `loaded` and creates the registry key `HKLM\SOFTWARE\Tattle\Session` as *volatile*, which Windows forgets when it restarts. `clear_loaded` deletes both. Same session means the key still exists. Fast Startup is on for this PC, and its shutdown works like hibernation, so the key and the driver should both survive it. Step 5 confirms that on the real PC.
- **Lock:** open `driver.lock` with no sharing, retry every 50 ms. Windows releases it if the process dies.
- **Heartbeat:** a 32-byte file, memory-mapped; `seq` is written last. `ProcId` includes the start time, so a reused process number is not mistaken for the service.
- **`load`:** `PortmasterPresent` if the entry `PortmasterKext` or `PortmasterCore` exists, or if the device already opens while `TattleDriver` is not running. Nothing is touched in that case.
- **`unload`:** only if `TattleDriver` exists. Send the shutdown request, stop the entry, wait up to 5 seconds, delete it.

- [ ] **Step 1: Write failing tests.**

```rust
// state.rs, each in its own temporary folder
#[test] fn beat_survives_a_round_trip()
#[test] fn no_beat_yet_reads_as_none()
#[test] fn second_lock_waits_then_gives_up()       // wait 200 ms → None; after drop → Some
#[test] fn marker_in_this_session()                // mark_loaded → marker, same_session
#[test] fn marker_after_restart()                  // delete the session key → marker, !same_session
#[test] fn clear_holds_resets_everything()         // mark, hold, 3 failures, clear → clean LoadState
#[test] fn damaged_failures_file_reads_as_empty()
// clock.rs
#[test] fn own_process_is_alive_and_a_reused_number_is_not()  // same pid, started + 1 → false
// driver.rs
#[test] fn missing_file_is_refused()               // Missing
#[test] fn altered_file_is_refused()               // any 10-byte file → WrongFile
#[test] fn nothing_loaded_means_nothing_to_unload()// loaded() == false, unload() == true
```

- [ ] **Step 2:** Run `cargo test -p tattle-win`. Expected: compile errors.
- [ ] **Step 3:** Implement the four files.
- [ ] **Step 4:** Run `cargo test -p tattle-win` in a normal, non-admin shell. Expected: all pass.
- [ ] **Step 5:** Commit: `add Windows driver and state layer`

### Task 4: The service

**Files:** Create `crates/tattle-service/{Cargo.toml,src/pump.rs,src/lifecycle.rs,src/main.rs}`.

**Interfaces — Consumes:** everything in Tasks 1 to 3. **Produces:**

```rust
// pump.rs
pub struct Busy;                                  // time the current batch has been waiting
impl Busy { pub fn waiting(&self, now: Duration) -> Duration }   // zero when idle
pub type Decide = dyn Fn(&NewConn) -> Option<Verdict> + Send + Sync;  // None = hold
pub fn pump(link: &dyn DriverLink, decide: &Decide, busy: &Busy, speed: &Speed) -> Result<(), String>;
pub struct Speed;                                 // answer times from read to verdict sent
impl Speed { pub fn percentile(&self, p: f64) -> Option<Duration> }

// lifecycle.rs
pub trait Platform { /* lock, load_state, mark_loaded, clear_loaded, load, start_pump, version,
                         loaded, unload, beat, add_failure, set_note */ }
pub enum Started { Filtering, Idle(String) }      // Idle carries the reason shown by `status`
pub fn start(p: &mut dyn Platform, now: SystemTime) -> Started;
pub fn stop(p: &mut dyn Platform);
```

`Platform` mirrors the Task 3 functions of the same names, so tests can record the order of calls.

**Decisions**

- **Start order:** lock → if a leftover `TattleDriver` is loaded, `unload` and `clear_loaded` → `may_load` → `mark_loaded` → beat `Loading` → `load` → start the pump → check the version → beat `Running` → release the lock. The pump starts before the version check because the driver holds traffic until someone answers.
- A failed load or wrong version: unload, `clear_loaded`, stay running as `Idle`. Traffic flows.
- **Stop order:** lock → `unload` → `clear_loaded` → beat `Off`. The same path runs for Stop and for Preshutdown, with a preshutdown timeout of 15 seconds.
- The pump answers every `New` with `Verdict::Accept`. A second thread sends `GetTraffic` every second and `CleanEnded` every 60 seconds, because the driver keeps both in memory until asked. The results are discarded in this step.
- The heartbeat thread beats only while `busy.waiting()` is 2 seconds or less.
- If `pump` returns an error, **or returns at all when no stop was requested** (someone else shut the driver down, so it now allows everything): `add_failure`, `unload`, exit with code 1 so that Windows restarts the service.
- Feature `livecheck`, off by default: hold outgoing TCP to port 47999 forever, sleep forever on port 47998, and write `Speed` at 50% and 95% to the note every second.

**Idle reasons, exact text**

| Cause | Note |
|---|---|
| `AfterCrash` | `Driver off: Windows stopped unexpectedly last time. Run "tattle-guard on" to try again.` |
| `AfterFailures` | `Driver off: it failed 3 times in 10 minutes. Run "tattle-guard on" to try again.` |
| `HeldByUser` | `Driver off: you turned it off.` |
| `Missing` | `Driver off: the driver file is missing.` |
| `WrongFile`, `WrongVersion` | `Driver off: the driver file is not the expected version.` |
| `PortmasterPresent` | `Driver off: Portmaster is installed. Uninstall it to use Tattle.` |
| `Windows(e)` | `Driver off: Windows refused to load it ({e}).` |

- [ ] **Step 1: Write failing pump tests** with a fake `DriverLink` that returns scripted chunks and records commands.

```rust
#[test] fn answers_every_connection_once()         // 10,000 connections cut into 4,093-byte chunks
                                                   // → exactly one verdict per id, in order
#[test] fn held_connection_gets_no_verdict()       // decide → None for id 2 → only 1 and 3 answered
#[test] fn holding_does_not_count_as_busy()        // after the batch, busy.waiting() == 0
#[test] fn slow_decision_counts_as_busy()          // decide sleeps 50 ms → waiting() > 0 meanwhile
#[test] fn driver_shutdown_ends_the_pump_quietly() // read → 0 → Ok
#[test] fn garbage_is_an_error()                   // type 9 → Err
#[test] fn verdict_for_a_vanished_connection_is_ignored()  // send fails once → continues
#[test] fn ten_failed_sends_in_a_row_is_an_error()
```

- [ ] **Step 2: Write failing lifecycle tests** with a fake `Platform`.

```rust
#[test] fn start_follows_the_decided_order()
#[test] fn leftover_driver_is_removed_first()
#[test] fn refused_load_leaves_no_marker()         // for each LoadError → Idle with the text above, clear_loaded called
#[test] fn holds_never_touch_the_driver()          // AfterCrash, AfterFailures, HeldByUser → load not called
#[test] fn pump_ending_without_a_stop_is_a_failure()    // add_failure, unload, exit code 1
#[test] fn stop_clears_the_marker_only_after_unload()  // unload → false keeps the marker
```

- [ ] **Step 3:** Run `cargo test -p tattle-service`. Expected: compile errors.
- [ ] **Step 4:** Implement `pump.rs` and `lifecycle.rs`, then `main.rs` with the `windows-service` crate.
- [ ] **Step 5:** Run `cargo test -p tattle-service` and `cargo test -p tattle-service --features livecheck`. Expected: all pass.
- [ ] **Step 6:** Commit: `add the filtering service`

### Task 5: The guard and the off switch

**Files:** Create `crates/tattle-guard/{Cargo.toml,src/recover.rs,src/main.rs}`.

**Interfaces — Consumes:** `Watch`, `Reason`, `StateDir`, `ProcId`, `driver::{loaded, unload}`. **Produces:**

```rust
pub trait Actions { /* lock, read_beat, shutdown_driver, terminate, unload, add_failure, clear_loaded, set_note */ }
pub enum Outcome { Recovered, AlreadyReplaced, StillLoaded }
pub fn recover(a: &mut dyn Actions, target: ProcId, why: Reason) -> Outcome;
```

Commands: `tattle-guard` with no arguments runs as the service. `on`, `off` and `status` need administrator rights and say so if they are missing.

**Decisions**

- The guard checks every 250 ms, using `clock::awake()`.
- **Recovery order:** send the shutdown request first, which needs no lock and releases held connections → if hung, terminate the service → lock → read the beat again; if a *different* live process now owns it, stop with `AlreadyReplaced` → `unload` → `clear_loaded` → `add_failure`. Windows restarts the service.
- Before the shutdown request, check that the beat still names the target. Otherwise a service that has just restarted could lose its fresh driver.
- `StillLoaded`: note `Driver could not be removed. Restart the PC.` Traffic flows, because the shutdown request was accepted.
- **`off`:** `hold` → stop the guard → stop the service, terminating it after 5 seconds → `unload` → stop the service again if Windows restarted it. Prints `Internet restored. Tattle is off.` or `Driver could not be removed. Restart the PC.`
- **`on`:** `clear_holds` → start the guard → start the service → print the status.
- **`status`:** prints whether each service runs, whether the driver is loaded, and the note.

- [ ] **Step 1: Write failing tests** with a fake `Actions`.

```rust
#[test] fn dead_service_order()                    // shutdown, lock, unload, clear_loaded, add_failure; no terminate
#[test] fn hung_service_is_ended_after_the_shutdown()  // shutdown comes before terminate
#[test] fn replaced_service_is_left_alone()        // beat names another live process → no shutdown, no unload
#[test] fn replaced_while_waiting_for_the_lock()   // changes between the two reads → no unload
#[test] fn failed_unload_keeps_the_marker()        // StillLoaded, clear_loaded not called
#[test] fn missing_beat_with_driver_loaded_recovers()  // read_beat → None → full recovery
```

- [ ] **Step 2:** Run `cargo test -p tattle-guard`. Expected: compile errors.
- [ ] **Step 3:** Implement `recover.rs` and `main.rs`.
- [ ] **Step 4:** Run `cargo test --workspace`. Expected: all pass.
- [ ] **Step 5:** In a normal shell, run `cargo run -p tattle-guard -- off`. Expected: exit code 1 and `Run this as administrator.`
- [ ] **Step 6:** Commit: `add the guard and the off switch`

### Task 6: Development install scripts

**Files:** Create `scripts/{fetch-driver.ps1,install-dev.ps1,uninstall-dev.ps1}`.

**Decisions**

- `fetch-driver.ps1 -To <folder>`: reuses `spike\driver\portmaster-kext_v2-1-2.sys` if its fingerprint matches, otherwise downloads from `https://updates.safing.io/windows_amd64/kext/portmaster-kext_v2-1-2.sys`. Deletes its own download and stops if the fingerprint or the Microsoft signature is wrong.
- `install-dev.ps1 [-LiveCheck]` (admin): refuses if Portmaster or Tattle is already installed; copies the programs and the driver to `C:\Program Files\Tattle`; creates both services with the settings in Global Constraints; adds the Start menu shortcut `Restore internet (Tattle)`, which runs `tattle-guard off` as administrator. `-LiveCheck` also copies `tattle-livecheck.exe`. Starts nothing. If any step fails, it undoes the earlier ones.
- `uninstall-dev.ps1` (admin): `tattle-guard off`, then removes the services, `TattleDriver`, the folder, the shortcut and `HKLM\SOFTWARE\Tattle`. Stops without deleting files if the driver is still loaded. Ends by listing anything left.
- All three support `-WhatIf` and print each action.

- [ ] **Step 1:** Write the three scripts.
- [ ] **Step 2:** Parse each with `[System.Management.Automation.Language.Parser]::ParseFile`. Expected: 0 errors.
- [ ] **Step 3:** Run `install-dev.ps1 -WhatIf` and `uninstall-dev.ps1 -WhatIf`. Expected: the planned actions are listed and nothing changes.
- [ ] **Step 4:** Commit: `add development install scripts`

### Task 7: Live check tools

**Files:** Create `crates/tattle-livecheck/{Cargo.toml,src/main.rs}`, `scripts/{live-a-speed.ps1,live-b-recovery.ps1}`.

Both scripts need administrator rights, take about a minute, write `docs/live-results/<name>-<date>.txt`, and always end with `tattle-guard off`. Each first starts a separate 180-second watchdog process that runs `tattle-guard off` in case the script itself fails.

**Check A, speed.** Measured first without the driver, then with it.

| Measurement | Pass |
|---|---|
| Service answer time, 95th percentile | ≤ 2 ms |
| Added delay, median of 30 connections to `example.com:443` | ≤ 20 ms |
| Added delay, median of 30 connections within the PC | Recorded, to show where delay comes from |
| 6 DNS queries from one new socket to `1.1.1.1:53`, 50 ms apart, 5 runs | Median equals the run without the driver |
| The same, back to back on a new socket | Recorded: the known bug |
| The same, back to back after one answered query | Median equals the run without the driver |

**Check B, recovery.** "Back" means a new connection to `example.com:443` succeeds. Every case must be back within 10 seconds.

| Case | How | Also expected |
|---|---|---|
| Service killed during a hold | Connect to port 47999, then end the service process | The held program is released; the service filters again |
| Service frozen | Connect to port 47998 | The guard ends it; the service filters again |
| Guard killed | End the guard process | Internet never stops; the guard is back within 5 seconds |
| Both killed | End both during a hold | Both run again |
| Three failures | Start from `on`, kill the service three times | Status shows the `AfterFailures` text; internet works |
| Blue screen, simulated | After `off`: create the file `state\loaded`, leave the session key missing, delete the `hold` file, start `TattleService` | Status shows the `AfterCrash` text; the driver is not loaded |
| Clean stop | `off` | `TattleDriver` is gone; no marker |

Call `tattle-guard on` between cases so that earlier failures do not add up.

- [ ] **Step 1: Write failing tests** for the pass rules: `fn judge_speed(base: &Run, with: &Run) -> Vec<(String, bool)>` at the limits 2.0 and 2.1 ms, 20 and 21 ms, and equal and lower DNS medians.
- [ ] **Step 2:** Run `cargo test -p tattle-livecheck`. Expected: compile errors.
- [ ] **Step 3:** Implement the tool and both scripts.
- [ ] **Step 4:** Run `cargo test --workspace`, and `cargo run -p tattle-livecheck -- baseline`, which measures without the driver. Expected: tests pass; the baseline prints connection times and DNS counts.
- [ ] **Step 5:** Commit: `add live checks`

### Task 8: Run the live checks

**Stop and ask first.** Tell the user what will be installed and loaded, to save their work and to close games. Continue only after a clear yes in chat.

- [ ] **Step 1:** Build with `cargo build --release --workspace --features tattle-service/livecheck`.
- [ ] **Step 2:** The user approves the admin prompt for `install-dev.ps1 -LiveCheck`, then `live-a-speed.ps1`.
- [ ] **Step 3:** Read the result before going on. If a limit failed, skip Step 4 and continue with Step 5.
- [ ] **Step 4:** Run `live-b-recovery.ps1`.
- [ ] **Step 4b:** With the user's separate OK, restart Windows once while the driver is loaded. Before running `tattle-guard on`, check that `state\loaded` is gone and read `state\log.txt`. If unloading failed with error 1115, clear the marker during shutdown once the driver has accepted the shutdown request.
- [ ] **Step 5:** Run `uninstall-dev.ps1`. Check separately that both services, `TattleDriver` and the folder are gone, and that the internet and WARP work.
- [ ] **Step 6:** Commit the two result files: `record step 1 live checks`
- [ ] **Step 7:** Report to the user.

**Stop limits from the design.** Return to the user before any further work if there was a blue screen, if the median added delay stays above 20 ms, or if any recovery case failed. If everything passed, write the plan for step 2.
