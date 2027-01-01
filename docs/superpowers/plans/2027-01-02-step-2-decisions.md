# Step 2: Decisions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Tattle knows which program talks to which server, applies allow and deny rules to it, remembers what happened, and keeps permanent blocks when it fails.

**Architecture:** Pure logic (rules, DNS reading, names, fallback conversion) goes into `tattle-core`. `tattle-win` learns to identify programs, read Windows' DNS events and set Windows' own filters. In the service, the driver loop answers from memory; an *asker* fills in slow facts; a *recorder* writes history. A command-line tool changes rules until the windows arrive in steps 3 and 4.

**Tech Stack:** as in step 1, plus `serde` 1.0.230, `serde_json` 1.0.158, `rusqlite` 0.44.0 (feature `bundled`; the C compiler it needs is installed).

**Spec:** [2027-01-01-network-monitor-firewall-design.md](../specs/2027-01-01-network-monitor-firewall-design.md), phase 1 step 2, plus sections 3 to 7, 9 and 11. Step 1 results: [decisions](2027-01-01-step-1-decisions.md).

## What you get, and what you don't yet

After this step you can block a program or a server with a command such as

```
tattle add deny --program "C:\Apps\Game\game.exe" --server domain:example.com
```

and see what each program connected to with `tattle history`. Nothing asks you anything yet: connections without a rule are allowed and marked for review. Windows, tray and alerts come in steps 3 and 4. Tattle still does not start with Windows.

Left for later steps on purpose: the local pipe and replaying recorded traffic (step 3, where the window needs them), alert mode and the command line shown for script programs (step 4), and driver-off mode for listed programs (step 5).

## Facts checked for this plan

Read from the source of driver 2.1.2, or measured on this PC on 2027-01-02.

| Fact | Consequence |
|---|---|
| A changed verdict applies from the next packet of an open connection | New deny rules cut open connections without touching the others |
| Incoming connections, connections older than the driver, ICMP and other protocols arrive as single packets **without a program**. The direction is that of the packet, not of the connection | The TCP flags tell "new incoming" from "already open". Programs come from Windows' port list |
| In single-packet mode every packet arrives whole, with its IP header, in both directions | DNS answers can be read before the program gets them |
| ICMP never gets a lasting verdict | Each packet is answered on its own |
| Checking the signature of a 300 MB program took about 2 s, and 0.1 s for a 1 MB one | Far too slow while a connection waits, and close to the 2 s after which the guard steps in. See "Slow facts" |
| Finding a program's path from its number takes about 0.1 ms | Can be done in the driver loop |
| 13 `svchost` processes host more than one Windows service | A service rule applies if the process hosts that service, so neighbours in the same process are affected too |
| Windows' DNS event 3008 carries the name, the addresses and the asking program | Gives names per program, even if the DNS traffic itself is encrypted |
| With WARP on, this PC asks for names at addresses inside the PC (`127.0.2.2`) | The driver should see those packets; Task 12 confirms it |

## Where this differs from the design

Please check these. Approving the plan approves them.

1. **Rules live only in a file** (`rules.json`), not also in the database. One place cannot disagree with itself, and a damaged database cannot lose rules.
2. **No rule waits for a signature longer than 1 second.** After that, a deny rule for that path applies and an allow rule does not. The result corrects itself on the open connection once the check is done.
3. **Fallback blocks cover programs, addresses, ports and protocols.** Rules for a Windows service, a Store app, "program via another program" or a server name cannot be kept by Windows' filters. `tattle rules` marks them "not during fallback".
4. **"Restore internet" also removes the fallback blocks.** That command must always give you a working internet.
5. **"Ask" rules and alert mode** are stored and understood, but act as "allow and mark for review" until step 4.

## Global Constraints

Everything in step 1's Global Constraints still applies. In addition:

- Tasks 1 to 11 load nothing, install nothing and need no administrator rights. Task 12 needs the user's OK for each session.
- The driver loop never touches the disk, never checks a signature and never waits for another thread's slow work. Locks it takes are held only for memory operations.
- Every automatic question is answered within **1 second**; waiting for a server name takes at most **300 ms** of it. Target: 95% answered within 2 ms, as in the design.
- User data lives in `C:\Program Files\Tattle\data`, open only to Windows and administrators, like `state`.
- Only `tattle.exe` writes `rules.json`. The service only reads it.
- Signature checks never use the network (`WTD_REVOKE_NONE`, `WTD_CACHE_ONLY_URL_RETRIEVAL`): the network may be waiting for us.
- Windows filters are never persistent, so a restart of Windows always clears them. They belong to our own provider and sublayer, and we only ever delete filters of that provider.
- Tattle makes no connections of its own.
- No real program paths, user names, addresses or history from this PC in tests, results or commits. The repository is public.

## Review Focus

1. **A very large program connects for the first time.** It waits 1 second at most, and the guard does not mistake the wait for a hang. → Task 7
2. **Silent deny, or a "deny everything" rule.** Address assignment, name lookup and IPv6 neighbour discovery keep working, also in fallback. → Tasks 4 and 8
3. **The rules file is damaged, or the disk is full.** The last good rules stay active and filtering goes on without history. → Tasks 4 and 9
4. **A program updates itself, or its file is swapped for another.** The update keeps its rules; the swapped file does not. → Tasks 2 and 5
5. **One address serves many names,** as large hosting networks do. The name this program asked for decides. → Task 3

## Files

```
crates/tattle-core/src/rule.rs         rules: matching, which one wins
crates/tattle-core/src/ruleset.rs      rules.json, built-in rules, mode
crates/tattle-core/src/dns.rs          reads DNS answers and Windows' DNS events
crates/tattle-core/src/names.rs        which name belongs to an address
crates/tattle-core/src/fallback.rs     rules → what Windows' filters can enforce
crates/tattle-core/src/message.rs      + change the verdict of an open connection
crates/tattle-win/src/program.rs       path, parent, services, Store package, port owner
crates/tattle-win/src/signature.rs     publisher, and the memory of checked files
crates/tattle-win/src/dnslog.rs        Windows' DNS events, clearing the DNS cache
crates/tattle-win/src/wfp.rs           set and remove the fallback filters
crates/tattle-win/src/data.rs          the data folder: safe writing, last good copy
crates/tattle-service/src/engine.rs    decides; table of open connections
crates/tattle-service/src/asker.rs     fills in slow facts, keeps deadlines
crates/tattle-service/src/recorder.rs  history database
crates/tattle-cli/src/main.rs          tattle.exe
crates/tattle-livecheck/src/rules.rs   live check C
scripts/live-c1-rules.ps1  scripts/live-c2-blocks.ps1
```

---

### Task 1: Loose ends and faster answers

**Files:** Modify `crates/tattle-win/src/state.rs`, `crates/tattle-service/src/{pump.rs,platform.rs,main.rs}`, `crates/tattle-livecheck/src/speed.rs`, `scripts/uninstall-dev.ps1`.

**Interfaces — Produces:**

```rust
pub struct Times { pub queued: Duration, pub decide: Duration, pub send: Duration }  // per answer
impl Speed { pub fn add(&self, t: Times); pub fn percentile(&self, p: f64) -> Option<Times>; pub fn total(&self, p: f64) -> Option<Duration> }
```

**Decisions**

- `queued` runs from the end of the read to the start of this event's decision, so events late in a batch show up as queued. Step 1 could not tell where its 3 ms went.
- The driver loop's thread gets `THREAD_PRIORITY_HIGHEST`. Nothing else is changed for speed until Task 12 has measured the three parts.
- `StateDir::lock` waits by `clock::awake()`, so sleep does not use up the wait.
- `uninstall-dev.ps1` calls `tattle-guard off` a second time if the first one fails, and lists both the data folder and the rules in what it deletes.

- [ ] **Step 1: Write failing tests.**

```rust
#[test] fn later_events_in_a_batch_count_as_queued()   // decide takes 5 ms, 3 events → third: queued ≥ 10 ms
#[test] fn total_is_the_sum_of_one_answer()            // percentile of sums, not sum of percentiles
#[test] fn speed_note_names_all_parts()                // "95%=1900 queued=300 decide=100 send=1500"
```

- [ ] **Step 2:** Run `cargo test -p tattle-service -p tattle-livecheck`. Expected: compile errors.
- [ ] **Step 3:** Implement. `answer_ms` in the live check still reads the total from `95%=`.
- [ ] **Step 4:** Run `cargo test --workspace`, and `uninstall-dev.ps1 -WhatIf`. Expected: all pass; nothing changes.
- [ ] **Step 5:** Commit: `measure answer times in parts, close step 1 loose ends`

### Task 2: Rules and which one wins

**Files:** Create `crates/tattle-core/src/rule.rs`. Modify `message.rs` only if `Flow` needs a `protocol()` helper.

**Interfaces — Produces** (all derive `Debug, Clone, PartialEq`, and serde with `kebab-case` names):

```rust
pub enum Action { Allow, Deny, Ask }
pub enum Protocol { Tcp, Udp, Icmp, Other(u8) }              // Icmp covers 1 and 58
pub enum Direction { Out, In }
pub enum Publisher { Signed(String), Unsigned }
pub struct App { pub path: String, pub publisher: Publisher }   // path may contain `*` parts
pub enum Program { Any, App(App), Via(App, App), Service(String), Package(String) }  // Via(program, started by)
pub enum Server { Any, ThisPc, Local, Domain(String), Host(String), Range(IpAddr, u8) }
pub enum Lasts { Forever, UntilRestart(u64), UntilQuit { pid: u32, started: u64 }, Until(SystemTime) }
pub enum Origin { User, BuiltIn }
pub struct Rule { pub id: u64, pub enabled: bool, pub action: Action, pub program: Program, pub server: Server,
    pub ports: Option<(u16, u16)>, pub protocol: Option<Protocol>, pub direction: Option<Direction>,
    pub lasts: Lasts, pub high: bool, pub origin: Origin, pub note: String }

pub enum Fact<T> { Known(T), Missing }
pub struct Facts { pub path: Option<String>,                 // None: program unknown
    pub publisher: Fact<Publisher>, pub parent: Fact<Option<App>>, pub services: Fact<Vec<String>>,
    pub package: Option<String>, pub pid: u32, pub started: u64,
    pub name: Fact<Option<String>>, pub flow: Flow, pub direction: Direction }
pub enum Need { Publisher, Parent, Services, Name }
pub enum Found { Rule(u64, Action), NoRule, Need(Need) }
pub enum Patience { Wait, GiveUp }

pub fn same_program_path(path: &str) -> String;              // replaces version parts by `*`, lower case
pub fn sort(rules: &mut [Rule]);                             // winner first
pub fn find(sorted: &[Rule], f: &Facts, now: SystemTime, boot: u64, p: Patience) -> Found;
```

**Decisions**

- `find` walks the sorted rules and stops at the first match. A rule that would match except for a missing fact returns `Need` with `Wait`. With `GiveUp` it counts as a match if it denies, and is skipped otherwise.
- Cheap conditions are compared first, so a missing fact is only asked for when everything else in the rule fits.
- **Order** as in the design, section 7. Ties inside one level: the narrower address range first, the longer domain first, `ThisPc` before `Local`. Last of all: user rules before built-in ones, then the lower `id`.
- `Domain("example.com")` matches `example.com` and `a.example.com`, not `badexample.com`. Names are compared in lower case without a trailing dot.
- `Local`: 10/8, 172.16/12, 192.168/16, 169.254/16, 224/4, 255.255.255.255, fc00::/7, fe80::/10, ff00::/8. `ThisPc`: 127/8, ::1, or both ends equal.
- `ports` means the remote port for outgoing and the local port for incoming connections.
- `boot` is the start time of Windows' process 4, which is the same until a restart. Shutting down with Fast Startup does not count as a restart, as in step 1.
- `same_program_path` replaces a folder name by `*` where it contains a version number (`\d+(\.\d+)+`) — only the number, so `app-1.0.9` becomes `app-*` — and a whole folder name of 12 or more hexadecimal digits. A `*` rule only matches a **signed** program with the same publisher. Unsigned programs need the exact path.

- [ ] **Step 1: Write failing tests.**

```rust
// one test per level of the order, each with two rules that both match; the loser differs in later levels
#[test] fn high_priority_beats_a_more_specific_server()
#[test] fn server_order()          // range /32 > /24 > host > longer domain > domain > this pc > local > any
#[test] fn narrower_ports_then_protocol_then_program_then_via_then_direction()
#[test] fn deny_beats_allow_beats_ask()
#[test] fn user_rule_beats_an_equal_built_in_one()

#[test] fn domain_matches_whole_labels_only()
#[test] fn version_folders()
// c:\apps\x\app-1.0.9\x.exe → c:\apps\x\app-*\x.exe;  c:\python312\python.exe unchanged;
// c:\a\2.1.358\30b9c0b19dc4\a.exe → c:\a\*\*\a.exe
#[test] fn update_keeps_the_rule()                 // same publisher, other version folder → match
#[test] fn swapped_file_loses_the_rule()           // same path; Unsigned, or another publisher → NoRule
#[test] fn missing_publisher_is_only_asked_for_when_it_matters()
// rule names another path → NoRule without Need; same path but other port → NoRule without Need
#[test] fn giving_up_denies_but_never_allows()
#[test] fn expired_rules_do_not_match()            // Until in the past; other boot; process gone or number reused
#[test] fn disabled_rules_do_not_match()
#[test] fn incoming_rules_compare_the_local_port()
#[test] fn unknown_program_matches_only_any()
```

- [ ] **Step 2:** Run `cargo test -p tattle-core`. Expected: compile errors.
- [ ] **Step 3:** Implement `rule.rs`.
- [ ] **Step 4:** Run `cargo test -p tattle-core`. Expected: all pass.
- [ ] **Step 5:** Commit: `add rules and their order`

### Task 3: Server names

**Files:** Create `crates/tattle-core/src/{dns.rs,names.rs}`.

**Interfaces — Produces:**

```rust
// dns.rs
pub struct Answer { pub name: String, pub addresses: Vec<IpAddr> }
pub fn answer_in_packet(ip_packet: &[u8]) -> Option<Answer>;             // IPv4 or IPv6, UDP from port 53
pub fn answer_in_event(data: &[u8]) -> Option<Answer>;                   // event 3008, version 0
// names.rs
#[derive(Default)] pub struct Names;
impl Names {
    pub fn learn(&mut self, a: &Answer, program: Option<&str>, now: Duration);
    pub fn find(&self, ip: IpAddr, program: Option<&str>) -> Option<&str>;
}
```

**Decisions**

- The name is the one that was **asked for**, not the alias it leads to, because that is what the user knows.
- Event data is, in order: name (UTF-16, zero-terminated), type u32, options u64, status u32, results (UTF-16, zero-terminated). Results are separated by `;` and contain addresses (also as `::ffff:1.2.3.4`) and entries such as `type: 5 name`; only addresses are used.
- Selection as in the design: the latest lookup by this program, then the latest by any program. Programs are compared by `same_program_path`.
- At most 50,000 addresses with 8 names each; the oldest go first. Names do not expire with their DNS lifetime, because programs keep using old addresses.
- The DNS reader follows at most 32 compression jumps and never reads outside the packet. It runs as LocalSystem on data from the network.

- [ ] **Step 1: Write failing tests.**

```rust
#[test] fn reads_a_and_aaaa_answers()              // one IPv4 and one IPv6 packet, built in the test
#[test] fn alias_chain_gives_the_asked_name()      // www.example.com → CNAME → A
#[test] fn compression_loop_ends()
#[test] fn every_cut_off_packet_is_harmless()      // each prefix of a valid packet → None, no panic
#[test] fn every_changed_byte_is_harmless()        // each byte replaced by 0xFF → no panic
#[test] fn question_or_error_reply_is_not_an_answer()
#[test] fn reads_event_3008()                      // "93.184.216.34;::ffff:1.1.1.1;type: 5 x.example.net;"
#[test] fn own_lookup_beats_a_newer_one_by_another_program()
#[test] fn newest_lookup_wins_without_an_own_one()
#[test] fn store_stays_within_its_limits()
```

- [ ] **Step 2:** Run `cargo test -p tattle-core`. Expected: compile errors.
- [ ] **Step 3:** Implement both files.
- [ ] **Step 4:** Run `cargo test -p tattle-core`. Expected: all pass.
- [ ] **Step 5:** Commit: `read server names from DNS answers`

### Task 4: The rules file and built-in rules

**Files:** Create `crates/tattle-core/src/ruleset.rs`, `crates/tattle-win/src/data.rs`. Add `serde`, `serde_json` to `tattle-core`.

**Interfaces — Consumes:** Task 2. **Produces:**

```rust
// ruleset.rs
pub enum Mode { SilentAllow, SilentDeny }                    // Alert follows in step 4
pub struct Ruleset { pub mode: Mode, pub rules: Vec<Rule>, pub built_in_off: Vec<u64> }
impl Ruleset { pub fn parse(json: &str) -> Result<Self, String>; pub fn to_json(&self) -> String;
               pub fn active(&self) -> Vec<Rule>; }          // with built-in rules, sorted
pub fn built_in() -> Vec<Rule>;                              // ids from 1_000_000 up, never change
// data.rs
pub struct DataDir;
impl DataDir {
    pub fn installed() -> Self;                              // C:\Program Files\Tattle\data
    pub fn for_test(dir: &Path) -> Self;
    pub fn load_rules(&self) -> (Ruleset, Option<String>);   // text if something was wrong
    pub fn save_rules(&self, r: &Ruleset) -> io::Result<()>;
    pub fn stamp(&self) -> Option<(u64, SystemTime)>;        // size and time, to notice changes
    pub fn write_safely(&self, name: &str, data: &[u8]) -> io::Result<()>;
}
```

**Built-in rules**, all "allow", visible in `tattle rules`, each can be turned off:

| Rule | Program | Server, port |
|---|---|---|
| Traffic within this PC | any | `ThisPc` |
| Address assignment | service `Dhcp` | UDP 67–68, 546–547 |
| Name lookup by Windows | service `Dnscache` | 53 any protocol, TCP 443, TCP 853 |
| Time sync | service `W32Time` | UDP 123 |
| Windows Update | services `wuauserv`, `UsoSvc`, `DoSvc`, `BITS` | TCP 80, 443 |
| Defender | `MsMpEng.exe`, `MpDefenderCoreService.exe` (path with `*`, publisher Microsoft) | TCP 443 |
| Cloudflare WARP | `warp-svc.exe` (publisher Cloudflare) | any |
| Network housekeeping (2 rules) | any | ICMP to any server; IGMP within `Local` |

**Decisions**

- `save_rules` keeps the old file as `rules.previous.json`, writes a temporary file, flushes it, then swaps it in with `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`.
- `load_rules`: a missing file means no user rules and no complaint. A damaged one: the previous file is used, text `Rules could not be read. Using the previous version.` If that fails too: `Rules could not be read. Only built-in rules apply.`
- A rule this version does not understand makes the file invalid. Skipping it silently could drop a block.
- While the service runs and a new file is damaged, it keeps the rules it already has.

- [ ] **Step 1: Write failing tests.**

```rust
#[test] fn rules_survive_being_saved()             // one rule of each kind, each Lasts
#[test] fn unknown_field_value_is_refused()
#[test] fn built_in_rule_can_be_turned_off()
#[test] fn silent_deny_keeps_the_network_alive()
// SilentDeny and no user rules: DHCP by Dhcp, UDP 53 by Dnscache, ICMPv6 type 135 to ff02::1:ff00:1 → allowed;
// any other program to 1.1.1.1:443 → NoRule
#[test] fn deny_everything_rule_keeps_the_network_alive()      // the same with one user rule: deny any/any
#[test] fn damaged_file_uses_the_previous_one()
#[test] fn both_damaged_leaves_the_built_in_rules()
#[test] fn failed_save_keeps_the_old_file()        // the temporary file cannot be created
```

- [ ] **Step 2:** Run `cargo test -p tattle-core -p tattle-win`. Expected: compile errors.
- [ ] **Step 3:** Implement both files.
- [ ] **Step 4:** Run the same command. Expected: all pass.
- [ ] **Step 5:** Commit: `add the rules file and built-in rules`

### Task 5: Identify programs

**Files:** Create `crates/tattle-win/src/{program.rs,signature.rs}`. Add the `windows-sys` features they need.

**Interfaces — Consumes:** `ProcId`, `Publisher`, `App`, `DataDir`. **Produces:**

```rust
// program.rs
pub struct Process { pub id: ProcId, pub path: String, pub package: Option<String>, pub parent: Option<ProcId> }
pub fn process(pid: u32) -> Option<Process>;                 // quick: no disk
pub fn services_of(pid: u32) -> Vec<String>;                 // asks the service manager, may take longer
pub fn started_by(p: &Process) -> Option<Process>;
pub fn owner_of(flow: &Flow) -> Option<u32>;                 // Windows' TCP and UDP port lists
// signature.rs
pub fn publisher(path: &Path) -> io::Result<Publisher>;      // slow
pub struct Signatures;                                       // remembers results on disk
impl Signatures {
    pub fn open(d: &DataDir) -> Self;
    pub fn known(&self, p: &Process) -> Option<Publisher>;   // memory only; for the driver loop
    pub fn check(&self, path: &str) -> Publisher;            // slow unless the file is unchanged
    pub fn seen(&self, app: &App) -> Vec<String>;            // real paths that match a rule's path
}
```

**Decisions**

- **Publisher** is the organisation in the certificate, or its common name if there is none. Files without their own signature are looked up in Windows' catalogs, where most Windows programs are signed.
- **Unchanged** means the same volume, file number, size, change time and change-journal number (`FSCTL_READ_FILE_USN_DATA`). A program can fake the time, but not the journal number.
- `known` may serve a result for a running program without looking at the disk, because Windows does not let the file of a running program be overwritten. It is keyed by path and process, and `check` runs in the background for every new process.
- A file on a network share, or one that cannot be opened, counts as `Unsigned`. Reading it could need the network that is waiting for us.
- **Started by** is the nearest ancestor that is a different program, skipping `cmd`, `powershell`, `pwsh`, `conhost`, `OpenConsole` and `bash`. It is none when that is `explorer`, `services`, `svchost` or `wininit`, or when the recorded parent is younger than the child, because then its number was reused.
- Results are written to `data\signatures.json` at most every 30 seconds.

- [ ] **Step 1: Write failing tests.**

```rust
#[test] fn finds_this_test_program()               // own pid → own path and start time
#[test] fn windows_program_is_signed_by_microsoft()// %SystemRoot%\System32\svchost.exe, found by catalog
#[test] fn this_test_program_is_unsigned()
#[test] fn changed_file_is_checked_again()         // same size and time restored after the change
#[test] fn result_survives_a_restart()             // open again → known without a check
#[test] fn network_path_is_unsigned_without_being_opened()     // \\server\share\x.exe returns within 50 ms
#[test] fn finds_the_owner_of_an_open_port()       // TCP listener, connected TCP pair, UDP socket; IPv4 and IPv6
#[test] fn parent_skips_shells_and_stops_at_the_desktop()      // on a made-up list of processes
#[test] fn younger_parent_is_not_a_parent()
```

- [ ] **Step 2:** Run `cargo test -p tattle-win`. Expected: compile errors.
- [ ] **Step 3:** Implement both files.
- [ ] **Step 4:** Run `cargo test -p tattle-win` in a normal shell. Expected: all pass.
- [ ] **Step 5:** Commit: `identify programs and their publishers`

### Task 6: Windows' DNS events

**Files:** Create `crates/tattle-win/src/dnslog.rs`.

**Interfaces — Consumes:** `dns::answer_in_event`. **Produces:**

```rust
pub struct DnsLog;
impl DnsLog { pub fn start(on: impl Fn(u32, Answer) + Send + 'static) -> io::Result<Self>;   // u32: asking process
              pub fn flush(&self); }                         // hand over waiting events now
impl Drop for DnsLog { /* ends the session */ }
pub fn clear_dns_cache() -> bool;                            // DnsFlushResolverCache in dnsapi.dll
```

**Decisions**

- A real-time event session named `TattleDns` for provider `1c95126e-7eea-49a9-a3fe-a378b03ddb4d`, event 3008 only. A leftover session of that name, for example after a crash, is stopped first.
- Windows may hold events back for up to a second. `flush` uses `EVENT_TRACE_CONTROL_FLUSH`. **Not yet proven** to be quick enough; Task 12 measures it. If it is not, names from DNS packets still come in time, and only encrypted lookups show their name late.
- If the session cannot start, Tattle works without it and logs why.

- [ ] **Step 1: Write failing tests.** The session itself needs administrator rights, so only its logic is tested here: `fn takes_only_event_3008()` on hand-built event headers, and `fn refused_session_is_an_error_not_a_crash()` (run without administrator rights → `Err`).
- [ ] **Step 2:** Run `cargo test -p tattle-win`. Expected: compile errors.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `cargo test -p tattle-win`. Expected: all pass.
- [ ] **Step 5:** Commit: `read Windows DNS events`

### Task 7: Decide connections

**Files:** Create `crates/tattle-service/src/{engine.rs,asker.rs}`. Modify `message.rs`, `pump.rs`, `platform.rs`, `main.rs`.

**Interfaces — Consumes:** Tasks 2 to 6. **Produces:**

```rust
// message.rs: Command::Update(Flow, Verdict)
//   IPv4 [2, protocol, local ip, local port, remote ip, remote port, verdict], 15 bytes; IPv6 starts with 3, 39 bytes
// engine.rs
pub trait World: Send + Sync {                               // tests replace Windows
    fn process(&self, pid: u32) -> Option<Process>;
    fn known_publisher(&self, p: &Process) -> Option<Publisher>;
    fn fill(&self, need: Need, f: &Facts) -> Facts;          // slow
    fn owner_of(&self, flow: &Flow) -> Option<u32>;
}
pub struct Open { pub flow: Flow, pub direction: Direction, pub program: Option<Arc<Process>>, pub name: Option<String>,
                  pub allowed: bool, pub rule: Option<u64>, pub already_open: bool }
pub enum Note { Opened(Open), Changed(Open), Traffic(Vec<Traffic>), Ended(Flow) }    // for the recorder
impl Engine {
    pub fn decide(&self, c: &NewConn) -> Option<Verdict>;    // driver loop; None: the asker has it
    pub fn set_rules(&self, r: Ruleset) -> Vec<Command>;     // verdicts that change on open connections
    pub fn learn(&self, a: &Answer, pid: Option<u32>);
    pub fn on_event(&self, e: &Event);                       // ended, traffic
    pub fn longest_wait(&self, now: Duration) -> Duration;
}
```

**Decisions**

- `pump` passes **all** events on, not only new connections. `Busy` and `longest_wait` together decide about the heartbeat.
- **What an event without a program is:** TCP with only SYN set, incoming → new incoming connection. Other TCP → already open. UDP → incoming if the packet is, otherwise already open. ICMP and the rest → this one packet.
- **Already open** connections are allowed unless a deny rule matches. Incoming ones are never marked for review.
- **Verdicts:** `Accept` for allowed, `Block` for denied connections. Outgoing UDP to port 53 gets `AcceptPacket`, so that answers can be read; the engine learns from an answer before letting it through. DNS over TCP is not read.
- **Several events for one connection** while it waits are collected, and all get the same answer.
- **Slow facts.** The asker has 4 threads and one queue. Two connections waiting for the same file share one check. Deadlines: names 300 ms, starting with `DnsLog::flush`; everything 1 second, then `Patience::GiveUp`. An address without a name is not waited for again for 10 minutes unless a name for it turns up.
- A fact that arrives after the deadline is applied to the open connection through `Command::Update`.
- **At start,** before the driver loads: clear Windows' DNS cache, then check the programs that rules name and that are running, for at most 3 seconds.
- `rules.json` is looked at once a second on its own thread.
- The table of open connections holds at most 50,000; the oldest already ended or idle ones go first. Ended ones stay 10 seconds for their last traffic count.

- [ ] **Step 1: Write failing tests** with a fake `World`.

```rust
#[test] fn update_command_bytes()                  // exact bytes for one IPv4 and one IPv6 connection
#[test] fn no_rule_allows_or_denies_by_mode()
#[test] fn known_program_is_answered_without_the_asker()
#[test] fn rule_for_another_program_never_checks_a_signature()
#[test] fn large_program_waits_one_second_at_most()
// signature takes 3 s. Allow rule in SilentDeny → blocked at 1 s, Update(Accept) at 3 s.
// Deny rule → blocked at 1 s. longest_wait stays below 2 s throughout.
#[test] fn two_connections_share_one_signature_check()
#[test] fn dns_answer_is_learned_before_it_is_passed_on()      // the next connection finds the name
#[test] fn name_wait_ends_and_is_not_repeated()    // 300 ms, then the second connection at once
#[test] fn packets_without_a_program()             // the four kinds above
#[test] fn repeated_events_all_get_an_answer()
#[test] fn new_deny_rule_cuts_open_connections()   // only matching ones get Update(Block)
#[test] fn removed_rule_allows_again()
#[test] fn incoming_deny_rule_finds_the_program_by_port()
#[test] fn panicking_lookup_does_not_lose_a_connection()       // fill panics → answered at the deadline
#[test] fn ten_thousand_connections_at_once()      // all answered, table within its limit
```

- [ ] **Step 2:** Run `cargo test -p tattle-core -p tattle-service`. Expected: compile errors.
- [ ] **Step 3:** Implement. Keep the `livecheck` ports in front of the engine.
- [ ] **Step 4:** Run `cargo test --workspace` and `cargo test -p tattle-service --features livecheck`. Expected: all pass.
- [ ] **Step 5:** Commit: `decide connections by rules`

### Task 8: Keep blocks when Tattle fails

**Files:** Create `crates/tattle-core/src/fallback.rs`, `crates/tattle-win/src/wfp.rs`. Modify `lifecycle.rs`, `platform.rs`, and the guard's `recover.rs`, `main.rs`, `switch.rs`.

**Interfaces — Consumes:** `Rule`, `Signatures::seen`, `DataDir`. **Produces:**

```rust
// fallback.rs
pub struct Filter { pub block: bool, pub program: Option<String>, pub remote: Vec<(IpAddr, u8)>,
                    pub ports: Option<(u16, u16)>, pub protocol: Option<Protocol>, pub direction: Option<Direction> }
pub struct Fallback { pub filters: Vec<Filter>, pub left_out: Vec<u64> }     // strongest filter first
pub fn fallback(sorted: &[Rule], seen: &dyn Fn(&App) -> Vec<String>) -> Fallback;
// wfp.rs
pub fn apply(filters: &[Filter]) -> io::Result<()>;          // replaces ours in one transaction
pub fn remove() -> io::Result<()>;                           // filters, sublayer and provider
// new in both Platform and Actions: fn apply_fallback(&mut self); in Platform: fn remove_fallback(&mut self);
```

**Decisions**

- Only enabled rules that last forever. If none of them denies, there are no filters at all.
- **Left out:** rules by domain, host, service, Store package or `Via`. An allow exception by domain is left out too, so the program stays blocked, as the design says. "Ask" becomes allow.
- Built-in rules for Windows services become `svchost.exe` with the same ports. Without this, a "deny everything" rule would stop name lookup during fallback.
- Filters go to the four connect and accept layers (`FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`, `..._RECV_ACCEPT_V4/V6`), with falling 64-bit weights. Ports compare the remote port when connecting and the local port when accepting, as in Task 2. An allow filter does not override Windows Firewall, which keeps its own sublayer.
- The service saves `data\fallback.json` when rules change or when a program named by a rule appears at a new path.
- **Guard:** apply the filters, then shut the driver down, then as before. Applying runs on its own thread and gets 500 ms; after that the shutdown happens anyway. Traffic comes before blocks.
- **Service:** applies them when it stays idle after a crash, after three failures, or because the driver cannot be used. Removes them once the driver is answering. Never applies them when the user turned Tattle off.
- **`off`** and the uninstaller call `remove`.

- [ ] **Step 1: Write failing tests.**

```rust
#[test] fn program_address_and_port_blocks_are_kept()
#[test] fn allow_exception_by_address_comes_before_the_block()
#[test] fn allow_exception_by_domain_leaves_the_program_blocked()
#[test] fn names_services_packages_and_via_are_left_out()
#[test] fn version_folder_becomes_the_paths_seen()
#[test] fn temporary_and_disabled_rules_are_left_out()
#[test] fn no_blocks_means_no_filters()
#[test] fn deny_everything_keeps_windows_name_lookup()
// guard and lifecycle, on recorded calls
#[test] fn blocks_come_before_the_shutdown()
#[test] fn stuck_filters_do_not_delay_the_internet()           // apply takes 10 s → shutdown after 500 ms
#[test] fn idle_after_a_crash_applies_blocks()
#[test] fn switched_off_by_the_user_applies_nothing()
#[test] fn filters_go_only_after_the_driver_answers()
```

- [ ] **Step 2:** Run `cargo test --workspace`. Expected: compile errors.
- [ ] **Step 3:** Implement. Generate the provider and sublayer GUIDs once and keep them as constants.
- [ ] **Step 4:** Run `cargo test --workspace`. Expected: all pass.
- [ ] **Step 5:** Commit: `keep permanent blocks when filtering fails`

### Task 9: History

**Files:** Create `crates/tattle-service/src/recorder.rs`. Add `rusqlite`.

**Interfaces — Consumes:** `Note`. **Produces:**

```rust
pub struct Recorder;
impl Recorder { pub fn start(d: &DataDir, log: impl Fn(&str) + Send + 'static) -> Self;
                pub fn tell(&self, n: Note);                 // never waits
                pub fn stop(self); }                         // writes what is left, 2 s at most
```

```sql
CREATE TABLE program (id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, publisher TEXT, package TEXT);
CREATE TABLE peer (id INTEGER PRIMARY KEY, program INTEGER, via INTEGER, service TEXT, server TEXT NOT NULL,
  port INTEGER, protocol INTEGER, incoming INTEGER, allowed INTEGER, rule INTEGER, review INTEGER,
  first INTEGER, last INTEGER, count INTEGER,
  UNIQUE (program, via, service, server, port, protocol, incoming, allowed));
CREATE TABLE minute (minute INTEGER, peer INTEGER, opened INTEGER, sent INTEGER, received INTEGER,
  PRIMARY KEY (minute, peer)) WITHOUT ROWID;
```

**Decisions**

- `server` is the name, or the address if there is none. For incoming connections `port` is the local port, otherwise every caller would make a new row.
- SQLite treats empty values as different in a `UNIQUE` list, so unknown program, `via` and `service` are stored as `0` and `''`, never as `NULL`.
- Written every 5 seconds in one transaction, in WAL mode. Traffic per second for the last hour stays in memory.
- The queue holds 10,000 notes. When it is full, notes are dropped and the number is logged. Filtering never waits for history.
- Hourly: delete rows older than 30 days, then the oldest until the file is below 500 MB. No writing while drive C: has less than 500 MB free.
- A damaged database is renamed to `history-damaged-<date>.db` and a new one started. Only the latest damaged one is kept.

- [ ] **Step 1: Write failing tests.**

```rust
#[test] fn repeated_connections_share_a_row()      // count 2, first and last time; also with an unknown program
#[test] fn blocked_and_allowed_are_separate()
#[test] fn traffic_reaches_the_right_connection()  // also when it arrives after the end
#[test] fn incoming_callers_share_a_row()
#[test] fn old_rows_go_after_30_days()
#[test] fn size_limit_removes_the_oldest()         // limit lowered for the test
#[test] fn damaged_database_is_set_aside()
#[test] fn full_disk_and_full_queue_do_not_block()
#[test] fn stopping_writes_the_rest()
```

- [ ] **Step 2:** Run `cargo test -p tattle-service`. Expected: compile errors.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `cargo test --workspace`. Expected: all pass.
- [ ] **Step 5:** Commit: `record history`

### Task 10: Command line and installing

**Files:** Create `crates/tattle-cli/{Cargo.toml,src/main.rs}` (program name `tattle`). Modify `scripts/{install-dev.ps1,uninstall-dev.ps1}`.

```
tattle rules                         list, winner first; marks built-in, expired, "not during fallback"
tattle add <allow|deny> [--program <path> | --service <name> | --package <name>] [--via <path>]
           [--server any|local|domain:<name>|host:<name>|<address>[/<bits>]] [--port <n>[-<m>]]
           [--protocol tcp|udp|icmp] [--direction in|out] [--for 15m|1h|restart] [--high] [--note <text>]
tattle remove <id>     tattle enable <id>     tattle disable <id>
tattle mode [allow|deny]
tattle history [--since 1h] [--program <part>] [--blocked]
```

**Decisions**

- Needs administrator rights and says so, like `tattle-guard`.
- `add` reads the publisher of the file and stores the path through `same_program_path`. It prints the finished rule as a sentence, such as `Added 12: deny game.exe (Example Ltd) to example.com and its subdomains, forever.`
- `add` refuses a path that does not exist. A rule for every program **and** every server needs `--yes` as well.
- Expired rules are removed whenever the file is saved.
- `install-dev.ps1` also copies `tattle.exe` and creates `data` with the same rights as `state`. `uninstall-dev.ps1` says that rules and history are deleted, and ends with a check that no filter of our provider is left.

- [ ] **Step 1: Write failing tests** for reading arguments and for the sentences: one rule of each kind, each error above, `--port 90-80`, an address with too many bits.
- [ ] **Step 2:** Run `cargo test -p tattle-cli`. Expected: compile errors.
- [ ] **Step 3:** Implement the tool, then change the scripts.
- [ ] **Step 4:** Run `cargo test --workspace`, and both scripts with `-WhatIf`. Expected: all pass; nothing changes.
- [ ] **Step 5:** Commit: `add the command line`

### Task 11: Live check C

**Files:** Create `crates/tattle-livecheck/src/rules.rs`, `scripts/live-c1-rules.ps1`, `scripts/live-c2-blocks.ps1`. Both are built on `live-common.ps1`: result file, 180-second watchdog, always end with `off`. C1 runs the cases up to the new deny rule, C2 the rest, so that each takes about a minute.

The tool copies itself to two names, `app-one.exe` and `app-two.exe`, to have two programs. Rules name them by path; both are unsigned.

| Case | Pass |
|---|---|
| Name through Windows | `app-one` looks up a name and connects; history shows that name under `app-one` |
| Name through an own DNS query to `1.1.1.1` | The same |
| Time until an event from Windows arrives, with and without `flush`, 10 lookups | Recorded |
| Deny by program | `app-one` refused, `app-two` connects |
| Deny by domain, allow by domain over a denied program | Only the named server differs |
| New deny rule during an open connection | The connection stops within 3 s |
| Silent deny for 20 s | `app-one` with an allow rule connects by name; `app-two` is refused; WARP stays connected |
| Service killed with permanent blocks | From 1 s after the kill until filtering is back, `app-one` never connects and `app-two` does; afterwards no filter of ours is left |
| Three failures | `app-one` stays blocked, `app-two` works; after `off` both work |
| Incoming, Windows Firewall | From WSL to a port without a firewall rule: blocked with and without the driver. With a temporary firewall rule for `app-one.exe`, as a control: it gets through. Then our deny rule blocks it |
| Answer times under 200 connections in 5 s | The three parts at 50% and 95%, recorded |

The firewall rule is named `Tattle live check`, applies only to `app-one.exe` and one port, and is removed in `finally` and by the watchdog. If WSL cannot reach the PC even in the control, the case is reported as "not tested", not as passed.

- [ ] **Step 1: Write failing tests** for the pass rules, as in step 1's Task 7.
- [ ] **Step 2:** Run `cargo test -p tattle-livecheck`. Expected: compile errors.
- [ ] **Step 3:** Implement the tool and both scripts.
- [ ] **Step 4:** Run `cargo test --workspace`; check the scripts with the PowerShell parser. Expected: all pass; 0 errors.
- [ ] **Step 5:** Commit: `add live check C`

### Task 12: Run the live checks

**Stop and ask first,** as in step 1. Say what is installed and loaded, that a temporary Windows Firewall rule is added, and that work should be saved and games closed.

- [ ] **Step 1:** Build with `cargo build --release --workspace --features tattle-service/livecheck`.
- [ ] **Step 2:** `install-dev.ps1 -LiveCheck`, then `live-a-speed.ps1`. Compare the three parts of the answer time. If 95% is above 2 ms, name the part that takes longest in the report; this alone does not stop the work.
- [ ] **Step 3:** `live-b-recovery.ps1`. Recovery has changed, so all 8 cases run again.
- [ ] **Step 4:** `live-c1-rules.ps1`, then `live-c2-blocks.ps1`.
- [ ] **Step 5:** With the user's OK, the user disconnects WARP; run the three name cases again; the user reconnects.
- [ ] **Step 6:** With the user's OK and Tattle filtering: the PC sleeps for a minute and wakes. Then "Shut down" with Fast Startup on, and start again. Each time read `state\log.txt`: no failure, no false blue screen warning, internet works.
- [ ] **Step 7:** `uninstall-dev.ps1`. Check separately that services, driver, folder, firewall rule and our Windows filters are gone, and that internet and WARP work.
- [ ] **Step 8:** Check the result files for private data, then commit: `record step 2 live checks`
- [ ] **Step 9:** Report to the user.

**Return to the user before any further work** if there was a blue screen, a failed recovery case, a block that did not hold, an allowed connection that was lost, or an incoming connection that got past Windows Firewall because of us. If everything passed, write the plan for step 3.
