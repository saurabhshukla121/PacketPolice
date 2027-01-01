# Tattle: network monitor and application firewall for Windows

Status: approved on 2027-01-01. "Tattle" is a placeholder name.

Each choice is marked **[you]** (you decided it) or **[my call]** (I filled it in; change any of these).

## 1. What this is and why

A Windows 11 app that shows which programs talk to which servers, and lets you decide per program. When a program connects somewhere new, the connection is held and you are asked. It follows Little Snitch's layout and behaviour, in Windows 11 styling **[you]**.

It is for your own PC first and open source, with a public release kept possible **[you]**. I assume you want to understand and control app traffic without being a network expert **[my call]**.

**It succeeds if**

- you can answer an alert without looking anything up
- every connection on the PC shows up under the right app
- you can leave it on all day without noticing it
- no failure of Tattle leaves you without internet for more than about 10 seconds

**It fails if**

- it causes blue screens, lost connections or noticeable lag
- it asks so often that you click Allow without reading
- removing it leaves anything behind

**Not included:** antivirus, VPN, reading the contents of encrypted traffic, Windows 10, ARM PCs, managing several PCs, and defending against malware that already has administrator rights.

## 2. Approaches considered

| | Trade-off | Decision |
|---|---|---|
| Windows' built-in filtering only | No driver risk, but an app is refused first and works only on retry | Kept as the fallback (section 6) |
| **Portmaster's signed driver from the start** | Truly holds connections. Brings a UDP bug, crash risk and dependence on Safing | **Chosen [you]** |
| Our own driver | Full control, but needs paid certificates and lab testing | Rejected |
| WinDivert | The original pick | Ruled out: reported blocked on this Windows build and quarantined by Defender |

## 3. What we know about the driver

The driver is `portmaster-kext_v2-1-2.sys`, interface 2.1.2.0, signed by Microsoft.

**Measured on your PC on 2027-01-01** (one 30-second run, [result.txt](../../../spike/result.txt)):

- Connections were held for 5 and 25 seconds and then allowed, denied after 3 seconds, and denied at once.
- The right program was identified each time.
- The driver was removed cleanly, with no crash.
- The median time to connect was 45 ms, up from 15 ms. The cause is unknown.

**Read from its source, not tested by us:**

| Fact | What it means for the design |
|---|---|
| With no controlling program, new connections wait forever | A guard process is required (section 6) |
| After a shutdown command, it permits everything until it is reloaded | Recovery always means shut down, unload, load again |
| Inbound connections arrive without a program | We find the program from Windows' list of open ports |
| Connections open before the driver loads also arrive without a program | Same lookup; they are allowed and shown as "already open" |
| A verdict can be permanent or for a single packet. Single-packet mode sends us the packet contents | We can read DNS answers as they arrive (section 5) |
| The verdict on a live connection can be changed | New deny rules can also stop open connections |
| It reports bytes sent and received per connection when asked | This feeds the traffic chart |
| It drops fragmented packets | Rare. Documented as a limitation |
| It uses a fixed device name | Tattle and Portmaster cannot be installed together; the installer checks |

### The UDP bug

This is [safing/portmaster#2322](https://github.com/safing/portmaster/issues/2322), which is still open. When a program opens a **new** UDP connection and sends several packets at once, only the first one arrives. Everything sent while the connection waits for its verdict is lost. Our test showed the same result (1 of 6), but only for packets sent within the PC. The report shows it on the real internet too.

According to the report, packets sent after the verdict arrive normally, incoming bursts are fine and TCP is unaffected.

**What we do about it**

1. Answer known connections as fast as possible, because the loss lasts only as long as the wait. The path from driver to verdict does no disk access and no lookups that can block. Target: 95% answered within 2 ms.
2. Accept that bursts sent faster than that still lose packets. Most programs resend, so the usual effect is a slower start. VPN handshakes are the known bad case: the report measured about 5 seconds instead of under 0.1.
3. Say so in the alert: for UDP it adds "The app may need to retry."
4. Offer a "driver off while this app runs" setting for apps that suffer, such as VPNs and games (section 6).
5. Watch the issue. A fixed driver must be signed by Safing; we cannot patch it ourselves.

## 4. Parts

```
 programs ── Windows network stack ── Portmaster driver
                                          │ events / verdicts
                    ┌─────────────────────┴───────┐
                    │ tattle-service (LocalSystem) │◄─heartbeat─ tattle-guard
                    │ rules · names · history      │            (LocalSystem)
                    └─────────────┬───────────────┘
                                  │ local pipe
                    ┌─────────────┴───────────────┐
                    │ tattle-ui (your account)     │
                    │ tray · alerts · monitor      │
                    └─────────────────────────────┘
```

| Part | Job |
|---|---|
| **tattle-service** | Loads the driver, answers it, identifies programs and server names, applies rules, stores history |
| **tattle-guard** | Small separate service. Restores networking if the main service dies or hangs |
| **tattle-ui** | Everything you see. It makes no filtering decisions, so closing it never breaks traffic |
| **tattle-core** | Shared library: rules, driver messages, pipe messages. Needs no driver or admin rights, so it is easy to test |

**Technology [my call]:** Rust for the services; Tauri with WebView2 for the UI; SQLite for storage; licence GPL-3.0.

**The driver file** is not stored in the source repository. The install script downloads it from Safing's update server, and the service checks its SHA-256 fingerprint before every load. A different version is never loaded automatically.

**Inside the service**, three things run separately so a slow one cannot hold up traffic:

1. The *driver loop* reads events, looks up the answer in memory and replies.
2. The *asker* keeps connections that need your answer, groups duplicates and talks to the UI.
3. The *recorder* writes history in batches and may fall behind safely.

The driver sits behind an interface with two implementations: the real one, and a simulated one that replays recorded events. All UI and rule work uses the simulated one.

**The pipe** only accepts programs run from Tattle's own install folder, which needs admin rights to change. This stops ordinary programs from approving themselves. It does not stop malware that takes over the UI process.

## 5. How a connection is decided

1. **Event arrives** with process number, addresses, ports and protocol.
2. **Identify the program**: file path, publisher signature, Windows service (for `svchost.exe`), Store package, and the program that started it ("Terminal via Code").
3. **Find the server name** (below).
4. **Apply the rules.** Allow or deny: reply at once.
5. **No rule:** what happens depends on the mode.
   - *Alert mode:* hold it and ask.
   - *Silent allow:* allow, and mark it for review.
   - *Silent deny:* deny, and mark it for review.

### Identifying programs

- A rule stores the path and the publisher. If the file at that path later has a different publisher or loses its signature, the rule stops matching and the alert says why.
- Folders that change with every update, such as `app-1.0.9`, are treated as the same program if the publisher is the same **[my call]**.
- For script hosts such as PowerShell, Python and Node, the alert also shows the command line.

### Server names

The driver only reports IP addresses. Names come from these sources, in order:

1. **DNS answers passing through the driver.** DNS traffic gets single-packet verdicts, so we read each answer before the program does. This should include programs asking WARP's local DNS service, which needs a live check.
2. **Windows' own DNS event log**, for lookups that Windows itself encrypts.
3. Otherwise the alert and monitor show the address with "name unknown".

The service clears Windows' DNS cache when it starts, so that names are looked up again and seen.

If one address has several names, the one this program looked up most recently wins, then the most recent by any program.

**Known gap:** apps that encrypt their own DNS hide the name, so domain rules cannot match them. Phase 2 adds reading the name from the start of encrypted web connections, which covers many of these cases.

## 6. When things go wrong

Your requirement: if the service crashes, traffic flows but permanent blocks stay **[you]**.

**Fallback filters.** Whenever rules change, the service saves a version of them that Windows' built-in filtering can enforce: permanent rules by program, IP address, port and protocol. Domain rules cannot be included. If a denied program has an allow exception by domain, the whole program stays blocked during fallback **[my call]**.

**The guard** receives a heartbeat every second. The service only sends it if no event has waited more than 2 seconds for an automatic answer. Connections waiting for *you* do not count.

| What happens | Response |
|---|---|
| Service dies | Guard acts immediately |
| Service hangs | Guard acts after 5 seconds without a heartbeat |
| Guard dies | Windows restarts it; the service shows a warning if it stays down |
| Both die | Windows restarts both after 1 second. New connections hang until then. If the guard starts and finds the driver loaded without a heartbeat, it acts at once |
| UI closes or crashes | Traffic continues. New connections are allowed and marked for review until it returns |

**When the guard acts** it does these in order: apply the fallback filters, tell the driver to shut down (this releases held connections), unload it, end the service if it is hung, restart it. The service then loads the driver again and removes the fallback filters. After three failures in 10 minutes it stays in fallback mode and tells you.

**Blue screen protection.** The service notes when the driver is loaded and when it is unloaded cleanly. If Windows last stopped without a clean unload, the driver is not loaded at the next start. Tattle runs in fallback mode and asks you whether to try again. A normal Windows shutdown or restart unloads the driver cleanly first. A power cut looks like a crash, which is acceptable.

**While Windows starts**, traffic flows unfiltered for the few seconds before the service is ready. The strict setting you postponed **[you]** would close this gap; it is not in phase 1.

**Driver-off mode.** For listed programs, or from the tray, the driver is unloaded and the fallback filters apply. This covers the game mode you chose **[you]**. Programs are still listed from Windows' own connection table, but nothing is held, domain rules do not apply and traffic per program is unavailable. Whether Easy Anti-Cheat minds the driver is unknown, so the game should be started from this mode until tested.

**Restore internet.** A Start menu shortcut runs the guard's switch-off and stops both services until you turn them on again. It needs no UI. During development neither service starts with Windows, so a restart always gives you a normal PC.

## 7. Rules

| Field | Values |
|---|---|
| Program | One program, one program *via* another, a Windows service, a Store app, or any |
| Action | Allow, deny, ask |
| Server | Any, local network, domain with subdomains, exact host, IP address or range |
| Port and protocol | Any, one port or a range; TCP, UDP, ICMP or any |
| Direction | Outgoing, incoming, both |
| Lasts | Once, until the program quits, 15 min, 1 hour, until restart, forever |
| Extras | Enabled, high priority, note, where it came from, unreviewed mark |

**Which rule wins** follows Little Snitch. The first difference decides:

1. High priority over normal
2. More specific server: IP address or range, exact host, domain, local network, any
3. Narrower port range
4. Specific protocol
5. Specific program over any
6. Program *via* another over the program alone
7. Specific direction over both
8. Deny over allow, allow over ask

**One deliberate difference [my call]:** between two domain rules, the longer one wins, so `ads.example.com` beats `example.com`. Little Snitch's documentation describes the opposite.

**Built-in rules [my call]**, visible and possible to turn off: traffic within the PC, DHCP, DNS by Windows, time sync, Windows Update, Defender, and the WARP service itself. Without these the first hour would be mostly Windows alerts.

**Incoming connections [my call]:** recorded but never alerted in phase 1. Deny rules work. Windows Firewall stays on and keeps handling the rest; a live test confirms that our allow does not override its block.

Changing a rule applies to open connections too.

Rules apply to the whole PC, for every Windows account **[my call]**. Alerts go to whoever is signed in and using the screen.

## 8. What you see

The [mockup](../../mockups/ui-mockup.html) is the reference for layout, colours and wording.

**First run:** silent allow mode for recording. After a day, or sooner if you like, a review list shows each program and where it connected, with Allow, Deny and "ask me" per program. Then it suggests switching to alert mode **[my call]**.

**Alert**

- Shows the program, its publisher, the server and a plain sentence: "Spotify wants to connect to scdn.co."
- You choose how wide the rule is (this server, this domain, any server) and how long it lasts. The suggested choice is the domain, forever.
- Allow or deny by button or keyboard. Keys are ignored for the first half second, so typing does not answer by accident.
- One alert per program and domain. Further attempts join the one on screen.
- It waits until you answer. If the program gives up first, the alert says so, and your answer still creates the rule.
- During full-screen apps, when the PC is locked or when nobody is signed in, connections are allowed and marked for review instead **[my call]**.

**Monitor:** list of programs with their servers, live traffic, inspector with rules and history for the selection, search and filters, and a traffic chart where you drag to select a time range. The map in the mockup arrives in phase 2; until then the chart uses that space.

**Rules:** list in order of precedence, with search, editing, and groups for unreviewed, temporary and built-in rules.

**Tray:** current speed, mode, driver state, driver-off switch.

**Accessibility:** full keyboard use, screen reader labels, light and dark following Windows, and sent/received never told apart by colour alone.

## 9. History

Everything stays on the PC; Tattle sends no usage data. Apart from the install script's driver download, it makes no connections of its own in phase 1.

- Connections: one entry per program, server, port and result, with counts and times, kept 30 days
- Traffic: per second for the last hour in memory, per minute for 30 days on disk
- Size limit 500 MB, oldest removed first, because drive C: has little free space
- A damaged database is set aside and a new one started. Rules are also saved as a separate file so they survive this.

## 10. Phases

**Phase 1: a firewall you can use daily.** Each step must work before the next one starts.

| Step | Result | Done when |
|---|---|---|
| 1. Driver and guard | Service and guard, no UI, everything allowed | Live checks A and B pass |
| 2. Decisions | Programs, names, rules, history, fallback filters | Live check C passes; rule tests pass |
| 3. Monitor | Monitor, chart, tray | Works with the simulated and the real driver |
| 4. Alerts and rules | Alerts, rules window, first run | You use it for a day in alert mode |
| 5. Everyday use | Installer, start with Windows, uninstaller | Live check D passes |

**Phase 2:** map, blocklists, profiles per network, a fuller silent-mode review, names from encrypted web connections.

**Phase 3:** encrypted DNS and GlassWire-style extras such as new-device and first-connection notices.

Phases 2 and 3 get their own design before they are built.

## 11. Testing

**Without the driver, on every change:** rule precedence, message parsing with split and damaged input, alert grouping, name selection, fallback rule conversion, guard timing, and the UI on simulated traffic.

**Live checks** run on this PC. They need admin approval, and I ask before each session. Each script takes about a minute unless noted.

- **A. Speed:** where the extra 30 ms comes from; time to verdict; UDP bursts to the internet, back to back and spaced out.
- **B. Recovery:** kill the service while a connection is held; freeze it; kill the guard; kill both. Internet must return within 10 seconds each time.
- **C. Names and blocks:** DNS reading with WARP on and off; fallback filters after a kill; Windows Firewall still blocks incoming connections.
- **D. Everyday:** sleep and wake, switching networks, WARP and ProtonVPN connecting, one full day of normal use, a game with Easy Anti-Cheat in driver-off mode, uninstall leaves nothing behind.

**Limits that stop the work:** I come back to you before continuing if step 1 shows any blue screen, a median delay above 20 ms that we cannot reduce, or recovery that does not work. The built-in filtering option is then still open, and most of the code carries over.

## 12. Risks

| Risk | Handling |
|---|---|
| Blue screens | Protection in section 6; a day-long test before it starts with Windows |
| The UDP bug is never fixed | Fast answers, driver-off list; moving to our own driver would be a new decision |
| Safing or Microsoft withdraws this driver version | Fallback mode keeps working; the monitor shows why |
| Anti-cheat objects to the driver | Driver-off mode, tested before you rely on it |
| Too many alerts | Recording first, built-in rules, one alert per program and domain |
| Little Snitch's rights | Behaviour is re-created from public documentation. No code, name, icons or artwork are copied |
