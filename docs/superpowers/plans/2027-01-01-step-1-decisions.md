# Step 1: decisions made while building

Each line: what was decided, why, and what it costs if it is wrong.

## While building

- `driver::request_shutdown()` was added. Recovery must restore traffic before it waits for the lock. Cost: one small function.
- `LICENSE` and `.gitignore` are in the first commit on `main`, all code is on the branch. Cost: none.
- The heartbeat cannot fail after it is opened, so writing it returns nothing. Cost: none.
- The heartbeat publishes the process number last, so a reader never pairs it with an old start time. Cost: one wrong "died" reading.
- Portmaster is detected by its device name, without opening it. Opening would disturb a running Portmaster. Cost: a less clear error text.
- Stopping the service while it is idle keeps the blue screen warning. Cost: none.
- No heartbeat while loading is stuck, now after 3 s. Cost: a very slow load counts as a failure.
- `state\log.txt` (1 MB at most) and a shared service wrapper were added, so that a failed live check leaves a reason. Cost: two small extras.
- Answer times use a precise clock, because the sleep-aware one cannot show 2 ms. Cost: none.
- A failure counts even if the service was already replaced, so quick crashes cannot repeat forever. Cost: the limit of 3 is reached sooner.
- `on` while filtering forgets failures and the off switch, but not the loaded marker. Cost: none.
- `off` keeps a blue screen warning if the driver was not loaded. Cost: one extra `on`.
- If the driver cannot be removed, the guard tries again after 10 s, but only if the driver accepted the shutdown. Otherwise it tries again at once. Cost: a slower second attempt.
- The speed check takes the answer time separately, because it only exists with the driver. Cost: none.
- The recovery check is a Rust program with thin scripts around it. Cost: none.
- Measured connections run in separate processes, because one that waits in the driver cannot be ended. Cost: none.

## After the review

- A service that cannot get the lock restores traffic and restarts, instead of staying idle. Cost: it repeats about every 9 s while the lock is taken.
- The guard also acts when a healthy service ignores a loaded driver for 5 s. It removes the driver and leaves the service running. Cost: filtering stays off until `on`.
- `off` restores traffic after 1.5 s if stopping takes longer. Not at once, because a healthy service would count that as a failure. Cost: 1.5 s.
- A stopped driver counts as removed even if Windows still lists its entry. Cost: the next load waits up to 2 s.
- Four minor findings were fixed as well: the loading limit, never loading without a running guard, a separate result file per run, and results written line by line.
- A normal restart may look like a blue screen (suspected, not confirmed). The error code is now logged, and the live checks include one real restart. Cost: one unnecessary warning after a restart.

## Set aside by the reviewer, and left as it is

- Held connections are refused when the driver shuts down. This is how the driver works; programs try again.
- Whether an allow overrides Windows Firewall for incoming connections: live check C in a later step.
- Lost UDP packets and dropped fragments: known and accepted in the design.
- Blue screens caused by the driver itself: only live use can show them.
- Installing Portmaster while Tattle is filtering: only the installer checks for now.
- Fast Startup: step 5.
- Programs are built in a folder without admin protection before installing: normal for development, not for a release.
- A hang inside Windows' own driver loading might also block the guard. Not verifiable from our code; a restart helps.

## Deferred minor findings

- The lock wait counts time asleep, so sleeping during it gives a false timeout.
- After a forced `off`, `uninstall-dev.ps1` may need a second run.

## Live checks, 2027-01-01

Run with the real driver on Windows build 26300, with Cloudflare WARP on. Raw results are in `docs/live-results/`.

- Recovery: 8 of 8 cases passed. The longest was a frozen service, 7.4 s until the internet was back (limit 10 s).
- Speed: connecting took 0.3, 5.3 and 4.0 ms longer in three runs (limit 20 ms).
- 95% of answers within 2 ms: **missed in two of three runs** (3.01, 1.71 and 2.21 ms). It is a target, not one of the limits that stop the work, so the recovery check was run anyway, although the plan said to skip it after a failed limit. Cost if wrong: a slightly longer window for the known loss of packets on new UDP connections.
- The known loss is confirmed: 1 of 6 DNS queries sent at once on a new connection was answered, and 6 of 6 without the driver.
- The uninstaller left one empty registry key. It now uses `reg.exe`, which removed that key.
- A real Windows restart on 2027-01-02, after about three hours with the driver loaded: the driver was unloaded before Windows went down, the marker was cleared, and nothing was taken for a blue screen. The suspicion from the review did not come true. Not tested: "Shut down" with Fast Startup on, and sleep.
