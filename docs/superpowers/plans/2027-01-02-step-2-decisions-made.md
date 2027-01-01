# Step 2: decisions made while building

Each line: what was decided, why, and what it costs if it is wrong.

## Rules and names

- A rule can wait for a fact even if a later rule would decide the same. The recorded rule stays right that way. Cost: an avoidable wait of 1 s at most.
- Up to 32 lookups are kept per address, each with its program. Cost: more memory.
- Names with a dot or an unprintable character inside a label are refused, because they would read like another domain. Cost: none for real names.
- The sorted rules include the switched-off ones, which are skipped. Cost: none.
- A damaged new rules file leaves the running rules alone. Cost: none.
- No waiting for names of local addresses and of port 53. Cost: a domain rule for a local device works only if its name was seen before.

## Programs

- Windows is asked whether a process really runs the checked file, by a call Microsoft does not document. Otherwise the paths are compared. Cost: a wrong answer makes the program count as unsigned.
- Signature results are saved every 30 s and on closing. Cost: none.
- Files on drives without a change journal are checked again for every new process. Cost: slower there.
- Services of a signed-in user lose their changing number. Cost: none.
- Every new process is looked up in the background, two at a time. Cost: disk reads once per new program version.
- Services are looked up only for programs that Windows started as services, and again after 30 s. Cost: a service that joins a running process is missed for up to 30 s.
- What is known about a program sits in one shared record. Cost: none.

## Connections

- Connections that are already open are never held. A deny rule cuts them once the facts are known. Cost: they run on for the time of one check.
- For such a TCP connection, the side with the lower port counts as the server. Cost: a rule for one direction may miss an old connection, or hit it wrongly.
- Changed answers are sent again after 200 ms, because an earlier answer may be on its way. Cost: one more command.
- "Until restart" uses Windows' own count of starts. Cost: with Fast Startup, such a rule may outlive a shutdown. Live check.
- In silent deny, ICMP is allowed and other rare protocols are blocked. Cost: some VPNs (GRE, ESP) need a rule.

## Blocks while the service is down

- A block by path also counts if the file was never checked or was swapped. An exception needs a checked file. Cost: an exception may be missing.
- Built-in rules allow all Windows services on their ports (53, 67-68, 80, 123, 443, 546-547, 853). Cost: "deny everything" lets Windows services use these ports during a failure.
- Setting the blocks may take 500 ms at most. Cost: if Windows is slower, there are no blocks during that failure.
- The service removes them a second time after 10 s. Cost: one call.
- Rules changed while the service is idle change the blocks at once. Cost: none.
- `off` fails with a message if Windows refuses to remove them. Cost: none.

## History and command line

- Traffic per second comes with the window in step 3. Cost: step 3 adds it.
- A connection shows up to 15 s late, because publisher and starting program belong to it. Cost: that delay.
- A name or answer that changes later makes a second row. Cost: some servers show as address and as name.
- While the drive is full, history is thrown away, not kept in memory. Cost: a gap.
- The recorder can be stopped while it is shared. Cost: none.
- A rule for every program and every server always needs `--yes`. Cost: one more word.
- `--service` refuses names that Windows does not know. Cost: none.
- A damaged rules file is kept as `rules.damaged.json`, and changes take a lock. Cost: none.
- `history` counts only what is within `--since`, one day by default. Cost: none.
- Service and command line share the form of the database. Cost: none.

## Tests and live check C

- The test that clears Windows' DNS cache is not run automatically, because it changes the running Windows. Cost: seen only in the live check.
- Check C uses a temporary Windows Firewall rule for its own test program and one port. Cost: none, it is removed afterwards.
- The delay of Windows' DNS events is measured with 10 lookups while Tattle is off. Cost: small numbers.
- Check C refuses to run if there are rules already. Cost: none.

## After the review

- The last name a program asked for before connecting decides. If Windows was just asked for another name of the same address and nobody knows by whom, the connection waits for 300 ms at most. Cost: that wait, only on shared addresses and only if a server rule depends on it.
- If Windows already knew the answer, nothing hints at the new lookup. Then a connection can begin under the older name and is corrected when Windows tells, within about 1 s. Cost: a blocked server may be reached for that time.
- Later lookups never rename open connections. Cost: connections from before Tattle started keep their address as name.
- DNS answers count only if the PC asked that server from that port. The number of the question is not compared. Cost: someone who can fake the server's address and guess the port could plant a name, as with plain DNS itself.
- Blocked connections are remembered until they end. This replaces the earlier decision to forget them after 10 minutes, which was wrong. Cost: more memory, limited to 50,000 connections.
- An incoming packet whose program is unknown gets an answer for itself only, and is not in the history. Cost: attempts on closed ports are not shown.
- UDP that the other side began is judged again when the program itself sends. Cost: none.
- `--package` refuses apps that the user does not have, unless `--yes` is given. Cost: none.
- Live checks save the rules before and bring them back after, also if the window is closed. Cost: none.
- Five minor findings were fixed as well, because their effect was larger or the fix was small: urgent checks that started late, blocks that could be set too late, networks typed with a host address, UDP that changes direction, and a live check that could pass without an outage.

## Left for later

- Blocks that are not ready in time during a failure: storing Windows' own name of each program file would avoid opening it then.
- `tattle rules` does not say when a block for a program in a version folder has no path yet.
- `off` tries only once to remove the blocks. If another program holds Windows' lock for longer than 0.4 s, it says so and has to be run again.
- A connection that ends while it waits for its answer can stay in the recorder's memory.
- After a service was ended by force, Windows' DNS event session stays until the next start of the service or of Windows.
- To watch in the live check: loading the driver in silent deny might cut connections that are already open.

## Set aside by the review

These are known limits in the design or the plan, and they stay:
programs that encrypt their own DNS, DNS over TCP, several services in one process, silent deny during a failure, rules by name, service, Store app or starting program during a failure, and programs that are moved or copied to escape a rule.
