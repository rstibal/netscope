# NetScope — working notes

A live packet monitor for Windows: Python + scapy capture, a browser dashboard
served from `127.0.0.1`, packaged with PyInstaller into two .exe files. Full
user documentation and the version history are in `README.md`.

## Layout

```
netscope.py           capture engine, decoders, HTTP API, DemoEngine, CLI
netscope_ui.py        the entire dashboard as one PAGE_HTML string
netscope_block.py     host/program blocks as Windows Firewall rules
netscope_conn.py      connection table: flow accounting joined to the socket table
netscope_timeline.py  per-second totals per (program, host, port, ...) for the Timeline view
netscope_latency.py   an hour of TCP handshake times for the Latency view
netscope_lookups.py   DNS queries paired with answers, for the Lookups view
netscope_alerts.py    alert rules, muting, Windows toasts, the two piles
netscope_trust.py     signature check, program classifier, "It's mine" trust list
netscope_needs.py     Needs you cards, persisted in the `needs_you` table
netscope_arpwatch.py  ARP binding hold and alternation test
netscope_history.py   SQLite history and the settings file
netscope_streams.py   TCP reassembly and HTTP/FTP file extraction
netscope_smb.py       SMB2 decoding (share paths, filenames)
netscope_ftp.py       FTP control-channel parsing, data-connection correlation
netscope_quic.py      QUIC Initial decryption for SNI/ALPN
netscope_l2.py        ICMP and link-layer description
netscope_pcap.py      .pcap reading and writing
netscope_tray.py      tray icon, console hiding, the logon task
tests/                see below
build.bat             PyInstaller: NetScope.exe (console) + NetScopeTray.exe (no console)
```

## Conventions

**Semver, deliberately.** Patch for fixes, minor for features. This differs from
the plain patch increments used on Activity Monitor, and that was a considered
choice — do not "correct" it.

**Bump `VERSION` in `netscope.py` and the zip filename together** on every
delivered build.

**The dashboard is one string.** `netscope_ui.py` holds the whole page in
`PAGE_HTML`. To syntax-check the JavaScript:

```
python -c "import re;s=open('netscope_ui.py').read();open('/tmp/ns.js','w').write(re.search(r'<script>(.*?)</script>',s,re.S).group(1))" && node --check /tmp/ns.js
```

## Tests

```
python tests/run_tests.py            everything available
python tests/run_tests.py --unit     no browser needed
python tests/run_tests.py -k conn    just the matching files
```

`tests/unit/` imports the modules directly and needs only Python.
`tests/ui/` drives the real dashboard through Playwright against a demo server
the runner starts and stops. The tests are Node scripts, so they need the
*npm* package — `npm install --no-save playwright && npx playwright install
chromium` in the project root; pip's `playwright` does not help. Skipped with
a message if absent. Three unit tests open a real
capture socket and create adapters with `ip`, so they are Linux+root only and
skip elsewhere.

Anything that starts NetScope with its own `LOCALAPPDATA` (the runner's demo
servers, `test_demo_isolation.py`) must launch `sys.executable`, not
`python`. On this machine `python` is the Python Install Manager launcher,
which finds its runtimes under `LOCALAPPDATA`; pointed at a scratch folder it
fails with "No runtimes are installed" before NetScope ever runs.

Almost every bug in this project's history was a layout or timing fault that
only a browser could see. Prefer adding to `tests/ui/` over reasoning about the
DOM.

## Decisions worth not re-litigating

Each of these was reached the hard way; changing one without reading the reason
will reintroduce a bug that took a while to find.

**The tray icon is static: blue running, grey stopped, nothing else.**
Alert-state coloring (idle/warn/high) and a throughput-driven animation
(signal-strength bars, then a growing/pulsing dot) were each built, tried
live, and rejected — the moving parts read as noise rather than signal.
Don't reintroduce either without trying them live first.

**The packet table never scrolls sideways.** Info absorbs the remainder and
drags are clamped. Horizontal scroll was tried and rejected — it pushed the most
useful column off-screen.

**Hidden columns are zero-width, never `display:none`.** Removing a cell from a
row shifts every later cell onto the wrong `<col>`.

**The Connections tab is two-line items, not a table.** A readable text column
needs ~90px and the side panel is 429px; seven columns need ~530px. Five
different column arrangements were tried before the arithmetic was done. Files
and Streams use the same two-line pattern. The activity mark and Block button
sit on the second line (since 1.36): on the first they clipped a third of the
demo's program/host pairs.

**Chart hues are blue/orange, not the app's green/orange.** Green vs orange
fails deuteranope separation on the dark surface — measured, not guessed. The
per-connection activity mark is a single ink for the same reason.

**The flow key includes the adapter.** A VPN puts the same conversation on the
wire twice, and a frame seen on two adapters would otherwise be counted once
with doubled bytes.

**Unconnected UDP sockets match flows by local endpoint, not the 5-tuple.**
They have no remote address; requiring the full tuple silently orphaned all
DNS, mDNS, NTP and VPN tunnel traffic.

**FTP data connections are only extracted once `closed`.** Unlike HTTP there
is no `Content-Length` to say a file is complete — the data connection
closing is the only signal FTP gives. Extracting earlier means shipping a
truncated file with no way to tell it was truncated.

**FTP uploads (`STOR`) are tracked but never armed for extraction.**
`FTPCorrelator` deliberately only arms a data connection after a `RETR`, so
an upload's data connection gets no hint and falls through to plain TCP —
downloads-only was a scope decision, not an oversight, so a `STOR` data
connection silently going unextracted is expected, not a bug to fix in
isolation.

**FTP negotiates the data port before it names the file.** RFC 959 order is
`PASV`/`EPSV` (or `PORT`/`EPRT`) first, then `RETR`. `FTPCorrelator` holds an
unnamed negotiation per control connection until the `RETR` arrives; any
other transfer command (`LIST`, `STOR`, ...) spends it. The original code and
its tests had the order reversed, which meant real downloads were missed or
mislabelled while every test passed — write FTP tests in the order a real
client sends.

**The port-scan rule counts connection attempts, not packets.** Inbound TCP
counts only a bare SYN; inbound UDP only when it isn't a reply to a datagram
this machine sent to that (peer, port) recently. Counting every packet made
each DNS reply (a fresh ephemeral port each time) look like a probe from the
router. Outbound fan-out ignores ports 80/443: one page load opens
connections to dozens of hosts, which is indistinguishable from a scan by
shape alone.

**Alert mutes are per (rule, subject) and survive `Clear alerts`.** Disabling a
whole rule to silence one subject is the wrong grain. Clearing means "I have
read these", not "forget my tuning". Clear alerts empties the Recorded lines
and settled session alerts; it does not touch mutes or Needs you cards.

**Capture sockets are opened by `CaptureEngine`, not `AsyncSniffer`.** The
sniffer keeps its sockets local to its run loop, and the drop counter lives on
the socket's pcap handle. They must be closed only after the sniffer thread has
exited — closing a pcap handle out from under a reading thread segfaults, with
no exception to catch.

**Adapters are re-enumerated, never trusted from cache.** scapy fills
`conf.ifaces` once at import and keeps it forever; started from a logon task,
NetScope would otherwise never see Wi-Fi or a VPN that came up afterwards.

**The dashboard server binds with `SO_EXCLUSIVEADDRUSE`, not the default
`SO_REUSEADDR`.** On Windows, `SO_REUSEADDR` (which `HTTPServer` sets by
default) lets a second NetScope silently bind the same port a first instance
is still listening on — no error, and every request keeps going to whichever
one bound first. The second process still prints and opens its own URL with
its own, different token, which the process actually serving requests never
recognises: a "bad token" 403 with nothing pointing at the real cause. This
is what a second launch of the tray build looks like when NetScope is already
running from the logon task. `DashboardServer` in `netscope.py` turns that
into an immediate, explained failure instead.

**ARP bindings and seen routers are tracked per adapter, DHCP servers are
not.** `arp_spoof` and `rogue_ra` both key their "seen before" state on
`(iface, subject)` — a VPN or a second NIC can legitimately show the same
private IP, or run its own router, without anything being wrong. DHCP
servers (`seen_dhcp_servers`) are deliberately tracked machine-wide instead:
a DHCP OFFER/ACK is already scoped to the interface it arrived on by the
capture itself, and a second adapter genuinely getting a lease from the same
router (common — one physical LAN, two adapters) is not a second server. If
a future rule needs multi-adapter DHCP-server tracking, that is a deliberate
change, not a bug to "fix" by copying the ARP/RA shape blindly.

**NBNS naming only ever comes from a Name Registration/Refresh or a
positive Name Query Response, never a plain query.** `netscope_nbns.parse()`
decodes every NBNS packet for display, but a broadcast query ("who has this
name?") says nothing trustworthy about who sent it — anyone can ask about
any name. Only the two unambiguous shapes call `store.note_host()`, and that
decision is made by the caller in `netscope.py`, not inside `parse()`
itself, the same separation `netscope_dhcp.parse()` keeps from
`DhcpTracker`'s lease correlation. This means NBNS naming fires less often
than mDNS/LLMNR in practice, since most real NBNS traffic is the ambiguous
broadcast queries — that's an honest trade, not a shortfall to "fix" by
attributing names from queries too.

**Building a scapy `DNS()` for a response, without also silencing the
question, leaks a phantom `www.example.com` query.** `DNS()`'s `qd` field
defaults to one `DNSQR()` (query section count 1) even when you only set
`an=...`, so a hand-built mDNS/LLMNR *response* needs `qdcount=0, qd=None`
explicitly, or the decoded `queries` list carries a fake entry that shows up
in the info line. Cost a debugging pass in the demo-mode mDNS seed
(`DemoEngine._seed_mdns`) before the LLMNR seed, built with an explicit
`qd`, happened to dodge it.

**mDNS and LLMNR are recognised by port before `DNS in pkt` is asked.**
scapy 2.7 binds its DNS layer to UDP 5353 (and LLMNR to a layer of its own,
leaving no `Raw`), so checking `DNS in pkt` first labelled every mDNS query
plain "DNS", and the resolver rule then warned about Chrome "querying
224.0.0.251" on every adapter. The resolver rule also ignores multicast
destinations outright, in case a future scapy moves the goalposts again.

**With history on, the new-program/new-host rules are silent for anything
already known.** The "first time this session" note fired for every known
program after each restart and buried the warnings. It survives only with
history off, where the session is all there is to go on. Unnamed `pid N`
processes are skipped (and kept out of history) until the name resolves.

**A VPN server, once recognised, marks every copy to it (1.41.2).**
`TunnelFilter` recognises the encrypted outer copy by a VPN port or a VPN
client's process, then remembers that packet's remote address for an hour
(`SERVER_FOR`, at most `MAX_SERVERS`). Anything else between a non-tunnel
adapter and that address, while a tunnel is active, is a copy too. Only a
public unicast address is learnt, and from a process match only over UDP off
`CLIENT_SIDE_PORTS` (1.42.1): learning from every client packet taught the
router (the client's DNS) and CDNs (its API calls), hiding everyone's traffic
to them. Without
this, a copy the client doesn't own (WireGuard sends from the kernel as
System) was counted twice, and per-adapter History made it visible as a big
System flow on Wi-Fi.

**Reporting leaves out what isn't what it looks like (1.33.5).** The VPN's
encrypted outer copy (`rec["tunnel_outer"]`, set by `TunnelFilter.skip()` in
`_on_packet`) is out of the live totals, Programs and Hosts, as it is out of
History; the footer's *VPN copy* shows how much. Multicast/broadcast
(`is_group_ip()` in `netscope_l2.py`, mirrored by `isGroupIP` in the page) is
not traffic with a host and never a check-in pair. A local port held by
programs with different names is `(shared port)`, not whichever owner the OS
listed last. Timeline buckets carry a third count, packets that moved data
(not a TCP segment with <=1 byte of payload); regularity uses only those
seconds, server and page alike. Chrome-based apps' 45 s TCP keepalive was
being read as a check-in — the `downloads.claude.ai` every-45-s example
below was likely one.

**Reverse DNS is the one naming source that is opt-in and off by default.**
Every other one (DNS, DHCP, mDNS/LLMNR/NBNS, TLS/QUIC SNI) only labels an IP
because something on the wire already announced a name — NetScope stays
purely passive. `ReverseResolver` in `netscope.py` is different: it sends
PTR-style queries out via the OS resolver for whatever stays unlabeled.
Defaulting it on would quietly turn a "just watching" tool into one that
originates its own traffic, and on a busy capture full of public IPs that
is a steady stream of queries leaving the machine — worth a deliberate
choice, not a default. `App.reverse` is `None`-safe everywhere it's read
(`CaptureEngine` never queues work against it in demo mode) so the toggle
existing does not imply demo mode does anything with it.

**Reverse DNS's lifetime attempt cap is a safety net, not a budget meant to
be hit.** It was originally 2,000 and got raised to 20,000 after a real
tray-mode run, left going since early morning, silently exhausted it with
no way to tell — every subsequently-seen IP just stayed unlabeled and looked
identical to "has no PTR record", which is the common, expected case. The
Alerts tab now shows attempted/resolved/cap-reached (`ReverseResolver.stats()`)
so that distinction is visible without reading the source. If this cap ever
needs raising again, add to the stats line too — a cap nobody can see being
hit is worse than no cap at all. It counts *distinct IPs*, not lookups (since
1.21.3): counting every lookup meant each retry after the 10-minute negative
cache spent budget too, so a few hundred long-lived unnamed IPs would still
exhaust 20,000 in under a day — the same failure the raise was meant to fix.
Retrying an IP already tried is free at the cap.

**History exclusions keep an excluded program's name but not an excluded
host's.** `HistoryStore.record()` still writes an excluded program's
`processes` row, with zero counters, because the new-program alert asks the
database whether a program is new. Without the row, the program would be new
every session and warn every time. An excluded host is not written at all:
the name *is* the private part. Instead, `known_host()` treats it as known,
so it never warns as a first contact. Note-level alerts about an excluded
subject are not logged (they are activity records). Warnings and above always
are, since the alert log is the security record. Purging a program can't
remove the hosts it talked to: the `hosts` table has no program column, and
the README says so rather than implying otherwise.

**Hiding packets goes through the display filter, never a separate list.** The
row menu's "Hide program/host/address" appends a `!=` clause to the filter
box. A hide list kept somewhere else is invisible once set. In a monitor, that
is exactly where the traffic that mattered goes unseen, and malware named
`svchost.exe` benefits from a "hide svchost" rule. What is hidden should always
be on screen. History exclusions are the one persistent list, and the History
tab shows their count for the same reason: on the folded More line (since
1.42.3, at Rob's request it is no longer beside the range buttons), never only
inside it.

**The Timeline's data is aggregated on the server, not from what the page
polls.** `/api/state` hands the page at most 600 packets per poll, and the
ring holds under a minute on a busy machine. A page-side tally would
undercount exactly when traffic is heavy, and forget everything on reload.
`PacketStore.add()` feeds `Timeline`, which keeps an hour of per-second
totals keyed by the fields a conversation's packets share. Per-packet fields
(info, length, pid, stream, local port) are not in the key.

**A filter the Timeline can't apply draws nothing and says so.** It must
never ignore the clause: ignoring one inside `!` or `||` turns its meaning
around, and showing everything while the filter box says otherwise breaks
"what is hidden is on screen". Plain words match the key's fields only, not
Info.

**Timeline marks are log-scaled with a 1px floor, lanes ranked busiest-first
but held for 10 s.** On a linear scale, a 200-byte check-in vanishes next to
a download, and the check-in is what the view is for. The "every ~Ns" mark
requires short bursts at a steady interval (80% of gaps within 10%, or 1 s), so a
steady stream with pauses doesn't qualify. Re-ranking every second made lanes
jump under the pointer.

**Timeline lanes are banded, with no lines across them (1.45).** A centre
line between sent and received, in the same grey as the line between lanes,
made every lane read as two rows. Every other lane (and its label) is shaded
instead; the empty pixel row where sent and received meet marks the middle.
The time lines are drawn under the bands at half strength.

**Flows is drawn from the Timeline's totals, and still under the pointer
(1.46).** It needs nothing the Timeline's per-second keys don't have, so it
has no endpoint of its own; the key gained a ninth field, the VPN-copy flag,
so Flows can leave that copy out as every total does (the Timeline still
draws it, being on that wire). The automatic redraw waits while the pointer
is over it, for the reason the Alerts pane does.

**Flows answers who talks to whom, not where the bytes go (1.54).** Until
1.54 a band was as thick as its bytes, linearly; on Rob's machine the
browser's band filled most of the pane and a dozen hosts fit before "N other
hosts". He asked for the program-to-host links instead, with bandwidth on
hover. So a pair is a string, 1 to `FL_THICK` (5) px by the square root of its
bytes (he picked that over all-alike from a mock), every host has an 18px row
and the pane scrolls (`FL_MAX` 150, then one "other" row), and sent/received
are on the tip, not two colours. Hosts are grouped under the program sending
them most and each program sits level with its group, so the strings fan out
instead of crossing. Each string has a 9px invisible `.flb.hit` copy on top,
because a 1px stroke can't be pointed at. Don't go back to thickness-as-bytes
here; Balance and Talkers answer "how much".

**Balance is sorted by bytes sent, on one scale, and shares the Timeline's
settings (1.47).** It is drawn from the Timeline's totals the way Flows is,
with the same exclusions and the same wait while the pointer is over it.
Sorting by the sent-to-received ratio was considered and not done: a program
that sent 2 KB and received nothing would lead, and the ratio is shown as a
note on the row instead. Sent and received share one linear scale, not one
per side, so a bar's length means the same thing everywhere. Its Programs /
Hosts switch and window are `TL.group` and `TL.win`, not settings of its own.

**Kinds folds a connection's undecoded packets into its protocol (1.48).**
`proto` is per packet: a TLS connection's bare ACKs and handshake segments
are plain `TCP`, so grouping by label alone left a `TCP` row as big as the
web traffic it belonged to. Plain TCP/UDP on a (transport, port) where a
decoded protocol was seen in the window counts under that protocol
(`KD_ON_TCP` says which ride on TCP); the rest is named by port. A row's
click writes the filter that means the same packets (`kdExpr`), folds
included, so the table and the drawing never disagree. Multicast is kept
here, unlike Flows and Balance: it is not a host, but it is a kind. The
trend line is one ink on the row's own scale.

**Latency is the handshake time the flow table already measured, kept
after the flow is gone (1.49).** `FlowTable.on_rtt` fires once per timed
handshake and `PacketStore._on_rtt` puts it in `Latency`
(`netscope_latency.py`): an hour, capped, memory only, read by the page a
slice at a time (`/api/latency?after=&gen=`) like the Timeline. A host is
usually unnamed when its SYN/ACK goes by (the name is in the ClientHello,
after), so `snapshot()` names it at read time from the hostname cache. Rows
are ordered by connections, not slowest first: one slow connection to a host
seen once would lead. A dot is "slow" at three times the row's median *and*
20 ms over it; the ratio alone marked 4 ms on a 1 ms LAN. A `proto` filter is
refused, not applied: every sample is TCP, so `proto == "TLS"` would draw
nothing and read as "no TLS host was timed". Don't add QUIC or
already-open connections by guessing; the empty message says why they are
missing.

**Lookups pairs each DNS query with its answer, and reports by name, not by
program (1.50).** `Lookups` (`netscope_lookups.py`) matches on (id, local
port, server, adapter) and keeps each finished lookup for an hour in a
`SampleLog`, the store Latency uses, read the same way (`/api/lookups`).
`PacketStore.add()` hands it *every* record, not only DNS: any packet's time
is what shows five seconds have passed without an answer, and a read does
the same when the capture is quiet. An empty NOERROR answer is "ok", not a
failure: every AAAA lookup of an IPv4-only name gets one, so counting them
would show failures on a machine where nothing is wrong. mDNS and LLMNR are out, since
nothing answers "no" to a multicast question. The list is of names because on
Windows the asker is nearly always `svchost.exe` (the DNS Client service);
don't "fix" that by guessing the real program. `decode_dns()` gained `rcode`
for this. `DemoEngine._emit_lookup` emits real pairs: the demo's DNS used to
be lone packets with random ids, which pair with nothing.

**Regularity is checked per program-and-host pair, not only per lane.** On a
real machine the Programs view tagged nothing while Claude.exe checked in with
`downloads.claude.ai` every 45 s: the program's other traffic filled the gaps,
and svchost plus unattributed teardown packets did the same to the host lane.
Only the pair showed the schedule. The lane's box names the pair it found.

**The check-in alert runs on a beat over the Timeline, not per packet, and
learns before it warns.** Regularity is a property of an hour, so
`AlertEngine.check_checkins()` runs every `CHECKIN_EVERY` seconds over
`Timeline.pair_activity()`. `regular_interval()` in `netscope_timeline.py`
must stay the same test as `tlRegular` in the page; `test_checkin.py` runs
both on the same inputs. A real machine had ten scheduled pairs, all
legitimate, so pairs are remembered in the `checkins` table and nothing is
reported during `CHECKIN_BASELINE` (a day) from the first one seen. That
covers the first run after upgrading an existing database, where
`was_empty` is false. Lanes in parentheses are skipped: infrastructure runs
on timers, and there is no program to act on.

**Alerts have two stores, shown as two views of one tab.** `AlertEngine`
holds this session's alerts in memory: repeats folded, dismissable, emptied by
Clear alerts. The history database logs each one for `alert_retain_days` and
never forgets on Clear, since it is the security record. They used to be on
two tabs in identical cards and read as a duplicate. Since 1.53 the log is
the **Earlier days** section (today included, Needs-you entries marked) and
the This session / Past N days switch is gone. The log view has Mute but
no Dismiss. It pages by id, not timestamp, because alerts can share a
timestamp. `subject` was added to the `alerts` table in 1.25.1, with an
`ALTER TABLE` on open; older rows have none and can't be muted.

**Alerts are two piles, Needs you and Recorded (1.53).** Why: a 20-day log of
a real machine was almost all routine, mostly warn/high, and every rule had
fired on an ordinary setup; the one ARP "spoof" was a router being swapped.
The tab was a wall of equal-weight cards. Now every alert has a `pile`: Needs you (cards,
toasts) or Recorded (one line per kind, never a toast). Rule logic, switches
and mutes are unchanged; only the class is new.
- **Program classifier** (`netscope_trust.classify_program`): a never-seen
  `.exe` name needs you if its file is unsigned and user-writable (outside the
  admin-only folders; Rob chose this over a stricter test), if it has a
  Windows component's name outside System32/SysWOW64/WinSxS or directly in
  %SystemRoot% (explorer.exe's real home; `windows_home`, which also
  excludes the user-writable System32\Tasks, System32\spool and
  SysWOW64\Tasks), or if the file is gone/unreadable.
  Signed is Recorded anywhere (installers run signed from Temp); unsigned in
  an admin-only folder is Recorded. Names that aren't files (`System`) are
  Recorded. The signature check is local (no revocation fetch), off the
  capture thread, cached by (path, size, mtime), capped at a few seconds; a
  check that can't finish needs you. PowerShell is run by full path.
- **A card's Block blocks the card's file** (`block_card`,
  `Blocker.block_program_path`): the path saved with the card, still there
  and at the judged hash, else 409. Re-resolving by pid and name refused a
  fake `svchost.exe` in AppData as "part of Windows" and a stale pid on a
  shared name. On this path a Windows component's name is protected only in
  Windows' own folders; the pid/name path other callers use is unchanged.
- **Only Needs you toasts.** On by default; `--toasts` is kept for
  compatibility and does nothing. Demo's notifier never sends.
- **ARP**: a changed MAC is held 60 s. Impersonation (a card) needs the
  address to change hands `REPEATS` (3) times within the hold, any devices:
  the signature of a poisoning tool fighting the real device. One claim back
  (during the hold, or within the hour after a replacement) is `contested`,
  Recorded as "Two devices claimed": a sleep proxy, a MAC-translating
  extender, a proxy-ARP hotspot or an overlapping router swap all reclaim
  once, and a single flip-back card put that routine LAN behaviour in Needs
  you. A third device during the hold is one more change of hands, not an
  impersonation by itself. Otherwise Recorded as a replacement. Alert keys
  carry the event kind (`("arp_spoof", kind, iface, ip)`), so an
  impersonation after a replacement is its own alert. ARP cards come from
  the 15 s beat (`tick()`), never inline on the capture thread. Tracked (iface, ip) entries are capped (~4096). Imported
  .pcap records (`rec["offline"]`) never reach the ARP watch or the judge.
- **Open cards persist** in the `needs_you` table and survive Clear alerts,
  restarts and history wipes; only Block, It's mine or Dismiss closes one.
  Acted cards are history: a wipe deletes them, and `prune()` drops them
  after `alert_retain_days`. Purging a program leaves its card (a finding,
  like the alert log). "What it talked to" is saved with the card and shown
  "as of" once the Timeline has forgotten it; hosts excluded from History
  are left out of it (`NeedsYou.update_talk`), the name being the private
  part.
- **History off means no judging**, and **a known program is never
  re-judged**: the rule fires only on a never-seen name, so an update raises no
  card, and It's mine only records the file; a later update or replacement
  of a known program is not re-checked (ruled: say so, don't add
  re-judging). Baselining is unchanged. A verdict arriving after the rule was
  switched off is dropped.
- A file that is gone weeks later (updated, versioned, removed, unmounted)
  can't be judged after the fact: the live judge checks seconds after first
  sighting, while the program runs. `scripts/dryrun_needs.py` reads the real
  history read-only and reports those separately; on a real machine's
  history almost everything was Recorded and the few needs were unsigned
  programs in user-writable folders.

**The Alerts pane does not redraw while the pointer is over it.** It is
rebuilt every 2.5 s, and a new alert arriving slid the cards down just as a
click aimed at "Why did this fire?" landed, which put it on Mute. Hovering the
whole pane (not just a card) pauses the automatic redraw, since the shift
happens while aiming; user actions still refresh at once. UI tests that wait
for an automatic refresh must move the pointer off the pane first.

**History is one period (1.40).** Every figure on
the tab follows the 7/30/90-day choice and comes from the hourly rows (`usage`,
`usage_pairs`). The `processes`/`hosts` byte counters are no longer shown; those
tables exist only for first-seen ("is this new?"). By host used to read them
and showed all time beside a 7-day chart.

**History doesn't say how long NetScope ran (1.42).** 1.40-1.41 recorded
capture time (`coverage`, per adapter, then running-only) and showed a
Captured percentage and a strip under each day. Rob shuts the machine down
often and stops NetScope at times, so it never read 100% and told him
nothing; 1.42 dropped it and the tables (`user_version` 4). Don't bring it
back. Usage from before
1.40 was erased once (`user_version` 2, the file copied to `.before-1.40`
first) at Rob's choice. Unattributed traffic (`-`) gets `usage_pairs` rows
now, so By host doesn't lose it.

**Every adapter is always captured; the header dropdown only filters the view
(1.41).** The dropdown used to choose the capture adapter. Rob took it for a
view filter and left it on one adapter for days, so the others went unrecorded.
An "ignore this adapter" setting (1.39) was built for his VR router and
removed in 1.41: he wants the VR days in History, just filterable. So the
page never sends an adapter, `start`/`restart` reuse the engine's `--iface`
spec, and the saved `iface` setting is not read. Don't add capture choice back
to the page. The dropdown sets `ifaceTab`, which `rowVisible()` checks first,
so the Timeline, Search buffer and Export follow it. It replaced the
adapter tabs in the filter row: two controls for one filter. While it narrows,
it is outlined and shows the adapter; a status-line note as well wrapped the
header onto two lines.

**History is per adapter (1.41).** `usage` and `usage_pairs` key on `iface`
(rebuilt from 1.40 tables with `iface = ''`, which counts under All only).
History's own adapter dropdown is separate from the live one and passes
`iface` to every query; empty means all. Its list is `HistoryStore.ifaces()`:
every adapter with usage, attached or not.

**The newer charts are drawn from server-side counts (1.43).** By program and
By host carry their bytes per day (`HistoryStore._with_trend`, drawn as lanes
since 1.51); a
clicked day comes from `/api/history/day` (`day_detail`); Talkers' By adapter
from `/api/adapters` (`PacketStore.adapter_rates`, `IFACE_WINDOW` seconds).
The page never tallies these from the packets it polls, for the same reason as
the Timeline. The adapter rows use
blue up / orange down, one row per adapter on its own scale, not one line
per adapter: only two hues pass the deuteranope check. By adapter counts the
VPN copy (it is on that wire), unlike every total, and says how much of it was.

**History's By program and By host are lanes under the daily chart (1.51).**
Each row is its bytes per day (`trend_in`/`trend_out` from `_with_trend`) on
the daily chart's own columns: `laneSVG` and `dailyChart` share `CH_PADL`,
`CH_PADR` and the bar-width rule, and `refitHistCharts` redraws both. The
bar-plus-64px-trend rows they replaced said how much but not which days, and
Rob found them "almost, but not quite"; he picked this from a mock, with the
log scale. The scale is one per section, four decades (`LANE_DECADES`) under
its busiest day with a 1px floor: six decades made every lane the same
height. Stacking the daily chart by program was ruled out (only two hues pass
the deuteranope check) and so was a heatmap. `histHot()` marks a day through
the chart and every lane; the tab's refresh waits while one is marked, as it
does for the chart's tooltip. An opened row's Talked to / Contacted by are
lanes too (`detail()` rows carry the same per-day figures, for that pair
only), pulled back over the detail's 24px indent so their days still line
up, on a scale of their own.

**By program and By host start folded (1.52).** Rob liked the lanes but found
the tab busy with both lists open, and wanted By host readable against the
daily chart without By program between them. Each is a `<details data-fold>`
whose folded line names its busiest three. Which are open is `histFold`, not
read back from the headings the way More's state is: these headings carry
the range and adapter, so a change of either would fold them again. It is
per page load, like More, not saved: folded is the default he asked for. UI
tests that touch the lanes unfold them first; a closed `<details>` still has
layout boxes in Chrome, so geometry checks pass folded and only the pointer
ones fail.

**Every list on the History tab is lanes; there are no table views (1.51.2).**
After 1.51 the tab still had three older drawings: plain bars (`hbars`, with
the outlier cut) inside an opened day, a strip of hourly cells for a
program's last 72 hours, and a folded Table view under each chart. Rob
found the tables redundant and the rest "left over", so all three went.
`lanes()` takes an axis (`laneAxis`): `d` the period's days, `h` an opened
day's 24 hours (`day_detail` rows carry them via `_by_hour`, drawn under the
hours chart at its width), `t` a program's last 72 hours. `histHot(i, by,
axis)` only marks lanes on the same axis. What only the tables said, packets
and a host's first sighting, is on the row name's tooltip (`laneTip`). Don't
add a second way to draw a list of programs or hosts here; and if a figure
seems to need a table, put it on the row.

**Every bar is square (1.51.2).** The daily and hourly charts had 4px
rounded tops and a 2px gap between sent and received; Rob read the gap as a
border and asked for square bars everywhere. They are plain `<rect>`s now,
one empty pixel row between the two colours as in the lanes, and Talkers'
meters lost their rounded ends. Don't round a bar's data end, whatever a
chart guideline says.

**History's per-host queries read a covering index (1.54.1).**
`usage_pairs_host_day` is (host, day, iface, bytes_in, bytes_out, packets).
By host, the range's host count and New hosts group or join on host; with an
index on host alone SQLite walked it and fetched every table row, the whole
history even for 7 days, and a range switch took 10-15 s on a month of
Rob's rows. A second (day, host, ...) index bought nothing more and cost
twice the space. A History query that groups by host and reads a column
not in the index brings the slowness back: add the column, and
`tests/unit/test_history_speed.py` checks the plans.

**History's charts start at the first recorded day (1.51.1).**
`HistoryStore._shown_days()` is the range cut to begin no earlier than the
first day in `usage` (for one adapter, its own first day); `daily` and
`_with_trend` both take their columns from it, so the chart and every lane
agree. Rob asked for it: a week-old install showed seven bars at the right
of 83 empty columns on the 90-day view. Only the lead-in is cut. A day with
nothing after the first stays as a gap, and it is the first day of *all*
history, not of the range: a quiet start to a range that history reaches
back past is real. The totals still filter on `_range_days`, which gives the
same sums. The page counts columns from `daily.length`, never from `days`,
and `histSpan()` words the headings ("7 days so far").

**UI tests run against a scratch settings folder.** `run_tests.py` points each
demo server's `LOCALAPPDATA` (`HOME` elsewhere) at a fresh temp directory.
Tests change alert rules, mutes and history exclusions through the real API,
which used to write to the settings of whoever ran the suite.

**An imported .pcap is offline: no history, no live attribution.**
`CaptureEngine.ingest_file()` sets `_offline` so imported packets are not
written to the history database (they are another machine's traffic, or
this one's from another time) and are not matched against the live socket
table (a port some process owns now says nothing about when the file was
captured). Direction is still computed, since it only compares addresses.

**Blocking is a Windows Firewall rule, never something NetScope does to a
packet.** Npcap hands NetScope a copy; there is no dropping the original, and a
WFP driver is out of scope for a Python tool. Rules are named
`NetScope-block-<8 hex>-out|in`, the block list lives in `settings.json`, and
`Blocker.listing()` checks it against the firewall each time it is shown:
"missing" for a rule someone deleted, "unknown" for a rule with no record (read
back through PowerShell). Hidden blocks are the failure to avoid, same as hiding
packets. It is off until `blocking_enabled` is set, because every other feature
only watches. Unblocking works either way. `netsh` output is localized, so only
its exit codes are read. A program is blocked by pid, resolved to a path
server-side, never from a path the page sends, and the pid only counts while
its file is still the program named (an alert's pid can be minutes old, and
Windows reuses them); Windows core processes
(`svchost.exe`...) and NetScope itself are refused. Demo mode's blocker runs
against an in-memory firewall and settings so a demo can never touch the real
ones. The rules themselves were not exercised against a real firewall in the
automated tests (a fake runner stands in): test Block/Unblock on Windows as
administrator. (Rob did, through 1.34.2, and it worked as designed.)

**A block ends what is already open (1.35).** A firewall rule only stops new
connections, so `_add()` also calls `drop_connections()` (`SetTcpEntry`
DELETE_TCB). Windows offers that for IPv4 TCP only; IPv6 and UDP are left to
stop on their own, and the README says so. A failure to drop never undoes the
block. "Inbound" for dropping, and for the page's local-port items, means the
local port is one something here LISTENs on: the only way to tell who opened a
connection after the fact.

**A name block follows DNS on the wire.** `kind: "name"` holds an `ips` list
in one `remoteip=` rule, grown by `Blocker.note_dns()` (CNAMEs followed,
capped at `MAX_NAME_IPS` with `capped` shown in the Blocked view, firewall
updated off the capture thread). It starts from the DNS cache plus one
`getaddrinfo`, the only lookup NetScope makes besides reverse DNS, made only on
a Block click. An imported .pcap's answers never feed it (`note_dns(live=)`).
Subdomains are deliberately not covered. Entries from before 1.35 carry no
`dir`; `direction()` reads them as before (program out, host both unless it
has a port).

**Program paths persist only with history on.** `program_paths` in the
history database, written via `ProcessResolver.on_path`; session paths win
over saved ones, saved ones must still exist as files. With history off
nothing reaches disk, so blocking from a pre-restart alert can still be
refused there. Re-applying a "missing" block was offered and declined as not
worth it: don't build it unprompted.

**End connection is IPv4 TCP only, and stays that way (1.36).**
`Blocker.end_connection()` uses the same `SetTcpEntry` call as a block's
drop, on a row the server finds in the socket table (never the page's
endpoints alone). Windows has no equivalent for IPv6; injecting forged TCP
resets from captured sequence numbers was asked for and is not something to
build. IPv6 rows say why there is no End item.

**Demo mode never touches this machine's real state.** Its history is a
`:memory:` database, its settings a dict that lives for the session, its
blocker a pretend firewall, and its resolver list `DemoEngine.dns_config()`.
Demo traffic in the real database made `chrome.exe` and `github.com` "known",
so a real first sighting stayed silent. The in-memory history starts empty,
which would put the new-program rule in baseline mode all session, so
`DemoEngine.KNOWN_PROGRAMS` is pre-noted and baselining is switched off; the
late arrivals are left out so the rule has something to fire on.
`test_demo_isolation.py` runs a demo against an empty `LOCALAPPDATA`.

**The tray menu is WinScope's, and elevation is asked for only where it
is needed (1.55).** Rob asked for NetScope's tray to get WinScope's Start
with Windows, and for both apps to handle elevation the same way, "whichever
is a best practice". The rule both follow is least privilege: an app asks
for administrator rights only for what can't work without them. So the
manifests stay different on purpose: NetScope's .exe is `--uac-admin`
(capture, blocking and process paths all need it; unelevated it is an empty
window) and WinScope's is not (only the Security log needs it, hence its
Restart as administrator). Everything else is one behaviour: the same menu
items in the same order; Restart as administrator shown only when not
elevated (for NetScope, a run from source); Start with Windows ticked from
`task_status()` (a standard-user process can see the elevated task; tested
live) and, when not elevated, switched by `run_elevated()` running this
program's own `--install-task`/`--remove-task` hidden behind one UAC prompt
instead of restarting the app; no Start with Windows in demo mode. Don't
"unify" by making WinScope require administrator or NetScope start
unelevated. `run_elevated` and `toggle_start_with_windows` are copies in the
two repos: change both.

**`C:\NetScope` is locked to administrators (2026-12-14).** The logon task
starts `NetScopeTray.exe` from there elevated, with no prompt, at every
sign-in. The folder had inherited `Authenticated Users: Modify` from `C:\`,
so anything running as Rob without admin could swap the .exe and be started
elevated at the next sign-in, which is the hole `user_writable_task_paths()`
warns about. At his choice it was locked (WinScope's `C:\WinScope` too):
inheritance removed, Administrators and SYSTEM full control, Users read and
execute, owner set to Administrators (an owner can always rewrite the
permissions). Copying a new build in needs an elevated step; stop NetScope
first. Don't loosen this to make updates easier.

## Environment

Needs Npcap and administrator rights to capture. `cryptography` is optional
(QUIC hostnames, certificate checks) and so are `pystray`/`pillow` (tray mode);
NetScope says so at startup rather than silently dropping the feature.
`--demo` fabricates traffic and needs neither Npcap nor admin.

Unverifiable in a Linux container, so test on Windows: PyInstaller output, Npcap
capture, UAC elevation, real SMB shares, toast notifications, the tray icon and
the logon task.
