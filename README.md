# NetScope

**Version 1.43.0**

A live packet monitor for Windows with a browser dashboard. It captures every
frame going in and out of your machine and shows you which process sent it,
where it went, the decoded protocol, and the raw bytes in hex.

Think of it as a small, focused Wireshark that answers "what is my computer
actually talking to right now, and which program is doing it."

Since 1.1.0 it also answers "and *what* did it send" for unencrypted traffic:
it decodes Windows file-share activity so you see real filenames, rebuilds a
connection into a readable conversation, and reconstructs transferred files
so you can save them back out.

---

## Screenshots

The live packet table, with columns and filter presets:

![Packet table](screenshot.png)

The Timeline, one lane per program, with a program that checks in every 20
seconds picked out:

![Timeline](screenshot-timeline.png)

The History tab, showing traffic over time by program:

![History tab](screenshot-history.png)

The tray icon is blue while capturing and grey while stopped:

![Tray icons](screenshot-tray.png)

---

## What you need first

**1. Python 3.9 or newer** — https://www.python.org/downloads/windows/
Tick **"Add python.exe to PATH"** during install. You only need this to *build*
the .exe; once built, the .exe runs on its own.

**2. Npcap** — https://npcap.com
This is the capture driver, the same one Wireshark installs. Accept the default
options. If you already have Wireshark, you already have Npcap.

---

## Build it

Open a normal Command Prompt in this folder and run:

```
build.bat
```

That installs the dependencies, runs PyInstaller, and leaves you two files in
`dist\`, neither of which needs Python on the machine that runs it:

- **`NetScope.exe`** — the console build. Use it for `--list`, `--read`,
  `--task-status` and anything where you want to see output.
- **`NetScopeTray.exe`** — the same program built for the windows subsystem, so
  Windows never allocates a console for it. Double-click it and it goes
  straight to the notification area with no window at all, not even a flash. It
  implies `--tray`, so there is no flag to remember. With no console to print
  to, its startup output goes to `netscope.log` beside the history database.

First build takes a couple of minutes; each exe lands around 40 MB because
scapy's protocol dissectors come along for the ride.

---

## Run it

Double-click **`dist\NetScopeTray.exe`** for the everyday case: it goes
straight to the notification area with no window at all. Right-click the tray
icon for the dashboard.

For the console version, double-click `dist\NetScope.exe`. Either way Windows
prompts for administrator rights (both are built with `--uac-admin`, and
capture genuinely needs them). The console build prints a URL and opens the
dashboard in your browser:

```
NetScope 1.0.0
  Mode:      capturing on Wi-Fi
  Dashboard: http://127.0.0.1:8477/?t=xRsNy3NAVIV4ZRShoKMWHZze
```

Close the console window to stop capturing.

### Command line options

```
NetScope.exe --list                    list capture interfaces and exit
NetScope.exe --iface "Wi-Fi"           capture on a specific interface
NetScope.exe --iface all               every active adapter (the default)
NetScope.exe --iface auto              just the primary adapter
NetScope.exe --iface "Wi-Fi,Ethernet"  capture a specific set
NetScope.exe --filter "tcp port 443"   start with a BPF capture filter
NetScope.exe --port 9000               serve the dashboard on another port
NetScope.exe --demo                    synthetic traffic; no admin, no Npcap
NetScope.exe --no-browser              don't auto-open a browser
NetScope.exe --no-extract              capture only; don't rebuild files
NetScope.exe --read capture.pcap       analyse a saved capture, don't capture
NetScope.exe --toasts                  kept for compatibility; toasts are on by default
NetScope.exe --tray                    run in the tray (NetScopeTray.exe implies this)
NetScope.exe --db D:\netscope.db       history database somewhere else
NetScope.exe --no-history              don't record history to disk
NetScope.exe --retain-days 30          keep 30 days instead of 90
NetScope.exe --stress-drops 500        stall the capture, to test the drop warning
NetScope.exe --install-task            start in the tray at logon (elevated)
NetScope.exe --remove-task             undo that
NetScope.exe --task-status             is the logon task registered?
```

`--demo` is worth knowing about: it fabricates plausible traffic so you can see
what the dashboard does without capturing anything real. Useful for a look
around before you commit to installing Npcap. Nothing the demo does reaches
your real history or settings: its History is kept in memory and forgotten
when it stops, and rule, mute and exclusion changes last only that session.

**When the capture cannot keep up, it says so.** A Python capture path is slower
than a busy link, and when libpcap's kernel buffer fills the driver discards
frames without telling anybody. Every number here then undercounts — byte totals,
the attribution share, the connection table, and any alert whose packet went
missing — with nothing on screen to say so. NetScope reads the driver's own
counter and, when it is losing packets, puts **dropping N% of packets** in the
status line and a dropped count in the footer. Nothing appears when the capture
is clean, and nothing appears when the figure cannot be obtained, rather than
claiming a clean capture it has not verified.

---

## Using the dashboard

**The table** is the live packet list, newest at the bottom. Each row is one
frame: sequence number, timestamp to the millisecond, owning process, direction
(▲ out / ▼ in), source, destination, protocol, byte count, and a summary line.
Hostnames appear in place of IPs once NetScope has seen the DNS response that
resolved them (or a DHCP/mDNS/LLMNR/NBNS announcement, or a TLS/QUIC SNI —
see [Notes on safety and privacy](#notes-on-safety-and-privacy) for the one
opt-in exception, reverse DNS, that looks a name up instead of waiting to
see one go by).

**Click any row** to open it in the Packet panel: the full field breakdown
(TCP flags, sequence numbers, TLS record type and SNI, HTTP start line and
headers, DNS queries and answers, SMB commands and filenames) plus a hex +
ASCII dump of the raw bytes.

**Columns resize.** Drag the border between two headers to set a width.
Double-click a border to fit that column to its contents. Widths are remembered
between runs, and **Reset columns** in the filter bar puts them back.

**The table never scrolls sideways.** Info always takes whatever room is left,
so widening another column borrows from Info, and the drag stops before Info
would run out — the border reaches a limit instead of a scrollbar appearing.
Shrinking the window squeezes the columns proportionally; widening it again
restores exactly the widths you set. Any value too long for its column is still
readable in full by hovering it, and in the packet detail panel.

**Adapters that appear later are picked up on their own.** Started from a logon
task, NetScope is usually running before Wi-Fi has associated and before a VPN's
adapter exists. Those adapters used to stay invisible for the life of the
process — scapy enumerates once when it is imported and caches the answer, so
refreshing the dashboard just re-read a snapshot taken at boot, and only
restarting the whole app ever helped. The adapter list is now re-read from the
operating system, and a capture running on *all* interfaces attaches new ones as
they turn up, announcing each one. A capture you pointed at named adapters is
left alone: attaching one you did not ask for would be wrong.

**Capturing more than one adapter is the default.** NetScope captures every
adapter that has an address, merging them into one packet list — picking a
single adapter and hoping it is the busy one is how you end up watching an
empty capture while the traffic goes past on the other NIC. Only the command
line narrows it: `--iface "Wi-Fi"`, `--iface "a,b"`, or `--iface auto` for just
the primary adapter. The **Iface** column says where each packet was seen, and
`iface` is a filter field (`iface == Wi-Fi`). If one adapter fails to open, the
others still capture and the status line says which failed.

**Showing one adapter.** The adapter dropdown in the header filters what you
see; it never changes what is captured or recorded. Pick an adapter and the
table, the Timeline, **Search buffer** and **Export** show only its packets.
The dropdown stays outlined, and the count beside the filter box reads "N of
M packets", until you set it back to **All adapters**. It combines with the filter box.
Before 1.41 this dropdown chose the capture adapter, so leaving it on one
adapter stopped the others being captured and recorded.

**Choosing columns.** Every column is shown by default. **Columns** in the
filter bar hides any of them except Info, which always stays because it takes
the leftover width. Your choice persists between runs.

**A note on the side panel:** it opens on the History tab. Only the Packet tab
reflects the row you clicked. Connections, Files, Streams and Talkers are
session-wide — they show everything captured
since the app started, and they do not change with your selection. Clicking a
packet while one of them is open leaves it open; the Packet tab picks up the
frame number so you can see the click registered.

**The Files tab** lists everything NetScope has been able to rebuild from
unencrypted transfers — downloads and uploads both, with the real filename,
content type, size, the process that moved it, and the host it came from or
went to. **Save** writes the reconstructed file to disk, **Preview** shows it
inline (images render, text and JSON as text, anything else as hex), and
**Stream** jumps to the connection it came from. The tab label carries a count
so you can see it filling up from anywhere in the app.

**The Streams tab** lists every TCP connection with its process, endpoints,
protocol and byte totals. Click one — or hit **Follow this connection** at the
bottom of any packet's detail — to open the conversation viewer.

**The conversation viewer** stitches a connection's packets back into arrival
order and shows it top to bottom: client blocks in blue, server blocks in
green. Three modes:

- **Text** — the raw bytes as characters. Right for HTTP, SMTP, anything textual.
- **Strings** — just the readable runs, ASCII *and UTF-16*. This is the one for
  Windows protocols: SMB puts its filenames in UTF-16, which in Text mode
  looks like `v.a.c.a.t.i.o.n`, and Strings mode turns back into
  `vacation-2026.mp4`.
- **Hex** — full hex + ASCII dump.

Gaps in the capture and clipped output are flagged in the viewer, so you're
never quietly shown a partial reconstruction as if it were complete.

**The Connections tab** answers a different question from the packet list. The
packet list says what happened; this says what is open *right now* — one row per
connection, with the owning program, the remote host, the TCP state, bytes each
way and how long it has been up. Three views: **Open** is live connections,
**Listening** is sockets accepting inbound traffic on this machine (the "what
can be reached from outside" question), and **Just closed** keeps a connection
visible for 90 seconds after it goes away, because short connections vanish from
the socket table long before you finish reading the row. Click any row to filter
the packet list to that one conversation.

The rows are two sources joined on the connection's 5-tuple and the adapter it
was seen on. The OS socket table
knows what exists, what state it is in and which process owns it, but the kernel
exposes no per-socket byte counts. Flow accounting off the capture knows exactly
how many bytes moved each way, but only sees packets, so it cannot tell you a
socket is listening or merely idle. Neither is sufficient alone, which is why a
connection open since before the capture started shows real state and zero
bytes — nothing has crossed the wire since NetScope started watching.

Against a saved capture, or in demo mode, the socket table is deliberately left
out: those packets belong to a different machine or to no machine at all, and
pairing them with this one's live sockets would invite conclusions about
connections that do not exist.

**The Quality view**, the fourth filter in that tab, is the "why does this feel
slow" view. Four numbers per connection, all measured off the wire, so they work
against encrypted traffic just as well as plaintext — you cannot read a TLS
session but you can time its handshake and count its retransmissions:

- **RTT** — the TCP handshake, outbound SYN to the SYN/ACK that answers it. One
  clean round trip, measured before any application data muddies it.
- **TLS** — ClientHello to the first ApplicationData record: how long the
  session took to set up on top of that round trip.
- **Resent** — segments covering sequence ground already sent. Deliberately not
  called "retransmissions": telling a true retransmission from a reordered
  segment needs per-segment history and still only guesses, so this counts the
  honest thing and names it accordingly.
- **Dup** — duplicate ACKs, counted from the third identical one, which is the
  classic signal that a segment went missing.

Rows are ordered worst first, loss ahead of latency — a slow handshake is often
just distance, and loss rarely is. Connections with nothing measurable are left
out entirely rather than padding the list with blanks.

**Each connection is two lines**, not a row in a table: the program and the host
it is talking to on the first, and the numbers underneath — bytes each way, how
long it has been up, the protocol and TCP state, and the adapter when more than
one is in play. A table would need about 530px for the names alone and this panel
is 429px wide, which is why nothing here is a column.

**The activity mark** on the right of each open connection is 40 seconds of bytes
per second for that conversation — the shape, not the size. It is what tells a
steady transfer from a bursty one, and a connection that stalled thirty seconds
ago from one still working, neither of which a total and an age can say. Idle
connections draw a flat baseline rather than nothing, because "idle" and "no
data" are different states.

It is one ink, not the green/orange in-out split the footer chart uses: that pair
fails deuteranope separation on this dark surface, which is why the History charts
are blue and orange, and the byte counts on the line below already carry
direction. Each row is scaled to its own peak — a shared scale would flatten
every ordinary connection into a straight line beside one busy download — and
hovering says so, along with the peak rate and how many of the last 40 seconds
saw traffic. It appears only on open connections: a closed one's shape is
finished and a listener has none.

**Blocking a connection.** Each open connection has a **Block** button. It
offers the remote host (both directions, or inbound only), that one port on it
(outbound, TCP or UDP as the connection was), the host's name when it has one,
and the program (outbound, or inbound only). For a connection made *to* this
machine (its local port is one something here listens on) it also offers the
host, or the program, on just that local port, inbound. Listeners in the
**Listening** view have a Block button too, for the program inbound or on its
port. NetScope only
sees a copy of each packet and cannot drop the original, so a block is a
Windows Firewall rule, named `NetScope-block-<id>-out` / `-in`, which Windows
enforces and keeps across restarts. It needs administrator rights and is **off
until you switch it on** (the checkbox in the **Blocked** view, or the prompt
the first time you block something), because it is the one feature that
changes what your machine can reach.

Block is also in the **right-click menu** of the packet table and of the
Timeline's lanes, under the Hide and History items. A packet offers its remote
address, that port (only for packets this machine sent, since an inbound
packet's port is whatever the other end picked), its host name and its program.
A Timeline lane knows less: an address lane offers the address, a host-name
lane the name, and a program lane the program, which NetScope resolves by name
to the one file every running process of that name shares, and declines if
there are none or several. With History on, the files programs ran from are
kept in the history database, so a program that has exited can still be
blocked from an alert after NetScope restarts.

**Blocking a name.** The firewall only knows addresses, so a name block is a
rule on every address the name has been seen to have: the ones DNS answers in
the capture gave it, plus one lookup through your normal resolver when you
click Block. After that the rule follows the name, adding each new address a
captured DNS answer gives it, CNAMEs included (`www.example.com` often answers
as a CDN's name). Two things to know: a CDN address shared with other sites is
blocked for them too, and one name stops growing at 256 addresses, which the
Blocked view says when it happens. A lookup that doesn't pass through this
machine's capture (a browser using DNS over HTTPS, say) isn't seen, so the
rule can't follow it.

The **Blocked** view lists every block with an Unblock button, and checks each
against the firewall every time it is shown: a rule deleted in `wf.msc` reads
"rule missing — not blocking" rather than "blocking", and a `NetScope-block-*`
rule in the firewall with no record here is listed too, so nothing stays in
force out of sight. Blocking and unblocking are written to the alert log as
notes. A firewall rule only stops new connections, so a block also **ends the
open TCP connections it covers** and the note says how many. Windows can only
do that for IPv4 TCP; IPv6 and UDP traffic stops when the program next opens a
connection.

**Ending a connection without blocking anything.** The Block menu on an open
connection starts with **End this connection**: Windows ends that one
connection and nothing is blocked, so the program is free to connect again
(most will, at once). Like blocking it needs administrator rights and blocking
switched on, and it is written to the alert log. It is offered only for IPv4
TCP, the one kind Windows can end from outside the program that owns it; for
an IPv6 connection the menu says so instead. Loopback,
wildcard, multicast and this machine's own addresses are refused, and so are
`svchost.exe` and the other core Windows processes, since blocking one of those
cuts off far more than one program. A program is blocked by the file path
NetScope looks up from the connection's process ID, never a path sent by the
page. In demo mode blocks are pretend and never reach the real firewall.

**The Talkers tab** ranks processes and remote hosts by total bytes moved, with
the in/out split for each — this is the "what is eating my bandwidth" view.
At the top, **By adapter** shows the last five minutes on each adapter:
received drawn up from a middle line and sent down, each adapter on its own
scale, with its rate over the last five seconds and its peak. Everything on
that adapter's wire counts, so with a VPN up, Wi-Fi includes the tunnel's
encrypted copy, and the row says what share of it that was.

### The timeline

**Timeline**, at the left of the filter bar, swaps the packet table for one
lane per program against time. **Table** switches back. The table shows what
each packet was; the timeline shows *when* things happen: what woke up when
you unlocked the machine, what talks at 3 a.m., and what checks in on a
schedule.

- **Sent** marks rise from the middle of each lane, **received** hang below it.
  Every other lane is shaded, so each lane reads as one band.
  Their height is on a log scale shared by every lane, so a 200-byte check-in
  still shows next to a download. Any traffic at all gets at least a pixel.
- **1 min / 5 min / 15 min / 1 hour** sets the span. NetScope keeps an hour of
  per-second totals for this, separately from the packet buffer, which on a
  busy machine holds well under a minute.
- **Programs / Hosts** chooses what a lane is. Host lanes use the hostname when
  one is known, the address when not.
- **every ~30s** on a lane means its bursts of traffic come at a steady
  interval and are short compared with the gap. Updaters, sync clients and
  telemetry look like that. So does malware calling home, which is the reason
  it's marked. The demo includes one (`AgentSvc.exe`, every 20 seconds).
- The check runs on each **program-and-host pair** as well as on the lane, and
  the box names the other side: `every ~45s · downloads.example.com` on a
  program, `every ~45s · Example.exe` on a host. A busy program's check-in is
  otherwise invisible, because its other traffic fills the gaps. Hover the box
  for every pair that qualifies; **click the box** to filter to that program
  and host together, in the table.
- **Hover** a lane for the time, bytes each way and packet count at that point,
  and for where its traffic goes: the hosts a program talks to, or the
  programs behind a host, with each one's share. **Click a lane's name** to
  see its packets: the view switches to the table, filtered to that lane (the
  clause is in the filter box; clear it to see everything again), with the
  lane's newest packet selected and open in the Packet tab. **Right-click** it
  for the same hide and don't-record menu the packet table has.
- Lanes are ordered busiest first, and the order holds for ten seconds at a
  time so lanes don't swap places under the pointer.

The display filter applies here too, with one limit. The timeline keeps
totals per program, host, address, protocol, remote port and adapter, not
each packet, so it can't apply `info`, `bytes`, `payload`, `pid`, `stream` or
`seq`, and it doesn't know local port numbers. A filter using one of those
draws nothing and says why, rather than quietly showing everything. Plain text
with no operator searches the program, host, addresses, protocol and port
here, not the Info column. Pause (`space`) freezes the timeline as it does the
table.

### Flows

**Flows**, beside Timeline, shows which program is talking to which host right
now: programs down the left, hosts down the right, and a string between each
program and each host it talked to.

- **1 min / 5 min / 15 min / 1 hour** sets the span. It is the same setting as
  the Timeline's, and comes from the same per-second totals.
- A string is thin, 1 to 5 px, growing with the square root of its bytes, so
  the busiest pairs read a little heavier without one of them filling the
  view. Each name carries its total; **hover** a string for its bytes sent and
  received and its packets.
- Every host gets a row of its own, and the view scrolls when there are more
  than fit (past 150, the rest are one **N other hosts** row). Hosts are
  grouped under the program that sends them the most, busiest program first
  and busiest host first within it, and each program sits level with its
  hosts, so the strings fan out rather than cross. The order holds for ten
  seconds at a time, as the Timeline's lanes do.
- The VPN's encrypted copy is left out, as it is from every total, and the
  note at the top says how much there was. Multicast and broadcast are left
  out too: they aren't a host being talked to.
- **Hover** a program or host to light up its strings and see its bytes each
  way and its share with each partner; hover a string for that pair. While the
  pointer is over the drawing it doesn't redraw, so nothing moves under a
  click; it catches up when the pointer leaves.
- **Click** a program or host to filter to it, and the drawing shows only its
  traffic: everywhere one program goes, or every program behind one host.
  **Click a string** to filter to that pair. **Right-click** a name for the
  hide and don't-record menu. The "other" rows aren't filters.

The display filter and the adapter dropdown apply as on the Timeline, with
the same limit on the fields it can use.

### Balance

**Balance**, beside Flows, shows which way the traffic is going: one row per
program, with the bytes it **sent** drawn to the left of a centre line and the
bytes it **received** to the right. The biggest sender is at the top, so a
backup, a sync, or anything else uploading is the first thing you see.

- **1 min / 5 min / 15 min / 1 hour** is the same setting as the Timeline's
  and Flows'. **Programs / Hosts** is the Timeline's too: Hosts gives one row
  per host, so you can see where the uploads are going.
- Every bar, on both sides, is on one linear scale, so lengths compare across
  rows. Anything that moved gets at least a hairline; nothing is drawn for
  nothing.
- Rows are sorted by bytes sent, not by the ratio: a program that sent 2 KB
  and received nothing would otherwise lead. A row that sends more than it
  receives says by how much at the right (**sends 12×**, or **sends only**).
- The rows that fit the height are drawn; the rest are folded into **N other
  programs** (or hosts) at the bottom. The order holds for ten seconds at a
  time.
- The VPN's encrypted copy, multicast and broadcast are left out, as in Flows,
  and the note at the top says how much VPN copy there was.
- **Hover** a row for its bytes each way and its share with each host (or
  program). **Click** it to filter to it; **right-click** for the hide and
  don't-record menu. As in Flows, it doesn't redraw while the pointer is over
  it.

The display filter and the adapter dropdown apply as on the Timeline, with
the same limit on the fields it can use.

### Kinds

**Kinds**, beside Balance, shows what the traffic is: one row per kind, with
a bar of its bytes (the **sent** part, then the **received**), the total, and
at the right a line of its shape across the window.

- A kind is the protocol NetScope decoded, as in the table's **Proto** column:
  TLS, QUIC, HTTP, DNS, SMB2 and so on.
- A connection's packets with nothing to decode (a TLS connection's bare
  acknowledgements, a QUIC packet that couldn't be read) are labelled plain
  TCP or UDP in the table. Here they are counted with the protocol seen on
  the same port in the window, so web traffic is one row and not split
  between **TLS** and a large **TCP**. Hovering the row says which ports were
  counted with it.
- What is left undecoded is named by its port: **TCP 8080**, **UDP 51820**.
- Bars share one linear scale, with a hairline for anything that moved. Each
  line is on its own scale: the bar says how much, the line says when.
- The busiest kinds that fit the height are drawn; the rest are folded into
  **N other kinds**. The order holds for ten seconds at a time.
- The VPN's encrypted copy is left out and the note at the top says how much
  there was. Multicast and broadcast are kept, unlike in Flows and Balance:
  mDNS is not a host being talked to, but it is a kind of traffic.
- **Hover** a row for its bytes each way and the programs using it. **Click**
  it to filter to it; the filter written includes the plain packets counted
  with it, so the table shows the same traffic. **Right-click** hides it, by
  adding a clause to the filter box. It doesn't redraw while the pointer is
  over it.

The display filter and the adapter dropdown apply as on the Timeline, with
the same limit on the fields it can use.

### Latency

**Latency**, beside Kinds, shows how long each host takes to answer a new
connection, over time. One slow host under a calm **All hosts** row is that
site; every row climbing together is your own network.

- What is timed is the TCP handshake: this machine's connection request to
  the host's answer, one network round trip. It is the **RTT** the
  Connections tab shows per connection, kept for an hour instead of for as
  long as the connection lasts. It works for encrypted traffic.
- There is one time per **new** connection. A host reached over QUIC, a
  connection that was already open, and a connection somebody else opened
  have none, and the view says so when it is empty. With a VPN or a proxy in
  the path, the time includes it.
- **All hosts** is the first row; then one row per host, the hosts connected
  to most first. Each connection is a dot, placed across the row by when it
  was opened and up the row by how long it took.
- Each row is on its own scale: the figures at the right (**usual**, the
  median; **worst**; and the number of connections) compare hosts, and the
  dots show one host's own shape.
- A dot is orange when the connection took at least three times the host's
  usual and at least 20 ms longer. On a 1 ms LAN, 4 ms is not worth marking.
- The hosts that fit the height are drawn; the rest are folded into **N other
  hosts**. The order holds for ten seconds at a time.
- **Hover** a row for its times and the programs that connected. **Click** it
  to filter to the host; **right-click** for the hide and don't-record menu.
  It doesn't redraw while the pointer is over it.

The display filter and the adapter dropdown apply. A filter on the protocol
can't be applied, and the view says so: the handshake is TCP whatever the
connection went on to carry. The times are kept in memory for an hour and
are not written to the history database.

### Lookups

**Lookups**, beside Latency, shows this machine's name lookups (DNS) over
time and the names that failed. A burst of lookups for names that don't exist
is what software hunting for a server by made-up names looks like; a burst
with no answer is the resolver or the network being down.

- A lookup is a DNS query this machine sent, paired with its answer. It ends
  one of three ways: **answered**; refused, because the name **doesn't
  exist** or the **server** reported an **error**; or **no answer** within
  five seconds. The last two count as failed.
- An answer with no addresses counts as answered. It is routine: an IPv6
  lookup for a name that only has IPv4 gets one.
- The chart has a column per slice of the window, the answered lookups in
  blue with the failed ones stacked on top in orange. The note above it gives
  the count, the share that failed and the usual answer time.
- Under the chart, **Names that failed**, most failures first: how many, the
  commonest reason, and the program that asked. The names that fit are
  listed; the rest are folded into **N other names**.
- On Windows the program is usually `svchost.exe`: the DNS Client service
  asks on behalf of everything else. A browser with its own resolver shows
  as itself. The name is the part to act on.
- What it can't see: lookups a browser sends encrypted (DNS over HTTPS or
  TLS). mDNS and LLMNR are left out: they are questions to the local network
  that nothing answers "no" to.
- **Hover** a column for that slice's counts, or a name for how its lookups
  ended, who asked and which server. **Click** a name to open the table
  filtered to its DNS packets, the newest one selected. It doesn't redraw
  while the pointer is over it.

The display filter and the adapter dropdown apply; `host == "name"` matches
the name looked up. Lookups are kept in memory for an hour and are not
written to the history database. A response's Info now says **no such name**
or **server error** where it used to say "no answer" for both.

### Checking the capture is keeping up

Two states used to look identical: a capture with no drops, and one whose driver
cannot report drops at all. Both showed nothing. Hover the **packets** figure in
the footer and it now says which — either the driver's received and discarded
counts, or that statistics are unavailable on this machine.

To see the warning itself fire, either put the link under real load (a speed test
will usually do it) or make the capture deliberately slow:

```
NetScope.exe --stress-drops 500
```

That stalls the packet handler half a millisecond per packet, so libpcap's buffer
overflows under ordinary traffic and the status line shows **dropping N% of
packets**. It is a testing flag and nothing else — leave it off in normal use.

The driver's counters run from when the capture started. The status line gives
the last minute's share while packets are still being lost, and **dropped N%
earlier** (in grey) once they've stopped, so a burst at startup doesn't read
as loss for the rest of the run. Hover it for the breakdown: the last minute,
the total since start, and each adapter's own figures, worst first. The
footer's **dropped** figure has the same tooltip.
Measured on a controlled loopback load: the same traffic produced 0 drops without
the stall and 1,232 (33.9%) with it.

### Two filters, and the difference between them

**The display filter** is the wide box under the toolbar. It hides rows from
view without touching the capture, so nothing is lost and you can change your
mind instantly. Fields:

```
proto   process   src   dst   ip   host   port   sport   dport
bytes   payload   info  dir   pid  iface  stream seq
```

Operators are `==` `!=` `~` (contains) `!~` `>` `>=` `<` `<=`, combined with
`&&`, `||`, `!` and parentheses. String comparison is case-insensitive. `ip`
matches either address, `port` matches either port.

```
proto == QUIC
process ~ chrome && bytes > 1000
!(proto == TLS || proto == QUIC)          what isn't encrypted
port == 445                               file-share traffic
host ~ wpengine
dir == out && info ~ POST
```

The filter applies to the rows the browser is holding — up to 2,500. The
capture buffer holds far more, so when a filter is active and the buffer is
bigger than the table, a **Search buffer** button appears: it pulls the whole
ring down and filters all of it, which is how you find a handshake that has
scrolled out of the live view but is still captured. **← Live** goes back.

**Right-click a packet** to hide its program, host or address. This adds a
clause to the display filter, for example `host != "files.example.com"`,
after whatever is already in the box. It doesn't keep a separate hidden list:
everything hidden is right there in the filter box, and clearing the box
shows it again. The same menu can keep the program or host out of History
(see below). Use the arrow keys to move through it and Escape to close it.

Type text with no operator and it falls back to a plain substring search across
every column, so `chrome` on its own does what you'd expect. A malformed
expression turns the box red and says what's wrong, leaving the previous filter
in force rather than dumping every packet back on screen. **Save** stores the
current expression as a named preset in the dropdown; presets persist between
runs. **?** shows a syntax reminder.

**The BPF capture filter** is the narrow box in the top toolbar. It is applied
down at the driver, so filtered traffic never reaches the app at all — cheaper,
but destructive: what it excludes is gone. Same syntax as Wireshark's *capture*
filters, not its display filters:

```
tcp port 443                  only HTTPS
host 192.168.1.50             only traffic with one machine
udp port 53                   only DNS
not port 22 and not arp       exclude the noise
tcp[tcpflags] & tcp-syn != 0  only connection openings
```

Press **Apply** after changing it.

**Keyboard:** `space` pauses the incoming feed (the capture keeps running),
`/` jumps to the filter box. When you have tabbed to a button, space presses
that button instead, as usual. After clicking a button with the mouse, space
still pauses.

### Saving and opening captures

**Save ↓** writes everything currently buffered to a standard `.pcap` — real
Ethernet frames, microsecond timestamps, correct wire lengths for anything that
was snapped short. Wireshark, tcpdump and tshark all open it.

**Export ↓** saves text for a spreadsheet or a script, each as CSV or JSON:
the packets the display filter shows (across the whole buffer, the same set
*Search buffer* searches; everything when the filter is empty), the
connections the Connections tab lists, History's totals per program and per
host over everything it keeps, and the alert log (this session's alerts when History is off).
CSV cells that would start a spreadsheet formula (`=`, `+`, `-`, `@`) get a
leading apostrophe, since host names and packet info come off the network.

**Open ↑** loads a `.pcap` or `.pcapng` back in (or `--read file.pcap` from the
command line). NetScope switches to offline mode, stops capturing, and re-runs
the whole decoding path over the file: protocols, stream reassembly, file
extraction and alert rules all work exactly as they do live. The one thing that
cannot work offline is process attribution — the sockets are long gone, so
every packet shows `-`. The status line tells you the file you're looking at.

### Running it all the time

**Double-click `NetScopeTray.exe`** — that is the whole answer, and there is no
console involved. `NetScope.exe --tray` also works but, being a console build,
Windows gives it a console window before any of NetScope's own code runs, so it
flashes up briefly before being hidden. Launching the console build from an
existing shell leaves that shell's window alone — NetScope only hides a console
it created itself, never the terminal you typed into. To launch the console
build detached anyway:

```powershell
Start-Process -WindowStyle Hidden "C:\NetScope\NetScope.exe" -ArgumentList "--tray"
```

Tray mode puts NetScope in the notification area. The icon is blue while
capturing and grey while paused, and its tooltip carries the live rate, packet
count and alert total. Right-click for the same menu WinScope has: **Open
dashboard**, **Pause capture** / **Resume capture**, **Start with Windows**
(ticked while the logon task below is registered; click to add or remove it),
**Show console** and **Quit**. A copy that isn't running as administrator
(only possible from source, since the .exe asks at launch) also shows
**Restart as administrator**, and its Start with Windows click asks for
administrator rights for that one change (a UAC prompt) rather than
restarting NetScope. Demo mode has no Start with Windows: it never changes
anything on the machine.

### Starting at logon

**Start with Windows** in the tray menu does all of this for you (and removes
an old Run-key entry, so only one copy starts). By hand:

1. **Put the exe somewhere permanent first** — `C:\Tools\NetScope\`, say. The
   task records this exact path, so moving the file afterwards breaks it.
   NetScope refuses to register from a Temp or Downloads folder.
2. Open a Command Prompt **as administrator** and run:

```
NetScope.exe --install-task
```

3. Check it with `NetScope.exe --task-status`, or test immediately without
   rebooting: `schtasks /Run /TN NetScope`.

`--remove-task` deletes it again. That scheduled task is the only thing NetScope
writes outside its own database.

**Why a scheduled task and not the Run key.** NetScope's manifest requests
administrator, and Windows will not silently elevate anything started from
`HKCU\...\Run` — you get a UAC consent prompt at every logon, or nothing starts.
A task registered with `HighestAvailable` launches with a full token and no
prompt, which is the only arrangement that actually works unattended.

The task is written from XML rather than `schtasks` flags so two defaults can be
corrected: the execution time limit is removed (the flag form kills the task
after 72 hours) and the battery rules are disabled, so it keeps running on a
laptop. It fires as soon as you log on. An adapter that isn't up yet (Wi-Fi
still associating, a VPN connecting) is picked up when it appears. Before
1.42.2 it waited 20 seconds; a task installed then keeps that delay until you
run `--install-task` again.

`--autostart-registry` still writes the old Run-key entry, and
`--remove-autostart-registry` removes it. That path only makes sense for a build
without `--uac-admin`, running unelevated — fine for the dashboard and offline
pcap analysis, but live capture needs the task.

### History

Everything else in NetScope lives in memory and dies when you close it. History
does not. It records hourly per-program and per-host rollups, which adapters
were being captured each hour, first-seen and last-seen for every program and
host, the alert log, and one row per session, into a SQLite database at
`%LOCALAPPDATA%\NetScope\history.db` (override with `--db`, disable with
`--no-history`).

**One period for the whole tab.** Pick 7, 30 or 90 days at the top and every
figure on the tab is for that period, read from the same hourly rows: the
totals, the daily chart, **By program**, **By host** and the hosts first
contacted in it. Nothing on the tab is "all time".

History only holds what was captured: time when NetScope was stopped or
the computer was off is simply not in it.

**One adapter's history.** History records every adapter separately, and
the adapter dropdown at the top right of the tab shows one of them. By
default it shows **All adapters**, with totals for everything. Pick one and
every figure, chart, list and detail on the tab is for that adapter alone, so
a router that only carries a VR headset shows exactly the days it was used.
The list holds every adapter History has rows for, including ones that aren't
attached right now. This filter is separate from the live one in the header.
Usage recorded before 1.41 has no adapter, so it counts under **All adapters**
only.

The tab shows the totals, the daily chart, By program, By host and first
contacts. **By program** and **By host** start folded, each a line naming its
busiest three; click one to open it. Open only By host and it sits right
under the daily chart. What you open stays open until the page is reloaded. While the history is shorter than the period chosen, the charts
start at the first recorded day and the headings say how many days there are
("12 days so far") rather than leaving the earlier part empty. **Click a day** in the daily chart (or focus it and press Enter) to
open it underneath: its 24 hours, and the programs and hosts that made it,
each as a lane of those 24 hours under the hours chart. Point at an hour to
mark it through them and read that hour's figures.
Click it again, or **Close**, to shut it. Each row in **By program** and **By
host** is a lane of its traffic per day, drawn under the daily chart on the
same day columns: sent above, received below. A program used a little every
day is a low, even row; one big download is a single tall day, directly under
the tall bar it caused. Point at a day, in the chart or in any lane, and it is
marked through all of them while each row shows that day's figures. The lanes
share one log scale, so a bar twice as tall is not twice the bytes: read
amounts from the figures, and days from the lanes. Anything less than a
ten-thousandth of the busiest day is drawn at the smallest height. **More**, folded at the bottom, holds how
many alerts were logged (the alerts themselves are on the Alerts tab),
**Not recorded**, **Storage** and **Start with Windows**. Each row gives its total and its received/sent
split as text; a day's figures are on its column (hover it, or focus it with
the keyboard), and a row's packet count, and a host's first sighting, are on
the tooltip of its name. While it's showing it refreshes itself every 10
seconds, holding off while you have text in it selected.

**History started over in 1.40.** Usage recorded before it had no record of
which adapters were being captured, so a day spent watching one adapter looked
like a quiet day, and the two can't be told apart afterwards. On the first
run of 1.40 the database is copied to `history.db.before-1.40`, then its usage,
per-host breakdown and sessions are erased. Known programs and hosts, check-ins,
the alert log, DHCP leases and saved program paths are kept, so nothing counts
as new again.

**Why a program or host has that many bytes.** Click a row under **By program**
or **By host** (or focus it and press Enter) to open it. A program shows the
hosts it talked to, each as a lane of its own on the same days, its last 72 hours as one more
lane (point at an hour for its time and amount), and its five busiest
hours with the host that moved most in each. A host shows the programs that
contacted it, as lanes in the same way. Any traffic with no host detail is listed as **not broken
down** and the parts always add up to the program's total. This comes from a
`usage_pairs` table, one row per hour, program and host, kept for the same
retention as the rest of the usage. It is recorded from 1.32.0 on: traffic
from before the upgrade has no host detail, only its hours. A scan that
contacts more than 20,000 distinct hosts in a single flush is folded into one
`(other)` row, and the program's total stays exact. Open details stay open
across the tab's refreshes.

Writes never touch the capture path: packets accumulate in memory and a writer
thread flushes to disk every ten seconds. If the database can't be opened,
NetScope says so at startup and keeps capturing without it.

**Keeping something out of history.** The **Not recorded** section of the
History tab, under **More**, lists programs and hosts that history leaves out.
You can add them there, or from a packet's right-click menu. The count shows on
More's own line even while it is folded, so you can't forget an entry is
there. Capture, the live tabs and alerts
still see the traffic. Only what is written to disk changes:

- **An excluded program** keeps only its name and when it was first and last
  seen. Its usage and the hosts it talked to (including its per-host
  breakdown) are not written. The name stays
  because the "new program on the network" alert checks history to decide
  whether a program is new. Without it, the program would count as new in
  every session.
- **An excluded host** is not written at all, since the name itself is what
  you are keeping private. It also never raises a "first contact" warning,
  because you named it yourself. A plain name covers its subdomains:
  `example.com` also covers `www.example.com`. `*` matches anything, for
  example `chrome*` or `10.0.0.*`.
- **Alerts:** note-level alerts about an excluded program or host (the "first
  time this session" kind, which only fire with history off) are not logged. Warnings
  and higher are always logged, whoever they are about. They are the security
  record.

Excluding something stops future recording. Afterwards NetScope asks, as a
separate step, whether to erase what is already recorded. For a program that
erases its usage and its per-host breakdown, so its traffic leaves **By host**
too. The hosts it contacted stay known (so they don't count as new), with
whatever other programs sent them. Removing an entry resumes recording from then on. The list is
kept in `settings.json` beside the database, and **Erase all history** keeps
it.

Two limits. Program names can be spoofed: excluding `chrome.exe` excludes
anything with that name. And a host pattern only matches traffic that has a
name, so connections to an IP nothing has named yet are recorded under the IP
until a name turns up.

Old data is pruned hourly — 90 days of usage and 30 days of alerts by default,
adjustable with `--retain-days`. **Erase all history** in the History tab wipes
the database outright.

A note on the chart colours: the History charts use blue for received and orange
for sent, rather than the green and orange used for direction everywhere else in
the app. Green against orange fails deuteranope separation on the dark surface
(ΔE 5.7, under the floor) while blue against orange clears it comfortably in
both themes (ΔE 26.8 dark, 24.7 light). The ▼ and ▲ glyphs appear in the legend,
tooltip and table, so direction never depends on colour alone.

**First seen now means first seen ever.** With history recording, the
"new program on the network" and "first contact with a host" alerts check the
database rather than just this session — so they fire when something genuinely
new turns up, and are promoted from a note to a warning when it does.

### Alerts

The Alerts tab is both the log and the control panel. Each rule has a switch:

- **New program on the network** — with history on, a program that has never
  used the network on this machine before just did; programs the history
  already knows stay silent. A never-seen program is judged by its file:
  unsigned and in a folder a user can write to, or wearing a Windows
  component's name from the wrong place, puts it in Needs you; otherwise it
  is recorded. Without history, the first time this session, as a note.
  A process whose name could not be read (shown as `pid 1234`) is skipped
  until its name can be. Suppressed for the first few seconds, otherwise
  every program on the machine would fire at once.
- **First contact with a host** — off by default; on a busy machine it is very
  chatty.
- **Bandwidth threshold** — a program moves more than N MB within an hour.
  Default 500. It can fire again once the program has dropped back under it
  (a repeat adds to the same alert's count). Until 1.37 it was N MB per
  session, which from the logon task meant each program fired once, ever.
  A VPN client is not credited with the encrypted copy of what it tunnels;
  that traffic counts against the programs inside the tunnel.
- **Credentials in the clear** — HTTP Basic auth, a password field posted over
  plain HTTP, FTP `USER`/`PASS`, IMAP `LOGIN`, POP3 and SMTP auth.
- **Unencrypted protocols** — FTP, Telnet, POP3, IMAP, TFTP, the r-commands.
- **Certificate problems** — expired, expiring within two weeks, self-signed, or
  signed with MD5/SHA-1. Only visible on TLS 1.2 and below: TLS 1.3 encrypts the
  Certificate message, so on a modern connection there is nothing to inspect.
- **Unexpected DNS resolver** — queries going somewhere other than the resolver
  the rest of the machine uses.
- **Port scan** — a remote host trying to connect to many distinct local ports
  in a short burst, or a local program opening connections to many distinct
  hosts/ports at once. Only connection attempts count — a TCP SYN, or UDP that
  isn't a reply to something this machine sent — and web ports (80/443) are
  left out of the outbound count, since one page load reaches dozens of hosts.
  Fires once per burst, high severity.
- **Scheduled check-in** — a program starts contacting a host on a fixed
  schedule: short bursts at a steady interval, at least five times in the last
  hour. It's the same test as the Timeline's **every ~Ns** box, run on each
  program-and-host pair every 15 seconds. Updaters, sync clients and telemetry
  do this, and so does malware calling home, so each pair is reported once and
  then remembered in the history database. For the first day it only learns
  what already checks in, without reporting anything. After that, a new pair
  is a note, or a warning (with a desktop notification) when the program
  itself first used the network in the last week. Traffic with no program
  behind it, like `(broadcast)` or `(no socket)`, is never reported, and
  neither is multicast or broadcast. Only seconds in which data moved count,
  so a TCP keepalive (Chrome-based apps send one every 45 s on an idle
  connection) is not a check-in. Muting
  one mutes that host. Because it needs five check-ins inside the hour it
  sees, it catches schedules of up to about 15 minutes. Without history it
  can't remember anything, so each pair is a note once per session.

The tab sorts everything into two piles (since 1.53):

- **Needs you** — full cards, kept until you act on them, and the only thing
  that raises a Windows toast. Two things get here:
  - **A program you probably didn't install.** When the new-program rule fires
    on a name never seen before, NetScope looks at the program's file, locally
    (Authenticode, no lookups). It needs you if the file is **unsigned and in a
    folder a user can write to**, if it **has a Windows component's name
    (`svchost.exe`, `lsass.exe`...) outside System32, SysWOW64, WinSxS or
    directly in the Windows folder** (explorer.exe lives there), or if its
    **file can't be found or read** (names ending in `.exe` only). A signed
    program is recorded wherever it runs, and so is an unsigned one in an
    admin-only folder (`Program Files`, `Windows`, `WindowsApps`). A card shows
    the name, full path, signature, parent process, when it was first seen,
    and the hosts it talked to (connections and bytes each way, saved with the
    card, leaving out hosts excluded from History). Buttons: **Block** (a
    firewall rule on the file at the card's path, refused if that file has
    changed since; a Windows component's name is only protected in Windows'
    own folders, so a misplaced `svchost.exe` can be blocked), **It's mine**
    (records that file, by path and SHA-256, as yours), **Show packets** and
    **Dismiss**. A program is only judged the first time its name is seen,
    so later updates or replacements of a known program are not re-checked,
    trusted or not.
  - **ARP impersonation.** A different MAC claiming a known address on an
    adapter is held for 60 seconds. If the address changes hands at least
    three times within that minute (old, new, old, new; any devices), that is
    a poisoning tool fighting the real device, and it becomes a card. A single
    claim back by the old device, during the hold or within an hour of a
    replacement, is only recorded as "Two devices claimed" with both MACs: a
    Bonjour sleep proxy, a MAC-translating range extender, a proxy-ARP hotspot
    or an overlapping router swap all do that once. A third device during the
    hold counts as one more change of hands, not as impersonation by itself.
    If the new device simply holds the address, it is recorded as "a
    different device now" (a swapped router), with an **It's my new router**
    button. ARP cards appear on the 15-second beat. Records from an imported
    .pcap never reach this check.
- **Recorded** — everything else, one line per kind, never a toast: check-ins,
  bandwidth, DNS resolvers, port scans, DHCP servers, certificate and cleartext
  findings, block notes, and the new programs that were signed or in an
  admin-only folder. Click a line to open its entries.

Cards in Needs you are kept in the history database (`needs_you`), so they
survive **Clear alerts**, a restart and wiping History; only acting on one
removes it. Purging a program from History leaves its card. A card you have
acted on is history: **Erase all history** removes it, and it is kept only as
long as the alert log (`alert_retain_days`).

A program the history already knows is never judged again: the rule fires
only on a name never seen before, so an update doesn't raise a card. With
history off nothing is judged, and the new-program rule works as before
(a note, once per session).

The tab, top to bottom: **Needs you**, **Recorded**, **Earlier days** (the alert
log by day, today included, newest first, Needs-you entries marked "needed
you"), **Muted**, **Trusted programs**, and **Rules and settings**. Repeat
alerts fold into a count. **Windows desktop notifications** are on by default
and toast Needs you cards only (Windows only, rate-limited to one every few
seconds); the dashboard toggle turns them off. Upgrading to 1.53 turns them
on once, even if they were off before, because Needs you is what they are now
for; untick **Windows desktop notifications** under Rules and settings to turn
them off again, and that choice is kept. `--toasts` is still accepted but has
no effect. Demo mode never toasts.

---

**Muting.** Any alert can be silenced for its own subject — the host, program or
resolver it is about — either indefinitely or for an hour, using the buttons on
the alert. The rule stays on and keeps watching everything else, which is the
distinction that matters: a rule is usually right to look and wrong about one
subject. Muted subjects are listed on the tab with an Unmute button so
a mute is always visible and always reversible, they persist across restarts, and
they survive **Clear alerts**. Each alert also carries a **Why did this fire?**
disclosure stating what its rule compares, and **Dismiss** drops a single alert
without touching the rest. **Don't record / Block…** offers what the packet
row's right-click menu does: keep the program or host out of History, or
block the host or program with a firewall rule. Packet rows scroll away in
seconds, and an alert is often where you first notice something. A program
is blocked by its file, found on the server: a process ID kept in an alert
is only used while it still belongs to the program the alert names.
Blocking leaves a "Blocked …" note in the list with its own **Unblock**
button; every block is also listed under Connections › Blocked.

**Earlier days.** The alert log in the history database keeps every alert for
30 days (see History), whatever you cleared, and Earlier days shows it by day.
You can mute from it. There's no Dismiss there, since the log is the record of
what happened. Alerts logged before 1.25.1 don't store what they were about,
so they can't be muted. It appears only when history is on. The old
"This session / Past 30 days" switch is gone: today's alerts are under Today.
Old rows keep the severity they were logged with.

Rule switches, the bandwidth threshold and the notification toggle are remembered
between runs, which matters most when NetScope starts from a logon task and
nobody is watching it be reconfigured.


## Can it see filenames, images, documents?

Short version: **filenames often, whole files sometimes, and nothing at all
over HTTPS.** In detail:

**Plain HTTP** — yes to both. The path is in the request line, so
`GET /reports/q3-invoice.pdf` shows up in the packet list as it happens, and
the file itself is reconstructed into the Files tab where you can save it.
Uploads too: a `multipart/form-data` POST gives up the original filename and
the bytes.

**Windows file shares (SMB)** — filenames yes, contents no. Windows *signs*
SMB by default but does not *encrypt* it, so filenames travel in the clear.
NetScope decodes SMB2, so copying something off a NAS shows as
`CREATE \\NAS\Media\vacation-2026.mp4 [read]` followed by the READ operations
and their sizes. What it does not do is reassemble the file content out of
those READs — that would mean tracking SMB file handles across the whole
transfer, which is a bigger job than the HTTP path. If the share negotiated
SMB3 encryption, even the names are gone, and NetScope says so rather than
showing you noise.

**Plain FTP** — filenames yes, and **downloads are reconstructed into the
Files tab** the same as HTTP. NetScope reads the control channel (the
`PASV`/`EPSV` reply or `PORT`/`EPRT` command that says which port the file is
about to arrive on, then the `RETR` that names it) so it knows the file's name
before the data-only connection carries any of it. Uploads (`STOR`) are not
reconstructed yet — only tracked far enough to make sure they're never
mistaken for a download.

**TFTP, NFS, IPP print jobs, plain IMAP/POP3/SMTP** — filenames and commands
are readable in the conversation viewer. They aren't specially decoded, so
you'll be reading them as text rather than as tidy fields.

**QUIC / HTTP-3** — hostnames yes, contents no. A browser's ClientHello is too
big for one Initial packet (post-quantum key shares push it to two or three
kilobytes), so it arrives split across several. NetScope buffers the CRYPTO
fragments per connection ID and reports the hostname on the packet that
completes the message, the way Wireshark attributes a reassembled message to
its last fragment. Earlier Initials in the same handshake are marked
"ClientHello continues…". A large share of current traffic
is QUIC over UDP/443: Chrome, YouTube, most Google properties, anything behind
Cloudflare. QUIC's Initial packet is protected with keys derived from a
*published* salt and the client's own connection ID, so anyone on the wire can
decrypt it — the protection exists to stop middleboxes ossifying the handshake,
not to keep it private. NetScope derives those keys, decrypts the Initial,
reassembles the CRYPTO frames and reads the ClientHello, which gives you the
hostname and the ALPN. Everything after the handshake uses keys that were never
sent, and stays opaque.

**Anything over TLS** — no. HTTPS downloads, Google Drive, Dropbox, OneDrive,
Slack, email over TLS: you get the hostname from SNI, the byte counts, and the
timing. You can tell that 40 MB went to Dropbox at 2:15pm. You cannot tell what
it was, and no packet sniffer can — that is what TLS is for. Reading the bodies
of HTTPS requests needs an intercepting proxy like mitmproxy or Fiddler, which
installs its own root certificate and terminates TLS itself. Worth remembering
that such a certificate is a real security surface — install it for a debugging
session, remove it afterwards.

### How file reconstruction works, and where it stops

A background scanner re-parses each connection every few seconds, walks the
HTTP in it, and emits a file once its body has fully arrived — so a download
still in flight is simply picked up on the next pass rather than saved
half-finished. `Content-Length` and chunked encoding are both handled, and
gzip/deflate bodies are decompressed. Names come from
`Content-Disposition` when the server sends one, otherwise from the request
path, with an extension inferred from the content type as a last resort.

**FTP downloads work differently, because the protocol does.** The file's
name and the fact that a download is coming are learned from the *control*
connection (the `PASV`/`PORT` exchange naming a port, then `RETR`); the actual
bytes arrive on a second, separate connection that carries nothing but the
file — no headers, no length. That connection is only reconstructed once it
closes, since closing is the only signal FTP gives that the transfer is
done.

Limits, all deliberate so a big transfer can't eat the machine: 8 MB kept per
direction per connection, 400 connections, 300 extracted files, 96 MB of file
data total, 32 MB per single file. Oldest entries are dropped first. Nothing is
written to disk unless you click Save. `--no-extract` turns the whole thing off.

If packets were missed — capture started mid-connection, or the driver dropped
some under load — the reconstruction has holes. The conversation viewer counts
those gaps and says so at the top rather than pretending the result is
complete.

**Process attribution is best-effort.** NetScope polls the Windows socket table
once a second and remembers what it saw for two minutes, so long-lived
connections (browser tabs, a database client, anything streaming) are named
reliably. A connection that opens and closes between two polls — a one-shot DNS
lookup from a short-lived process, say — can show up as `-`. Getting this
perfect requires ETW kernel tracing, which is a much heavier lift than this app
takes on.

---

## Tests

```
python tests/run_tests.py            everything available
python tests/run_tests.py --unit     no browser needed
python tests/run_tests.py -k conn    only matching filenames
```

`tests/unit/` imports the modules directly and needs only Python. `tests/ui/`
drives the real dashboard in a real browser through Playwright, against a demo
server the runner starts and stops — the tests are Node scripts, so run
`npm install --no-save playwright && npx playwright install chromium` in the
project root, and it is skipped with a message if absent. Three unit tests
open a live capture socket and need Linux and root, and skip elsewhere.

Almost every bug this project has had was a layout or timing fault only a
browser could see: a column that truncated, a view that drifted as rows were
trimmed, a save that gave no feedback, a socket closed out from under a reading
thread. Prefer adding to `tests/ui/` over reasoning about the DOM.

---

## Notes on safety and privacy

The dashboard binds to `127.0.0.1` only and requires a random token that's
generated fresh at startup and printed in the console — so another program on
your machine can't quietly read your traffic through it, and nothing is exposed
to your network. Nothing is written to disk and nothing leaves your machine;
the packet buffer lives in memory (the last 20,000 frames, with the first 2 KB
of each retained for the hex view) and vanishes when you close the app.

**One deliberate exception: reverse DNS, and it's off by default.** Every
other naming source (DNS, DHCP, mDNS/LLMNR/NBNS, TLS/QUIC SNI) is passive —
NetScope only labels an IP once something already announced a name for it on
the wire. The "Reverse DNS for unlabeled IPs" checkbox on the Alerts tab is
the one feature that sends anything out: a background lookup for an IP
nothing has named yet, using your machine's normal DNS resolver. Leave it
off and NetScope never originates a single packet of its own, apart from the
one lookup below.

**The other exception is blocking, also off by default.** Blocking a host or a
program writes Windows Firewall rules (see Connections above). NetScope never
does it on its own: only a click on Block, after you have switched it on.
Blocking a host *name* looks the name up once through your resolver, and a
name block then updates its rule as DNS answers for that name are captured.

This is a diagnostic tool for a machine you own. Capturing traffic on networks
or devices that aren't yours is a different matter entirely, and generally not
a legal one.

---

## Files

```
netscope.py         capture engine, decoders, HTTP API
netscope_smb.py     SMB2 decoding — share paths, filenames, read/write sizes
netscope_streams.py TCP reassembly and HTTP file extraction
netscope_quic.py    QUIC decoding, Initial-packet key derivation, SNI recovery
netscope_alerts.py  alert rules, muting, Windows toasts, the two piles
netscope_trust.py   signature check, program classifier, "It's mine" trust list
netscope_needs.py   Needs you cards, kept in the history database
netscope_arpwatch.py ARP binding hold and the alternation test
netscope_block.py   blocking a host or program through Windows Firewall rules
netscope_conn.py    connection table — flow accounting joined to the socket table
netscope_timeline.py per-second totals for the Timeline view
netscope_latency.py  an hour of handshake times for the Latency view
netscope_lookups.py  DNS queries paired with their answers, for the Lookups view
netscope_pcap.py    .pcap writing and reading
netscope_history.py SQLite history — rollups, first-seen records, alert log
netscope_tray.py    tray icon, console hiding, start-on-login
netscope_ui.py      the dashboard page (HTML/CSS/JS, no external assets)
requirements.txt    scapy, psutil, cryptography, pystray, pillow
build.bat           one-shot PyInstaller build
```

Two dependencies are optional at runtime. `cryptography` is needed for QUIC
hostname recovery and certificate checks; `pystray`/`pillow` for tray mode.
Without either, everything else still works and NetScope says so at startup
rather than silently dropping the feature.

Both Python files are plain and readable — worth a skim before you run
something with administrator rights and a packet driver behind it.

---

## Troubleshooting

**"Scapy could not load" / no interfaces listed** — Npcap isn't installed, or
it's installed without the WinPcap compatibility layer. Reinstall from
npcap.com with the default options.

**Capture starts but no packets arrive** — if NetScope was started with
`--iface`, it may be the wrong interface. Run `NetScope.exe --list` to see
what's available with IPs attached, then start without `--iface` to capture
them all. Check too that the adapter dropdown in the header is on **All
adapters**.

**Every process shows as `-`** — the app isn't elevated. Right-click →
Run as administrator.

**The browser shows 403** — you opened `http://127.0.0.1:8477/` without the
`?t=...` token. Copy the whole URL from the console window.

**Port 8477 is in use** — `NetScope.exe --port 9000`.

**The Files tab stays empty** — almost certainly because everything you're
doing is over HTTPS, which is normal and expected. Try `--demo` to confirm the
feature works, then test against a plain-HTTP resource.

**SMB traffic shows as plain TCP** — the share negotiated SMB3 encryption, or
the SMB message was split across TCP segments (NetScope decodes SMB per packet,
which covers the small control messages where filenames live but not every
case). The conversation viewer in Strings mode will usually still show the
names.

---

## Version history

**1.55.0** — **Start with Windows is in the tray menu,** as it is in
WinScope's: ticked while the logon task is registered, and one click adds or
removes it. The menu now matches WinScope's item for item (Pause capture /
Resume capture named for what it will do), and a copy running without
administrator rights, which only happens from source, offers **Restart as
administrator** as WinScope does. Both apps follow one rule: ask for
administrator rights only for what needs them. NetScope's .exe still asks at
launch, because capture can't work without them; WinScope's doesn't, because
most of it can. Changing Start with Windows from a copy that isn't elevated
asks for that one change (a UAC prompt) instead of restarting the app.

**1.54.2** — **The dashboard's tab has an icon:** the tray icon's waveform on
its dark tile, so a NetScope tab is easy to find among others. The Flows
button's tooltip now describes the 1.54 view (a string for each pair that
talked) instead of the old bands.

**1.54.1** — **History's 7d/30d/90d switch is quick again.** By host, the
range's host count and New hosts went through every hourly host record
NetScope had kept, even for 7 days, so on a month of history a switch took
10-15 seconds. They now read an index that holds what they need: under half
a second. The first start after upgrading builds it (a second or two), and
the history file grows by about a sixth.

**1.54.0** — **Flows shows who talks to whom.** A band used to be as thick as
its bytes, so the browser filled most of the view and only a dozen hosts fit
before the rest became "N other hosts". Each pair is now a thin string, 1 to
5 px by the square root of its bytes, and every host has a row of its own
(the view scrolls; past 150 the rest are folded). Hosts are grouped under the
program that sends them most, with each program level with its hosts, so the
strings fan out instead of crossing. Sent and received are on the hover, no
longer drawn as two colours.

**1.53.0** — **The Alerts tab sorts into two piles.** A real month-long log
was almost all routine alerts (updaters and telemetry checking in, installs,
Windows discovery, a VPN's DNS), which buried the few that mattered. The tab
now has **Needs you** (cards, and the only alerts that toast) and **Recorded**
(one line per kind). A new program needs you only when it is unsigned in a
folder you can write to, wears a Windows component's name from the wrong
place, or its file can't be found; an ARP change needs you only when the
address changes hands three times within a minute (one claim back is only
recorded). A card says where the
program lives, who signed it, what started it and what it talked to, with
**Block** (that file, by its path), **It's mine** (records that file by path
and hash), **Show packets** and **Dismiss**. Open cards persist across Clear
alerts, restarts and History wipes. **Earlier days** replaces the This session
/ Past 30 days switch; Muted and Trusted programs are listed on the tab.
Toasts are on by default and carry Needs you only. **Upgrading turns desktop
notifications on once, even if they were off**; untick Windows desktop
notifications under Rules and settings to turn them off again, and that sticks.
`--toasts` is kept for compatibility. A program is only judged the first time
its name is seen, so later updates or replacements of a known program are not
re-checked, and with history off nothing is judged. `scripts/dryrun_needs.py` replays your own alert log against the
classifier, read-only.

**1.52.0** — History's **By program** and **By host** start folded. With both
open the tab was a long run of lanes, and By host sat well below the daily
chart its days line up with. Each is now one line naming its busiest three;
click it to open. What you open stays open across refreshes and a change of
period or adapter, until the page is reloaded.

**1.51.2** — History, tidied after the lanes. The **Table view** links under
the daily chart, By program and By host are gone: the rows and the chart's
tooltip already give those figures, and the two things only the tables had, a
row's packet count and a host's first sighting, are now on the tooltip of its
name. An opened day's **Programs** and **Hosts** are lanes of its 24 hours
under the hours chart, and an opened program's **Last 72 hours** is a lane
too, so the plain bars (with the cut for an outlier) and the strip of hourly
cells no longer appear anywhere. Pointing at an hour of an opened day marks it
through its lanes. The bars of the daily and hourly charts are square, with
one pixel between sent and received; their tops used to be rounded, with a
wider gap that looked like a border.

**1.51.1** — A history shorter than the chosen period fills the charts. A
week after installing, the 30- and 90-day views drew seven bars pushed to the
right of 23 or 83 empty columns. The daily chart and the lanes now start at
the first recorded day, so what there is spreads across the width, and the
headings say **7 days so far** until the period is full. Days with nothing
recorded after the first are still shown as gaps. Also: the four cards at the
top of History (Total, Received, Sent, Programs) are four across or two by
two at every width; they used to sit three and one in the side panel.

**1.51.0** — History's **By program** and **By host** are now lanes. Each row
shows its traffic per day under the daily chart, on the same day columns, sent
above and received below, so you can see which program a tall day was without
opening it. Pointing at a day marks it through the chart and every lane, and
each row shows that day's figures. This replaces the bar and the small trend
line beside each name. The lists inside an opened program or host (**Talked
to**, **Contacted by**) are lanes too; an opened day keeps its plain bars.

**1.50.0** — New: **Lookups**, a seventh view. Name lookups (DNS) across the
last minute to hour as bars, answered with failed stacked on top, and under
them the names that failed, with how often, why (doesn't exist, server error,
no answer) and who asked. Click a name for its packets. DNS responses are now
decoded for their result code, and a refused lookup's Info says **no such
name** instead of "no answer". Demo mode's DNS is now real question-and-answer
pairs. See *Lookups* under *Using the dashboard*.

**1.49.0** — New: **Latency**, a sixth view. How long each host takes to
answer a new connection (the TCP handshake), one dot per connection across
the last minute to hour, one row per host under an **All hosts** row, with
the usual and worst time for each. A connection far slower than its host's
usual is marked. Tells one slow site from a slow network. See *Latency* under
*Using the dashboard*.

**1.48.0** — New: **Kinds**, a fifth view. One row per kind of traffic (TLS,
QUIC, DNS, SMB2..., or a port for what isn't decoded), with a bar of its
bytes and a line of its shape over the last minute to hour. A connection's
undecoded packets are counted with its protocol, not in one large TCP row.
Hover for the programs behind a kind, click to filter to it, right-click to
hide it. See *Kinds* under *Using the dashboard*.

**1.47.0** — New: **Balance**, a fourth view beside Table, Timeline and
Flows. One row per program or host, bytes sent to the left of a centre line
and received to the right, the biggest sender first, with a note on rows that
send more than they receive (**sends 12×**). Hover for the numbers and the
hosts behind them, click a row to filter to it. See *Balance* under *Using
the dashboard*.

**1.46.0** — New: **Flows**, a third view beside Table and Timeline. Programs
on the left, hosts on the right, joined by bands as thick as the bytes
between them over the last minute to hour, sent above received. Hover for
the numbers, click a name or a band to filter to it. The VPN's encrypted
copy and multicast are left out, as from every total. See *Flows* under
*Using the dashboard*.

**1.45.0** — **An easier Timeline to read.** Each lane used to have a line
through its middle (sent above, received below) in the same grey as the line
between lanes, so every lane looked like two rows. Both lines are gone:
every other lane is shaded instead, its name included, and the time lines
are fainter than the lanes.

**1.44.1** — History's charts are drawn at the width of the pane instead of
stretched to it. In a window under 1100px wide, where the side panel moves
under the packet table and goes full width, every label and bar came out
nearly twice the size and the axis labels ran off the left edge; beside the
table, the labels were shrunk to 8px. They are 10px everywhere now, and are
redrawn when the window changes size.

**1.44.0** — **History's More is shorter.** The **Busy hours** heatmap and
**Recent sessions** are gone; neither told you anything worth acting on. More
now holds the alert count, Not recorded, Storage and Start with Windows.
NetScope still notes when it starts and stops in its database; the
tab just doesn't list them. Also: on a clicked day's hour chart,
the busiest hour's figure no longer runs into the axis labels when that hour
is the first or last of the day.

**1.43.0** — **More ways to see the data.**
- **History: a trend beside every program and host.** Each bar in By program
  and By host has a small line of its traffic per day over the chosen period,
  so steady use and a one-off download no longer look the same.
- **History: click a day to open it.** The daily chart's columns open into
  that day's 24 hours, with the programs and hosts behind it, for the adapter
  chosen.
- **Talkers: throughput per adapter.** The last five minutes on each adapter,
  received and sent, with the current rate, the peak, and how much of it was
  a VPN's encrypted copy.

**1.42.3** — **A shorter History tab.** Not recorded, Storage and Start with
Windows are folded under **More** with the busy hours, alerts and sessions.
The count of what isn't recorded moved from beside the 7d/30d/90d buttons to
More's own line, which shows even while it is folded. The line under a chart
with a cut bar is gone: the cut itself, and its tooltip, say the bar is not to
scale.

**1.42.2** — **Starts at logon without waiting.** The logon task used to wait
20 seconds before starting NetScope, for the network and Npcap to come up.
Adapters that appear later are picked up anyway, so the wait only lost the
first seconds of traffic. Run `--install-task` again (as administrator) to
update a task installed before.

**1.42.1** — **Fixes from a review of 1.39–1.42.**
- With a VPN up, traffic to your router could vanish from History for an
  hour. 1.41.2 remembered every address the VPN client talked to as a VPN
  server, so one DNS query from the client to the router hid everything
  else's traffic to it on Wi-Fi. Servers are now learnt only from what looks
  like the tunnel itself: a VPN port, or the client's UDP to a public address
  on a port that isn't DNS, time or web.
- Picking an adapter in the header dropdown outlines it at once, not only after
  you click elsewhere.
- An open program or host on the History tab no longer shows another
  adapter's or period's figures right after you switch.
- Upgrading a pre-1.41 history database is one transaction: if it fails part
  way, nothing is lost and the next start tries again.

**1.42.0** — **History no longer tracks how long NetScope ran.**
- The **Captured** figure, the strip under each day of the chart, and the
  "captured" line in the day's tooltip are gone. On a computer that is shut
  down often, or with NetScope turned off now and then, it could never read
  100% and told you nothing you didn't know.
- The record behind it is removed from the history database on first start.
  Usage is untouched.

**1.41.2** — **VPN copies caught more reliably; no more "missed" adapters.**
- A VPN's encrypted copy of traffic was only recognised by a few VPN ports or
  by the VPN client owning it. A copy sent by the kernel (WireGuard shows as
  System) or on another port was counted twice. Once a copy has been
  recognised, NetScope remembers the VPN server's address, and anything else
  between the physical adapter and that server counts as a copy too.
  Private Internet Access's ports (1197, 1198, 1337) are recognised as well.
- History no longer marks adapters as missed. Since every adapter is always
  captured, it only caught a VPN adapter in the seconds before capture
  attached to it, which hatched that day for nothing. The strip under each day
  now just shows how long NetScope was running.

**1.41.1** — Durations on the History tab read "1h 7m", not "1 h 7 m", which
looked letter-spaced in the chart's tooltip.

**1.41.0** — **Every adapter, always; filter what you look at.**
- **The header dropdown filters the view; it no longer chooses what is
  captured.** NetScope captures and records every adapter all the time. Pick
  one to see only its packets in the table, the Timeline, Search buffer and
  Export. The dropdown is outlined while it narrows. The adapter tabs beside
  the filter box are gone, since the dropdown does the same job.
- **History by adapter.** Usage is recorded per adapter, and a dropdown on the
  History tab shows one adapter's history, or all of them by default.
- **Ignore adapters… is removed.** It stopped an adapter being captured at
  all, which also lost its history.
- The adapter saved by the old dropdown is no longer read at startup. Only
  `--iface` narrows the capture.

**1.40.0** — **History, simplified, and honest about gaps.**
- **One period for the whole tab.** By host used to show all-time totals
  beside a 7-day chart. Every figure now follows the 7/30/90-day choice.
- **Coverage.** History records which adapters were captured each hour. The
  daily chart marks days NetScope was off for part of, or missed an adapter.
  The new **Captured** figure says how much of the period was watched.
- **History started over**, after copying the old file to
  `history.db.before-1.40`. Usage from before had no coverage record, so gaps
  looked like quiet days. Known programs and hosts, alerts and check-ins stay.
- **Busy hours, the alert count and sessions moved under More.** **Erase VPN
  overhead** is gone, since the reset leaves nothing from before 1.28.4 for it
  to clean up.
- Traffic with no program now counts toward its host in **By host**, as it
  always did in the all-time totals.

**1.39.0** — **Ignore an adapter.**
- **Ignore adapters…** in the adapter dropdown keeps chosen adapters out of
  **All active interfaces** for good, including each time they reconnect. Use it
  for an adapter whose traffic would otherwise swamp the capture and History,
  such as a VR headset's dedicated router. The status line shows how many are
  ignored, and a click there changes it. Demo mode has a second, silent adapter
  so there is something to ignore.

**1.38.0** — **Export, and clicks that show you something.**
- **Export ↓** next to Save: the filtered packets, connections, History totals
  or the alert log, as CSV or JSON.
- **Clicking a Timeline lane** shows its packets in the table, filtered to the
  lane, with the newest one open in the Packet tab. It used to filter the
  Timeline down to the lane you had just clicked.
- **Clicking a packet opens the Packet tab.** It used to leave you on whatever
  tab was showing (History, at first), which looked like nothing happened.
- **DHCP:** a client's DISCOVER or REQUEST showed 0.0.0.0 in the packet list
  instead of the address it asked for. Demo mode's DHCP exchange now comes from
  0.0.0.0 and leases the demo machine its own address and MAC.

**1.37.0** — **Alerts say more of what they mean.**
- **The bandwidth threshold is per hour.** It was per session, and a session
  started by the logon task lasts days, so each program crossed it once and
  never again. Now it counts the last hour; a program that drops back under
  can fire again (into the same alert's count). Same setting, same 500 MB
  default.
- **FTP or POP3.** A cleartext USER/PASS alert used to say "FTP/POP3"; it now
  names the one the port says.
- **Host names, not bare addresses.** Cleartext, certificate, new-program and
  port-scan alerts name the host when NetScope knows it, with the address in
  brackets: `legacy-ftp.example.com (203.0.113.77)`.

**1.36.0** — **End a connection without blocking it.** An open IPv4 TCP
connection's Block menu now starts with *End this connection*, which has
Windows end that one connection and blocks nothing, so the program can connect
again. It needs blocking switched on, is recorded in the alert log, and only
ends a connection that is in the socket table at that moment. IPv6
connections can't be ended this way (Windows has no way to do it from outside
the program); their menu says so.
- **Names no longer cut short.** Open connections' activity mark and Block
  button moved to the second line, which leaves the first line for the
  program and host (a 12-character program and a 21-character host:port didn't
  fit beside them). Timeline lane names use all the room beside the total
  instead of stopping at 60% of the column; a check-in box still gives way
  first.

**1.35.0** — **Narrower and wider blocks, and blocks that take effect at
once.**
- **Open connections are ended.** A firewall rule only stops new connections,
  so a block now also ends the open IPv4 TCP connections it covers, and its
  note on the Alerts tab says how many.
- **Block by name.** A host name (from a connection, a packet, a Timeline lane
  or an alert) can be blocked. The rule holds the name's known addresses and
  gains each new one a captured DNS answer gives it, following CNAMEs, up to
  256.
- **Inbound only, and one local port.** Hosts and programs can be blocked
  inbound only. A connection made to this machine, and a program in the
  Listening view (which now has a Block button), can be blocked on just that
  local port. The Blocked view says which direction each block covers.
- **Program files are remembered across restarts** in the history database
  (when History is on), so Block program from an alert still finds the file
  after NetScope restarts and the program has exited. Erasing history erases
  them; they age out with the rest of history.

**1.34.2** — **Undo a block from its note on the Alerts tab.** Blocking
something adds a "Blocked host …" or "Blocked program …" note to the alert
list, which now has an **Unblock** button while the block stands, and says
"no longer blocked" once it has been removed (from there or from
Connections › Blocked). The *Don't record / Block…* menu's hint now says
where blocks are listed: Connections › Blocked.

**1.34.1** — **Block from an alert after the program has exited.** An
alert's *Block program* finds the program's file by name, and looked only
among processes running right now. The program behind an alert has often
exited by then (and a check-in alert never had a process ID), so it was
refused with "Can't tell which ... you mean". NetScope now remembers where
each program was seen running from this session and uses that when nothing
by that name is running. It still refuses when two different files have
shared the name, rather than guess.

**1.34.0** — **Block or stop recording from an alert, and a clearer status
line.**
- **Alert cards have *Don't record / Block…*,** with the packet row menu's
  items: keep the program or host out of History, block the host, or block
  the program. Rows on the Past 30 days log have it too. A process ID kept in
  an alert is only used while it still belongs to the program the alert
  names; Windows reuses them, and an old one could otherwise block the wrong
  program.
- **The status line counts adapters instead of naming them.** "capturing on
  4 interfaces"; hover for the names, and the interface tabs beside the
  filter name each one.
- **"Dropping N%" says when and where.** It is the last minute's share while
  packets are being lost, and "dropped N% earlier" once they've stopped. The
  driver's counters run from the start, so a burst at startup used to read as
  loss for the whole run. Hover it for the breakdown by adapter.

**1.33.6** — **Erasing history starts a fresh baseline.** *Erase all history*
while NetScope was running left the new-program rule out of its learning
mode, so every program it hadn't yet seen that run then warned "New program
on the network". It now records quietly for the rest of the run, as on a
first start. The alert log's *Past 30 days* view also says how it is erased:
its *Erase all history* link opens the History tab at that button.

**1.33.5** — **Seven things the dashboard reported that weren't so.**
- **With a VPN up, the live totals were about double.** Every tunnelled byte
  crosses the wire twice, and the VPN's encrypted outer copy was counted in
  *in*, *out*, *rate* and the Programs and Hosts lists, where the VPN client
  came out as the top program. It is now left out of those, as it already was
  from History, and the footer shows how much as *VPN copy*. The packets stay
  in the table.
- **A port several programs share is no longer credited to one at random.**
  svchost, Chrome and Steam's web helper all bind UDP 5353 for mDNS, and
  NetScope kept whichever owner Windows listed last. Such packets are now
  labelled `(shared port)`.
- **Host names no longer carry a port.** A plain-HTTP `Host:` header
  (`10.0.0.70:7678`) named the host port and all, and a bare address was
  taken as a name. The port is dropped, an address is not a name, and a
  lowercase `host:` header is read too.
- **Multicast is not a host on a schedule.** The check-in rule and the
  Timeline's "every ~Ns" box counted mDNS, SSDP and the like (224.0.0.251,
  ff02::c, ...) as a program contacting a host.
- **A TCP keepalive is not a check-in.** Chrome-based apps (Chrome, Steam,
  Claude's desktop app) send a one-byte keepalive every 45 s on an idle
  connection, which made every site left open in a tab look like Chrome
  "checking in every ~45 s". Only seconds in which data moved now count.
- **Multicast no longer counts as traffic with a host.** A router's SSDP
  announcements put it near the top of the live and History host lists for
  doing nothing. The receiving program's usage still counts it.
- **Random traffic is less often called a schedule.** The regularity test
  let gaps differ by up to 2 s, which on a 5 s period is 40%: in simulation,
  traffic arriving at random every 4-6 s on average passed within the hour a
  fifth to a quarter of the time. It now allows 1 s (or 10%, whichever is
  more), which cuts that to a few percent and still catches real timers.

Hosts already recorded under a name with a port (`10.0.0.70:7678`) stay in
History until its retention period removes them.

**1.33.4** — **Fewer alerts that told you nothing.** Chrome's mDNS lookups
(to 224.0.0.251 and ff02::fb) raised "DNS to an unconfigured resolver" on
every adapter at once: scapy 2.7 decodes port 5353 as DNS itself, so mDNS was
labelled plain DNS and judged against your configured servers. mDNS and LLMNR
are now recognised by port first (and show as MDNS/LLMNR in the table again),
and the resolver rule ignores multicast addresses. Also: a process whose name
could not be read ("pid 3376") no longer raises "New program on the network"
or goes into the history as a program; the real name alerts once it can be
read. With history on, a program or host the history already knows no longer
adds a "first time this session" note after every restart; without history
that note still fires, since the session is all there is to go on. And a VPN
client (`pia-openvpn.exe` and the like) is no longer credited with the
encrypted copy of everything it tunnels, so it stops crossing the bandwidth
threshold just by being on.

**1.33.3** — **Hovered tab buttons keep their whole outline.** Buttons in a
segmented group (the interface tabs, Table/Timeline, and the Timeline's window
and lane switches) overlap by a pixel so their borders merge, and the next
button painted over the right edge of the one under the pointer, so its hover
outline looked a pixel short. The hovered (or keyboard-focused) button now
sits on top.

**1.33.2** — **The interface tabs moved into the filter row, and the filter
box shows when it is on.** The adapter tabs (All, Wi-Fi, Ethernet, ...) narrow
the table the same way the filter does, so they now sit beside it, right after
Table/Timeline, instead of on a strip of their own above the table. The filter
box stops growing at a readable width, and its clear button (✕) is inside the
box's right end instead of across the screen; Esc in the box clears it too.
While a filter is in force the box is outlined and tinted, so a narrowed table
is noticeable at a glance.

**1.33.1** — **The demo no longer writes into your real history.** `--demo`
recorded its invented traffic in the real history database, which inflated
the History totals and made the demo's programs and hosts (`chrome.exe`,
`Code.exe`, `github.com`, ...) look already known, so a real first sighting of
one of them never raised "New program on the network". Rule, mute and
exclusion changes made while trying the demo were saved to the real
`settings.json` too. The demo now keeps its history in memory and its
settings for the session only. If you ran `--demo` before this version with
history on, its rows are in your database; *Erase all history*, or erasing
the demo's programs from the History tab, removes them. Also fixed: the
demo's DNS lookups went to the site being looked up (`github.com:53`) rather
than to the router, which raised "DNS to an unconfigured resolver" alerts
listing this machine's real DNS servers.

**1.33.0** — **A tab per interface on the Table view, and Alerts that hold still.**
Once packets have been seen on a second adapter, a strip above the table lists
All plus each adapter; picking one narrows the table (and the Timeline) to it,
combined with whatever is in the filter box. It stays on screen so nothing is
hidden out of sight. Separately, the Alerts pane no longer redraws while the
pointer is over it: a new alert arriving used to slide the cards down just as
you clicked "Why did this fire?", landing the click on Mute. It catches up a
moment after the pointer leaves.

**1.32.1** — **Alerts rules no longer un-click themselves.** The Alerts tab redraws
every 2.5 s from the server's state, which reset any rule box, the threshold or
the notification boxes you had changed but not yet applied, so Apply had to be
clicked within seconds. Edits are now kept until Apply sends them, the button
reads "Apply changes" while some are waiting, and a field you are typing in
keeps its focus and caret across the redraw.

**1.32.0** — **Why a program or host has that many bytes.** Clicking a bar on the
History tab opens the hosts behind it, an hourly strip for the last 72 hours
and the busiest hours. Backed by a new per-hour `usage_pairs` table, recorded
from this version on. Erasing a program or host, excluding one, and erasing
VPN overhead now clear its per-host rows as well.

**1.31.0** — **Block from the right-click menu.** The packet table's menu and the
Timeline lanes' menu now offer Block host, Block port and Block program where
they know enough to. A program lane is resolved by name to a single file, or
refused if the name is ambiguous.

**1.30.0** — **Block a connection.** Open connections get a Block button: the
host, one port on it, or the program. Each block is a Windows Firewall rule
(`NetScope-block-*`), so Windows enforces it, and the new Blocked view under
Connections lists them, checks them against the firewall, and unblocks. Off until
switched on; needs administrator. Blocks and unblocks go in the alert log.

**1.29.0** — **Erase VPN overhead** on the History tab's Storage section. Before
1.28.4 the history counted a VPN's encrypted outer copy as well as the real
traffic, and that copy is recorded under the VPN client's name (openvpn.exe,
tailscaled.exe, ...). The button lists those programs and their totals, asks,
and then erases their usage; the real traffic stays under the programs that made
it, and the VPN program's name stays so it isn't reported as new. Outer traffic
that was attributed to System or to no program can't be told apart and stays,
so some doubling may remain in the machine total for days recorded before
1.28.4.

**1.28.4** — A VPN no longer doubles the history. With a VPN up every byte is on
the wire twice: the real conversation on the tunnel adapter, attributed to the
program that made it, and the same data encrypted on the physical adapter,
attributed to the VPN client or to nothing. The history counted both, roughly
doubling the machine total and adding a second heavy "program". The history now
leaves out the outer copy: a packet on a non-tunnel adapter, while a tunnel
adapter is carrying traffic, that is on a VPN port (OpenVPN, WireGuard, IPsec,
L2TP, PPTP) or belongs to a VPN client. Traffic that bypasses the VPN is still
counted. Tunnel adapters are recognised by name (WireGuard, Wintun, TAP, PIA,
Tailscale, and so on); add your own with `"tunnel_adapters": ["part of a name"]`
in `settings.json`, or turn the filtering off with `"history_tunnel_dedupe":
false`. The packet list, Timeline and Connections still show both sides, since
they are views of the wire. A VPN on port 443 that isn't run by a recognisable
client is not detected and is still counted twice.

**1.28.3** — Hardening for start-on-login. `--install-task` wrote the task
definition to your temp folder, where any program running as you could swap it
between NetScope writing it and the elevated `schtasks` reading it, and so get
its own task registered with administrator rights; it now goes in the Windows
temp folder, which takes administrator rights to change. The install also says
so, now, when the files the task will run sit somewhere a program running as
you could replace them: the task starts them elevated at every logon with no
UAC prompt, so a folder only an administrator can write (Program Files) is the
safe place. It is a caution, not a refusal. Also fixed: on a non-English
Windows the task's command was never found, because `schtasks` translates its
field names, which hid the console-build warning; it is now read from the
task's XML.

**1.28.2** — **Security:** the Files tab's Preview built an `<img>` from the
file's Content-Type without escaping it, so a web server that answered with a
type like `image/png"` followed by an `onerror` handler ran script in the
dashboard when you clicked Preview on that file. The page holds the API token,
so that script could read every captured packet. Only a plain image type is
now used (anything else is shown as bytes), and the dashboard is served with
a Content-Security-Policy that stops a page script reaching anywhere but
NetScope itself. A new test feeds hostile strings through every tab and
detail view. Also fixed: a short-lived outbound connection to a remote port
443 or 53 was attributed to whatever local service listens on that port; a
program's name was kept for the whole run, so a recycled process id inherited
the previous owner's name; and ordinary data segments that happened to begin
with TLS-looking bytes were labelled TLS (the record length and version are
now checked).

**1.28.1** — Parser fixes. A packet that made a decoder raise was dropped
outright, so a malformed FTP reply (or anything crafted to trip a parser)
meant the packet never appeared, was never counted and raised no alerts. It
is now kept, marked `[… decode error]` in Info, and counted. Also fixed: an
FTP `227` reply with the wrong number of fields raised; a server behind NAT
that announces a private address in its PASV reply was never matched to the
download, so the file wasn't extracted (the address the client actually
connected to is used instead); Spanning Tree packets read the BPDU type from
the flags byte and the root bridge one byte late, so a BPDU with the
topology-change flag set was labelled with a bogus type and the root bridge
was shown wrongly (it now reads `priority/MAC`); and an SMB CREATE that
the server answered with an interim "pending" response lost its file name,
leaving every READ and WRITE on that file unnamed. The alert test was racy
against the demo's live alerts and is fixed.

**1.28.0** — The By program and By host charts on the History tab no longer
shrink everything else to a sliver when one entry is far larger than the rest
(a VR stream at 231 GB beside a 25 GB program, say). When the longest bar is
more than three times the next, it is drawn at full width with a slanted cut
in it, and the others are scaled against the next-largest. Its figure is
still the real total, the table view is unchanged, and a line under the
heading says the bar was shortened. Charts without an outlier look as before.

**1.27.4** — A round of bug fixes. **Security:** desktop notifications built
a PowerShell command with the alert text quoted into it, and PowerShell
treats the curly quotes as quote characters too, so a hostname, share path or
filename crafted by something on the network could end the string and run its
own commands, in a process that is usually elevated. The text now travels in
environment variables and never becomes part of the script. Also fixed:
extracted multipart uploads lost their own trailing newline (and any trailing
`-`); a small gzip body could expand to gigabytes (decompression is now
bounded); a new connection reusing a closed one's ports was folded into the
old stream; the connection table could fail a poll while the capture
changed it, and counted every segment after a TCP sequence wrap as a
retransmission; a failed history write lost that batch and could leave a
half-written transaction behind (it is now rolled back and retried); two
settings saved at once could drop one; a flood of one-off scanners and a
stream of QUIC fragments could each grow without limit; and a malformed
number or a negative or oversized request body now gets a 400 instead of
dropping or hanging the connection.

**1.27.3** — A NetScope left running for days no longer grows without limit.
The running per-program and per-address totals and the learned-name table
are capped (2,000 programs, 20,000 addresses, 50,000 names); past a cap the
quietest entries are dropped, and the Alerts tab says how many. Overall
totals and the busiest-first rankings are unaffected.

**1.27.2** — Lighter polling: the dashboard's once-a-second update no longer
scans the whole packet ring or sorts every host and program to find the
busiest dozen. A malformed `since` on `/api/state` no longer drops the
connection. Unused imports removed.

**1.27.1** — The Busy hours heatmap no longer outlines the current hour. The
outline looked like a selected square, and nothing in the grid is
selectable. Clicking a square also no longer leaves it outlined; the outline
now shows only while hovering, or when moving through the squares with the
keyboard.

**1.27.0** — New: a **Busy hours** heatmap on the History tab, weekday
against hour of day, showing the average traffic for each hour over the
selected 7, 30 or 90 days. It shows the shape of a normal week on the
machine, so traffic at a usually quiet hour stands out. It uses a log scale,
so quiet hours are still distinct, and outlines the current hour. Hovering
gives exact figures, and there's a table view.

**1.26.0** — New alert: **Scheduled check-in**. When a program starts
contacting a host on a fixed schedule, NetScope says so. It uses the same test
as the Timeline's **every ~Ns** box, per program-and-host pair. Each pair is
reported once and then remembered in the history database, and the first day
only learns: on a real machine about ten programs check in on a schedule
(Steam, OneDrive, Windows services, the browser), and none of them should
alert. A program that is new on the machine this week and immediately starts
checking in gets a warning with a desktop notification; anything else, a
note. Traffic with no program behind it (`(broadcast)`, `(no socket)` and
the like) is never reported, and its box on the Timeline is dimmed. The
demo's `AgentSvc.exe` raises one after about a minute and a half.

**1.25.1** — The alert log moved from the History tab to the Alerts tab. It
used to appear on History in the same cards as the Alerts tab, so it read as
the same list shown twice. They differ: the Alerts tab holds this session's
alerts, which Clear alerts or a restart remove, while the log keeps every
alert on disk for 30 days. The Alerts tab now has a **This session / Past 30
days** switch. The log view shows dates, pages back with **Show older**
rather than stopping at 40, updates as new alerts are logged, and can mute an
alert's subject. History keeps a one-line count with a link to it. The history
database gains a `subject` column so logged alerts can be muted; an existing
database is upgraded when it opens.

**1.25.0** — The Timeline now finds check-ins inside busy programs. On a real
machine the Programs view marked nothing, even though the Claude app was
checking for updates every 45 seconds: the program's other traffic filled the
gaps. Each program-and-host pair is now checked on its own, and the
**every ~Ns** box names the other side (`every ~45s · downloads.claude.ai`).
Clicking the box filters to that pair. The Hosts view names the programs
behind each host, with each one's share, when you hover the lane, so a tagged
host no longer needs a trip through the filter to find out who contacts it.

**1.24.0** — New: the **Timeline** view, next to the packet table. It shows one
lane per program (or per host) against time, over the last minute up to the
last hour. Marks use a log scale, so a single small packet stays visible. A
lane whose traffic comes in short bursts at a steady interval is marked
**every ~Ns**, which is how scheduled check-ins, including malware beacons,
look. The display filter applies, except for per-packet fields, which the
timeline says it can't apply. Clicking a lane filters to it, and
right-clicking it opens the hide menu. NetScope keeps an hour of per-second
totals for the view, separate from the packet buffer. The demo gains a
program that checks in every 20 seconds.

**1.23.1** — Fixed: space couldn't press buttons. The page-wide pause shortcut
took the space key even when a button had keyboard focus, so a keyboard user
couldn't press any button with space. A button you tabbed to now gets the
space key. After a mouse click, space still pauses the feed rather than
pressing the button you just clicked a second time.

**1.23.0** — New: keep programs and hosts out of History. A **Not recorded**
list on the History tab stops them being written to the database, and after
adding an entry NetScope asks whether to erase what is already recorded.
Capture, the live tabs and alerts are unaffected. An excluded program keeps
its name, so it doesn't look new every session. An excluded host isn't
written at all. New: right-click a packet to hide its program, host or address.
That adds a clause to the display filter, so what is hidden is always visible
in the filter box. The same menu can also exclude the program or host from
History. The test runner now gives its demo servers a scratch settings
folder. Before, UI tests that changed alert rules or mutes wrote to the
settings of whoever ran the suite.

**1.22.3** — Fixed: while capturing, the History tab's 10-second refresh
redraws the pane every time, since today's totals keep changing. Each redraw
cleared any text you had selected and moved keyboard focus back to the top of
the page. The refresh now waits while text in the pane is selected, and a
focused control stays focused. The side panel's tabs also have more margin
before a badge wraps them: they only just fitted before, and a slightly
different font (Windows 10's, or another browser's) could have brought the
wrapping back.

**1.22.2** — Fixed: on a wide window, clicking a packet wrapped the side
panel's last tab (Talkers) onto a second line and pushed every pane down a
row. The eight tabs only just fitted, so the frame-number badge on the Packet
tab was enough to overflow them. The tabs are a little more compact now, and
badges can't grow without limit: counts above 99 read **99+**, and frame
numbers above 9,999 are shortened (**#12k**, **#1.2M**). Hover a badge for the
exact value; the Packet tab's header always shows the exact frame. The tab
strip now keeps the same number of lines whatever the badges say.

**1.22.1** — Fixed: the History tab only loaded when the page opened or you
clicked its tab. Now that the dashboard opens on it and it tends to stay up,
today's numbers could sit hours out of date. It now refreshes every 10
seconds while it's showing (the rate history is written to disk). It only
redraws when something changed, waits while a chart tooltip is showing, and
keeps any Table view you opened and your scroll position. Also fixed: if the
very first load failed, "Loading history…" stayed on screen until you clicked
another tab and came back. The next refresh now recovers it.

**1.22.0** — The dashboard opens on the **History** tab. Clicking a packet
still fills in the Packet tab without switching to it, the same as on every
other tab.

Fixed: the History chart's scale could only step up by factors of 2 up to 8
of a unit, then jumped straight to 1,024 of it — so any month whose busiest
day was between 8 GB and 1 TB was drawn against a 1 TB axis with gridlines
every 256 GB, and the bars were slivers. The scale now steps in finer, still
round increments, and the busiest day fills most of the chart's height.

**1.21.3** — The rest of the bug sweep.
- **Clear didn't reset the Connections tab.** Its conversations and byte
  counts survived Clear, and an import, which clears too.
- **Importing a .pcap wrote it into your history.** A saved capture's
  traffic was added to this machine's usage and first-seen tables, and its
  packets were attributed to whatever process owns those ports right now.
  Imports are now kept out of history and are not attributed through the
  live socket table.
- **DNS to a configured IPv6 resolver was flagged as unconfigured.** The
  list of configured resolvers was read for IPv4 only; both families are
  read now.
- **Reverse DNS still used up its limit on a long run.** The limit counted
  every lookup, including retries of the same IP every ten minutes. It now
  counts distinct IPs, and anything that isn't a real unicast address (a
  MAC address from a non-IP frame, multicast, broadcast) is never looked up.
- **With `--no-history`, the new-program and new-host alerts never fired.**
- **TCP streams crossing sequence number 2³² lost their tail** when
  reassembled.
- **Stopping a capture could race the drop-counter read** on a capture
  handle being closed on another thread.

**1.21.2** — Fixes found in a bug sweep.
- **FTP downloads were almost never reconstructed.** Real clients negotiate
  the data port (`PASV`/`PORT`) *before* sending `RETR`, but NetScope only
  armed a transfer when the `RETR` came first — so the first download on a
  connection was missed and each later one was labelled with the previous
  file's name. Both orders now work, and the extended `EPSV`/`EPRT` forms
  that curl and most modern clients use are understood too.
- **Active-mode FTP downloads came out empty.** In active mode (`PORT`/`EPRT`)
  the server opens the data connection, and extraction read the side of it
  that carries nothing. It now uses the endpoint the control channel named
  to tell which side is sending.
- **Longer FTP downloads never reached the Files tab.** The connection's
  closing FIN usually carries no data, so a transfer the scanner had already
  looked at once was never looked at again after it closed.
- **An HTTP upload arriving after a download duplicated a file and lost the
  upload.** Uploads and downloads are now counted separately, and an upload
  whose body is still arriving is no longer extracted truncated.
- **The port-scan alert fired on ordinary traffic** — a dozen DNS replies
  read as a scan from the router, and one page load read as a browser
  scanning the internet. It now only counts connection attempts, and leaves
  web ports out of the outbound count.
- **Pressing Start after importing a .pcap left the dashboard in offline
  mode** — the status bar kept naming the file, and the Connections tab
  stayed detached from the live socket table.

**1.21.1** — Reverse DNS's safety cap was 2,000 lookups for the life of the
process — plenty for a short session, too low for a tray instance left
running across a long day, and there was no way to tell it had been hit.
Raised to 20,000, and the Alerts tab now shows a line under the checkbox:
how many IPs have been looked up, how many resolved, and whether the cap
has been reached. Most unresolved IPs simply have no reverse DNS record at
all — that was already normal and still is; this just makes the run's own
state visible instead of a silent "nothing happened."

**1.21.0** — Optional reverse DNS for IPs nothing else has named. Every
other naming source in NetScope is passive; this is the first one that
sends anything out — an opt-in checkbox on the Alerts tab, off by default.
A small pool of background threads looks up any IP that stays unlabeled
after the passive sources have had their chance, through your machine's
normal DNS resolver, and a result lands through the same mechanism DHCP and
mDNS already use, so nothing new shows up anywhere except the name itself.
Failed lookups (common — a lot of the public internet has no PTR record) are
cached so they are not retried on every packet.

**1.20.1** — Two Alerts tab fixes. The Rules panel can now be collapsed to
a "Hide rules"/"Show rules" button, right next to the alert count, instead
of always taking up the top of the tab — and the choice is remembered
between runs. And "Why did this fire?" no longer snaps shut on its own: the
tab refreshes every 2.5 seconds, which used to rebuild the whole list and
lose any open explanation before there was time to read it; open ones now
stay open across the refresh.

**1.20.0** — Devices are now named from mDNS, LLMNR and NBNS, the same way
DHCP already teaches NetScope a hostname before anything else has. mDNS
(UDP/5353) and LLMNR (UDP/5355) share DNS's wire format, so they're decoded
by the existing DNS path and shown in the same DNS detail section; a printer
or smart-home device announcing `name.local` over mDNS, or a Windows machine
answering an LLMNR lookup for itself, now labels that IP everywhere the
dashboard shows one. NBNS (UDP/137, the legacy NetBIOS name service) gets a
new decoder and its own detail section — but only a Name Registration/
Refresh or a positive Name Query Response ever attributes a name; a plain
broadcast query says nothing trustworthy about who sent it, so it's decoded
for display but never used to label a host. This is enrichment, not a
security alert: nothing was invisible before, packets just show bare IPs
less often now.

**1.19.0** — New alert: **Unexpected IPv6 router**, the IPv6 sibling of the
DHCP rogue-server and ARP-spoof alerts. Router Advertisements are now
decoded (router lifetime, M/O flags, advertised prefixes, and RDNSS — the
DNS servers pushed via SLAAC), and NetScope remembers which router has
advertised on each adapter, firing HIGH the first time a different one shows
up. A fake RA can redirect IPv6 traffic or hand out a rogue DNS server
without DHCP being involved at all — though a legitimate second router kept
for failover looks the same, and the alert says so. RA packets also get
their own section in the packet detail panel.

**1.18.0** — New alert: **ARP binding changed**, the IPv4 sibling of the
DHCP rogue-server alert. ARP is already read for every packet on the wire;
NetScope now remembers which MAC address last claimed each IP per adapter,
and fires HIGH the first time a different MAC claims one already seen — the
signature of ARP cache poisoning (a LAN man-in-the-middle), though a NIC
swap, a VM restarting with a new MAC, or a DHCP reassignment can trigger it
too. ARP packets also get their own section (operation, sender, target) in
the packet detail panel. Also fixed: the DHCP rogue-server rule added in
1.16.0 never got a toggle in the dashboard's alert settings — it was on by
default but invisible there. Both rules now show up correctly.

**1.17.0** — `NetScope.exe` and `NetScopeTray.exe` now carry the same blue
waveform icon the tray and dashboard already use, instead of PyInstaller's
default icon. `build.bat` passes `--icon netscope.ico`; the .ico is rendered
by `make_appicon.py` from the tray's own icon-drawing code, so the two can't
drift apart.

**1.16.1** — Fixed a bad-token 403 that could show up in the dashboard after
launching from the tray. On Windows, a second NetScope could silently bind
the same port a first (already-running) instance was still listening on —
requests kept going to the first instance, but the second one opened a
browser tab with its own, different token, which the first didn't recognise.
Launching a second instance on an occupied port now fails immediately with a
clear message (a message box in tray mode, since the no-console build has
nowhere to print one) instead of quietly running a decoy.

**1.16.0** — **DHCP is now decoded**, with its own tab. Every
DISCOVER/OFFER/REQUEST/ACK is shown, the completed lease (hostname, IP, MAC,
lease time) lands in a new DHCP tab, and the hostname a DISCOVER/REQUEST
names is remembered for that IP the same way a TLS SNI or a DNS answer is —
so it can label traffic before the host has sent anything else. A new alert,
**Unexpected DHCP server**, fires the first time a lease is offered or
acknowledged by a DHCP server this machine hasn't seen before, which is what
a rogue DHCP server on the same network looks like.

**1.15.1** — Reverted the tray icon back to a static waveform: blue while
capturing, grey while stopped, no alert coloring and no throughput
animation. 1.15.0's signal-strength bars and a later breathing-dot variant
were both tried live and didn't earn their keep.

**1.15.0** — The tray icon now shows throughput, not just alert state: four
signal-strength bars light up as the current rate climbs (log-scaled, so
ordinary browsing sits at a bar or two and a real download maxes it out),
layered on top of the existing idle/warning/high/paused coloring.

**1.14.0** — Added a Clear button (✕) at the end of the packet filter field,
next to the match count. Shows up only once there's text to clear.

**1.13.0** — **FTP downloads are now reconstructed into the Files tab**, the
same as HTTP. NetScope reads the control channel (`RETR`, and the
`PASV`/`PORT` reply naming the port the file is about to arrive on) so it
knows the filename before the separate, data-only connection even opens.
Downloads only for now — uploads (`STOR`) are tracked far enough to never be
mistaken for a download, but are not yet reconstructed.

**1.12.1** — Fixed the tray tooltip always reading 0 B/s. The refresh loop
was calling the status function twice per tick — once to pick the icon
state, once inside the title text — and the rate it returns is a delta
since the *previous* call, so the second call always landed a few
milliseconds after the first with nothing new to report.

**1.12.0** — A new alert rule: **port scan**. Fires on a remote host touching
many distinct local ports in a short burst, or a local program fanning out to
many distinct hosts/ports at once — the same shape of behavior a DoS/worm
scanner in a tool like Colasoft Capsa would flag, built on the existing rule
engine (dedup, muting, toasts) rather than a new subsystem.

**1.11.1** — The test suite now lives in the repository.

Every test written for this project had been sitting in a scratch directory on a
machine that gets reclaimed — around 300 assertions across 12 Python files and 8
browser files, each one written after a bug was found by hand, none of them
surviving the session that produced them. They are now `tests/`, with a runner
that starts a demo server, runs both halves against it and tears it down.

Three of the older browser scripts printed measurements without asserting
anything. They were useful while hunting the column bugs and useless as a guard
afterwards — a suite that cannot fail is not a suite — so they were rewritten as
one test that actually asserts what they were watching: bounded columns do not
truncate after an auto-fit, the table never scrolls sideways at four widths, a
hidden column keeps ten cells in its row, and a drag does not jump on its first
pixel.

Running it from its new home immediately caught a real defect: a 26-character
hostname in the Connections list was clipped by two pixels, because the activity
mark's fixed 52px slot left the identity line just short. The mark is 44px now
and scales to whatever it is given. That is the assertion the two-line layout
exists to satisfy, and it had been quietly false.

Also added `CLAUDE.md`, recording the decisions that cost the most to reach —
why the packet table never scrolls sideways, why hidden columns are zero-width
rather than `display:none`, why Connections is not a table, why the charts avoid
green-on-orange, why capture sockets must outlive the sniffer thread — so they
are not undone by someone reasonable who has not read the history.

**1.11.0** — Adapters that appear after launch are found and captured, instead
of being invisible until the app is restarted.

Scapy enumerates network interfaces once when it is imported and caches the
result in `conf.ifaces` forever. NetScope never re-read it. Started from a logon
task twenty seconds after logon — which is how it is meant to run — it saw
whatever adapters existed at that moment and nothing else, so Wi-Fi associating a
minute later, or a VPN connecting, was invisible. Refreshing the dashboard did
not help, because the page was asking the server and the server was faithfully
re-reading a snapshot taken at boot. Restarting the app worked only because it
re-imported scapy.

Reproduced and then verified directly: bring an adapter up and scapy's list is
unchanged; call `conf.ifaces.reload()` and it appears, and removals are noticed
too.

Two fixes. The adapter list is re-read from the OS, rate-limited because the
dropdown asks on every poll, and forced when the dashboard explicitly asks —
that endpoint exists to answer "what is attached right now", and a cached answer
was the whole problem. And listing them is not enough when what you want is them
*captured*, so a capture running on all interfaces now watches for adapters
turning up and attaches a sniffer to each, reaping any whose thread has died.
Each new adapter is announced in the dashboard, and the dropdown refreshes
itself rather than only at page load — though never while you have it open,
which would shut the menu under your cursor.

A capture pointed at specific adapters is deliberately left alone. Attaching
something the user did not ask for would be wrong, and there is a test for it.

**1.10.1** — Made the drop warning verifiable, which 1.10.0 shipped without.

Two states looked identical: a clean capture, and one whose driver cannot report
statistics at all. Both displayed nothing, so there was no way to tell a working
alarm from an absent one — the warning was untestable on the machine that needed
it. Hovering the packets figure in the footer now always says which, giving the
driver's received and discarded counts or stating plainly that statistics are
unavailable here.

And drops only occur when the handler cannot drain libpcap's buffer, which on a
quiet link never happens, so `--stress-drops US` stalls the handler on purpose.
Measured on a controlled loopback load: identical traffic, 0 drops without the
stall and 1,232 — 33.9% — at 500us. It is a testing flag and does nothing unless
asked for.

Also fixed a test that depended on leftover state: mutes persist by design, and
repeated runs of the alerts test had silenced every alert it needed to find. It
clears them first now.

**1.10.0** — The capture now reports what it lost.

NetScope counted nothing about dropped packets, which meant it could be
discarding most of the traffic on a busy link and still show a confident,
completely wrong set of numbers. That is a worse failure than missing a feature:
a monitoring tool that under-reports silently teaches you to trust figures that
are not true.

libpcap keeps the answer — `ps_recv`, `ps_drop`, `ps_ifdrop` — and scapy exposes
no stats method of its own, but it bundles the libpcap bindings and its socket
keeps the raw handle, so the counter is one call away. This was verified rather
than assumed: against a real capture with nothing draining the buffer, 102,882
packets seen and 102,672 reported dropped.

Reaching it needed one structural change. AsyncSniffer keeps its sockets local to
its own run loop, so a socket it opened cannot be reached afterwards; NetScope now
opens each capture socket itself and passes it in, falling back to the old
behaviour (and simply having no statistics) if that fails, rather than not
capturing.

That change introduced a crash, which the test for it caught: a socket passed in
with `opened_socket=` is ours to close, and closing a pcap handle while the
sniffer thread is still blocked reading it frees memory out from under a running
thread. The process segfaults and there is nothing for Python to catch.
AsyncSniffer used to own these sockets and closed them only after its thread had
exited; taking ownership meant taking on that ordering too. Sockets are now
closed on a background thread once their sniffer has let go, references are
dropped before anything is freed, and reading the counter takes the same lock
that guards start and stop.

**1.9.1** — The Connections tab is two lines per connection instead of a
seven-column table, because the table never fit and never could.

A readable text column needs roughly 90px. The side panel is 429px. Seven
columns need about 530px for the process names and hostnames alone, so every
previous revision of this view was the same losing arithmetic: shave the
percentages, drop Proto, then drop State, abbreviate a header to "Dup", shorten
"PIA OpenVPN WinTUN Adapter" to "PIA". Those were not design decisions, they were
symptoms, and there were five different column arrangements in the file to prove
it.

Files and Streams solved this in the same panel a long time ago and this view
should have followed them: the identity gets its own full-width line, the numbers
go underneath in dim text and read as a sentence. Nothing truncates. Protocol and
state come back for free, and the byte counts, age, adapter and quality figures
all fit without argument, because there are no column widths left to argue about.
Rows are 46px, so about sixteen are visible at once rather than thirty
unreadable ones — the right way round.

Two things fall out of it. "via <adapter>" only appears when more than one
adapter is in play, rather than announcing "via Wi-Fi" on every row of a
single-NIC machine. And the activity sparkline stays Open-view only, sitting at
the right of the identity line.

**1.9.0** — An activity sparkline per connection, and a demo that can actually
show it.

The Connections table could say how much a connection had moved and how long it
had been up, but not what it was doing — steady or bursty, working or stalled
thirty seconds ago with the socket still open. The Open view now carries 40
seconds of bytes-per-second per row.

Some deliberate choices. One ink rather than the footer chart's green/orange
in-out split: that pair fails deuteranope separation on this surface (measured
when the History charts were built, which is why those are blue and orange), and
In and Out sit two cells away carrying direction numerically. A filled area
rather than a line, because at this size a hairline across forty points is noise
while a silhouette reads at a glance. Scaled per row, since a shared scale
flattens every ordinary connection next to one busy download and magnitude is
already in the columns beside it. No axis, no gridline, no labels — it is a mark,
not a chart. And only in the Open view, where the question is live.

Storage is a sparse dict of second-to-bytes per flow, expanded to a dense series
at read time: an idle connection costs two entries instead of an array of forty
zeros, and the silence is reconstructed where it is needed rather than stored.

**The demo needed two fixes to represent any of this.** It emitted each
conversation in one tight loop, so every connection lived a fraction of a second
— the sparkline was a single needle and the age column never left zero. The data
phase now runs in real time across several seconds, on its own thread so one
conversation playing out does not stall every other kind of traffic. And demo
mode deliberately ignores this machine's real socket table, which left the whole
Connections tab empty; it now invents sockets for the conversations it invents.
Fake sockets for fake flows is consistent — it was mixing the two that would have
misled.

**1.8.0** — Alert tuning: mute one subject without disabling the rule, dismiss
one alert without clearing them all, and settings that survive a reboot.

**Settings now persist.** Rule switches, the bandwidth threshold and the toast
toggle were set in memory and never written anywhere, so anyone running NetScope
from a logon task — the case it is built for — had all seven rules silently
restored to defaults at every reboot. They are stored beside the history
database now and reloaded at startup. That was a defect, not a missing feature.

**Muting is per subject.** The only control before was turning a whole rule off,
which is the wrong grain: a rule is usually right to look and wrong about one
subject, and silencing the rule to silence the subject means going blind to
everything else it would have caught. Any alert can now be muted for its own
subject — a host, a program, a resolver — indefinitely or for an hour, and the
rule keeps watching everything else. Muted subjects are listed above the alerts
with an Unmute button, because a mute you cannot see is indistinguishable from a
rule that has stopped working. Mutes persist, and deliberately survive **Clear
alerts**: clearing means "I have read these", not "forget what I told you to
ignore".

**Dismiss one alert.** Clear was all or nothing, so reading one alert meant
throwing away the ones you had not.

**Every rule explains itself.** Each alert carries a "Why did this fire?"
disclosure stating what the rule actually compares. Finding that out previously
meant reading the source.

Two things surfaced while building it. `subject_of()` takes the last element of
an alert's key, and two rules had put the peer in the middle — so they would
have offered to mute a username, or the literal word "password", rather than the
host involved. And the muted-subject row let the rule name take precedence in
the layout, which crushed a hostname down to `2.` — the subject is the point of
that row, so it now wins the space and the rule name truncates instead.

**1.7.0** — A Quality view in the Connections tab: handshake RTT, TLS setup
time, resent segments and duplicate ACKs, per connection.

This turns NetScope from "what is my machine saying" into "why is this
connection bad", and every number comes from what is already visible in
plaintext — the TCP handshake and the TLS record headers — so it works on
encrypted traffic, which is nearly all of it. Rows sort worst first, loss ahead
of latency, and connections with nothing to report are left out.

The accounting lives in the flow record, so it shares one key and one lookup
with the byte counters, and it is deliberately cheap: a few comparisons per
packet and no per-segment history. That is also why "Resent" is named for what
it measures — segments covering ground already sent — rather than claiming to
distinguish a retransmission from a reordered segment, which needs memory
proportional to the window and still only guesses.

The demo generator needed fixing to show any of this. It emitted independent
packets with a fresh random port each time, which fills a packet list but means
no two packets ever belong to the same conversation — so nothing that measures a
*connection* had anything to work on, and the Quality view would have been
permanently empty in `--demo`. It now also emits coherent connections: a real
handshake with a chosen round trip, TLS setup, data, and occasional loss.

**1.6.1** — Fixes to the connection table, found by running 1.6.0 against a
machine with a VPN up.

**Unconnected UDP sockets matched nothing.** The matcher required a socket's
full 5-tuple, but an unconnected UDP socket has no remote address at all — one
socket carries many conversations. Every such conversation therefore matched no
socket and fell through to "recently closed", while being attributed to the
right process everywhere else in the app. That is not a VPN problem: it covered
DNS, mDNS, NTP, DHCP and a VPN's own tunnel socket. Flows are now indexed by
each endpoint and by port, so an unconnected socket claims every conversation
that used its local end, and a wildcard bind (`0.0.0.0`) falls back to the port
— which is what process attribution keys on anyway.

**The adapter is now part of a flow's identity.** A VPN puts the same data on
the wire twice: the real conversation on the tunnel adapter, and its
encapsulated copy on the physical NIC. Those are two conversations, and the key
ignored the adapter, so anything appearing on two adapters merged into one row
with doubled byte counts. Where more than one adapter is in play the table grows
a **Via** column naming it — State gives way to it, since eight columns do not
fit and in the Open view the state is ESTABLISHED on nearly every row.

**Same-port-both-ends flows were indexed twice.** mDNS (5353), NTP (123) and
OpenVPN in its usual configuration all have identical ports at both ends, and
the endpoint index listed those flows once per end, so they appeared twice.

**A class name collision.** The process cell was given `class="pr"`, which is
the packet table's protocol-*badge* style — `display:inline-block` with a
`min-width` — so it stopped being a table cell and its text painted over the
next column. It has no class now, and the test that would have caught it checks
computed `display` rather than geometry: a Range's rect ignores overflow
clipping and cannot tell a correctly ellipsised cell from an escaping one.

**Mixed-link-type pcap export.** A `.pcap` file declares one link type for the
whole file, and the exporter hard-coded Ethernet. A tunnel adapter can hand up
bare IP with no Ethernet header, and Wireshark would then read the first 14
bytes of each IP header as MAC addresses — silent nonsense. Records now carry
the link layer scapy actually saw, the exporter picks `LINKTYPE_RAW` when every
frame is bare IP, and normalises only a genuinely mixed capture to Ethernet by
prefixing a zeroed header — zeroed deliberately, because an invented MAC that
looked plausible would be worse than one that is obviously not real.

**1.6.0** — A Connections tab: what is open right now, rather than what just
went past.

The packet list has always been a firehose, and Talkers only ever showed
aggregate volume per process and per host. Neither answers the question you
usually have, which is "what is my machine talking to at this moment, and which
program is doing it". The new tab gives one row per connection — process, remote
host, TCP state, bytes each way, age — with Open / Listening / Just closed views,
and clicking a row filters the packet list to that conversation.

It works by joining two sources that are each insufficient alone. The OS socket
table is authoritative about what exists, its state and its owning PID, but the
kernel hands out no per-socket byte counts. Flow accounting off the capture knows
the byte counts exactly, but only sees packets, so it cannot see a listening or
idle socket. They are joined on the connection's 5-tuple, normalised so both
directions land in one row rather than appearing twice with half the bytes each.

New module `netscope_conn.py` (`FlowTable`, `SocketTable`, `build_view`) and a
`/api/connections` endpoint. Flow accounting hangs off `PacketStore.add()`, the
one choke point every record passes through, so live capture, demo, `--read` and
an imported pcap all populate it. The socket table is enumerated on demand with
a one-second cache rather than on a timer — it is expensive, and nothing needs it
unless the tab is open. Records now carry `transport` alongside `proto`, since
`proto` is the application protocol the decoders named and DNS may be either TCP
or UDP; where the transport is genuinely unknown the flow is keyed `?` rather
than assumed to be TCP, which would merge two different conversations.

Also fixed while in here: `.btn-sm:hover` set an accent foreground over the
accent background `button.on` paints, so hovering any selected small button —
the History day-range and Files buttons included — turned it into an empty
coloured box.

**1.5.9** — `--install-task` and `--task-status` now say when the logon task is
the console build.

The task action already prefers `NetScopeTray.exe` whenever it sits next to
`NetScope.exe` — it is built for the windows subsystem, so nothing flashes up at
logon. But when the twin is missing it fell back to the console build in silence,
and a task registered that way is indistinguishable from a correct one until the
next reboot puts a console window on screen. The path is also fixed at creation
time, so a task registered before the tray build existed keeps launching the
console build forever, however many times you rebuild.

Both commands now name the problem. `--install-task` prints a note when it had to
register the console build, giving the path it looked for and what to do about
it. `--task-status` checks the command already registered and, if it is the
console build, says so and whether `NetScopeTray.exe` is available to switch to.
Neither refuses to proceed: registering the console build is a legitimate choice,
it just should not be a silent one.

**1.5.8** — Saving a file now tells you it happened, and a double-click can no
longer produce two of them.

`Save ↓` built an anchor, clicked it, and changed nothing on the page. With the
browser's download shelf hidden there was no evidence the click had registered,
so the reasonable response was to click again — and because the export names
itself from the clock at request time, two clicks inside one second produced two
files with the same name, seconds apart, for no visible reason.

A transient confirmation now names the file that was saved and where it went,
and a repeat of the *same* save inside 1.8s is refused with "already saved
<name>" rather than silently duplicating it. Two *different* files can still be
saved back to back. The message cannot live in the status text, which every poll
overwrites, so it is its own element above the footer. The same treatment covers
the Save button on rebuilt files in the Files tab, which had the identical
problem. The pcap's filename is now chosen client-side rather than left to
`Content-Disposition`, so the confirmation states the real name instead of
guessing at it.

Hardening found on the way: a rebuilt file's name comes from the server that
sent it, and it was going into a `Content-Disposition` header unescaped. A quote
or a CRLF in that name ends the header early and lets the rest be supplied by
whoever sent the file; a path separator aims the save somewhere other than the
download folder. `safe_filename()` now strips both, plus the characters Windows
rejects in a filename, and the dashboard applies the same rule client-side.

**1.5.7** — The footer sparkline no longer slides sideways once a second.

It sat after the counters, so anything that changed the width of "rate" or
"named" pushed it along — a chart that twitches every poll is hard to read and
harder to ignore. It is now the first thing in the footer, where nothing
upstream of it can move it.

The counters themselves were doing the shoving, so they are pinned too:
`font-variant-numeric: tabular-nums` stops digits changing width (a proportional
face gives "1" less room than "8"), and each counter reserves room in `ch` units
for the longest value it can reach, so going from "9 B/s" to "1.2 MB/s" costs no
layout. Footer height and wrapping are unchanged.

**1.5.6** — Turning off "follow" now actually holds your place, and pause is a
button instead of an undocumented keystroke.

The follow checkbox was doing its job — nothing scrolled the table when it was
off. The movement came from the ring buffer. Once 2,500 rows are on screen every
poll trims the oldest ones off the top, which shortens the content *above* the
viewport; `scrollTop` is an offset from the top, so with the same offset against
less content everything you were reading slides upward and off the screen. No
code scrolled, and the rows walked away anyway. poll() now measures the height it
removed and subtracts it from `scrollTop`, so the rows under your eyes stay put.
The table also sets `overflow-anchor: none`: browsers try to compensate for this
themselves, inconsistently, and two corrections are worse than one.

The other half of the complaint was that data kept arriving, which follow never
controlled. Pausing existed but was bound to the spacebar with no button, no
label, and no feedback beyond the status text dimming — so the only visible
control that sounded like it might stop the table was the wrong one. There is now
a Pause/Resume button next to it, the filter bar says when you are paused, and
both controls carry tooltips saying which does what: pause stops rows arriving,
follow stops the view chasing them. The spacebar still works and keeps the button
in sync.

**1.5.5** — Fixed a false positive in the "DNS to an unexpected resolver" rule
that fires on any machine with two live adapters.

The rule counted DNS destinations in one machine-wide tally and complained about
whichever resolver was in the minority. Since 1.4.0 captures every interface at
once, that was wrong by construction: Windows' smart multi-homed name resolution
deliberately sends the same query out every adapter, each to its own configured
resolver, so a PC on Wi-Fi and Ethernet at the same time tripped the rule
forever — reporting a correctly configured second resolver as suspicious.

Two changes. Counting is now per interface, so one adapter's normal resolver is
never judged against another's. And the rule now asks the OS which resolvers are
actually configured (`Get-DnsClientServerAddress` on Windows, `/etc/resolv.conf`
elsewhere, re-read every five minutes off the capture path) — a server on that
list is expected however rarely it is used, which also stops a configured
secondary resolver from alerting, and a server *not* on it is worth flagging
however ordinary it looks. When the OS cannot be asked, it falls back to the old
statistical test, now per interface. Alerts name the interface, since that is the
first thing you want to know.

**1.5.4** — Column sizing fixes, all of them the same mistake: guessing at a
rendered width instead of asking the browser for it.

Double-clicking a column border auto-fits it, but the measurement used a canvas
`measureText()` in one font plus a flat 20px for padding. That is right only
where a cell is plain monospace text. The Proto cell holds a badge with its own
10px sans face, letter-spacing, 6px of padding and a 1px border, so the estimate
came out short and the column stayed truncated after a double-click. Auto-fit
now clones the sampled cells into a hidden one-column table with
`table-layout: auto` and no clipping, and reads the width the browser gives
them — badge chrome, per-cell fonts and padding all included.

The drag handle's line was drawn 4px inside the header cell, so it read as a
stray rule crowding the label rather than as the border it controls. It now sits
on the cell's right edge, which with `border-collapse` is the column boundary,
and the grab area is 10px instead of 8.

Two default widths were simply too small for their contents and shipped
ellipsised: Time (88px for a 12-character timestamp that needs ~103) and
Direction (22px, where the cell's own 16px of side padding left the arrow 6px).
Proto's minimum is now 74px, the width of the badge itself — below that the
proportional squeeze at narrow windows clipped the chip, which looks broken in a
way ellipsised text does not.

**1.5.3** — The horizontal scrollbar is gone for good, this time by removing
the cause rather than the symptom. It was a timing problem: column widths were
committed against the container's width while the table was still empty, and
the moment rows filled it, the vertical scrollbar appeared and took about 15px
away — leaving the columns sized for a container that no longer existed. That
is why resizing a column fixed it and refreshing brought it back. Three
changes: `scrollbar-gutter: stable` reserves the scrollbar's width from the
start so the usable width never changes; the table is always sized at 100%
rather than a pixel width measured at one instant; and a `ResizeObserver`
re-fits the columns whenever the container actually changes, instead of
trusting a single measurement. The table wrapper is also `overflow-x: hidden`,
so it cannot produce one under any circumstances.

**1.5.2** — Capturing every active adapter is now the default rather than
something to select each time, and whichever interface you pick is remembered
between launches in `settings.json` beside the history database. Also fixes a
horizontal scrollbar that came back at middling window widths: it was the
*page* overflowing, not the table. A CSS grid item defaults to `min-width:auto`
and will not shrink below its content's minimum, so the side panel's six-tab
strip forced that column wider than its declared size and pushed the layout
past the viewport. The panel now has `min-width:0` and the tabs wrap.

**1.5.1** — A second executable, `NetScopeTray.exe`, built for the windows
subsystem so there is no console window at all — double-click it and it goes
straight to the tray. The console build could only hide its console *after*
Windows had already shown it. Its output goes to `netscope.log` instead, since
a windowed build has no stdout. The logon task prefers this executable when it
is present. Also fixes `hide_console()`, which used `GetConsoleWindow()`
without checking whether the console was ours: launched from an existing
PowerShell or cmd prompt it would have hidden the user's own terminal. It now
only hides a console this process is alone in.

**1.5.0** — ICMP is named rather than numbered: `Destination unreachable ·
port unreachable` instead of `type=3 code=3`, for both ICMPv4 and ICMPv6, plus
IGMP. Frames that are not IP, IPv6 or ARP are identified instead of showing as
`?  ?  OTHER` — spanning tree, LLDP, CDP, EAPOL, VLAN tags, PPPoE, Wake-on-LAN
and the rest, with real MAC addresses and named multicast destinations.
Packets with no owning process now say why — `(kernel)`, `(link layer)`,
`(broadcast)` or `(no socket)` — separating "nothing to attribute" from "failed
to attribute", and the footer reports what share of packets is tied to a
program. An unattributable packet also triggers an immediate socket-table
refresh, catching short-lived connections that open and close between polls.

Also fixes a column bug from 1.4.0: the Iface column was hidden with
`display:none` when only one adapter was captured, which removes the cell from
the row and shifts every later cell onto the wrong `<col>` — so resize handles
moved the neighbouring column. Hidden columns are now squeezed to zero width
instead, and every column is shown by default with a **Columns** chooser rather
than the app guessing.

**1.4.0** — Capture every active interface at once instead of picking one.
`--iface all`, `--iface "a,b"`, or **All active interfaces** in the dropdown;
one sniffer per adapter, merged into a single packet list, each packet tagged
with where it was seen. An Iface column appears only when more than one adapter
is in play, and `iface` is a new filter field. A partially failed start reports
which adapters could not be opened rather than silently capturing less than you
asked for. This removes the failure mode we hit while testing 1.3.2, where the
traffic was on the adapter that wasn't selected.

**1.3.5** — The packet table no longer scrolls horizontally, ever. Horizontal
scroll was the original bug — it is what pushed the Info column off-screen —
and 1.3.3 reintroduced it as the behaviour for widening a column, which put the
same problem back as a feature. It was never necessary: Info is the flex column
and cannot be dragged, so the only way to give Info more room is to shrink
something else. Widening a column now borrows from Info and the drag is clamped
before Info hits its minimum, so a border reaches a limit rather than a
scrollbar appearing. Shrinking the window squeezes columns proportionally
without discarding the widths you chose.

**1.3.4** — Column dragging no longer jumps. Starting a drag switched the table
from auto-fit to custom widths while the stored widths were still the
placeholder defaults, so every column snapped to a different size under the
cursor on the first pixel of movement. The on-screen widths are now snapshotted
the moment you press, measured from the header cells rather than the `<col>`
elements (which have no box in some browsers), and the Info column absorbs the
slack so only the border you are dragging moves. Resizing is also throttled to
one relayout per frame.

**1.3.3** — Resizable packet-table columns: drag a border, double-click to
auto-fit, widths persist, Reset columns restores them. 1.3.2 stopped the table
overflowing by clipping cells instead, which just traded a scrollbar for
truncated data with no way to get it back — now the defaults fit the window and
you can size any column yourself, with the table scrolling once you widen one.
Also removed the width breakpoints that used to hide the Bytes and Source
columns at narrow widths, since guessing which column you can spare is the
user's call, and added hover tooltips carrying the full value on every
truncatable cell.

**1.3.2** — Four fixes found by testing against a real Windows machine and a
real browser. **QUIC hostnames now work against actual browsers:** the
ClientHello is reassembled across Initial packets, where before only the first
packet was parsed, so a truncated ClientHello silently yielded no SNI — every
synthetic test passed because generated ClientHellos fit in one packet and
Chrome's does not. The interface dropdown re-syncs with the interface actually
being captured instead of only being set at page load. The packet table no
longer pushes the Info column off-screen at narrow window widths, and the
header stays on one row. The display filter can now search the entire capture
buffer rather than only the rows loaded in the browser.

**1.3.1** — Start-at-logon now registers a Task Scheduler logon task with
highest privileges instead of an HKCU Run entry. The Run key cannot silently
elevate a program whose manifest requests administrator, so the 1.3.0 flag
produced a UAC prompt at every logon. The task is created from XML so the
72-hour execution limit and the battery rules can be turned off.
`--install-task` / `--remove-task` / `--task-status`, with the old flag names
kept as aliases, the Run-key method available as `--autostart-registry`, a
refusal to register from a temporary folder, and the current state shown in the
History tab.

**1.3.0** — Persistent history in SQLite: hourly per-process rollups, first-seen
records for programs and hosts, the alert log and a session log, with hourly
retention pruning and a writer thread that keeps disk I/O off the capture path.
A History tab with a KPI row, a 7/30/90-day stacked column chart, per-program
and per-host breakdowns, recently-first-contacted hosts, and a table view under
every chart. The first-seen alerts now consult the database, so "new" means new
to the machine rather than new to the session. Tray mode with a state-coloured
icon and live tooltip, console hiding, and opt-in start-on-login via a single
removable HKCU Run entry.

**1.2.0** — PCAP export and import (Save/Open in the toolbar, `--read` on the
command line, full re-decode of loaded files). A display-filter expression
language with saved presets, separate from the BPF capture filter. QUIC/HTTP-3
decoding including Initial-packet decryption for hostname and ALPN recovery.
An alert engine with seven rules covering new programs, new hosts, bandwidth
thresholds, cleartext credentials, unencrypted protocols, certificate problems
and unexpected DNS resolvers, with optional Windows toasts. Demo mode now
generates genuine Ethernet frames, real QUIC Initials and deliberately insecure
traffic so every feature has something to show.

**1.1.1** — Clicking a packet no longer forces the side panel back to the
Packet tab. Files, Streams and Talkers are session-wide views, so they now stay
open while you click through the packet list; the Packet tab shows the selected
frame number so you can see the selection registered.

**1.1.0** — SMB2 decoding (share paths, filenames, read/write sizes); TCP
stream reassembly with a Follow-connection viewer in Text/Strings/Hex; HTTP
file extraction into a Files tab with save and preview; `--no-extract`.

**1.0.0** — Initial release: live capture, per-process attribution, DNS/TLS/HTTP
decoding, packet detail with hex, talkers ranking, BPF filters.
