# -*- coding: utf-8 -*-
"""The NetScope dashboard: one self-contained HTML page, no external assets."""

PAGE_HTML = r"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetScope</title>
<!-- The tray icon, as a tab icon: the wordmark's waveform on a rounded tile,
     in the tray's running colours. Inline, so the page needs no other file. -->
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Crect x='0.5' y='0.5' width='23' height='23' rx='5' fill='%23161b22'/%3E%3Cpath d='M3 12h4l3-8 4 16 3-8h4' fill='none' stroke='%234da3ff' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<style>
:root{
  --bg:#0e1116; --panel:#151a21; --panel2:#1b222b; --line:#242c37;
  --fg:#dbe3ee; --dim:#8b97a8; --faint:#5d6878;
  --accent:#4da3ff; --out:#f0883e; --in:#3fb950;
  --tcp:#4da3ff; --udp:#a371f7; --dns:#39c5cf; --tls:#3fb950;
  --http:#e3b341; --icmp:#f0883e; --arp:#8b97a8; --other:#6e7681; --smb:#db61a2;
  --quic:#56d4dd; --high:#f85149;
  --mono:"Cascadia Mono","JetBrains Mono",Consolas,"SF Mono",Menlo,monospace;
  --sans:"Segoe UI Variable Text","Segoe UI",Inter,system-ui,sans-serif;
}
html[data-theme="light"]{
  --bg:#f6f8fa; --panel:#ffffff; --panel2:#f0f3f6; --line:#d8dee4;
  --fg:#1f2328; --dim:#59636e; --faint:#8c959f;
  --accent:#0969da; --out:#bc4c00; --in:#1a7f37;
  --tcp:#0969da; --udp:#8250df; --dns:#1b7c83; --tls:#1a7f37;
  --http:#9a6700; --icmp:#bc4c00; --arp:#6e7781; --other:#8c959f; --smb:#bf3989;
  --quic:#1b7c83; --high:#cf222e;
}
*{box-sizing:border-box}
html,body{height:100%;overflow:hidden;max-width:100%}
body{
  margin:0;background:var(--bg);color:var(--fg);font:13px/1.45 var(--sans);
  display:flex;flex-direction:column;overflow:hidden;
}

/* ---------- top bar ---------- */
header{
  display:flex;align-items:center;gap:12px;padding:9px 14px;
  background:var(--panel);border-bottom:1px solid var(--line);flex:0 0 auto;flex-wrap:wrap;
}
.brand{display:flex;align-items:center;gap:8px;font-weight:650;letter-spacing:.2px}
.brand svg{display:block}
.badge{font:600 10px/1 var(--sans);padding:3px 6px;border-radius:4px;
  background:var(--panel2);color:var(--dim);border:1px solid var(--line);letter-spacing:.4px}
.badge.demo{background:#f0883e22;color:var(--out);border-color:#f0883e55}
.dot{width:8px;height:8px;border-radius:50%;background:var(--faint);flex:0 0 auto}
.dot.live{background:var(--in);box-shadow:0 0 0 3px #3fb95033;animation:pulse 2s infinite}
.dot.err{background:#f85149;box-shadow:0 0 0 3px #f8514933}
@keyframes pulse{50%{box-shadow:0 0 0 6px #3fb95000}}
.status{color:var(--dim);font-size:12px;display:flex;align-items:center;gap:7px;min-width:0}
.status b{color:var(--fg);font-weight:600}
.spacer{flex:1 1 auto}
select,input[type=text]{
  background:var(--panel2);color:var(--fg);border:1px solid var(--line);
  border-radius:6px;padding:5px 8px;font:12px var(--sans);outline:none;
  min-width:0;
}
/* Let these shrink rather than shoving the buttons onto a second row. */
header #iface{flex:0 1 260px}
header #bpf{flex:1 1 120px}
header button{flex:0 0 auto}
@media(max-width:1320px){
  header{gap:8px;padding:7px 10px}
  header #iface{flex:0 1 170px}
  header .badge:not(.demo){display:none}
  header button{padding:5px 8px}
}
@media(max-width:1150px){
  header .status{display:none}
  header #bpf{flex:1 1 90px}
}
input[type=text]{font-family:var(--mono)}
select:focus,input:focus{border-color:var(--accent)}
button{
  background:var(--panel2);color:var(--fg);border:1px solid var(--line);
  border-radius:6px;padding:5px 11px;font:600 12px var(--sans);cursor:pointer;
}
button:hover{border-color:var(--accent);color:var(--accent)}
button.on{background:var(--accent);color:#fff;border-color:var(--accent)}
button.danger:hover{border-color:#f85149;color:#f85149}
label.chk{display:flex;align-items:center;gap:5px;color:var(--dim);font-size:12px;cursor:pointer;user-select:none}

/* ---------- layout ---------- */
main{flex:1 1 auto;display:grid;grid-template-columns:1fr 430px;min-height:0}
@media(min-width:1750px){main{grid-template-columns:1fr 600px}}
@media(max-width:1400px){main{grid-template-columns:1fr 360px}}
@media(max-width:1100px){main{grid-template-columns:1fr}#side{display:none}}

/* Columns are sized by the <colgroup> and are user-resizable — no media
   queries guessing which column you can live without. */
#left{display:flex;flex-direction:column;min-width:0;min-height:0}
/* min-width:0 matters: a grid item defaults to min-width:auto and will not
   shrink below its content's minimum, so the six-tab strip was forcing this
   column wider than its declared size and pushing the whole page past the
   viewport — a horizontal scrollbar on the document, not the table. */
#side{border-left:1px solid var(--line);background:var(--panel);
  display:flex;flex-direction:column;min-height:0;min-width:0}

/* ---------- packet table ---------- */
.tablewrap{flex:1 1 auto;overflow-y:auto;overflow-x:hidden;min-height:0}
/* Scroll anchoring off: once the buffer is full the poll trims rows off the
   top, and the browser's own anchoring compensates for that inconsistently —
   it needs an anchor node it likes, and gives up in cases it does not
   document. poll() measures the removed height and adjusts scrollTop itself,
   which is exact; leaving anchoring on as well would double-count it. */
.tablewrap{overflow-anchor:none}
/* Reserve the vertical scrollbar's width from the start, so the usable width
   does not change the moment the first rows arrive. */
.tablewrap{scrollbar-gutter:stable}
/* table-layout:fixed is what stops the Info column being pushed off-screen:
   with auto layout the fixed pixel widths added up to more than a narrow
   window could give, so the table grew and the last column — the most useful
   one — ended up behind a horizontal scrollbar. Fixed layout shrinks the
   columns instead and lets text ellipsise. */
table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:12px;
  table-layout:fixed}
thead th{
  position:sticky;top:0;z-index:2;background:var(--panel);color:var(--dim);
  text-align:left;font:600 11px var(--sans);letter-spacing:.3px;text-transform:uppercase;
  padding:7px 8px;border-bottom:1px solid var(--line);white-space:nowrap;
  overflow:hidden;text-overflow:ellipsis;
}
tbody td{padding:3px 8px;border-bottom:1px solid var(--line);white-space:nowrap;
  overflow:hidden;text-overflow:ellipsis}

/* ---------- column resizing ---------- */
thead th{position:sticky}
/* The grab area hugs the right edge of the <th>, and its line sits *on* that
   edge — which, with border-collapse, is the column boundary. Drawn a few
   pixels inside it instead, it read as a stray rule crowding the header
   label rather than as the cell border it controls. */
thead th .rz{
  position:absolute;top:0;right:0;width:10px;height:100%;cursor:col-resize;
  z-index:3;user-select:none;touch-action:none;
}
thead th .rz::after{
  content:"";position:absolute;top:5px;bottom:5px;right:0;width:1px;
  background:var(--line);
}
thead th .rz:hover::after,thead th .rz.on::after{
  background:var(--accent);width:2px;right:0;top:0;bottom:0;
}
body.rzing{cursor:col-resize;user-select:none}
body.rzing *{cursor:col-resize !important}

/* Off-screen ruler for double-click auto-fit. Cells are cloned into it and
   the browser is asked how wide they really are — see autoFit(). The wrapper
   is a zero-height clipped strip so nothing shows and nothing scrolls, but it
   is viewport-wide, because a shrink-to-fit table inside a zero-width box
   collapses to its minimum instead of its content width. */
#fitwrap{position:fixed;left:0;top:0;width:100vw;height:0;overflow:hidden;
  visibility:hidden;pointer-events:none;z-index:-1}
#fitmeter{position:absolute;left:0;top:0;table-layout:auto;
  width:max-content;max-width:none}
#fitmeter th,#fitmeter td{position:static;overflow:visible;text-overflow:clip;
  max-width:none;border-bottom:0}
tbody tr{cursor:pointer}
tbody tr:hover{background:var(--panel2)}
tbody tr.sel{background:#4da3ff22;outline:1px solid var(--accent);outline-offset:-1px}
td.num{text-align:right;color:var(--dim)}
td.info{color:var(--dim)}
.arrow{font-weight:700}
.arrow.out{color:var(--out)}
.arrow.in{color:var(--in)}
.pr{display:inline-block;min-width:44px;text-align:center;padding:1px 6px;border-radius:4px;
  font:700 10px var(--sans);letter-spacing:.4px;border:1px solid transparent}
.pr.TCP{color:var(--tcp);background:#4da3ff1a;border-color:#4da3ff33}
.pr.UDP{color:var(--udp);background:#a371f71a;border-color:#a371f733}
.pr.DNS{color:var(--dns);background:#39c5cf1a;border-color:#39c5cf33}
.pr.TLS{color:var(--tls);background:#3fb9501a;border-color:#3fb95033}
.pr.HTTP{color:var(--http);background:#e3b3411a;border-color:#e3b34133}
.pr.ICMP{color:var(--icmp);background:#f0883e1a;border-color:#f0883e33}
.pr.ARP{color:var(--arp);background:#8b97a81a;border-color:#8b97a833}
.pr.SMB2,.pr.SMB{color:var(--smb);background:#db61a21a;border-color:#db61a233}
.pr.QUIC{color:var(--quic);background:#56d4dd1a;border-color:#56d4dd33}
.pr.DHCP{color:var(--udp);background:#a371f71a;border-color:#a371f733}
/* Hidden columns are squeezed to zero width rather than display:none —
   removing a cell from the row shifts every later cell onto the wrong <col>,
   so the colgroup widths and the resize handles end up applying to the
   neighbouring column. The rules themselves are generated into #colhide. */
.colmenu{position:absolute;z-index:40;background:var(--panel);
  border:1px solid var(--line);border-radius:8px;padding:8px 10px;
  box-shadow:0 10px 30px rgba(0,0,0,.4);display:none}
.colmenu.on{display:block}
.colmenu label{display:flex;align-items:center;gap:7px;padding:3px 2px;
  color:var(--dim);font-size:12px;cursor:pointer;white-space:nowrap}
.colmenu label:hover{color:var(--fg)}
.hint{color:var(--faint);font-size:10.5px;margin-top:6px}
.colmenu .hint{color:var(--faint);font-size:10.5px;margin-top:6px;
  padding-top:6px;border-top:1px solid var(--line)}
/* Right-click on a packet row: hide it from view, or keep it out of History. */
.rowmenu{position:fixed;z-index:45;background:var(--panel);
  border:1px solid var(--line);border-radius:8px;padding:4px;
  box-shadow:0 10px 30px rgba(0,0,0,.4);display:none;min-width:220px;max-width:380px}
.rowmenu.on{display:block}
.rowmenu button{display:block;width:100%;text-align:left;border:none;background:none;
  padding:5px 8px;border-radius:5px;font:12px var(--sans);color:var(--fg);
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.rowmenu button:hover,.rowmenu button:focus{background:var(--panel2);color:var(--fg);outline:none}
.rowmenu .sep{height:1px;background:var(--line);margin:4px 2px}
.rowmenu .hint{padding:0 8px 4px;margin:0}
.pr.FTP{color:var(--http);background:#e3b3411a;border-color:#e3b34133}
.pr.ICMPv6{color:var(--icmp);background:#f0883e1a;border-color:#f0883e33}
.pr.IGMP{color:var(--icmp);background:#f0883e1a;border-color:#f0883e33}
/* Infrastructure chatter — present, named, but visually recessive. */
.pr.STP,.pr.LLDP,.pr.CDP,.pr.DTP,.pr.EAPOL,.pr.LLC,.pr.SNAP,.pr.VLAN,
.pr.PPPoE,.pr.RARP,.pr.PTP,.pr.LACP,.pr.WoL,.pr.SRP,.pr.Loop,
.pr.HomePlug,.pr.OSI,.pr.IPX,.pr.NetBIOS{
  color:var(--faint);background:transparent;border-color:var(--line)}
/* A category, not a program name. */
.proc.sys{color:var(--faint);font-style:italic}
.pr.OTHER{color:var(--other);background:#6e76811a;border-color:#6e768133}
.proc{color:var(--fg)}
.host{color:var(--accent)}

/* ---------- timeline view ----------
   The same capture as the table, drawn as one lane per program (or host)
   against time. Its job is rhythm: what checks in every minute, what woke up
   when, what talks at 3 a.m. The table can't show any of that. */
.viewsw{display:inline-flex;flex:0 0 auto}
.viewsw .btn-sm{border-radius:0}
.viewsw .btn-sm:first-child{border-radius:5px 0 0 5px}
.viewsw .btn-sm+.btn-sm{margin-left:-1px}
/* Neighbours overlap by a pixel so their borders merge; the one being
   pointed at (or keyboard-focused) has to sit on top, or the next button
   paints over its right edge and the hover outline looks a pixel short. */
.viewsw .btn-sm:hover,.viewsw .btn-sm:focus-visible{position:relative;z-index:2}
.viewsw .btn-sm:last-child{border-radius:0 5px 5px 0}
.viewsw .btn-sm:only-child{border-radius:5px}
/* The table stays laid out at full width while the timeline is shown, only
   zero height: display:none would report a zero width to the column fitting,
   and rows keep arriving underneath either way. */
body.tlmode #tw{flex:0 0 0;height:0;overflow:hidden}
body.tlmode #colsBtn,body.tlmode #resetCols,body.tlmode #searchAll{display:none !important}
#tlview{flex:1 1 auto;display:flex;flex-direction:column;min-height:0;min-width:0;
  position:relative}
.tlbar{display:flex;align-items:center;gap:10px;padding:6px 14px;flex:0 0 auto;
  flex-wrap:wrap;border-bottom:1px solid var(--line);min-width:0}
.tlbar .legend{margin:0}
.tlnote{color:var(--dim);font-size:11.5px;min-width:0}
.tlnote.warn{color:var(--http)}
/* Axis and lanes share one grid, and both reserve the scrollbar's width, so
   a tick sits exactly above the moment it labels. */
.tlaxis,.tlscroll{display:grid;grid-template-columns:var(--tl-lw,290px) minmax(0,1fr);
  scrollbar-gutter:stable;overflow-x:hidden}
.tlaxis{flex:0 0 auto;overflow-y:hidden;border-bottom:1px solid var(--line);height:22px}
.tlscroll{flex:1 1 auto;overflow-y:auto;min-height:0;align-content:start}
#tlAxis,#tlCanvas{display:block;width:100%}
#tlAxis{height:22px}
#tlLabels{min-width:0}
.ln{display:flex;align-items:center;gap:6px;width:100%;height:26px;padding:0 8px 0 14px;
  border:0;border-radius:0;background:none;
  color:var(--fg);font:12px var(--mono);text-align:left;cursor:pointer;min-width:0}
/* Lanes are told apart by banding, not lines (1.45). A centre line (sent
   above, received below) in the same grey as the line between lanes made
   every lane read as two rows. The canvas bands the same lanes. */
.ln:nth-child(even){background:var(--band)}
.ln:hover,.ln:focus-visible{background:var(--panel2);color:var(--fg);outline:none}
/* The name takes whatever the total and the box leave. A 60% cap cut
   oauthaccountmanager.googleapis.com off at 22 characters beside empty space. */
.ln .nm{flex:0 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ln.sys .nm{color:var(--dim)}
.ln .tot{flex:0 0 auto;margin-left:auto;padding-left:4px;color:var(--faint);font-size:10.5px}
/* The box gives way before the name does: which program it is matters more
   than which host it checks in with, and the box's title has it in full. */
.ln .rg{flex:0 1000 auto;min-width:3.6em;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
  font:700 9.5px var(--sans);color:var(--accent);
  border:1px solid var(--accent);border-radius:3px;padding:0 4px;letter-spacing:.2px}
.ln .rg:hover{background:var(--accent);color:#fff}
/* "(broadcast)", "(no socket)" and the like run on timers by nature, and the
   check-in alert skips them; the box is still true, just not news. */
.ln.sys .rg{opacity:.55}
#tlEmpty{grid-column:1 / -1}
/* Flows (1.46): programs left, hosts right, a band per pair as thick as its
   bytes, the sent part above the received. */
#flview{flex:1 1 auto;display:flex;flex-direction:column;min-height:0;min-width:0;position:relative}
.flwrap{flex:1 1 auto;min-height:0;overflow-y:auto;overflow-x:hidden;position:relative}
#flSvg{display:block;width:100%}
.flb{fill:none;stroke:var(--accent);opacity:.5;cursor:pointer;transition:opacity .08s}
.flb.hit{stroke:transparent;stroke-width:9px;opacity:1}
#flSvg.focus .flb:not(.hit){opacity:.08}
#flSvg.focus .flb.hot:not(.hit){opacity:1}
.fln rect{fill:var(--fg);opacity:.5}
.fln{cursor:pointer;outline:none}
.fln.lump{cursor:default}
.fln.lump rect{opacity:.25}
.fln text{font:12px var(--mono);fill:var(--fg)}
.fln.lump text,.fln.sys text{fill:var(--dim)}
.fln .tot{fill:var(--faint);font-size:10.5px}
.fln:hover .nm,.fln.hot .nm,.fln:focus-visible .nm{text-decoration:underline}
.fln.lump:hover .nm{text-decoration:none}
/* Balance (1.47): a row per program or host, sent left of a centre line and
   received right of it, on one linear scale. */
#blview{flex:1 1 auto;display:flex;flex-direction:column;min-height:0;min-width:0;position:relative}
#blSvg{display:block;width:100%}
.blaxis{stroke:var(--grid);stroke-width:1}
.blb.out{fill:var(--series-out)}
.blb.in{fill:var(--series-in)}
.bln{cursor:pointer;outline:none}
.bln.lump{cursor:default}
.bln .hit{fill:var(--fg);opacity:0}
.bln.hot .hit,.bln:focus-visible .hit{opacity:.07}
.bln text{font:12px var(--mono);fill:var(--fg)}
.bln.lump text,.bln.sys text{fill:var(--dim)}
.bln .tot,.bln .blr{fill:var(--dim);font-size:10.5px}
.bln.hot .nm,.bln:focus-visible .nm{text-decoration:underline}
.bln.lump.hot .nm{text-decoration:none}
/* Kinds (1.48): a row per kind of traffic, its bytes as a bar and its shape
   over the window as a line. Rows and bars are Balance's; the line is one
   ink. */
#kdview{flex:1 1 auto;display:flex;flex-direction:column;min-height:0;min-width:0;position:relative}
#kdSvg{display:block;width:100%}
path.kdt.a{fill:var(--dim);opacity:.22}
path.kdt.l{fill:none;stroke:var(--dim);stroke-width:1.2}
/* Latency (1.49): a row per host, a dot per timed handshake. One ink; a
   connection far slower than the host's usual takes the second hue. */
#laview{flex:1 1 auto;display:flex;flex-direction:column;min-height:0;min-width:0;position:relative}
#laSvg{display:block;width:100%}
circle.lad{fill:var(--series-in);opacity:.8}
circle.lad.slow{fill:var(--series-out);opacity:1}
.bln.all .nm{font-weight:600}
.labase{stroke:var(--grid);stroke-width:1}
/* Lookups (1.50): DNS lookups across the window as bars, answered with
   failed stacked on top, and the names that failed listed under them. */
#lkview{flex:1 1 auto;display:flex;flex-direction:column;min-height:0;min-width:0;position:relative}
#lkSvg{display:block;width:100%}
.lkb.ok{fill:var(--series-in)}
.lkb.bad,.lkc{fill:var(--series-out)}
.lks{fill:var(--fg);opacity:0}
.lks:hover{opacity:.07}
.lkax{font:10.5px var(--mono);fill:var(--faint)}
.lkhd{font:600 10px var(--sans);letter-spacing:.6px;fill:var(--faint);text-transform:uppercase}
.lknone{font:12px var(--sans);fill:var(--dim)}

/* ---------- footer stats ---------- */
footer{
  flex:0 0 auto;display:flex;align-items:center;gap:18px;padding:7px 14px;
  background:var(--panel);border-top:1px solid var(--line);font-size:12px;color:var(--dim);
  flex-wrap:wrap;
}
footer b{color:var(--fg);font-family:var(--mono);font-weight:600}
.kv{display:flex;align-items:center;gap:6px;white-space:nowrap}
#spark{flex:0 0 auto;border:1px solid var(--line);border-radius:4px;background:var(--bg)}

/* Every counter in here is rewritten once a second, and a value that changes
   width shoves everything after it along. Moving the chart to the front stops
   it being shoved; these stop the shoving. Tabular figures fix the digits —
   proportional fonts give "1" less room than "8" — and a min-width sized in
   `ch` against the monospace face reserves room for the longest value each
   counter can reach, so growing from "9 B/s" to "1.2 MB/s" costs no layout. */
footer b{font-variant-numeric:tabular-nums;display:inline-block}
#sPk{min-width:10ch}                 /* 9,999,999 */
#sIn,#sOut{min-width:9ch}            /* 999.9 KB  */
#sRate{min-width:11ch}               /* 999.9 KB/s */
#sAttr{min-width:5ch}                /* 100%      */
#sDrop{min-width:7ch;color:var(--out)}
#dropNote{cursor:help}
#histIface{max-width:190px}
#iface.on,#histIface.on{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent) inset}
#dropNote.dropnow{color:#f0883e}
#dropNote.droppast{color:var(--dim);font-weight:600}

/* ---------- side panel ---------- */
.tabs{display:flex;flex-wrap:wrap;gap:1px;padding:8px 8px 0;
  border-bottom:1px solid var(--line);min-width:0}
/* The strip must take the same number of lines with or without badges, or
   the first badge (clicking a packet) wraps a tab and every pane jumps down a
   row. With badges capped in width (tabCount(), frameBadge()) that holds at
   every panel width, but from opposite sides:
   - 600px panel, one line: the widest badges must still fit its 583px. At
     5px sides they need 557; at the old 10px, even the first badge wrapped.
   - 430 and 360px panels, two lines: the bare strip must NOT fit on one. At
     5px it measures 413 — exactly the 430 panel's room — so it takes 8px
     there, 461. Either margin is kept at 16px+ so a Windows 10 font (plain
     Segoe UI) or another browser's metrics can't tip it; tabs_test checks. */
.tab{padding:6px 8px;border-radius:6px 6px 0 0;color:var(--dim);cursor:pointer;
  font:600 12px var(--sans);border:1px solid transparent;border-bottom:none;
  white-space:nowrap;display:flex;align-items:center;gap:4px}
@media(min-width:1750px){.tab{padding:6px 5px}}
.tab.on{background:var(--panel2);color:var(--fg);border-color:var(--line)}
.tab .n{font:700 10px var(--mono);background:var(--accent);color:#fff;
  border-radius:8px;padding:1px 5px;min-width:16px;text-align:center}
.tab .n:empty,.tab .n.zero{display:none}
.pane{flex:1 1 auto;overflow:auto;padding:12px;display:none;min-height:0}
.pane.on{display:block}
.empty{color:var(--faint);text-align:center;padding:40px 12px;font-size:12px}
h4{margin:0 0 8px;font:600 11px var(--sans);letter-spacing:.5px;text-transform:uppercase;color:var(--dim)}
.sec{margin-bottom:16px}
.sechead{display:flex;justify-content:space-between;align-items:baseline;
  gap:10px;margin-bottom:8px}
.sechead h4{margin:0}
.row{display:flex;justify-content:space-between;gap:10px;padding:3px 0;
  font-family:var(--mono);font-size:11.5px;border-bottom:1px solid var(--line)}
.row span:first-child{color:var(--dim);flex:0 0 auto}
.row span:last-child{text-align:right;word-break:break-all}
.hex{font-family:var(--mono);font-size:11.5px;line-height:1.6;white-space:pre;
  background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:10px;overflow:auto}
.hex .off{color:var(--faint)}
.hex .as{color:var(--dns)}
.bar{height:4px;background:var(--panel2);overflow:hidden;margin-top:3px}
.bar i{display:block;height:100%;background:var(--accent)}
/* ---------- connections ---------- */
.cfilter{display:flex;gap:4px;margin-bottom:8px;flex-wrap:wrap}
.chint{color:var(--dim);font-size:11px;margin:2px 0 10px}

/* Two lines per connection, like Files and Streams. No column widths: the
   identity takes the full panel on line one, the numbers read as a sentence
   underneath. A seven-column table needed ~530px in a 429px panel, which is
   why every earlier revision of this view was shaving percentages. */
.citem{padding:5px 8px;border:1px solid var(--line);border-radius:6px;
  margin-bottom:4px;background:var(--panel2);cursor:pointer}
.citem:hover{border-color:var(--accent)}
.citem.dim{opacity:.62}
.citem .l1{display:flex;align-items:baseline;gap:6px;min-width:0}
.citem .who{font:600 12px/1.35 var(--mono);color:var(--fg);flex:0 1 auto;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:45%}
.citem .ar{color:var(--faint);flex:0 0 auto;font-size:11px}
.citem .peer{font:12px/1.35 var(--mono);color:var(--accent);flex:1 1 auto;min-width:0;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
/* 44, not 52: at 52 a long hostname on the identity line was clipped by a
   couple of pixels, and the identity is what the row is for. The mark scales
   to whatever it is given. */
.citem .spw{flex:0 0 44px;width:44px;line-height:0;align-self:center}
.citem .blk{flex:0 0 auto;margin-left:auto;padding:0 7px;font:600 10px/16px var(--sans);
  border:1px solid var(--line);border-radius:4px;background:none;color:var(--dim);cursor:pointer}
.citem .blk:hover,.citem .blk:focus-visible{border-color:var(--out);color:var(--out)}
.bopt{display:flex;gap:7px;align-items:flex-start;margin:2px 0 8px;font-size:12px;color:var(--fg)}
.bopt input{margin-top:2px}
.berr{color:var(--out);font-size:12px;margin:0 0 8px}
.citem .l2{color:var(--dim);font:11px/1.35 var(--mono);margin-top:2px;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.citem .l2.lx{display:flex;align-items:center;gap:6px;overflow:visible}
.citem .l2 .nums{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis}
.citem .l2 b{color:var(--fg);font-weight:600}
.citem .l2 b.warn{color:var(--out)}
.citem .l2 .sx{color:var(--faint)}
.citem .l2 .dn{color:var(--in)}
.citem .l2 .up{color:var(--out)}

/* The activity mark. One ink, no axis, no labels — it is a mark, not a chart. */
.spk{display:block;width:100%;height:14px}
.spk-fill{fill:var(--dim)}
.spk-base{fill:var(--line)}

.tlist{font-family:var(--mono);font-size:11.5px}
.tlist .t{padding:5px 0;border-bottom:1px solid var(--line)}
.tlist .t .top{display:flex;justify-content:space-between;gap:8px}
.tlist .t .nm{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tlist .t .by{color:var(--dim);flex:0 0 auto}
.io{font-size:10.5px;color:var(--faint);margin-top:2px}
.io .u{color:var(--out)}
.io .d{color:var(--in)}
.err{background:#f8514915;border:1px solid #f8514955;color:#f85149;
  padding:8px 10px;border-radius:6px;font-size:12px;margin:10px 14px}
code.k{color:var(--accent);font-family:var(--mono)}

/* ---------- streams + files lists ---------- */
.item{padding:7px 8px;border:1px solid var(--line);border-radius:6px;margin-bottom:6px;
  cursor:pointer;background:var(--panel2)}
.item:hover{border-color:var(--accent)}
.item .l1{display:flex;justify-content:space-between;gap:8px;align-items:baseline}
.item .nm{font:600 12px var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.item .sz{color:var(--dim);font:11px var(--mono);flex:0 0 auto}
.item .l2{color:var(--faint);font:11px var(--mono);margin-top:3px;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tagx{display:inline-block;font:700 9.5px var(--sans);padding:1px 5px;border-radius:3px;
  letter-spacing:.3px;margin-right:5px;border:1px solid transparent}
.tagx.dl{color:var(--in);background:#3fb9501a;border-color:#3fb95033}
.tagx.up{color:var(--out);background:#f0883e1a;border-color:#f0883e33}
.btn-sm{padding:3px 9px;font:600 11px var(--sans);border-radius:5px;
  background:var(--panel);border:1px solid var(--line);color:var(--fg);cursor:pointer}
/* Not on the active button: `button.on` paints the background accent, and an
   accent foreground on top of it is an invisible label. Hovering the selected
   filter made it look like an empty blue box. */
.btn-sm:not(.on):hover{border-color:var(--accent);color:var(--accent)}
.rowbtns{display:flex;gap:6px;margin-top:6px;flex-wrap:wrap}
/* Muted subjects and the why-it-fired disclosure. */
.mute{display:flex;align-items:center;gap:8px;padding:5px 0;
  border-bottom:1px solid var(--line);font:11.5px var(--mono)}
.mute .s{flex:1 1 auto;min-width:90px;overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap}
/* The subject is the point of the row; the rule name yields space to it
   rather than the other way round, which crushed a host down to "2.". */
.mute .r{color:var(--dim);flex:0 1 auto;min-width:0;font-size:11px;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.why{margin-top:5px;color:var(--dim);font-size:11px}
.why summary{cursor:pointer;color:var(--accent);width:max-content}
.why[open]{padding-bottom:3px}

/* ---------- stream viewer overlay ---------- */
#overlay{position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:50;
  display:none;align-items:center;justify-content:center;padding:24px}
#overlay.on{display:flex}
.modal{background:var(--panel);border:1px solid var(--line);border-radius:10px;
  width:min(1180px,94vw);height:min(860px,90vh);display:flex;flex-direction:column;
  box-shadow:0 24px 60px rgba(0,0,0,.45);overflow:hidden}
.modal header{background:var(--panel2);flex-wrap:wrap}
.modal .body{flex:1 1 auto;overflow:auto;padding:14px;background:var(--bg)}
.convo{font-family:var(--mono);font-size:12px;line-height:1.55;white-space:pre-wrap;
  word-break:break-word;margin:0}
.blk{padding:8px 10px;border-radius:6px;margin-bottom:8px;border-left:3px solid;
  font-family:var(--mono);font-size:12px;line-height:1.55;
  white-space:pre-wrap;word-break:break-word}
.blk.c{border-color:var(--accent);background:#4da3ff0d}
.blk.s{border-color:var(--in);background:#3fb9500d}
.blk .who{font:700 10px var(--sans);letter-spacing:.4px;margin-bottom:5px;opacity:.85}
.blk.c .who{color:var(--accent)}
.blk.s .who{color:var(--in)}
.np{color:var(--faint)}
.modal .meta{color:var(--dim);font:12px var(--mono)}
.warnbar{background:#e3b34115;border:1px solid #e3b34155;color:var(--http);
  padding:6px 10px;border-radius:6px;font-size:12px;margin-bottom:10px}
.previewimg{max-width:100%;border:1px solid var(--line);border-radius:6px;background:#fff}

/* ---------- filter bar ---------- */
#filterbar{display:flex;align-items:center;gap:8px;padding:6px 14px;flex:0 0 auto;
  flex-wrap:wrap;min-width:0;
  background:var(--panel2);border-bottom:1px solid var(--line)}
#filterbar .flabel{color:var(--faint);font:600 10px var(--sans);letter-spacing:.6px;
  text-transform:uppercase}
/* The box stops growing at a readable width so the clear button, which sits
   inside its right end, stays near the text instead of across the screen. */
.findwrap{position:relative;display:flex;flex:1 1 360px;min-width:200px;max-width:640px}
#find{flex:1 1 auto;min-width:0;font-family:var(--mono);font-size:12px;
  background:var(--bg);border:1px solid var(--line);color:var(--fg);
  border-radius:6px;padding:5px 30px 5px 9px;outline:none}
#find:focus{border-color:var(--accent)}
/* A filter in force is visibly in force, even when the box isn't focused. */
.findwrap.active #find{border-color:var(--accent);background:color-mix(in srgb, var(--accent) 9%, var(--bg))}
#find.bad{border-color:#f85149;color:#f85149}
#findClear{position:absolute;right:4px;top:50%;transform:translateY(-50%);
  width:22px;height:20px;padding:0;border:0;border-radius:4px;cursor:pointer;
  background:var(--accent);color:#fff;font:700 11px var(--sans);line-height:20px}
#findClear:hover{filter:brightness(1.15)}
.findwrap:has(#find.bad) #findClear{background:#f85149}
.fcount{color:var(--dim);font:11px var(--mono);white-space:nowrap;min-width:96px;text-align:right}
#fhelpbox{padding:9px 14px;background:var(--panel);border-bottom:1px solid var(--line);
  color:var(--dim);font-size:11.5px;line-height:1.8;flex:0 0 auto}
#fhelpbox b{color:var(--fg);font-size:10.5px;text-transform:uppercase;letter-spacing:.4px;
  margin-right:3px}
#fhelpbox code.k{background:var(--panel2);padding:1px 5px;border-radius:3px;
  border:1px solid var(--line)}

/* ---------- alerts ---------- */
.alert{border:1px solid var(--line);border-left-width:3px;border-radius:6px;
  padding:7px 9px;margin-bottom:6px;background:var(--panel2)}
.alert.high{border-left-color:#f85149;background:#f8514910}
.alert.warn{border-left-color:var(--http);background:#e3b34110}
.alert.info{border-left-color:var(--accent);background:#4da3ff10}
.alert .t{display:flex;justify-content:space-between;gap:8px;align-items:baseline}
.alert .ti{font:600 12px var(--sans)}
.alert.high .ti{color:#f85149}
.alert.warn .ti{color:var(--http)}
.alert.info .ti{color:var(--accent)}
.alert .when{color:var(--faint);font:10.5px var(--mono);flex:0 0 auto}
.alert .d{color:var(--dim);font:11.5px var(--mono);margin-top:3px;line-height:1.5;
  overflow-wrap:anywhere}  /* a program's path has no spaces to wrap at */
.alert .rl{color:var(--faint);font:10px var(--mono);margin-top:3px}
.rulegrid{display:grid;grid-template-columns:1fr;gap:4px;margin-bottom:6px}
.rulegrid label{display:flex;align-items:center;gap:7px;color:var(--dim);
  font-size:11.5px;cursor:pointer}
.rulegrid input[type=number]{width:70px;background:var(--bg);border:1px solid var(--line);
  color:var(--fg);border-radius:4px;padding:2px 5px;font:11px var(--mono)}
.tab .n.high{background:#f85149}
/* Two piles (Task 7 of the alerts overhaul): Needs you cards, each a
   decision, then one folded line per kind of what was only recorded. */
#p-alerts h4 b{color:var(--fg)}
.ncard{border:1px solid var(--line);border-left:3px solid var(--high);border-radius:6px;
  background:var(--panel2);padding:9px 10px;margin-bottom:10px;min-width:0}
.ncard .t{display:flex;justify-content:space-between;gap:8px;align-items:baseline;margin-bottom:6px}
.ncard .ti{font:600 12px var(--sans);color:var(--fg);min-width:0}
.ncard .when{color:var(--faint);font:10.5px var(--mono);flex:0 0 auto}
.ncard .nkv{display:grid;grid-template-columns:72px minmax(0,1fr);gap:3px 8px;
  font-size:11.5px;margin-bottom:7px}
.ncard .nkv>span:nth-child(odd){color:var(--faint)}
.ncard .nkv .m{font:11.5px var(--mono);word-break:break-all;overflow-wrap:anywhere}
.ncard .nkv .mac{font:11.5px var(--mono)}
.ncard .nkv .ls{color:var(--faint);white-space:nowrap}
.ncard .bad{color:var(--high)}
.ncard .talks{border-top:1px solid var(--line);padding-top:5px;margin-bottom:7px}
.ncard .talk{display:flex;justify-content:space-between;gap:8px;padding:1px 0;
  font:11.5px var(--mono)}
.ncard .talk .h{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ncard .talk .n{color:var(--dim);flex:0 0 auto}
.ncard .asof{color:var(--faint);font-size:10.5px;margin-top:2px}
.ncard .nerr{color:var(--high);font-size:11.5px;margin:0 0 6px}
.ncard .rowbtns{margin-top:0}
.ncard .btn-sm.danger{color:var(--high)}
.nquiet{color:var(--dim);font-size:12px;margin-bottom:4px}
/* One line per kind: the label, the count, the first few subjects. */
#p-alerts :is(details.recline,details.fold)>summary{cursor:pointer;list-style:none}
#p-alerts :is(details.recline,details.fold)>summary::-webkit-details-marker{display:none}
details.recline{border-top:1px solid var(--line)}
details.recline:last-child{border-bottom:1px solid var(--line)}
details.recline>summary{display:flex;gap:8px;padding:5px 0;font-size:12px;color:var(--dim);min-width:0}
details.recline>summary .k{flex:0 0 auto;color:var(--fg);font-weight:600}
details.recline>summary .k::before{content:'▸ ';color:var(--faint)}
details.recline[open]>summary .k::before{content:'▾ '}
details.recline>summary .w{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap;font:11.5px var(--mono)}
details.recline>.body{padding:2px 0 6px}
details.fold>summary h4{display:inline}
details.fold>summary h4::before{content:'▸ ';color:var(--faint)}
details.fold[open]>summary h4::before{content:'▾ '}
details.fold>summary .hint{display:inline;margin-left:6px}
details.fold[open]>summary{margin-bottom:8px}
.eday{margin:10px 0 4px}
.eday h5{margin:0 0 4px;font:600 10.5px var(--sans);letter-spacing:.5px;
  text-transform:uppercase;color:var(--faint)}
.alert.needed .tag{font:700 9.5px var(--sans);color:var(--high);margin-right:6px;
  text-transform:uppercase;letter-spacing:.3px}
.trow{display:flex;align-items:flex-start;gap:8px;padding:5px 0;border-bottom:1px solid var(--line);
  font:11.5px var(--mono)}
.trow .p{flex:1 1 auto;min-width:0;overflow-wrap:anywhere}
.trow .p .s{color:var(--faint);font-size:10.5px}

/* ---------- history / charts ----------
   Chart hues are the validated categorical slots 1 and 2, not the green/orange
   used for in/out elsewhere in the app: green vs orange fails deuteranope
   separation on the dark surface (ΔE 5.7, below the floor), while blue vs
   orange clears it comfortably in both modes (ΔE 26.8 dark / 24.7 light).
   Direction is still carried by the ▼/▲ glyphs in the legend and table, so
   identity never rests on colour alone. */
.viz{
  --series-in:  #2a78d6;
  --series-out: #eb6834;
  --grid: #d8dee4;
  --band: rgba(31,35,40,.045);
}
:root:not([data-theme="light"]) .viz{ --series-in:#3987e5; --series-out:#d95926;
  --grid:#242c37; --band:rgba(219,227,238,.055); }
:root[data-theme="dark"] .viz{ --series-in:#3987e5; --series-out:#d95926;
  --grid:#242c37; --band:rgba(219,227,238,.055); }
@media (prefers-color-scheme: dark){
  :root:not([data-theme="light"]) .viz{ --series-in:#3987e5; --series-out:#d95926;
    --grid:#242c37; --band:rgba(219,227,238,.055); }
}

/* Four cards: four across, or two by two, never three and one (1.51.1).
   `auto-fit` with a 96px minimum fitted three in the 429px side panel and
   left Programs alone on a second line. The column's minimum is a quarter of
   the row while the row is at least 472px (four 112px cards and their gaps),
   and half of it below that: the huge product is positive only under 472px,
   which is what switches the min() from nothing to a half. */
.kpirow{display:grid;gap:8px;margin-bottom:14px;
  grid-template-columns:repeat(auto-fit,minmax(
    max(calc(25% - 6px), min(calc(50% - 4px), calc((472px - 100%) * 9999))),1fr))}
.kpi{min-width:0}
.kpi{background:var(--panel2);border:1px solid var(--line);border-radius:7px;
  padding:8px 10px}
.kpi .k{color:var(--dim);font:600 9.5px var(--sans);letter-spacing:.5px;
  text-transform:uppercase}
.kpi .v{font:600 17px/1.25 var(--mono);color:var(--fg);margin-top:3px}
.kpi .s{color:var(--faint);font:10.5px var(--mono);margin-top:1px}

.legend{display:flex;gap:14px;align-items:center;margin:2px 0 8px;
  color:var(--dim);font-size:11.5px}
.legend i{display:inline-block;width:11px;height:11px;border-radius:2px;
  margin-right:5px;vertical-align:-1px}
.chartwrap{position:relative;margin-bottom:6px}
.chartwrap svg{display:block;width:100%;overflow:visible}
.axlbl{fill:var(--faint);font:10px var(--mono)}
.gridline{stroke:var(--grid);stroke-width:1;shape-rendering:crispEdges}
.hitrect{fill:transparent;cursor:pointer}
.hitrect:hover ~ .colgroup rect, .colgroup.hot rect{filter:brightness(1.18)}
.tip{position:absolute;pointer-events:none;z-index:20;background:var(--panel);
  border:1px solid var(--line);border-radius:6px;padding:7px 9px;
  box-shadow:0 6px 18px rgba(0,0,0,.32);font:11.5px var(--mono);
  white-space:nowrap;opacity:0;transition:opacity .08s}
.tip.on{opacity:1}

/* Transient confirmation. Downloads used to happen in complete silence — the
   anchor is clicked, the browser takes over, and nothing in the page changes.
   With the download shelf hidden there is no evidence the click registered, so
   the natural response is to click again and end up with two identical files.
   This cannot live in the status text, which every poll overwrites. */
#flash{
  /* Clear of the footer, which is two lines tall once the protocol badges
     wrap — a confirmation sitting on top of the counters reads as damage. */
  position:fixed;left:50%;bottom:92px;z-index:60;
  transform:translateX(-50%) translateY(6px);
  background:var(--panel);border:1px solid var(--line);border-radius:6px;
  padding:8px 12px;font:12px var(--mono);color:var(--fg);
  box-shadow:0 8px 22px rgba(0,0,0,.35);
  opacity:0;pointer-events:none;transition:opacity .14s,transform .14s;
}
#flash.on{opacity:1;transform:translateX(-50%) translateY(0)}
.tip .th{color:var(--fg);font-weight:600;margin-bottom:4px}
.tip .tr{display:flex;justify-content:space-between;gap:14px;color:var(--dim)}
.tip .tr b{color:var(--fg);font-weight:600}
.tip .sw{display:inline-block;width:10px;height:2px;vertical-align:3px;
  margin-right:5px}
.hbar{display:grid;grid-template-columns:1fr auto;gap:8px;align-items:center;
  padding:3px 0;font:11.5px var(--mono)}
.hbar .nm{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--fg)}
.hbar[data-k]{cursor:pointer;border-radius:3px}
.hbar[data-k]:hover .nm,.hbar[data-k]:focus-visible .nm{text-decoration:underline}
.hbar[data-k] .nm::before{content:"\25B8";display:inline-block;width:12px;color:var(--faint)}
.hbar[data-k][aria-expanded=true] .nm::before{content:"\25BE"}
.hdet{margin:2px 0 8px 12px;padding:6px 0 2px 10px;border-left:2px solid var(--panel2);
  font:11px var(--mono);color:var(--dim)}
.hdet[hidden]{display:none}
/* A program's or host's days, as a lane on the daily chart's own day columns
   (1.51): sent above, received below, one log scale for the section. Every
   other lane is shaded, as on the Timeline, with no line through the middle.
   The name starts where the plot does. */
.hbar.lane{gap:1px 8px;padding:4px 0 2px;border-radius:0}
.hbar.lane.alt{background:var(--band)}
.hbar.lane .nm{margin-left:34px}
.hbar.lane .tot{color:var(--dim);white-space:nowrap;margin-right:8px}
svg.lanes{grid-column:1/-1;display:block;width:100%;overflow:visible}
.lb.in{fill:var(--series-in)}
.lb.out{fill:var(--series-out)}
.lhot{fill:var(--fg);opacity:.1;display:none;pointer-events:none}
svg.lanes.hot .lhot{display:inline}
/* Lanes inside an opened row: pulled back out over the detail's 24px indent,
   so their days still sit under the chart's. */
.hdet svg.lanes{margin-left:-24px;width:calc(100% + 24px)}
.hbar.lane.sub .nm{margin-left:22px}
/* An opened day's lanes sit in its box with nothing to pull back over. */
.dayx .hbar.lane.sub .nm{margin-left:46px}
#cw-daily.picked .colgroup:not(.sel){opacity:.4}
.dayx{margin:4px 0 10px;padding:8px 10px;border:1px solid var(--line);border-radius:4px;
  background:var(--panel)}
.dayx .dayhead{display:flex;align-items:center;gap:8px;font:11.5px var(--mono);color:var(--dim)}
.dayx .dayhead b{color:var(--fg)}
.dayx .dayhead button{margin-left:auto}
.dayx h5{margin:8px 0 3px;font:600 10.5px var(--sans);text-transform:uppercase;
  letter-spacing:.04em;color:var(--faint)}
.dayx .note{color:var(--faint);font:11px var(--mono);margin:3px 0}
/* Talkers: one row per adapter, received drawn up from the middle line and
   sent down, on the row's own scale. */
.adl .t{padding:5px 0 3px}
.adl .t .rate{color:var(--dim);flex:0 0 auto}
.adl svg{display:block;width:100%;height:34px;margin-top:3px}
.adl svg .mid{stroke:var(--line);stroke-width:1;vector-effect:non-scaling-stroke}
.adl .io{color:var(--faint);font-size:10.5px}
.hdet h5{margin:6px 0 3px;font:600 10.5px var(--sans);text-transform:uppercase;
  letter-spacing:.04em;color:var(--faint)}
.hdet h5:first-child{margin-top:0}
.hdet .note{color:var(--faint);margin:3px 0}
.hdet .hr{display:flex;justify-content:space-between;gap:10px;padding:1px 0}
.hdet .hr span:first-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--fg)}
.hdet .hr span:last-child{white-space:nowrap}
.dayrange{display:flex;gap:6px;align-items:center;margin-bottom:10px}
.dayrange button{padding:3px 10px;font:600 11px var(--sans)}
.dayrange button.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.dayrange a{color:var(--faint);font:11px var(--mono)}
#p-history details.more>summary{cursor:pointer;list-style:none}
#p-history details.more>summary::-webkit-details-marker{display:none}
#p-history details.more>summary h4{display:inline}
#p-history details.more>summary h4::before{content:'▸ ';color:var(--faint)}
#p-history details.more[open]>summary h4::before{content:'▾ '}
#p-history details.more>summary .hint{display:inline;margin-left:6px}
/* By program / By host, folded: one line, the names cut short rather than wrapped. */
#p-history details[data-fold]>summary{display:flex;align-items:baseline;white-space:nowrap}
#p-history details[data-fold]>summary h4{flex:none;margin:0}
#p-history details[data-fold]>summary .hint{min-width:0;overflow:hidden;text-overflow:ellipsis;margin-top:0}
#p-history details[data-fold][open]>summary{margin-bottom:8px}
.exrow{align-items:center}
.exrow span:first-child{flex:1 1 auto;color:var(--fg);word-break:break-all}
.exrow .kind{color:var(--faint);font:10.5px var(--sans);margin-left:8px}
.exadd{display:flex;gap:6px;margin-top:8px}
.exadd input{flex:1 1 auto}
</style>
</head>
<body>

<header>
  <div class="brand">
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
      <path d="M3 12h4l3-8 4 16 3-8h4" stroke="#4da3ff"/>
    </svg>
    NetScope
  </div>
  <span class="badge" id="ver">v-</span>
  <span class="badge demo" id="demoBadge" style="display:none">DEMO</span>

  <div class="status"><span class="dot" id="dot"></span><span id="statusText">starting…</span></div>

  <div class="spacer"></div>

  <select id="iface" aria-label="Show adapter" title="Show the packets of one adapter. Every adapter is always captured and recorded; this only narrows the table, the Timeline, Search buffer and Export."></select>
  <input type="text" id="bpf" placeholder="BPF filter — e.g. tcp port 443" size="26"
         title="Capture filter applied at the driver, Wireshark syntax">
  <button id="apply">Apply</button>
  <button id="toggle">Stop</button>
  <button id="clear" class="danger">Clear</button>
  <button id="pause" title="Stop adding new rows to the table. The capture keeps
running and the buffer keeps filling — use Search buffer to see what arrived
while you were paused. Shortcut: space.">Pause</button>
  <label class="chk" title="Keep the newest row in view. Turn it off to read
back through the table while the capture continues."><input type="checkbox"
    id="follow" checked> follow</label>
  <button id="savePcap" title="Save the buffered packets as a .pcap Wireshark can open">Save ↓</button>
  <button id="exportTxt" title="Export packets, connections, History totals or the alert log as CSV or JSON" aria-haspopup="menu">Export ↓</button>
  <button id="openPcap" title="Load a .pcap or .pcapng for offline analysis">Open ↑</button>
  <input type="file" id="pcapFile" accept=".pcap,.pcapng,.cap" style="display:none">
  <button id="theme" title="Toggle theme">◐</button>
</header>

<div id="filterbar">
  <span class="viewsw" role="group" aria-label="View">
    <button id="vTable" class="btn-sm on" aria-pressed="true">Table</button>
    <button id="vTime" class="btn-sm" aria-pressed="false"
            title="One lane per program or host against time: what runs when, and what checks in on a schedule">Timeline</button>
    <button id="vFlow" class="btn-sm" aria-pressed="false"
            title="Programs on the left, hosts on the right, joined by a string for each pair that talked: which program talks to which host">Flows</button>
    <button id="vBal" class="btn-sm" aria-pressed="false"
            title="One row per program or host, bytes sent on the left and received on the right, the biggest sender first: what is uploading">Balance</button>
    <button id="vKind" class="btn-sm" aria-pressed="false"
            title="One row per kind of traffic (web, name lookups, file sharing...), with its bytes and its shape over time">Kinds</button>
    <button id="vLat" class="btn-sm" aria-pressed="false"
            title="How long each host takes to answer a new connection, one dot per connection: is it one site that is slow, or everything">Latency</button>
    <button id="vLook" class="btn-sm" aria-pressed="false"
            title="Name lookups (DNS) over time, the failed ones on top, and the names that failed: a burst of lookups for names that don't exist stands out">Lookups</button>
  </span>
  <span class="flabel">filter</span>
  <span class="findwrap" id="findwrap">
    <input type="text" id="find" spellcheck="false"
           placeholder="proto == QUIC &amp;&amp; process ~ chrome   —   or just type text to search">
    <button id="findClear" title="Clear filter (Esc)" aria-label="Clear filter" style="display:none">✕</button>
  </span>
  <span id="fcount" class="fcount"></span>
  <button id="searchAll" class="btn-sm" style="display:none"
          title="Filter every packet still in the capture buffer, not just the rows loaded here">Search buffer</button>
  <button id="backLive" class="btn-sm" style="display:none">← Live</button>
  <span class="spacer"></span>
  <select id="presets" title="Saved filters"><option value="">presets…</option></select>
  <button id="savePreset" class="btn-sm">Save</button>
  <button id="delPreset" class="btn-sm danger">Del</button>
  <button id="colsBtn" class="btn-sm" title="Choose which columns to show">Columns</button>
  <button id="resetCols" class="btn-sm" style="display:none"
          title="Put the packet-table columns back to their default widths">Reset columns</button>
  <button id="fhelp" class="btn-sm" title="Filter syntax">?</button>
</div>
<style id="colhide"></style>
<div class="colmenu" id="colmenu"></div>
<div class="rowmenu" id="rowmenu" role="menu"></div>
<div id="fhelpbox" style="display:none">
  <b>Fields</b> proto · process · src · dst · ip · host · port · sport · dport ·
  bytes · info · dir · pid · iface · stream · seq
  &nbsp;&nbsp;<b>Operators</b> <code class="k">==</code> <code class="k">!=</code>
  <code class="k">~</code> (contains) <code class="k">!~</code>
  <code class="k">&gt; &gt;= &lt; &lt;=</code>
  &nbsp;&nbsp;<b>Logic</b> <code class="k">&amp;&amp;</code> <code class="k">||</code>
  <code class="k">!</code> and parentheses
  <br>
  <b>Examples</b>
  <code class="k">proto == QUIC</code> ·
  <code class="k">process ~ chrome &amp;&amp; bytes &gt; 1000</code> ·
  <code class="k">!(proto == TLS || proto == QUIC)</code> ·
  <code class="k">port == 445</code> ·
  <code class="k">host ~ wpengine</code> ·
  <code class="k">dir == out &amp;&amp; info ~ POST</code>
  <br>
  Text with no operator is a plain substring search across every column.
</div>

<div id="errBox" class="err" style="display:none"></div>

<main>
  <div id="left">
    <div class="tablewrap" id="tw">
      <table id="ptable">
        <colgroup id="cg">
          <col><col><col><col><col><col><col><col><col><col>
        </colgroup>
        <thead><tr id="hrow">
          <th>#<i class="rz" data-c="0"></i></th>
          <th>Time<i class="rz" data-c="1"></i></th>
          <th class="ifcol">Iface<i class="rz" data-c="2"></i></th>
          <th>Process<i class="rz" data-c="3"></i></th>
          <th><i class="rz" data-c="4"></i></th>
          <th>Source<i class="rz" data-c="5"></i></th>
          <th>Destination<i class="rz" data-c="6"></i></th>
          <th>Proto<i class="rz" data-c="7"></i></th>
          <th>Bytes<i class="rz" data-c="8"></i></th>
          <th>Info</th>
        </tr></thead>
        <tbody id="rows"></tbody>
      </table>
      <div class="empty" id="emptyMsg">Waiting for packets…</div>
    </div>
    <div id="tlview" class="viz" style="display:none">
      <div class="tlbar">
        <span class="viewsw" id="tlWin" role="group" aria-label="Time window">
          <button class="btn-sm" data-w="60">1 min</button><button class="btn-sm" data-w="300">5 min</button><button class="btn-sm" data-w="900">15 min</button><button class="btn-sm" data-w="3600">1 hour</button>
        </span>
        <span class="viewsw" id="tlGroup" role="group" aria-label="One lane per">
          <button class="btn-sm" data-g="process">Programs</button><button class="btn-sm" data-g="host">Hosts</button>
        </span>
        <span class="tlnote" id="tlNote"></span>
        <span class="spacer"></span>
        <div class="legend"><span><i style="background:var(--series-out)"></i>▲ sent</span><span><i style="background:var(--series-in)"></i>▼ received</span></div>
      </div>
      <div class="tlaxis"><span></span><canvas id="tlAxis" height="22"></canvas></div>
      <div class="tlscroll" id="tlScroll">
        <div id="tlLabels"></div><canvas id="tlCanvas"></canvas>
        <div class="empty" id="tlEmpty" style="display:none"></div>
      </div>
      <div class="tip" id="tlTip"></div>
    </div>
    <div id="flview" class="viz" style="display:none">
      <div class="tlbar">
        <span class="viewsw" id="flWin" role="group" aria-label="Time window">
          <button class="btn-sm" data-w="60">1 min</button><button class="btn-sm" data-w="300">5 min</button><button class="btn-sm" data-w="900">15 min</button><button class="btn-sm" data-w="3600">1 hour</button>
        </span>
        <span class="tlnote" id="flNote"></span>
        <span class="spacer"></span>
        <span class="legend">Busier pairs draw heavier · point at one for sent and received</span>
      </div>
      <div class="flwrap" id="flWrap"><svg id="flSvg" role="img" aria-label="Traffic between programs and hosts"></svg>
        <div class="empty" id="flEmpty" style="display:none"></div></div>
      <div class="tip" id="flTip"></div>
    </div>
    <div id="blview" class="viz" style="display:none">
      <div class="tlbar">
        <span class="viewsw" id="blWin" role="group" aria-label="Time window">
          <button class="btn-sm" data-w="60">1 min</button><button class="btn-sm" data-w="300">5 min</button><button class="btn-sm" data-w="900">15 min</button><button class="btn-sm" data-w="3600">1 hour</button>
        </span>
        <span class="viewsw" id="blGroup" role="group" aria-label="One row per">
          <button class="btn-sm" data-g="process">Programs</button><button class="btn-sm" data-g="host">Hosts</button>
        </span>
        <span class="tlnote" id="blNote"></span>
        <span class="spacer"></span>
        <div class="legend"><span><i style="background:var(--series-out)"></i>▲ sent</span><span><i style="background:var(--series-in)"></i>▼ received</span></div>
      </div>
      <div class="flwrap" id="blWrap"><svg id="blSvg" role="img" aria-label="Bytes sent and received, per program or host"></svg>
        <div class="empty" id="blEmpty" style="display:none"></div></div>
      <div class="tip" id="blTip"></div>
    </div>
    <div id="kdview" class="viz" style="display:none">
      <div class="tlbar">
        <span class="viewsw" id="kdWin" role="group" aria-label="Time window">
          <button class="btn-sm" data-w="60">1 min</button><button class="btn-sm" data-w="300">5 min</button><button class="btn-sm" data-w="900">15 min</button><button class="btn-sm" data-w="3600">1 hour</button>
        </span>
        <span class="tlnote" id="kdNote"></span>
        <span class="spacer"></span>
        <div class="legend"><span><i style="background:var(--series-out)"></i>▲ sent</span><span><i style="background:var(--series-in)"></i>▼ received</span></div>
      </div>
      <div class="flwrap" id="kdWrap"><svg id="kdSvg" role="img" aria-label="Bytes per kind of traffic, with each kind's shape over time"></svg>
        <div class="empty" id="kdEmpty" style="display:none"></div></div>
      <div class="tip" id="kdTip"></div>
    </div>
    <div id="laview" class="viz" style="display:none">
      <div class="tlbar">
        <span class="viewsw" id="laWin" role="group" aria-label="Time window">
          <button class="btn-sm" data-w="60">1 min</button><button class="btn-sm" data-w="300">5 min</button><button class="btn-sm" data-w="900">15 min</button><button class="btn-sm" data-w="3600">1 hour</button>
        </span>
        <span class="tlnote" id="laNote"></span>
        <span class="spacer"></span>
        <div class="legend"><span><i style="background:var(--series-in);border-radius:50%"></i>a connection</span><span><i style="background:var(--series-out);border-radius:50%"></i>far slower than usual for the host</span></div>
      </div>
      <div class="flwrap" id="laWrap"><svg id="laSvg" role="img" aria-label="Time to answer a new connection, per host, over time"></svg>
        <div class="empty" id="laEmpty" style="display:none"></div></div>
      <div class="tip" id="laTip"></div>
    </div>
    <div id="lkview" class="viz" style="display:none">
      <div class="tlbar">
        <span class="viewsw" id="lkWin" role="group" aria-label="Time window">
          <button class="btn-sm" data-w="60">1 min</button><button class="btn-sm" data-w="300">5 min</button><button class="btn-sm" data-w="900">15 min</button><button class="btn-sm" data-w="3600">1 hour</button>
        </span>
        <span class="tlnote" id="lkNote"></span>
        <span class="spacer"></span>
        <div class="legend"><span><i style="background:var(--series-in)"></i>answered</span><span><i style="background:var(--series-out)"></i>failed</span></div>
      </div>
      <div class="flwrap" id="lkWrap"><svg id="lkSvg" role="img" aria-label="Name lookups over time, and the names that failed"></svg>
        <div class="empty" id="lkEmpty" style="display:none"></div></div>
      <div class="tip" id="lkTip"></div>
    </div>
    <footer>
      <!-- The chart goes first so nothing upstream of it can move it. It used
           to sit after the counters, and every poll that changed the width of
           "rate" or "named" slid it sideways. -->
      <canvas id="spark" width="240" height="26"></canvas>
      <div class="kv" id="kvPk" title="Packets NetScope has decoded."><span>packets</span><b id="sPk">0</b></div>
      <div class="kv"><span style="color:var(--in)">▼ in</span><b id="sIn">0 B</b></div>
      <div class="kv"><span style="color:var(--out)">▲ out</span><b id="sOut">0 B</b></div>
      <div class="kv"><span>rate</span><b id="sRate">0 B/s</b></div>
      <div class="kv" title="Share of packets tied to a specific program. The rest are kernel, link-layer or broadcast traffic that has no owning process, or a port several programs share at once."><span>named</span><b id="sAttr">—</b></div>
      <div class="kv" id="kvTun" style="display:none" title="The VPN's encrypted copy of tunnelled traffic, as it crossed the physical adapter. Every byte inside the tunnel is on the wire twice; this copy is left out of in, out, rate and the Programs and Hosts lists (as it is from History), and still shown in the packet table."><span>VPN copy</span><b id="sTun">0 B</b></div>
      <div class="kv" id="kvDrop" style="display:none" title="Packets the capture driver received but had to discard because nothing drained its buffer fast enough. Every other number on this page undercounts by roughly this much."><span>dropped</span><b id="sDrop">0</b></div>
      <div class="spacer"></div>
      <div class="kv" id="sProto"></div>
    </footer>
  </div>

  <div id="side">
    <div class="tabs">
      <div class="tab" data-p="detail">Packet <span class="n zero" id="nPkt"></span></div>
      <div class="tab on" data-p="history">History</div>
      <div class="tab" data-p="alerts">Alerts <span class="n zero" id="nAlerts"></span></div>
      <div class="tab" data-p="files">Files <span class="n zero" id="nFiles"></span></div>
      <div class="tab" data-p="conns" title="What is open right now, per program">Connections</div>
      <div class="tab" data-p="streams">Streams</div>
      <div class="tab" data-p="dhcp">DHCP <span class="n zero" id="nDhcp"></span></div>
      <div class="tab" data-p="talkers">Talkers</div>
    </div>
    <div class="pane" id="p-detail"><div class="empty">Click a packet to inspect it.</div></div>
    <div class="pane viz on" id="p-history"><div class="empty">Loading history…</div></div>
    <div class="pane" id="p-alerts"><div class="empty">No alerts.</div></div>
    <div class="pane" id="p-files"><div class="empty">No files rebuilt yet.</div></div>
    <div class="pane" id="p-conns"><div class="empty">Loading connections…</div></div>
    <div class="pane" id="p-streams"><div class="empty">No TCP connections yet.</div></div>
    <div class="pane" id="p-dhcp"><div class="empty">No DHCP leases seen yet.</div></div>
    <div class="pane" id="p-talkers"><div class="empty">No traffic yet.</div></div>
  </div>
</main>

<div id="overlay">
  <div class="modal">
    <header>
      <div class="brand" style="font-size:13px">Follow stream <span id="mId"></span></div>
      <div class="meta" id="mMeta"></div>
      <div class="spacer"></div>
      <button id="mText" class="on">Text</button>
      <button id="mStr" title="Readable strings, including UTF-16 (Windows protocols)">Strings</button>
      <button id="mHex">Hex</button>
      <button id="mClose" class="danger">Close</button>
    </header>
    <div class="body" id="mBody"></div>
  </div>
</div>

<div id="flash" role="status" aria-live="polite"></div>

<div id="fitwrap" aria-hidden="true">
  <table id="fitmeter"><thead><tr id="fithead"></tr></thead>
  <tbody id="fitbody"></tbody></table>
</div>

<script>
const TOKEN = new URLSearchParams(location.search).get('t') || '';
const MAX_ROWS = 2500;
let lastSeq = 0, selected = null, paused = false, lastStats = null, lastStatus = null;
let prevTotals = null, prevTime = 0;

const $ = id => document.getElementById(id);
const api = (p, o) => fetch(p + (p.includes('?') ? '&' : '?') + 't=' + encodeURIComponent(TOKEN), o);

function hb(n){
  const u=['B','KB','MB','GB','TB']; let i=0; n=Number(n)||0;
  while(Math.abs(n)>=1024 && i<u.length-1){n/=1024;i++;}
  return (i===0? n.toFixed(0) : n.toFixed(1)) + ' ' + u[i];
}
const esc = s => String(s==null?'':s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));

/* ---------------- packet table ---------------- */

/* ================= resizable columns =================
   Fixed table layout means a column that is too narrow clips its text rather
   than widening the table. That is the right default — it keeps Info on
   screen — but only if you can then size the columns yourself. Drag a border
   to resize, double-click one to fit the column to its content, and the
   widths are remembered. Widen past the window and the table scrolls. */

const NCOLS = 10;
// Two of these floors are set by chrome, not by text. Proto holds a badge with
// its own min-width, padding and border, and the cell adds 8px each side —
// under ~74 the squeeze in applyCols() clipped the chip itself, which reads as
// broken in a way ellipsised text does not. Direction holds a single arrow
// whose 16px of side padding left the glyph no room at 22.
const COL_MIN = [34, 56, 60, 60, 26, 70, 70, 74, 44, 90];
// Time's default was 88px for a 12-character hh:mm:ss.mmm stamp that needs
// ~103 — the timestamp shipped ellipsised until you resized the column.
const COL_DEF = [52, 108, 96, 130, 30, 150, 190, 74, 62, 0];  // 0 = take the rest
const INFO_COL = 9;
let colW = null, colCustom = false;

function loadCols(){
  try {
    const s = JSON.parse(localStorage.getItem('netscope-cols') || 'null');
    if (s && Array.isArray(s.w) && s.w.length === NCOLS){ colW = s.w; colCustom = !!s.custom; }
  } catch(e){}
  if (!colW) colW = COL_DEF.slice();
}
function saveCols(){
  try { localStorage.setItem('netscope-cols',
        JSON.stringify({w: colW, custom: colCustom})); } catch(e){}
}

/* The Interface column only earns its space when more than one adapter is
   being captured — with a single interface every row would say the same
   thing. */
/* Which columns you have chosen to hide. Every width calculation has to
   agree about ignoring them — when only maxWidthFor() forgot, the clamp came
   out a column too tight and the first pixel of a drag snapped backwards. */
const COL_NAMES = ['#','Time','Iface','Process','Direction','Source',
                   'Destination','Proto','Bytes','Info'];
let hiddenCols = new Set();

function colHidden(i){ return hiddenCols.has(i); }

function applyColVis(){
  const rules = [...hiddenCols].map(i => {
    const n = i + 1;
    return '#ptable tr > :nth-child('+n+'){padding-left:0;padding-right:0;' +
           'border-left:0;border-right:0;overflow:hidden;white-space:nowrap}' +
           '#ptable tr > :nth-child('+n+') .rz{display:none}';
  }).join('\n');
  $('colhide').textContent = rules;
  applyCols();
}

function saveColVis(){
  try { localStorage.setItem('netscope-colhide',
        JSON.stringify([...hiddenCols])); } catch(e){}
}
function loadColVis(){
  try {
    const v = JSON.parse(localStorage.getItem('netscope-colhide') || '[]');
    if (Array.isArray(v)) hiddenCols = new Set(v.filter(i => i !== INFO_COL));
  } catch(e){}
}

function buildColMenu(){
  const m = $('colmenu');
  m.innerHTML = COL_NAMES.map((n,i) => i === INFO_COL ? '' :
    '<label><input type="checkbox" data-col="'+i+'"'+
    (hiddenCols.has(i) ? '' : ' checked')+'> '+esc(n)+'</label>').join('') +
    '<div class="hint">Info always stays — it takes the leftover width.</div>';
  m.querySelectorAll('[data-col]').forEach(cb => cb.onchange = () => {
    const i = Number(cb.dataset.col);
    if (cb.checked) hiddenCols.delete(i); else hiddenCols.add(i);
    applyColVis(); saveColVis();
  });
}

function applyCols(){
  const cg = $('cg'), tw = $('tw');
  if (!cg) return;
  const cols = cg.children;
  const avail = tw.clientWidth || 900;
  const w = colW.slice();

  const skip = i => i === INFO_COL || colHidden(i);

  let others = 0, minOthers = 0;
  for (let i=0;i<NCOLS;i++) if (!skip(i)){ others += w[i]; minOthers += COL_MIN[i]; }

  // Whatever the widths are — defaults or yours — squeeze them proportionally
  // if they would not fit. Applied to the local copy only, so shrinking the
  // window never destroys the widths you chose; widen it again and they come
  // straight back.
  const target = avail - COL_MIN[INFO_COL] - 2;
  if (others > target && others > minOthers){
    const scale = Math.max(0, target - minOthers) / (others - minOthers);
    others = 0;
    for (let i=0;i<NCOLS;i++) if (!skip(i)){
      w[i] = Math.max(COL_MIN[i], Math.round(COL_MIN[i] + (w[i]-COL_MIN[i]) * scale));
      others += w[i];
    }
  }

  // Info always absorbs the remainder, so the table fits the window and never
  // scrolls sideways. Horizontal scroll is what hid the Info column in the
  // first place; there is no case that needs it, because widening any column
  // simply takes room from Info and the drag is clamped before Info runs out.
  w[INFO_COL] = Math.max(COL_MIN[INFO_COL], avail - others - 2);

  for (let i=0;i<NCOLS;i++){
    if (colHidden(i)){ cols[i].style.width = '0px'; continue; }
    cols[i].style.width = Math.max(COL_MIN[i], w[i] || COL_MIN[i]) + 'px';
  }
  // Always 100%, never a pixel width. A pixel width is a measurement taken at
  // one moment, and the container's usable width changes on its own — most
  // obviously when the vertical scrollbar appears as rows fill. That is how a
  // horizontal scrollbar came back after a refresh but vanished after a
  // resize. With table-layout:fixed the browser scales the columns down if
  // they ask for more than 100%, so the cells always fit.
  $('ptable').style.width = '100%';
  $('resetCols').style.display = colCustom ? '' : 'none';
}

/* Double-click auto-fit: measure by rendering, not by guessing.
   The old version measured the cell's text with a canvas in one font, then
   added a flat 20px for the padding. That is wrong wherever a cell is not
   plain text in that font — the Proto cell holds a badge with its own 10px
   sans face, letter-spacing, 6px padding and a 1px border, so the estimate
   came out short and the column still truncated after a double-click.
   Instead the sampled cells are cloned into a hidden one-column table with
   table-layout:auto and no clipping, and the browser reports the width that
   shows every one of them, chrome and padding included. */
function autoFit(idx){
  freezeCols();
  const head = $('fithead'), body = $('fitbody');
  head.textContent = ''; body.textContent = '';

  const th = $('hrow').children[idx].cloneNode(true);
  th.querySelectorAll('.rz').forEach(n => n.remove());
  head.appendChild(th);

  const rows = $('rows').children;
  const step = Math.max(1, Math.ceil(rows.length / 300));    // sample big tables
  const frag = document.createDocumentFragment();
  for (let i=0;i<rows.length;i+=step){
    const cell = rows[i].children[idx];
    if (!cell) continue;
    if ((cell.textContent || '').length > 200) continue;     // outlier Info text
    const tr = document.createElement('tr');
    tr.appendChild(cell.cloneNode(true));
    frag.appendChild(tr);
  }
  body.appendChild(frag);

  // +3 covers sub-pixel rounding; the header label may sit under the grab
  // area, which is transparent, so the handle costs no width of its own.
  const px = Math.ceil($('fitmeter').getBoundingClientRect().width) + 3;
  head.textContent = ''; body.textContent = '';

  colW[idx] = Math.min(maxWidthFor(idx), Math.max(COL_MIN[idx], px));
  colCustom = true;
  applyCols(); saveCols();
}

/* Read the widths actually on screen. `colW` may still hold the un-fitted
   defaults (Info is stored as 0, meaning "take the rest"), so switching to
   custom mode without snapshotting first made every column jump the instant
   a drag began. Measured from the <th>s, not the <col>s — a <col> has no box
   in some browsers. */
function freezeCols(){
  const ths = $('hrow').children;
  for (let i=0;i<NCOLS;i++){
    if (colHidden(i)) continue;          // keep its remembered width for later
    const px = Math.round(ths[i].getBoundingClientRect().width);
    if (px > 0) colW[i] = px;
  }
}

let rzDrag = null, rzPending = false;
document.addEventListener('pointerdown', e => {
  const h = e.target.closest ? e.target.closest('.rz') : null;
  if (!h) return;
  const idx = Number(h.dataset.c);
  freezeCols();
  rzDrag = {idx, x: e.clientX, start: colW[idx]};
  h.classList.add('on');
  try { h.setPointerCapture(e.pointerId); } catch (err) {}
  document.body.classList.add('rzing');
  e.preventDefault();
});
/* How wide this column may get before Info would drop below its minimum.
   Clamping here is what keeps the table inside the window: the border stops
   instead of a scrollbar appearing. */
function maxWidthFor(idx){
  const avail = $('tw').clientWidth || 900;
  let otherFixed = 0;
  for (let i=0;i<NCOLS;i++)
    if (i !== idx && i !== INFO_COL && !colHidden(i)) otherFixed += colW[i];
  return Math.max(COL_MIN[idx], avail - otherFixed - COL_MIN[INFO_COL] - 2);
}

document.addEventListener('pointermove', e => {
  if (!rzDrag) return;
  rzDrag.px = Math.min(maxWidthFor(rzDrag.idx),
                       Math.max(COL_MIN[rzDrag.idx],
                                rzDrag.start + (e.clientX - rzDrag.x)));
  if (rzPending) return;
  rzPending = true;
  requestAnimationFrame(() => {          // one relayout per frame, not per event
    rzPending = false;
    if (!rzDrag) return;
    colW[rzDrag.idx] = Math.round(rzDrag.px);
    colCustom = true;
    applyCols();
  });
});
document.addEventListener('pointerup', () => {
  if (!rzDrag) return;
  document.querySelectorAll('.rz.on').forEach(h => h.classList.remove('on'));
  document.body.classList.remove('rzing');
  rzDrag = null;
  saveCols();
});
document.addEventListener('dblclick', e => {
  const h = e.target.closest ? e.target.closest('.rz') : null;
  if (!h) return;
  autoFit(Number(h.dataset.c));
  e.preventDefault();
});
let _fitPending = false;
function refit(){
  if (_fitPending) return;
  _fitPending = true;
  requestAnimationFrame(() => { _fitPending = false; applyCols(); });
}
window.addEventListener('resize', refit);
window.addEventListener('load', refit);
if (document.fonts && document.fonts.ready) document.fonts.ready.then(refit);
// The container's width changes on its own: when the vertical scrollbar
// appears as rows fill, when the side panel resizes, when tabs wrap.
try { new ResizeObserver(refit).observe($('tw')); } catch (e) {}
try { new ResizeObserver(refit).observe($('side')); } catch (e) {}

const records = new Map();       // seq -> packet record, for the display filter

function addRow(p){
  p._hay = ((p.process||'')+' '+(p.rhost||'')+' '+(p.src||'')+' '+(p.dst||'')+' '+
            (p.proto||'')+' '+(p.info||'')+' '+(p.sport||'')+' '+(p.dport||'')+' '+
            (p.iface||'')).toLowerCase();
  records.set(p.seq, p);
  noteIface(p.iface);
  const tr = document.createElement('tr');
  tr.dataset.seq = p.seq;
  const sp = p.sport!=null ? ':'+p.sport : '';
  const dp = p.dport!=null ? ':'+p.dport : '';
  const dstLabel = p.rhost && p.dir==='out' ? p.rhost+dp : p.dst+dp;
  const srcLabel = p.rhost && p.dir==='in'  ? p.rhost+sp : p.src+sp;
  tr.innerHTML =
    '<td class="num">'+p.seq+'</td>'+
    '<td>'+esc(p.time)+'</td>'+
    '<td class="ifcol" title="'+esc(p.iface||'')+'">'+esc(p.iface||'')+'</td>'+
    '<td class="proc'+(/^\(/.test(p.process||'')?' sys':'')+'" title="'+
      esc(p.process)+(p.pid?' ('+p.pid+')':'')+'">'+esc(p.process)+'</td>'+
    '<td class="arrow '+p.dir+'">'+(p.dir==='out'?'▲':'▼')+'</td>'+
    '<td'+(p.rhost&&p.dir==='in'?' class="host"':'')+' title="'+esc(srcLabel)+'">'+esc(srcLabel)+'</td>'+
    '<td'+(p.rhost&&p.dir==='out'?' class="host"':'')+' title="'+esc(dstLabel)+'">'+esc(dstLabel)+'</td>'+
    '<td><span class="pr '+esc(p.proto)+'">'+esc(p.proto)+'</span></td>'+
    '<td class="num">'+p.length+'</td>'+
    '<td class="info" title="'+esc(p.info)+'">'+esc(p.info)+'</td>';
  tr.onclick = () => { select(p.seq, tr); showTab('detail'); };
  return tr;
}

/* ================= display filter =================
   A small expression language over captured packets. Parsed once on every
   edit into a predicate, then run against each row's record — so it filters
   what is already on screen and everything that arrives afterwards, without
   touching the capture itself. */

const FIELDS = {
  proto:   r => r.proto,
  process: r => r.process,  proc: r => r.process,
  src:     r => r.src,      dst:  r => r.dst,
  ip:      r => [r.src, r.dst],
  host:    r => r.rhost,    rhost: r => r.rhost,
  port:    r => [r.sport, r.dport],
  sport:   r => r.sport,    dport: r => r.dport,
  bytes:   r => r.length,   len:   r => r.length,
  payload: r => r.payload_len,
  info:    r => r.info,     dir:   r => r.dir,
  pid:     r => r.pid,      stream: r => r.stream,  seq: r => r.seq,
  iface:   r => r.iface,    nic:   r => r.iface,
};

function tokenize(s){
  const out = [];
  const re = /\s*(\(|\)|&&|\|\||\band\b|\bor\b|!~|!=|>=|<=|==|=|~|!|>|<|"[^"]*"|'[^']*'|[^\s()!=<>~|&]+)/giy;
  let m;
  while ((m = re.exec(s)) !== null){
    if (re.lastIndex === m.index) break;
    out.push(m[1]);
    if (re.lastIndex >= s.length) break;
  }
  return out;
}

function parseFilter(text){
  const toks = tokenize(text);
  let i = 0;
  const peek = () => toks[i];
  const eat  = () => toks[i++];
  const isOp = t => ['==','!=','=','~','!~','>','>=','<','<='].includes(t);

  function value(raw){
    if (raw == null) return '';
    if ((raw[0] === '"' && raw.endsWith('"')) || (raw[0] === "'" && raw.endsWith("'")))
      return raw.slice(1,-1);
    return raw;
  }

  function compare(getter, op, want){
    const num = Number(want);
    const isNum = want !== '' && !isNaN(num);
    const w = String(want).toLowerCase();
    return r => {
      let vals = getter(r);
      if (!Array.isArray(vals)) vals = [vals];
      for (let v of vals){
        if (v == null) v = '';
        if (isNum && typeof v === 'number'){
          if (op === '>'  && v >  num) return true;
          if (op === '>=' && v >= num) return true;
          if (op === '<'  && v <  num) return true;
          if (op === '<=' && v <= num) return true;
          if ((op === '==' || op === '=') && v === num) return true;
          if (op === '!=' && v !== num) return false;
          continue;
        }
        const sv = String(v).toLowerCase();
        if (op === '~')  { if (sv.includes(w)) return true; continue; }
        if (op === '!~') { if (sv.includes(w)) return false; continue; }
        if (op === '==' || op === '=') { if (sv === w) return true; continue; }
        if (op === '!=') { if (sv === w) return false; continue; }
      }
      return op === '!=' || op === '!~';
    };
  }

  function primary(){
    const t = peek();
    if (t === undefined) throw new Error('unexpected end of filter');
    if (t === '('){ eat(); const e = orExpr();
      if (peek() !== ')') throw new Error('missing )'); eat(); return e; }
    if (t === '!'){ eat(); const e = primary(); return r => !e(r); }
    const word = eat();
    const key = word.toLowerCase();
    if (FIELDS[key] && isOp(peek())){
      const op = eat();
      const want = value(eat());
      if (want === undefined) throw new Error('missing value after ' + op);
      return compare(FIELDS[key], op, want);
    }
    // A bare word is a substring search across the whole row.
    const w = value(word).toLowerCase();
    return r => (r._hay || '').includes(w);
  }

  function andExpr(){
    let left = primary();
    while (peek() === '&&' || (peek() || '').toLowerCase() === 'and'){
      eat(); const right = primary();
      const l = left; left = r => l(r) && right(r);
    }
    return left;
  }
  function orExpr(){
    let left = andExpr();
    while (peek() === '||' || (peek() || '').toLowerCase() === 'or'){
      eat(); const right = andExpr();
      const l = left; left = r => l(r) || right(r);
    }
    return left;
  }

  const fn = orExpr();
  if (i < toks.length) throw new Error('unexpected "' + toks[i] + '"');
  return fn;
}

let filterFn = null, filterError = null;

function applyFind(){
  const text = $('find').value.trim();
  const box = $('find');
  $('findClear').style.display = text ? '' : 'none';
  $('findwrap').classList.toggle('active', !!text);
  if (bufferMode) backToLive();
  if (!text){
    filterFn = null; filterError = null;
    box.classList.remove('bad');
    $('searchAll').style.display = 'none';
  } else {
    try {
      filterFn = parseFilter(text);
      filterError = null;
      box.classList.remove('bad');
    } catch (e){
      // Keep the last good filter applied and say what's wrong, rather than
      // silently showing everything while the user is mid-expression.
      filterError = e.message;
      box.classList.add('bad');
      $('fcount').textContent = e.message;
      return;
    }
  }
  refilter();
}

function refilter(){
  let shown = 0, total = 0;
  for (const tr of $('rows').children){
    total++;
    const rec = records.get(Number(tr.dataset.seq));
    const hit = rec ? rowVisible(rec) : true;
    tr.style.display = hit ? '' : 'none';
    if (hit) shown++;
  }
  const narrowed = filterFn || ifaceTab;
  $('fcount').textContent = narrowed ? shown + ' of ' + total : total + ' packets';
  $('emptyMsg').style.display = shown ? 'none' : 'block';
  $('emptyMsg').textContent = narrowed ? 'No packets match this filter.' : 'Waiting for packets…';
  tlDraw();
}

/* ---------------- adapter filter ----------------
   The header dropdown narrows the view to one adapter, the same way the
   filter box does (and the two combine). It never changes what is captured:
   every adapter is captured and recorded all the time. It used to choose
   the capture adapter, which read as a filter, and the other adapters went
   unrecorded for as long as it was left on one. While it is narrowing, it
   is outlined (and shows the adapter's name) and the count beside the filter
   box reads "N of M". A note in the status line too wrapped the header. */
let ifaceTab = '';
const seenIfaces = new Set();

function noteIface(name){
  if (!name || seenIfaces.has(name)) return;
  seenIfaces.add(name);
  renderIfaceOptions();
}

function rowVisible(rec){
  if (ifaceTab && rec.iface !== ifaceTab) return false;
  if (!filterFn) return true;
  try { return !!filterFn(rec); } catch(e){ return false; }
}

function updateCount(){
  if (bufferMode) return;
  if (filterError){ $('fcount').textContent = filterError; return; }
  const rows = $('rows').children;
  if (!filterFn && !ifaceTab){ $('fcount').textContent = rows.length + ' packets'; return; }
  let shown = 0;
  for (const tr of rows) if (tr.style.display !== 'none') shown++;
  $('fcount').textContent = shown + ' of ' + rows.length;
  // Offer the wider search when the buffer holds more than the browser does.
  const buffered = (lastStatus && lastStatus.packets) || 0;
  $('searchAll').style.display = (buffered > rows.length) ? '' : 'none';
}

/* ---------------- search the whole capture buffer ----------------
   The live table holds at most MAX_ROWS; the capture ring holds far more.
   Filtering only what the browser has loaded quietly misses packets that are
   still captured — which is how a QUIC handshake can be in the buffer and
   unfindable. This pulls the ring down and filters all of it. */

let bufferMode = false;

async function searchBuffer(){
  if (!filterFn) return;
  $('fcount').textContent = 'searching…';
  try {
    const d = await (await api('/api/buffer')).json();
    const hits = d.packets.filter(p => {
      p._hay = ((p.process||'')+' '+(p.rhost||'')+' '+(p.src||'')+' '+(p.dst||'')+' '+
                (p.proto||'')+' '+(p.info||'')+' '+(p.sport||'')+' '+(p.dport||'')+' '+
            (p.iface||'')).toLowerCase();
      return rowVisible(p);
    });
    bufferMode = true;
    setPaused(true);           // keep the Pause button honest about the state
    const tb = $('rows');
    tb.innerHTML = ''; records.clear();
    const frag = document.createDocumentFragment();
    for (const p of hits.slice(-MAX_ROWS)) frag.appendChild(addRow(p));
    tb.appendChild(frag);
    $('emptyMsg').style.display = hits.length ? 'none' : 'block';
    $('emptyMsg').textContent = 'No packets in the buffer match this filter.';
    $('fcount').textContent = hits.length.toLocaleString() + ' of ' +
      d.count.toLocaleString() + ' buffered' +
      (hits.length > MAX_ROWS ? ' (showing last ' + MAX_ROWS + ')' : '');
    $('searchAll').style.display = 'none';
    $('backLive').style.display = '';
    $('tw').scrollTop = $('tw').scrollHeight;
  } catch (e){
    $('fcount').textContent = 'buffer search failed';
  }
}

function backToLive(){
  bufferMode = false;
  setPaused(false);
  $('backLive').style.display = 'none';
  $('rows').innerHTML = ''; records.clear();
  lastSeq = 0;
  poll();
}

$('searchAll').onclick = searchBuffer;
$('backLive').onclick = backToLive;

/* ---------------- saved presets ---------------- */

function loadPresets(){
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem('netscope-presets') || '{}'); } catch(e){}
  const sel = $('presets');
  sel.innerHTML = '<option value="">presets…</option>' +
    Object.keys(saved).sort().map(k =>
      '<option value="'+esc(k)+'">'+esc(k)+'</option>').join('');
  return saved;
}
$('presets').onchange = () => {
  const saved = loadPresets();
  const k = $('presets').value;
  if (k && saved[k]){ $('find').value = saved[k]; applyFind(); }
};
$('savePreset').onclick = () => {
  const expr = $('find').value.trim();
  if (!expr) return;
  const name = prompt('Save this filter as:', expr.slice(0, 28));
  if (!name) return;
  const saved = loadPresets(); saved[name] = expr;
  try { localStorage.setItem('netscope-presets', JSON.stringify(saved)); } catch(e){}
  loadPresets(); $('presets').value = name;
};
$('delPreset').onclick = () => {
  const k = $('presets').value;
  if (!k) return;
  const saved = loadPresets(); delete saved[k];
  try { localStorage.setItem('netscope-presets', JSON.stringify(saved)); } catch(e){}
  loadPresets();
};
$('fhelp').onclick = () => {
  const b = $('fhelpbox');
  b.style.display = b.style.display === 'none' ? 'block' : 'none';
};

/* Tab badges have to stay narrow, or a badge can wrap the tab strip (see
   .tab). Counts past 99 read "99+"; frame numbers stay exact to 9999 and then
   abbreviate — the Packet pane's header has the exact frame, and both badges
   carry the exact value as a tooltip. */
function tabCount(el, n){
  el.textContent = !n ? '' : (n > 99 ? '99+' : String(n));
  el.title = n > 99 ? String(n) : '';
  el.classList.toggle('zero', !n);
}
function frameBadge(seq){
  if (seq < 10000) return '#' + seq;
  if (seq < 1e6) return '#' + Math.floor(seq / 1000) + 'k';
  if (seq < 1e8) return '#' + (Math.floor(seq / 1e5) / 10) + 'M';
  return '#' + Math.floor(seq / 1e6) + 'M';
}

function select(seq, tr){
  selected = seq;
  for (const r of $('rows').children) r.classList.toggle('sel', r === tr);
  // Doesn't switch tabs itself; a click on a row or a Timeline lane does
  // (1.38: staying on History made a click look like it did nothing). The
  // Packet tab's badge shows the frame number either way.
  const b = $('nPkt');
  b.textContent = frameBadge(seq);
  b.title = 'frame ' + seq;
  b.classList.remove('zero');
  api('/api/packet?seq='+seq).then(r=>r.json()).then(renderDetail).catch(()=>{});
}

/* ---------------- row menu ----------------
   Right-click a packet to hide its program, host or address. Hiding writes
   a clause into the display filter rather than into a hidden list of its
   own, so what is hidden is always on screen in the filter box and undone by
   editing it — a monitor that silently hides things is where the one packet
   that mattered goes unseen. The last items keep a program or host out of
   History, which is a setting of its own (History tab, Not recorded). */
function hideClause(field, value){ addClause(field, '!=', value); }
function addClause(field, op, value){
  const text = $('find').value.trim();
  const clause = field + ' ' + op + ' "' + value + '"';
  // && binds tighter than ||, so an expression with an || is wrapped first.
  const base = /\|\||\bor\b/i.test(text) ? '(' + text + ')' : text;
  $('find').value = text ? base + ' && ' + clause : clause;
  $('find').dispatchEvent(new Event('input'));
}

let rowMenuFrom = null;
function closeRowMenu(){
  const m = $('rowmenu');
  if (!m.classList.contains('on')) return;
  m.classList.remove('on');
  if (rowMenuFrom && document.contains(rowMenuFrom) && rowMenuFrom.focus)
    rowMenuFrom.focus({preventScroll: true});
  rowMenuFrom = null;
}

function openRowMenu(rec, x, y){
  const hide = [], keep = [];
  const remote = rec.dir === 'out' ? rec.dst : rec.src;
  const proc = rec.process && rec.process !== '-' ? rec.process : '';
  if (proc)      hide.push(['Hide program ' + proc, () => hideClause('process', proc)]);
  if (rec.rhost) hide.push(['Hide host ' + rec.rhost, () => hideClause('host', rec.rhost)]);
  if (remote)    hide.push(['Hide address ' + remote, () => hideClause('ip', remote)]);
  if (!hide.length) return;
  // Only a real program name: "(System)" and the like are Windows' own
  // stand-ins, not something anyone means to stop recording.
  if (proc && !/^\(/.test(proc))
    keep.push(['Don\'t record ' + proc + ' in History', () => addExclusion('program', proc)]);
  const host = rec.rhost || remote;
  if (host) keep.push(['Don\'t record ' + host + ' in History', () => addExclusion('host', host)]);
  // A packet's port is only the server's when this machine sent it.
  const blk = blockItems({
    addr: rec.dir === 'out' || rec.dir === 'in' ? remote : '',
    port: rec.dir === 'out' && /^(tcp|udp)$/i.test(rec.transport || '') ? rec.dport : 0,
    proto: rec.transport, pid: rec.pid, process: proc, host: rec.rhost});
  showRowMenu(hide.concat(keep.length ? [null] : [], keep, blk.length ? [null] : [], blk),
              'Hiding edits the filter box; clear it to show them again.', x, y);
}

function showRowMenu(list, hint, x, y){
  const m = $('rowmenu');
  m.innerHTML = list.map((it, i) => it
    ? '<button role="menuitem" data-i="' + i + '" title="' + esc(it[0]) + '">' + esc(it[0]) + '</button>'
    : '<div class="sep"></div>').join('') +
    '<div class="hint">' + esc(hint) + '</div>';
  m.querySelectorAll('button').forEach(b => b.onclick = e => {
    e.stopPropagation();
    const fn = list[Number(b.dataset.i)][1];
    closeRowMenu();
    fn();
  });
  rowMenuFrom = document.activeElement;
  m.classList.add('on');
  const w = m.offsetWidth, h = m.offsetHeight;
  m.style.left = Math.max(4, Math.min(window.innerWidth - w - 4, x)) + 'px';
  m.style.top  = Math.max(4, Math.min(window.innerHeight - h - 4, y)) + 'px';
  m.querySelector('button').focus();
}

$('rows').addEventListener('contextmenu', e => {
  const tr = e.target.closest && e.target.closest('tr');
  const rec = tr && records.get(Number(tr.dataset.seq));
  if (!rec) return;                 // the browser's own menu, then
  e.preventDefault();
  openRowMenu(rec, e.clientX, e.clientY);
});
$('rowmenu').addEventListener('keydown', e => {
  const bs = [...$('rowmenu').querySelectorAll('button')];
  const i = bs.indexOf(document.activeElement);
  if (e.key === 'Tab'){ closeRowMenu(); return; }
  if (e.key === 'Escape') closeRowMenu();
  else if (e.key === 'ArrowDown') bs[(i + 1) % bs.length].focus();
  else if (e.key === 'ArrowUp')   bs[(i - 1 + bs.length) % bs.length].focus();
  else if (e.key !== 'Enter' && e.key !== ' ') return;
  // Arrows and Escape are the menu's own; Enter and space still reach the
  // focused button.
  e.stopPropagation();
  if (e.key !== 'Enter' && e.key !== ' ') e.preventDefault();
});
// Not closed on scroll: the live table scrolls itself as packets arrive.
document.addEventListener('mousedown', e => {
  if (!e.target.closest || !e.target.closest('#rowmenu')) closeRowMenu();
});
window.addEventListener('blur', closeRowMenu);
window.addEventListener('resize', closeRowMenu);

/* ---------------- detail pane ---------------- */

/* Pick 8 or 16 bytes per line so a full line always fits the panel width. */
function bytesPerLine(){
  const avail = ($('side').clientWidth || 430) - 50;   // pane + hex padding
  const chW = 6.95;                                    // 11.5px monospace
  return (6 + 16*3 + 16 + 2) * chW <= avail ? 16 : 8;
}

function b64bytes(b64){
  const bin = atob(b64 || '');
  const out = new Uint8Array(bin.length);
  for (let i=0;i<bin.length;i++) out[i] = bin.charCodeAt(i);
  return out;
}

function hexdump(bytes, perLine){
  const per = perLine || bytesPerLine(), half = per / 2;
  let out = '';
  for (let i=0;i<bytes.length;i+=per){
    const chunk = bytes.slice(i, i+per);
    let hex = '', asc = '';
    for (let j=0;j<per;j++){
      hex += j<chunk.length ? chunk[j].toString(16).padStart(2,'0')+' ' : '   ';
      if (j === half-1) hex += ' ';
      if (j<chunk.length){ const c=chunk[j]; asc += (c>=32&&c<127)?String.fromCharCode(c):'.'; }
    }
    out += '<span class="off">'+i.toString(16).padStart(4,'0')+'</span>  '+
           hex+' <span class="as">'+esc(asc)+'</span>\n';
  }
  return out;
}

function kv(k,v){ return '<div class="row"><span>'+esc(k)+'</span><span>'+esc(v)+'</span></div>'; }

function renderDetail(d){
  if (d.error){ $('p-detail').innerHTML = '<div class="empty">'+esc(d.error)+'</div>'; return; }
  const p = d.record, dec = p.decoded || {};
  let h = '';

  h += '<div class="sec"><h4>Frame '+p.seq+'</h4>';
  h += kv('Time', p.time);
  h += kv('Direction', p.dir === 'out' ? '▲ outbound' : '▼ inbound');
  h += kv('Length', p.length + ' bytes  (' + p.payload_len + ' payload)');
  h += kv('Process', p.process + (p.pid ? '  [pid ' + p.pid + ']' : ''));
  h += '</div>';

  h += '<div class="sec"><h4>Network</h4>';
  h += kv('Source', p.src + (p.sport!=null ? ':'+p.sport : ''));
  h += kv('Destination', p.dst + (p.dport!=null ? ':'+p.dport : ''));
  if (p.rhost) h += kv('Hostname', p.rhost);
  if (p.ipver) h += kv('IP version', 'IPv'+p.ipver);
  if (p.ttl != null) h += kv('TTL / hop limit', p.ttl);
  h += kv('Protocol', p.proto);
  h += '</div>';

  if (dec.tcp){
    h += '<div class="sec"><h4>TCP</h4>';
    h += kv('Flags', dec.tcp.flags);
    h += kv('Sequence', dec.tcp.seq);
    h += kv('Ack', dec.tcp.ack);
    h += kv('Window', dec.tcp.window);
    h += '</div>';
  }
  if (dec.tls){
    h += '<div class="sec"><h4>TLS</h4>';
    h += kv('Record', dec.tls.record);
    h += kv('Version', dec.tls.version);
    if (dec.tls.handshake) h += kv('Handshake', dec.tls.handshake);
    if (dec.tls.sni) h += kv('Server name (SNI)', dec.tls.sni);
    h += kv('Record length', dec.tls.length);
    if (dec.tls.record === 'ApplicationData')
      h += '<div class="io" style="margin-top:6px">Payload is encrypted — bytes below are ciphertext.</div>';
    h += '</div>';
  }
  if (dec.http){
    h += '<div class="sec"><h4>HTTP</h4>';
    h += kv('Start line', dec.http.start_line);
    for (const k in dec.http.headers) h += kv(k, dec.http.headers[k]);
    h += '</div>';
  }
  if (dec.dns){
    h += '<div class="sec"><h4>'+(p.proto==='MDNS'||p.proto==='LLMNR'?p.proto:'DNS')+
         ' '+(dec.dns.response?'response':'query')+'</h4>';
    h += kv('Transaction ID', '0x'+Number(dec.dns.id).toString(16));
    (dec.dns.queries||[]).forEach(q => h += kv('Query', q.type + '  ' + q.name));
    (dec.dns.answers||[]).forEach(a => h += kv('Answer ' + a.type, a.name + ' → ' + a.data));
    h += '</div>';
  }

  if (dec.icmp){
    h += '<div class="sec"><h4>ICMP'+(dec.icmp.version===6?'v6':'')+'</h4>';
    h += kv('Meaning', dec.icmp.meaning);
    h += kv('Type', dec.icmp.type);
    h += kv('Code', dec.icmp.code);
    h += '</div>';
  }

  if (dec.l2){
    h += '<div class="sec"><h4>Link layer</h4>';
    h += kv('Summary', dec.l2.summary);
    h += kv('Source MAC', dec.l2.src_mac);
    h += kv('Destination MAC', dec.l2.dst_mac);
    h += '</div>';
  }

  if (dec.arp){
    h += '<div class="sec"><h4>ARP</h4>';
    h += kv('Operation', dec.arp.op === 1 ? 'request (who-has)' : 'reply (is-at)');
    h += kv('Sender', dec.arp.sender_ip + '  ' + dec.arp.sender_mac);
    h += kv('Target', dec.arp.target_ip);
    h += '</div>';
  }

  if (dec.quic){
    const q = dec.quic;
    h += '<div class="sec"><h4>QUIC</h4>';
    h += kv('Header form', q.header === 'long' ? 'long' : 'short (1-RTT)');
    if (q.type)    h += kv('Packet type', q.type);
    if (q.version) h += kv('Version', q.version);
    if (q.sni)     h += kv('Server name (SNI)', q.sni);
    if (q.alpn)    h += kv('ALPN', q.alpn.join(', ') + (q.h3 ? '   (HTTP/3)' : ''));
    if (q.dcid)    h += kv('Destination CID', q.dcid);
    if (q.scid)    h += kv('Source CID', q.scid);
    if (q.decrypted)
      h += '<div class="io" style="margin-top:6px">Initial packet decrypted with the '+
           'published salt — that is how the hostname is readable. Everything after '+
           'the handshake is encrypted with keys never sent on the wire.</div>';
    if (q.note) h += kv('Note', q.note);
    h += '</div>';
  }

  if (dec.smb){
    h += '<div class="sec"><h4>SMB</h4>';
    (dec.smb.messages||[]).forEach((m,i) => {
      h += kv('Message '+(i+1), (m.response?'response  ':'request  ') + m.command);
      if (m.filename)    h += kv('  File', m.filename);
      if (m.path)        h += kv('  Share path', m.path);
      if (m.share && !m.path) h += kv('  Share', m.share);
      if (m.access)      h += kv('  Access', m.access);
      if (m.disposition) h += kv('  Disposition', m.disposition);
      if (m.pattern)     h += kv('  Pattern', m.pattern);
      if (m.length!=null)h += kv('  Length', Number(m.length).toLocaleString()+' bytes');
      if (m.offset!=null)h += kv('  Offset', Number(m.offset).toLocaleString());
      if (m.size!=null)  h += kv('  File size', hb(m.size));
      if (m.status)      h += kv('  Status', m.status);
      if (m.note)        h += kv('  Note', m.note);
    });
    h += '</div>';
  }

  if (dec.dhcp){
    const q = dec.dhcp;
    h += '<div class="sec"><h4>DHCP</h4>';
    h += kv('Message', q.msg_type);
    h += kv('Client MAC', q.mac);
    if (q.hostname)      h += kv('Hostname', q.hostname);
    if (q.your_ip)       h += kv('Assigned IP', q.your_ip);
    if (q.requested_ip)  h += kv('Requested IP', q.requested_ip);
    if (q.server_id)     h += kv('Server', q.server_id);
    if (q.lease_secs != null) h += kv('Lease time', (q.lease_secs/3600).toFixed(1)+' h');
    if (q.router)         h += kv('Router', q.router);
    if (q.dns && q.dns.length) h += kv('DNS', q.dns.join(', '));
    if (q.vendor_class)   h += kv('Vendor class', q.vendor_class);
    h += '</div>';
  }

  if (dec.ra){
    const r = dec.ra;
    h += '<div class="sec"><h4>IPv6 Router Advertisement</h4>';
    h += kv('Router', r.router);
    h += kv('Router lifetime', r.router_lifetime + ' s' + (r.router_lifetime === 0 ? '  (not a default router)' : ''));
    h += kv('Flags', (r.managed ? 'M ' : '') + (r.other_config ? 'O' : '') || '—');
    if (r.source_link_layer) h += kv('Source MAC', r.source_link_layer);
    (r.prefixes||[]).forEach(p => h += kv('Prefix', p.prefix +
      (p.on_link ? '  on-link' : '') + (p.autonomous ? '  autonomous' : '')));
    (r.rdnss||[]).forEach(n => h += kv('DNS (RDNSS)', n.server + '  (' + n.lifetime + 's)'));
    h += '</div>';
  }

  if (dec.nbns){
    const nb = dec.nbns;
    h += '<div class="sec"><h4>NBNS</h4>';
    h += kv('Operation', (nb.response ? 'response  ' : '') + nb.opcode);
    h += kv('Name', nb.name + (nb.service ? '  <'+nb.service+'>' : ''));
    if (nb.ips && nb.ips.length) h += kv('Address' + (nb.ips.length>1?'es':''), nb.ips.join(', '));
    h += '</div>';
  }

  if (d.raw_b64){
    h += '<div class="sec"><h4>Raw bytes ('+d.raw_len+')</h4><div class="hex">'+
         hexdump(b64bytes(d.raw_b64))+'</div></div>';
  }

  if (p.stream){
    h += '<div class="rowbtns"><button class="btn-sm" onclick="openStream('+p.stream+
         ')">Follow this connection →</button></div>';
  }
  $('p-detail').innerHTML = h;
}

/* ---------------- files (extracted objects) ---------------- */

let lastObjects = [];       // kept so saveObject() can name the file it saved

function renderFiles(d){
  const list = d.objects || [];
  lastObjects = list;
  if (!list.length){
    $('p-files').innerHTML = '<div class="empty">No files rebuilt yet.<br><br>' +
      'NetScope reconstructs files from <b>unencrypted</b> transfers only — ' +
      'plain HTTP downloads and uploads. Anything over HTTPS stays encrypted ' +
      'and cannot be recovered.</div>';
    return;
  }
  $('p-files').innerHTML =
    '<div class="sec"><h4>' + list.length + ' rebuilt · ' + hb(d.total_bytes) + '</h4>' +
    list.map(o =>
      '<div class="item">' +
        '<div class="l1"><span class="nm">' +
          '<span class="tagx '+(o.direction==='upload'?'up':'dl')+'">' +
          (o.direction==='upload'?'UP':'DL') + '</span>' + esc(o.name) + '</span>' +
          '<span class="sz">'+hb(o.size)+'</span></div>' +
        '<div class="l2">'+esc(o.ctype)+' · '+esc(o.process)+' · '+esc(o.peer)+'</div>' +
        (o.url ? '<div class="l2">'+esc(o.url)+'</div>' : '') +
        '<div class="rowbtns">' +
          '<button class="btn-sm" onclick="saveObject('+o.id+')">Save</button>' +
          '<button class="btn-sm" onclick="previewObject('+o.id+')">Preview</button>' +
          '<button class="btn-sm" onclick="openStream('+o.stream+')">Stream</button>' +
        '</div>' +
      '</div>').join('') + '</div>';
}

/* A rebuilt file is named by the server that sent it, not by this machine, so
   it gets the same scrubbing here that safe_filename() does on the way out —
   the browser sanitises `download` too, but the flash message should not be
   showing a name that differs from what actually landed on disk. */
function safeName(s, fallback){
  s = String(s || '').replace(/[\x00-\x1f\x7f"\\/:*?<>|]/g, '_')
                     .replace(/^\.+/, '').trim();
  return s.slice(0, 120) || fallback;
}

function saveObject(id){
  const o = lastObjects.find(x => x.id === id);
  saveOnce('obj:' + id, safeName(o && o.name, 'netscope-object-' + id),
           '/api/object?id='+id+'&t='+encodeURIComponent(TOKEN));
}

function previewObject(id){
  api('/api/object_preview?id='+id).then(r=>r.json()).then(o => {
    if (o.error) return;
    $('mId').textContent = o.name;
    $('mMeta').textContent = o.ctype + '  ·  ' + hb(o.size);
    let h = '';
    if (o.clipped) h += '<div class="warnbar">Preview shows the first 64 KB. Use Save for the whole file.</div>';
    // The type is whatever the sending server wrote. It used to go into the
    // src attribute as it came, so "image/png" followed by a quote and an
    // onerror handler ran script in the dashboard when Preview was clicked.
    // Only a plain image type, spelled exactly, is used; anything else is
    // shown as bytes.
    if (/^image\/(png|jpe?g|gif|webp|bmp|x-icon|svg\+xml)$/i.test(o.ctype)){
      h += '<img class="previewimg" src="data:'+o.ctype.toLowerCase()+';base64,'+esc(o.b64)+'">';
    } else if (o.textual){
      const txt = new TextDecoder('utf-8', {fatal:false}).decode(b64bytes(o.b64));
      h += '<pre class="convo">'+esc(txt)+'</pre>';
    } else {
      h += '<div class="hex">'+hexdump(b64bytes(o.b64), 16)+'</div>';
    }
    $('mBody').innerHTML = h;
    $('overlay').classList.add('on');
  });
}

/* ================= history =================
   Two series (received / sent) on every chart, so a legend is always present
   and the ▼/▲ glyphs repeat in the legend, tooltip and row figures — identity
   never depends on colour alone. There is no table view under the charts
   (removed in 1.51.2): each lane's row gives its total and split, a day's
   figures are on its column (hover or focus), and what only the tables said,
   packets and a host's first sighting, is on the row name's tooltip. */

let histDays = 30, histData = null;
/* What the headings call the period. The server sends only the days from the
   first recorded one (1.51.1), so a week-old install on the 30-day view has
   seven columns filling the chart, and "last 30 days" over them would be
   wrong. */
function histSpan(){
  const n = histData && histData.daily ? histData.daily.length : 0, want = histData ? histData.days : histDays;
  return n && n < want ? n + (n === 1 ? ' day' : ' days') + ' so far' : 'last ' + want + ' days';
}

/* Round the axis top in binary units, not decimal ones. A "nice" 3,000,000
   renders as 2.9 MB and its quarters as 732.4 KB — the ticks have to be round
   in the unit the labels are actually printed in.

   Every top on this ladder has quarters hb()'s one decimal prints exactly:
   whole numbers or halves, or (for 1 and 2) 256/512/768 of the unit below.
   That rules out 3 (a 2.25 quarter) and 5 (1.25). From 6 up, consecutive
   steps are at most 4/3 apart, so the tallest bar fills at least three
   quarters of the chart; below that the gaps are wider, worst case half.
   The ladder used to be only 1, 2, 4 and 8: anything from 8 GB to 1 TB got
   a 1 TB axis, gridlines every 256 GB, and a month of ordinary use sat at
   the bottom as a sliver. */
const NICE_TOPS = [1, 2, 4, 6, 8, 10, 12, 16, 20, 24, 32, 40, 48, 64,
                   80, 96, 128, 160, 192, 256, 320, 384, 512, 640, 768, 1024];
function niceMax(v){
  const K = 1024;
  if (v <= 0) return K;
  let unit = 1;
  while (v / unit >= K && unit < Math.pow(K, 4)) unit *= K;
  const scaled = v / unit;
  for (const step of NICE_TOPS) if (scaled <= step) return step * unit;
  return K * unit;
}


// Charts are drawn at the pane's real width, one unit to a pixel. Drawn at a
// fixed 560 and stretched, they doubled every label and bar once the side
// panel moved under the table (windows under 1100px) and went full width.
function histChartW(inset){
  const p = $('p-history'), w = p ? p.clientWidth - 24 - (inset || 0) : 0;
  return w > 200 ? Math.round(w) : 560;
}
let histChartsAt = 0;
function refitHistCharts(){
  const w = histChartW();
  if (!histData || !histData.daily || Math.abs(w - histChartsAt) < 8) return;
  const cw = $('cw-daily');
  if (cw){
    const sel = histData.daily.findIndex(r => r.day === histDayOpen);
    cw.querySelector('svg').outerHTML = dailyChart(histData.daily, {sel, width: w});
    wireDailyHover(histData.daily);
  }
  // An opened day is redrawn whole: its lanes share its hours chart's width.
  const dayEl = $('histDay');
  if (dayEl && histDayData && histDayData.day === histDayOpen){
    dayEl.outerHTML = dayPanel();
    wireDayPanel();
  }
  // The lanes share the daily chart's columns, so they are redrawn with it.
  // (An opened row's own lanes are redrawn with it, by detailHtml.)
  document.querySelectorAll('#p-history .lanebox[data-key]').forEach(box => {
    box.innerHTML = lanes(laneRows(box), box.dataset.key, w);
  });
  histChartsAt = w;
}
try { new ResizeObserver(refitHistCharts).observe($('p-history')); } catch (e) {}

// The plot's left and right insets, shared with the lanes drawn under the
// daily chart so a lane's day sits under the chart's.
const CH_PADL = 46, CH_PADR = 8;
function dailyChart(rows, opt){
  opt = opt || {};
  const label = opt.label || (r => r.day.slice(5));
  const W = opt.width || 560, H = opt.height || 168, PADL = CH_PADL, PADR = CH_PADR, PADT = 12, PADB = 22;
  const plotW = W - PADL - PADR, plotH = H - PADT - PADB;
  const max = niceMax(Math.max(1, ...rows.map(r => r.bytes_in + r.bytes_out)));
  const band = plotW / rows.length;
  const bw = Math.min(24, Math.max(3, band - 4));
  const y = v => PADT + plotH - (v / max) * plotH;

  let g = '';
  for (let i = 0; i <= 4; i++){
    const v = max * i / 4, yy = y(v);
    g += `<line class="gridline" x1="${PADL}" y1="${yy}" x2="${W-PADR}" y2="${yy}"/>`;
    g += `<text class="axlbl" x="${PADL-6}" y="${yy+3.5}" text-anchor="end">${esc(hb(v))}</text>`;
  }

  // Which column gets the one direct label: the biggest.
  let peak = 0;
  rows.forEach((r,i) => { if (r.bytes_in + r.bytes_out >
                              rows[peak].bytes_in + rows[peak].bytes_out) peak = i; });

  let bars = '', hits = '';
  rows.forEach((r, i) => {
    const x = PADL + band * i + (band - bw) / 2;
    const tot = r.bytes_in + r.bytes_out;
    const hIn = (r.bytes_in / max) * plotH;
    const hOut = (r.bytes_out / max) * plotH;
    const yTop = y(tot);
    let seg = '';
    if (tot > 0){
      // Sent sits on top of received, one empty pixel row between them, as
      // in the lanes. Square, like every bar in the app (1.51.2): the tops
      // were rounded and the gap 2px, which read as a border round the cap.
      if (hOut > 0.5){
        seg += `<rect x="${x}" y="${yTop}" width="${bw}" height="${Math.max(1,hOut)}" fill="var(--series-out)"/>`;
      }
      if (hIn > 0.5){
        const yIn = yTop + (hOut > 0.5 ? Math.max(1,hOut) + 1 : 0);
        const hh = Math.max(1, PADT + plotH - yIn);
        seg += `<rect x="${x}" y="${yIn}" width="${bw}" height="${hh}" fill="var(--series-in)"/>`;
      }
    }
    bars += `<g class="colgroup${opt.sel === i ? ' sel' : ''}" data-i="${i}">${seg}</g>`;
    hits += `<rect class="hitrect" data-i="${i}" x="${PADL + band*i}" y="${PADT}" `
          + `width="${band}" height="${plotH}"/>`;
    if (i === peak && tot > 0){
      // Kept clear of the axis labels: on the 24-hour chart a column is
      // ~20px wide, so a label centred on the first one ran into them.
      const lbl = hb(tot), half = lbl.length * 3.2 + 2;
      const cx = Math.min(W - PADR - half, Math.max(PADL + half, x + bw/2));
      bars += `<text class="axlbl" x="${cx}" y="${yTop - 5}" `
            + `text-anchor="middle" style="fill:var(--fg);font-weight:600">${esc(lbl)}</text>`;
    }
  });

  // Only a handful of x labels, else they collide.
  const every = opt.every || Math.max(1, Math.ceil(rows.length / 6));
  let xl = '';
  rows.forEach((r, i) => {
    if (i % every === 0 || (!opt.every && i === rows.length - 1)){
      xl += `<text class="axlbl" x="${PADL + band*i + band/2}" y="${H-7}" `
          + `text-anchor="middle">${esc(label(r))}</text>`;
    }
  });

  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(opt.aria || 'Daily traffic')}">`
       + g + bars + xl + hits + '</svg>';
}

/* By program and By host (1.51): each row is a lane of its bytes per day, on
   the daily chart's day columns, from the server's `trend_in`/`trend_out`.
   A bar and a 64px trend line said how much and roughly when; a lane under
   the chart says which days, and which program a tall day was.

   One log scale for the section, with a 1px floor: on a linear one a 40 GB
   download flattens every other lane, and the small daily habit is what the
   lanes are for. The scale covers LANE_DECADES below the section's busiest
   day and anything under that is the floor: from 10 KB up (six decades under
   a 40 GB day) every lane came out nearly the same height.

   Since 1.51.2 every list of programs or hosts on the tab is lanes, on one of
   three time axes:
     d  the days of the period, under the daily chart (By program, By host,
        and Talked to / Contacted by inside an opened row)
     h  the 24 hours of an opened day, under its hours chart
     t  a program's last 72 hours, on its own
   The plain bar with its outlier cut, and the strip of hourly cells, are
   gone: two more ways of drawing the same thing, left over from before. */
const LANE_H = 30, LANE_HALF = 13, LANE_DECADES = 4;
function laneScale(rows){
  let hi = 1;
  rows.forEach(r => (r.trend_in || []).concat(r.trend_out || []).forEach(v => { if (v > hi) hi = v; }));
  const lo = hi / Math.pow(10, LANE_DECADES), span = Math.log(hi / lo);
  return v => v <= 0 ? 0 : Math.max(1, Math.log(Math.max(v, lo) / lo) / span * LANE_HALF);
}
/* An axis: what each column is called. `src` is the 72 hours for axis t. */
function laneAxis(axis, src){
  if (axis === 'h')
    return {axis, unit: 'hour', at: ' at ', span: 'Per hour of the day',
            labels: Array.from({length: 24}, (_, h) => String(h).padStart(2, '0') + ':00')};
  if (axis === 't')
    return {axis, unit: 'hour', at: ' at ', span: 'Per hour over 72 hours',
            labels: (src || []).map(x => hourLabel(x.day, x.hour))};
  const days = histData && histData.daily ? histData.daily.map(d => d.day) : [];
  return {axis: 'd', unit: 'day', at: ' on ', span: 'Per day over the period',
          labels: days, short: days.map(d => d.slice(5))};
}
function laneSVG(r, ax, W, ht){
  const tin = r.trend_in || [], tout = r.trend_out || [], n = Math.max(tin.length, tout.length);
  if (!n) return '';
  const band = (W - CH_PADL - CH_PADR) / n, bw = Math.min(24, Math.max(3, band - 4)), mid = LANE_H / 2;
  let bars = '', peak = 0, active = 0;
  const tot = i => (tin[i] || 0) + (tout[i] || 0);
  for (let i = 0; i < n; i++){
    if (tot(i) > tot(peak)) peak = i;
    if (tot(i) > 0) active++;
    const x = (CH_PADL + band * i + (band - bw) / 2).toFixed(1), w = bw.toFixed(1);
    const up = ht(tout[i] || 0), dn = ht(tin[i] || 0);
    // The empty pixel row between them is the middle; no line is drawn.
    if (up) bars += '<rect class="lb out" data-i="'+i+'" x="'+x+'" y="'+(mid - 0.5 - up).toFixed(1)+
                    '" width="'+w+'" height="'+up.toFixed(1)+'"/>';
    if (dn) bars += '<rect class="lb in" data-i="'+i+'" x="'+x+'" y="'+(mid + 0.5).toFixed(1)+
                    '" width="'+w+'" height="'+dn.toFixed(1)+'"/>';
  }
  const said = 'busiest ' + hb(tot(peak)) + (ax.labels[peak] ? ax.at + ax.labels[peak] : '');
  return '<svg class="lanes" viewBox="0 0 ' + W + ' ' + LANE_H + '" data-axis="' + ax.axis + '" data-n="' + n +
    '" data-w="' + W + '" role="img" aria-label="Per ' + ax.unit + ': ' + esc(said) + '">' +
    '<title>' + ax.span + ': ' + esc(said) + ', active ' + active + ' of ' + n + ' ' + ax.unit + 's</title>' +
    '<rect class="lhot" x="0" y="0" width="' + band.toFixed(1) + '" height="' + LANE_H + '"/>' +
    bars + '</svg>';
}
/* A lane row's figures: the whole axis's, or one column's while it is pointed at. */
function laneTotal(r, i, ax){
  const split = (a, b) => hb(a + b) + ' · ▼ ' + hb(a) + ' ▲ ' + hb(b);
  if (i < 0) return split(r.bytes_in, r.bytes_out);
  const a = (r.trend_in || [])[i] || 0, b = (r.trend_out || [])[i] || 0;
  const what = (ax.short || ax.labels)[i];
  return (what ? what + ' · ' : '') + (a + b ? split(a, b) : 'nothing');
}
/* The name's tooltip: the full name (it may be cut short), and what only the
   old table views said. */
function laneTip(r, keyName){
  const n = Number(r.packets || 0);
  return r[keyName] + '\n' + n.toLocaleString() + (n === 1 ? ' packet' : ' packets') +
    (keyName === 'host' && r.first_seen ? '\nfirst seen ' + new Date(r.first_seen * 1000).toLocaleDateString() : '');
}
/* A program's last 72 hours as one lane row. */
function stripRow(d){
  const hrs = (d && d.hours) || [];
  return {name: '72 h ago to now', bytes_in: hrs.reduce((a, x) => a + x.bytes_in, 0),
          bytes_out: hrs.reduce((a, x) => a + x.bytes_out, 0),
          trend_in: hrs.map(x => x.bytes_in), trend_out: hrs.map(x => x.bytes_out)};
}
/* The rows a box of lanes was drawn from, and its axis: a redraw on resize and
   the pointed-at column both need them again. */
function laneRows(box){
  const ds = box.dataset;
  if (ds.strip) return [stripRow(histDet[ds.strip])];
  if (ds.day) return (histDayData && histDayData[ds.day]) || [];
  if (ds.det) return (histDet[ds.det] || {}).rows || [];
  return (histData && (ds.key === 'name' ? histData.processes : histData.hosts)) || [];
}
function boxAxis(box){
  return laneAxis(box.dataset.axis, box.dataset.strip ? (histDet[box.dataset.strip] || {}).hours : null);
}
/* `sub` rows are the lists inside something opened (Talked to, Contacted by,
   a day's programs and hosts, the 72 hours): the same lanes on a scale of
   their own, but not drill-downs. */
function lanes(rows, keyName, W, sub, ax){
  ax = ax || laneAxis('d');
  const ht = laneScale(rows), kind = keyName === 'name' ? 'program' : 'host';
  return rows.map((r, k) => {
    const key = kind + '|' + r[keyName];
    if (sub)
      return '<div class="hbar lane sub' + (k % 2 ? ' alt' : '') + '" data-row="'+k+'">' +
        '<span class="nm" title="'+esc(r[keyName])+'">'+esc(r[keyName])+'</span>' +
        '<span class="tot">'+esc(laneTotal(r, -1, ax))+'</span>' + laneSVG(r, ax, W, ht) + '</div>';
    return '<div class="hbar lane' + (k % 2 ? ' alt' : '') + '" data-k="'+kind+'" data-n="'+esc(r[keyName])+
        '" data-row="'+k+'" tabindex="0" role="button" aria-expanded="'+histOpen.has(key)+'">' +
      '<span class="nm" title="'+esc(laneTip(r, keyName))+'">'+esc(r[keyName])+'</span>' +
      '<span class="tot">'+esc(laneTotal(r, -1, ax))+'</span>' +
      laneSVG(r, ax, W, ht) + '</div>' +
      '<div class="hdet" data-for="'+esc(key)+'"'+(histOpen.has(key) ? '' : ' hidden')+'>'+
        (histOpen.has(key) ? detailHtml(histDet[key]) : '')+'</div>';
  }).join('');
}
function laneBox(rows, keyName){
  return '<div class="lanebox" data-axis="d" data-key="'+keyName+'">' +
    lanes(rows, keyName, histChartsAt || histChartW()) + '</div>';
}
/* One column marked through its chart and every lane on the same axis, each
   row giving that column's figures; -1 puts the totals back. `by` is who
   asked: the pane's own pointer handler only clears what it set, not the
   daily chart's hover (which marks its own column). */
const laneHotBy = {d: '', h: '', t: ''};
function histHot(i, by, axis){
  axis = axis || 'd';
  laneHotBy[axis] = i < 0 ? '' : by;
  document.querySelectorAll('#p-history svg.lanes[data-axis="' + axis + '"]').forEach(s => {
    const n = +s.dataset.n, on = i >= 0 && i < n;
    s.classList.toggle('hot', on);
    if (on) s.querySelector('.lhot').setAttribute('x',
      (CH_PADL + (+s.dataset.w - CH_PADL - CH_PADR) / n * i).toFixed(1));
  });
  document.querySelectorAll('#p-history .lanebox[data-axis="' + axis + '"]').forEach(box => {
    const rows = laneRows(box), ax = boxAxis(box);
    box.querySelectorAll(':scope > .hbar.lane').forEach(el => {
      const r = rows[+el.dataset.row], t = el.querySelector('.tot');
      if (r && t) t.textContent = laneTotal(r, i, ax);
    });
  });
  const chart = $(axis === 'd' ? 'cw-daily' : axis === 'h' ? 'cw-hours' : '');
  if (chart && (by !== 'chart' || i < 0))
    chart.querySelectorAll('.colgroup').forEach(g => g.classList.toggle('hot', i >= 0 && +g.dataset.i === i));
}
$('p-history').addEventListener('pointermove', e => {
  const t = e.target, s = t.closest && t.closest('svg.lanes');
  let axis = '', i = -1;
  if (s){
    const b = s.getBoundingClientRect(), n = +s.dataset.n, W = +s.dataset.w;
    axis = s.dataset.axis;
    i = Math.floor(((e.clientX - b.left) * W / b.width - CH_PADL) / ((W - CH_PADL - CH_PADR) / n));
    if (i >= n) i = -1;
  } else if (t.classList && t.classList.contains('hitrect') && t.closest('#cw-hours')){
    // The hours chart has no tooltip of its own; its lanes give the figures.
    axis = 'h'; i = +t.dataset.i;
  }
  for (const a in laneHotBy)
    if (laneHotBy[a] === 'pane' && (a !== axis || i < 0)) histHot(-1, 'pane', a);
  if (axis && i >= 0) histHot(i, 'pane', axis);
});
$('p-history').addEventListener('pointerleave', () => {
  for (const a in laneHotBy) if (laneHotBy[a] === 'pane') histHot(-1, 'pane', a);
});

/* Click a program or host bar to see why it has that many bytes. The detail is
   fetched when asked for, not shipped with every poll, and an open one is
   re-fetched after each redraw so it stays current and stays open. */
const histOpen = new Set(), histDet = {};
// Which of By program / By host is unfolded. Kept here, not read back from the
// headings as More is: theirs carry the range, and change with it.
const histFold = {prog: false, host: false};
function hourLabel(day, hour){
  return new Date(day + 'T' + String(hour).padStart(2, '0') + ':00').toLocaleString([],
    {month: 'short', day: 'numeric', hour: 'numeric'});
}
function detailHtml(d){
  if (!d) return '<div class="note">Loading…</div>';
  const prog = d.kind === 'program';
  let h = '';
  if (d.rows.length){
    const rows = prog ? d.rows : d.rows.map(r => r.name === '-' ? Object.assign({}, r, {name: '(no program)'}) : r);
    h += '<h5>' + (prog ? 'Talked to' : 'Contacted by') + ' · ' + histSpan() + '</h5>' +
         '<div class="lanebox" data-axis="d" data-det="' + esc(d.kind + '|' + d.name) + '">' +
         lanes(rows, 'name', histChartsAt || histChartW(), true) + '</div>';
  }
  if (prog && d.unlisted > 0){
    const early = !d.pairs_since || d.pairs_since > histData.daily[0].day;
    h += '<div class="hr"><span>not broken down</span><span>' + esc(hb(d.unlisted)) + '</span></div>' +
         '<div class="note">' + (early
           ? 'Which host each program talked to is recorded from ' +
             esc(d.pairs_since || 'the next flush') + ' on; earlier traffic has no host detail.'
           : 'Hosts beyond the top ' + d.rows.length + '.') + '</div>';
  } else if (!prog && !d.rows.length){
    h += '<div class="note">No program has been recorded talking to this host yet. ' +
         'Detail is kept from ' + esc(d.pairs_since || 'the next flush') + ' on.</div>';
  } else if (!prog && d.pairs_since){
    h += '<div class="note">Recorded since ' + esc(d.pairs_since) + '.</div>';
  }
  if (prog){
    h += '<h5>Last 72 hours</h5><div class="lanebox" data-axis="t" data-strip="' + esc(d.kind + '|' + d.name) + '">' +
         lanes([stripRow(d)], 'name', histChartsAt || histChartW(), true, laneAxis('t', d.hours)) + '</div>';
    if (d.busiest.length){
      h += '<h5>Busiest hours · ' + histSpan() + '</h5>' + d.busiest.map(b =>
        '<div class="hr"><span>' + esc(hourLabel(b.day, b.hour)) +
        (b.host ? ' · ' + esc(b.host) : '') + '</span><span>' +
        esc(hb(b.bytes_in + b.bytes_out)) + '</span></div>').join('');
    }
  }
  return h || '<div class="note">Nothing recorded in this period.</div>';
}
/* A detail is for one period and adapter. Changing either drops what was
   fetched, so an open detail says Loading rather than showing the old
   adapter's figures under the new heading, and an answer to the old question
   that arrives late is ignored. */
function forgetDetails(){ for (const k in histDet) delete histDet[k]; histDayData = null; }
function loadDetail(key){
  const i = key.indexOf('|'), kind = key.slice(0, i), name = key.slice(i + 1);
  const asked = histDays + '|' + histIface;
  return api('/api/history/detail?kind=' + kind + '&days=' + histDays +
             '&iface=' + encodeURIComponent(histIface) +
             '&name=' + encodeURIComponent(name)).then(r => r.json()).then(d => {
    if (!histOpen.has(key) || d.error || asked !== histDays + '|' + histIface) return;
    histDet[key] = d;
    const el = [...document.querySelectorAll('#p-history .hdet')].find(x => x.dataset.for === key);
    if (el) el.innerHTML = detailHtml(d);
  }).catch(() => {});
}
function toggleDetail(bar){
  const key = bar.dataset.k + '|' + bar.dataset.n;
  const box = bar.nextElementSibling;
  if (histOpen.has(key)){
    histOpen.delete(key);
    bar.setAttribute('aria-expanded', 'false');
    box.hidden = true;
    return;
  }
  histOpen.add(key);
  bar.setAttribute('aria-expanded', 'true');
  box.hidden = false;
  box.innerHTML = detailHtml(histDet[key]);
  loadDetail(key);
}
$('p-history').addEventListener('click', e => {
  const bar = e.target.closest && e.target.closest('.hbar[data-k]');
  if (bar) toggleDetail(bar);
});
$('p-history').addEventListener('keydown', e => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const bar = e.target.closest && e.target.closest('.hbar[data-k]');
  if (bar && e.target === bar){ e.preventDefault(); toggleDetail(bar); }
});

function legend(){
  return '<div class="legend">' +
    '<span><i style="background:var(--series-in)"></i>▼ received</span>' +
    '<span><i style="background:var(--series-out)"></i>▲ sent</span></div>';
}

/* Click a day of the daily chart (or Enter on it) to open it below: its
   24 hours, and the programs and hosts that made it. The open day stays open
   across the tab's refreshes and is re-fetched with them, for the adapter
   and period chosen. */
let histDayOpen = '', histDayData = null;
function dayPanel(){
  if (!histDayOpen) return '';
  const d = histDayData;
  let h = '<div class="dayx" id="histDay"><div class="dayhead"><b>' +
    esc(new Date(histDayOpen + 'T12:00').toLocaleDateString([], {weekday: 'short', month: 'short', day: 'numeric'})) +
    '</b>';
  if (d && d.day === histDayOpen){
    const tot = d.hours.reduce((a, r) => a + r.bytes_in + r.bytes_out, 0);
    h += '<span>' + esc(hb(tot)) + (d.iface ? ' · ' + esc(d.iface.slice(0, 40)) : '') + '</span>';
  }
  h += '<button class="btn-sm" id="dayClose">Close</button></div>';
  if (!d || d.day !== histDayOpen) return h + '<div class="note">Loading…</div></div>';
  if (!d.hours.some(r => r.bytes_in + r.bytes_out)) return h + '<div class="note">Nothing recorded on this day.</div></div>';
  h += '<div class="chartwrap" id="cw-hours">' + hoursChart(d) + '</div>';
  // Lanes of the day's 24 hours, on the hours chart's columns (same width,
  // same insets), so a tall hour has the program that made it underneath.
  const box = (rows, keyName, which) => '<div class="lanebox" data-axis="h" data-day="' + which + '">' +
    lanes(rows, keyName, histChartW(22), true, laneAxis('h')) + '</div>';
  if (d.programs.length) h += '<h5>Programs</h5>' + box(d.programs, 'name', 'programs');
  if (d.hosts.length) h += '<h5>Hosts</h5>' + box(d.hosts, 'host', 'hosts');
  return h + '</div>';
}
function hoursChart(d){
  // Inside the day box: its padding and border come off the width.
  return dailyChart(d.hours, {height: 120, every: 6, width: histChartW(22),
         label: r => String(r.hour).padStart(2, '0') + ':00', aria: 'Traffic by hour'});
}
function loadDay(){
  const day = histDayOpen, asked = histIface;
  if (!day) return Promise.resolve();
  return api('/api/history/day?day=' + day + '&iface=' + encodeURIComponent(histIface))
    .then(r => r.json()).then(d => {
      if (d.error || day !== histDayOpen || asked !== histIface) return;
      histDayData = d;
      const el = $('histDay');
      if (el){ el.outerHTML = dayPanel(); wireDayPanel(); }
    }).catch(() => {});
}
function wireDayPanel(){
  const c = $('dayClose');
  if (c) c.onclick = () => openDay('');
}
function openDay(day){
  histDayOpen = (day === histDayOpen) ? '' : day;
  histDayData = null;
  const wrap = $('cw-daily');
  if (wrap){
    wrap.classList.toggle('picked', !!histDayOpen);
    wrap.querySelectorAll('.colgroup').forEach(g =>
      g.classList.toggle('sel', !!histDayOpen && histData.daily[+g.dataset.i].day === histDayOpen));
  }
  const old = $('histDay');
  if (old) old.remove();
  if (histDayOpen && wrap){
    wrap.insertAdjacentHTML('afterend', dayPanel());
    wireDayPanel();
    loadDay();
  }
}

/* History's own adapter filter, separate from the live one: totals for every
   adapter by default, one adapter's history when picked. The list is every
   adapter History has rows for, so one that isn't attached today (the VR
   router on a day without VR) can still be looked at. */
let histIface = '';
function histIfaceSelect(d){
  const names = (d.ifaces || []).slice();
  if (d.iface && !names.includes(d.iface)) names.push(d.iface);
  return '<select id="histIface" class="' + (d.iface ? 'on' : '') + '" aria-label="History adapter" ' +
    'title="Show the history of one adapter. Usage from before 1.41 has no adapter and counts under All adapters only.">' +
    '<option value="">All adapters</option>' + names.map(n =>
      '<option value="' + esc(n) + '"' + (n === d.iface ? ' selected' : '') + '>' +
      esc(n.slice(0, 40)) + '</option>').join('') + '</select>';
}

function renderHistory(d){
  if (!d.enabled){
    $('p-history').innerHTML = '<div class="empty">History is off.' +
      (d.error ? '<br><br>'+esc(d.error) : '<br><br>Start without <code class="k">--no-history</code> to record it.') +
      '</div>';
    return;
  }
  histData = d;
  const s = d.summary, daily = d.daily, rg = d.range || {};
  const tot = (rg.bytes_in || 0) + (rg.bytes_out || 0);
  const ex = d.exclude || {programs: [], hosts: []};
  const exN = ex.programs.length + ex.hosts.length;
  const per = ' · ' + histSpan() + (d.iface ? ' · ' + d.iface.slice(0, 40) : '');
  // Everything on the tab is for the chosen range; the all-time counters are
  // only how NetScope knows what is new, and no longer shown.

  let h = '<div class="dayrange">' +
    [7,30,90].map(n => '<button class="btn-sm'+(n===histDays?' on':'')+
      '" data-days="'+n+'">'+n+'d</button>').join('') +
    '<span style="color:var(--faint);font:11px var(--mono);margin-left:6px">'+
    (s.since ? 'since '+esc(s.since) : 'no data yet')+'</span>' +
    '<span style="flex:1"></span>' + histIfaceSelect(d) + '</div>';

  if (s.reset_backup)
    h += '<div class="hint" id="histReset" style="margin:0 0 10px">History started over with 1.40. ' +
         'Usage from before had no record of which adapters were being captured, so a day ' +
         'watching one adapter looked like a quiet day. The old database is kept as ' +
         '<code class="k">' + esc(s.reset_backup) + '</code>.</div>';

  h += '<div class="kpirow">' +
    '<div class="kpi"><div class="k">Total</div><div class="v">'+esc(hb(tot))+
      '</div><div class="s">'+Number(rg.packets || 0).toLocaleString()+' packets</div></div>' +
    '<div class="kpi"><div class="k">▼ Received</div><div class="v">'+esc(hb(rg.bytes_in))+'</div></div>' +
    '<div class="kpi"><div class="k">▲ Sent</div><div class="v">'+esc(hb(rg.bytes_out))+'</div></div>' +
    '<div class="kpi"><div class="k">Programs</div><div class="v">'+(rg.programs || 0)+
      '</div><div class="s">'+(rg.hosts || 0)+' hosts</div></div>' +
    '</div>';

  // A day that has left the range (7d chosen after opening a day 20 days
  // back) closes.
  const selDay = daily.findIndex(r => r.day === histDayOpen);
  if (selDay < 0){ histDayOpen = ''; histDayData = null; }
  h += '<div class="sec"><h4>Daily traffic'+per+'</h4>' + legend() +
       '<div class="chartwrap' + (histDayOpen ? ' picked' : '') + '" id="cw-daily">' +
       dailyChart(daily, {sel: selDay, width: (histChartsAt = histChartW())}) +
       '<div class="tip" id="tip-daily"></div></div>' + dayPanel() + '</div>';

  // Folded until asked for (1.52): with both lists open the tab was all
  // lanes, and By host sat a screen below the chart its columns line up with.
  // The folded line names the busiest few, so it still says something.
  const fold = (id, title, rows, keyName) => {
    const top = rows.slice(0, 3).map(r => String(r[keyName]));
    return '<div class="sec"><details class="more" data-fold="' + id + '"' + (histFold[id] ? ' open' : '') +
      '><summary><h4>' + title + per + '</h4><span class="hint">' +
      esc(top.map(n => n.length > 28 ? n.slice(0, 27) + '…' : n).join(', ')) +
      (rows.length > top.length ? ', …' : '') + '</span></summary>' +
      laneBox(rows, keyName) + '</details></div>';
  };
  if (d.processes.length) h += fold('prog', 'By program', d.processes, 'name');
  if (d.hosts.length) h += fold('host', 'By host', d.hosts, 'host');

  if (!d.processes.length && !d.hosts.length)
    h += '<div class="sec"><div class="hint">Nothing recorded in this period yet.</div></div>';

  if (d.new_hosts.length){
    h += '<div class="sec"><h4>First contacted'+per+'</h4><div class="tlist">' +
      d.new_hosts.map(r => '<div class="t"><div class="top">'+
        '<span class="nm">'+esc(r.host)+'</span>'+
        '<span class="by">'+esc(hb(r.bytes_in+r.bytes_out))+'</span></div>'+
        '<div class="io">first seen '+esc(new Date(r.first_seen*1000).toLocaleString())+
        '</div></div>').join('') + '</div></div>';
  }

  // The rest is there when wanted, folded so the figures above are the tab.
  let more = '';
  // The alerts themselves are on the Alerts tab ("Earlier days"), where they
  // can be muted and explained.
  const ac = d.alert_counts;
  if (ac && ac.total){
    more += '<div class="sec"><h4>Alerts'+per+'</h4><div class="hint" style="margin-top:0">' +
      ac.total.toLocaleString() + ' alert' + (ac.total === 1 ? '' : 's') + ' logged' +
      (ac.high || ac.warn ? ' (' + [ac.high ? ac.high + ' high' : '', ac.warn ? ac.warn + ' warn' : '']
        .filter(Boolean).join(', ') + ')' : '') +
      '. <a href="#" id="alertsJump">See them on the Alerts tab</a>.</div></div>';
  }
  // Said on the tab, count and all (in More's own line too, so it shows while
  // folded), so an exclusion added months ago can't quietly go on hiding
  // things from someone who has forgotten it.
  more += '<div class="sec" id="histEx"><h4>Not recorded' + (exN ? ' · ' + exN : '') + '</h4>' +
    '<div class="io">Left out of history. Capture, the live tabs and alerts still see them. ' +
    'A program keeps only its name and when it was first and last seen, so a ' +
    'new one is still noticed; a host is not written at all. A plain host name ' +
    'covers its subdomains, and <code class="k">*</code> matches anything.</div>' +
    ex.programs.map(p => ['program', p]).concat(ex.hosts.map(p => ['host', p])).map(([k, p]) =>
      '<div class="row exrow"><span>' + esc(p) + '<span class="kind">' + k + '</span></span>' +
      '<button class="btn-sm" data-exdel="' + k + '" data-pat="' + esc(p) + '" ' +
      'aria-label="Record ' + esc(p) + ' again">Remove</button></div>').join('') +
    '<div class="exadd"><select id="exKind" aria-label="What to leave out">' +
      '<option value="program">Program</option><option value="host">Host</option></select>' +
      '<input type="text" id="exPat" maxlength="253" placeholder="chrome.exe · example.com" ' +
      'aria-label="Program or host to leave out of history">' +
      '<button class="btn-sm" id="exAdd">Add</button></div>' +
    (histExMsg ? '<div class="io" role="status" id="exMsg">' + esc(histExMsg) + '</div>' : '') +
    '</div>';

  more += '<div class="sec"><h4>Storage</h4><div class="row"><span>File</span>'+
       '<span>'+esc(s.path)+'</span></div>'+
       '<div class="row"><span>Size</span><span>'+esc(hb(s.size))+' · usage kept '+
       s.retain_days+' days, alerts '+s.alert_retain_days+'</span></div>'+
       '<div class="rowbtns"><button class="btn-sm" id="histFlush">Flush now</button>'+
       '<button class="btn-sm danger" id="histWipe">Erase all history</button></div>'+
       '</div>';

  const as = (lastStatus && lastStatus.autostart) || {};
  more += '<div class="sec"><h4>Start with Windows</h4>';
  if (!as.supported){
    more += '<div class="io">Windows only.</div>';
  } else if (as.exists){
    more += '<div class="row"><span>Status</span><span style="color:var(--in)">'+
         'registered as a scheduled task</span></div>';
    if (as.command) more += '<div class="row"><span>Runs</span><span>'+esc(as.command)+'</span></div>';
    if (as.run_as)  more += '<div class="row"><span>As</span><span>'+esc(as.run_as)+'</span></div>';
    if (as.last_run) more += '<div class="row"><span>Last run</span><span>'+esc(as.last_run)+'</span></div>';
    more += '<div class="io" style="margin-top:6px">Remove it with '+
         '<code class="k">NetScope.exe --remove-task</code>.</div>';
  } else {
    more += '<div class="io">Not set up. From an <b>elevated</b> Command Prompt:<br>'+
         '<code class="k">NetScope.exe --install-task</code><br><br>'+
         'This registers a logon task that runs with administrator rights and '+
         'no UAC prompt. The Run key cannot do that for an elevated program.</div>';
  }
  more += '</div>';

  h += '<div class="sec"><details class="more" id="histMore"><summary><h4>More</h4>' +
       '<span class="hint">alerts, ' +
       (exN ? '<b id="exCount">' + exN + ' not recorded</b>' : 'not recorded') +
       ', storage, start with Windows</span></summary>' + more + '</details></div>';

  $('p-history').innerHTML = h;
  $('p-history').querySelectorAll('details[data-fold]').forEach(x =>
    x.ontoggle = () => { histFold[x.dataset.fold] = x.open; });

  document.querySelectorAll('#p-history [data-days]').forEach(b =>
    b.onclick = () => { histDays = Number(b.dataset.days); forgetDetails(); refreshTab('history'); });
  $('histIface').onchange = e => { histIface = e.target.value; forgetDetails(); refreshTab('history'); };
  $('p-history').querySelectorAll('[data-exdel]').forEach(b =>
    b.onclick = () => removeExclusion(b.dataset.exdel, b.dataset.pat));
  $('exAdd').onclick = () => addExclusion($('exKind').value, $('exPat').value);
  $('exPat').onkeydown = e => { if (e.key === 'Enter') $('exAdd').click(); };
  const fl = $('histFlush');
  if (fl) fl.onclick = () => control({action:'history_flush'})
    .then(() => refreshTab('history'));
  const wp = $('histWipe');
  if (wp) wp.onclick = () => {
    if (confirm('Erase all recorded history? This cannot be undone.'))
      control({action:'history_wipe'}).then(() => { alertLog = null; refreshTab('history'); });
  };
  wireDailyHover(daily);
  wireDayPanel();
}

function wireDailyHover(rows){
  const wrap = $('cw-daily'), tip = $('tip-daily');
  if (!wrap || !tip) return;
  const svg = wrap.querySelector('svg');
  wrap.querySelectorAll('.hitrect').forEach(hit => {
    const i = Number(hit.dataset.i), r = rows[i];
    const grp = wrap.querySelector('.colgroup[data-i="'+i+'"]');
    const show = ev => {
      grp && grp.classList.add('hot');
      histHot(i, 'chart');
      // textContent-style assembly: every value is escaped, no raw interpolation.
      tip.innerHTML = '<div class="th">'+esc(r.day)+'</div>'+
        '<div class="tr"><span><span class="sw" style="background:var(--series-in)"></span>▼ received</span><b>'+esc(hb(r.bytes_in))+'</b></div>'+
        '<div class="tr"><span><span class="sw" style="background:var(--series-out)"></span>▲ sent</span><b>'+esc(hb(r.bytes_out))+'</b></div>'+
        '<div class="tr"><span>packets</span><b>'+Number(r.packets).toLocaleString()+'</b></div>'+
        '<div class="tr"><span>' + (r.day === histDayOpen ? 'click to close' : 'click for its hours, programs, hosts') +
        '</span></div>';
      tip.classList.add('on');
      const box = wrap.getBoundingClientRect();
      const x = (ev.clientX !== undefined ? ev.clientX - box.left : box.width / 2);
      // Flip to the other side of the pointer near the right edge, so the
      // tooltip never sits on top of the column it is describing.
      const w = tip.offsetWidth;
      const left = (x > box.width / 2) ? x - w - 12 : x + 12;
      tip.style.left = Math.max(4, Math.min(box.width - w - 4, left)) + 'px';
      tip.style.top = '4px';
    };
    const hide = () => { grp && grp.classList.remove('hot'); tip.classList.remove('on'); histHot(-1, 'chart'); };
    hit.addEventListener('pointermove', show);
    hit.addEventListener('pointerleave', hide);
    hit.addEventListener('focus', show);
    hit.addEventListener('blur', hide);
    hit.addEventListener('click', () => { hide(); openDay(r.day); });
    hit.addEventListener('keydown', e => {
      if (e.key === 'Enter' || e.key === ' '){ e.preventDefault(); openDay(r.day); }
    });
    hit.setAttribute('tabindex', '0');
    hit.setAttribute('role', 'button');
    hit.setAttribute('aria-label', r.day + ': ' + hb(r.bytes_in + r.bytes_out));
  });
}

/* ---------------- alerts ---------------- */

const RULE_LABELS = {
  new_process:     'A program uses the network for the first time',
  new_host:        'First contact with a host (chatty — off by default)',
  threshold:       'A program moves a lot in an hour',
  cleartext_creds: 'Credentials sent in the clear',
  cleartext_proto: 'Unencrypted protocols (FTP, Telnet, POP3, IMAP)',
  cert_problems:   'Expired, self-signed or weakly signed certificates',
  dns_resolver:    'DNS going to an unexpected resolver',
  port_scan:       'Many distinct ports/hosts touched in a short burst',
  dhcp_rogue_server: 'An unexpected DHCP server hands out a lease',
  arp_spoof:       'The MAC address answering for an IP changes',
  rogue_ra:        'An unexpected IPv6 router advertises itself',
  checkin:         'A program starts checking in with a host on a schedule',
};

function ago(ts){
  const s = Math.max(0, Math.round(Date.now()/1000 - ts));
  if (s < 60) return s + 's ago';
  if (s < 3600) return Math.round(s/60) + 'm ago';
  return Math.round(s/3600) + 'h ago';
}

/* The tab is two piles. "Needs you" is a card per program or device that
   wants a decision, kept by the server across restarts and Clear alerts.
   "Recorded" is everything else from today, one folded line per kind, since
   it needs nothing and reads best as a count. Earlier days come from the log
   in the history database (the security record, so it has no Dismiss), or,
   with history off, from this session's own list. The old "This session /
   Past N days" switch is gone: Earlier days replaced it. */
let alertLog = null, lastAlerts = null;
/* Which folds are open, by key: a section's id, 'rec:<kind>' for a Recorded
   line, 'day:<day>:<kind>' for one under Earlier days, 'why:<id>' and
   'lwhy:<id>' for a "Why did this fire?". Kept here rather than read back
   from the DOM, so the 2.5 s redraw puts each one back as it was. Per page
   load, like History's folds: folded is the default. */
let alertFold = {};
// A card's last refusal from the server (a gone file can't be trusted), by id.
let cardMsg = {};

async function loadAlertLog(more){
  const have = alertLog && alertLog.enabled && alertLog.rows.length;
  const q = more && have ? '?before=' + alertLog.rows[alertLog.rows.length - 1].id
          : have ? '?after=' + alertLog.rows[0].id + '&limit=500' : '';
  const d = await (await api('/api/alert_log' + q)).json();
  if (!d.enabled){ alertLog = {enabled: false, error: d.error, rows: []}; return; }
  if (q && !more && (d.more || d.counts.newest < alertLog.rows[0].id)){
    // Too many new ones to join up, or the log was erased: start over.
    alertLog = null;
    return loadAlertLog(false);
  }
  if (!q) alertLog = {enabled: true, rows: d.alerts, more: d.more};
  else if (more){ alertLog.rows.push(...d.alerts); alertLog.more = d.more; }
  else alertLog.rows = d.alerts.concat(alertLog.rows);
  alertLog.counts = d.counts; alertLog.days = d.retain_days;
}


const pad2 = n => String(n).padStart(2, '0');
function dayKey(ts){
  const t = new Date(ts * 1000);
  return t.getFullYear() + '-' + pad2(t.getMonth() + 1) + '-' + pad2(t.getDate());
}
const hm = ts => { const t = new Date(ts * 1000); return pad2(t.getHours()) + ':' + pad2(t.getMinutes()); };
// "14:05" today, "Mon 24 Nov 14:05" before.
const whenShort = ts => (dayKey(ts) === dayKey(Date.now() / 1000) ? '' :
  new Date(ts * 1000).toLocaleDateString([], {weekday: 'short', day: 'numeric', month: 'short'}) + ' ') + hm(ts);
function dayLabel(day){
  const now = Date.now() / 1000;
  if (day === dayKey(now)) return 'Today';
  if (day === dayKey(now - 86400)) return 'Yesterday';
  const [y, m, dd] = day.split('-').map(Number);
  return new Date(y, m - 1, dd).toLocaleDateString([], {weekday: 'short', day: 'numeric', month: 'short'});
}

/* Recorded lines, by kind, in this order. A rule not listed here still gets
   a line ("Other"): what was recorded is never left off the tab. */
const REC_KINDS = [
  ['programs',  'New programs',     ['new_process']],
  ['devices',   'Devices',          ['arp_spoof']],
  ['checkins',  'Check-ins',        ['checkin']],
  ['bandwidth', 'Bandwidth',        ['threshold']],
  ['network',   'Network',          ['dns_resolver', 'dhcp_rogue_server', 'rogue_ra', 'port_scan']],
  ['insecure',  'Insecure traffic', ['cleartext_proto', 'cleartext_creds', 'cert_problems']],
  ['hosts',     'New hosts',        ['new_host']],
  ['blocks',    'Blocks',           ['block', 'unblock', 'end']],
  ['other',     'Other',            []],
];
const recKind = rule => (REC_KINDS.find(k => k[2].includes(rule)) || REC_KINDS[REC_KINDS.length - 1])[0];

// The titles a card falls back on when its alert has gone from the session
// (cleared, or from before a restart); the server's PROGRAM_TITLES.
const CARD_TITLES = {
  unsigned_writable: 'Unsigned program in a folder anyone can write to',
  windows_name_misplaced: 'Program with a Windows name outside Windows',
  no_file: 'New program whose file can\'t be found',
  unchecked: 'New program whose signature couldn\'t be checked',
};

function foldAttr(key){ return ' data-fkey="' + esc(key) + '"' + (alertFold[key] ? ' open' : ''); }

/* One recorded line: "Label · count", the first three subjects, and (open)
   its alerts, each drawn by `item`. */
function recLine(kind, rows, key, item, day){
  const label = REC_KINDS.find(k => k[0] === kind)[1];
  const subs = [...new Set(rows.map(a => a.subject || a.process || a.title))];
  return '<details class="recline" data-kind="' + kind + '"' + (day ? ' data-day="' + day + '"' : '') +
    foldAttr(key) + '><summary><span class="k">' + label + ' · ' + rows.length + '</span>' +
    '<span class="w">' + esc(subs.slice(0, 3).join(', ') + (subs.length > 3 ? ', …' : '')) + '</span>' +
    '</summary><div class="body">' + rows.map(item).join('') + '</div></details>';
}

// Rows split into lines by kind, in REC_KINDS order.
function recLines(rows, keyOf, item, day){
  const by = {};
  rows.forEach(a => (by[recKind(a.rule)] = by[recKind(a.rule)] || []).push(a));
  return REC_KINDS.filter(k => by[k[0]]).map(k => recLine(k[0], by[k[0]], keyOf(k[0]), item, day)).join('');
}

/* One alert from this session, with today's controls. */
function alertItem(a, d){
  const why = (d.why || {})[a.rule];
  return '<div class="alert ' + esc(a.severity) + '">' +
    '<div class="t"><span class="ti">' + esc(a.title) + '</span>' +
    '<span class="when">' + (a.count > 1 ? '×' + a.count + ' · ' : '') + ago(a.ts) + '</span></div>' +
    '<div class="d">' + esc(a.detail) + '</div>' +
    '<div class="rl" title="' + esc(why || '') + '">' + esc(a.rule) +
      (a.process ? ' · ' + esc(a.process) : '') + '</div>' +
    (why ? '<details class="why" data-aid="' + a.id + '"' + foldAttr('why:' + a.id) +
      '><summary>Why did this fire?</summary>' + esc(why) + '</details>' : '') +
    '<div class="rowbtns">' +
      // A device that was replaced, and has stayed so, is usually new kit.
      (a.rule === 'arp_spoof' && a.pile !== 'needs'
        ? '<button class="btn-sm" data-newrouter="' + a.id + '">It\'s my new router</button>' : '') +
      (a.subject ? '<button class="btn-sm" data-mute="' + esc(a.rule) +
        '" data-subject="' + esc(a.subject) + '" title="Stop this rule reporting ' + esc(a.subject) +
        ', and leave it watching everything else">Mute ' + esc(a.subject) + '</button>' +
        '<button class="btn-sm" data-mute1h="' + esc(a.rule) +
        '" data-subject="' + esc(a.subject) + '">Mute 1h</button>' : '') +
      // A "Blocked ..." note undoes itself while the block stands; once it
      // is gone (from here or from Connections > Blocked) it says so.
      (a.rule === 'block' && a.block_id
        ? ((d.blocked || []).includes(a.block_id)
            ? '<button class="btn-sm" data-aunblock="' + esc(a.block_id) + '">Unblock</button>'
            : '<span class="hint" style="margin:0 6px 0 0;align-self:center">no longer blocked</span>')
        : '') +
      '<button class="btn-sm" data-dismiss="' + a.id + '">Dismiss</button>' +
      (alertMenuItems(a).length ? '<button class="btn-sm" data-amenu="' + a.id +
        '" aria-haspopup="menu">Don\'t record / Block…</button>' : '') +
    '</div></div>';
}

/* One row of the log: dated, no Dismiss (the log is the record), and
   "needed you" on what was a card. */
function logItem(a, d){
  const why = (d.why || {})[a.rule];
  const muted = (d.mutes || []).some(m => m.rule === a.rule && m.subject === a.subject);
  const needed = a.pile === 'needs';
  return '<div class="alert logrow ' + esc(a.severity) + (needed ? ' needed' : '') + '">' +
    '<div class="t"><span class="ti">' + esc(a.title) + '</span>' +
    '<span class="when">' + (needed ? '<span class="tag">needed you</span>' : '') +
      esc(new Date(a.ts * 1000).toLocaleString()) + '</span></div>' +
    '<div class="d">' + esc(a.detail) + '</div>' +
    '<div class="rl" title="' + esc(why || '') + '">' + esc(a.rule) +
      (a.process ? ' · ' + esc(a.process) : '') + '</div>' +
    (why ? '<details class="why" data-lid="' + a.id + '"' + foldAttr('lwhy:' + a.id) +
      '><summary>Why did this fire?</summary>' + esc(why) + '</details>' : '') +
    (a.subject || alertMenuItems(a).length ? '<div class="rowbtns">' + (!a.subject ? '' : muted
      ? '<button class="btn-sm" data-unmute="' + esc(a.rule) + '" data-subject="' + esc(a.subject) +
        '" title="' + esc(a.subject) + ' is muted for this rule">Unmute ' + esc(a.subject) + '</button>'
      : '<button class="btn-sm" data-mute="' + esc(a.rule) + '" data-subject="' + esc(a.subject) +
        '" title="Stop this rule reporting ' + esc(a.subject) + ', and leave it watching ' +
        'everything else">Mute ' + esc(a.subject) + '</button>') +
      (alertMenuItems(a).length ? '<button class="btn-sm" data-lmenu="' + a.id +
        '" aria-haspopup="menu">Don\'t record / Block…</button>' : '') + '</div>' : '') +
    '</div>';
}

/* Earlier days, by local day, newest first; within a day, what needed you
   first, then a line per kind. */
function daysHTML(rows, d, item){
  const days = [], by = {};
  rows.forEach(a => { const k = dayKey(a.ts); if (!by[k]){ by[k] = []; days.push(k); } by[k].push(a); });
  return days.map(day => {
    const rs = by[day], needs = rs.filter(a => a.pile === 'needs');
    return '<div class="eday" data-day="' + day + '"><h5>' + esc(dayLabel(day)) + ' · ' + rs.length + '</h5>' +
      needs.map(a => item(a, d)).join('') +
      recLines(rs.filter(a => a.pile !== 'needs'), k => 'day:' + day + ':' + k, a => item(a, d), day) +
      '</div>';
  }).join('');
}

function earlierHTML(d){
  const today = dayKey(Date.now() / 1000);
  if (!d.log_days){
    // No log: this session is all there is. Its earlier days are here, and
    // today's alerts behind a card, which Recorded leaves out.
    const rows = (d.alerts || []).filter(a => dayKey(a.ts) !== today || a.pile === 'needs');
    return '<div class="hint" style="margin:0 0 6px">History is off, so alerts are only kept for ' +
      'this session. Start without <code class="k">--no-history</code> to keep a log.</div>' +
      (rows.length ? daysHTML(rows, d, alertItem) : '<div class="nquiet">Nothing else this session.</div>');
  }
  const L = alertLog;
  if (!L) return '<div class="nquiet">Loading the alert log…</div>';
  if (!L.enabled) return '<div class="nquiet">The alert log can\'t be read' +
    (L.error ? ': ' + esc(L.error) : '') + '.</div>';
  const c = L.counts || {total: 0, high: 0, warn: 0};
  const days = L.days || d.log_days;
  let h = '<div class="hint" style="margin:0 0 6px">' +
    (c.total ? c.total.toLocaleString() + ' logged · ' + c.high + ' high · ' + c.warn + ' warn. ' : '') +
    'Kept on disk for ' + days + ' days, including earlier sessions. Clear alerts and restarts ' +
    'don\'t remove them; <a href="#" id="wipeJump">Erase all history</a> on the History tab does.</div>';
  // Today too: a card settled today (trusted, dismissed) is in no other
  // list, and its "needed you" row is listed first.
  h += L.rows.length ? daysHTML(L.rows, d, logItem)
                     : '<div class="nquiet">Nothing logged yet.</div>';
  if (L.more) h += '<div class="rowbtns"><button class="btn-sm" id="alertMore">Show older</button></div>';
  return h;
}

/* The packet row menu's "Don't record" and "Block" items, for an alert: rows
   scroll by in seconds, and the alert is often where you first see something
   you want gone. A log row has no host name or pid, only process and peer. */
function alertMenuItems(a){
  if (!a) return [];
  const proc = a.process && !/^[(-]/.test(a.process) && !/^pid \d+$/.test(a.process) ? a.process : '';
  const addr = a.peer && tlIsIP(a.peer) && !isGroupIP(a.peer) ? a.peer : '';
  const host = a.host || a.peer || '';
  const keep = [];
  if (proc) keep.push(['Don\'t record ' + proc + ' in History', () => addExclusion('program', proc)]);
  if (host && !isGroupIP(host) && !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(host))
    keep.push(['Don\'t record ' + host + ' in History', () => addExclusion('host', host)]);
  const blk = blockItems({addr, port: 0, proto: '', pid: a.pid, process: proc,
                         host: a.host && !tlIsIP(a.host) ? a.host : ''});
  return keep.concat(keep.length && blk.length ? [null] : [], blk);
}

function openAlertMenu(a, btn){
  const items = alertMenuItems(a);
  if (!items.length) return;
  const r = btn.getBoundingClientRect();
  showRowMenu(items, 'Blocks are listed, and undone, under Connections > Blocked. ' +
              'What isn\'t recorded is listed on the History tab.',
              r.left, r.bottom + 2);
}

// History's "See them on the Alerts tab" opens Earlier days there.
$('p-history').addEventListener('click', e => {
  if (e.target.id !== 'alertsJump') return;
  e.preventDefault();
  alertFold.earlierSec = true;
  showTab('alerts');
});

/* Needs you: one card per open decision. */
function needsCard(c, d){
  const x = c.data || {}, al = (d.alerts || []).find(a => a.card === c.id);
  const kv = (k, v, cls) => '<span>' + k + '</span><span class="' + (cls || 'm') + '">' + v + '</span>';
  const btn = (act, label, cls, title) => '<button class="btn-sm' + (cls ? ' ' + cls : '') +
    '" data-nact="' + act + '"' + (title ? ' title="' + esc(title) + '"' : '') + '>' + label + '</button>';
  let title, rows = '', talk = '', btns = '';
  if (c.kind === 'arp'){
    title = (al && al.title) || 'Another device is claiming ' + (x.ip || c.subject);
    rows = kv('Adapter', esc(x.iface || '')) + kv('Address', esc(x.ip || c.subject)) +
      (x.macs || []).map(m => kv('MAC', '<span class="mac">' + esc(m.mac) + '</span> <span class="ls">· last seen ' +
        esc(whenShort(m.last_seen)) + '</span>', '')).join('');
    btns = btn('packets', 'Show packets', '', 'Filter the table to ARP') +
      btn('expected', 'Expected', '', 'Both devices are meant to answer for this address: ' +
          'stop reporting it') +
      btn('dismiss', 'Dismiss');
  } else {
    const name = x.name || c.subject;
    title = (al && al.title) || CARD_TITLES[x.reason] || 'New program';
    // Each signature state says what it is: only unsigned and invalid are
    // findings; a check that failed, or a file that is gone, is not "not signed".
    const faint = t => '<span style="color:var(--faint)">' + t + '</span>';
    const sigRow = x.sig === 'valid' ? [esc(x.signer || 'signed'), 'm']
      : x.sig === 'unsigned' ? ['not signed', 'bad']
      : x.sig === 'invalid' ? ['signature not valid' + (x.signer ? ' · ' + esc(x.signer) : ''), 'bad']
      : x.sig === 'unknown' ? [faint('couldn\'t be checked'), '']
      : [faint('file not found'), ''];
    rows = kv('Program', esc(name)) +
      kv('Where', x.path ? esc(x.path) : 'file not found', x.path ? 'm' : 'bad') +
      kv('Signed', sigRow[0], sigRow[1]) +
      kv('Started by', x.parent ? esc(x.parent) : '<span style="color:var(--faint)">not known</span>') +
      kv('First seen', esc(whenShort(x.first_seen || c.ts)), '');
    const hosts = x.talk_hosts || [], shown = hosts.slice(0, 8);
    if (shown.length){
      talk = '<div class="talks">' + shown.map(t => '<div class="talk"><span class="h" title="' +
          esc(t.host) + '">' + esc(t.host) + '</span><span class="n">' + t.conns + ' conn · ' +
          esc(hb(t.in)) + ' ▼ ' + esc(hb(t.out)) + ' ▲</span></div>').join('') +
        (hosts.length > shown.length ? '<div class="asof">and ' + (hosts.length - shown.length) +
          ' more</div>' : '') +
        (x.talk_at && Date.now() / 1000 - x.talk_at > 60 ? '<div class="asof">as of ' + hm(x.talk_at) + '</div>' : '') +
        '</div>';
    }
    const proc = name && !/^[(-]/.test(name) ? name : '';
    if (lastStatus && lastStatus.blocking && proc && blockItems({pid: x.pid, process: proc}).length)
      btns += btn('block', 'Block', 'danger', 'Block ' + (x.path || proc) + ' from using the network (a Windows Firewall rule on this file)');
    if (x.sig !== 'missing' && x.reason !== 'no_file')
      btns += btn('trust', 'It\'s mine', '', 'Record this file, at its hash now, as yours. A program is only judged the first time its name is seen, so later updates or replacements of it are not checked again');
    btns += btn('packets', 'Show packets', '', 'Filter the table to ' + name) + btn('dismiss', 'Dismiss');
  }
  return '<div class="ncard" data-nid="' + c.id + '" data-kind="' + esc(c.kind) + '">' +
    '<div class="t"><span class="ti">' + esc(title) + '</span><span class="when">' + esc(whenShort(c.ts)) + '</span></div>' +
    '<div class="nkv">' + rows + '</div>' + talk +
    (cardMsg[c.id] ? '<div class="nerr" role="status">' + esc(cardMsg[c.id]) + '</div>' : '') +
    '<div class="rowbtns">' + btns + '</div></div>';
}

function needsHTML(d){
  const cards = d.needs || [];
  let h = '<div class="sec" id="needsSec"><h4>Needs you' + (cards.length ? ' · <b>' + cards.length + '</b>' : '') + '</h4>';
  if (!cards.length)
    h += '<div class="nquiet">Nothing needs you · ' + (d.last_program_check
      ? 'last program checked ' + hm(d.last_program_check)
      : 'watching since ' + hm(d.watching_since || Date.now() / 1000)) + '</div>';
  return h + cards.map(c => needsCard(c, d)).join('') + '</div>';
}

function showPackets(expr){
  setView('table');
  $('find').value = expr;
  $('find').dispatchEvent(new Event('input'));
}

function needsAct(card, act, btn){
  const x = card.data || {};
  if (act === 'packets')
    return showPackets(card.kind === 'arp' ? 'arp' : 'process == "' + String(x.name || card.subject).replace(/"/g, '') + '"');
  if (act === 'block' && !confirm('Block ' + (x.name || card.subject) + ' from using the network at all? ' +
      'This adds a Windows Firewall rule for that program file and ends its open TCP connections. ' +
      'It stays in force until you remove it under Connections > Blocked.')) return;
  if (btn) btn.disabled = true;           // until the redraw that follows
  return api('/api/control', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({action: 'needs_act', id: card.id, act})})
    .then(r => r.json().then(j => ({ok: r.ok, j})))
    .then(({ok, j}) => {
      if (ok){ delete cardMsg[card.id]; if (j.status) renderStatus(j.status); }
      else cardMsg[card.id] = j.error || 'That did not work.';
      if (act === 'block') lastBlocksAt = 0;
      return refreshTab('alerts');
    }).catch(() => {});
}

// The pane's own links and the new piles' buttons, by delegation.
$('p-alerts').addEventListener('click', e => {
  const t = e.target.closest('a,button');
  if (!t) return;
  if (t.id === 'wipeJump'){
    // The log's "Erase all history" opens History at that button. History
    // draws on its own schedule once shown, so the button is waited for.
    e.preventDefault();
    showTab('history');
    let tries = 0;
    const go = () => {
      const b = $('histWipe');
      if (b){ $('histMore').open = true; b.scrollIntoView({block: 'center'}); b.focus({preventScroll: true}); }
      else if (++tries < 40) setTimeout(go, 100);
    };
    return go();
  }
  const d = lastAlerts || {};
  if (t.dataset.nact){
    const c = (d.needs || []).find(x => x.id === Number(t.closest('.ncard').dataset.nid));
    if (c) needsAct(c, t.dataset.nact, t);
  } else if (t.dataset.untrust){
    // Answers with the list, not a status, so not through control().
    api('/api/control', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({action: 'trust_remove', path: t.dataset.untrust})})
      .catch(() => {}).then(() => refreshTab('alerts'));
  } else if (t.dataset.newrouter){
    control({action: 'dismiss_alert', id: Number(t.dataset.newrouter)}).then(() => refreshTab('alerts'));
  }
});

/* The Alerts pane is rebuilt from the server's state every 2.5 s, which put
   every rule box back to what was last applied, so a change had to be applied
   before the next redraw or it un-clicked itself. Edits are kept here until
   Apply sends them (or the server's own state changes them under us). Keys:
   rule name, 'thr', 'toasts', 'rdns'. */
let rulesDraft = {};
const draftOr = (k, v) => (k in rulesDraft ? rulesDraft[k] : v);

function markDraft(){
  const a = $('applyRules');
  if (a) a.textContent = 'Apply changes';
}

function rulesHTML(d){
  let h = '<div class="rulegrid">';
  for (const k in RULE_LABELS){
    h += '<label><input type="checkbox" data-rule="'+k+'"'+
         (draftOr(k, d.rules[k]) ? ' checked' : '')+'> '+esc(RULE_LABELS[k])+'</label>';
  }
  h += '<label>Threshold <input type="number" id="thrMb" min="1" value="'+
       esc(String(draftOr('thr', d.threshold_mb)))+'"> MB per program per hour</label>';
  h += '<label><input type="checkbox" id="toasts"'+(draftOr('toasts', d.toasts) ? ' checked' : '')+
       (d.toasts_supported ? '' : ' disabled')+'> Windows desktop notifications'+
       (d.toasts_supported ? ' (for Needs you only)' : ' (Windows only)')+'</label>';
  h += '<label title="Looks up a name for IPs nothing on the wire has '+
       'already named. Off by default: unlike everything else here, this '+
       'sends DNS queries out."><input type="checkbox" id="reverseDns"'+
       (draftOr('rdns', d.reverse_dns) ? ' checked' : '')+'> Reverse DNS for unlabeled IPs'+
       '</label>';
  const rs = d.reverse_dns_stats;
  if (d.reverse_dns && rs){
    h += '<div class="hint" style="margin-left:23px">'+rs.attempted+
         ' looked up · '+rs.resolved+' resolved'+
         (rs.pending ? ' · '+rs.pending+' pending' : '')+
         (rs.cap_reached ? ' · limit reached, restart NetScope to resume'
                         : '')+
         '. Most unresolved IPs simply have no reverse DNS record — '+
         'that is normal, not a fault.</div>';
  }
  const ev = d.tracking_evicted;
  if (ev && (ev.processes || ev.hosts || ev.names)){
    h += '<div class="hint">Long-running limits reached: dropped the '+
         'quietest '+ev.processes+' programs, '+ev.hosts+' addresses and '+
         ev.names+' names from the running totals. Clear packets resets this.'+
         '</div>';
  }
  return h + '</div><div class="rowbtns">'+
       '<button class="btn-sm" id="applyRules">Apply'+
         (Object.keys(rulesDraft).length ? ' changes' : '')+'</button>'+
       '<button class="btn-sm danger" id="clearAlerts" title="Forget this session\'s alerts. '+
         'Needs you cards stay until you decide.">Clear alerts</button></div>'+
       '<div class="hint">Settings are remembered between runs.</div>';
}

function renderAlerts(d){
  lastAlerts = d;
  const now = Date.now() / 1000, today = dayKey(now);
  let h = needsHTML(d);

  // Recorded: today's alerts that need nothing, a line per kind.
  const rec = (d.alerts || []).filter(a => a.pile !== 'needs' && dayKey(a.ts) === today);
  h += '<div class="sec" id="recSec"><h4>Recorded, nothing to do · today</h4>' +
    (rec.length ? recLines(rec, k => 'rec:' + k, a => alertItem(a, d))
                : '<div class="nquiet">Nothing recorded today.</div>') + '</div>';

  h += '<div class="sec"><details class="fold" id="earlierSec"' + foldAttr('earlierSec') +
    '><summary><h4>Earlier days</h4>' + (d.log_days ? '<span class="hint">logged for ' +
    d.log_days + ' days</span>' : '') + '</summary>' +
    (alertFold.earlierSec ? earlierHTML(d) : '') + '</details></div>';

  // Muted subjects, listed where you can undo them. A mute you cannot see is
  // indistinguishable from a rule that stopped working, so the count is on
  // the folded line.
  const mutes = d.mutes || [];
  if (mutes.length){
    h += '<div class="sec"><details class="fold" id="mutedSec"' + foldAttr('mutedSec') +
      '><summary><h4>Muted · ' + mutes.length + '</h4></summary>' +
      mutes.map(m =>
        '<div class="mute"><span class="s">' + esc(m.subject) + '</span>' +
        '<span class="r">' + esc(m.rule) +
        (m.until ? ' · until ' + new Date(m.until*1000).toLocaleTimeString() : '') +
        '</span><button class="btn-sm" data-unmute="' + esc(m.rule) +
        '" data-subject="' + esc(m.subject) + '">Unmute</button></div>').join('') +
      '</details></div>';
  }
  // Trusted programs, for the same reason: each records a file someone said
  // was theirs. A program is only judged the first time its name is seen, so
  // a later update or replacement of a known program is not re-checked.
  const trusted = d.trusted || [];
  if (trusted.length){
    h += '<div class="sec"><details class="fold" id="trustedSec"' + foldAttr('trustedSec') +
      '><summary><h4>Trusted programs · ' + trusted.length + '</h4></summary>' +
      trusted.map(t => '<div class="trow"><span class="p">' + esc(t.name) +
        (t.changed ? ' <span style="color:var(--high)">· changed since its alert</span>' : '') +
        '<br><span class="s">' + esc(t.path) + (t.ts ? ' · ' + esc(whenShort(t.ts)) : '') + '</span></span>' +
        '<button class="btn-sm" data-untrust="' + esc(t.path) + '" aria-label="Stop trusting ' +
        esc(t.name) + '">Remove</button></div>').join('') +
      '</details></div>';
  }

  h += '<div class="sec"><details class="fold" id="rulesSec"' + foldAttr('rulesSec') +
    '><summary><h4>Rules and settings</h4></summary>' + rulesHTML(d) + '</details></div>';

  const pane = $('p-alerts');
  const act = document.activeElement;
  const focusSel = act && pane.contains(act)
    ? (act.dataset.rule ? '[data-rule="'+act.dataset.rule+'"]' : act.id ? '#'+act.id : null) : null;
  const caret = focusSel && act.selectionStart != null ? [act.selectionStart, act.selectionEnd] : null;
  pane.innerHTML = h;
  if (focusSel){
    const el = pane.querySelector(focusSel);
    if (el){
      el.focus({preventScroll: true});
      if (caret) try { el.setSelectionRange(caret[0], caret[1]); } catch (e){}
    }
  }

  // An open "why" for an alert that is gone (dismissed, muted, cleared)
  // needn't be remembered for ever.
  const live = new Set((d.alerts || []).map(a => 'why:' + a.id));
  for (const k in alertFold) if (k.startsWith('why:') && !live.has(k)) delete alertFold[k];
  pane.querySelectorAll('details[data-fkey]').forEach(x => x.addEventListener('toggle', () => {
    const k = x.dataset.fkey, was = !!alertFold[k];
    alertFold[k] = x.open;
    // Earlier days is drawn, and its log fetched, only once it is open.
    if (k === 'earlierSec' && x.open && !was){
      if (d.log_days) loadAlertLog(false).then(() => renderAlerts(lastAlerts)).catch(() => {});
      else renderAlerts(lastAlerts);
    }
  }));
  const more = $('alertMore');
  if (more) more.onclick = () => { more.disabled = true;
    loadAlertLog(true).then(() => renderAlerts(lastAlerts)).catch(() => { more.disabled = false; }); };

  pane.querySelectorAll('[data-rule]').forEach(cb =>
    cb.onchange = () => { rulesDraft[cb.dataset.rule] = cb.checked; markDraft(); });
  const thr = $('thrMb'), tst = $('toasts'), rdn = $('reverseDns');
  if (thr) thr.oninput = () => { rulesDraft.thr = thr.value; markDraft(); };
  if (tst) tst.onchange = () => { rulesDraft.toasts = tst.checked; markDraft(); };
  if (rdn) rdn.onchange = () => { rulesDraft.rdns = rdn.checked; markDraft(); };
  const apply = $('applyRules');
  if (apply) apply.onclick = () => {
    const rules = {};
    document.querySelectorAll('#p-alerts [data-rule]').forEach(
      cb => rules[cb.dataset.rule] = cb.checked);
    control({action:'alerts', rules,
             threshold_mb: Number($('thrMb').value) || 500,
             toasts: $('toasts').checked,
             reverse_dns: $('reverseDns').checked}).then(() => {
               rulesDraft = {};
               return refreshTab('alerts');
             });
  };
  const clr = $('clearAlerts');
  if (clr) clr.onclick = () => control({action:'clear_alerts'})
    .then(() => refreshTab('alerts'));

  const after = p => p.then(() => refreshTab('alerts'));
  pane.querySelectorAll('[data-mute]').forEach(b => b.onclick = () =>
    after(control({action:'mute', rule:b.dataset.mute, subject:b.dataset.subject})));
  pane.querySelectorAll('[data-mute1h]').forEach(b => b.onclick = () =>
    after(control({action:'mute', rule:b.dataset.mute1h,
                   subject:b.dataset.subject, minutes:60})));
  pane.querySelectorAll('[data-unmute]').forEach(b => b.onclick = () =>
    after(control({action:'unmute', rule:b.dataset.unmute, subject:b.dataset.subject})));
  pane.querySelectorAll('[data-dismiss]').forEach(b => b.onclick = () =>
    after(control({action:'dismiss_alert', id:Number(b.dataset.dismiss)})));
  pane.querySelectorAll('[data-aunblock]').forEach(b => b.onclick = () => {
    if (confirm('Remove this block? Traffic to it will flow again.'))
      blockCall({action: 'unblock', id: b.dataset.aunblock}).then(() => refreshTab('alerts'));
  });
  pane.querySelectorAll('[data-amenu]').forEach(b => b.onclick = () =>
    openAlertMenu((d.alerts || []).find(a => a.id === Number(b.dataset.amenu)), b));
  pane.querySelectorAll('[data-lmenu]').forEach(b => b.onclick = () =>
    openAlertMenu(((alertLog && alertLog.rows) || []).find(a => a.id === Number(b.dataset.lmenu)), b));
}

/* ---------------- streams ---------------- */

function renderStreams(d){
  const list = d.streams || [];
  if (!list.length){ $('p-streams').innerHTML = '<div class="empty">No TCP connections yet.</div>'; return; }
  $('p-streams').innerHTML = '<div class="sec"><h4>'+list.length+' connections</h4>' +
    list.map(s =>
      '<div class="item" onclick="openStream('+s.id+')">' +
        '<div class="l1"><span class="nm">'+esc(s.process)+' → '+
          esc(s.host || s.server)+'</span>' +
          '<span class="sz">'+hb(s.bytes_c2s+s.bytes_s2c)+'</span></div>' +
        '<div class="l2">#'+s.id+' · '+esc(s.hint||'TCP')+' · '+esc(s.client)+
          ' → '+esc(s.server)+' · '+s.packets+' pkts'+
          (s.closed?' · closed':'')+(s.truncated?' · truncated':'')+'</div>' +
      '</div>').join('') + '</div>';
}

function renderDhcp(d){
  const list = d.leases || [];
  if (!list.length){
    $('p-dhcp').innerHTML = '<div class="empty">No DHCP leases seen yet.</div>';
    return;
  }
  const age = s => { const h = s / 3600;
    return h >= 1 ? h.toFixed(1) + 'h lease' : Math.round(s/60) + 'm lease'; };
  $('p-dhcp').innerHTML = '<div class="sec"><h4>'+list.length+' lease'+
    (list.length===1?'':'s')+'</h4>' +
    list.map(l =>
      '<div class="item">' +
        '<div class="l1"><span class="nm">'+esc(l.hostname || '(no hostname)')+
          '</span><span class="sz">'+esc(l.ip)+'</span></div>' +
        '<div class="l2">'+esc(l.mac)+' · server '+esc(l.server)+
          (l.lease_secs ? ' · '+age(l.lease_secs) : '')+'</div>' +
      '</div>').join('') + '</div>';
}

let streamData = null, streamMode = 'text';

/* Printable runs, ASCII and UTF-16LE — the readable part of a binary protocol.
   SMB filenames are UTF-16, which is why the plain text view shows them as
   letters separated by dots. */
function stringsOf(bytes, min){
  min = min || 4;
  const seen = new Set(), out = [];
  const push = (s, tag) => {
    const k = s + tag;
    if (s.length >= min && !seen.has(k)){ seen.add(k); out.push(s + tag); }
  };
  let cur = '';
  for (let i=0;i<bytes.length;i++){
    const c = bytes[i];
    if (c>=32 && c<127) cur += String.fromCharCode(c);
    else { push(cur, ''); cur = ''; }
  }
  push(cur, '');
  for (const align of [0,1]){
    cur = '';
    for (let i=align;i+1<bytes.length;i+=2){
      if (bytes[i+1]===0 && bytes[i]>=32 && bytes[i]<127) cur += String.fromCharCode(bytes[i]);
      else { push(cur, '   ·utf-16'); cur = ''; }
    }
    push(cur, '   ·utf-16');
  }
  return out;
}

function openStream(id){
  api('/api/stream?id='+id).then(r=>r.json()).then(d => {
    if (d.error){ alert(d.error); return; }
    streamData = d;
    const s = d.summary;
    $('mId').textContent = '#'+s.id;
    $('mMeta').textContent = s.process + '   ' + s.client + '  ↔  ' +
      (s.host ? s.host+' ('+s.server+')' : s.server) +
      '   ▲' + hb(s.bytes_c2s) + '  ▼' + hb(s.bytes_s2c);
    renderConvo();
    $('overlay').classList.add('on');
  });
}

function renderConvo(){
  const d = streamData;
  if (!d) return;
  let h = '';
  const gaps = (d.sides.c2s.gaps||0) + (d.sides.s2c.gaps||0);
  if (gaps) h += '<div class="warnbar">'+gaps+' gap'+(gaps>1?'s':'')+
    ' in the captured sequence — some packets were missed, so the reconstruction is incomplete.</div>';
  if (d.clipped) h += '<div class="warnbar">Showing the first 1 MB of this connection.</div>';
  if (d.summary.hint === 'TLS') h += '<div class="warnbar">' +
    'This connection is TLS-encrypted. The bytes below are ciphertext — reassembling them does not make them readable.</div>';

  (d.blocks||[]).forEach(b => {
    const bytes = b64bytes(b.b64);
    const cls = b.dir === 0 ? 'c' : 's';
    const who = b.dir === 0 ? '▲ CLIENT → SERVER  ('+bytes.length+' bytes)'
                            : '▼ SERVER → CLIENT  ('+bytes.length+' bytes)';
    let content;
    if (streamMode === 'hex'){
      content = '<div class="hex">'+hexdump(bytes, 16)+'</div>';
    } else if (streamMode === 'strings'){
      const ss = stringsOf(bytes);
      content = ss.length ? esc(ss.join('\n'))
                          : '<span class="np">no readable strings in this block</span>';
    } else {
      let s = '';
      for (let i=0;i<bytes.length;i++){
        const c = bytes[i];
        s += (c===10||c===13||c===9||(c>=32&&c<127)) ? String.fromCharCode(c) : '·';
      }
      content = esc(s);
    }
    h += '<div class="blk '+cls+'"><div class="who">'+who+'</div>'+content+'</div>';
  });
  if (!(d.blocks||[]).length) h += '<div class="empty">No payload bytes captured on this connection.</div>';
  $('mBody').innerHTML = h;
}

$('mClose').onclick = () => $('overlay').classList.remove('on');
$('overlay').onclick = e => { if (e.target.id === 'overlay') $('overlay').classList.remove('on'); };
function setMode(m){
  streamMode = m;
  $('mText').classList.toggle('on', m === 'text');
  $('mStr').classList.toggle('on', m === 'strings');
  $('mHex').classList.toggle('on', m === 'hex');
  renderConvo();
}
$('mText').onclick = () => setMode('text');
$('mStr').onclick  = () => setMode('strings');
$('mHex').onclick  = () => setMode('hex');

/* ---------------- talkers pane ---------------- */

/* ---------------- connections ----------------
   The packet list says what happened; this says what is open. The rows come
   from the OS socket table joined to flow accounting off the capture — the
   socket table knows state and owner but no byte counts, the capture knows
   byte counts but cannot see an idle or listening socket. */

let connMode = 'active';
let lastConns = null;

function connAge(sec){
  if (sec === null || sec === undefined) return '';
  if (sec < 60) return Math.round(sec) + 's';
  if (sec < 3600) return Math.round(sec/60) + 'm';
  return (sec/3600).toFixed(1) + 'h';
}

/* TCP state names are long enough to blow out a column in a narrow panel.
   The abbreviations are unambiguous and the full name stays in the tooltip. */
const STATE_SHORT = {
  ESTABLISHED:'ESTAB', TIME_WAIT:'TIME_W', CLOSE_WAIT:'CLOSE_W',
  SYN_SENT:'SYN_S', SYN_RECV:'SYN_R', FIN_WAIT1:'FIN_W1', FIN_WAIT2:'FIN_W2',
  LAST_ACK:'LAST_ACK', CLOSING:'CLOSING', LISTEN:'LISTEN', NONE:'—',
};
function shortState(s){ return STATE_SHORT[s] || s || '—'; }

/* Windows adapter names are written for a properties dialog, not a table
   column — "PIA OpenVPN WinTUN Adapter" is 26 characters to say "PIA". Drop
   the words that appear on every adapter and keep what distinguishes it; the
   full name stays in the tooltip. */
/* Only words that are redundant on every adapter. "Ethernet", "Network" and
   "Connection" are left alone because they can be the entire name. */
const IFACE_NOISE = /\b(adapter|miniport|driver|nic|interface|virtual|wintun|tap|tun|windows)\b/gi;
function shortIface(s){
  if (!s) return '';
  let t = String(s).replace(IFACE_NOISE, ' ').replace(/\s+/g, ' ').trim() || String(s);
  // Still too long for the column: the first word is the distinguishing one.
  // "PIA OpenVPN WinTUN Adapter" -> "PIA OpenVPN" -> "PIA".
  if (t.length > 9) t = t.split(' ')[0];
  return t.length > 10 ? t.slice(0, 9) + '…' : t;
}

/* Inline activity sparkline — 60 seconds of bytes/sec for one connection.
   Deliberate choices:
   - One series, not the green/orange in-out split the footer chart uses. That
     pair fails deuteranope separation on this dark surface (measured when the
     History charts were built, which is why those are blue/orange), and the
     In and Out columns two cells away already carry direction numerically.
     What the table cannot show is *shape over time*, and that is all this is for.
   - A filled area, not a line: at 60x16 a hairline across sixty points is
     noise, while a silhouette reads as steady / bursty / stalled at a glance.
   - Scaled per row. A shared scale would flatten every ordinary connection
     into a straight line next to one busy download; magnitude is already in
     the In/Out columns, so the sparkline spends its pixels on shape.
   - No axis, no gridline, no labels: this is a mark, not a chart. */
const SPARK_W = 40, SPARK_H = 14;
function sparkSVG(series){
  if (!series || !series.length) return '';
  const n = series.length, max = Math.max(...series);
  const x = i => (i / (n - 1)) * SPARK_W;
  if (!max){
    // Genuinely idle, which is worth seeing: a flat baseline, not an empty
    // cell. An empty cell means "no data", and those are different states.
    return '<svg class="spk" viewBox="0 0 '+SPARK_W+' '+SPARK_H+'" '+
           'preserveAspectRatio="none" aria-hidden="true">'+
           '<rect x="0" y="'+(SPARK_H-1)+'" width="'+SPARK_W+'" height="1" '+
           'class="spk-base"/></svg>';
  }
  let d = 'M0,' + SPARK_H;
  for (let i = 0; i < n; i++)
    d += 'L' + x(i).toFixed(2) + ',' +
         (SPARK_H - (series[i] / max) * (SPARK_H - 1)).toFixed(2);
  d += 'L' + SPARK_W + ',' + SPARK_H + 'Z';
  return '<svg class="spk" viewBox="0 0 '+SPARK_W+' '+SPARK_H+'" '+
         'preserveAspectRatio="none" aria-hidden="true">'+
         '<path d="'+d+'" class="spk-fill"/></svg>';
}

function sparkTitle(series){
  if (!series || !series.length) return '';
  const max = Math.max(...series);
  const live = series.filter(v => v > 0).length;
  return max ? 'Peak ' + hb(max) + '/s, active ' + live + 's of the last ' +
               series.length + 's (scaled to this row)'
             : 'Idle for the last ' + series.length + 's';
}

function connRows(d){
  if (connMode === 'listening') return d.listening || [];
  if (connMode === 'recent')    return d.closed || [];
  if (connMode === 'quality'){
    // Everything that carries a measurement, worst first: loss outranks a slow
    // handshake, because a slow handshake is often just distance and loss
    // rarely is.
    return (d.connections || []).concat(d.closed || [])
      .filter(r => r.rtt != null || r.tls_ms != null || r.resent || r.dup_ack)
      .sort((a,b) => (b.resent + b.dup_ack) - (a.resent + a.dup_ack) ||
                     (b.rtt || 0) - (a.rtt || 0));
  }
  return d.connections || [];
}

function ms(v){
  if (v == null) return '';
  return v >= 1000 ? (v/1000).toFixed(2) + 's' : Math.round(v) + 'ms';
}

function renderConns(d){
  lastConns = d;
  const pane = $('p-conns');
  const counts = {active: (d.connections||[]).length,
                  listening: (d.listening||[]).length,
                  recent: (d.closed||[]).length};
  counts.blocked = lastBlocks ? lastBlocks.blocks.length
                   : ((lastStatus && lastStatus.blocks) || 0);
  counts.quality = ((d.connections||[]).concat(d.closed||[])
    .filter(r => r.rtt != null || r.tls_ms != null || r.resent || r.dup_ack)).length;
  const btn = (k, label) =>
    '<button class="btn-sm' + (connMode===k?' on':'') + '" data-cmode="'+k+'">' +
    label + ' ' + counts[k] + '</button>';

  let head = '<div class="cfilter">' + btn('active','Open') +
             btn('listening','Listening') + btn('recent','Just closed') +
             btn('quality','Quality') + btn('blocked','Blocked') + '</div>';

  if (connMode === 'blocked'){
    pane.innerHTML = head + blocksBody();
    wireConnFilter();
    wireBlocks();
    if (Date.now() - lastBlocksAt > 5000) loadBlocks();
    return;
  }

  if (d.offline)
    head += '<div class="chint">Reading a saved capture — these are the ' +
            'conversations in the file, not sockets on this machine.</div>';
  else if (d.demo)
    head += '<div class="chint">Demo traffic — invented conversations, so ' +
            'this machine\'s real sockets are deliberately left out.</div>';
  else if (!d.supported)
    head += '<div class="chint">psutil is not available, so the socket table ' +
            'cannot be read. Only conversations seen on the wire are listed.</div>';
  else if (d.error)
    head += '<div class="chint">' + esc(d.error) + '</div>';

  const rows = connRows(d);
  if (!rows.length){
    const what = connMode === 'listening' ? 'No listening sockets.'
               : connMode === 'recent' ? 'Nothing has closed recently.'
               : connMode === 'quality' ? 'Nothing measurable yet — a connection '
                 + 'needs a handshake or a TLS setup before it can be timed.'
               : 'No open connections.';
    pane.innerHTML = head + '<div class="empty">' + what + '</div>';
    wireConnFilter();
    return;
  }

  /* Two lines per connection instead of a seven-column table.
     A readable text column needs about 90px and this panel is 429 wide, so
     seven of them never fit — every previous revision of this view was me
     shaving percentages, dropping Proto, then State, and abbreviating headers
     to buy pixels that were not there. Files and Streams solved the same
     problem in the same panel long ago: put the identity on its own full-width
     line and the numbers underneath in dim text. Nothing truncates, the
     columns that had been squeezed out come back, and there are no widths left
     to argue about. */
  const listening = connMode === 'listening';
  const sep = ' <span class="sx">·</span> ';
  // Only worth saying when there is more than one adapter to distinguish.
  const showIface = new Set(rows.map(r => r.iface).filter(Boolean)).size > 1;

  const body = rows.map((r, ri) => {
    const peer = listening ? (r.laddr + ':' + r.lport)
                           : ((r.rhost || r.raddr) + ':' + r.rport);
    const title = esc(r.process + (r.pid ? ' (pid ' + r.pid + ')' : '') + '  ' +
                      r.laddr + ':' + r.lport + ' → ' +
                      (r.raddr ? r.raddr + ':' + r.rport : '—') +
                      (r.iface ? '   via ' + r.iface : ''));

    let l1 = '<span class="who">' + esc(r.process) + '</span>' +
             (listening ? '' : '<span class="ar">→</span>') +
             '<span class="peer">' + esc(peer) + '</span>';
    // The activity mark and Block go on the second line. On the first they
    // left a 12-character program and a 21-character host:port no room in
    // the 429px panel, and the identity is what the row is for.
    let tail = '';
    if (connMode === 'active')
      tail += '<span class="spw" title="' + esc(sparkTitle(r.spark)) + '">' +
              sparkSVG(r.spark) + '</span>';
    if (connMode === 'active' && !r.closed && r.raddr && !d.offline)
      tail += '<button class="blk" data-ri="' + ri + '" title="Block this host or program">Block</button>';
    else if (listening && !d.offline && r.process && !/^[(-]/.test(r.process))
      tail += '<button class="blk" data-ri="' + ri + '" title="Block connections to this program">Block</button>';

    const bits = [];
    if (connMode === 'quality'){
      if (r.rtt != null) bits.push('handshake <b>' + ms(r.rtt) + '</b>');
      if (r.tls_ms != null) bits.push('TLS <b>' + ms(r.tls_ms) + '</b>');
      if (r.resent) bits.push('<b class="warn">' + r.resent + '</b> resent');
      if (r.dup_ack) bits.push('<b class="warn">' + r.dup_ack + '</b> dup ACK');
    } else {
      if (r.in || r.out)
        bits.push('<span class="dn">▼</span> <b>' + hb(r.in) + '</b>' +
                  ' <span class="up">▲</span> <b>' + hb(r.out) + '</b>');
      const when = connAge(r.closed ? r.idle : r.age);
      if (when) bits.push((r.closed ? 'idle ' : '') + '<b>' + when + '</b>');
      bits.push(esc(r.proto) + (r.state ? ' ' + esc(shortState(r.state)) : ''));
      if (showIface && r.iface)
        bits.push('via <b>' + esc(shortIface(r.iface)) + '</b>');
    }

    return '<div class="citem' + (r.closed ? ' dim' : '') + '"' +
           ' data-ip="' + esc(r.raddr) + '" data-port="' + r.lport + '"' +
           ' title="' + title + '">' +
             '<div class="l1">' + l1 + '</div>' +
             (tail ? '<div class="l2 lx"><span class="nums">' + bits.join(sep) + '</span>' + tail + '</div>'
                   : '<div class="l2">' + bits.join(sep) + '</div>') +
           '</div>';
  }).join('');

  pane.innerHTML = head +
    '<div class="chint">' + (connMode === 'quality'
      ? 'Handshake and TLS setup times, measured off the wire — so they work '
        + 'on encrypted traffic too. Resent segments and duplicate ACKs are '
        + 'the shape of packet loss.'
      : 'Click a row to filter the packet list to that conversation.') +
    '</div>' + body;

  wireConnFilter();
  pane.querySelectorAll('.blk').forEach(b => b.onclick = e => {
    e.stopPropagation();
    const r = rows[Number(b.dataset.ri)], q = b.getBoundingClientRect();
    if (r) openBlockMenu(r, q.left, q.bottom + 2);
  });
  pane.querySelectorAll('.citem[data-ip]').forEach(el => {
    el.onclick = () => {
      const ip = el.dataset.ip, port = el.dataset.port;
      $('find').value = ip ? 'ip == ' + ip + ' && port == ' + port
                           : 'port == ' + port;
      $('find').dispatchEvent(new Event('input'));
    };
  });
}

/* Blocking goes through Windows Firewall, because NetScope only sees a copy of
   each packet and cannot drop one. Every block is listed here, including a
   rule that exists in the firewall without a record in NetScope: what is
   blocked should always be on screen. */
let lastBlocks = null, lastBlocksAt = 0, blockMsg = '';

function loadBlocks(){
  lastBlocksAt = Date.now();
  return api('/api/blocks').then(r => r.json()).then(d => {
    lastBlocks = d;
    if (activeTab() === 'conns' && connMode === 'blocked' && lastConns) renderConns(lastConns);
  }).catch(() => {});
}

function blockCall(body){
  return api('/api/control', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body)}).then(r => r.json().then(d => ({ok: r.ok, d}))).then(({ok, d}) => {
      blockMsg = ok ? '' : (d.error || 'That did not work.');
      if (ok) renderStatus(d.status);
      lastBlocksAt = 0;
      return loadBlocks().then(() => { if (!ok) alert(blockMsg); return ok; });
    });
}

function askBlock(text, body){
  if (!confirm(text)) return;
  const go = () => blockCall(body);
  if (lastStatus && lastStatus.blocking) return go();
  if (!confirm('Blocking is switched off. Turn it on? It lets this dashboard add ' +
               'Windows Firewall rules (NetScope-block-*), and every one is listed ' +
               'under Connections > Blocked.')) return;
  return blockCall({action: 'blocking', enabled: true}).then(ok => ok && go());
}

/* The menu items that block something, for one connection or packet or lane.
   t: {addr, port, proto, pid, process, host, lport, inbound}. Any part may be
   missing: a timeline lane for a program has only a name, one for a host name
   has no address. `lport` with `inbound` is a port something here listens on,
   which only the Connections tab knows. */
function blockItems(t){
  const items = [];
  const undo = '\n\nOpen TCP connections it covers are ended now. It stays in force ' +
               'until you remove it under Connections > Blocked.';
  const isMac = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(t.addr || '');
  const P = String(t.proto || 'tcp').toUpperCase();
  const local = t.inbound && t.lport ? t.lport : 0;
  if (t.addr && !isMac && tlIsIP(t.addr)){
    const ep = t.addr + (t.port ? ':' + t.port : '');
    items.push(['Block host ' + t.addr, () => askBlock(
      'Block all traffic to and from ' + t.addr + '?' + undo,
      {action: 'block', kind: 'host', address: t.addr})]);
    items.push(['Block host ' + t.addr + ', inbound only', () => askBlock(
      'Block ' + t.addr + ' from connecting to this machine? This machine can still ' +
      'reach it.' + undo,
      {action: 'block', kind: 'host', address: t.addr, dir: 'in'})]);
    if (t.port && !t.inbound)
      items.push(['Block ' + ep + ' only (' + P + ', outbound)', () => askBlock(
        'Block outbound ' + P + ' connections to ' + ep +
        '? Other ports on that host are unaffected.' + undo,
        {action: 'block', kind: 'host', address: t.addr, port: t.port, proto: t.proto})]);
    if (local)
      items.push(['Block ' + t.addr + ' to local port ' + local + ' only (' + P + ', inbound)', () => askBlock(
        'Block ' + t.addr + ' from connecting to port ' + local + ' (' + P + ') here? ' +
        'Other ports are unaffected.' + undo,
        {action: 'block', kind: 'host', address: t.addr, lport: local, proto: t.proto})]);
  }
  // By name: the firewall only knows addresses, so the server keeps the rule
  // up to date with the ones DNS gives this name.
  if (t.host && !tlIsIP(t.host) && !isGroupIP(t.host) && /^[a-z0-9_][a-z0-9_.-]*$/i.test(t.host))
    items.push(['Block name ' + t.host, () => askBlock(
      'Block all traffic to and from ' + t.host + '? The rule holds the addresses it has ' +
      'now and gains each new one a captured DNS answer gives it. An address shared ' +
      'with other sites (a CDN) is blocked for them too.' + undo,
      {action: 'block', kind: 'name', name: t.host})]);
  if ((t.pid || t.process) && t.process && !/^[(-]/.test(t.process)){
    const prog = {action: 'block', kind: 'program', pid: t.pid || undefined, name: t.process};
    items.push(['Block program ' + t.process, () => askBlock(
      'Block ' + t.process + ' from using the network at all? This covers that program file ' +
      'on every outbound connection.' + undo, prog)]);
    items.push(['Block program ' + t.process + ', inbound only', () => askBlock(
      'Block connections to ' + t.process + ' from elsewhere? It can still make its own.' + undo,
      Object.assign({dir: 'in'}, prog))]);
    if (local)
      items.push(['Block ' + t.process + ' on local port ' + local + ' only (' + P + ', inbound)', () => askBlock(
        'Block connections to ' + t.process + ' on port ' + local + ' (' + P + ')? Its other ' +
        'ports are unaffected.' + undo,
        Object.assign({lport: local, proto: t.proto}, prog))]);
  }
  return items;
}

function openBlockMenu(r, x, y){
  const d = lastConns || {};
  // A connection is inbound when its local port is one this machine listens on.
  const inbound = r.state === 'LISTEN' || (d.listening || []).some(l =>
    l.proto === r.proto && l.lport === r.lport);
  const items = blockItems({addr: r.raddr, port: r.rport, proto: r.proto, pid: r.pid,
                            process: r.process, host: r.rhost, lport: r.lport, inbound});
  // Ending one connection blocks nothing. Windows can only do it for IPv4
  // TCP, so an IPv6 one says so instead of offering it.
  const tcp = r.proto === 'tcp' && r.raddr && !/^(LISTEN|TIME_WAIT|CLOSE)/.test(r.state || '');
  const v4 = tcp && !String(r.raddr).includes(':') && !String(r.laddr).includes(':');
  if (v4)
    items.unshift(['End this connection', () => {
      const done = askBlock(
        'End this connection to ' + r.raddr + ':' + r.rport + '? Nothing is blocked: ' +
        (r.process && r.process !== '-' ? r.process : 'the program') + ' can connect again.',
        {action: 'end', laddr: r.laddr, lport: r.lport, raddr: r.raddr, rport: r.rport});
      if (done) done.then(ok => ok && refreshTab('conns'));
    }], null);
  showRowMenu(items, tcp && !v4
    ? 'Windows can only end IPv4 connections; to stop this one, close or block the program.'
    : 'A Windows Firewall rule; undo it under Blocked.', x, y);
}

function blocksBody(){
  const d = lastBlocks;
  if (!d) return '<div class="empty">Loading\u2026</div>';
  let h = '<label class="bopt"><input type="checkbox" id="blkOn"' + (d.enabled ? ' checked' : '') +
          (d.available ? '' : ' disabled') + '><span>Allow blocking from this dashboard. ' +
          'Each block is a Windows Firewall rule named NetScope-block-\u2026, kept across restarts.</span></label>';
  if (d.demo)
    h += '<div class="chint">Demo mode: blocks here are pretend and never reach the real firewall.</div>';
  else if (!d.available)
    h += '<div class="chint">Blocking needs Windows and administrator rights.</div>';
  if (blockMsg) h += '<div class="berr">' + esc(blockMsg) + '</div>';
  if (!d.blocks.length)
    return h + '<div class="empty">Nothing is blocked. Use Block on an open connection.</div>';
  const when = t => t ? new Date(t * 1000).toLocaleString() : '';
  return h + d.blocks.map(b => {
    const label = b.kind === 'program' ? b.name
                : b.kind === 'unknown' ? 'Unrecorded rule ' + b.id
                : b.kind === 'name' ? b.target
                : b.target + (b.port ? ':' + b.port + ' ' + b.proto : '');
    const bits = [b.kind === 'unknown' ? 'firewall' : b.kind];
    if (b.state === 'missing')
      bits.push('<b class="warn">rule missing from Windows Firewall</b> \u2014 not blocking');
    else if (b.state === 'unknown')
      bits.push('<b class="warn">in Windows Firewall, no record here</b>');
    else if (b.state === 'unverified') bits.push('not checked');
    else bits.push('<b>blocking</b>');
    // Blocks from before 1.35 carry no dir: a program's was outbound, a
    // host's both ways unless it named a port.
    const dir = b.dir || (b.kind === 'program' || b.port ? 'out' : 'both');
    if (b.kind !== 'unknown')
      bits.push(b.lport ? 'inbound to local port ' + b.lport + ' ' + esc(b.proto || 'TCP')
                : dir === 'in' ? 'inbound only' : dir === 'out' ? 'outbound' : 'both directions');
    if (b.kind === 'name'){
      const n = (b.ips || []).length;
      bits.push(n + (n === 1 ? ' address' : ' addresses') + ', more as DNS gives them');
      if (b.capped) bits.push('<b class="warn">address limit reached</b> \u2014 newer ones are not blocked');
    }
    if (b.kind === 'program') bits.push(esc(b.target));
    if (b.added) bits.push(esc(when(b.added)));
    return '<div class="citem" title="' + esc(label) + '"><div class="l1">' +
           '<span class="who">' + esc(label) + '</span>' +
           '<button class="blk" data-unblock="' + esc(b.id) + '">Unblock</button></div>' +
           '<div class="l2">' + bits.join(' <span class="sx">\u00b7</span> ') + '</div></div>';
  }).join('');
}

function wireBlocks(){
  const on = $('blkOn');
  if (on) on.onchange = () => blockCall({action: 'blocking', enabled: on.checked});
  $('p-conns').querySelectorAll('[data-unblock]').forEach(b => b.onclick = () => {
    if (confirm('Remove this block? Traffic to it will flow again.'))
      blockCall({action: 'unblock', id: b.dataset.unblock});
  });
}

function wireConnFilter(){
  $('p-conns').querySelectorAll('[data-cmode]').forEach(b => {
    b.onclick = () => { connMode = b.dataset.cmode; if (lastConns) renderConns(lastConns); };
  });
}

/* Throughput per adapter over the last five minutes, from the server's
   per-second counts (the page only sees a sample of packets). Now that every
   adapter is always captured, this says which one is busy: the VR router
   streaming, or traffic moving to Wi-Fi when the VPN drops. One row each,
   received up from the middle line and sent down, each on its own scale. */
let adapterData = null, adapterAt = 0;
function loadAdapters(){
  if (Date.now() - adapterAt < 1800) return;
  adapterAt = Date.now();
  api('/api/adapters').then(r => r.json()).then(d => {
    adapterData = d;
    const el = $('talkAd');
    if (el) el.innerHTML = adapterSec();
  }).catch(() => {});
}
function adapterSec(){
  const d = adapterData;
  let h = '<h4>By adapter · last ' + Math.round(((d && d.window) || 300) / 60) + ' min</h4>';
  if (!d || !d.adapters.length) return h + '<div class="empty" style="padding:6px 0">No traffic yet.</div>';
  const W = 300, H = 34, MID = H / 2, start = d.now - d.window;
  return h + '<div class="tlist adl">' + d.adapters.map(a => {
    const byS = new Map(a.series.map(x => [x[0], x]));
    let peak = 1, copy = 0, all = 0, rin = 0, rout = 0;
    a.series.forEach(x => { peak = Math.max(peak, x[1], x[2]); copy += x[3]; all += x[1] + x[2]; });
    for (let s = d.now - 4; s <= d.now; s++){ const x = byS.get(s); if (x){ rin += x[1]; rout += x[2]; } }
    let up = 'M0,' + MID, dn = 'M0,' + MID;
    for (let s = start + 1; s <= d.now; s++){
      const x = byS.get(s), px = ((s - start) / d.window * W).toFixed(1);
      up += ' L' + px + ',' + (MID - (x ? x[1] / peak * (MID - 1) : 0)).toFixed(1);
      dn += ' L' + px + ',' + (MID + (x ? x[2] / peak * (MID - 1) : 0)).toFixed(1);
    }
    up += ' L' + W + ',' + MID + ' Z'; dn += ' L' + W + ',' + MID + ' Z';
    return '<div class="t"><div class="top"><span class="nm" title="' + esc(a.name) + '">' +
      esc(a.name || '(unknown adapter)') + '</span><span class="rate">▼' + esc(hb(rin / 5)) + '/s · ▲' +
      esc(hb(rout / 5)) + '/s</span></div>' +
      '<svg viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" role="img" aria-label="' +
      esc(a.name) + ', peak ' + esc(hb(peak)) + ' per second">' +
      '<title>' + esc(a.name) + ': peak ' + esc(hb(peak)) + '/s in the last ' +
      Math.round(d.window / 60) + ' min. Received up, sent down.</title>' +
      '<path d="' + up + '" fill="var(--series-in)"/><path d="' + dn + '" fill="var(--series-out)"/>' +
      '<line class="mid" x1="0" y1="' + MID + '" x2="' + W + '" y2="' + MID + '"/></svg>' +
      '<div class="io">peak ' + esc(hb(peak)) + '/s' +
      (copy ? ' · ' + Math.round(copy / Math.max(1, all) * 100) + '% is the VPN’s encrypted copy' : '') +
      '</div></div>';
  }).join('') + '</div>';
}

function renderTalkers(s){
  loadAdapters();
  if (!s || !s.processes.length){ $('p-talkers').innerHTML = '<div class="empty">No traffic yet.</div>'; return; }
  const max = a => Math.max(1, ...a.map(x => x.in + x.out));
  const list = (items, key) => {
    const m = max(items);
    return '<div class="tlist">' + items.map(x => {
      const tot = x.in + x.out, pct = (tot/m*100).toFixed(1);
      const label = key === 'name' ? x.name : (x.name ? x.name : x.host);
      const sub = key === 'name' ? x.packets+' pkts'
                                 : (x.name ? x.host+' · ' : '') + x.packets+' pkts';
      return '<div class="t"><div class="top"><span class="nm" title="'+esc(label)+'">'+esc(label)+'</span>'+
             '<span class="by">'+hb(tot)+'</span></div>'+
             '<div class="bar"><i style="width:'+pct+'%"></i></div>'+
             '<div class="io"><span class="d">▼'+hb(x.in)+'</span> · <span class="u">▲'+hb(x.out)+
             '</span> · '+esc(sub)+'</div></div>';
    }).join('') + '</div>';
  };
  $('p-talkers').innerHTML =
    '<div class="sec" id="talkAd">' + adapterSec() + '</div>' +
    '<div class="sec"><h4>By process</h4>'  + list(s.processes, 'name') + '</div>' +
    '<div class="sec"><h4>By remote host</h4>' + list(s.hosts, 'host') + '</div>';
}

/* ================= timeline =================
   An hour of per-second totals from /api/timeline, one lane per program or
   per host. The server keeps them (the packet ring is far too short), keyed
   by what a conversation's packets have in common; the page draws lanes from
   those keys. So the display filter applies here as it does to the table,
   except for per-packet fields, which the timeline says it can't apply
   rather than quietly showing everything.

   The marks use a log scale shared by every lane. A linear one would make a
   200-byte check-in invisible next to a download, and the check-in is the
   thing worth seeing: a lane whose bursts come at a steady interval is
   marked "every ~Ns". Updaters and sync clients look like that; so does
   malware calling home. */
const TL_LANE = 26;
const TL_NO_FIELDS = {bytes: 'size', len: 'size', payload: 'payload size', info: 'Info',
                      pid: 'PID', stream: 'stream', seq: 'packet number'};
// var, not const: applyFind() redraws the timeline and can run while the
// page is still starting, before this line has been reached.
var TL = {gen: null, keys: [], secs: new Map(), newest: 0, now: 0, offline: false,
            win: 300, group: 'process', lanes: [], order: [], orderSig: '', orderAt: 0,
            sig: '', busy: false, bins: 0, start: 0};
var viewMode = 'table', tableTop = 0;
try {
  const saved = JSON.parse(localStorage.getItem('netscope-tl') || '{}');
  if ([60, 300, 900, 3600].includes(saved.win)) TL.win = saved.win;
  if (saved.group === 'host') TL.group = 'host';
} catch (e){}

function tlRecord(k){
  const [process, rhost, remote, local, dir, proto, rport, iface, outer] = k;
  const out = dir === 'out';
  const r = {process, rhost, remote, dir, proto, iface, outer: outer === 1,
             src: out ? local : remote, dst: out ? remote : local,
             sport: out ? null : rport, dport: out ? rport : null};
  r.group = isGroupIP(remote) || isGroupIP(local);
  r._hay = (process + ' ' + rhost + ' ' + remote + ' ' + local + ' ' + proto + ' ' +
            (rport == null ? '' : rport) + ' ' + iface).toLowerCase();
  return r;
}

async function tlFetch(){
  if (TL.busy) return;
  TL.busy = true;
  try {
    // The last second may still have been filling, so it is fetched again.
    const q = TL.gen == null ? '' : '?gen=' + TL.gen + '&kfrom=' + TL.keys.length +
              (TL.newest ? '&since=' + (TL.newest - 1) : '');
    const d = await (await api('/api/timeline' + q)).json();
    if (d.full || d.gen !== TL.gen){ TL.keys = []; TL.secs.clear(); TL.newest = 0; }
    if (d.kfrom !== TL.keys.length){ TL.gen = null; return; }   // start over next time
    TL.gen = d.gen;
    for (const k of d.keys) TL.keys.push(tlRecord(k));
    for (const [sec, list] of d.buckets) TL.secs.set(sec, list);
    TL.newest = d.newest; TL.now = d.now; TL.offline = d.offline;
    const cut = d.newest - d.retain;
    for (const sec of TL.secs.keys()) if (sec < cut) TL.secs.delete(sec);
  } catch (e){
  } finally { TL.busy = false; }
}

function tlUnsupported(text){
  const toks = tokenize(text), bad = [];
  for (let i = 0; i + 1 < toks.length; i++){
    const k = toks[i].toLowerCase();
    if (TL_NO_FIELDS[k] && /^(==|!=|=|~|!~|>=?|<=?)$/.test(toks[i + 1]) &&
        !bad.includes(TL_NO_FIELDS[k])) bad.push(TL_NO_FIELDS[k]);
  }
  return bad;
}

// Seconds between check-ins if a lane's bursts come at a steady interval,
// else 0. Bursts are runs of active seconds; the gaps between their starts
// must mostly agree, and the bursts must be short against the gap, so a
// steady stream with a few pauses doesn't qualify.
function tlRegular(secs){
  if (secs.length < 5) return 0;
  const starts = [], ends = [];
  for (const t of secs){
    if (!starts.length || t - ends[ends.length - 1] > 2){ starts.push(t); ends.push(t); }
    else ends[ends.length - 1] = t;
  }
  if (starts.length < 5) return 0;
  const gaps = [];
  for (let i = 1; i < starts.length; i++) gaps.push(starts[i] - starts[i - 1]);
  const med = gaps.slice().sort((a, b) => a - b)[gaps.length >> 1];
  if (med < 5) return 0;
  const tol = Math.max(1, med * 0.1);
  const fit = gaps.filter(g => Math.abs(g - med) <= tol).length;
  if (fit < 4 || fit / gaps.length < 0.8) return 0;
  const busy = starts.reduce((a, t, i) => a + ends[i] - t + 1, 0) / starts.length;
  return busy <= med / 3 ? med : 0;
}

function tlPeriod(sec){
  return sec < 120 ? '~' + sec + 's' : '~' + Math.round(sec / 60) + ' min';
}

// Multicast or broadcast: the same test as is_group_ip() in netscope_l2.py.
function isGroupIP(a){
  const s = String(a || '').split('%')[0].toLowerCase();
  if (s.includes(':')) return s.startsWith('ff');
  const p = s.split('.');
  if (p.length !== 4) return false;
  const f = parseInt(p[0], 10);
  return (f >= 224 && f <= 239) || p[3] === '255';
}

function tlIsIP(s){ return /^[\d.]+$/.test(s) || s.includes(':'); }

// "Programs: Claude.exe 81%, svchost.exe 12%, ..." for a lane, by bytes in
// the window: who is behind a host, or where a program's traffic goes.
function tlShares(l, n){
  const all = [...l.pairs.values()].filter(p => p.bytes > 0).sort((a, b) => b.bytes - a.bytes);
  if (!all.length) return '';
  const tot = all.reduce((a, p) => a + p.bytes, 0);
  const pct = p => { const v = p.bytes / tot * 100; return v >= 1 ? Math.round(v) + '%' : '<1%'; };
  return (TL.group === 'host' ? 'Programs: ' : 'Hosts: ') +
    all.slice(0, n).map(p => p.name + ' ' + pct(p)).join(', ') +
    (all.length > n ? ', and ' + (all.length - n) + ' more' : '');
}

function tlCheckText(l){
  if (!l.checks.length) return 'Active every ' + tlPeriod(l.own) + ', like clockwork.';
  if (TL.group === 'host')
    return 'Contacted on a schedule by ' +
      l.checks.map(c => c.name + ' (every ' + tlPeriod(c.sec) + ')').join(', ') + '.';
  return 'Checks in with ' + l.checks.map(c => c.name + ' every ' + tlPeriod(c.sec)).join(', ') + '.';
}

function tlBuild(W){
  const bad = tlUnsupported($('find').value);
  const pass = TL.keys.map(r => !bad.length && rowVisible(r));
  const end = TL.offline ? TL.newest + 1 : Math.floor(TL.now) + 1;
  const start = end - TL.win;
  const B = Math.max(1, Math.min(W, TL.win));
  const byName = new Map();
  for (const [sec, list] of TL.secs){
    const inWin = sec >= start && sec < end;
    const j = Math.floor((sec - start) / TL.win * B);
    for (const [k, bytes, pkts, data] of list){
      if (!pass[k]) continue;
      const r = TL.keys[k];
      // Regularity only counts seconds that moved data, never multicast:
      // the same two rules as Timeline.pair_activity() on the server.
      // Otherwise a 45 s TCP keepalive reads as a check-in.
      const counts = data !== 0 && !r.group;
      const host = r.rhost || r.remote || '(none)', proc = r.process || '-';
      const name = TL.group === 'host' ? host : proc;
      const other = TL.group === 'host' ? proc : host;
      let ln = byName.get(name);
      if (!ln){
        ln = {name, bytes: 0, pkts: 0, active: new Set(), bins: null, regular: 0,
              pairs: new Map(), checks: [], own: 0};
        byName.set(name, ln);
      }
      if (counts) ln.active.add(sec);
      // The same lane split by what's on the other side: hosts for a program,
      // programs for a host. A check-in is often one pair inside a busy lane.
      let pr = ln.pairs.get(other);
      if (!pr){ pr = {name: other, bytes: 0, all: 0, active: new Set()}; ln.pairs.set(other, pr); }
      if (counts) pr.active.add(sec);
      pr.all += bytes;
      if (!inWin) continue;
      pr.bytes += bytes;
      if (!ln.bins) ln.bins = new Float64Array(B * 3);
      ln.bins[j * 3 + (r.dir === 'out' ? 1 : 0)] += bytes;
      ln.bins[j * 3 + 2] += pkts;
      ln.bytes += bytes; ln.pkts += pkts;
    }
  }
  let lanes = [...byName.values()].filter(l => l.bins);
  const bySec = (a, b) => a - b;
  for (const l of lanes){
    l.own = tlRegular([...l.active].sort(bySec));
    // A program checking in with one host every 45 s, while it also does
    // other things, never looks regular as a whole: the other traffic fills
    // the gaps. So each program-and-host pair is checked on its own too.
    l.checks = [...l.pairs.values()]
      .filter(pr => pr.active.size >= 5 && pr.name !== '(none)')
      .map(pr => ({name: pr.name, sec: tlRegular([...pr.active].sort(bySec)), all: pr.all}))
      .filter(c => c.sec)
      .sort((a, b) => b.all - a.all);
    l.regular = l.own || (l.checks.length ? l.checks[0].sec : 0);
  }
  // Busiest first, but not re-ranked every second: lanes swapping places
  // under the pointer is noise. The order holds for ten seconds, or until
  // the window, grouping or filter changes; new lanes join at the end.
  const sig = TL.win + '|' + TL.group + '|' + $('find').value;
  lanes.sort((a, b) => b.bytes - a.bytes);
  if (sig === TL.orderSig && Date.now() - TL.orderAt < 10000){
    const rank = new Map(TL.order.map((n, i) => [n, i]));
    const busiest = new Map(lanes.map((l, i) => [l.name, i]));
    const at = l => rank.has(l.name) ? rank.get(l.name) : 1e9 + busiest.get(l.name);
    lanes.sort((a, b) => at(a) - at(b));
  } else { TL.orderSig = sig; TL.orderAt = Date.now(); }
  TL.order = lanes.map(l => l.name);
  TL.lanes = lanes; TL.bins = B; TL.start = start;
  return bad;
}

function tlDraw(){
  if (viewMode === 'flows') return flDraw();
  if (viewMode === 'balance') return blDraw();
  if (viewMode === 'kinds') return kdDraw();
  if (viewMode === 'latency') return laDraw();
  if (viewMode === 'lookups') return lkDraw();
  if (viewMode !== 'timeline') return;
  const cv = $('tlCanvas'), ax = $('tlAxis');
  const W = Math.max(60, Math.floor(ax.clientWidth || cv.clientWidth));
  const bad = tlBuild(W);
  const lanes = TL.lanes, B = TL.bins, binW = W / B;
  const cs = getComputedStyle($('tlview'));
  const col = n => cs.getPropertyValue(n).trim();
  const cIn = col('--series-in'), cOut = col('--series-out'), cGrid = col('--grid'), cBand = col('--band');
  const dpr = window.devicePixelRatio || 1;

  // Note, empty state.
  const what = TL.group === 'host' ? 'host' : 'program';
  const span = {60: 'minute', 300: '5 minutes', 900: '15 minutes', 3600: 'hour'}[TL.win];
  const regular = lanes.filter(l => l.regular).length;
  const note = $('tlNote');
  if (bad.length){
    note.className = 'tlnote warn';
    note.textContent = 'The filter uses ' + bad.join(', ') + ', which the timeline doesn\'t ' +
      'keep: it holds totals per program, host and port, not each packet.';
  } else {
    note.className = 'tlnote';
    note.textContent = lanes.length ? lanes.length + ' ' + what + (lanes.length === 1 ? '' : 's') +
      (regular ? ' · ' + regular + ' check' + (regular === 1 ? 's' : '') + ' in on a schedule' : '') : '';
  }
  const empty = $('tlEmpty');
  empty.style.display = lanes.length ? 'none' : 'block';
  empty.textContent = bad.length ? 'Nothing to draw with this filter.'
    : !TL.keys.length ? 'Waiting for packets…'
    : filterFn ? 'Nothing matching this filter in the last ' + span + '.'
    : 'No traffic in the last ' + span + '.';

  // Lane labels: rebuilt only when the lanes change, so hover and focus hold.
  const sigL = TL.group + '|' + lanes.map(l => l.name + '/' + l.regular + '/' +
    l.checks.map(c => c.name).join(',')).join('\n');
  const box = $('tlLabels');
  if (sigL !== TL.sig){
    TL.sig = sigL;
    const had = document.activeElement && box.contains(document.activeElement)
      ? document.activeElement.dataset.name : null;
    box.innerHTML = lanes.map((l, i) =>
      '<button class="ln' + (/^[-(]/.test(l.name) ? ' sys' : '') + '" data-i="' + i + '" data-name="' +
      esc(l.name) + '"><span class="nm">' + esc(l.name) + '</span>' +
      (l.regular ? '<span class="rg" title="' + esc(tlCheckText(l) +
        '\nUpdaters and sync clients check in like this; so does malware calling home.' +
        (l.checks.length ? '\nClick to filter to ' + (l.checks.length > 1 ? 'the first.' : 'it.') : '')) +
        '">every ' + tlPeriod(l.regular) +
        (l.checks.length ? ' · ' + esc(l.checks[0].name) : '') + '</span>' : '') +
      '<span class="tot"></span></button>').join('');
    if (had){
      const b = [...box.children].find(x => x.dataset.name === had);
      if (b) b.focus({preventScroll: true});
    }
  }
  [...box.children].forEach((b, i) => {
    const l = lanes[i];
    b.querySelector('.tot').textContent = hb(l.bytes);
    b.title = l.name + ' — ' + hb(l.bytes) + ', ' + l.pkts.toLocaleString() +
      ' packets in the last ' + span + '.\n' + tlShares(l, 5) +
      (l.regular ? '\n' + tlCheckText(l) : '') +
      '\nClick to filter to it; right-click to hide it.';
  });

  // Lanes.
  const H = Math.max(1, lanes.length * TL_LANE);
  cv.style.height = H + 'px';
  cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr);
  const g = cv.getContext('2d');
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  g.clearRect(0, 0, W, H);
  let max = 1;
  for (const l of lanes) for (let j = 0; j < B; j++)
    max = Math.max(max, l.bins[j * 3], l.bins[j * 3 + 1]);
  const lmax = Math.log1p(max), half = TL_LANE / 2 - 3;
  const ticks = tlTicks(W);
  // Every other lane banded, as its label is; no line between lanes and none
  // through the middle. The empty pixel row between sent and received still
  // marks where the two meet. Time lines go under the bands at half strength:
  // background, where the lanes are the structure.
  g.fillStyle = cBand;
  for (let i = 1; i < lanes.length; i += 2) g.fillRect(0, i * TL_LANE, W, TL_LANE);
  g.fillStyle = cGrid;
  g.globalAlpha = .5;
  for (const t of ticks) g.fillRect(Math.round(t.x), 0, 1, H);
  g.globalAlpha = 1;
  const bw = binW > 3 ? binW - 1 : Math.max(1, binW);
  lanes.forEach((l, i) => {
    const y0 = i * TL_LANE, mid = y0 + TL_LANE / 2;
    for (let j = 0; j < B; j++){
      const x = j * binW, vin = l.bins[j * 3], vout = l.bins[j * 3 + 1];
      // At least a pixel for any traffic at all: one small packet is still
      // a check-in, and that is what this view is for.
      if (vout > 0){
        const h = Math.max(1, Math.round(Math.log1p(vout) / lmax * half));
        g.fillStyle = cOut; g.fillRect(x, Math.round(mid) - h, bw, h);
      }
      if (vin > 0){
        const h = Math.max(1, Math.round(Math.log1p(vin) / lmax * half));
        g.fillStyle = cIn; g.fillRect(x, Math.round(mid) + 1, bw, h);
      }
    }
  });

  // Axis.
  ax.width = Math.round(W * dpr); ax.height = Math.round(22 * dpr);
  const a = ax.getContext('2d');
  a.setTransform(dpr, 0, 0, dpr, 0, 0);
  a.clearRect(0, 0, W, 22);
  a.font = '10px ' + col('--mono');
  a.textBaseline = 'middle';
  for (const t of ticks){
    a.fillStyle = cGrid; a.fillRect(Math.round(t.x), 15, 1, 7);
    a.fillStyle = col('--faint');
    const w = a.measureText(t.label).width;
    a.fillText(t.label, Math.max(0, Math.min(W - w, t.x - w / 2)), 9);
  }
}

// Tick marks on round local times, at least ~90px apart.
function tlTicks(W){
  const pxPerSec = W / TL.win;
  const step = [5, 10, 15, 30, 60, 120, 300, 600, 900, 1800].find(s => s * pxPerSec >= 90) || 3600;
  const tz = new Date().getTimezoneOffset() * 60;
  const out = [];
  for (let t = Math.ceil((TL.start - tz) / step) * step + tz; t <= TL.start + TL.win; t += step){
    const d = new Date(t * 1000), p = n => String(n).padStart(2, '0');
    out.push({x: (t - TL.start) * pxPerSec,
              label: p(d.getHours()) + ':' + p(d.getMinutes()) + (step < 60 ? ':' + p(d.getSeconds()) : '')});
  }
  return out;
}

function tlLaneRec(name){
  if (TL.group === 'process') return {process: name};
  return tlIsIP(name) ? {dir: 'out', dst: name} : {rhost: name};
}

function setView(v){
  if (v !== 'timeline' && v !== 'flows' && v !== 'balance' && v !== 'kinds' && v !== 'latency' &&
      v !== 'lookups') v = 'table';
  if (v === viewMode) return;
  if (viewMode === 'table') tableTop = $('tw').scrollTop;
  viewMode = v;
  // tlmode: the table is folded away, for any of the drawings.
  document.body.classList.toggle('tlmode', v !== 'table');
  $('tlview').style.display = v === 'timeline' ? '' : 'none';
  $('flview').style.display = v === 'flows' ? '' : 'none';
  $('blview').style.display = v === 'balance' ? '' : 'none';
  $('kdview').style.display = v === 'kinds' ? '' : 'none';
  $('laview').style.display = v === 'latency' ? '' : 'none';
  $('lkview').style.display = v === 'lookups' ? '' : 'none';
  for (const [id, m] of [['vTable', 'table'], ['vTime', 'timeline'], ['vFlow', 'flows'], ['vBal', 'balance'],
                         ['vKind', 'kinds'], ['vLat', 'latency'],
                         ['vLook', 'lookups']]){
    $(id).classList.toggle('on', v === m); $(id).setAttribute('aria-pressed', v === m);
  }
  try { localStorage.setItem('netscope-view', viewMode); } catch (e){}
  $('tlTip').classList.remove('on'); $('flTip').classList.remove('on'); $('blTip').classList.remove('on');
  $('kdTip').classList.remove('on'); $('laTip').classList.remove('on');
  $('lkTip').classList.remove('on');
  if (v === 'latency') laFetch().then(() => laDraw());
  if (v === 'lookups') lkFetch().then(() => lkDraw());
  if (v !== 'table'){ tlDraw(); tlFetch().then(tlDraw); }
  else {
    const w = $('tw');
    w.scrollTop = $('follow').checked ? w.scrollHeight : tableTop;
    refit();
  }
}

function tlSetting(){
  // One window for every drawing; one Programs/Hosts choice for Timeline
  // and Balance.
  document.querySelectorAll('#tlWin button, #flWin button, #blWin button, #kdWin button, #laWin button, #lkWin button').forEach(b =>
    b.classList.toggle('on', Number(b.dataset.w) === TL.win));
  document.querySelectorAll('#tlGroup button, #blGroup button').forEach(b =>
    b.classList.toggle('on', b.dataset.g === TL.group));
  try { localStorage.setItem('netscope-tl', JSON.stringify({win: TL.win, group: TL.group})); } catch (e){}
}

$('vTable').onclick = () => setView('table');
$('vTime').onclick = () => setView('timeline');
$('vFlow').onclick = () => setView('flows');
$('vBal').onclick = () => setView('balance');
$('vKind').onclick = () => setView('kinds');
$('vLat').onclick = () => setView('latency');
$('vLook').onclick = () => setView('lookups');
document.querySelectorAll('#tlWin button, #flWin button, #blWin button, #kdWin button, #laWin button, #lkWin button').forEach(b => b.onclick = () => {
  TL.win = Number(b.dataset.w); tlSetting(); tlDraw();
});
document.querySelectorAll('#tlGroup button, #blGroup button').forEach(b => b.onclick = () => {
  TL.group = b.dataset.g; tlSetting(); $('tlScroll').scrollTop = 0; tlDraw();
});
tlSetting();

$('tlLabels').addEventListener('click', e => {
  const b = e.target.closest && e.target.closest('.ln');
  if (!b) return;
  const name = b.dataset.name;
  if (name === '(none)') return;
  const fieldOf = (n, g) => g === 'process' ? 'process' : tlIsIP(n) ? 'ip' : 'host';
  // The "every ~Ns" box narrows to the pair that checks in, not just the lane.
  const l = TL.lanes.find(x => x.name === name);
  const pair = e.target.closest('.rg') && l && l.checks.length ? l.checks[0].name : null;
  addClause(fieldOf(name, TL.group), '==', name);
  if (pair) addClause(fieldOf(pair, TL.group === 'process' ? 'host' : 'process'), '==', pair);
  // Filtering the Timeline down to the one lane just clicked said nothing
  // new. Show its packets instead: the table, filtered (the clause stays in
  // the box, so clearing it brings everything back), with the newest one
  // open in the Packet tab.
  setView('table');
  openNewestVisible();
});

/* Select the newest packet the filter shows and open it in the Packet tab.
   Nothing to open when the lane's packets have left the buffer; the
   filtered, empty table and "Search buffer" say so. */
function openNewestVisible(){
  let seq = null;
  for (const [k, r] of [...records].reverse()) if (rowVisible(r)){ seq = k; break; }
  if (seq == null) return false;
  const tr = $('rows').querySelector('tr[data-seq="' + seq + '"]');
  if (!tr) return false;
  select(seq, tr);
  tr.scrollIntoView({block: 'nearest'});
  showTab('detail');
  return true;
}
$('tlLabels').addEventListener('contextmenu', e => {
  const b = e.target.closest && e.target.closest('.ln');
  if (!b || b.dataset.name === '(none)') return;
  e.preventDefault();
  let x = e.clientX, y = e.clientY;
  if (!x && !y){ const r = b.getBoundingClientRect(); x = r.left + 20; y = r.bottom; }
  openRowMenu(tlLaneRec(b.dataset.name), x, y);
});

$('tlCanvas').addEventListener('mousemove', e => {
  const cv = $('tlCanvas'), r = cv.getBoundingClientRect(), tip = $('tlTip');
  const i = Math.floor((e.clientY - r.top) / TL_LANE), l = TL.lanes[i];
  const j = Math.floor((e.clientX - r.left) / (r.width / TL.bins));
  if (!l || j < 0 || j >= TL.bins){ tip.classList.remove('on'); return; }
  const per = TL.win / TL.bins, t0 = TL.start + j * per;
  const f = t => new Date(t * 1000).toLocaleTimeString([], {hour12: false});
  const vin = l.bins[j * 3], vout = l.bins[j * 3 + 1], n = l.bins[j * 3 + 2];
  tip.innerHTML = '<b>' + esc(l.name) + '</b><br>' + esc(f(t0)) +
    (per >= 2 ? '–' + esc(f(t0 + per)) : '') + '<br>' +
    (n ? '▲ ' + esc(hb(vout)) + ' &nbsp;▼ ' + esc(hb(vin)) + ' &nbsp;' + n + ' pkt' + (n === 1 ? '' : 's')
       : 'nothing') +
    '<br><span style="color:var(--dim)">' + esc(tlShares(l, 3)) + '</span>' +
    (l.regular ? '<br>' + esc(tlCheckText(l)) : '');
  const v = $('tlview').getBoundingClientRect();
  tip.classList.add('on');
  const x = e.clientX - v.left + 14, y = e.clientY - v.top + 14;
  tip.style.left = Math.min(x, v.width - tip.offsetWidth - 6) + 'px';
  tip.style.top = (y + tip.offsetHeight > v.height ? y - tip.offsetHeight - 20 : y) + 'px';
});
$('tlCanvas').addEventListener('mouseleave', () => $('tlTip').classList.remove('on'));
try { new ResizeObserver(() => tlDraw()).observe($('tlScroll')); } catch (e){}

/* ---------------- flows (1.46, strings since 1.54) ----------------
   Programs on the left, hosts on the right, one string per pair: which
   program talks to which host. Drawn from the Timeline's totals, which the
   server keeps per second, so it follows the same window, filter and
   adapter.

   A string is 1 to FL_THICK px by the square root of its bytes. Until 1.54
   a band was as thick as its bytes, linearly, and the browser's band took
   most of the height while a dozen hosts fit and the rest were one "other"
   row. Every host gets a row now (up to FL_MAX, then scrolling stops being
   useful), grouped under the program that sends it most, so the strings fan
   out instead of crossing. Sent and received are on the tip, not the string.
   The VPN's encrypted copy is left out, as from every total: otherwise the
   VPN client would carry everything twice. Multicast and broadcast are not
   a host being talked to. */
const FL_ROW = 18, FL_PAD = 10, FL_NODE = 10, FL_MAX = 150, FL_THICK = 5;
var FL = {nodes: {p: [], h: []}, pairs: [], order: {p: [], h: []}, sig: '', at: 0,
          hovering: false, stale: false, tunnel: 0, total: 0};

function flBuild(N){
  const bad = tlUnsupported($('find').value);
  const pass = TL.keys.map(r => !bad.length && rowVisible(r));
  const end = TL.offline ? TL.newest + 1 : Math.floor(TL.now) + 1;
  const start = end - TL.win;
  const pairs = new Map(), progs = new Map(), hosts = new Map();
  const tally = (m, name) => { let n = m.get(name); if (!n) m.set(name, n = {name, out: 0, in: 0, pkts: 0}); return n; };
  let tunnel = 0;
  for (const [sec, list] of TL.secs){
    if (sec < start || sec >= end) continue;
    for (const [k, bytes, pkts] of list){
      if (!pass[k]) continue;
      const r = TL.keys[k];
      if (r.outer){ tunnel += bytes; continue; }
      if (r.group) continue;
      const proc = r.process || '-', host = r.rhost || r.remote || '(none)';
      const d = r.dir === 'out' ? 'out' : 'in';
      for (const n of [tally(progs, proc), tally(hosts, host)]){ n[d] += bytes; n.pkts += pkts; }
      const key = proc + '\u0000' + host;
      let pr = pairs.get(key);
      if (!pr) pairs.set(key, pr = {p: proc, h: host, out: 0, in: 0, pkts: 0});
      pr[d] += bytes; pr.pkts += pkts;
    }
  }
  const tot = n => n.out + n.in;
  // The busiest N on each side, in an order held for ten seconds (as the
  // Timeline's lanes are) so nothing swaps places under the pointer.
  const sig = TL.win + '|' + $('find').value + '|' + ifaceTab + '|' + N;
  const keep = sig === FL.sig && Date.now() - FL.at < 10000;
  if (!keep){ FL.sig = sig; FL.at = Date.now(); }
  // group, if given, comes first (hosts under their program); within it the
  // held order, then bytes.
  const side = (m, s, what, group) => {
    const all = [...m.values()].sort((a, b) => tot(b) - tot(a));
    const top = all.length > N ? all.slice(0, N - 1) : all.slice();
    const rank = keep ? new Map(FL.order[s].map((n, i) => [n, i])) : new Map();
    const at = n => rank.has(n.name) ? rank.get(n.name) : 1e9 + all.indexOf(n);
    top.sort((a, b) => (group ? group(a) - group(b) : 0) || at(a) - at(b));
    FL.order[s] = top.map(n => n.name);
    const rest = all.slice(top.length);
    if (rest.length){
      const lump = {name: rest.length + ' other ' + what, lump: true, out: 0, in: 0, pkts: 0, names: new Set()};
      for (const n of rest){ lump.out += n.out; lump.in += n.in; lump.pkts += n.pkts; lump.names.add(n.name); }
      top.push(lump);
    }
    const idx = new Map();
    top.forEach((n, i) => { n.i = i; n.side = s; if (n.names) for (const x of n.names) idx.set(x, i); else idx.set(n.name, i); });
    return {list: top, idx};
  };
  const P = side(progs, 'p', 'programs');
  // Hosts follow the programs: each under the program sending it the most
  // (by its place on the left), busiest first within that program's group.
  const lead = new Map();
  for (const pr of pairs.values()){
    const a = P.idx.get(pr.p), l = lead.get(pr.h);
    if (!l || tot(pr) > l.b || (tot(pr) === l.b && a < l.a)) lead.set(pr.h, {a, b: tot(pr)});
  }
  const H = side(hosts, 'h', 'hosts', n => lead.get(n.name).a);
  for (const n of H.list) n.lead = n.lump ? null : lead.get(n.name).a;
  // Pairs folded onto the nodes drawn: two programs in "other" talking to
  // one host are one band.
  const merged = new Map();
  for (const pr of pairs.values()){
    const a = P.idx.get(pr.p), b = H.idx.get(pr.h), key = a + ',' + b;
    let m = merged.get(key);
    if (!m) merged.set(key, m = {a, b, out: 0, in: 0, pkts: 0, names: []});
    m.out += pr.out; m.in += pr.in; m.pkts += pr.pkts; m.names.push(pr);
  }
  FL.nodes = {p: P.list, h: H.list};
  FL.pairs = [...merged.values()].filter(m => tot(m) > 0);
  FL.tunnel = tunnel;
  FL.total = P.list.reduce((a, n) => a + tot(n), 0);
  return bad;
}

// Row centres. A host has a row of its own, in order; a program sits at the
// middle of the hosts it leads (or just below the one before), at least a
// row from its neighbours, and the column is pushed back up if it ran past
// the bottom. Returns the drawing's height.
function flLayout(avail){
  const P = FL.nodes.p, Hs = FL.nodes.h;
  Hs.forEach((n, i) => { n.y = FL_PAD + i * FL_ROW + FL_ROW / 2; });
  const H = Math.max(avail, 2 * FL_PAD + Math.max(P.length, Hs.length) * FL_ROW);
  // A host's group is the program it was ordered under (flBuild's lead).
  const mine = P.map(() => []);
  Hs.forEach(n => { if (n.lead != null && mine[n.lead]) mine[n.lead].push(n.y); });
  let prev = -Infinity;
  P.forEach((n, i) => {
    const g = mine[i];
    const want = g.length ? (g[0] + g[g.length - 1]) / 2
      : (prev === -Infinity ? FL_PAD + FL_ROW / 2 : prev + FL_ROW);
    n.y = Math.max(want, prev + FL_ROW, FL_PAD + FL_ROW / 2);
    prev = n.y;
  });
  let next = H - FL_PAD + FL_ROW / 2;
  for (let i = P.length - 1; i >= 0; i--){ P[i].y = Math.min(P[i].y, next - FL_ROW); next = P[i].y; }
  return H;
}

function flTrunc(s, n){ return s.length > n ? s.slice(0, Math.max(1, n - 1)) + '…' : s; }

function flDraw(auto){
  if (viewMode !== 'flows') return;
  // Not while the pointer is on it: the bands moved under a click aimed at
  // one, the way the Alerts pane's cards did. It catches up on leaving.
  if (auto && FL.hovering){ FL.stale = true; return; }
  FL.stale = false;
  const wrap = $('flWrap'), svg = $('flSvg');
  const W = Math.max(320, Math.floor(wrap.clientWidth));
  const avail = Math.max(200, Math.floor(wrap.clientHeight));
  const bad = flBuild(FL_MAX);
  const span = {60: 'minute', 300: '5 minutes', 900: '15 minutes', 3600: 'hour'}[TL.win];
  const note = $('flNote');
  const np = FL.nodes.p.length, nh = FL.nodes.h.length;
  if (bad.length){
    note.className = 'tlnote warn';
    note.textContent = 'The filter uses ' + bad.join(', ') + ', which the flows view doesn\'t ' +
      'keep: it holds totals per program, host and port, not each packet.';
  } else {
    note.className = 'tlnote';
    note.textContent = FL.total ? hb(FL.total) + ' in the last ' + span +
      (FL.tunnel ? ' · VPN copy left out: ' + hb(FL.tunnel) : '') : '';
  }
  const empty = $('flEmpty');
  const none = !FL.pairs.length;
  empty.style.display = none ? 'block' : 'none';
  empty.textContent = bad.length ? 'Nothing to draw with this filter.'
    : !TL.keys.length ? 'Waiting for packets…'
    : filterFn ? 'Nothing matching this filter in the last ' + span + '.'
    : 'No traffic in the last ' + span + '.';
  $('flTip').classList.remove('on');
  svg.classList.remove('focus');
  if (none){ svg.innerHTML = ''; svg.style.height = '0px'; return; }

  const H = flLayout(avail);

  // Labels take up to a quarter each side, the bands what is left.
  const lw = Math.round(Math.min(300, Math.max(120, W * 0.25)));
  const xl = lw, xr = W - lw - FL_NODE, x1 = xl + FL_NODE, x2 = xr, xm = (x1 + x2) / 2;
  const chars = Math.floor((lw - 14) / 7.2);
  const out = [];
  const f = v => v.toFixed(1);
  // 1 px to FL_THICK px by the square root of the bytes, so the busiest
  // pairs read a little heavier without one of them filling the pane.
  const most = Math.max(1, ...FL.pairs.map(m => m.out + m.in));
  const curve = m => {
    const ya = FL.nodes.p[m.a].y, za = FL.nodes.h[m.b].y;
    return 'M' + x1 + ' ' + f(ya) + 'C' + f(xm) + ' ' + f(ya) + ' ' + f(xm) + ' ' + f(za) + ' ' + x2 + ' ' + f(za);
  };
  FL.pairs.forEach((m, i) => {
    m.w = 1 + (FL_THICK - 1) * Math.sqrt((m.out + m.in) / most);
    out.push('<path class="flb" data-m="' + i + '" style="stroke-width:' + m.w.toFixed(2) + 'px" d="' + curve(m) + '"/>');
  });
  // A wider, invisible copy on top of each, so a 1 px string can be pointed at.
  FL.pairs.forEach((m, i) => out.push('<path class="flb hit" data-m="' + i + '" d="' + curve(m) + '"/>'));
  for (const s of ['p', 'h']){
    for (const n of FL.nodes[s]){
      const x = s === 'p' ? xl : xr, cy = n.y, nh = FL_ROW - 8;
      const total = hb(n.out + n.in);
      const name = flTrunc(n.name, chars - total.length - 2);
      const sys = !n.lump && /^[-(]/.test(n.name);
      const tx = s === 'p' ? x - 8 : x + FL_NODE + 8;
      out.push('<g class="fln' + (n.lump ? ' lump' : '') + (sys ? ' sys' : '') + '" data-s="' + s +
        '" data-i="' + n.i + '"' + (n.lump ? '' : ' tabindex="0"') + '>' +
        '<rect x="' + x + '" y="' + f(cy - nh / 2) + '" width="' + FL_NODE + '" height="' + nh + '"/>' +
        '<rect x="' + (s === 'p' ? 0 : x) + '" y="' + f(cy - FL_ROW / 2) + '" width="' + (lw + FL_NODE) +
        '" height="' + FL_ROW + '" style="opacity:0"/>' +
        '<text x="' + tx + '" y="' + f(cy) + '" dominant-baseline="central" text-anchor="' +
        (s === 'p' ? 'end' : 'start') + '">' +
        (s === 'p' ? '<tspan class="tot">' + esc(total) + '</tspan>  <tspan class="nm">' + esc(name) + '</tspan>'
                   : '<tspan class="nm">' + esc(name) + '</tspan>  <tspan class="tot">' + esc(total) + '</tspan>') +
        '</text></g>');
    }
  }
  svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
  svg.style.height = H + 'px';
  svg.innerHTML = out.join('');
}

// "Hosts: github.com 81%, ..." for a node: where it sends, or who sends to it.
function flShares(n, k){
  const me = n.side === 'p' ? 'a' : 'b', other = n.side === 'p' ? 'h' : 'p', o = n.side === 'p' ? 'b' : 'a';
  const list = FL.pairs.filter(m => m[me] === n.i).sort((x, z) => (z.out + z.in) - (x.out + x.in));
  const tot = n.out + n.in;
  if (!list.length || !tot) return '';
  const pct = v => { v = v / tot * 100; return v >= 1 ? Math.round(v) + '%' : '<1%'; };
  return (n.side === 'p' ? 'Hosts: ' : 'Programs: ') +
    list.slice(0, k).map(m => FL.nodes[other][m[o]].name + ' ' + pct(m.out + m.in)).join(', ') +
    (list.length > k ? ', and ' + (list.length - k) + ' more' : '');
}

function flTarget(e){
  const t = e.target;
  const g = t.closest && t.closest('.fln');
  if (g) return {node: FL.nodes[g.dataset.s][Number(g.dataset.i)], el: g};
  if (t.classList && t.classList.contains('flb')) return {pair: FL.pairs[Number(t.dataset.m)], el: t};
  return null;
}

function flFocus(hit){
  const svg = $('flSvg');
  svg.querySelectorAll('.hot').forEach(x => x.classList.remove('hot'));
  svg.classList.toggle('focus', !!hit);
  if (!hit) return;
  const on = [];
  if (hit.node){
    const me = hit.node.side === 'p' ? 'a' : 'b';
    FL.pairs.forEach((m, i) => { if (m[me] === hit.node.i) on.push(i); });
    hit.el.classList.add('hot');
  } else on.push(FL.pairs.indexOf(hit.pair));
  for (const i of on) svg.querySelectorAll('.flb[data-m="' + i + '"]').forEach(x => x.classList.add('hot'));
}

function flTip(hit, e){
  const tip = $('flTip');
  if (!hit){ tip.classList.remove('on'); return; }
  const span = {60: 'minute', 300: '5 minutes', 900: '15 minutes', 3600: 'hour'}[TL.win];
  const io = n => '▲ ' + esc(hb(n.out)) + ' sent &nbsp;▼ ' + esc(hb(n.in)) + ' received';
  let html;
  if (hit.node){
    const n = hit.node;
    html = '<b>' + esc(n.name) + '</b><br>' + io(n) + ' in the last ' + esc(span) +
      '<br><span style="color:var(--dim)">' + esc(flShares(n, 4)) + '</span>' +
      (n.lump ? '' : '<br><span style="color:var(--dim)">Click to filter to it; right-click to hide it.</span>');
  } else {
    const m = hit.pair, p = FL.nodes.p[m.a], h = FL.nodes.h[m.b];
    html = '<b>' + esc(p.name) + ' ⇄ ' + esc(h.name) + '</b><br>' + io(m) + ' in the last ' + esc(span) +
      '<br>' + m.pkts.toLocaleString() + ' packets' +
      (p.lump || h.lump ? '' : '<br><span style="color:var(--dim)">Click to filter to this pair.</span>');
  }
  tip.innerHTML = html;
  const v = $('flview').getBoundingClientRect();
  tip.classList.add('on');
  const x = e.clientX - v.left + 14, y = e.clientY - v.top + 14;
  tip.style.left = Math.max(6, Math.min(x, v.width - tip.offsetWidth - 6)) + 'px';
  tip.style.top = (y + tip.offsetHeight > v.height ? y - tip.offsetHeight - 20 : y) + 'px';
}

// A filter clause for a node: process, or host by name or by address.
function flClause(n){
  if (n.side === 'p') return ['process', n.name];
  return [tlIsIP(n.name) ? 'ip' : 'host', n.name];
}
function flRec(n){
  if (n.side === 'p') return {process: n.name};
  return tlIsIP(n.name) ? {dir: 'out', dst: n.name} : {rhost: n.name};
}
const flClickable = n => !n.lump && n.name !== '(none)' && n.name !== '(many)';

$('flWrap').addEventListener('mouseenter', () => { FL.hovering = true; });
$('flWrap').addEventListener('mouseleave', () => {
  FL.hovering = false; flFocus(null); flTip(null);
  if (FL.stale) flDraw();
});
$('flSvg').addEventListener('mousemove', e => { const h = flTarget(e); flFocus(h); flTip(h, e); });
$('flSvg').addEventListener('click', e => {
  const h = flTarget(e);
  if (!h) return;
  if (h.node){
    if (!flClickable(h.node)) return;
    addClause(flClause(h.node)[0], '==', h.node.name);
  } else {
    const p = FL.nodes.p[h.pair.a], o = FL.nodes.h[h.pair.b];
    if (!flClickable(p) || !flClickable(o)) return;
    addClause(flClause(p)[0], '==', p.name);
    addClause(flClause(o)[0], '==', o.name);
  }
});
$('flSvg').addEventListener('keydown', e => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const h = flTarget(e);
  if (h && h.node && flClickable(h.node)){ e.preventDefault(); addClause(flClause(h.node)[0], '==', h.node.name); }
});
$('flSvg').addEventListener('contextmenu', e => {
  const h = flTarget(e);
  if (!h || !h.node || !flClickable(h.node)) return;
  e.preventDefault();
  let x = e.clientX, y = e.clientY;
  if (!x && !y){ const r = h.el.getBoundingClientRect(); x = r.left + 20; y = r.bottom; }
  openRowMenu(flRec(h.node), x, y);
});
try { new ResizeObserver(() => flDraw()).observe($('flWrap')); } catch (e){}

/* ---------------- balance (1.47) ----------------
   One row per program (or host): bytes sent to the left of a centre line,
   received to the right, the biggest sender first. Flows shows who talks
   to whom; this shows which way, so a backup, a sync or anything else
   sending far more than it receives is at the top with its ratio.

   Drawn from the Timeline's totals, as Flows is, with the same window,
   filter, adapter and exclusions (the VPN's copy, multicast). One linear
   scale for every bar on both sides, so lengths compare across rows; any
   amount that moved still gets a hairline. Sorted by bytes sent, not by
   ratio: a program that sent 2 KB and received nothing would lead. */
const BL_ROW = 22, BL_BAR = 12, BL_PAD = 10, BL_MIN = 1.5, BL_MAX_ROWS = 40;
var BL = {rows: [], order: [], sig: '', at: 0, hovering: false, stale: false, tunnel: 0, total: 0};

function blBuild(N){
  const bad = tlUnsupported($('find').value);
  const pass = TL.keys.map(r => !bad.length && rowVisible(r));
  const end = TL.offline ? TL.newest + 1 : Math.floor(TL.now) + 1;
  const start = end - TL.win;
  const byHost = TL.group === 'host';
  const rows = new Map();
  let tunnel = 0;
  for (const [sec, list] of TL.secs){
    if (sec < start || sec >= end) continue;
    for (const [k, bytes, pkts] of list){
      if (!pass[k]) continue;
      const r = TL.keys[k];
      if (r.outer){ tunnel += bytes; continue; }
      if (r.group) continue;
      const proc = r.process || '-', host = r.rhost || r.remote || '(none)';
      const name = byHost ? host : proc, other = byHost ? proc : host;
      let n = rows.get(name);
      if (!n) rows.set(name, n = {name, out: 0, in: 0, pkts: 0, others: new Map()});
      n[r.dir === 'out' ? 'out' : 'in'] += bytes; n.pkts += pkts;
      n.others.set(other, (n.others.get(other) || 0) + bytes);
    }
  }
  // The biggest senders that fit, in an order held for ten seconds (as the
  // Timeline's lanes and the Flows nodes are).
  const sig = TL.win + '|' + TL.group + '|' + $('find').value + '|' + ifaceTab + '|' + N;
  const keep = sig === BL.sig && Date.now() - BL.at < 10000;
  if (!keep){ BL.sig = sig; BL.at = Date.now(); }
  const all = [...rows.values()].filter(n => n.out + n.in > 0)
    .sort((a, b) => b.out - a.out || b.in - a.in);
  const top = all.length > N ? all.slice(0, N - 1) : all;
  if (keep){
    const rank = new Map(BL.order.map((n, i) => [n, i]));
    const at = n => rank.has(n.name) ? rank.get(n.name) : 1e9 + all.indexOf(n);
    top.sort((a, b) => at(a) - at(b));
  }
  BL.order = top.map(n => n.name);
  const rest = all.slice(top.length);
  if (rest.length){
    const lump = {name: rest.length + ' other ' + (byHost ? 'hosts' : 'programs'), lump: true, out: 0, in: 0, pkts: 0};
    for (const n of rest){ lump.out += n.out; lump.in += n.in; lump.pkts += n.pkts; }
    top.push(lump);
  }
  BL.rows = top;
  BL.tunnel = tunnel;
  BL.total = top.reduce((a, n) => a + n.out + n.in, 0);
  return bad;
}

// "sends 12×" for a row that sends more than it receives, else nothing.
function blRatio(n){
  if (!n.out || n.out < n.in * 1.05) return '';
  if (!n.in) return 'sends only';
  const r = n.out / n.in;
  return 'sends ' + (r >= 1000 ? '999×+' : r >= 10 ? Math.round(r) + '×' : r.toFixed(1) + '×');
}

function blDraw(auto){
  if (viewMode !== 'balance') return;
  // Not while the pointer is on it, for the reason Flows gives.
  if (auto && BL.hovering){ BL.stale = true; return; }
  BL.stale = false;
  const wrap = $('blWrap'), svg = $('blSvg');
  const W = Math.max(320, Math.floor(wrap.clientWidth));
  const avail = Math.max(200, Math.floor(wrap.clientHeight));
  const N = Math.max(4, Math.min(BL_MAX_ROWS, Math.floor((avail - 2 * BL_PAD) / BL_ROW)));
  const bad = blBuild(N);
  const span = {60: 'minute', 300: '5 minutes', 900: '15 minutes', 3600: 'hour'}[TL.win];
  const note = $('blNote');
  if (bad.length){
    note.className = 'tlnote warn';
    note.textContent = 'The filter uses ' + bad.join(', ') + ', which the balance view doesn\'t ' +
      'keep: it holds totals per program, host and port, not each packet.';
  } else {
    note.className = 'tlnote';
    note.textContent = BL.total ? hb(BL.total) + ' in the last ' + span +
      (BL.tunnel ? ' · VPN copy left out: ' + hb(BL.tunnel) : '') : '';
  }
  const empty = $('blEmpty');
  const none = !BL.rows.length;
  empty.style.display = none ? 'block' : 'none';
  empty.textContent = bad.length ? 'Nothing to draw with this filter.'
    : !TL.keys.length ? 'Waiting for packets…'
    : filterFn ? 'Nothing matching this filter in the last ' + span + '.'
    : 'No traffic in the last ' + span + '.';
  $('blTip').classList.remove('on');
  if (none){ svg.innerHTML = ''; svg.style.height = '0px'; return; }

  // Names on the left, the ratio on the right, and between them the centre
  // line with room each side for the longest bar and its figure.
  const lw = Math.round(Math.min(300, Math.max(120, W * 0.25))), rw = 96, fig = 70;
  const half = (W - lw - rw - 16) / 2, xc = Math.round(lw + 8 + half);
  const most = BL.rows.reduce((a, n) => Math.max(a, n.out, n.in), 0);
  const k = Math.max(20, half - fig) / Math.max(1, most);
  const len = v => v > 0 ? Math.max(BL_MIN, v * k) : 0;
  const chars = Math.floor((lw - 14) / 7.2);
  const H = BL.rows.length * BL_ROW + 2 * BL_PAD;
  const f = v => v.toFixed(1);
  const out = ['<line class="blaxis" x1="' + (xc + 0.5) + '" y1="' + (BL_PAD - 4) + '" x2="' + (xc + 0.5) +
               '" y2="' + (H - BL_PAD + 4) + '"/>'];
  BL.rows.forEach((n, i) => {
    const y = BL_PAD + i * BL_ROW, cy = y + BL_ROW / 2, by = cy - BL_BAR / 2;
    const lo = len(n.out), li = len(n.in);
    const sys = !n.lump && /^[-(]/.test(n.name);
    const ratio = blRatio(n);
    out.push('<g class="bln' + (n.lump ? ' lump' : '') + (sys ? ' sys' : '') + '" data-i="' + i + '"' +
      (n.lump ? '' : ' tabindex="0"') + '>' +
      '<rect class="hit" x="0" y="' + y + '" width="' + W + '" height="' + BL_ROW + '"/>' +
      '<text class="nm" x="' + lw + '" y="' + cy + '" dominant-baseline="central" text-anchor="end">' +
        esc(flTrunc(n.name, chars)) + '</text>' +
      (lo ? '<rect class="blb out" x="' + f(xc - lo) + '" y="' + by + '" width="' + f(lo) + '" height="' + BL_BAR + '"/>' : '') +
      (li ? '<rect class="blb in" x="' + xc + '" y="' + by + '" width="' + f(li) + '" height="' + BL_BAR + '"/>' : '') +
      '<text class="tot" x="' + f(xc - lo - 6) + '" y="' + cy + '" dominant-baseline="central" text-anchor="end">' +
        esc(hb(n.out)) + '</text>' +
      '<text class="tot" x="' + f(xc + li + 6) + '" y="' + cy + '" dominant-baseline="central">' + esc(hb(n.in)) + '</text>' +
      (ratio ? '<text class="blr" x="' + (W - 10) + '" y="' + cy + '" dominant-baseline="central" text-anchor="end">' +
        esc(ratio) + '</text>' : '') +
      '</g>');
  });
  svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
  svg.style.height = H + 'px';
  svg.innerHTML = out.join('');
}

// "Hosts: github.com 81%, ..." for a program's row, or "Programs: ..." for a host's.
function blShares(n, k){
  const tot = n.out + n.in;
  if (!n.others || !tot) return '';
  const list = [...n.others.entries()].sort((a, b) => b[1] - a[1]);
  const pct = v => { v = v / tot * 100; return v >= 1 ? Math.round(v) + '%' : '<1%'; };
  return (TL.group === 'host' ? 'Programs: ' : 'Hosts: ') +
    list.slice(0, k).map(([name, v]) => name + ' ' + pct(v)).join(', ') +
    (list.length > k ? ', and ' + (list.length - k) + ' more' : '');
}

function blTarget(e){
  const g = e.target.closest && e.target.closest('.bln');
  return g ? {row: BL.rows[Number(g.dataset.i)], el: g} : null;
}

function blHover(hit, e){
  const svg = $('blSvg'), tip = $('blTip');
  svg.querySelectorAll('.hot').forEach(x => x.classList.remove('hot'));
  if (!hit || !hit.row){ tip.classList.remove('on'); return; }
  hit.el.classList.add('hot');
  const n = hit.row;
  const span = {60: 'minute', 300: '5 minutes', 900: '15 minutes', 3600: 'hour'}[TL.win];
  const ratio = blRatio(n), shares = blShares(n, 4);
  tip.innerHTML = '<b>' + esc(n.name) + '</b><br>▲ ' + esc(hb(n.out)) + ' sent &nbsp;▼ ' + esc(hb(n.in)) +
    ' received in the last ' + esc(span) +
    (ratio ? '<br>' + esc(ratio === 'sends only' ? 'Sends, and receives nothing' : 'S' + ratio.slice(1) + ' what it receives') : '') +
    (shares ? '<br><span style="color:var(--dim)">' + esc(shares) + '</span>' : '') +
    (blClickable(n) ? '<br><span style="color:var(--dim)">Click to filter to it; right-click to hide it.</span>' : '');
  const v = $('blview').getBoundingClientRect();
  tip.classList.add('on');
  const x = e.clientX - v.left + 14, y = e.clientY - v.top + 14;
  tip.style.left = Math.max(6, Math.min(x, v.width - tip.offsetWidth - 6)) + 'px';
  tip.style.top = (y + tip.offsetHeight > v.height ? y - tip.offsetHeight - 20 : y) + 'px';
}

const blClickable = n => !n.lump && n.name !== '(none)' && n.name !== '(many)';
const blField = n => TL.group === 'process' ? 'process' : tlIsIP(n.name) ? 'ip' : 'host';

$('blWrap').addEventListener('mouseenter', () => { BL.hovering = true; });
$('blWrap').addEventListener('mouseleave', () => {
  BL.hovering = false; blHover(null);
  if (BL.stale) blDraw();
});
$('blSvg').addEventListener('mousemove', e => blHover(blTarget(e), e));
$('blSvg').addEventListener('click', e => {
  const h = blTarget(e);
  if (h && h.row && blClickable(h.row)) addClause(blField(h.row), '==', h.row.name);
});
$('blSvg').addEventListener('keydown', e => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const h = blTarget(e);
  if (h && h.row && blClickable(h.row)){ e.preventDefault(); addClause(blField(h.row), '==', h.row.name); }
});
$('blSvg').addEventListener('contextmenu', e => {
  const h = blTarget(e);
  if (!h || !h.row || !blClickable(h.row)) return;
  e.preventDefault();
  let x = e.clientX, y = e.clientY;
  if (!x && !y){ const r = h.el.getBoundingClientRect(); x = r.left + 20; y = r.bottom; }
  openRowMenu(tlLaneRec(h.row.name), x, y);
});
try { new ResizeObserver(() => blDraw()).observe($('blWrap')); } catch (e){}

/* ---------------- kinds (1.48) ----------------
   One row per kind of traffic: its bytes as a bar (sent, then received) and
   its shape over the window as a line. Flows says where traffic goes and
   Balance which way; this says what it is.

   A kind is the protocol NetScope decoded, as in the table's Proto column.
   But a TLS connection's bare ACKs and handshake segments are labelled plain
   TCP, so grouping by label alone would put part of every web connection in
   one big "TCP" row. Plain TCP or UDP on a port where a decoded protocol was
   seen in the window is counted under that protocol; what is left is named
   by its port ("TCP 8080"). Clicking a row writes a filter that means the
   same packets, so the table and the drawing agree.

   Drawn from the Timeline's totals, as Flows and Balance are. The VPN's copy
   is left out as from every total. Multicast and broadcast are kept, unlike
   in those two: mDNS and SSDP are not a host, but they are a kind. */
const KD_BINS = 60, KD_TREND = 140;
// Decoded protocols that ride on TCP; the rest ride on UDP.
const KD_ON_TCP = {TLS: 1, HTTP: 1, SMB2: 1, FTP: 1, 'FTP-DATA': 1};
const KD_PLAIN = {TCP: 1, UDP: 1};
var KD = {rows: [], order: [], sig: '', at: 0, hovering: false, stale: false, tunnel: 0, total: 0};

function kdBuild(N){
  const bad = tlUnsupported($('find').value);
  const pass = TL.keys.map(r => !bad.length && rowVisible(r));
  const end = TL.offline ? TL.newest + 1 : Math.floor(TL.now) + 1;
  const start = end - TL.win, per = TL.win / KD_BINS;
  const portOf = r => r.dir === 'out' ? r.dport : r.sport;
  // First pass: which decoded protocol owns each (transport, port), by bytes.
  const seen = new Map();
  const live = [];
  let tunnel = 0;
  for (const [sec, list] of TL.secs){
    if (sec < start || sec >= end) continue;
    for (const [k, bytes, pkts] of list){
      if (!pass[k]) continue;
      const r = TL.keys[k];
      if (r.outer){ tunnel += bytes; continue; }
      live.push([sec, r, bytes, pkts]);
      const port = portOf(r);
      if (port == null || KD_PLAIN[r.proto] || !r.proto || r.proto === 'OTHER') continue;
      const at = (KD_ON_TCP[r.proto] ? 'TCP' : 'UDP') + ':' + port;
      let m = seen.get(at);
      if (!m) seen.set(at, m = new Map());
      m.set(r.proto, (m.get(r.proto) || 0) + bytes);
    }
  }
  const owner = new Map();
  for (const [at, m] of seen) owner.set(at, [...m.entries()].sort((a, b) => b[1] - a[1])[0][0]);
  const rows = new Map();
  for (const [sec, r, bytes, pkts] of live){
    const port = portOf(r), proto = r.proto || 'OTHER';
    let name = proto, fold = null, plain = null;
    if (KD_PLAIN[proto] && port != null){
      const o = owner.get(proto + ':' + port);
      if (o){ name = o; fold = proto + ':' + port; }
      else { name = proto + ' ' + port; plain = [proto, port]; }
    }
    let n = rows.get(name);
    if (!n) rows.set(name, n = {name, out: 0, in: 0, pkts: 0, others: new Map(), folds: new Set(),
                                plain, proto: plain ? null : name, trend: new Array(KD_BINS).fill(0)});
    if (fold) n.folds.add(fold);
    n[r.dir === 'out' ? 'out' : 'in'] += bytes; n.pkts += pkts;
    const prog = r.process || '-';
    n.others.set(prog, (n.others.get(prog) || 0) + bytes);
    n.trend[Math.min(KD_BINS - 1, Math.floor((sec - start) / per))] += bytes;
  }
  const tot = n => n.out + n.in;
  const sig = TL.win + '|' + $('find').value + '|' + ifaceTab + '|' + N;
  const keep = sig === KD.sig && Date.now() - KD.at < 10000;
  if (!keep){ KD.sig = sig; KD.at = Date.now(); }
  const all = [...rows.values()].filter(n => tot(n) > 0).sort((a, b) => tot(b) - tot(a));
  const top = all.length > N ? all.slice(0, N - 1) : all;
  if (keep){
    const rank = new Map(KD.order.map((n, i) => [n, i]));
    const at = n => rank.has(n.name) ? rank.get(n.name) : 1e9 + all.indexOf(n);
    top.sort((a, b) => at(a) - at(b));
  }
  KD.order = top.map(n => n.name);
  const rest = all.slice(top.length);
  if (rest.length){
    const lump = {name: rest.length + ' other kinds', lump: true, out: 0, in: 0, pkts: 0,
                  trend: new Array(KD_BINS).fill(0)};
    for (const n of rest){
      lump.out += n.out; lump.in += n.in; lump.pkts += n.pkts;
      n.trend.forEach((v, i) => { lump.trend[i] += v; });
    }
    top.push(lump);
  }
  KD.rows = top;
  KD.tunnel = tunnel;
  KD.total = top.reduce((a, n) => a + tot(n), 0);
  return bad;
}

// The filter that means a row's packets: its protocol, plus the plain TCP or
// UDP on the ports counted with it; or a transport and port for the undecoded.
function kdExpr(n){
  if (n.plain) return 'proto == "' + n.plain[0] + '" && port == ' + n.plain[1];
  const parts = ['proto == "' + n.proto + '"'];
  for (const f of [...n.folds].sort()){
    const [t, port] = f.split(':');
    parts.push('(proto == "' + t + '" && port == ' + port + ')');
  }
  return parts.join(' || ');
}
// As addClause(), for an expression rather than one field.
function kdFilter(n){
  const text = $('find').value.trim(), expr = kdExpr(n);
  const wrap = s => /\|\||\bor\b/i.test(s) ? '(' + s + ')' : s;
  $('find').value = text ? wrap(text) + ' && ' + wrap(expr) : wrap(expr);
  $('find').dispatchEvent(new Event('input'));
}
function kdHide(n){
  if (n.proto && !n.folds.size) return hideClause('proto', n.proto);
  const text = $('find').value.trim(), expr = '!(' + kdExpr(n) + ')';
  $('find').value = text ? (/\|\||\bor\b/i.test(text) ? '(' + text + ')' : text) + ' && ' + expr : expr;
  $('find').dispatchEvent(new Event('input'));
}

function kdDraw(auto){
  if (viewMode !== 'kinds') return;
  // Not while the pointer is on it, for the reason Flows gives.
  if (auto && KD.hovering){ KD.stale = true; return; }
  KD.stale = false;
  const wrap = $('kdWrap'), svg = $('kdSvg');
  const W = Math.max(320, Math.floor(wrap.clientWidth));
  const avail = Math.max(200, Math.floor(wrap.clientHeight));
  const N = Math.max(4, Math.min(BL_MAX_ROWS, Math.floor((avail - 2 * BL_PAD) / BL_ROW)));
  const bad = kdBuild(N);
  const span = {60: 'minute', 300: '5 minutes', 900: '15 minutes', 3600: 'hour'}[TL.win];
  const note = $('kdNote');
  if (bad.length){
    note.className = 'tlnote warn';
    note.textContent = 'The filter uses ' + bad.join(', ') + ', which the kinds view doesn\'t ' +
      'keep: it holds totals per program, host and port, not each packet.';
  } else {
    note.className = 'tlnote';
    note.textContent = KD.total ? hb(KD.total) + ' in the last ' + span +
      (KD.tunnel ? ' · VPN copy left out: ' + hb(KD.tunnel) : '') : '';
  }
  const empty = $('kdEmpty');
  const none = !KD.rows.length;
  empty.style.display = none ? 'block' : 'none';
  empty.textContent = bad.length ? 'Nothing to draw with this filter.'
    : !TL.keys.length ? 'Waiting for packets…'
    : filterFn ? 'Nothing matching this filter in the last ' + span + '.'
    : 'No traffic in the last ' + span + '.';
  $('kdTip').classList.remove('on');
  if (none){ svg.innerHTML = ''; svg.style.height = '0px'; return; }

  // Name, bar, figure, then the line at the right edge.
  const lw = Math.round(Math.min(200, Math.max(100, W * 0.16))), fig = 74;
  const tw = Math.min(KD_TREND, Math.max(60, Math.round(W * 0.2))), tx = W - 12 - tw;
  const x0 = lw + 10, room = Math.max(20, tx - 16 - fig - x0);
  const most = KD.rows.reduce((a, n) => Math.max(a, n.out + n.in), 0);
  const k = room / Math.max(1, most);
  const len = v => v > 0 ? Math.max(BL_MIN, v * k) : 0;
  const chars = Math.floor((lw - 14) / 7.2);
  const H = KD.rows.length * BL_ROW + 2 * BL_PAD;
  const f = v => v.toFixed(1);
  const out = [];
  KD.rows.forEach((n, i) => {
    const y = BL_PAD + i * BL_ROW, cy = y + BL_ROW / 2, by = cy - BL_BAR / 2;
    const lo = len(n.out), li = len(n.in);
    // The line: this row's bytes per slice of the window, on its own scale.
    // The bar says how much; this says when.
    const peak = Math.max(1, ...n.trend), th = BL_ROW - 8, base = y + BL_ROW - 4;
    const pts = n.trend.map((v, j) => f(tx + j / (KD_BINS - 1) * tw) + ',' + f(base - v / peak * th));
    const line = 'M' + pts.join(' L');
    out.push('<g class="bln' + (n.lump ? ' lump' : '') + '" data-i="' + i + '"' + (n.lump ? '' : ' tabindex="0"') + '>' +
      '<rect class="hit" x="0" y="' + y + '" width="' + W + '" height="' + BL_ROW + '"/>' +
      '<text class="nm" x="' + lw + '" y="' + cy + '" dominant-baseline="central" text-anchor="end">' +
        esc(flTrunc(n.name, chars)) + '</text>' +
      (lo ? '<rect class="blb out" x="' + x0 + '" y="' + by + '" width="' + f(lo) + '" height="' + BL_BAR + '"/>' : '') +
      (li ? '<rect class="blb in" x="' + f(x0 + lo) + '" y="' + by + '" width="' + f(li) + '" height="' + BL_BAR + '"/>' : '') +
      '<text class="tot" x="' + f(x0 + lo + li + 6) + '" y="' + cy + '" dominant-baseline="central">' +
        esc(hb(n.out + n.in)) + '</text>' +
      '<path class="kdt a" d="' + line + ' L' + f(tx + tw) + ',' + f(base) + ' L' + f(tx) + ',' + f(base) + ' Z"/>' +
      '<path class="kdt l" d="' + line + '"/>' +
      '</g>');
  });
  svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
  svg.style.height = H + 'px';
  svg.innerHTML = out.join('');
}

function kdTarget(e){
  const g = e.target.closest && e.target.closest('.bln');
  return g ? {row: KD.rows[Number(g.dataset.i)], el: g} : null;
}

function kdHover(hit, e){
  const svg = $('kdSvg'), tip = $('kdTip');
  svg.querySelectorAll('.hot').forEach(x => x.classList.remove('hot'));
  if (!hit || !hit.row){ tip.classList.remove('on'); return; }
  hit.el.classList.add('hot');
  const n = hit.row, tot = n.out + n.in;
  const span = {60: 'minute', 300: '5 minutes', 900: '15 minutes', 3600: 'hour'}[TL.win];
  const pct = v => { v = v / tot * 100; return v >= 1 ? Math.round(v) + '%' : '<1%'; };
  const progs = n.others ? [...n.others.entries()].sort((a, b) => b[1] - a[1]) : [];
  const folds = n.folds ? [...n.folds].sort().map(x => x.replace(':', ' on port ')) : [];
  const dim = s => '<br><span style="color:var(--dim)">' + s + '</span>';
  tip.innerHTML = '<b>' + esc(n.name) + '</b><br>▲ ' + esc(hb(n.out)) + ' sent &nbsp;▼ ' + esc(hb(n.in)) +
    ' received in the last ' + esc(span) +
    (progs.length ? dim(esc('Programs: ' + progs.slice(0, 4).map(([name, v]) => name + ' ' + pct(v)).join(', ') +
      (progs.length > 4 ? ', and ' + (progs.length - 4) + ' more' : ''))) : '') +
    (folds.length ? dim(esc('Includes plain ' + folds.join(', ') + ': the same connections\' packets with nothing to decode.')) : '') +
    (n.lump ? '' : dim('Click to filter to it; right-click to hide it.'));
  const v = $('kdview').getBoundingClientRect();
  tip.classList.add('on');
  const x = e.clientX - v.left + 14, y = e.clientY - v.top + 14;
  tip.style.left = Math.max(6, Math.min(x, v.width - tip.offsetWidth - 6)) + 'px';
  tip.style.top = (y + tip.offsetHeight > v.height ? y - tip.offsetHeight - 20 : y) + 'px';
}

$('kdWrap').addEventListener('mouseenter', () => { KD.hovering = true; });
$('kdWrap').addEventListener('mouseleave', () => {
  KD.hovering = false; kdHover(null);
  if (KD.stale) kdDraw();
});
$('kdSvg').addEventListener('mousemove', e => kdHover(kdTarget(e), e));
$('kdSvg').addEventListener('click', e => {
  const h = kdTarget(e);
  if (h && h.row && !h.row.lump) kdFilter(h.row);
});
$('kdSvg').addEventListener('keydown', e => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const h = kdTarget(e);
  if (h && h.row && !h.row.lump){ e.preventDefault(); kdFilter(h.row); }
});
// Hidden through the filter box, as everywhere: what is hidden stays on screen.
$('kdSvg').addEventListener('contextmenu', e => {
  const h = kdTarget(e);
  if (!h || !h.row || h.row.lump) return;
  e.preventDefault();
  kdHide(h.row);
});
try { new ResizeObserver(() => kdDraw()).observe($('kdWrap')); } catch (e){}

/* ---------------- latency (1.49) ----------------
   How long each host takes to answer a new connection: the TCP handshake,
   which the Connections tab shows per connection. Here every timing in the
   window is a dot, placed by when it happened and how long it took, one row
   per host under an "All hosts" row. One slow host with a calm All row is
   that site; every row climbing together is this machine's network.

   The samples come from /api/latency, a slice at a time, and are kept here
   for the hour the server keeps them. One sample per new connection, so a
   host reached over QUIC, or over a connection opened long ago, has none:
   the empty message says so rather than leaving a blank.

   Each row is on its own scale (the figures compare rows; the dots show a
   row's own shape). A dot is marked when it is three times the row's usual
   and at least 20 ms over it: on a 1 ms LAN, 4 ms is not news. */
const LA_ROW = 30, LA_PAD = 10, LA_DOT = 2.4, LA_SLOW_X = 3, LA_SLOW_MS = 20;
var LA = {gen: null, next: 0, samples: [], now: 0, newest: 0, offline: false, busy: false,
          rows: [], order: [], sig: '', at: 0, hovering: false, stale: false, total: 0};

function laRecord(s){
  const [ts, ms_, process, rhost, remote, rport, iface] = s;
  const r = {ts, ms: ms_, process, rhost, remote, iface, dir: 'out', dst: remote, dport: rport, sport: null};
  r._hay = (process + ' ' + rhost + ' ' + remote + ' ' + (rport == null ? '' : rport) + ' ' + iface).toLowerCase();
  return r;
}

async function laFetch(){
  if (LA.busy) return;
  LA.busy = true;
  try {
    const q = LA.gen == null ? '' : '?after=' + LA.next + '&gen=' + LA.gen;
    const d = await (await api('/api/latency' + q)).json();
    if (d.gen !== LA.gen || d.start < LA.next){ LA.samples = []; }
    for (const s of d.samples) LA.samples.push(laRecord(s));
    LA.gen = d.gen; LA.next = d.next; LA.now = d.now; LA.newest = d.newest; LA.offline = !!d.offline;
    const cutoff = (LA.offline ? LA.newest : LA.now) - (d.retain || 3600);
    let drop = 0;
    while (drop < LA.samples.length && LA.samples[drop].ts < cutoff) drop++;
    if (drop) LA.samples.splice(0, drop);
  } catch (e){} finally { LA.busy = false; }
}

// Fields a handshake time doesn't have. The protocol is one of them: the
// handshake is TCP whatever the connection went on to carry, so "proto ==
// TLS" would match nothing and read as "no TLS host was timed".
function laUnsupported(text){
  const bad = tlUnsupported(text), toks = tokenize(text);
  for (let i = 0; i + 1 < toks.length; i++)
    if (toks[i].toLowerCase() === 'proto' && /^(==|!=|=|~|!~)$/.test(toks[i + 1]) && !bad.includes('protocol'))
      bad.push('protocol');
  return bad;
}

function laStats(n){
  const v = n.pts.map(p => p.ms).sort((a, b) => a - b);
  n.n = v.length; n.med = v[(v.length - 1) >> 1]; n.worst = v[v.length - 1]; n.best = v[0];
  return n;
}

function laBuild(N){
  const bad = laUnsupported($('find').value);
  const end = LA.offline ? LA.newest : LA.now, start = end - TL.win;
  const hosts = new Map();
  const all = {name: 'All hosts', all: true, pts: [], progs: new Map()};
  if (!bad.length) for (const s of LA.samples){
    if (s.ts < start || s.ts > end || !rowVisible(s)) continue;
    const name = s.rhost || s.remote || '(none)';
    let n = hosts.get(name);
    if (!n) hosts.set(name, n = {name, pts: [], progs: new Map()});
    for (const x of [n, all]){ x.pts.push(s); x.progs.set(s.process, (x.progs.get(s.process) || 0) + 1); }
  }
  LA.start = start; LA.end = end; LA.total = all.pts.length;
  if (!all.pts.length){ LA.rows = []; return bad; }
  // The hosts connected to most, in an order held for ten seconds.
  const sig = TL.win + '|' + $('find').value + '|' + ifaceTab + '|' + N;
  const keep = sig === LA.sig && Date.now() - LA.at < 10000;
  if (!keep){ LA.sig = sig; LA.at = Date.now(); }
  const list = [...hosts.values()].sort((a, b) => b.pts.length - a.pts.length || (a.name < b.name ? -1 : 1));
  const room = N - 1;                       // "All hosts" has the first row
  const top = list.length > room ? list.slice(0, room - 1) : list;
  if (keep){
    const rank = new Map(LA.order.map((n, i) => [n, i]));
    const at = n => rank.has(n.name) ? rank.get(n.name) : 1e9 + list.indexOf(n);
    top.sort((a, b) => at(a) - at(b));
  }
  LA.order = top.map(n => n.name);
  const rest = list.slice(top.length);
  if (rest.length){
    const lump = {name: rest.length + ' other hosts', lump: true, pts: [], progs: new Map()};
    for (const n of rest){
      for (const s of n.pts) lump.pts.push(s);
      for (const [k, v] of n.progs) lump.progs.set(k, (lump.progs.get(k) || 0) + v);
    }
    lump.pts.sort((a, b) => a.ts - b.ts);
    top.push(lump);
  }
  LA.rows = [all, ...top].map(laStats);
  return bad;
}

const laSlow = (n, v) => v >= n.med * LA_SLOW_X && v - n.med >= LA_SLOW_MS;

function laDraw(auto){
  if (viewMode !== 'latency') return;
  // Not while the pointer is on it, for the reason Flows gives.
  if (auto && LA.hovering){ LA.stale = true; return; }
  LA.stale = false;
  const wrap = $('laWrap'), svg = $('laSvg');
  const W = Math.max(320, Math.floor(wrap.clientWidth));
  const avail = Math.max(200, Math.floor(wrap.clientHeight));
  const N = Math.max(4, Math.min(BL_MAX_ROWS, Math.floor((avail - 2 * LA_PAD) / LA_ROW)));
  const bad = laBuild(N);
  const span = {60: 'minute', 300: '5 minutes', 900: '15 minutes', 3600: 'hour'}[TL.win];
  const note = $('laNote');
  if (bad.length){
    note.className = 'tlnote warn';
    note.textContent = 'The filter uses ' + bad.join(', ') + ', which the latency view doesn\'t ' +
      'keep: it holds a time per new connection, with its program, host, port and adapter.';
  } else {
    note.className = 'tlnote';
    note.textContent = LA.total ? LA.total.toLocaleString() + ' connection' + (LA.total === 1 ? '' : 's') +
      ' timed in the last ' + span : '';
  }
  const empty = $('laEmpty');
  const none = !LA.rows.length;
  empty.style.display = none ? 'block' : 'none';
  empty.textContent = bad.length ? 'Nothing to draw with this filter.'
    : (filterFn ? 'No connection matching this filter was opened in the last ' + span + '.'
                : 'No new connection was opened in the last ' + span + '.') +
      ' Only new TCP connections are timed: a host reached over QUIC, or over a connection already open, has nothing here.';
  $('laTip').classList.remove('on');
  if (none){ svg.innerHTML = ''; svg.style.height = '0px'; return; }

  // Name, the dots across the window, then the figures.
  const lw = Math.round(Math.min(300, Math.max(120, W * 0.25))), fw = 200;
  const x0 = lw + 14, pw = Math.max(40, W - 12 - fw - 14 - x0);
  const chars = Math.floor((lw - 14) / 7.2);
  const H = LA.rows.length * LA_ROW + 2 * LA_PAD;
  const f = v => v.toFixed(1);
  const out = [];
  LA.rows.forEach((n, i) => {
    const y = LA_PAD + i * LA_ROW, cy = y + LA_ROW / 2, base = y + LA_ROW - 5, top = y + 5;
    const dots = n.pts.map(s => {
      const cx = x0 + (s.ts - LA.start) / TL.win * pw;
      const cyy = base - (n.worst > 0 ? s.ms / n.worst : 0) * (base - top);
      return '<circle class="lad' + (laSlow(n, s.ms) ? ' slow' : '') + '" cx="' + f(cx) + '" cy="' + f(cyy) + '" r="' + LA_DOT + '"/>';
    }).join('');
    const sys = !n.lump && !n.all && /^[-(]/.test(n.name);
    out.push('<g class="bln' + (n.lump ? ' lump' : '') + (n.all ? ' all' : '') + (sys ? ' sys' : '') + '" data-i="' + i + '"' +
      (n.lump || n.all ? '' : ' tabindex="0"') + '>' +
      '<rect class="hit" x="0" y="' + y + '" width="' + W + '" height="' + LA_ROW + '"/>' +
      '<text class="nm" x="' + lw + '" y="' + cy + '" dominant-baseline="central" text-anchor="end">' +
        esc(flTrunc(n.name, chars)) + '</text>' +
      '<line class="labase" x1="' + x0 + '" y1="' + (base + 0.5) + '" x2="' + (x0 + pw) + '" y2="' + (base + 0.5) + '"/>' +
      dots +
      '<text class="tot" x="' + (x0 + pw + 14) + '" y="' + cy + '" dominant-baseline="central">' +
        esc(ms(n.med) + ' usual · ' + ms(n.worst) + ' worst · ' + n.n) + '</text>' +
      '</g>');
  });
  svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
  svg.style.height = H + 'px';
  svg.innerHTML = out.join('');
}

function laTarget(e){
  const g = e.target.closest && e.target.closest('.bln');
  return g ? {row: LA.rows[Number(g.dataset.i)], el: g} : null;
}

function laHover(hit, e){
  const svg = $('laSvg'), tip = $('laTip');
  svg.querySelectorAll('.hot').forEach(x => x.classList.remove('hot'));
  if (!hit || !hit.row){ tip.classList.remove('on'); return; }
  hit.el.classList.add('hot');
  const n = hit.row;
  const span = {60: 'minute', 300: '5 minutes', 900: '15 minutes', 3600: 'hour'}[TL.win];
  const pct = v => { v = v / n.n * 100; return v >= 1 ? Math.round(v) + '%' : '<1%'; };
  const progs = [...n.progs.entries()].sort((a, b) => b[1] - a[1]);
  const slow = n.pts.filter(s => laSlow(n, s.ms)).length;
  const dim = s => '<br><span style="color:var(--dim)">' + s + '</span>';
  tip.innerHTML = '<b>' + esc(n.name) + '</b><br>usually ' + esc(ms(n.med)) + ' to answer a new connection' +
    '<br>worst ' + esc(ms(n.worst)) + ' · fastest ' + esc(ms(n.best)) +
    '<br>' + n.n.toLocaleString() + ' connection' + (n.n === 1 ? '' : 's') + ' in the last ' + esc(span) +
    (slow ? ', ' + slow + ' far slower than usual' : '') +
    dim(esc('Programs: ' + progs.slice(0, 4).map(([name, v]) => name + ' ' + pct(v)).join(', ') +
      (progs.length > 4 ? ', and ' + (progs.length - 4) + ' more' : ''))) +
    (laClickable(n) ? dim('Click to filter to it; right-click to hide it.') : '');
  const v = $('laview').getBoundingClientRect();
  tip.classList.add('on');
  const x = e.clientX - v.left + 14, y = e.clientY - v.top + 14;
  tip.style.left = Math.max(6, Math.min(x, v.width - tip.offsetWidth - 6)) + 'px';
  tip.style.top = (y + tip.offsetHeight > v.height ? y - tip.offsetHeight - 20 : y) + 'px';
}

const laClickable = n => !n.lump && !n.all && n.name !== '(none)';
const laField = n => tlIsIP(n.name) ? 'ip' : 'host';

$('laWrap').addEventListener('mouseenter', () => { LA.hovering = true; });
$('laWrap').addEventListener('mouseleave', () => {
  LA.hovering = false; laHover(null);
  if (LA.stale) laDraw();
});
$('laSvg').addEventListener('mousemove', e => laHover(laTarget(e), e));
$('laSvg').addEventListener('click', e => {
  const h = laTarget(e);
  if (h && h.row && laClickable(h.row)) addClause(laField(h.row), '==', h.row.name);
});
$('laSvg').addEventListener('keydown', e => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const h = laTarget(e);
  if (h && h.row && laClickable(h.row)){ e.preventDefault(); addClause(laField(h.row), '==', h.row.name); }
});
$('laSvg').addEventListener('contextmenu', e => {
  const h = laTarget(e);
  if (!h || !h.row || !laClickable(h.row)) return;
  e.preventDefault();
  let x = e.clientX, y = e.clientY;
  if (!x && !y){ const r = h.el.getBoundingClientRect(); x = r.left + 20; y = r.bottom; }
  openRowMenu(tlIsIP(h.row.name) ? {dir: 'out', dst: h.row.name} : {rhost: h.row.name}, x, y);
});
try { new ResizeObserver(() => laDraw()).observe($('laWrap')); } catch (e){}

/* ---------------- lookups (1.50) ----------------
   Name lookups (DNS) across the window: a bar per slice, the answered ones
   with the failed stacked on top, and under the chart the names that failed.
   A lookup fails when the server says the name doesn't exist or reports an
   error, or when nothing answers in five seconds. A burst of names that
   don't exist is what software hunting for a server by made-up names looks
   like; a burst of no-answers is the resolver or the network being down.

   The lookups come from /api/lookups, a slice at a time, as the Latency
   samples do; the server pairs each query with its answer. The name is the
   useful part: on Windows the asker is usually svchost.exe, the DNS Client
   service asking for someone else, and the row says who asked without
   pretending that is who wanted to know. Encrypted DNS is not visible, and
   the empty message says so.

   Clicking a name opens its packets in the table, the way a Timeline lane
   does: the view has nothing more to say about one name than its count. */
const LK_BINS = 60, LK_CHART = 132, LK_HEAD = 30;
const LK_WHY = {nxdomain: "doesn't exist", error: 'server error', timeout: 'no answer'};
var LK = {gen: null, next: 0, events: [], now: 0, newest: 0, offline: false, busy: false,
          bins: [], rows: [], order: [], sig: '', at: 0, hovering: false, stale: false,
          total: 0, failed: 0, usual: null, start: 0, per: 1};

function lkRecord(s){
  const [ts, name, qtype, outcome, ms_, process, server, iface] = s;
  const r = {ts, name, qtype, outcome, ms: ms_, process, rhost: name, remote: server, iface, proto: 'DNS',
             dir: 'out', dst: server, dport: 53, sport: null};
  r._hay = (process + ' ' + name + ' ' + server + ' dns 53 ' + iface).toLowerCase();
  return r;
}

async function lkFetch(){
  if (LK.busy) return;
  LK.busy = true;
  try {
    const q = LK.gen == null ? '' : '?after=' + LK.next + '&gen=' + LK.gen;
    const d = await (await api('/api/lookups' + q)).json();
    if (d.gen !== LK.gen || d.start < LK.next){ LK.events = []; }
    for (const s of d.samples) LK.events.push(lkRecord(s));
    LK.gen = d.gen; LK.next = d.next; LK.now = d.now; LK.newest = d.newest; LK.offline = !!d.offline;
    // Not in time order (an unanswered lookup is reported five seconds
    // late), so the old ones are filtered out, not trimmed off the front.
    const cutoff = (LK.offline ? LK.newest : LK.now) - (d.retain || 3600);
    if (LK.events.length && LK.events[0].ts < cutoff) LK.events = LK.events.filter(e => e.ts >= cutoff);
  } catch (e){} finally { LK.busy = false; }
}

function lkBuild(N){
  const bad = tlUnsupported($('find').value);
  const end = Math.floor(LK.offline ? LK.newest : LK.now) + 1, start = end - TL.win, per = TL.win / LK_BINS;
  const bins = Array.from({length: LK_BINS}, () => ({ok: 0, bad: 0}));
  const names = new Map(), times = [];
  let total = 0, failed = 0;
  if (!bad.length) for (const e of LK.events){
    if (e.ts < start || e.ts >= end || !rowVisible(e)) continue;
    total++;
    if (e.ms != null) times.push(e.ms);
    const b = bins[Math.min(LK_BINS - 1, Math.floor((e.ts - start) / per))];
    if (e.outcome === 'ok'){ b.ok++; continue; }
    b.bad++; failed++;
    let n = names.get(e.name);
    if (!n) names.set(e.name, n = {name: e.name, n: 0, why: new Map(), progs: new Map(), servers: new Map()});
    n.n++;
    for (const [m, k] of [[n.why, e.outcome], [n.progs, e.process], [n.servers, e.remote]]) m.set(k, (m.get(k) || 0) + 1);
  }
  times.sort((a, b) => a - b);
  LK.bins = bins; LK.total = total; LK.failed = failed; LK.start = start; LK.per = per;
  LK.usual = times.length ? times[(times.length - 1) >> 1] : null;
  // The names that failed most, in an order held for ten seconds.
  const sig = TL.win + '|' + $('find').value + '|' + ifaceTab + '|' + N;
  const keep = sig === LK.sig && Date.now() - LK.at < 10000;
  if (!keep){ LK.sig = sig; LK.at = Date.now(); }
  const list = [...names.values()].sort((a, b) => b.n - a.n || (a.name < b.name ? -1 : 1));
  const top = list.length > N ? list.slice(0, N - 1) : list;
  if (keep){
    const rank = new Map(LK.order.map((n, i) => [n, i]));
    const at = n => rank.has(n.name) ? rank.get(n.name) : 1e9 + list.indexOf(n);
    top.sort((a, b) => at(a) - at(b));
  }
  LK.order = top.map(n => n.name);
  const rest = list.slice(top.length);
  if (rest.length){
    const lump = {name: rest.length + ' other names', lump: true, n: 0, why: new Map(), progs: new Map(), servers: new Map()};
    for (const n of rest){
      lump.n += n.n;
      for (const k of ['why', 'progs', 'servers']) for (const [a, v] of n[k]) lump[k].set(a, (lump[k].get(a) || 0) + v);
    }
    top.push(lump);
  }
  LK.rows = top;
  return bad;
}

const lkTop = m => [...m.entries()].sort((a, b) => b[1] - a[1]);

function lkDraw(auto){
  if (viewMode !== 'lookups') return;
  // Not while the pointer is on it, for the reason Flows gives.
  if (auto && LK.hovering){ LK.stale = true; return; }
  LK.stale = false;
  const wrap = $('lkWrap'), svg = $('lkSvg');
  const W = Math.max(320, Math.floor(wrap.clientWidth));
  const avail = Math.max(260, Math.floor(wrap.clientHeight));
  const listTop = BL_PAD + LK_CHART + LK_HEAD;
  const N = Math.max(3, Math.min(BL_MAX_ROWS, Math.floor((avail - listTop - BL_PAD) / BL_ROW)));
  const bad = lkBuild(N);
  const span = {60: 'minute', 300: '5 minutes', 900: '15 minutes', 3600: 'hour'}[TL.win];
  const note = $('lkNote');
  if (bad.length){
    note.className = 'tlnote warn';
    note.textContent = 'The filter uses ' + bad.join(', ') + ', which the lookups view doesn\'t ' +
      'keep: it holds each lookup\'s name, how it ended, who asked and which server.';
  } else {
    note.className = 'tlnote';
    const share = LK.total ? LK.failed / LK.total * 100 : 0;
    note.textContent = LK.total ? LK.total.toLocaleString() + ' lookup' + (LK.total === 1 ? '' : 's') + ' in the last ' + span +
      ' · ' + (LK.failed ? (share >= 1 ? Math.round(share) : '<1') + '% failed' : 'none failed') +
      (LK.usual != null ? ' · usually answered in ' + ms(LK.usual) : '') : '';
  }
  const empty = $('lkEmpty');
  const none = !LK.total;
  empty.style.display = none ? 'block' : 'none';
  empty.textContent = bad.length ? 'Nothing to draw with this filter.'
    : (filterFn ? 'No name lookup matching this filter in the last ' + span + '.'
                : 'No name lookups seen in the last ' + span + '.') +
      ' Lookups a browser sends encrypted (DNS over HTTPS) can\'t be seen, and mDNS and LLMNR are not counted.';
  $('lkTip').classList.remove('on');
  if (none){ svg.innerHTML = ''; svg.style.height = '0px'; return; }

  const f = v => v.toFixed(1);
  const out = [];
  // The chart: a column per slice, answered below, failed on top of it.
  const cx0 = 44, cw = W - cx0 - 14, bw = cw / LK_BINS, base = BL_PAD + LK_CHART - 18, top = BL_PAD + 6;
  const most = LK.bins.reduce((a, b) => Math.max(a, b.ok + b.bad), 0);
  const k = (base - top) / Math.max(1, most);
  const h = v => v > 0 ? Math.max(1, v * k) : 0;
  out.push('<text class="lkax" x="' + (cx0 - 6) + '" y="' + (top + 4) + '" text-anchor="end">' + most + '</text>' +
    '<text class="lkax" x="' + (cx0 - 6) + '" y="' + base + '" text-anchor="end">0</text>' +
    '<line class="labase" x1="' + cx0 + '" y1="' + (base + 0.5) + '" x2="' + (cx0 + cw) + '" y2="' + (base + 0.5) + '"/>' +
    '<text class="lkax" x="' + cx0 + '" y="' + (base + 14) + '">' + esc(TL.win === 60 ? '1 min' : TL.win === 3600 ? '1 hour' : TL.win / 60 + ' min') + ' ago</text>' +
    '<text class="lkax" x="' + (cx0 + cw) + '" y="' + (base + 14) + '" text-anchor="end">' + (LK.offline ? 'end' : 'now') + '</text>');
  const w = Math.max(1, bw - 1);
  LK.bins.forEach((b, i) => {
    const x = cx0 + i * bw, ho = h(b.ok), hb_ = h(b.bad);
    if (ho) out.push('<rect class="lkb ok" data-s="' + i + '" x="' + f(x) + '" y="' + f(base - ho) + '" width="' + f(w) + '" height="' + f(ho) + '"/>');
    if (hb_) out.push('<rect class="lkb bad" data-s="' + i + '" x="' + f(x) + '" y="' + f(base - ho - hb_) + '" width="' + f(w) + '" height="' + f(hb_) + '"/>');
    out.push('<rect class="lks" data-s="' + i + '" x="' + f(x) + '" y="' + top + '" width="' + f(bw) + '" height="' + (base - top) + '"/>');
  });

  // The names that failed.
  out.push('<text class="lkhd" x="14" y="' + (listTop - 10) + '">Names that failed</text>');
  if (!LK.rows.length)
    out.push('<text class="lknone" x="14" y="' + (listTop + 12) + '">No lookup failed in the last ' + esc(span) + '.</text>');
  const lw = Math.round(Math.min(380, Math.max(150, W * 0.36))), barMax = 90;
  const chars = Math.floor((lw - 20) / 7.2);
  const worst = LK.rows.reduce((a, n) => Math.max(a, n.lump ? 0 : n.n), 1);
  LK.rows.forEach((n, i) => {
    const y = listTop + i * BL_ROW, cy = y + BL_ROW / 2;
    const bl = Math.max(BL_MIN, Math.min(1, n.n / worst) * barMax);
    const why = lkTop(n.why)[0][0], who = lkTop(n.progs);
    out.push('<g class="bln' + (n.lump ? ' lump' : '') + '" data-i="' + i + '"' + (n.lump ? '' : ' tabindex="0"') + '>' +
      '<rect class="hit" x="0" y="' + y + '" width="' + W + '" height="' + BL_ROW + '"/>' +
      '<text class="nm" x="' + lw + '" y="' + cy + '" dominant-baseline="central" text-anchor="end">' +
        esc(flTrunc(n.name, chars)) + '</text>' +
      '<rect class="lkc" x="' + (lw + 10) + '" y="' + (cy - BL_BAR / 2) + '" width="' + f(bl) + '" height="' + BL_BAR + '"/>' +
      '<text class="tot" x="' + f(lw + 10 + bl + 8) + '" y="' + cy + '" dominant-baseline="central">' +
        esc(n.n + ' · ' + LK_WHY[why] + ' · ' + who[0][0] + (who.length > 1 ? ' +' + (who.length - 1) : '')) + '</text>' +
      '</g>');
  });
  const H = Math.max(listTop + Math.max(1, LK.rows.length) * BL_ROW + BL_PAD, BL_PAD + LK_CHART);
  svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
  svg.style.height = H + 'px';
  svg.innerHTML = out.join('');
}

function lkTarget(e){
  const t = e.target;
  const g = t.closest && t.closest('.bln');
  if (g) return {row: LK.rows[Number(g.dataset.i)], el: g};
  if (t.dataset && t.dataset.s != null && t.classList.contains('lks')) return {slice: Number(t.dataset.s), el: t};
  return null;
}

function lkHover(hit, e){
  const svg = $('lkSvg'), tip = $('lkTip');
  svg.querySelectorAll('.hot').forEach(x => x.classList.remove('hot'));
  if (!hit){ tip.classList.remove('on'); return; }
  const span = {60: 'minute', 300: '5 minutes', 900: '15 minutes', 3600: 'hour'}[TL.win];
  const dim = s => '<br><span style="color:var(--dim)">' + s + '</span>';
  const clock = t => new Date(t * 1000).toLocaleTimeString();
  let html;
  if (hit.row){
    hit.el.classList.add('hot');
    const n = hit.row;
    const share = (m, k) => lkTop(m).slice(0, k).map(([a, v]) => a + ' ' + Math.round(v / n.n * 100) + '%').join(', ') +
      (m.size > k ? ', and ' + (m.size - k) + ' more' : '');
    html = '<b>' + esc(n.name) + '</b><br>' + n.n.toLocaleString() + ' lookup' + (n.n === 1 ? '' : 's') + ' failed in the last ' + esc(span) +
      '<br>' + esc(lkTop(n.why).map(([a, v]) => LK_WHY[a] + ' ' + v).join(', ')) +
      dim(esc('Asked by: ' + share(n.progs, 3))) + dim(esc('Server: ' + share(n.servers, 2))) +
      (n.lump ? '' : dim('Click to see its packets in the table.'));
  } else {
    const b = LK.bins[hit.slice], t0 = LK.start + hit.slice * LK.per, n = b.ok + b.bad;
    html = '<b>' + esc(clock(t0)) + (LK.per > 1 ? ' to ' + esc(clock(t0 + LK.per)) : '') + '</b><br>' +
      n + ' lookup' + (n === 1 ? '' : 's') + (n ? ', ' + (b.bad ? b.bad + ' failed' : 'none failed') : '');
  }
  tip.innerHTML = html;
  const v = $('lkview').getBoundingClientRect();
  tip.classList.add('on');
  const x = e.clientX - v.left + 14, y = e.clientY - v.top + 14;
  tip.style.left = Math.max(6, Math.min(x, v.width - tip.offsetWidth - 6)) + 'px';
  tip.style.top = (y + tip.offsetHeight > v.height ? y - tip.offsetHeight - 20 : y) + 'px';
}

// A failed name's packets: the table, filtered to DNS packets that mention it.
function lkOpen(n){
  addClause('proto', '==', 'DNS');
  addClause('info', '~', n.name);
  setView('table');
  openNewestVisible();
}

$('lkWrap').addEventListener('mouseenter', () => { LK.hovering = true; });
$('lkWrap').addEventListener('mouseleave', () => {
  LK.hovering = false; lkHover(null);
  if (LK.stale) lkDraw();
});
$('lkSvg').addEventListener('mousemove', e => lkHover(lkTarget(e), e));
$('lkSvg').addEventListener('click', e => {
  const h = lkTarget(e);
  if (h && h.row && !h.row.lump) lkOpen(h.row);
});
$('lkSvg').addEventListener('keydown', e => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const h = lkTarget(e);
  if (h && h.row && !h.row.lump){ e.preventDefault(); lkOpen(h.row); }
});
try { new ResizeObserver(() => lkDraw()).observe($('lkWrap')); } catch (e){}

/* ---------------- sparkline ---------------- */

function drawSpark(tl){
  const c = $('spark'), g = c.getContext('2d');
  const W = c.width, H = c.height;
  g.clearRect(0,0,W,H);
  if (!tl || !tl.length) return;
  const data = tl.slice(-60);
  const max = Math.max(1, ...data.map(d => Math.max(d.in, d.out)));
  const bw = W / 60;
  const cs = getComputedStyle(document.documentElement);
  const cIn = cs.getPropertyValue('--in').trim(), cOut = cs.getPropertyValue('--out').trim();
  data.forEach((d, i) => {
    const x = W - (data.length - i) * bw;
    const hi = (d.in  / max) * (H/2 - 1);
    const ho = (d.out / max) * (H/2 - 1);
    g.fillStyle = cIn;  g.fillRect(x, H/2, Math.max(1,bw-1), hi);
    g.fillStyle = cOut; g.fillRect(x, H/2 - ho, Math.max(1,bw-1), ho);
  });
  g.strokeStyle = cs.getPropertyValue('--line').trim();
  g.beginPath(); g.moveTo(0,H/2); g.lineTo(W,H/2); g.stroke();
}

/* ---------------- status + polling ---------------- */

// What "dropping N%" means, and where: the capture driver received these
// packets but discarded them before NetScope could read them.
function dropBreakdown(cap){
  const n = v => Number(v || 0).toLocaleString();
  const line = (lost, recv, pct) => n(lost) + ' lost of ' + n(recv + lost) + ' (' + pct + '%)';
  let t = 'The capture driver received these packets but had to discard them: its buffer ' +
          'filled faster than NetScope read it. Every count on this page is short by about ' +
          'this much.\n\n';
  const r = cap.recent;
  if (r) t += 'Last ' + (r.secs >= 50 ? 'minute' : r.secs + ' s') + ': ' +
              line(r.dropped, r.received, r.loss_pct) + '\n';
  t += 'Since capture started: ' + line(cap.dropped, cap.received, cap.loss_pct);
  const ad = (cap.adapters || []).filter(a => a.received || a.dropped);
  if (ad.length > 1 || (ad.length && ad[0].dropped)){
    t += '\n\nBy adapter, since start:';
    for (const a of ad.sort((x, y) => y.dropped - x.dropped)){
      t += '\n  ' + a.name + ': ' + line(a.dropped, a.received, a.loss_pct);
      if (a.dropped && a.iface_dropped)
        t += ' — ' + n(a.buffer_dropped) + ' buffer full, ' + n(a.iface_dropped) + ' by the adapter';
    }
  }
  return t;
}

function renderStatus(st){
  lastStatus = st;
  $('ver').textContent = 'v' + st.version;
  $('demoBadge').style.display = st.demo ? '' : 'none';
  const dot = $('dot');
  dot.className = 'dot' + (st.error ? ' err' : st.running ? ' live' : '');
  let txt;
  if (st.source) txt = 'offline · <b>' + esc(st.source) + '</b> · ' +
                       (st.packets||0).toLocaleString() + ' packets';
  else if (st.running) txt = st.demo ? 'generating demo traffic'
        : (st.multi
            // The count only: the names took the header's width, and the
            // interface tabs beside the filter already name each one.
            ? 'capturing on <b title="' + esc(st.ifaces.join(', ')) + '">' +
              st.ifaces.length + ' interfaces</b>'
            : 'capturing on <b>' + esc(st.iface || '?') + '</b>');
  else txt = 'stopped';
  if (st.filter) txt += ' · filter <b>' + esc(st.filter) + '</b>';
  if (!st.demo && !st.admin) txt += ' · <b style="color:#f0883e">not elevated</b>';
  // Losing packets invalidates every count on the page, so it is said here
  // rather than left to a number in the footer nobody is looking at.
  // The driver's counters run from the start, so the header tells "still
  // losing packets" (the last minute) apart from "lost some earlier"; the
  // tooltip has the breakdown by adapter.
  const cap = st.capture;
  if (cap && cap.dropped > 0){
    const now = !cap.recent || cap.recent.dropped > 0;
    txt += ' · <b id="dropNote" class="' + (now ? 'dropnow' : 'droppast') + '" title="' +
      esc(dropBreakdown(cap)) + '">' + (now
        ? 'dropping ' + (cap.recent || cap).loss_pct + '% of packets'
        : 'dropped ' + cap.loss_pct + '% earlier') + '</b>';
  }
  $('statusText').innerHTML = txt;
  announceNewIfaces(st);
  $('toggle').textContent = st.running ? 'Stop' : 'Start';
  $('toggle').classList.toggle('on', !st.running);
  if (st.error){ $('errBox').style.display = ''; $('errBox').textContent = 'Capture error: ' + st.error; }
  else $('errBox').style.display = 'none';
  tabCount($('nFiles'), st.objects);
  tabCount($('nDhcp'), st.dhcp_leases);

  // The badge counts what needs you, not everything recorded.
  const a = st.alerts || {};
  const na = $('nAlerts');
  tabCount(na, a.needs);
  na.classList.toggle('high', (a.needs || 0) > 0);
}

function renderStats(s){
  lastStats = s;
  $('sPk').textContent = s.total_packets.toLocaleString();
  $('sIn').textContent = hb(s.total_in);
  $('sOut').textContent = hb(s.total_out);
  const now = Date.now()/1000, tot = s.total_in + s.total_out;
  if (prevTotals !== null && now > prevTime)
    $('sRate').textContent = hb((tot - prevTotals) / (now - prevTime)) + '/s';
  prevTotals = tot; prevTime = now;
  $('kvTun').style.display = s.tunnel_bytes ? '' : 'none';
  if (s.tunnel_bytes) $('sTun').textContent = hb(s.tunnel_bytes);
  if (s.attribution_pct !== undefined){
    $('sAttr').textContent = s.attribution_pct.toFixed(0) + '%';
    $('sAttr').title = s.attributed.toLocaleString() + ' of ' +
      s.total_packets.toLocaleString() + ' packets tied to a program';
  }
  $('sProto').innerHTML = Object.entries(s.protocols).slice(0,7)
    .map(([k,v]) => '<span class="pr '+esc(k)+'" style="margin-left:5px">'+esc(k)+' '+v+'</span>').join('');
  // The tooltip always says what the driver reports, so a clean capture is
  // distinguishable from one whose statistics could not be read at all —
  // otherwise both look identical, which makes the warning untestable.
  const cap = lastStatus && lastStatus.capture;
  $('kvPk').title = cap
    ? 'Driver received ' + cap.received.toLocaleString() + ', discarded ' +
      cap.dropped.toLocaleString() + ' (' + cap.loss_pct + '%). NetScope has ' +
      'decoded ' + s.total_packets.toLocaleString() + '.'
    : 'Packets NetScope has decoded. The capture driver is not reporting ' +
      'statistics on this machine, so dropped packets cannot be detected.';
  if (cap && cap.dropped > 0){
    $('kvDrop').style.display = '';
    $('kvDrop').title = dropBreakdown(cap);
    $('sDrop').textContent = cap.dropped.toLocaleString() +
      ' (' + cap.loss_pct + '%)';
  } else {
    $('kvDrop').style.display = 'none';
    $('sDrop').textContent = '';      // don't leave a stale count in the DOM
  }
  drawSpark(s.timeline);
  if (activeTab() === 'talkers') renderTalkers(s);
}

async function poll(){
  try{
    const r = await api('/api/state?since=' + lastSeq);
    const d = await r.json();
    renderStatus(d.status);
    renderStats(d.stats);
    if (viewMode === 'timeline' && !paused) tlFetch().then(tlDraw);
    if (viewMode === 'flows' && !paused) tlFetch().then(() => flDraw(true));
    if (viewMode === 'balance' && !paused) tlFetch().then(() => blDraw(true));
    if (viewMode === 'kinds' && !paused) tlFetch().then(() => kdDraw(true));
    if (viewMode === 'latency' && !paused) laFetch().then(() => laDraw(true));
    if (viewMode === 'lookups' && !paused) lkFetch().then(() => lkDraw(true));
    if (!paused && d.packets.length){
      const tb = $('rows'), w = $('tw'), frag = document.createDocumentFragment();
      const following = $('follow').checked;
      let shown = 0;
      for (const p of d.packets){
        lastSeq = Math.max(lastSeq, p.seq);
        const tr = addRow(p);
        if (!rowVisible(p)) tr.style.display = 'none'; else shown++;
        frag.appendChild(tr);
      }
      tb.appendChild(frag);

      // Trimming the oldest rows shortens the content *above* the viewport, so
      // everything below slides up while scrollTop stays where it was — the
      // rows you were reading walk off the top of the screen on their own.
      // Nothing here scrolls, which is why turning off follow looked broken.
      // Measure what was removed and take the same amount off scrollTop.
      let trimmed = 0;
      if (tb.children.length > MAX_ROWS){
        const hBefore = tb.offsetHeight;
        while (tb.children.length > MAX_ROWS){
          records.delete(Number(tb.firstChild.dataset.seq));
          tb.removeChild(tb.firstChild);
        }
        trimmed = hBefore - tb.offsetHeight;
      }

      if (shown) $('emptyMsg').style.display = 'none';
      updateCount();
      if (following) w.scrollTop = w.scrollHeight;
      else if (trimmed > 0) w.scrollTop = Math.max(0, w.scrollTop - trimmed);
    } else if (d.packets.length){
      for (const p of d.packets) lastSeq = Math.max(lastSeq, p.seq);
    }
  }catch(e){
    $('dot').className = 'dot err';
    $('statusText').textContent = 'lost connection to NetScope';
  }
}

/* ---------------- controls ---------------- */

function control(body){
  return api('/api/control', {
    method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)
  }).then(r=>r.json()).then(d => renderStatus(d.status));
}

function activeTab(){ return document.querySelector('.tab.on').dataset.p; }

function refreshTab(name){
  if (name === 'conns') return api('/api/connections')
    .then(r=>r.json()).then(renderConns).catch(()=>{});
  if (name === 'talkers') renderTalkers(lastStats);
  else if (name === 'files')   api('/api/objects').then(r=>r.json()).then(renderFiles).catch(()=>{});
  else if (name === 'streams') api('/api/streams').then(r=>r.json()).then(renderStreams).catch(()=>{});
  else if (name === 'dhcp')    api('/api/dhcp').then(r=>r.json()).then(renderDhcp).catch(()=>{});
  else if (name === 'alerts')  return api('/api/alerts').then(r=>r.json()).then(d =>
    alertFold.earlierSec && d.log_days ? loadAlertLog(false).then(() => d) : d)
    .then(renderAlerts).catch(()=>{});
  else if (name === 'history') return loadHistory(false);
}

/* History is the tab the page opens on and the one people leave up, so it
   refreshes itself on the database's own flush beat rather than only when its
   tab is clicked — it used to show the page-load numbers for hours, and a
   failed first fetch left "Loading history…" up for good. A redraw rebuilds
   the whole pane, so the automatic one happens only when the data changed,
   waits while a column's tooltip is showing, and keeps More if you
   opened it, where you had scrolled to, and which control had keyboard focus.
   It also waits while text in the pane is selected — while capturing, the
   data changes on every beat, so otherwise nothing could be copied from it.
   A newer request supersedes an older
   one still in flight, so a slow refresh can't paint over a 7d/30d/90d click. */
const HISTORY_REFRESH_MS = 10000;
let histSeen = null, histSeq = 0, histInflight = 0;
function loadHistory(auto){
  if (auto && histInflight) return Promise.resolve();
  const seq = ++histSeq;
  histInflight++;
  return api('/api/history?days='+histDays+'&iface='+encodeURIComponent(histIface)).then(r=>r.text()).then(t => {
    if (seq !== histSeq) return;
    const key = t + JSON.stringify((lastStatus && lastStatus.autostart) || null);
    if (auto && (key === histSeen || document.querySelector('#p-history .tip.on, #p-history svg.lanes.hot') || histSelecting())) return;
    const d = JSON.parse(t);
    histSeen = key;
    redrawHistory(d);
  }).catch(()=>{}).finally(() => { histInflight--; });
}

// An opened <details> (More) is remembered by its section's heading, not its
// position: a section appearing would shift every index.
function histSecName(x){
  const h = x.closest('.sec') && x.closest('.sec').querySelector('h4');
  return h ? h.textContent : '';
}
function histSelecting(){
  const s = window.getSelection();
  return !!(s && !s.isCollapsed && s.rangeCount &&
            $('p-history').contains(s.getRangeAt(0).commonAncestorContainer));
}
// Focus is found again the same way: by section, tag and label, since the
// element itself is gone once the pane is rebuilt.
function histFocusKey(x){
  return [histSecName(x), x.tagName, x.dataset.days || '', x.dataset.i || '', x.id,
          x.textContent.trim()].join('|');
}
function redrawHistory(d){
  const pane = $('p-history'), top = pane.scrollTop;
  const open = new Set([...pane.querySelectorAll('details')].filter(x => x.open).map(histSecName));
  const act = document.activeElement;
  const focus = act && act !== pane && pane.contains(act) ? histFocusKey(act) : null;
  // Half-typed text in the pane's own fields, and where the caret was.
  const typed = [...pane.querySelectorAll('input[id],select[id]')].map(x =>
    [x.id, x.value, x.selectionStart, x.selectionEnd]);
  renderHistory(d);
  histOpen.forEach(loadDetail);
  loadDay();
  pane.querySelectorAll('details').forEach(x => { if (open.has(histSecName(x))) x.open = true; });
  for (const [id, v, a, b] of typed){
    const x = $(id);
    if (x && pane.contains(x)){
      x.value = v;
      if (a != null) try { x.setSelectionRange(a, b); } catch (e){}
    }
  }
  if (focus){
    const el = [...pane.querySelectorAll(act.tagName)].find(x => histFocusKey(x) === focus);
    if (el) el.focus({preventScroll: true});
  }
  pane.scrollTop = top;
}

/* ---------------- not recorded ----------------
   Programs and hosts kept out of the history database. Adding one stops
   future writes; erasing what is already there is a second, confirmed step,
   since "stop recording this" and "delete what you have" are different
   decisions. Removing one only resumes recording. */
let histExMsg = '';

function excludeCall(body){
  return api('/api/control', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body)}).then(r => r.json()).then(d => { renderStatus(d.status); return d; });
}

function addExclusion(kind, pattern){
  const pat = String(pattern || '').trim().toLowerCase();
  if (!pat) return Promise.resolve();
  return excludeCall({action: 'history_exclude', kind, pattern: pat}).then(d => {
    if (!d.listed){
      histExMsg = 'The list is full. Remove an entry first.';
      return refreshTab('history');
    }
    histExMsg = pat + ' is no longer recorded.';
    if ($('exPat') && $('exPat').value.trim().toLowerCase() === pat) $('exPat').value = '';
    const ask = kind === 'host'
      ? 'Also erase what is already recorded for ' + pat + ' (and its subdomains)?'
      : 'Also erase what is already recorded for ' + pat + '?\n\nIts usage and its ' +
        'per-host breakdown are erased, so its traffic leaves By host too. The hosts ' +
        'it talked to stay known, so they do not count as new.';
    if (!confirm(ask)) return refreshTab('history');
    return excludeCall({action: 'history_purge', kind, pattern: pat}).then(r => {
      const g = r.purged || {}, bits = [];
      const n = (k, one) => g[k] ? bits.push(g[k] + ' ' + one + (g[k] === 1 ? '' : 's')) : 0;
      n('usage', 'hourly usage row'); n('hosts', 'host'); n('alerts', 'alert');
      histExMsg = pat + ' is no longer recorded. Erased ' +
                  (bits.length ? bits.join(', ') : 'nothing, none was recorded') + '.';
      return refreshTab('history');
    });
  }).catch(() => { histExMsg = 'Could not reach NetScope.'; return refreshTab('history'); });
}

function removeExclusion(kind, pattern){
  return excludeCall({action: 'history_exclude', kind, pattern, remove: true}).then(() => {
    histExMsg = pattern + ' is recorded again from now on.';
    return refreshTab('history');
  }).catch(() => {});
}

function showTab(name){
  document.querySelectorAll('.tab').forEach(t => t.classList.toggle('on', t.dataset.p === name));
  document.querySelectorAll('.pane').forEach(p => p.classList.toggle('on', p.id === 'p-'+name));
  refreshTab(name);
}
document.querySelectorAll('.tab').forEach(t => t.onclick = () => showTab(t.dataset.p));

$('apply').onclick = () => control({action:'restart', filter:$('bpf').value});
$('toggle').onclick = () => {
  const starting = $('toggle').textContent === 'Start';
  control(starting ? {action:'start', filter:$('bpf').value} : {action:'stop'});
};
$('clear').onclick = () => {
  control({action:'clear'});
  $('rows').innerHTML = ''; records.clear(); lastSeq = 0; prevTotals = null;
  TL.gen = null; TL.keys = []; TL.secs.clear(); TL.newest = 0; tlDraw();
  $('p-detail').innerHTML = '<div class="empty">Click a packet to inspect it.</div>';
  $('emptyMsg').style.display = 'block';
  selected = null;
  $('nPkt').textContent = ''; $('nPkt').classList.add('zero');
};
$('find').oninput = applyFind;
$('findClear').onclick = () => { $('find').value = ''; applyFind(); $('find').focus(); };
$('find').onkeydown = e => { if (e.key === 'Escape' && $('find').value) $('findClear').click(); };
$('bpf').onkeydown = e => { if (e.key === 'Enter') $('apply').click(); };
$('theme').onclick = () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  try{ localStorage.setItem('netscope-theme', next); }catch(e){}
  drawSpark(lastStats && lastStats.timeline);
  tlDraw();
};
/* Pause was a spacebar shortcut with no control and no label — the only sign
   it had happened was the status text dimming. "Follow" was then the only
   visible thing that sounded like it might stop the table moving, which is
   not what it does. Both now have a button and a tooltip saying which is
   which: pause stops rows arriving, follow stops the view chasing them. */
function setPaused(v){
  paused = v;
  const b = $('pause');
  b.textContent = paused ? 'Resume' : 'Pause';
  b.classList.toggle('on', paused);
  $('statusText').style.opacity = paused ? .5 : 1;
  $('fcount').textContent = paused
    ? 'paused — the capture is still running, the ' +
      (viewMode === 'timeline' ? 'timeline' : viewMode === 'flows' ? 'flows view' :
       viewMode === 'balance' ? 'balance view' : viewMode === 'kinds' ? 'kinds view' :
       viewMode === 'latency' ? 'latency view' :
       viewMode === 'lookups' ? 'lookups view' : 'table') +
      ' is not updating'
    : '';
  if (!paused) updateCount();
}
$('pause').onclick = () => setPaused(!paused);

// Space pauses the feed unless a control was reached from the keyboard. It
// used to take space from focused buttons too, so no button on the page could
// be pressed with space. But a button clicked with the mouse keeps focus as
// well, and handing it space would make "click Clear, press space to pause"
// clear again. :focus-visible can't tell the two apart — Chrome turns it on
// for a mouse-focused button as soon as any key is pressed — so how focus
// arrived is noted here: within a moment of a pointer press means the mouse,
// and any pointer press ends keyboard focus even on an already-focused button.
const SPACE_OWNERS = 'button, summary, a[href], [role=button], [role=menuitem], [role=checkbox]';
let lastPointer = -Infinity, keyFocus = null;   // not 0: now() counts from page load
document.addEventListener('pointerdown', () => { lastPointer = performance.now(); keyFocus = null; }, true);
document.addEventListener('focusin', e => {
  keyFocus = performance.now() - lastPointer < 500 ? null : e.target;
}, true);
document.addEventListener('keydown', e => {
  const t = e.target;
  if (t.tagName === 'INPUT' || t.tagName === 'SELECT' || t.tagName === 'TEXTAREA' ||
      t.isContentEditable) return;
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === ' ' && t === keyFocus && t.closest && t.closest(SPACE_OWNERS)) return;
  if (e.key === ' '){ e.preventDefault(); setPaused(!paused); }
  if (e.key === '/'){ e.preventDefault(); $('find').focus(); }
});

try{
  const t = localStorage.getItem('netscope-theme');
  if (t) document.documentElement.dataset.theme = t;
}catch(e){}

/* The options are every adapter the OS lists plus any a packet has come
   from (an imported file's, or one that has since gone away), so a filter
   that is on can always be seen and switched off. */
let ifaceList = [];
function renderIfaceOptions(){
  const sel = $('iface');
  // The outline follows the choice at once: after a pick the select still
  // has focus, and waiting for it to lose focus left a filter on unmarked.
  sel.classList.toggle('on', !!ifaceTab);
  if (document.activeElement === sel) return;      // don't shut it under the pointer
  const names = ifaceList.map(i => i.name);
  const extra = [...seenIfaces].filter(n => !names.includes(n));
  if (ifaceTab && !names.includes(ifaceTab) && !extra.includes(ifaceTab)) extra.push(ifaceTab);
  sel.innerHTML = '<option value="">All adapters</option>' +
    ifaceList.map(i => '<option value="'+esc(i.name)+'">'+esc((i.description||i.name).slice(0,44)) +
      (i.ip ? '  ('+esc(i.ip)+')' : '') + '</option>').join('') +
    extra.map(n => '<option value="'+esc(n)+'">'+esc(n.slice(0,44))+'</option>').join('');
  sel.value = ifaceTab;
}
function loadInterfaces(){
  return api('/api/interfaces').then(r=>r.json()).then(d => {
    ifaceList = d.interfaces || [];
    renderIfaceOptions();
  }).catch(()=>{});
}
function setIfaceFilter(name){
  ifaceTab = name || '';
  if (bufferMode) backToLive();
  renderIfaceOptions();
  refilter();
}
$('iface').addEventListener('change', e => setIfaceFilter(e.target.value));

/* Adapters attached to a running capture are worth saying out loud: the
   capture silently covering more than it did a minute ago is good news, but
   only if you know it happened. Each is announced once. */
const announcedIfaces = new Set();
function announceNewIfaces(st){
  for (const n of (st.new_ifaces || [])){
    if (announcedIfaces.has(n)) continue;
    announcedIfaces.add(n);
    flash('now also capturing ' + n);
    loadInterfaces();
  }
}

loadInterfaces();

/* Adapters come and go while the app is running — Wi-Fi associates after a
   reboot, a VPN connects, a phone tethers. The list used to be fetched once
   at page load, so any of those stayed missing from the dropdown until you
   reloaded the page. Re-fetched on a slow beat, and never while you have the
   control open, which would yank the menu shut under your cursor. */
setInterval(() => {
  if (document.activeElement !== $('iface')) loadInterfaces();
}, 15000);

try { setView(localStorage.getItem('netscope-view')); } catch (e){}
poll();
setInterval(poll, 700);
// History is the tab the page opens on, so fetch it now rather than waiting
// for a click that will never come.
refreshTab(activeTab());
// The Files and Streams lists are heavier, so refresh them on a slower beat.
setInterval(() => {
  const t = activeTab();
  // A new alert arriving pushes the cards down; if the pointer is on one, the
  // click meant for "Why did this fire?" lands on whatever slid under it
  // (Mute). So the automatic redraw waits while the pointer is anywhere over
  // the pane, not just on a card, since the shift happens as you aim.
  if (t === 'alerts' && $('p-alerts').matches(':hover')) return;
  if (t === 'files' || t === 'streams' || t === 'alerts' || t === 'conns')
    refreshTab(t);
}, 2500);
setInterval(() => { if (activeTab() === 'history') loadHistory(true); }, HISTORY_REFRESH_MS);

/* ---------------- pcap save / open ---------------- */

/* Saving anything used to be silent, and silence reads as failure: click Save,
   nothing happens, click again, get two identical files a second apart. Both
   halves are fixed here — say what was saved, and refuse an immediate repeat
   of the *same* save while still allowing two different files in quick
   succession. */
let _flashTimer = null;
function flash(msg){
  const f = $('flash');
  f.textContent = msg;
  f.classList.add('on');
  clearTimeout(_flashTimer);
  _flashTimer = setTimeout(() => f.classList.remove('on'), 3400);
}

const SAVE_GUARD_MS = 1800;
const _lastSave = {};                 // key -> {t, name}
function saveOnce(key, name, href){
  const prev = _lastSave[key];
  if (prev && Date.now() - prev.t < SAVE_GUARD_MS){
    flash('already saved ' + prev.name + ' — check your Downloads folder');
    return;
  }
  _lastSave[key] = {t: Date.now(), name};
  const a = document.createElement('a');
  a.href = href;
  // Naming the file here rather than leaving it to Content-Disposition means
  // the message below can state the real filename instead of guessing at one.
  a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  flash('saved ' + name + ' to your Downloads folder');
}

function pcapStamp(){
  const d = new Date(), p = n => String(n).padStart(2, '0');
  return '' + d.getFullYear() + p(d.getMonth()+1) + p(d.getDate()) + '-' +
         p(d.getHours()) + p(d.getMinutes()) + p(d.getSeconds());
}

$('savePcap').onclick = () => {
  saveOnce('pcap', 'netscope-' + pcapStamp() + '.pcap',
           '/api/export.pcap?t=' + encodeURIComponent(TOKEN));
};
/* Text export. Packets are built here, because the display filter runs in
   the page: the file holds what the filter shows, across the whole buffer
   (the same set "Search buffer" searches), not just the rows on screen. The
   rest come from the server. CSV cells that a spreadsheet would run as a
   formula get a leading apostrophe, as on the server (csv_cell): host names
   and Info come off the network. */
const PKT_COLUMNS = ['seq', 'time', 'ts', 'iface', 'dir', 'src', 'sport', 'dst', 'dport',
                     'proto', 'length', 'process', 'pid', 'rhost', 'info'];
function csvCell(v){
  if (v == null) return '';
  if (typeof v === 'number') return String(v);
  let s = typeof v === 'object' ? JSON.stringify(v) : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  if (/[",\r\n]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
  return s;
}
function toCSV(columns, rows){
  return [columns.join(',')].concat(rows.map(r => columns.map(c => csvCell(r[c])).join(',')))
    .join('\r\n') + '\r\n';
}
let _exportUrl = null;
async function exportPackets(fmt){
  const d = await (await api('/api/buffer')).json();
  const rows = (d.packets || []).filter(rowVisible).map(r => {
    const o = {}; PKT_COLUMNS.forEach(c => o[c] = r[c]); return o; });
  const body = fmt === 'json' ? JSON.stringify(rows, null, 1)
                              : '﻿' + toCSV(PKT_COLUMNS, rows);
  if (_exportUrl) URL.revokeObjectURL(_exportUrl);
  _exportUrl = URL.createObjectURL(new Blob([body],
    {type: fmt === 'json' ? 'application/json' : 'text/csv;charset=utf-8'}));
  saveOnce('packets-' + fmt, 'netscope-packets-' + pcapStamp() + '.' + fmt, _exportUrl);
}
function exportServer(what, fmt){
  saveOnce(what + '-' + fmt, 'netscope-' + what + '-' + pcapStamp() + '.' + fmt,
           '/api/export?what=' + what + '&fmt=' + fmt + '&t=' + encodeURIComponent(TOKEN));
}
$('exportTxt').onclick = e => {
  e.stopPropagation();
  const shown = [...records.values()].filter(rowVisible).length;
  const f = $('find').value.trim();
  const both = (label, fn) => [[label + ' — CSV', () => fn('csv')],
                               [label + ' — JSON', () => fn('json')]];
  const items = [].concat(
    both(f ? 'Packets the filter shows' : 'All buffered packets', exportPackets), [null],
    both('Connections', fmt => exportServer('connections', fmt)), [null],
    both('History totals per program and host', fmt => exportServer('history', fmt)), [null],
    both(lastStatus && lastStatus.history === false ? "This session's alerts" : 'Alert log',
         fmt => exportServer('alerts', fmt)));
  const r = $('exportTxt').getBoundingClientRect();
  showRowMenu(items, f ? 'Packets: what "' + f + '" shows, across the whole buffer ' +
                         '(' + shown + ' on screen now).'
                       : 'Packets: everything in the buffer. Type a filter first to narrow it.',
              Math.min(r.left, innerWidth - 320), r.bottom + 2);
};
$('openPcap').onclick = () => $('pcapFile').click();
$('pcapFile').onchange = async () => {
  const f = $('pcapFile').files[0];
  if (!f) return;
  $('statusText').textContent = 'loading ' + f.name + '…';
  try {
    const r = await api('/api/import?name=' + encodeURIComponent(f.name),
                        {method:'POST', body: f});
    const d = await r.json();
    if (d.error){ $('errBox').style.display = ''; $('errBox').textContent = d.error; return; }
    $('rows').innerHTML = ''; records.clear(); lastSeq = 0; prevTotals = null;
    $('p-detail').innerHTML = '<div class="empty">Click a packet to inspect it.</div>';
    $('nPkt').textContent = ''; $('nPkt').classList.add('zero');
    poll();
  } catch (e){
    $('errBox').style.display = ''; $('errBox').textContent = 'Import failed: ' + e;
  } finally {
    $('pcapFile').value = '';
  }
};

$('resetCols').onclick = () => {
  colW = COL_DEF.slice(); colCustom = false;
  applyCols(); saveCols();
};

loadCols();
loadColVis();
buildColMenu();
applyColVis();
$('colsBtn').onclick = e => {
  const m = $('colmenu'), b = e.currentTarget.getBoundingClientRect();
  buildColMenu();
  m.style.left = Math.max(8, b.right - 190) + 'px';
  m.style.top  = (b.bottom + 4) + 'px';
  m.classList.toggle('on');
  e.stopPropagation();
};
document.addEventListener('click', e => {
  if (!e.target.closest || !e.target.closest('.colmenu')) $('colmenu').classList.remove('on');
});
loadPresets();
applyFind();
</script>
</body>
</html>
"""
