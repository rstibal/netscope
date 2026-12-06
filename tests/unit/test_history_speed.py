"""
1.54.1: the History tab's per-host queries read a covering index instead of
fetching every row of usage_pairs. With an index on host alone, SQLite
walked it and looked up each row in the table, the whole history even for
7 days: switching 7d/30d/90d took 10-15 s on a month of a real machine's
rows. These check the plans, which don't depend on the machine's speed, and
that a database with the old index is upgraded on open.
"""
import os, sqlite3, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", ".."))
import netscope_history as H

fails = []
def check(n, c, extra=""):
    print(("PASS  " if c else "FAIL  ") + n + (("  -- " + str(extra)) if extra and not c else ""))
    if not c: fails.append(n)

def plan(h, sql, args=()):
    with h._db_lock:
        return " | ".join(r[3] for r in h._db.execute("EXPLAIN QUERY PLAN " + sql, args))

def indexes(h):
    with h._db_lock:
        return {r[0] for r in h._db.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='usage_pairs'")}

# A database as 1.32-1.54.0 left it: usage_pairs indexed on host alone.
path = os.path.join(tempfile.mkdtemp(prefix="ns-speed-"), "history.db")
old = sqlite3.connect(path)
old.executescript(H.SCHEMA)
old.execute("CREATE INDEX usage_pairs_host ON usage_pairs(host)")
old.execute(f"PRAGMA user_version={H.SCHEMA_VERSION}")
old.commit()
check("the old database has the host-only index",
      "usage_pairs_host" in {r[0] for r in old.execute("SELECT name FROM sqlite_master")})
old.close()

h = H.HistoryStore(path)
ix = indexes(h)
check("opening replaces the host-only index", "usage_pairs_host" not in ix, ix)
check("...with the covering one", "usage_pairs_host_day" in ix, ix)

# The three queries that took the time, as the History tab runs them, for
# all adapters and for one. None may read rows from the table itself.
for iface in ("", "Wi-Fi"):
    w = " AND p.iface = ?" if iface else ""
    a = [iface] if iface else []
    p = plan(h, "SELECT p.host, SUM(p.bytes_in), SUM(p.bytes_out), SUM(p.packets), "
                "h.first_seen FROM usage_pairs p LEFT JOIN hosts h ON h.host = p.host "
                "WHERE p.day >= ?" + w + " GROUP BY p.host", ["2026-01-01"] + a)
    check(f"By host reads only the index (iface={iface!r})",
          "COVERING INDEX usage_pairs_host_day" in p, p)
    p = plan(h, "SELECT COUNT(DISTINCT host) FROM usage_pairs WHERE day >= ? AND host <> ?"
                + w.replace("p.", ""), ["2026-01-01", "x"] + a)
    check(f"the range's host count reads only the index (iface={iface!r})",
          "COVERING INDEX usage_pairs_host_day" in p, p)
    p = plan(h, "SELECT h.host, COALESCE(SUM(p.bytes_in), 0) FROM hosts h "
                "LEFT JOIN usage_pairs p ON p.host = h.host AND p.day >= ?" + w +
                " WHERE h.first_seen >= ? GROUP BY h.host", ["2026-01-01"] + a + [0])
    check(f"New hosts finds a host's days in the index (iface={iface!r})",
          "COVERING INDEX usage_pairs_host_day (host=? AND day>?)" in p, p)

# Opening again changes nothing.
h2 = H.HistoryStore(path)
check("a second open keeps the same indexes", indexes(h2) == ix, indexes(h2))

print()
print(f"{'FAILED' if fails else 'ALL PASSED'}: {len(fails)} failure(s)")
sys.exit(1 if fails else 0)
