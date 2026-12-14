#!/usr/bin/env bash
set -euo pipefail

# This test verifies that `rano diff` compares stored observations with quality evidence.
# It seeds a temporary SQLite database with deterministic old/new run_ids and validates:
# 1. Pretty output sections for provider/domain/process changes
# 2. JSON output fields and changed entities
# 3. Threshold filtering behavior
# 4. Error handling for unknown session ids
# 5. Strict mode, legacy/unfinished/corrupt accounting, and a real all-event-loss run
# 6. DNS-free peer changes, including a swap with identical endpoint and provider totals
# 7. Independent recorded process-tree and observation selections on each side
# 8. Exact process generations, repeated identity pairs, and intersecting selections

TMP_DIR=$(mktemp -d)
cleanup() {
  e2e_info "Retained diff fixtures: ${TMP_DIR}"
}
trap cleanup EXIT

RANO_BIN="${RANO_BIN:-${E2E_RANO_RELEASE}}"
if [ ! -x "${RANO_BIN}" ]; then
  e2e_fail "Compiled rano binary not found: ${RANO_BIN}"
fi

SQLITE_PATH="${TMP_DIR}/test-diff.sqlite"

export E2E_FIXTURES="Seeded SQLite at ${SQLITE_PATH}"

e2e_section "Compare independently selected recorded process trees"
e2e_run "focused diff selections and full-session quality" \
  python3 - "${RANO_BIN}" "${TMP_DIR}" "${RANO_DIFF_SELECTION_BASELINE:-}" <<'PY'
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

binary = str(Path(sys.argv[1]).resolve())
directory = Path(sys.argv[2]) / "selection"
directory.mkdir()
baseline = str(Path(sys.argv[3]).resolve()) if sys.argv[3] else None
database = directory / "trees.sqlite"
sequence = 0

with sqlite3.connect(database) as conn:
    conn.executescript("""
        CREATE TABLE events (
            id INTEGER PRIMARY KEY, ts TEXT, run_id TEXT, observation_id TEXT,
            event TEXT, provider TEXT, pid INTEGER, comm TEXT, proto TEXT,
            local_ip TEXT, local_port INTEGER, remote_ip TEXT, remote_port INTEGER,
            domain TEXT, ownership_json TEXT);
        CREATE TABLE sessions (
            run_id TEXT PRIMARY KEY, session_name TEXT, start_ts TEXT, end_ts TEXT,
            connects INTEGER, closes INTEGER);
        CREATE TABLE session_sqlite_outcomes (
            run_id TEXT PRIMARY KEY, observed INTEGER, persisted INTEGER,
            queue_lost INTEGER, write_lost INTEGER, metadata_lost INTEGER, failed INTEGER);
        CREATE TABLE session_observation_outcomes (
            run_id TEXT PRIMARY KEY, polls INTEGER, incomplete_polls INTEGER,
            observation_errors INTEGER, failed INTEGER, pcap_json TEXT, ptr_json TEXT);
    """)

    def episode(run, episode_id, pid, root, comm, provider, peer, domain, closed=False):
        proto, address, port = peer
        owner = json.dumps({
            "observation_id": episode_id, "pid": pid, "start_time": str(pid * 10),
            "inode": str(pid * 100), "root_pid": root, "root_start_time": str(root),
            "socket_kind": "endpoint", "remote_present": True,
            "provider_origin": {"pid": root, "start_time": str(root), "kind": "ancestor"},
        })
        for event in (["connect", "close"] if closed else ["connect"]):
            conn.execute("""INSERT INTO events
                (ts,run_id,observation_id,event,provider,pid,comm,proto,local_ip,
                 local_port,remote_ip,remote_port,domain,ownership_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
                "2026-01-01T00:00:01Z" if event == "connect" else "2026-01-01T00:00:02Z",
                run, episode_id, event, provider, pid, comm, proto, "127.0.0.1",
                pid + 10000, address, port, domain, owner,
            ))

    shared = ("tcp", "192.0.2.10", 443)
    old_peer = ("tcp", "192.0.2.20", 8443)
    new_peer = ("udp", "192.0.2.30", 5353)
    episode("old", "Shared-ID", 4101, 4100, "worker", "anthropic", shared,
            "shared.example.test", closed=True)
    episode("old", "old episode 'one'", 4102, 4100, "helper", "openai", old_peer,
            "old.example.test")
    episode("new", "Shared-ID", 5201, 5200, "worker", "anthropic", shared,
            "shared.example.test")
    episode("new", "new episode 'two'", 5202, 5200, "next-helper", "google", new_peer,
            "new.example.test")
    # The unrelated tree has the same worker label and exchanges the opposite
    # peers. Whole-session endpoint totals therefore hide the selected change.
    episode("old", "noise-old", 9001, 9000, "worker", "anthropic", new_peer,
            "new.example.test")
    episode("new", "noise-new", 9001, 9000, "worker", "anthropic", old_peer,
            "old.example.test")
    for run in ("old", "new", "empty"):
        count, connects, closes = conn.execute(
            "SELECT COUNT(*),COALESCE(SUM(event='connect'),0),COALESCE(SUM(event='close'),0) "
            "FROM events WHERE run_id=?", (run,)
        ).fetchone()
        conn.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)", (
            run, run + " tree", "2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z",
            connects, closes,
        ))
        conn.execute("INSERT INTO session_sqlite_outcomes VALUES (?,?,?,0,0,0,0)",
                     (run, count, count))
        conn.execute("INSERT INTO session_observation_outcomes VALUES (?,4,0,0,0,NULL,NULL)",
                     (run,))


def invoke(*flags, db=database, old="old tree", new="new tree", pretty=False, executable=binary):
    global sequence
    sequence += 1
    args = [executable, "diff", "--sqlite", str(db), "--old", old, "--new", new,
            "--threshold", "0", *flags]
    args += ["--color", "never"] if pretty else ["--json"]
    result = subprocess.run(args, capture_output=True, text=True, timeout=20)
    stem = directory / f"{sequence:03d}"
    stem.with_suffix(".command.json").write_text(json.dumps(args))
    stem.with_suffix(".stdout").write_text(result.stdout)
    stem.with_suffix(".stderr").write_text(result.stderr)
    return result


def decoded(*flags, **options):
    result = invoke(*flags, **options)
    assert result.returncode == 0 and not result.stderr, (result.returncode, result.stderr)
    value = json.loads(result.stdout)
    assert value["basis"] == "stored_observations", value
    return value


def rejected(*flags, contains, **options):
    result = invoke(*flags, **options)
    assert result.returncode != 0 and not result.stdout, (result.returncode, result.stdout)
    assert contains in result.stderr, result.stderr
    return result


metrics = ("new_domains", "removed_domains", "changed_domains", "new_processes",
           "removed_processes", "provider_changes", "remote_endpoints",
           "endpoint_attribution_changes")
root_flags = ["--old-root-pid", "4100", "--new-root-pid", "5200"]
whole = decoded("--strict")
assert not whole["remote_endpoints"]["changes"], whole
assert not whole["new_domains"] and not whole["removed_domains"], whole
for key in ("event_filters", "metric_scope", "selected_event_counts"):
    assert key not in whole, (key, whole)
focused = decoded(*root_flags, "--strict")
assert focused["metric_scope"] == "selected_events", focused
assert focused["event_filters"] == {
    "old": {"pids": [], "root_pids": [4100], "observation_ids": []},
    "new": {"pids": [], "root_pids": [5200], "observation_ids": []},
}, focused
assert focused["selected_event_counts"] == {"old": 3, "new": 2}, focused
assert focused["new_domains"] == ["new.example.test"], focused
assert focused["removed_domains"] == ["old.example.test"], focused
assert focused["changed_domains"] == [
    {"domain": "shared.example.test", "old_count": 2, "new_count": 1}
], focused
assert focused["new_processes"] == ["next-helper"], focused
assert focused["removed_processes"] == ["helper"], focused
assert focused["provider_changes"] == {
    "anthropic": {"old_count": 2, "new_count": 1},
    "google": {"old_count": 0, "new_count": 1},
    "openai": {"old_count": 1, "new_count": 0},
}, focused
expected_peers = [
    {"proto": "tcp", "remote_ip": "192.0.2.20", "remote_port": 8443, "old_count": 1, "new_count": 0},
    {"proto": "udp", "remote_ip": "192.0.2.30", "remote_port": 5353, "old_count": 0, "new_count": 1},
]
assert focused["remote_endpoints"] == {
    "basis": "connect", "old_unclassified": 0, "new_unclassified": 0, "changes": expected_peers,
}, focused
assert focused["endpoint_attribution_changes"] == [
    dict(expected_peers[0], provider="openai", comm="helper"),
    dict(expected_peers[1], provider="google", comm="next-helper"),
], focused
assert focused["quality"] == whole["quality"], (focused, whole)
assert focused["quality"]["old"]["sqlite"]["persisted"] == 4, focused
assert focused["quality"]["new"]["sqlite"]["persisted"] == 3, focused
pretty = invoke(*root_flags, "--strict", pretty=True)
assert pretty.returncode == 0 and not pretty.stderr, pretty
for expected in ("4100", "5200", "old.example.test", "new.example.test"):
    assert expected in pretty.stdout, pretty.stdout

if baseline:
    original = decoded(executable=baseline)
    assert all(original[key] == whole[key] for key in metrics), original
    rejected(*root_flags, contains="Unknown diff flag", executable=baseline)

owners = decoded("--old-pid", "4101", "--old-pid", "4102", "--old-pid", "4101",
                 "--new-pid", "5201", "--new-pid", "5202", "--strict")
episodes = decoded("--old-observation-id", "Shared-ID", "--old-observation-id", "old episode 'one'",
                   "--new-observation-id", "Shared-ID", "--new-observation-id", "new episode 'two'")
for value in (owners, episodes):
    assert all(value[key] == focused[key] for key in metrics), value
    assert value["selected_event_counts"] == focused["selected_event_counts"], value
assert owners["event_filters"]["old"]["pids"] == [4101, 4102], owners

# Process generations are complete pairs. Repeating a pair must neither count
# its events twice nor duplicate it in the reported selection.
generation_owners = decoded(
    "--old-process", "4101:41010", "--old-process", "4102:41020",
    "--old-process", "4101:41010", "--new-process", "5201:52010",
    "--new-process", "5202:52020", "--new-process", "5201:52010", "--strict",
)
generation_root_flags = ["--old-root-process", "4100:4100", "--new-root-process", "5200:5200"]
generation_roots = decoded(*generation_root_flags, "--strict")
for value in (generation_owners, generation_roots):
    assert all(value[key] == focused[key] for key in metrics), value
    assert value["selected_event_counts"] == focused["selected_event_counts"], value
    assert value["quality"] == whole["quality"], value
assert generation_owners["event_filters"] == {
    "old": {"pids": [], "root_pids": [], "observation_ids": [], "processes": [
        {"pid": 4101, "start_time": "41010"}, {"pid": 4102, "start_time": "41020"},
    ]},
    "new": {"pids": [], "root_pids": [], "observation_ids": [], "processes": [
        {"pid": 5201, "start_time": "52010"}, {"pid": 5202, "start_time": "52020"},
    ]},
}, generation_owners
assert generation_roots["event_filters"] == {
    "old": {"pids": [], "root_pids": [], "observation_ids": [], "root_processes": [
        {"pid": 4100, "start_time": "4100"},
    ]},
    "new": {"pids": [], "root_pids": [], "observation_ids": [], "root_processes": [
        {"pid": 5200, "start_time": "5200"},
    ]},
}, generation_roots
repeated_generations = decoded(
    *generation_root_flags, "--old-root-process", "9000:9000",
    "--old-root-process", "4100:4100", "--new-root-process", "9000:9000",
    "--new-root-process", "5200:5200", "--strict",
)
assert all(repeated_generations[key] == whole[key] for key in metrics), repeated_generations
assert repeated_generations["selected_event_counts"] == {"old": 4, "new": 3}, repeated_generations
assert repeated_generations["quality"] == whole["quality"], repeated_generations
for side, pid in (("old", 4100), ("new", 5200)):
    assert repeated_generations["event_filters"][side] == {
        "pids": [], "root_pids": [], "observation_ids": [], "root_processes": [
            {"pid": pid, "start_time": str(pid)}, {"pid": 9000, "start_time": "9000"},
        ],
    }, repeated_generations

repeated = decoded(*root_flags, "--old-root-pid", "9000", "--new-root-pid", "9000")
assert all(repeated[key] == whole[key] for key in metrics), repeated
assert repeated["selected_event_counts"] == {"old": 4, "new": 3}, repeated

shared = decoded(*root_flags, "--old-pid", "4101", "--new-pid", "5201",
                 "--old-observation-id", "Shared-ID", "--new-observation-id", "Shared-ID")
assert shared["selected_event_counts"] == {"old": 2, "new": 1}, shared
assert shared["changed_domains"] == focused["changed_domains"], shared
assert shared["provider_changes"] == {"anthropic": {"old_count": 2, "new_count": 1}}, shared
assert not shared["remote_endpoints"]["changes"] and not shared["endpoint_attribution_changes"], shared
assert all(not shared[key] for key in ("new_domains", "removed_domains", "new_processes", "removed_processes")), shared
generation_shared = decoded(
    *generation_root_flags, *root_flags, "--old-process", "4101:41010",
    "--new-process", "5201:52010", "--old-pid", "4101", "--new-pid", "5201",
    "--old-observation-id", "Shared-ID", "--new-observation-id", "Shared-ID", "--strict",
)
assert all(generation_shared[key] == shared[key] for key in metrics), generation_shared
assert generation_shared["selected_event_counts"] == shared["selected_event_counts"], generation_shared
assert generation_shared["quality"] == whole["quality"], generation_shared
for side, pid, root in (("old", 4101, 4100), ("new", 5201, 5200)):
    assert generation_shared["event_filters"][side] == {
        "pids": [pid], "root_pids": [root], "observation_ids": ["Shared-ID"],
        "processes": [{"pid": pid, "start_time": str(pid * 10)}],
        "root_processes": [{"pid": root, "start_time": str(root)}],
    }, generation_shared
one_side = decoded("--old-root-pid", "4100")
assert one_side["selected_event_counts"] == {"old": 3, "new": 3}, one_side
assert not one_side["removed_domains"] and one_side["new_domains"] == ["new.example.test"], one_side
intersection = decoded(*root_flags, "--old-pid", "9001", "--new-pid", "9001", "--strict")
assert intersection["selected_event_counts"] == {"old": 0, "new": 0}, intersection
assert all(not intersection[key] for key in metrics if key != "remote_endpoints"), intersection
assert not intersection["remote_endpoints"]["changes"], intersection
assert intersection["quality"] == whole["quality"], intersection
# Swapped start ticks must not form a cross-product with the requested PIDs.
# Valid owner and root pairs from different trees must still intersect to empty.
wrong_owner_generations = decoded(
    "--old-process", "4101:41020", "--old-process", "4102:41010",
    "--new-process", "5201:52020", "--new-process", "5202:52010", "--strict",
)
wrong_root_generations = decoded(
    "--old-root-process", "4100:9000", "--old-root-process", "9000:4100",
    "--new-root-process", "5200:9000", "--new-root-process", "9000:5200", "--strict",
)
generation_intersection = decoded(
    *generation_root_flags, "--old-process", "9001:90010",
    "--new-process", "9001:90010", "--strict",
)
for value in (wrong_owner_generations, wrong_root_generations, generation_intersection):
    assert value["selected_event_counts"] == {"old": 0, "new": 0}, value
    assert all(value[key] == intersection[key] for key in metrics), value
    assert value["quality"] == whole["quality"], value
case_sensitive = decoded("--old-observation-id", "shared-id", "--new-observation-id", "shared-id")
assert case_sensitive["selected_event_counts"] == {"old": 0, "new": 0}, case_sensitive
literal_flags = decoded("--old-observation-id", "--help", "--new-observation-id", "--version")
assert literal_flags["selected_event_counts"] == {"old": 0, "new": 0}, literal_flags
assert literal_flags["event_filters"]["old"]["observation_ids"] == ["--help"], literal_flags
assert literal_flags["event_filters"]["new"]["observation_ids"] == ["--version"], literal_flags
empty = decoded("--old-root-pid", "4100", "--strict", new="empty tree")
assert empty["selected_event_counts"] == {"old": 3, "new": 0}, empty
assert empty["removed_domains"] == ["old.example.test", "shared.example.test"], empty

high_threshold = decoded(*root_flags, "--threshold", "100")
assert not high_threshold["changed_domains"], high_threshold
assert high_threshold["remote_endpoints"]["changes"] == expected_peers, high_threshold

# Receipts always cover the entire run, including an unrelated recorded tree.
for damaged_run, side in (("old", "old"), ("new", "new")):
    damaged = directory / f"lost-{side}.sqlite"
    with sqlite3.connect(database) as source, sqlite3.connect(damaged) as conn:
        source.backup(conn)
        conn.execute("DELETE FROM events WHERE run_id=? AND pid=9001", (damaged_run,))
    for pretty_output in (False, True):
        rejected(*root_flags, "--strict", db=damaged, pretty=pretty_output,
                 contains=f"{side} session '{damaged_run}'")
    inspected = decoded(*root_flags, db=damaged)
    assert all(inspected[key] == focused[key] for key in metrics), inspected

degraded = directory / "degraded.sqlite"
with sqlite3.connect(database) as source, sqlite3.connect(degraded) as conn:
    source.backup(conn)
    conn.execute("UPDATE session_observation_outcomes SET incomplete_polls=1,observation_errors=1,failed=1 WHERE run_id='old'")
assert decoded(*root_flags, db=degraded)["quality"]["old"]["state"] == "degraded"
rejected(*root_flags, "--strict", db=degraded, contains="quality=degraded")
rejected("--old-root-pid", "4294967295", "--new-root-pid", "4294967295", "--strict",
         db=degraded, contains="quality=degraded")

for column, selector, value in (("pid", "pid", "4101"),
                                 ("ownership_json", "root-pid", "4100"),
                                 ("observation_id", "observation-id", "Shared-ID")):
    legacy = directory / f"without-{column}.sqlite"
    with sqlite3.connect(database) as source, sqlite3.connect(legacy) as conn:
        source.backup(conn)
        conn.execute(f"ALTER TABLE events DROP COLUMN {column}")
    decoded(db=legacy)
    for side in ("old", "new"):
        rejected(f"--{side}-{selector}", value, db=legacy, contains=f"events.{column}")

typed = directory / "typed-roots.sqlite"
with sqlite3.connect(database) as source, sqlite3.connect(typed) as conn:
    source.backup(conn)
    for malformed in (json.dumps({"root_pid": "4100"}), json.dumps({"root_pid": 4100.0}),
                      json.dumps({"root_pid": True}), "{", "{}", None):
        conn.execute("""INSERT INTO events
            (ts,run_id,event,provider,pid,comm,proto,remote_ip,remote_port,domain,ownership_json)
            VALUES ('2026-01-01','old','connect','google',4103,'unrelated','tcp','192.0.2.99',443,
                    'unrelated.example.test',?)""", (malformed,))
typed_result = decoded(*root_flags, db=typed)
assert typed_result["selected_event_counts"] == {"old": 3, "new": 2}, typed_result
assert all(typed_result[key] == focused[key] for key in metrics), typed_result

for side in ("old", "new"):
    for selector in ("pid", "root-pid"):
        for value in ("0", "-1", "4294967296", "1.5"):
            rejected(f"--{side}-{selector}", value, contains="1..=4294967295")
    rejected(f"--{side}-observation-id", "  ", contains="must not be empty")

print(f"PASS {sequence} diff invocations cover independent selection, exact metrics, and full-session quality")
print(f"Retained focused diff fixtures at {directory}")
PY
e2e_assert_last_status 0
if [[ "${RANO_DIFF_SELECTION_ONLY:-0}" == "1" ]]; then
  exit 0
fi

e2e_section "Seed fixture database"
e2e_info "path=${SQLITE_PATH}"

sqlite3 "${SQLITE_PATH}" <<'SQL'
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    run_id TEXT,
    event TEXT NOT NULL,
    provider TEXT NOT NULL,
    pid INTEGER,
    comm TEXT,
    cmdline TEXT,
    proto TEXT,
    local_ip TEXT,
    local_port INTEGER,
    remote_ip TEXT,
    remote_port INTEGER,
    domain TEXT,
    remote_is_private INTEGER,
    ip_version INTEGER,
    duration_ms INTEGER
);

CREATE TABLE IF NOT EXISTS sessions (
    run_id TEXT PRIMARY KEY,
    start_ts TEXT NOT NULL,
    end_ts TEXT,
    host TEXT,
    user TEXT,
    patterns TEXT,
    domain_mode TEXT,
    args TEXT,
    interval_ms INTEGER,
    stats_interval_ms INTEGER,
    connects INTEGER,
    closes INTEGER
);

INSERT INTO sessions (run_id, start_ts, end_ts, host, user, patterns, domain_mode, interval_ms, stats_interval_ms, connects, closes)
VALUES
  ('diff-old-001', '2026-01-20T10:00:00Z', '2026-01-20T10:10:00Z', 'testhost', 'testuser', 'claude,codex', 'ptr', 1000, 2000, 5, 0),
  ('diff-new-001', '2026-01-20T11:00:00Z', '2026-01-20T11:10:00Z', 'testhost', 'testuser', 'claude,gemini', 'ptr', 1000, 2000, 6, 0);

-- old session: 2x shared, 1x old-only, providers anthropic/openai, process claude
INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version)
VALUES
  ('2026-01-20T10:01:00Z', 'diff-old-001', 'connect', 'anthropic', 1111, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54001, '104.18.12.34', 443, 'shared.example.com', 0, 4),
  ('2026-01-20T10:02:00Z', 'diff-old-001', 'connect', 'anthropic', 1111, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54002, '104.18.12.35', 443, 'shared.example.com', 0, 4),
  ('2026-01-20T10:03:00Z', 'diff-old-001', 'connect', 'openai', 1111, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54003, '13.107.42.14', 443, 'legacy.example.com', 0, 4);

-- new session: 3x shared, 2x new-only, providers anthropic/google, process gemini
INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version)
VALUES
  ('2026-01-20T11:01:00Z', 'diff-new-001', 'connect', 'anthropic', 2222, 'gemini', '/usr/bin/gemini', 'tcp', '127.0.0.1', 55001, '104.18.12.34', 443, 'shared.example.com', 0, 4),
  ('2026-01-20T11:02:00Z', 'diff-new-001', 'connect', 'google', 2222, 'gemini', '/usr/bin/gemini', 'tcp', '127.0.0.1', 55002, '142.250.80.46', 443, 'shared.example.com', 0, 4),
  ('2026-01-20T11:03:00Z', 'diff-new-001', 'connect', 'google', 2222, 'gemini', '/usr/bin/gemini', 'tcp', '127.0.0.1', 55003, '142.250.80.47', 443, 'shared.example.com', 0, 4),
  ('2026-01-20T11:04:00Z', 'diff-new-001', 'connect', 'google', 2222, 'gemini', '/usr/bin/gemini', 'tcp', '127.0.0.1', 55004, '142.250.80.48', 443, 'new.example.com', 0, 4),
  ('2026-01-20T11:05:00Z', 'diff-new-001', 'connect', 'google', 2222, 'gemini', '/usr/bin/gemini', 'tcp', '127.0.0.1', 55005, '142.250.80.49', 443, 'new.example.com', 0, 4);
SQL

event_count=$(sqlite3 "${SQLITE_PATH}" "SELECT COUNT(*) FROM events")
session_count=$(sqlite3 "${SQLITE_PATH}" "SELECT COUNT(*) FROM sessions")
e2e_info "Verified: ${event_count} events, ${session_count} sessions"

e2e_section "Test 1: Pretty output"
e2e_run "rano diff pretty" \
  "${RANO_BIN}" diff --sqlite "${SQLITE_PATH}" --old diff-old-001 --new diff-new-001 --threshold 20 --color never

e2e_assert_last_status 0
e2e_assert_last_contains "Session Diff"
e2e_assert_last_contains "old: diff-old-001"
e2e_assert_last_contains "new: diff-new-001"
e2e_assert_last_contains "Basis: stored_observations"
e2e_assert_last_contains "Old session quality:"
e2e_assert_last_contains "New session quality:"
e2e_assert_last_contains "State: unknown"
e2e_assert_last_contains "Stored provider event counts:"
e2e_assert_last_contains "Domains observed only in new history:"
e2e_assert_last_contains "new.example.com"
e2e_assert_last_contains "Domains observed only in old history:"
e2e_assert_last_contains "legacy.example.com"
e2e_assert_last_contains "Domain count changes in stored observations:"
e2e_assert_last_contains "shared.example.com"
e2e_assert_last_contains "Processes observed only in new history:"
e2e_assert_last_contains "gemini"
e2e_assert_last_contains "Processes observed only in old history:"
e2e_assert_last_contains "claude"

e2e_section "Test 2: JSON output"
e2e_run "rano diff json" \
  "${RANO_BIN}" diff --sqlite "${SQLITE_PATH}" --old diff-old-001 --new diff-new-001 --threshold 20 --json

e2e_assert_last_status 0
e2e_assert_last_contains '"old_run_id": "diff-old-001"'
e2e_assert_last_contains '"new_run_id": "diff-new-001"'
e2e_assert_last_contains '"basis": "stored_observations"'
e2e_assert_last_contains '"quality": {"old":'
e2e_assert_last_contains '"new_domains"'
e2e_assert_last_contains '"new.example.com"'
e2e_assert_last_contains '"removed_domains"'
e2e_assert_last_contains '"legacy.example.com"'
e2e_assert_last_contains '"changed_domains"'
e2e_assert_last_contains '"domain": "shared.example.com"'
e2e_assert_last_contains '"provider_changes"'
e2e_assert_last_contains '"openai": {"old_count": 1, "new_count": 0}'
e2e_assert_last_contains '"google": {"old_count": 0, "new_count": 4}'

e2e_section "Test 3: Threshold filtering"
e2e_run "rano diff json (high threshold)" \
  "${RANO_BIN}" diff --sqlite "${SQLITE_PATH}" --old diff-old-001 --new diff-new-001 --threshold 80 --json

e2e_assert_last_status 0
if grep -Fq '"domain": "shared.example.com"' "${E2E_LAST_OUTPUT_FILE}"; then
  e2e_fail "shared.example.com should not appear in changed_domains at threshold=80"
fi
e2e_info "Confirmed: changed_domains filtered by threshold"

e2e_section "Test 4: Unknown session error"
set +e
e2e_run "rano diff missing session" \
  "${RANO_BIN}" diff --sqlite "${SQLITE_PATH}" --old missing-session --new diff-new-001 --json
set -e

e2e_assert_last_status 1
e2e_assert_last_contains "Session 'missing-session' not found"
e2e_assert_last_contains "stored run ID or an unambiguous session name"

e2e_section "Test 5: Quality-aware history and strict-mode controls"
# Optional incumbent comparison runs against the exact same live-produced archive.
# A failure before quality assertions still preserves every command's stdout/stderr.
e2e_run "rano diff quality controls and held-socket persistence loss" \
  python3 - "${RANO_BIN}" "${TMP_DIR}" "${RANO_DIFF_QUALITY_BASELINE:-}" claude <<'PY'
from contextlib import ExitStack
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import subprocess
import sys
import time

binary, directory, baseline = sys.argv[1:4]
directory = Path(directory)
sequence = 0


def invoke(args, label, executable=binary):
    global sequence
    sequence += 1
    result = subprocess.run(
        [executable, *args], text=True, capture_output=True, timeout=30
    )
    stem = directory / f"quality-{sequence:03d}-{label}"
    stem.with_suffix(".stdout").write_text(result.stdout)
    stem.with_suffix(".stderr").write_text(result.stderr)
    return result


def compare(database, old, new, *, strict=False, pretty=False, executable=binary):
    args = ["diff", "--sqlite", str(database), "--old", old, "--new", new]
    args += ["--color", "never"] if pretty else ["--json"]
    if strict:
        args.append("--strict")
    return invoke(args, f"{old}-to-{new}-{'strict' if strict else 'inspect'}", executable)


def decoded(result):
    assert result.returncode == 0, (result.returncode, result.stderr, result.stdout)
    assert result.stderr == "", result.stderr
    value = json.loads(result.stdout)
    assert value["basis"] == "stored_observations", value
    assert set(value["quality"]) == {"old", "new"}, value
    return value


def reject(result, side, run_id, state=None):
    assert result.returncode == 1, (result.returncode, result.stderr, result.stdout)
    assert result.stdout == "", result.stdout
    assert f"{side} session '{run_id}'" in result.stderr, result.stderr
    if state:
        assert f"quality={state}" in result.stderr, result.stderr
        assert "omit --strict" in result.stderr, result.stderr


# Only the remote UDP port changes. The process, provider, address, event
# counts and absence of DNS evidence are identical in both real sessions.
peer_db = directory / "peer-ports.sqlite"
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, \
     socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as first, \
     socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as second:
    # Keep both listeners bound so the kernel cannot reuse the first port
    # and the same local-only observations appear in both sessions.
    first.bind(("127.0.0.1", 0))
    second.bind(("127.0.0.1", 0))
    ports = []
    for name, peer in [("peer-old", first), ("peer-new", second)]:
        ports.append(peer.getsockname()[1])
        client.connect(peer.getsockname())
        client.send(b"observed")
        peer.settimeout(2)
        assert peer.recv(32) == b"observed"
        result = invoke([
            "--no-config", "--pid", str(os.getpid()), "--no-descendants", "--once",
            "--no-dns", "--include-udp", "--no-banner", "--json", "--stats-interval-ms", "0",
            "--sqlite", str(peer_db), "--session-name", name,
        ], name)
        assert result.returncode == 0, (name, result.stderr)
    with sqlite3.connect(peer_db) as conn:
        openings = conn.execute(
            "SELECT s.session_name,e.proto,e.remote_ip,e.remote_port FROM events e "
            "JOIN sessions s USING(run_id) WHERE e.event='connect' ORDER BY s.session_name DESC"
        ).fetchall()
    assert openings == [("peer-old", "udp", "127.0.0.1", ports[0]),
                        ("peer-new", "udp", "127.0.0.1", ports[1])], openings
    value = decoded(compare(peer_db, "peer-old", "peer-new", strict=True))
    assert all(not value[k] for k in ("new_domains", "removed_domains", "changed_domains",
                                      "new_processes", "removed_processes", "provider_changes")), value
    assert value["remote_endpoints"] == {
        "basis": "connect", "old_unclassified": 0, "new_unclassified": 0,
        "changes": sorted([
            {"proto": "udp", "remote_ip": "127.0.0.1", "remote_port": port,
             "old_count": int(i == 0), "new_count": int(i == 1)}
            for i, port in enumerate(ports)
        ], key=lambda row: row["remote_port"]),
    }, value
    pretty = compare(peer_db, "peer-old", "peer-new", pretty=True)
    assert pretty.returncode == 0 and "No differences" not in pretty.stdout, pretty
    for port in ports:
        assert f"udp 127.0.0.1:{port}" in pretty.stdout, pretty.stdout
    incumbent = os.environ.get("RANO_DIFF_ENDPOINT_BASELINE")
    if incumbent:
        old = compare(peer_db, "peer-old", "peer-new", pretty=True, executable=incumbent)
        assert old.returncode == 0 and "No differences" in old.stdout, old
    print("PASS: DNS-free peer port change visible even with equal provider and process counts")


# Keep the same two clients and listeners alive across both monitors. Swap
# only the clients' destinations, leaving every individual total unchanged.
if sys.platform == "linux":
    swap_db = directory / "peer-swap.sqlite"
    actors = [("claude", "anthropic"), ("codex", "openai")]
    client_code = """
import socket, sys
with open('/proc/self/comm', 'w') as comm:
    comm.write(sys.argv[1])
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    for port in sys.stdin:
        client.connect(('127.0.0.1', int(port)))
        client.send(sys.argv[1].encode())
"""
    with ExitStack() as stack:
        peers, clients, pid_args = [], [], []
        for comm, _ in actors:
            peer = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            peer.bind(("127.0.0.1", 0))
            peer.settimeout(5)
            peers.append(peer)
            # A full interpreter path can itself contain a provider marker.
            child = stack.enter_context(subprocess.Popen(
                ["python3", "-c", client_code, comm], stdin=subprocess.PIPE, text=True
            ))
            clients.append(child)
            pid_args.extend(["--pid", str(child.pid)])
        ports = [peer.getsockname()[1] for peer in peers]
        for phase, name in enumerate(["swap-old", "swap-new"]):
            expected = []
            for i, (comm, provider) in enumerate(actors):
                dest = i ^ phase
                print(ports[dest], file=clients[i].stdin, flush=True)
                payload, (_, local_port) = peers[dest].recvfrom(32)
                assert payload == comm.encode(), payload
                expected.append((clients[i].pid, comm, provider, "connect", "udp", local_port,
                                 "127.0.0.1", ports[dest], "unknown"))
            result = invoke([
                "--no-config", *pid_args, "--no-descendants", "--once", "--no-dns",
                "--include-udp", "--no-banner", "--json", "--stats-interval-ms", "0",
                "--sqlite", str(swap_db), "--session-name", name,
            ], name)
            assert result.returncode == 0, (name, result.stderr)
            with sqlite3.connect(swap_db) as db:
                rows = db.execute(
                    "SELECT pid,comm,provider,event,proto,local_port,remote_ip,remote_port,domain "
                    "FROM events JOIN sessions USING(run_id) WHERE session_name=?", (name,)
                ).fetchall()
            assert sorted(rows) == sorted(expected), (name, rows, expected)

    swap = (swap_db, "swap-old", "swap-new")
    incumbent = os.environ.get("RANO_DIFF_ATTRIBUTION_BASELINE")
    if incumbent:
        original = decoded(compare(*swap, strict=True, executable=incumbent))
        assert original["remote_endpoints"]["changes"] == [], original
        assert "endpoint_attribution_changes" not in original, original
        old = compare(*swap, strict=True, pretty=True, executable=incumbent)
        assert old.returncode == 0 and "No differences" in old.stdout, old
    value = decoded(compare(*swap, strict=True))
    assert all(not value[k] for k in ("new_domains", "removed_domains", "changed_domains",
                                      "new_processes", "removed_processes", "provider_changes")), value
    assert value["remote_endpoints"] == {
        "basis": "connect", "old_unclassified": 0, "new_unclassified": 0, "changes": []
    }, value
    changes = [
        {"proto": "udp", "remote_ip": "127.0.0.1", "remote_port": port,
         "provider": provider, "comm": comm, "old_count": int(i == j), "new_count": int(i != j)}
        for i, port in enumerate(ports) for j, (comm, provider) in enumerate(actors)
    ]
    key = lambda row: (row["remote_port"], row["provider"])
    assert sorted(value["endpoint_attribution_changes"], key=key) == sorted(changes, key=key), value
    pretty = compare(*swap, strict=True, pretty=True)
    assert pretty.returncode == 0 and "No differences" not in pretty.stdout, pretty
    assert "Remote endpoint openings by provider and process:" in pretty.stdout, pretty.stdout
    for row in changes:
        line = ("udp 127.0.0.1:{remote_port}  provider={provider} comm={comm}: "
                "{old_count} → {new_count}").format(**row)
        assert line in pretty.stdout, pretty.stdout
    print("PASS: strict diff detects a DNS-free peer swap with unchanged totals")


control_path = directory / "quality-controls.sqlite"
with sqlite3.connect(control_path) as conn:
    conn.executescript("""
        CREATE TABLE events(
            ts TEXT,run_id TEXT,event TEXT,provider TEXT,comm TEXT,domain TEXT);
        CREATE TABLE sessions(run_id TEXT PRIMARY KEY,start_ts TEXT,end_ts TEXT);
        CREATE TABLE session_sqlite_outcomes(
            run_id TEXT PRIMARY KEY,observed INTEGER,persisted INTEGER,
            queue_lost INTEGER,write_lost INTEGER,metadata_lost INTEGER,failed INTEGER);
        CREATE TABLE session_observation_outcomes(
            run_id TEXT PRIMARY KEY,polls INTEGER,incomplete_polls INTEGER,
            observation_errors INTEGER,failed INTEGER,pcap_json TEXT,ptr_json TEXT);
        INSERT INTO sessions VALUES
            ('healthy','2026-01-01T00:00:00Z','2026-01-01T01:00:00Z'),
            ('empty','2026-01-01T00:00:00Z','2026-01-01T01:00:00Z'),
            ('legacy','2026-01-01T00:00:00Z','2026-01-01T01:00:00Z'),
            ('unfinished','2026-01-01T00:00:00Z',NULL),
            ('missing-sqlite','2026-01-01T00:00:00Z','2026-01-01T01:00:00Z'),
            ('missing-observation','2026-01-01T00:00:00Z','2026-01-01T01:00:00Z'),
            ('poll-failed','2026-01-01T00:00:00Z','2026-01-01T01:00:00Z'),
            ('corrupt-sqlite','2026-01-01T00:00:00Z','2026-01-01T01:00:00Z'),
            ('corrupt-observation','2026-01-01T00:00:00Z','2026-01-01T01:00:00Z'),
            ('corrupt-health','2026-01-01T00:00:00Z','2026-01-01T01:00:00Z');
        INSERT INTO session_sqlite_outcomes VALUES
            ('healthy',1,1,0,0,0,0), ('empty',0,0,0,0,0,0),
            ('unfinished',99,99,0,0,0,0), ('missing-observation',0,0,0,0,0,0),
            ('poll-failed',0,0,0,0,0,0), ('corrupt-sqlite',1,0,0,1,0,0),
            ('corrupt-observation',0,0,0,0,0,0), ('corrupt-health',0,0,0,0,0,0);
        INSERT INTO session_observation_outcomes VALUES
            ('healthy',2,0,0,0,NULL,NULL), ('empty',2,0,0,0,NULL,NULL),
            ('unfinished',99,0,0,0,NULL,NULL), ('missing-sqlite',2,0,0,0,NULL,NULL),
            ('poll-failed',2,1,1,1,NULL,NULL), ('corrupt-sqlite',2,0,0,0,NULL,NULL),
            ('corrupt-observation',2,1,0,0,NULL,NULL), ('corrupt-health',2,0,0,0,NULL,'{}');
        INSERT INTO events VALUES
            ('2026-01-01T00:01:00Z','healthy','connect','anthropic','claude','api.example.test'),
            ('2026-01-01T00:01:00Z','legacy','connect','anthropic','claude','api.example.test'),
            ('2026-01-01T00:01:00Z','events-only','connect','anthropic','claude','api.example.test');
    """)

for old, new in [("healthy", "empty"), ("empty", "healthy")]:
    value = decoded(compare(control_path, old, new, strict=True))
    for quality in value["quality"].values():
        assert quality["state"] == "no_recorded_failures", quality
        assert quality["sqlite"]["accounted_sessions"] == 1, quality
        assert quality["observation"]["accounted_sessions"] == 1, quality
        assert quality["unknown_sessions"] == 0, quality

for run_id, state in [
    ("legacy", "unknown"),
    ("events-only", "unknown"),
    ("unfinished", "unknown"),
    ("missing-sqlite", "unknown"),
    ("missing-observation", "unknown"),
    ("poll-failed", "degraded"),
]:
    for side in ["old", "new"]:
        old, new = (run_id, "healthy") if side == "old" else ("healthy", run_id)
        value = decoded(compare(control_path, old, new))
        quality = value["quality"][side]
        assert quality["state"] == state, quality
        assert quality["sessions"] == 1, quality
        if run_id == "unfinished":
            assert quality["unfinished_sessions"] == 1, quality
            assert quality["sqlite"]["observed"] == 0, quality
            assert quality["sqlite"]["accounted_sessions"] == 0, quality
            assert quality["observation"]["accounted_sessions"] == 0, quality
        elif run_id == "events-only":
            assert quality["legacy_sessions"] == 1, quality
        elif run_id == "poll-failed":
            assert quality["observation"]["incomplete_polls"] == 1, quality
            assert quality["observation"]["failed_sessions"] == 1, quality
        for pretty in [False, True]:
            reject(compare(control_path, old, new, strict=True, pretty=pretty), side, run_id, state)

for run_id in ["corrupt-sqlite", "corrupt-observation", "corrupt-health"]:
    for side in ["old", "new"]:
        old, new = (run_id, "healthy") if side == "old" else ("healthy", run_id)
        for strict in [False, True]:
            for pretty in [False, True]:
                result = compare(control_path, old, new, strict=strict, pretty=pretty)
                reject(result, side, run_id)
                assert "Failed to validate" in result.stderr, result.stderr

skeletal_path = directory / "quality-skeletal.sqlite"
with sqlite3.connect(skeletal_path) as conn:
    conn.executescript("""
        CREATE TABLE sessions(run_id TEXT PRIMARY KEY);
        INSERT INTO sessions VALUES('skeletal');
        CREATE TABLE events(run_id TEXT,event TEXT,domain TEXT,comm TEXT,provider TEXT);
        INSERT INTO events VALUES('skeletal','connect','api.example.test','claude','anthropic');
    """)
value = decoded(compare(skeletal_path, "skeletal", "skeletal"))
for quality in value["quality"].values():
    assert quality["state"] == "unknown", quality
    assert quality["unknown_sessions"] == 1, quality
    assert quality["unfinished_sessions"] == 0, quality
reject(compare(skeletal_path, "skeletal", "skeletal", strict=True), "old", "skeletal", "unknown")
print("PASS: healthy/empty strict controls; legacy, events-only, unfinished, missing receipts, poll failure, corrupt receipts, skeletal metadata")

# A partial archive can contain valid final receipts for rows it no longer
# holds. Check each selected run even if its discrepancy cancels another's.
archive = directory / "copied-archive.sqlite"
with sqlite3.connect(control_path) as source, sqlite3.connect(archive) as conn:
    source.backup(conn)
    conn.executescript("""
        DELETE FROM sessions WHERE run_id NOT IN ('healthy','empty');
        DELETE FROM events WHERE run_id <> 'healthy';
        ALTER TABLE events ADD COLUMN id INTEGER;
        UPDATE events SET id = rowid;
    """)

def export_archive(*flags):
    return invoke(["export", "--sqlite", str(archive), "--format", "csv",
                   "--fields", "run_id,event", *flags], "archived-rows")

window = ["--since", "2026-01-01T00:20:00Z", "--until", "2026-01-01T00:30:00Z"]
healthy_window = export_archive("--strict", *window)
assert healthy_window.returncode == 0 and healthy_window.stdout == "run_id,event\n"
with sqlite3.connect(archive) as conn:
    conn.execute("UPDATE events SET run_id='empty' WHERE run_id='healthy'")
for run_id, expected, retained in [("healthy", 1, 0), ("empty", 0, 1)]:
    result = export_archive("--strict", "--run-id", run_id, *window)
    assert result.returncode != 0 and not result.stdout
    assert run_id in result.stderr and f"{expected} persisted events" in result.stderr
    assert f"archive contains {retained}" in result.stderr
    result = compare(archive, run_id, run_id, strict=True)
    reject(result, "old", run_id)
    assert f"archive contains {retained}" in result.stderr
destination = directory / "previous-export.csv"
destination.write_bytes(b"previous archive\n")
rejected = export_archive("--strict", *window, "--provider", "google", "--output", str(destination))
assert rejected.returncode != 0 and not rejected.stdout and "archive contains" in rejected.stderr
assert destination.read_bytes() == b"previous archive\n"
assert export_archive().stdout == "run_id,event\nempty,connect\n"
decoded(compare(archive, "healthy", "empty"))
print("PASS: strict export and diff reject offsetting missing and extra event counts before output")

# The same connected endpoints stay open through both real monitor runs. The
# second run sees them but loses every event to an actual SQLite trigger failure.
live_path = directory / "quality-held-sockets.sqlite"
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(1)
client = socket.create_connection(listener.getsockname())
server, _ = listener.accept()
try:
    run_ids = {}
    for name, expected_status in [("retained", 0), ("lost", 1)]:
        if name == "lost":
            with sqlite3.connect(live_path) as conn:
                conn.executescript("""
                    CREATE TRIGGER discard_events BEFORE INSERT ON events
                    BEGIN SELECT RAISE(ABORT,'forced event persistence failure'); END;
                """)
        result = invoke([
            "--no-config", "--pid", str(os.getpid()), "--no-descendants", "--once",
            "--domain-mode", "ptr", "--no-banner", "--json", "--stats-interval-ms", "0",
            "--sqlite", str(live_path), "--session-name", name,
        ], f"monitor-{name}")
        assert result.returncode == expected_status, (name, result.returncode, result.stderr)
        summaries = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
        summaries = [row["summary"] for row in summaries if "summary" in row]
        assert len(summaries) == 1, (name, result.stdout)
        assert summaries[0]["connects"] == 2, (name, summaries[0])
        with sqlite3.connect(live_path) as conn:
            run_id, connects, end_ts = conn.execute(
                "SELECT run_id,connects,end_ts FROM sessions WHERE session_name=?", (name,)
            ).fetchone()
            run_ids[name] = run_id
            assert connects == 2 and end_ts is not None, (name, connects, end_ts)
            receipt = conn.execute(
                "SELECT observed,persisted,queue_lost,write_lost,failed "
                "FROM session_sqlite_outcomes WHERE run_id=?", (run_id,)
            ).fetchone()
            assert receipt == ((2, 2, 0, 0, 0) if name == "retained" else (2, 0, 0, 2, 1)), (name, receipt)
            poll_receipt = conn.execute(
                "SELECT failed FROM session_observation_outcomes WHERE run_id=?", (run_id,)
            ).fetchone()
            assert poll_receipt == (0,), (name, poll_receipt)
    # Prove that the underlying connection still works after the failed run.
    client.sendall(b"still-open")
    assert server.recv(32) == b"still-open"
    with sqlite3.connect(live_path) as conn:
        process_names = sorted(row[0] for row in conn.execute(
            "SELECT DISTINCT comm FROM events WHERE run_id=?", (run_ids["retained"],)
        ))
        assert process_names, "healthy run must retain the monitored process"
        assert conn.execute("SELECT COUNT(*) FROM events WHERE run_id=?", (run_ids["lost"],)).fetchone() == (0,)
    if baseline:
        result = compare(live_path, "retained", "lost", executable=baseline)
        assert result.returncode == 0 and result.stderr == "", (result.returncode, result.stderr)
        old_value = json.loads(result.stdout)
        assert "basis" not in old_value and "quality" not in old_value, old_value
        assert old_value["removed_processes"] == process_names, old_value
        assert old_value["provider_changes"]["anthropic"] == {"old_count": 2, "new_count": 0}, old_value
        print("BASELINE REPRODUCED: identical open sockets reported as process removal and provider 2 -> 0 without quality")
    for side in ["old", "new"]:
        old, new = ("lost", "retained") if side == "old" else ("retained", "lost")
        value = decoded(compare(live_path, old, new))
        quality = value["quality"][side]
        assert quality["state"] == "degraded", quality
        assert quality["sqlite"]["write_lost"] == 2, quality
        assert quality["sqlite"]["observed"] == 2, quality
        assert quality["sqlite"]["persisted"] == 0, quality
        assert quality["observation"]["failed_sessions"] == 0, quality
        healthy_side = "new" if side == "old" else "old"
        assert value["quality"][healthy_side]["state"] == "no_recorded_failures", value
        delta_key = "new_processes" if side == "old" else "removed_processes"
        assert value[delta_key] == process_names, value
        pretty = compare(live_path, old, new, pretty=True)
        assert pretty.returncode == 0 and pretty.stderr == "", (pretty.returncode, pretty.stderr)
        assert "Basis: stored_observations" in pretty.stdout, pretty.stdout
        assert "State: degraded" in pretty.stdout and "write_lost=2" in pretty.stdout, pretty.stdout
        assert f"Processes observed only in {healthy_side} history:" in pretty.stdout, pretty.stdout
        assert "Missing observations cannot establish actual absence or unchanged behavior." in pretty.stdout, pretty.stdout
        assert "Removed Processes:" not in pretty.stdout and "New Processes:" not in pretty.stdout, pretty.stdout
        for pretty_mode in [False, True]:
            result = compare(live_path, old, new, strict=True, pretty=pretty_mode)
            reject(result, side, run_ids["lost"], "degraded")
            assert "write_lost=2" in result.stderr, result.stderr
    unchanged = compare(live_path, "lost", "lost", pretty=True)
    assert unchanged.returncode == 0, unchanged.stderr
    assert "No differences in stored observations at the selected threshold." in unchanged.stdout, unchanged.stdout
    assert "No significant differences found." not in unchanged.stdout, unchanged.stdout
    assert unchanged.stdout.count("State: degraded") == 2, unchanged.stdout
    decoded(compare(live_path, "retained", "retained", strict=True))
    print("PASS: actual all-event loss stays inspectable, exposes degraded quality, and strict mode rejects either side before stdout")

    # Four socket episodes produce eight retained rows, but only the two
    # peer-bearing connections contribute to sessions.connects and closes.
    mixed = directory / "mixed-socket-kinds.sqlite"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as bound:
        bound.bind(("127.0.0.1", 0))
        monitor = subprocess.Popen([
            binary, "--no-config", "--pid", str(os.getpid()), "--no-descendants",
            "--no-dns", "--include-listening", "--json", "--no-banner",
            "--interval-ms", "40", "--db-batch-size", "1", "--db-flush-ms", "20",
            "--sqlite", str(mixed),
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        def wait_for_rows(expected):
            end = time.monotonic() + 15
            while time.monotonic() < end:
                assert monitor.poll() is None, monitor.communicate()
                if mixed.exists():
                    try:
                        with sqlite3.connect(mixed) as db:
                            if db.execute("SELECT COUNT(*) FROM events").fetchone() == (expected,):
                                return
                    except sqlite3.OperationalError as error:
                        if "no such table" not in str(error) and "locked" not in str(error):
                            raise
                time.sleep(0.025)
            raise AssertionError(f"monitor did not persist {expected} live mixed-kind rows")

        try:
            wait_for_rows(4)
            client.close()
            server.close()
            listener.close()
            bound.close()
            wait_for_rows(8)
        finally:
            monitor.send_signal(signal.SIGINT)
            output, errors = monitor.communicate(timeout=10)
        assert monitor.returncode == 0, (output, errors)

    with sqlite3.connect(mixed) as db:
        run_id, connects, closes = db.execute("SELECT run_id, connects, closes FROM sessions").fetchone()
        assert (connects, closes) == (2, 2)
        assert dict(db.execute("SELECT event, COUNT(*) FROM events GROUP BY event")) == {
            "connect": 2, "close": 4, "bind": 1, "listen": 1,
        }
        assert db.execute("SELECT observed, persisted FROM session_sqlite_outcomes").fetchone() == (8, 8)

    def strict_readers(path, executable=binary):
        for command, flags in [
            ("report", ["--run-id", run_id, "--json"]),
            ("export", ["--run-id", run_id, "--format", "csv"]),
            ("diff", ["--old", run_id, "--new", run_id, "--json"]),
        ]:
            yield command, invoke([command, "--strict", "--sqlite", str(path), *flags],
                                  command + "-" + path.stem, executable)

    for command, result in strict_readers(mixed):
        assert result.returncode == 0 and result.stdout, (command, result.stderr)
    for original, replacement in [("connect", "close"), ("close", "bind")]:
        damaged = directory / f"retyped-{original}.sqlite"
        with sqlite3.connect(mixed) as source, sqlite3.connect(damaged) as db:
            source.backup(db)
            changed = db.execute("""UPDATE events SET event=? WHERE id=(
                SELECT min(id) FROM events WHERE event=?
                AND json_extract(ownership_json, '$.socket_kind')='endpoint')""", (replacement, original))
            assert changed.rowcount == 1 and db.execute("SELECT COUNT(*) FROM events").fetchone() == (8,)
        for command, result in strict_readers(damaged):
            assert result.returncode != 0 and not result.stdout, (command, original, result.stdout)
            assert run_id in result.stderr, result.stderr
    print("PASS: strict readers accept genuine local/endpoint closes and reject retyped endpoint events at equal row count")
    # Duplicate an actual socket record in place of its peer, retaining IDs,
    # event types, total rows and both final endpoint counts. Also try a
    # reassigned close for which every observation ID still appears twice.
    incumbent = os.environ.get("RANO_STRICT_EPISODE_BASELINE")
    for damage in ("duplicate-connect", "duplicate-close", "different-peer", "different-owner"):
        damaged = directory / f"{damage}.sqlite"
        with sqlite3.connect(mixed) as source, sqlite3.connect(damaged) as db:
            source.backup(db)
            kind = "connect" if damage == "duplicate-connect" else "close"
            (first, first_port), (second, second_port) = db.execute(
                "SELECT id,remote_port FROM events WHERE event=? AND remote_port>0 ORDER BY id", (kind,)
            ).fetchall()
            assert first_port != second_port
            if damage.startswith("duplicate-"):
                fields = ",".join(row[1] for row in db.execute("PRAGMA table_info(events)") if row[1] != "id")
                changed = db.execute(
                    f"UPDATE events SET ({fields})=(SELECT {fields} FROM events WHERE id=?) WHERE id=?",
                    (first, second))
            elif damage == "different-peer":
                changed = db.execute("UPDATE events SET remote_port=? WHERE id=?", (first_port, second))
            else:
                changed = db.execute(
                    "UPDATE events SET ownership_json=json_set(ownership_json,'$.start_time','other') WHERE id=?",
                    (second,))
            assert changed.rowcount == 1
            assert db.execute("""SELECT count(*),sum(event='connect'),sum(event='close' AND remote_port>0)
                                 FROM events""").fetchone() == (8, 2, 2)
        if incumbent:
            for command, result in strict_readers(damaged, incumbent):
                assert result.returncode == 0 and result.stdout, (command, damage, result.stderr)
        for command, result in strict_readers(damaged):
            assert result.returncode != 0 and not result.stdout, (command, damage, result.stdout)
            assert run_id in result.stderr and "inconsistent socket observation" in result.stderr, result.stderr
        destination = directory / f"{damage}.jsonl"
        destination.write_bytes(b"earlier archive\n")
        result = invoke(["export", "--sqlite", str(damaged), "--strict", "--format", "jsonl",
                         "--provider", "google", "--output", str(destination)], damage + "-filtered")
        assert result.returncode != 0 and not result.stdout and run_id in result.stderr, result
        assert destination.read_bytes() == b"earlier archive\n"
    print("PASS: strict readers detect duplicated socket rows and changed peers or owners despite equal counts")
    print(f"Retained quality fixtures: {directory}")
finally:
    server.close()
    client.close()
    listener.close()
PY
e2e_assert_last_status 0
