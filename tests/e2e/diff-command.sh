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
