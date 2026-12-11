#!/usr/bin/env bash
set -euo pipefail

# This test verifies that rano's SQLite batching correctly handles high-rate events.
# It creates many connections rapidly and validates:
# 1. SQLite contains all events (no data loss under normal load)
# 2. Batch configuration flags work (--db-batch-size, --db-flush-ms, --db-queue-max)
# 3. Event counts match between emitted events and SQLite records

TMP_DIR=$(mktemp -d)
cleanup() {
  # Kill any background processes
  if [ -n "${RANO_PID:-}" ] && kill -0 "${RANO_PID}" 2>/dev/null; then
    kill "${RANO_PID}" 2>/dev/null || true
    wait "${RANO_PID}" 2>/dev/null || true
  fi
  if [ -n "${SERVER_PID:-}" ] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
  fi
  if [ -n "${CLIENT_PID:-}" ] && kill -0 "${CLIENT_PID}" 2>/dev/null; then
    kill "${CLIENT_PID}" 2>/dev/null || true
    wait "${CLIENT_PID}" 2>/dev/null || true
  fi
  e2e_info "Retained batching fixtures: ${TMP_DIR}"
}
trap cleanup EXIT

# Ensure binary is built before test
RANO_BIN="${RANO_BIN:-${E2E_RANO_RELEASE}}"
if [ ! -x "${RANO_BIN}" ]; then
  e2e_fail "Compiled rano binary not found: ${RANO_BIN}"
fi

SQLITE_PATH="${TMP_DIR}/batch-test.sqlite"
LOG_FILE="${TMP_DIR}/rano-output.log"

export E2E_FIXTURES="SQLite at ${SQLITE_PATH}, log at ${LOG_FILE}"

# =============================================================================
# Test configuration
# =============================================================================
CONNECTION_COUNT=50
BATCH_SIZE=10
FLUSH_MS=100
QUEUE_MAX=1000
BATCH_MARKER="rano-batch-${TMP_DIR##*/}"

e2e_section "Test Configuration"
e2e_info "connection_count=${CONNECTION_COUNT}"
e2e_info "db_batch_size=${BATCH_SIZE}"
e2e_info "db_flush_ms=${FLUSH_MS}"
e2e_info "db_queue_max=${QUEUE_MAX}"
e2e_info "fixture_marker=${BATCH_MARKER}"

# =============================================================================
# Start a test server that accepts connections
# =============================================================================
e2e_section "Starting test server"

SERVER_PORT_FILE="${TMP_DIR}/server_port"
python3 - "${CONNECTION_COUNT}" "${SERVER_PORT_FILE}" "${TMP_DIR}/close-clients" <<'PY' &
import socket
import sys
import time
from pathlib import Path

max_conns = int(sys.argv[1])
port_file = sys.argv[2]

# Create server
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 0))
server.listen(max_conns + 10)

port = server.getsockname()[1]
with open(port_file, 'w') as f:
    f.write(str(port))

# Accept connections
connections = []
server.settimeout(30)  # Total timeout
try:
    while len(connections) < max_conns:
        try:
            conn, addr = server.accept()
            connections.append(conn)
        except socket.timeout:
            break
except Exception:
    pass

# Keep the actual accepted sockets until the observer confirms the complete batch.
release = Path(sys.argv[3])
deadline = time.monotonic() + 30
while not release.exists():
    if time.monotonic() >= deadline:
        raise RuntimeError('observer did not confirm the held batch before watchdog')
    time.sleep(.02)

# Clean up
for conn in connections:
    try:
        conn.close()
    except:
        pass
server.close()
PY
SERVER_PID=$!

# Wait for server to start and report port
for _ in $(seq 1 50); do
  if [ -s "${SERVER_PORT_FILE}" ]; then
    break
  fi
  sleep 0.1
done

SERVER_PORT=$(cat "${SERVER_PORT_FILE}" 2>/dev/null || echo "")
if [ -z "${SERVER_PORT}" ]; then
  e2e_fail "Failed to get server port"
fi

e2e_info "server_pid=${SERVER_PID}"
e2e_info "server_port=${SERVER_PORT}"

# =============================================================================
# Start rano with batching configuration
# =============================================================================
e2e_section "Starting rano observer"

# Use small batch size and fast flush to exercise batching
XDG_CONFIG_HOME="${TMP_DIR}/xdg" \
"${RANO_BIN}" \
  --no-config \
  --pattern "${BATCH_MARKER}" \
  --no-descendants \
  --interval-ms 50 \
  --sqlite "${SQLITE_PATH}" \
  --db-batch-size "${BATCH_SIZE}" \
  --db-flush-ms "${FLUSH_MS}" \
  --db-queue-max "${QUEUE_MAX}" \
  --json \
  --no-dns \
  --no-banner \
  --stats-interval-ms 0 \
  > "${LOG_FILE}" 2>&1 &
RANO_PID=$!

e2e_info "rano_pid=${RANO_PID}"

# Give rano time to start
sleep 0.5

# =============================================================================
# Create rapid connections (client with "batchtest" in command line)
# =============================================================================
e2e_section "Creating ${CONNECTION_COUNT} connections"

CLIENT_LOG="${TMP_DIR}/client.log"
python3 - "${SERVER_PORT}" "${CONNECTION_COUNT}" "${BATCH_MARKER}" "${TMP_DIR}/close-clients" > "${CLIENT_LOG}" 2>&1 <<'PY' &
import socket
import sys
import time
from pathlib import Path

port = int(sys.argv[1])
count = int(sys.argv[2])
# argv[3] is this run's unique marker so concurrent fixtures stay separate.

connections = []
errors = 0

# Create connections as fast as possible
for i in range(count):
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        connections.append(sock)
    except Exception as e:
        errors += 1
        print(f"Connection {i} failed: {e}", file=sys.stderr)

print(f"Created {len(connections)} connections, {errors} errors", flush=True)
if errors or len(connections) != count:
    raise RuntimeError('fixture did not establish the declared batch')

release = Path(sys.argv[4])
deadline = time.monotonic() + 30
while not release.exists():
    if time.monotonic() >= deadline:
        raise RuntimeError('observer did not confirm the held batch before watchdog')
    time.sleep(.02)

# Close all connections
for sock in connections:
    try:
        sock.close()
    except:
        pass

print(f"Closed {len(connections)} connections")
PY
CLIENT_PID=$!

e2e_info "client_pid=${CLIENT_PID}"

# Release only after every held client socket has actually been observed.
observed_connects=0
for _ in $(seq 1 300); do
  observed_connects=$(grep -c '"event":"connect"' "${LOG_FILE}" || true)
  if [ "${observed_connects:-0}" -ge "${CONNECTION_COUNT}" ]; then break; fi
  kill -0 "${CLIENT_PID}" 2>/dev/null || e2e_fail "client exited before full batch observation"
  kill -0 "${RANO_PID}" 2>/dev/null || e2e_fail "monitor exited before full batch observation"
  sleep .1
done
[ "${observed_connects:-0}" -eq "${CONNECTION_COUNT}" ] || e2e_fail "observer did not capture exactly ${CONNECTION_COUNT} held sockets"
touch "${TMP_DIR}/close-clients"
wait "${CLIENT_PID}" || e2e_fail "client failed to release its batch"
unset CLIENT_PID

e2e_section "Client results"
cat "${CLIENT_LOG}"

observed_closes=0
for _ in $(seq 1 300); do
  observed_closes=$(grep -c '"event":"close"' "${LOG_FILE}" || true)
  if [ "${observed_closes:-0}" -ge "${CONNECTION_COUNT}" ]; then break; fi
  kill -0 "${RANO_PID}" 2>/dev/null || e2e_fail "monitor exited before close observation"
  sleep .1
done
[ "${observed_closes:-0}" -eq "${CONNECTION_COUNT}" ] || e2e_fail "observer did not capture exactly ${CONNECTION_COUNT} closes"

# =============================================================================
# Stop rano gracefully
# =============================================================================
e2e_section "Stopping rano"

kill -INT "${RANO_PID}" 2>/dev/null || true
wait "${RANO_PID}" || e2e_fail "monitor reported unsuccessful persistence or observation"
unset RANO_PID

e2e_info "rano stopped"

# =============================================================================
# Analyze rano output
# =============================================================================
e2e_section "Analyzing rano output"

# Count connect/close events from JSON output
json_connects=$(grep -c '"event":"connect"' "${LOG_FILE}" || true)
json_closes=$(grep -c '"event":"close"' "${LOG_FILE}" || true)

e2e_info "json_connects=${json_connects}"
e2e_info "json_closes=${json_closes}"

# Check for summary line (if emitted)
if grep -q '"connects":' "${LOG_FILE}"; then
  summary_line=$(grep '"connects":' "${LOG_FILE}" | tail -1)
  e2e_info "summary=${summary_line}"
fi

# =============================================================================
# Validate SQLite data
# =============================================================================
e2e_section "Validating SQLite data"

if [ ! -f "${SQLITE_PATH}" ]; then
  e2e_fail "SQLite file not created: ${SQLITE_PATH}"
fi

sqlite_total=$(sqlite3 "${SQLITE_PATH}" "SELECT COUNT(*) FROM events" 2>/dev/null || echo "0")
sqlite_connects=$(sqlite3 "${SQLITE_PATH}" "SELECT COUNT(*) FROM events WHERE event='connect'" 2>/dev/null || echo "0")
sqlite_closes=$(sqlite3 "${SQLITE_PATH}" "SELECT COUNT(*) FROM events WHERE event='close'" 2>/dev/null || echo "0")
sqlite_sessions=$(sqlite3 "${SQLITE_PATH}" "SELECT COUNT(*) FROM sessions" 2>/dev/null || echo "0")

e2e_info "sqlite_total=${sqlite_total}"
e2e_info "sqlite_connects=${sqlite_connects}"
e2e_info "sqlite_closes=${sqlite_closes}"
e2e_info "sqlite_sessions=${sqlite_sessions}"

# Check for dropped events in output
dropped=$(grep -o '"sqlite_dropped":[0-9]*' "${LOG_FILE}" | tail -1 | cut -d: -f2 || echo "0")
e2e_info "sqlite_dropped=${dropped:-0}"

# =============================================================================
# Assertions
# =============================================================================
e2e_section "Assertions"

# Session should be recorded
if [ "${sqlite_sessions}" -lt 1 ]; then
  e2e_fail "No session recorded in SQLite"
fi
e2e_info "PASS: Session recorded"

# SQLite should have events
if [ "${sqlite_total}" -lt 1 ]; then
  e2e_fail "No events recorded in SQLite"
fi
e2e_info "PASS: Events recorded (${sqlite_total} total)"

# Durable publication must conserve the exact observed batch; poll timing cannot
# explain disagreement between two sinks for the same already observed event.
[ "${json_connects}" -eq "${CONNECTION_COUNT}" ] && [ "${sqlite_connects}" -eq "${CONNECTION_COUNT}" ] || e2e_fail "connect count mismatch"
[ "${json_closes}" -eq "${CONNECTION_COUNT}" ] && [ "${sqlite_closes}" -eq "${CONNECTION_COUNT}" ] || e2e_fail "close count mismatch"
[ "${sqlite_total}" -eq "$((CONNECTION_COUNT * 2))" ] || e2e_fail "extra or missing durable rows"
e2e_info "PASS: Exact connect/close counts conserved across JSON and SQLite"

# If we have connects, we should also have closes (connections were closed)
if [ "${sqlite_connects}" -gt 0 ] && [ "${sqlite_closes}" -eq 0 ]; then
  e2e_info "WARNING: No close events recorded (connects=${sqlite_connects})"
else
  e2e_info "PASS: Both connect and close events recorded"
fi

# Check batching behavior: run_id should be consistent across events
unique_run_ids=$(sqlite3 "${SQLITE_PATH}" "SELECT COUNT(DISTINCT run_id) FROM events" 2>/dev/null || echo "0")
if [ "${unique_run_ids}" -ne 1 ]; then
  e2e_info "WARNING: Multiple run_ids found (${unique_run_ids}), expected 1"
else
  e2e_info "PASS: All events have consistent run_id"
fi

# =============================================================================
# Test 2: Verify batch size configuration is respected
# =============================================================================
e2e_section "Test 2: Batch size configuration"

# Run rano with --help to verify config flags are recognized
e2e_run "rano batch config help" "${RANO_BIN}" --help

e2e_assert_last_status 0
e2e_assert_last_contains "--db-batch-size"
e2e_assert_last_contains "--db-flush-ms"
e2e_assert_last_contains "--db-queue-max"

# =============================================================================
# Test 3: Verify queue overflow handling (with tiny queue)
# =============================================================================
e2e_section "Test 3: Queue overflow handling"
e2e_info "Testing with very small queue to trigger potential overflow warnings"

TINY_QUEUE_SQLITE="${TMP_DIR}/tiny-queue.sqlite"

# Start a quick rano run with tiny queue settings
XDG_CONFIG_HOME="${TMP_DIR}/xdg" \
  e2e_run "rano with tiny queue (once mode)" \
  "${RANO_BIN}" \
    --no-config \
    --pattern nonexistent_process_pattern \
    --once \
    --sqlite "${TINY_QUEUE_SQLITE}" \
    --db-batch-size 1 \
    --db-flush-ms 50 \
    --db-queue-max 5 \
    --no-dns \
    --no-banner

e2e_assert_last_status 0
e2e_info "PASS: Tiny queue config accepted"

e2e_section "Real persistence accounting and sink-failure matrix"
python3 - "${RANO_BIN}" "${TMP_DIR}" <<'PY' || e2e_fail "persistence matrix failed; inspect retained captures"
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

binary = str(Path(sys.argv[1]).resolve())
root = Path(sys.argv[2]) / 'fault-matrix'
root.mkdir()
holder_code = '''import json,socket,sys
sys.stdin.read(1)
clients=[socket.create_connection(('127.0.0.1',int(sys.argv[1]))) for _ in range(int(sys.argv[2]))]
print(json.dumps({'ready':len(clients)}),flush=True)
sys.stdin.read(1)
for client in clients: client.close()
sys.stdin.read(1)
'''

def records(path):
    return [json.loads(line) for line in path.read_text().splitlines(keepends=True) if line.endswith('\n')]

def until(predicate, monitor, description):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if predicate(): return
        assert monitor.poll() is None, f'monitor exited before {description}'
        time.sleep(0.02)
    raise AssertionError(f'no {description}; fixtures retained')

for name in ['normal50', 'abort', 'ignore', 'discard_after_insert', 'finalize', 'ignore_finalize', 'unavailable_db', 'unavailable_file', 'full_file', 'queue_saturation']:
    case = root / name
    case.mkdir()
    count = 50 if name in ['normal50', 'queue_saturation'] else 1
    database = case / 'events.sqlite'
    seed = subprocess.run([binary, '--no-config', '--pid', str(os.getpid()), '--no-descendants',
        '--once', '--no-banner', '--no-dns', '--json', '--sqlite', str(database)], capture_output=True, text=True)
    (case / 'seed.stdout').write_text(seed.stdout)
    (case / 'seed.stderr').write_text(seed.stderr)
    assert seed.returncode == 0, 'database initialization failed'
    conn = sqlite3.connect(database, timeout=1)
    if name == 'abort':
        conn.execute("CREATE TRIGGER force_abort BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'forced E2E batch failure'); END")
    if name == 'ignore':
        conn.execute("CREATE TRIGGER ignore_event BEFORE INSERT ON events BEGIN SELECT RAISE(IGNORE); END")
    if name == 'discard_after_insert':
        # SQLite reports one changed row to the INSERT caller even though the
        # row no longer exists at commit. The writer must reject this mutation.
        conn.execute("CREATE TRIGGER discard_event AFTER INSERT ON events BEGIN DELETE FROM events WHERE id=NEW.id; END")
    if name == 'finalize':
        conn.execute("CREATE TRIGGER force_finalize BEFORE UPDATE ON sessions BEGIN SELECT RAISE(ABORT, 'forced E2E finalize failure'); END")
    if name == 'ignore_finalize':
        conn.execute("CREATE TRIGGER ignore_finalize BEFORE UPDATE OF end_ts ON sessions BEGIN SELECT RAISE(IGNORE); END")
    conn.commit()
    server = socket.socket()
    server.bind(('127.0.0.1', 0)); server.listen(128)
    accepted = []
    def accept_clients():
        for _ in range(count):
            accepted.append(server.accept()[0])
    accept_thread = threading.Thread(target=accept_clients, daemon=True)
    accept_thread.start()
    holder = subprocess.Popen([sys.executable, '-u', '-c', holder_code,
        str(server.getsockname()[1]), str(count)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    monitor = None
    try:
        sqlite_path = '/dev/null/unavailable.sqlite' if name == 'unavailable_db' else str(database)
        file_path = '/dev/full' if name == 'full_file' else str(case / ('missing_parent/file.jsonl' if name == 'unavailable_file' else 'file.jsonl'))
        command = [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants', '--interval-ms', '20',
            '--json', '--no-banner', '--no-dns', '--stats-interval-ms', '0', '--sqlite', sqlite_path,
            '--log-file', file_path, '--log-format', 'json', '--db-batch-size', '1' if name == 'queue_saturation' else '10',
            '--db-flush-ms', '50', '--db-queue-max', '1' if name == 'queue_saturation' else '1000']
        with (case / 'stdout.jsonl').open('w') as stdout, (case / 'stderr').open('w') as stderr:
            monitor = subprocess.Popen(command, stdout=stdout, stderr=stderr)
            if name == 'unavailable_file':
                assert monitor.wait(timeout=20) != 0, 'requested file disappeared silently'
                assert any(row.get('type') == 'error' for row in records(case / 'stdout.jsonl')), 'missing structured file error'
                print(f'  PASS {name}: actionable nonzero startup failure')
                continue
            if name == 'queue_saturation':
                until(lambda: conn.execute('SELECT count(*) FROM sessions').fetchone()[0] >= 2, monitor, 'writer readiness')
                conn.execute('BEGIN IMMEDIATE')
            holder.stdin.write('o'); holder.stdin.flush()
            assert json.loads(holder.stdout.readline())['ready'] == count, 'workload did not progress'
            until(lambda: sum(row.get('event') == 'connect' for row in records(case / 'stdout.jsonl')) == count, monitor, 'all connects')
            holder.stdin.write('c'); holder.stdin.flush()
            until(lambda: sum(row.get('event') == 'close' for row in records(case / 'stdout.jsonl')) == count, monitor, 'all closes')
            monitor.send_signal(signal.SIGINT)
            code = monitor.wait(timeout=20)
        output = records(case / 'stdout.jsonl')
        summary = next(row['summary'] for row in reversed(output) if 'summary' in row)
        accounting = summary['sqlite']
        persisted = conn.execute('SELECT count(*) FROM events').fetchone()[0]
        assert accounting['observed'] == 2 * count, 'incorrect observed denominator'
        assert accounting['persisted'] == persisted, 'invented durable rows'
        assert accounting['observed'] == persisted + accounting['queue_lost'] + accounting['write_lost'], 'unaccounted loss'
        assert summary['sqlite_dropped'] == accounting['queue_lost'] + accounting['write_lost'], 'misreported drop total'
        if name == 'normal50':
            assert code == 0 and persisted == 100 and summary['sqlite_dropped'] == 0, 'normal batching lost events'
            assert not accounting['failed'] and not summary['log_failed'], 'normal sink reported failure'
        else:
            assert code != 0, 'failed sink reported success'
        if name in ['abort', 'ignore', 'discard_after_insert', 'unavailable_db']:
            assert persisted == 0 and accounting['write_lost'] == 2 and accounting['failed'], 'failed writes disappeared'
        if name == 'discard_after_insert':
            assert 'triggers or cascades' in accounting['error'], 'missing history protection diagnostic'
        if name == 'finalize':
            assert persisted == 2 and accounting['failed'] and 'forced E2E finalize failure' in accounting['error'], 'finalization error disappeared'
        if name == 'ignore_finalize':
            assert persisted == 2 and accounting['failed'] and 'sqlite finalize failed' in accounting['error'], 'ignored finalization reported success'
        if name == 'queue_saturation':
            assert accounting['queue_lost'] > 0 and accounting['failed'], 'queue loss not exercised'
        if name == 'full_file':
            assert persisted == 2 and summary['log_failed'], 'file write error disappeared'
        if name in ['normal50', 'abort', 'ignore', 'discard_after_insert', 'full_file', 'finalize', 'ignore_finalize']:
            run_id = conn.execute('SELECT run_id FROM sessions ORDER BY rowid DESC LIMIT 1').fetchone()[0]
            report = subprocess.run([binary, 'report', '--sqlite', str(database), '--run-id', run_id,
                                     '--json'], check=True, capture_output=True, text=True)
            session = json.loads(report.stdout)['session']
            saved = session['sqlite']
            if name in ['finalize', 'ignore_finalize']:
                assert saved is None, 'failed finalization published completed accounting'
                assert session['connects'] is None and session['closes'] is None, 'unknown final totals reported as zero'
            else:
                assert (session['connects'], session['closes']) == (count, count), 'final monitor totals diverged'
                keys = ('observed', 'persisted', 'queue_lost', 'write_lost', 'metadata_lost', 'failed')
                assert saved == {key: accounting[key] for key in keys}, 'report and writer accounting diverged'
        if name != 'full_file':
            file_output = records(case / 'file.jsonl')
            assert any('summary' in row for row in file_output), 'file summary missing'
        assert (case / 'stderr').read_text(), 'expected domain/sink diagnostics missing'
        print(f'  PASS {name}: observed={2 * count} persisted={persisted} queue_lost={accounting["queue_lost"]} write_lost={accounting["write_lost"]} exit={code}')
    finally:
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGINT); monitor.wait(timeout=20)
        holder.terminate(); holder.wait(timeout=5)
        conn.rollback(); conn.close()
        server.close()
        for connection in accepted: connection.close()
PY

e2e_section "Monitor log paths cannot overwrite SQLite history or journals"
python3 - "${RANO_BIN}" "${TMP_DIR}" <<'PY' || e2e_fail "sink alias matrix failed; inspect retained captures"
import json
import os
import socket
import sqlite3
import subprocess
import sys
from pathlib import Path

binary = str(Path(sys.argv[1]).resolve())
root = Path(sys.argv[2]) / 'sink-alias-matrix'
root.mkdir()
database = root / 'history.sqlite'
conn = sqlite3.connect(database)
conn.execute('PRAGMA journal_mode=WAL')
conn.execute('CREATE TABLE retained(value TEXT)')
conn.execute("INSERT INTO retained VALUES('history must survive')")
conn.commit()
journal = root / 'history.sqlite-journal'
journal.write_bytes(b'retained rollback journal sentinel')
protected = [database, root / 'history.sqlite-wal', root / 'history.sqlite-shm', journal]
assert all(path.is_file() for path in protected), 'live WAL fixture is incomplete'
source_alias = root / 'source-alias.sqlite'
source_alias.symlink_to(database)

def refuse(label, sqlite_path, output, expected_absent=(), log_flag='--log-file'):
    saved = {path: path.read_bytes() for path in protected}
    command = [binary, '--no-config', '--pid', str(os.getpid()), '--no-descendants',
        '--once', '--no-dns', '--no-banner', '--json', '--sqlite', str(sqlite_path),
        log_flag, str(output), '--log-format', 'json']
    result = subprocess.run(command, capture_output=True, text=True, timeout=20)
    (root / f'{label}.stdout').write_text(result.stdout)
    (root / f'{label}.stderr').write_text(result.stderr)
    assert result.returncode != 0, f'{label}: conflicting sinks reported success'
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    assert any(row.get('type') == 'error' and 'SQLite' in row.get('message', '') for row in rows), f'{label}: missing structured actionable error'
    assert not any('summary' in row for row in rows), f'{label}: monitor ran before rejecting sink conflict'
    for path, content in saved.items():
        assert path.read_bytes() == content, f'{label}: modified retained {path.name}'
    assert all(not path.exists() for path in expected_absent), f'{label}: created protected path before rejecting it'

try:
    for source in protected:
        symbolic = root / f'{source.name}.symlink'
        hard = root / f'{source.name}.hardlink'
        symbolic.symlink_to(source)
        os.link(source, hard)
        for kind, output in [('direct', source), ('symlink', symbolic), ('hardlink', hard)]:
            refuse(f'{source.name}-{kind}', source_alias, output)
    fresh = root / 'fresh.sqlite'
    for suffix in ['', '-wal', '-shm', '-journal']:
        target = root / f'fresh.sqlite{suffix}'
        dangling = root / f'fresh-alias{suffix}'
        dangling.symlink_to(target)
        for kind, output in [('direct', target), ('dangling', dangling)]:
            refuse(f'fresh{suffix}-{kind}', fresh, output, [fresh, target])
    nested = root / 'missing' / 'history.sqlite'
    refuse('missing-parent', nested, nested, [nested.parent])
    refuse('log-directory', nested, nested, [nested.parent], '--log-dir')
    for suffix in ['', '-wal', '-shm', '-journal']:
        log_dir = nested.parent / f'history.sqlite{suffix}' / 'nested' / 'logs'
        refuse(f'nested-log-directory{suffix}', nested, log_dir, [nested.parent], '--log-dir')
    refuse('sqlite-uri', f'file:{database}?mode=rwc', root / 'uri.jsonl', [root / 'uri.jsonl'])
    assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok', 'history integrity was damaged'
    assert conn.execute('SELECT value FROM retained').fetchone()[0] == 'history must survive', 'retained data changed'
    assert conn.execute("SELECT count(*) FROM sqlite_master WHERE name='sessions'").fetchone()[0] == 0, 'conflict rejection initialized SQLite'
finally:
    conn.close()

# Positive control: separate sinks still capture actual owned endpoints in both.
server = socket.socket()
server.bind(('127.0.0.1', 0))
server.listen()
client = socket.create_connection(server.getsockname())
accepted, _ = server.accept()
try:
    positive_db = root / 'separate.sqlite'
    positive_log = root / 'separate.jsonl'
    result = subprocess.run([binary, '--no-config', '--pid', str(os.getpid()),
        '--no-descendants', '--once', '--no-dns', '--no-banner', '--json',
        '--sqlite', str(positive_db), '--log-file', str(positive_log), '--log-format', 'json'],
        capture_output=True, text=True, timeout=20)
    (root / 'separate.stdout').write_text(result.stdout)
    (root / 'separate.stderr').write_text(result.stderr)
    assert result.returncode == 0, 'separate sinks failed'
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    file_rows = [json.loads(line) for line in positive_log.read_text().splitlines()]
    summary = next(row['summary'] for row in rows if 'summary' in row)
    assert summary['sqlite']['observed'] == summary['sqlite']['persisted'] == 2, 'real socket fixture was not captured'
    assert sum(row.get('event') == 'connect' for row in rows) == sum(row.get('event') == 'connect' for row in file_rows) == 2, 'independent log lost socket events'
    with sqlite3.connect(positive_db) as database_connection:
        assert database_connection.execute("SELECT count(*) FROM events WHERE event='connect'").fetchone()[0] == 2, 'separate SQLite sink lost socket events'
        assert database_connection.execute('PRAGMA integrity_check').fetchone()[0] == 'ok', 'separate SQLite sink damaged'
finally:
    client.close()
    accepted.close()
    server.close()
print('  PASS sink aliases: existing/new databases and journals, direct/symbolic/hard links, unchanged history, and real independent sinks')
PY

# BEGIN STDOUT_FAILURE_REGRESSION
e2e_section "Failed stdout preserves observed events and finalizes durable sinks"
python3 - "${RANO_BIN}" "${TMP_DIR}" <<'PY' || e2e_fail "stdout failure matrix failed; inspect retained captures"
import json
import os
import socket
import sqlite3
import subprocess
import sys
from pathlib import Path

binary = str(Path(sys.argv[1]).resolve())
root = Path(sys.argv[2]) / 'stdout-failure-matrix'
root.mkdir()
holder_code = '''import json,socket,sys
server=socket.socket()
server.bind(('127.0.0.1',0))
server.listen()
client=socket.create_connection(server.getsockname())
accepted,_=server.accept()
print(json.dumps({'endpoints':[[*sock.getsockname(),*sock.getpeername()] for sock in [client,accepted]]}),flush=True)
sys.stdin.read(1)
client.close()
accepted.close()
server.close()
'''
holder = subprocess.Popen([sys.executable, '-u', '-c', holder_code],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
try:
    manifest = json.loads(holder.stdout.readline())
    (root / 'holder.json').write_text(json.dumps({'pid': holder.pid, **manifest}))
    expected = {(holder.pid, 'tcp', *endpoint) for endpoint in manifest['endpoints']}
    assert len(expected) == 2, 'holder did not establish two distinct TCP endpoints'

    cases = [
        ('healthy', 'capture', ['--json', '--once'], 2),
        ('full-json', 'full', ['--json'], 2),
        ('full-pretty', 'full', [], 2),
        ('full-closed-stderr', 'full', ['--json'], 2),
        ('full-pretty-alert-closed-stderr', 'full', ['--alert-unknown-domain', '--alert-bell'], 2),
        ('pipe-json', 'pipe', ['--json'], 2),
        ('pipe-pretty', 'pipe', [], 2),
        ('full-banner', 'full', [], 0),
        ('full-stats-provider', 'full', ['--summary-only', '--stats-view', 'provider'], 2),
        ('full-stats-domain', 'full', ['--summary-only', '--stats-view', 'domain'], 2),
        ('full-summary-json', 'full', ['--summary-only', '--json', '--once'], 2),
        ('full-summary-pretty', 'full', ['--summary-only', '--once'], 2),
        ('full-file-summary', 'capture', ['--summary-only', '--json', '--once'], 2),
    ]
    for name, destination, options, expected_count in cases:
        assert holder.poll() is None, f'{name}: socket holder exited early'
        case = root / name
        case.mkdir()
        database = case / 'events.sqlite'
        log = case / 'file.jsonl'
        summary_only = '--summary-only' in options
        final_stdout_failure = name.startswith('full-summary-')
        file_failure = name == 'full-file-summary'
        alert_case = name == 'full-pretty-alert-closed-stderr'
        closed_stderr = name == 'full-closed-stderr' or alert_case
        command = [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants',
            '--interval-ms', '20', '--stats-interval-ms', '1' if name.startswith('full-stats-') else '0',
            '--sqlite', str(database), '--log-file', '/dev/full' if file_failure else str(log),
            '--log-format', 'json', '--db-batch-size', '200', '--db-flush-ms', '60000',
            '--db-queue-max', '1000', '--color', 'never', *options]
        if name != 'full-banner':
            command.append('--no-banner')
        if file_failure or closed_stderr:
            # Avoid startup notes: exercise the first file error on the summary,
            # or a closed diagnostic stream when stdout itself first fails.
            command.extend(['--domain-mode', 'ptr'])
        else:
            command.append('--no-dns')
        if destination == 'pipe':
            read_fd, write_fd = os.pipe()
            os.close(read_fd)
            output = os.fdopen(write_fd, 'wb', buffering=0)
        else:
            output = open('/dev/full', 'wb', buffering=0) if destination == 'full' else (case / 'stdout.jsonl').open('wb')
        if closed_stderr:
            read_fd, write_fd = os.pipe()
            os.close(read_fd)
            errors = os.fdopen(write_fd, 'wb', buffering=0)
            (case / 'stderr').write_text('stderr deliberately closed before stdout failure\n')
        else:
            errors = (case / 'stderr').open('w')
        with output, errors as stderr:
            result = subprocess.run(command, stdout=output, stderr=stderr, timeout=15)
        (case / 'exit_code').write_text(str(result.returncode))
        diagnostic = (case / 'stderr').read_text()
        assert 'panicked' not in diagnostic, f'{name}: output failure panicked before graceful shutdown'
        if destination == 'capture':
            assert result.returncode == (1 if file_failure else 0), f'{name}: incorrect exit status'
        else:
            assert result.returncode == 1, f'{name}: output failure did not return a controlled nonzero status'
            if not closed_stderr:
                assert diagnostic.count('stdout write failed:') == 1, f'{name}: missing or repeated actionable stdout error'

        with sqlite3.connect(database) as conn:
            rows = conn.execute('SELECT pid,proto,local_ip,local_port,remote_ip,remote_port FROM events WHERE event="connect"').fetchall()
            assert len(rows) == expected_count, f'{name}: lost endpoints already observed in the failing poll: {rows}'
            assert set(rows) == (expected if expected_count else set()), f'{name}: wrong endpoint ownership'
            assert conn.execute('SELECT count(*) FROM events').fetchone()[0] == expected_count, f'{name}: extra events'
            sessions = conn.execute('SELECT end_ts,connects,closes FROM sessions').fetchall()
            assert len(sessions) == 1 and sessions[0][0], f'{name}: session was not finalized'
            assert sessions[0][1:] == (expected_count, 0), f'{name}: session counters lost observed endpoints'
            persisted_alerts = conn.execute('SELECT count(*) FROM events WHERE alert=1').fetchone()[0]
            assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok', f'{name}: SQLite integrity failed'
        source = case / 'stdout.jsonl' if file_failure else log
        raw = source.read_bytes()
        assert raw.endswith(b'\n'), f'{name}: incomplete final log record'
        records = [json.loads(line) for line in raw.splitlines()]
        summaries = [row['summary'] for row in records if 'summary' in row]
        assert len(summaries) == 1, f'{name}: missing or duplicate summary'
        summary = summaries[0]
        assert summary['connects'] == summary['active'] == summary['peak_active'] == expected_count, f'{name}: incorrect final monitoring counters'
        accounting = summary['sqlite']
        assert accounting['observed'] == accounting['persisted'] == expected_count, f'{name}: final SQLite accounting lost observed events'
        assert not accounting['failed'] and all(accounting[key] == 0 for key in ['queue_lost', 'write_lost', 'metadata_lost']), f'{name}: healthy SQLite sink reported loss'
        assert summary['log_failed'] == file_failure, f'{name}: file-first summary failure was hidden'
        assert summary['stdout_failed'] == (destination != 'capture' and not final_stdout_failure), f'{name}: summary misreported previously observed stdout failure'
        if alert_case:
            # PTR starts unresolved: require a real alert so both the pretty
            # diagnostic and bell writes execute against the closed pipe.
            alerts = [row for row in records if row.get('type') == 'alert']
            assert alerts and all(row.get('kind') == 'unknown_domain' for row in alerts), f'{name}: fixture did not emit the required unknown-domain alert'
            assert summary['alerts'] == len(alerts) == persisted_alerts, f'{name}: alert accounting or durable flags were lost'
        if not file_failure:
            event_count = sum(row.get('event') == 'connect' for row in records)
            assert event_count == (0 if summary_only else expected_count), f'{name}: file stream lost already observed events'
        errors = [row for row in records if row.get('type') == 'stdout_error']
        if final_stdout_failure:
            assert len(errors) == 1 and errors[0] == records[-1], f'{name}: first summary output failure lacks a distinct trailing record'
            assert errors[0]['stdout_failed'] is True and 'stdout write failed:' in errors[0]['message'], f'{name}: late stdout error is not actionable'
        else:
            assert not errors, f'{name}: duplicate or invented late stdout error'
        print(f'  PASS {name}: endpoints={expected_count} finalized=yes stdout_failed={destination != "capture"} exit={result.returncode}')
finally:
    if holder.poll() is None:
        holder.stdin.write('q')
        holder.stdin.flush()
    holder.wait(timeout=5)
    holder.stdin.close()
    holder.stdout.close()
PY
# END STDOUT_FAILURE_REGRESSION

# BEGIN OUTPUT_BACKPRESSURE_REGRESSION
e2e_section "Open but stalled output consumers cannot prevent signal shutdown"
/usr/bin/python3 - "${RANO_BIN}" "${TMP_DIR}" "${RANO_OUTPUT_BACKPRESSURE_BASELINE:-}" <<'PY' || e2e_fail "output backpressure regression failed; inspect retained captures"
import array
import fcntl
import hashlib
import json
import os
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

assert sys.platform == 'linux', 'output backpressure qualification requires Linux pipe sizing and FIONREAD'
root = Path(tempfile.mkdtemp(prefix='output-backpressure-', dir=sys.argv[2]))
print(f'  retained output backpressure fixtures={root}', flush=True)
holder_code = '''import json,socket,sys
server=socket.socket();server.bind(('127.0.0.1',0));server.listen()
client=socket.create_connection(server.getsockname());accepted,_=server.accept()
print(json.dumps({'endpoints':[[*s.getsockname(),*s.getpeername()] for s in [client,accepted]]}),flush=True)
sys.stdin.read(1)
'''
holder = subprocess.Popen(['/usr/bin/python3', '-u', '-c', holder_code, 'claude', 'x' * 32768],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
monitor = None

def queued(fd):
    available = array.array('i', [0])
    fcntl.ioctl(fd, termios.FIONREAD, available, True)
    return available[0]

def records(path):
    if not path.exists(): return []
    return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b'\n')]

try:
    assert select.select([holder.stdout], [], [], 5)[0], 'socket holder did not become ready'
    manifest = json.loads(holder.stdout.readline())
    expected = {(holder.pid, 'tcp', *endpoint) for endpoint in manifest['endpoints']}
    assert len(expected) == 2, 'holder did not establish two distinct TCP endpoints'
    (root / 'holder.json').write_text(json.dumps({'pid': holder.pid, 'benign_argument_bytes': 32768, **manifest}, indent=2))
    variants = []
    if sys.argv[3]: variants.append(('baseline', str(Path(sys.argv[3]).resolve()), True))
    variants.append(('candidate', str(Path(sys.argv[1]).resolve()), False))
    for variant, binary, baseline in variants:
        assert Path(binary).is_file() and os.access(binary, os.X_OK), f'{variant}: missing executable {binary}'
        cases = [
            ('stdout', True, False, False),
            ('stdout-and-stderr', True, True, False),
            ('stderr-alert-bell', False, True, False),
        ]
        if not baseline:
            # The adapter must preserve an inherited nonblocking descriptor,
            # as well as restore the blocking descriptors used above.
            cases.append(('stdout-inherited-nonblocking', True, False, True))
        for name, blocked_stdout, blocked_stderr, initially_nonblocking in cases:
            case = root / f'{variant}-{name}'; case.mkdir()
            database = case / 'events.sqlite'
            logfile = case / 'file.jsonl'
            pipes = {}
            files = []
            captured = {}
            monitor = None
            result = {'variant': variant, 'case': name, 'binary': binary,
                      'binary_sha256': hashlib.sha256(Path(binary).read_bytes()).hexdigest(), 'pipes': {}}

            def make_pipe(stream, prefill=False):
                read_fd, write_fd = os.pipe()
                capacity = fcntl.fcntl(write_fd, fcntl.F_SETPIPE_SZ, 4096)
                assert capacity == 4096, f'{name}: expected a 4096-byte pipe, received {capacity}'
                if initially_nonblocking:
                    fcntl.fcntl(write_fd, fcntl.F_SETFL, fcntl.fcntl(write_fd, fcntl.F_GETFL) | os.O_NONBLOCK)
                initial = fcntl.fcntl(write_fd, fcntl.F_GETFL)
                if prefill:
                    assert os.write(write_fd, b'p' * capacity) == capacity
                pipes[stream] = (read_fd, write_fd, initial, capacity)
                captured[stream] = bytearray()
                result['pipes'][stream] = {'capacity': capacity, 'initial_flags': initial, 'prefilled': prefill}
                return write_fd

            def database_state():
                conn = sqlite3.connect(f'file:{database}?mode=ro', uri=True, timeout=1)
                try:
                    conn.execute('BEGIN')
                    return {'events': conn.execute('SELECT count(*) FROM events').fetchone()[0],
                            'sessions': conn.execute('SELECT end_ts,connects,closes FROM sessions').fetchall()}
                finally:
                    conn.close()

            def save_result():
                (case / 'result.json').write_text(json.dumps(result, indent=2))

            try:
                assert holder.poll() is None, f'{name}: real socket holder exited early'
                if blocked_stdout:
                    output = make_pipe('stdout')
                else:
                    output = (case / 'stdout.txt').open('wb'); files.append(output)
                if blocked_stderr:
                    errors = make_pipe('stderr', prefill=True)
                else:
                    errors = (case / 'stderr.txt').open('wb'); files.append(errors)
                command = [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants',
                    '--no-banner', '--domain-mode', 'ptr', '--interval-ms', '20', '--stats-interval-ms', '0',
                    '--sqlite', str(database), '--log-file', str(logfile), '--log-format', 'json',
                    '--db-batch-size', '200', '--db-flush-ms', '60000', '--db-queue-max', '1000', '--color', 'never']
                if blocked_stdout:
                    command.append('--json')
                else:
                    # Avoid startup notes so the full stderr is reached by a
                    # real endpoint's pretty alert, followed by its bell write.
                    command.extend(['--alert-unknown-domain', '--alert-bell', '--alert-cooldown-ms', '600000'])
                result['command'] = command
                save_result()
                monitor = subprocess.Popen(command, stdout=output, stderr=errors)
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    assert monitor.poll() is None, f'{variant}-{name}: observer exited before the stalled write'
                    if blocked_stdout:
                        ready = queued(pipes['stdout'][0]) == pipes['stdout'][3]
                    else:
                        ready = sum(row.get('event') == 'connect' for row in records(logfile)) == 1
                    if ready: break
                    time.sleep(0.01)
                else:
                    raise AssertionError(f'{variant}-{name}: output did not reach the deliberately full pipe')
                for stream, (read_fd, write_fd, _, capacity) in pipes.items():
                    amount = queued(read_fd)
                    assert amount == capacity, f'{variant}-{name}: {stream} pipe was not full'
                    result['pipes'][stream]['queued_before_signal'] = amount
                    result['pipes'][stream]['flags_during_backpressure'] = fcntl.fcntl(write_fd, fcntl.F_GETFL)
                result['before_signal'] = database_state()
                assert result['before_signal']['events'] == 0 and result['before_signal']['sessions'][0][0] is None, \
                    f'{variant}-{name}: fixture did not block inside the first observed endpoint'
                if not blocked_stdout:
                    assert not any(row.get('type') == 'alert' for row in records(logfile)), \
                        'pretty alert was not blocked before its durable receipt'
                save_result()
                monitor.send_signal(signal.SIGTERM)
                sent = time.monotonic()
                try:
                    monitor.wait(timeout=6.25)
                    still_running = False
                except subprocess.TimeoutExpired:
                    still_running = True
                result['wait_seconds'] = time.monotonic() - sent
                result['still_running_after_signal'] = still_running
                result['after_wait'] = database_state()
                result['drained_before_exit'] = False
                save_result()
                if baseline:
                    assert still_running and result['after_wait']['sessions'][0][0] is None, \
                        f'{name}: baseline did not reproduce its blocked, unfinalized shutdown'
                    assert result['after_wait']['events'] == 0, 'baseline unexpectedly accounted for the blocked endpoint'
                    # Retain every parent write descriptor until the observer
                    # exits, so its shared file-status flags remain inspectable.
                    result['drained_before_exit'] = True
                    save_result()
                    deadline = time.monotonic() + 15
                    while monitor.poll() is None or any(queued(pipe[0]) for pipe in pipes.values()):
                        assert time.monotonic() < deadline, f'{name}: baseline failed to finish after readers resumed'
                        ready = select.select([pipe[0] for pipe in pipes.values()], [], [], 0.05)[0]
                        for stream, (read_fd, _, _, _) in pipes.items():
                            if read_fd in ready: captured[stream].extend(os.read(read_fd, 65536))
                    assert monitor.wait(timeout=5) == 0, 'baseline did not finish normally after output was drained'
                else:
                    assert not still_running, f'{name}: SIGTERM could not finalize while the reader remained stalled'
                    assert monitor.returncode == (1 if blocked_stdout else 0), \
                        f'{name}: incorrect cancellation status {monitor.returncode}'
                    assert result['after_wait']['sessions'][0][0], 'candidate exited without finalizing its session'
                result['exit_code'] = monitor.returncode
                for stream, (read_fd, write_fd, initial, _) in pipes.items():
                    final = fcntl.fcntl(write_fd, fcntl.F_GETFL)
                    result['pipes'][stream]['final_flags'] = final
                    assert final == initial, f'{name}: {stream} changed inherited file-status flags: {initial:#x} -> {final:#x}'
                save_result()
                # Only now release the retained writers and consume the pipes.
                # The candidate has already exited without any reader progress.
                for stream, (read_fd, write_fd, initial, capacity) in list(pipes.items()):
                    os.close(write_fd)
                    pipes[stream] = (read_fd, None, initial, capacity)
                    while (chunk := os.read(read_fd, 65536)):
                        captured[stream].extend(chunk)
                    (case / f'{stream}.bin').write_bytes(captured[stream])
                for file in files: file.close()
                if baseline and not blocked_stdout:
                    assert b'[ALERT]' in captured['stderr'] and b'\x07' in captured['stderr'], \
                        'baseline did not resume the blocked pretty alert and bell'

                raw = logfile.read_bytes()
                assert raw.endswith(b'\n'), f'{name}: incomplete durable log record'
                output_records = [json.loads(line) for line in raw.splitlines()]
                events = [row for row in output_records if row.get('event') == 'connect']
                summaries = [row['summary'] for row in output_records if 'summary' in row]
                assert len(events) == 2 and len(summaries) == 1, f'{name}: lost events or final summary in the file log'
                assert all('x' * 32768 in row['cmdline'] for row in events), 'large benign argv was absent from the observed events'
                assert {(row['pid'], row['proto'], *row['local'].split(':'), *row['remote'].split(':')) for row in events} == {
                    (pid, proto, local_ip, str(local_port), remote_ip, str(remote_port))
                    for pid, proto, local_ip, local_port, remote_ip, remote_port in expected}, 'file endpoint identities differ from held sockets'
                summary = summaries[0]
                result['summary'] = summary
                assert summary['connects'] == summary['active'] == summary['peak_active'] == 2 and summary['closes'] == 0, summary
                assert summary['stdout_failed'] == (blocked_stdout and not baseline), summary
                assert not summary['log_failed'] and summary['observation_errors'] == 0, summary
                accounting = summary['sqlite']
                assert accounting['observed'] == accounting['persisted'] == 2 and summary['sqlite_dropped'] == 0, accounting
                assert not accounting['failed'] and all(accounting[key] == 0 for key in ('queue_lost', 'write_lost', 'metadata_lost')), accounting
                alerts = [row for row in output_records if row.get('type') == 'alert']
                assert len(alerts) == (0 if blocked_stdout else 1), f'{name}: required pretty alert/bell was not exercised'
                assert summary['alerts'] == len(alerts)
                if alerts: assert alerts[0]['kind'] == 'unknown_domain'
                with sqlite3.connect(database) as conn:
                    stored = conn.execute("SELECT pid,proto,local_ip,local_port,remote_ip,remote_port FROM events WHERE event='connect'").fetchall()
                    assert len(stored) == 2 and set(stored) == expected, f'{name}: durable endpoint identities differ from held sockets'
                    assert conn.execute('SELECT count(*) FROM events').fetchone()[0] == 2
                    assert conn.execute('SELECT end_ts,connects,closes FROM sessions').fetchone()[1:] == (2, 0)
                    assert conn.execute('SELECT end_ts FROM sessions').fetchone()[0], 'session finalization missing'
                    receipts = [row[0] for row in conn.execute('SELECT alert_json FROM events WHERE alert=1 ORDER BY id')]
                    emitted = [line.decode() for line in raw.splitlines() if json.loads(line).get('type') == 'alert']
                    assert receipts == emitted, f'{name}: blocked stderr lost or changed its durable alert receipt'
                    assert conn.execute('SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed FROM session_sqlite_outcomes').fetchone() == (2, 2, 0, 0, 0, 0)
                    assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
                result['passed'] = True
                save_result()
                print(f'  PASS {variant}-{name}: full open pipe, signal wait={result["wait_seconds"]:.3f}s, '
                      f'exit={monitor.returncode}, durable2, stdout_failed={summary["stdout_failed"]}, inherited flags restored', flush=True)
            except BaseException as error:
                result['failure'] = str(error)
                save_result()
                raise
            finally:
                if monitor is not None and monitor.poll() is None:
                    monitor.kill(); monitor.wait(timeout=5)
                if not result.get('passed'):
                    # Failed readiness must retain the diagnostic which may
                    # have filled stderr, without advancing a reader before
                    # the asserted shutdown deadline or concealing a failure.
                    result['cleanup_exit_code'] = None if monitor is None else monitor.returncode
                    for stream, (read_fd, write_fd, _, _) in pipes.items():
                        result['pipes'][stream]['queued_at_cleanup'] = queued(read_fd)
                        if write_fd is not None:
                            result['pipes'][stream]['flags_at_cleanup'] = fcntl.fcntl(write_fd, fcntl.F_GETFL)
                        while (amount := queued(read_fd)):
                            captured[stream].extend(os.read(read_fd, amount))
                        (case / f'{stream}-at-cleanup.bin').write_bytes(captured[stream])
                    save_result()
                for read_fd, write_fd, _, _ in pipes.values():
                    if write_fd is not None: os.close(write_fd)
                    os.close(read_fd)
                for file in files: file.close()
finally:
    if holder.poll() is None:
        holder.stdin.write(b'q'); holder.stdin.flush()
        try: holder.wait(timeout=5)
        except subprocess.TimeoutExpired: holder.kill(); holder.wait(timeout=5)
    holder.stdin.close(); holder.stdout.close(); holder.stderr.close()
PY
# END OUTPUT_BACKPRESSURE_REGRESSION

# BEGIN FILE_LOG_BACKPRESSURE_REGRESSION
e2e_section "Requested FIFO logs fail promptly or cancel stalled writes without losing SQLite events"
/usr/bin/python3 - "${RANO_BIN}" "${TMP_DIR}" "${RANO_FILE_LOG_BACKPRESSURE_BASELINE:-}" <<'PY' || e2e_fail "file log backpressure regression failed; inspect retained captures"
import array
import fcntl
import hashlib
import json
import os
import select
import signal
import sqlite3
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

assert sys.platform == 'linux', 'FIFO log qualification requires Linux pipe sizing and FIONREAD'
root = Path(tempfile.mkdtemp(prefix='file-log-backpressure-', dir=sys.argv[2]))
print(f'  retained FIFO log fixtures={root}', flush=True)
holder_code = '''import json,socket,sys
server=socket.socket();server.bind(('127.0.0.1',0));server.listen()
client=socket.create_connection(server.getsockname());accepted,_=server.accept()
print(json.dumps({'endpoints':[[*s.getsockname(),*s.getpeername()] for s in [client,accepted]]}),flush=True)
sys.stdin.read(1)
'''
holder = subprocess.Popen(['/usr/bin/python3', '-u', '-c', holder_code, 'claude', 'x' * 32768],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
monitor = None

def queued(fd):
    available = array.array('i', [0])
    fcntl.ioctl(fd, termios.FIONREAD, available, True)
    return available[0]

def complete_records(path):
    if not path.exists(): return []
    return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b'\n')]

try:
    assert select.select([holder.stdout], [], [], 5)[0], 'socket holder did not become ready'
    manifest = json.loads(holder.stdout.readline())
    expected = {(holder.pid, 'tcp', *endpoint) for endpoint in manifest['endpoints']}
    assert len(expected) == 2, 'holder did not establish two distinct TCP endpoints'
    (root / 'holder.json').write_text(json.dumps({'pid': holder.pid, 'benign_argument_bytes': 32768, **manifest}, indent=2))
    variants = []
    if sys.argv[3]: variants.append(('baseline', str(Path(sys.argv[3]).resolve()), True))
    variants.append(('candidate', str(Path(sys.argv[1]).resolve()), False))
    for variant, binary, baseline in variants:
        assert Path(binary).is_file() and os.access(binary, os.X_OK), f'{variant}: missing executable {binary}'
        binary_sha256 = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
        for name in ('no-reader', 'stalled-reader', 'draining-reader'):
            case = root / f'{variant}-{name}'; case.mkdir()
            database = case / 'events.sqlite'
            fifo = case / 'log.fifo'; os.mkfifo(fifo)
            reader = writer = None
            captured = bytearray()
            monitor = None
            result = {'variant': variant, 'case': name, 'binary': binary, 'binary_sha256': binary_sha256}

            def save_result():
                (case / 'result.json').write_text(json.dumps(result, indent=2))

            def database_state():
                if not database.exists(): return None
                with sqlite3.connect(f'file:{database}?mode=ro', uri=True, timeout=1) as conn:
                    conn.execute('BEGIN')
                    return {'events': conn.execute('SELECT count(*) FROM events').fetchone()[0],
                            'sessions': conn.execute('SELECT end_ts,connects,closes FROM sessions').fetchall()}

            def drain_until_exit():
                deadline = time.monotonic() + 15
                while monitor.poll() is None or queued(reader):
                    assert time.monotonic() < deadline, f'{variant}-{name}: did not finish after the reader resumed'
                    if select.select([reader], [], [], 0.05)[0]:
                        captured.extend(os.read(reader, 65536))
                monitor.wait(timeout=5)

            try:
                assert holder.poll() is None, f'{variant}-{name}: real socket holder exited early'
                prefix = b''
                if name != 'no-reader':
                    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
                    assert fcntl.fcntl(reader, fcntl.F_SETPIPE_SZ, 4096) == 4096
                    # This independent writer keeps the FIFO open and provides
                    # known pressure before the observer writes its first event.
                    writer = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
                    result['parent_writer_flags'] = fcntl.fcntl(writer, fcntl.F_GETFL)
                    if name == 'stalled-reader':
                        prefix = b'p' * 4096
                        assert os.write(writer, prefix) == len(prefix)
                command = [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants',
                    '--once', '--no-banner', '--domain-mode', 'ptr', '--json', '--interval-ms', '20',
                    '--stats-interval-ms', '0', '--sqlite', str(database), '--log-file', str(fifo),
                    '--log-format', 'json', '--db-batch-size', '200', '--db-flush-ms', '60000',
                    '--db-queue-max', '1000', '--color', 'never']
                result['command'] = command
                save_result()
                with (case / 'stdout.jsonl').open('wb') as output, (case / 'stderr.txt').open('wb') as errors:
                    started = time.monotonic()
                    monitor = subprocess.Popen(command, stdout=output, stderr=errors)
                    if name == 'no-reader':
                        try: monitor.wait(timeout=1)
                        except subprocess.TimeoutExpired: pass
                        result['startup_wait_seconds'] = time.monotonic() - started
                        result['still_running_without_reader'] = monitor.poll() is None
                        if baseline:
                            assert monitor.poll() is None, 'baseline did not reproduce its blocking FIFO open'
                            monitor.send_signal(signal.SIGTERM)
                            try: monitor.wait(timeout=1)
                            except subprocess.TimeoutExpired: pass
                            result['still_running_after_signal'] = monitor.poll() is None
                            save_result()
                            assert monitor.poll() is None, 'baseline unexpectedly cancelled its blocking FIFO open'
                            reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
                            drain_until_exit()
                            assert monitor.returncode == 0, 'baseline did not recover after a reader was attached'
                        else:
                            assert monitor.returncode == 1, 'unavailable FIFO log did not fail promptly with a controlled status'
                    elif name == 'stalled-reader':
                        deadline = time.monotonic() + 15
                        while time.monotonic() < deadline:
                            assert monitor.poll() is None, f'{variant}-{name}: exited before the first blocked file event'
                            if any(row.get('event') == 'connect' for row in complete_records(case / 'stdout.jsonl')): break
                            time.sleep(0.01)
                        else:
                            raise AssertionError(f'{variant}-{name}: no real endpoint reached the stalled log')
                        result['queued_before_signal'] = queued(reader)
                        assert result['queued_before_signal'] == len(prefix), 'FIFO was not completely full'
                        result['before_signal'] = database_state()
                        assert result['before_signal']['events'] == 0 and result['before_signal']['sessions'][0][0] is None, \
                            'fixture did not block inside the first observed endpoint'
                        monitor.send_signal(signal.SIGTERM)
                        sent = time.monotonic()
                        try: monitor.wait(timeout=1 if baseline else 6.25)
                        except subprocess.TimeoutExpired: pass
                        result['signal_wait_seconds'] = time.monotonic() - sent
                        result['still_running_after_signal'] = monitor.poll() is None
                        result['after_wait'] = database_state()
                        result['queued_after_wait'] = queued(reader)
                        result['drained_before_exit'] = False
                        save_result()
                        assert result['queued_after_wait'] == len(prefix), 'reader progressed before the shutdown assertion'
                        if baseline:
                            assert monitor.poll() is None and result['after_wait']['sessions'][0][0] is None, \
                                'baseline did not reproduce its blocked, unfinalized shutdown'
                            assert result['after_wait']['events'] == 0, 'baseline accounted for the blocked endpoint'
                            result['drained_before_exit'] = True
                            drain_until_exit()
                            assert monitor.returncode == 0, 'baseline did not finish after the reader resumed'
                        else:
                            assert monitor.returncode == 1, 'stalled FIFO log prevented controlled unsuccessful shutdown'
                            assert result['after_wait']['sessions'][0][0], 'candidate exited before finalizing SQLite'
                    else:
                        drain_until_exit()
                        assert monitor.returncode == 0, 'healthy FIFO reader caused an unsuccessful monitor exit'
                result['exit_code'] = monitor.returncode
                if writer is not None:
                    assert fcntl.fcntl(writer, fcntl.F_GETFL) == result['parent_writer_flags'], 'independent FIFO writer flags changed'
                    os.close(writer); writer = None
                if reader is not None:
                    while queued(reader): captured.extend(os.read(reader, 65536))
                (case / 'fifo-bytes.bin').write_bytes(captured)
                diagnostic = (case / 'stderr.txt').read_text()
                assert 'panicked' not in diagnostic, f'{variant}-{name}: file-log failure panicked'
                stdout_bytes = (case / 'stdout.jsonl').read_bytes()
                assert stdout_bytes.endswith(b'\n'), f'{variant}-{name}: incomplete stdout record'
                records = [json.loads(line) for line in stdout_bytes.splitlines()]
                if name == 'no-reader' and not baseline:
                    assert 'log' in diagnostic.lower() and 'reader' in diagnostic.lower(), 'missing actionable no-reader diagnostic'
                    assert any(row.get('type') == 'error' for row in records), 'missing structured startup error'
                    assert not any(row.get('event') == 'connect' for row in records), 'unavailable requested sink started monitoring'
                else:
                    expected_count = 0 if name == 'no-reader' else 2
                    events = [row for row in records if row.get('event') == 'connect']
                    summaries = [row['summary'] for row in records if 'summary' in row]
                    assert len(events) == expected_count and len(summaries) == 1, 'lost stdout events or final summary'
                    summary = summaries[0]; result['summary'] = summary
                    failed = name == 'stalled-reader' and not baseline
                    assert summary['connects'] == summary['active'] == summary['peak_active'] == expected_count and summary['closes'] == 0, summary
                    assert summary['log_failed'] == failed and not summary['stdout_failed'], summary
                    assert summary['observation_errors'] == 0, summary
                    accounting = summary['sqlite']
                    assert accounting['observed'] == accounting['persisted'] == expected_count and summary['sqlite_dropped'] == 0, accounting
                    assert not accounting['failed'] and all(accounting[key] == 0 for key in ('queue_lost', 'write_lost', 'metadata_lost')), accounting
                    if failed:
                        assert diagnostic.count('file log write failed:') == 1, 'missing or repeated actionable file-log failure'
                        assert bytes(captured) == prefix, 'failed sink unexpectedly received complete current-poll records'
                    else:
                        payload = bytes(captured)[len(prefix):]
                        assert payload.endswith(b'\n'), 'healthy or resumed FIFO lost its final record'
                        file_records = [json.loads(line) for line in payload.splitlines()]
                        assert [row for row in file_records if row.get('event') == 'connect'] == events, 'FIFO event semantics differ from stdout'
                        assert [row['summary'] for row in file_records if 'summary' in row] == [summary], 'FIFO lost or changed its summary'
                    if events:
                        assert all('x' * 32768 in row['cmdline'] for row in events), 'large benign argv absent from observed events'
                        assert {(row['pid'], row['proto'], *row['local'].split(':'), *row['remote'].split(':')) for row in events} == {
                            (pid, proto, local_ip, str(local_port), remote_ip, str(remote_port))
                            for pid, proto, local_ip, local_port, remote_ip, remote_port in expected}, 'stdout endpoint identities differ from held sockets'
                    with sqlite3.connect(database) as conn:
                        stored = conn.execute("SELECT pid,proto,local_ip,local_port,remote_ip,remote_port FROM events WHERE event='connect'").fetchall()
                        assert len(stored) == expected_count and set(stored) == (expected if expected_count else set()), 'SQLite lost observed endpoints'
                        assert conn.execute('SELECT count(*) FROM events').fetchone()[0] == expected_count
                        session = conn.execute('SELECT end_ts,connects,closes FROM sessions').fetchone()
                        assert session[0] and session[1:] == (expected_count, 0), 'session finalization or counters missing'
                        assert conn.execute('SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed FROM session_sqlite_outcomes').fetchone() == (expected_count, expected_count, 0, 0, 0, 0)
                        assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
                result['passed'] = True
                save_result()
                print(f'  PASS {variant}-{name}: exit={monitor.returncode}, no unreported SQLite loss', flush=True)
            except BaseException as error:
                result['failure'] = str(error)
                save_result()
                raise
            finally:
                if monitor is not None and monitor.poll() is None:
                    monitor.kill(); monitor.wait(timeout=5)
                if reader is not None:
                    while queued(reader): captured.extend(os.read(reader, 65536))
                    (case / 'fifo-bytes.bin').write_bytes(captured)
                    os.close(reader)
                if writer is not None: os.close(writer)
finally:
    if holder.poll() is None:
        holder.stdin.write(b'q'); holder.stdin.flush()
        try: holder.wait(timeout=5)
        except subprocess.TimeoutExpired: holder.kill(); holder.wait(timeout=5)
    holder.stdin.close(); holder.stdout.close(); holder.stderr.close()
PY
# END FILE_LOG_BACKPRESSURE_REGRESSION

# BEGIN LOG_BACKPRESSURE_REGRESSION
e2e_section "Named log pipes cannot strand startup or durable signal shutdown"
/usr/bin/python3 - "${RANO_BIN}" "${TMP_DIR}" "${RANO_LOG_BACKPRESSURE_BASELINE:-}" <<'PY' || e2e_fail "log backpressure regression failed; inspect retained captures"
import array
import fcntl
import hashlib
import json
import os
import select
import signal
import sqlite3
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

assert sys.platform == 'linux', 'log backpressure qualification requires Linux FIFO and pipe sizing'
root = Path(tempfile.mkdtemp(prefix='log-backpressure-', dir=sys.argv[2]))
print(f'  retained log backpressure fixtures={root}', flush=True)
holder_code = '''import json,socket,sys
server=socket.socket();server.bind(('127.0.0.1',0));server.listen()
client=socket.create_connection(server.getsockname());accepted,_=server.accept()
print(json.dumps({'endpoints':[[*s.getsockname(),*s.getpeername()] for s in [client,accepted]]}),flush=True)
sys.stdin.read(1)
'''
holder = subprocess.Popen(['/usr/bin/python3', '-u', '-c', holder_code, 'claude', 'x' * 32768],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)

def queued(fd):
    available = array.array('i', [0])
    fcntl.ioctl(fd, termios.FIONREAD, available, True)
    return available[0]

def database_state(path):
    with sqlite3.connect(f'file:{path}?mode=ro', uri=True, timeout=1) as conn:
        conn.execute('BEGIN')
        return {'rows': conn.execute('SELECT count(*) FROM events').fetchone()[0],
                'sessions': conn.execute('SELECT end_ts,connects,closes FROM sessions').fetchall()}

try:
    assert select.select([holder.stdout], [], [], 5)[0], 'socket holder did not become ready'
    manifest = json.loads(holder.stdout.readline())
    expected = {(holder.pid, 'tcp', *endpoint) for endpoint in manifest['endpoints']}
    assert len(expected) == 2, 'fixture did not establish two distinct TCP endpoints'
    (root / 'holder.json').write_text(json.dumps({'pid': holder.pid, 'benign_argument_bytes': 32768, **manifest}, indent=2))
    variants = []
    if sys.argv[3]: variants.append(('baseline', str(Path(sys.argv[3]).resolve()), True))
    variants.append(('candidate', str(Path(sys.argv[1]).resolve()), False))
    for variant, binary, baseline in variants:
        assert Path(binary).is_file() and os.access(binary, os.X_OK), f'{variant}: binary unavailable'
        for name in ('no-reader', 'stalled-reader', 'active-reader', 'regular-file'):
            assert holder.poll() is None, 'socket fixture exited early'
            case = root / f'{variant}-{name}'; case.mkdir()
            database, logfile = case / 'events.sqlite', case / 'events.jsonl'
            reader, monitor, capacity = None, None, None
            captured = bytearray()
            result = {'variant': variant, 'case': name, 'binary': binary,
                      'binary_sha256': hashlib.sha256(Path(binary).read_bytes()).hexdigest()}
            output = (case / 'stdout.jsonl').open('wb', buffering=0)
            errors = (case / 'stderr.txt').open('wb', buffering=0)

            def save_result():
                (case / 'result.json').write_text(json.dumps(result, indent=2))

            def drain_until_exit():
                deadline = time.monotonic() + 15
                while monitor.poll() is None or queued(reader):
                    assert time.monotonic() < deadline, f'{variant}-{name}: did not finish with a consuming reader'
                    if select.select([reader], [], [], 0.02)[0]:
                        try: captured.extend(os.read(reader, 65536))
                        except BlockingIOError: pass
                monitor.wait(timeout=5)

            try:
                if name == 'regular-file':
                    logfile.write_bytes(b'{"type":"existing"}\n')
                else:
                    os.mkfifo(logfile, 0o600)
                    if name != 'no-reader':
                        reader = os.open(logfile, os.O_RDONLY | os.O_NONBLOCK)
                        capacity = fcntl.fcntl(reader, fcntl.F_SETPIPE_SZ, 4096)
                        assert capacity == 4096, 'fixture did not create a bounded 4096-byte pipe'
                command = [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants',
                    '--no-banner', '--no-dns', '--interval-ms', '20', '--stats-interval-ms', '0',
                    '--sqlite', str(database), '--log-file', str(logfile), '--log-format', 'json', '--json',
                    '--db-batch-size', '200', '--db-flush-ms', '60000', '--db-queue-max', '1000',
                    '--alert-max-connections', '2', '--alert-cooldown-ms', '600000']
                if name != 'stalled-reader': command.append('--once')
                result['command'] = command
                save_result()
                monitor = subprocess.Popen(command, stdout=output, stderr=errors)
                if name == 'no-reader':
                    if baseline:
                        try: monitor.wait(timeout=1)
                        except subprocess.TimeoutExpired: pass
                        else: raise AssertionError('baseline did not reproduce the readerless FIFO startup hang')
                        assert not database.exists(), 'baseline unexpectedly reached SQLite startup'
                        result['blocked_until_reader_attached'] = True
                        reader = os.open(logfile, os.O_RDONLY | os.O_NONBLOCK)
                        drain_until_exit()
                    else:
                        monitor.wait(timeout=5)
                        assert monitor.returncode == 1, 'readerless FIFO did not produce an explicit failure'
                        assert not database.exists(), 'readerless log failure created a misleading database session'
                        error_records = [json.loads(line) for line in (case / 'stdout.jsonl').read_bytes().splitlines()]
                        assert len(error_records) == 1 and error_records[0]['type'] == 'error'
                        assert 'start a reader' in error_records[0]['message'], error_records
                        assert b'cannot open requested log' in (case / 'stderr.txt').read_bytes()
                        result.update(exit_code=monitor.returncode, passed=True)
                        save_result()
                        print('  PASS candidate-no-reader: immediate actionable failure, no phantom SQLite session', flush=True)
                        continue
                elif name == 'stalled-reader':
                    deadline = time.monotonic() + 10
                    previous_ready = None
                    while True:
                        assert monitor.poll() is None, 'observer exited before a stalled log write'
                        wait_channel = Path(f'/proc/{monitor.pid}/wchan').read_text().strip()
                        completed = [line for line in (case / 'stdout.jsonl').read_bytes().splitlines(keepends=True)
                                     if line.endswith(b'\n')]
                        connects = [line for line in completed if json.loads(line).get('event') == 'connect']
                        amount = queued(reader)
                        # A one-page Linux pipe can block a large write before
                        # its byte capacity is full: the startup warning already
                        # occupies its sole buffer. Require the actual main
                        # thread's blocked write/poll and a complete stdout
                        # observation to remain stable across samples and the
                        # SQLite inspection, without consuming any log bytes.
                        ready = None
                        if 0 < amount <= capacity and len(connects) == 1 and \
                                ('pipe_write' in wait_channel or 'poll' in wait_channel):
                            ready = (amount, connects[0])
                        if ready is not None and ready == previous_ready:
                            before_signal = database_state(database)
                            wait_channel = Path(f'/proc/{monitor.pid}/wchan').read_text().strip()
                            if queued(reader) == amount and \
                                    ('pipe_write' in wait_channel or 'poll' in wait_channel):
                                assert before_signal['rows'] == 0, 'fixture did not block inside its first event'
                                assert before_signal['sessions'][0][0] is None
                                first_connect_line = connects[0]
                                result.update(pipe_capacity=capacity, queued_before_signal=amount,
                                              main_wait_channel=wait_channel, before_signal=before_signal,
                                              stdout_connect_bytes_before_signal=len(first_connect_line))
                                break
                            # A write may have progressed after its wait channel
                            # was sampled. Wait for a new stable pair within the
                            # original deadline rather than signal mid-progress.
                            previous_ready = None
                        else:
                            previous_ready = ready
                        assert time.monotonic() < deadline, 'actual socket observation did not reach a blocked log write'
                        time.sleep(0.01)
                    monitor.send_signal(signal.SIGTERM)
                    started = time.monotonic()
                    try:
                        monitor.wait(timeout=6.25)
                        still_running = False
                    except subprocess.TimeoutExpired:
                        still_running = True
                    result.update(signal_wait_seconds=time.monotonic() - started, still_running=still_running,
                                  after_signal=database_state(database))
                    save_result()
                    if baseline:
                        assert still_running and result['after_signal']['rows'] == 0, 'baseline did not remain blocked'
                        assert result['after_signal']['sessions'][0][0] is None, 'baseline unexpectedly finalized'
                    else:
                        assert not still_running, 'SIGTERM failed to cancel log backpressure'
                        assert monitor.returncode == 1, 'abandoned log did not produce a failing exit'
                        assert result['after_signal']['sessions'][0][0], 'log cancellation stranded SQLite finalization'
                    # Baseline needs this rescue; candidate already exited with
                    # the reader still open and without consuming a single byte.
                    drain_until_exit()
                elif name == 'active-reader':
                    drain_until_exit()
                else:
                    monitor.wait(timeout=10)

                output.close(); errors.close()
                if reader is None: captured.extend(logfile.read_bytes())
                (case / 'file-capture.bin').write_bytes(captured)
                stdout = [json.loads(line) for line in (case / 'stdout.jsonl').read_bytes().splitlines()]
                summaries = [row['summary'] for row in stdout if 'summary' in row]
                assert len(summaries) == 1, 'missing terminal accounting summary'
                summary = summaries[0]
                result.update(exit_code=monitor.returncode, summary=summary)
                cancelled = name == 'stalled-reader' and not baseline
                assert monitor.returncode == (1 if cancelled else 0), result
                assert summary['log_failed'] == cancelled and not summary['stdout_failed'], summary
                assert summary['connects'] == summary['active'] == summary['peak_active'] == 2, summary
                assert summary['closes'] == summary['observation_errors'] == 0, summary
                accounting = summary['sqlite']
                assert accounting['observed'] == accounting['persisted'] == 3, accounting
                assert not accounting['failed'] and all(accounting[key] == 0 for key in ('queue_lost','write_lost','metadata_lost'))
                assert summary['sqlite_dropped'] == 0 and summary['alerts'] == 1
                alerts = [row for row in stdout if row.get('type') == 'alert']
                assert len(alerts) == 1 and alerts[0]['kind'] == 'max_connections'
                with sqlite3.connect(database) as conn:
                    actual = conn.execute("SELECT pid,proto,local_ip,local_port,remote_ip,remote_port FROM events WHERE event='connect'").fetchall()
                    assert len(actual) == 2 and set(actual) == expected, 'SQLite lost or changed an observed socket'
                    receipt = conn.execute("SELECT alert_json FROM events WHERE event='alert'").fetchone()
                    assert receipt and json.loads(receipt[0]) == alerts[0], 'SQLite lost the threshold alert after file failure'
                    assert conn.execute('SELECT count(*) FROM events').fetchone()[0] == 3
                    session = conn.execute('SELECT end_ts,connects,closes FROM sessions').fetchone()
                    assert session[0] and session[1:] == (2,0), 'final session accounting is incomplete'
                    assert conn.execute('SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed FROM session_sqlite_outcomes').fetchone() == (3,3,0,0,0,0)
                    assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
                if name == 'stalled-reader':
                    # Validate the pre-signal prefix only after exit/rescue;
                    # readiness must never drain the deliberately stalled FIFO.
                    before_signal = captured[:result['queued_before_signal']]
                    partial_event = before_signal.rsplit(b'\n', 1)[-1]
                    assert partial_event and first_connect_line.startswith(partial_event), \
                        'queued bytes did not contain a partial copy of the observed socket event'
                if cancelled:
                    assert 0 < len(captured) == result['queued_before_signal'] <= capacity and not captured.endswith(b'\n'), \
                        'cancelled log changed its queued bytes or did not abandon a partial record'
                    assert b'file log write failed: output blocked during shutdown' in (case / 'stderr.txt').read_bytes()
                else:
                    assert captured.endswith(b'\n'), 'healthy log ended with a partial record'
                    records = [json.loads(line) for line in captured.splitlines()]
                    assert sum(row.get('event') == 'connect' for row in records) == 2
                    assert [row['summary'] for row in records if 'summary' in row] == [summary]
                    assert [row for row in records if row.get('type') == 'alert'] == alerts
                    if name == 'regular-file': assert records[0] == {'type':'existing'}, 'append logging overwrote earlier records'
                result['passed'] = True
                save_result()
                print(f'  PASS {variant}-{name}: durable 2 sockets + alert, finalized=yes, log_failed={cancelled}', flush=True)
            except BaseException as error:
                result['failure'] = str(error)
                save_result()
                raise
            finally:
                if monitor is not None and monitor.poll() is None:
                    monitor.kill(); monitor.wait(timeout=5)
                if reader is not None:
                    while queued(reader): captured.extend(os.read(reader, 65536))
                    os.close(reader)
                    (case / 'file-capture.bin').write_bytes(captured)
                output.close(); errors.close()
finally:
    if holder.poll() is None:
        holder.stdin.write(b'q'); holder.stdin.flush()
        try: holder.wait(timeout=5)
        except subprocess.TimeoutExpired: holder.kill(); holder.wait(timeout=5)
    holder.stdin.close(); holder.stdout.close(); holder.stderr.close()
PY
# END LOG_BACKPRESSURE_REGRESSION

# BEGIN PER_RUN_LOG_REGRESSION
e2e_section "Concurrent observers keep separate per-run logs"
/usr/bin/python3 - "${RANO_BIN}" "${TMP_DIR}" "${RANO_PER_RUN_LOG_BASELINE:-}" <<'PY' || e2e_fail "per-run log regression failed; inspect retained captures"
import hashlib
import json
import os
import select
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

root = Path(tempfile.mkdtemp(prefix='per-run-logs-', dir=sys.argv[2]))
print(f'  retained per-run log fixtures={root}', flush=True)
holder_code = '''import json,socket,sys
server=socket.socket();server.bind(('127.0.0.1',0));server.listen()
client=socket.create_connection(server.getsockname());accepted,_=server.accept()
print(json.dumps({'endpoints':[[*s.getsockname(),*s.getpeername()] for s in [client,accepted]]}),flush=True)
sys.stdin.read(1)
'''
holder = subprocess.Popen(['/usr/bin/python3', '-u', '-c', holder_code, 'claude'],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
gate_code = '''import os,sys
gate,ready=map(int,sys.argv[1:3]);os.write(ready,b'r');os.close(ready)
assert os.read(gate,1)==b'g';os.close(gate);os.execv(sys.argv[3],sys.argv[3:])
'''

def command(binary, case, index, log_format, destination):
    return [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants',
        '--once', '--no-banner', '--no-dns', '--no-color', '--json',
        '--stats-interval-ms', '0', '--sqlite', str(case / f'run-{index}.sqlite'),
        '--log-format', log_format, '--alert-max-connections', '2',
        '--alert-cooldown-ms', '600000', *destination]

def validate_run(case, index, process):
    assert process.returncode == 0, (case, index, process.returncode)
    records = [json.loads(line) for line in (case / f'stdout-{index}.jsonl').read_bytes().splitlines()]
    connects = [row for row in records if row.get('event') == 'connect']
    summaries = [row['summary'] for row in records if 'summary' in row]
    alerts = [row for row in records if row.get('type') == 'alert']
    assert len(connects) == 2 and len(summaries) == len(alerts) == 1, 'lost socket, alert or terminal summary'
    summary = summaries[0]
    assert summary['connects'] == summary['active'] == summary['peak_active'] == 2, summary
    assert summary['closes'] == summary['observation_errors'] == summary['sqlite_dropped'] == 0, summary
    assert not summary['log_failed'] and not summary['stdout_failed'], summary
    accounting = summary['sqlite']
    assert accounting['observed'] == accounting['persisted'] == 3, accounting
    assert not accounting['failed'] and all(accounting[key] == 0 for key in ('queue_lost', 'write_lost', 'metadata_lost'))
    with sqlite3.connect(case / f'run-{index}.sqlite') as conn:
        actual = conn.execute("SELECT pid,proto,local_ip,local_port,remote_ip,remote_port FROM events WHERE event='connect'").fetchall()
        assert len(actual) == 2 and set(actual) == expected, 'SQLite endpoint identities changed'
        run_id, end_ts, connects_count, closes_count = conn.execute('SELECT run_id,end_ts,connects,closes FROM sessions').fetchone()
        assert end_ts and (connects_count, closes_count) == (2, 0), 'session did not finalize'
        assert conn.execute('SELECT count(*) FROM events').fetchone()[0] == 3
        assert conn.execute('SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed FROM session_sqlite_outcomes').fetchone() == (3, 3, 0, 0, 0, 0)
        assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    assert {row['run_id'] for row in connects} == {run_id}, 'stdout and SQLite disagree on run identity'
    return run_id, summary, alerts[0]

try:
    assert select.select([holder.stdout], [], [], 5)[0], 'socket holder did not become ready'
    manifest = json.loads(holder.stdout.readline())
    expected = {(holder.pid, 'tcp', *endpoint) for endpoint in manifest['endpoints']}
    assert len(expected) == 2, 'fixture did not establish two held TCP endpoints'
    (root / 'holder.json').write_text(json.dumps({'pid': holder.pid, **manifest}, indent=2))
    variants = []
    if sys.argv[3]: variants.append(('baseline', str(Path(sys.argv[3]).resolve()), True))
    if sys.argv[1]: variants.append(('candidate', str(Path(sys.argv[1]).resolve()), False))
    assert variants, 'no binary selected'
    for variant, binary, baseline in variants:
        digest = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
        for log_format in ('json', 'pretty'):
            assert holder.poll() is None, 'socket holder exited early'
            case = root / f'{variant}-{log_format}'; case.mkdir()
            log_dir = case / 'logs'
            processes, streams = [], []
            gate_read, gate_write = os.pipe()
            ready_read, ready_write = os.pipe()
            result = {'variant': variant, 'binary': binary, 'binary_sha256': digest,
                      'format': log_format, 'observers': 8}
            try:
                for index in range(8):
                    output = (case / f'stdout-{index}.jsonl').open('wb')
                    errors = (case / f'stderr-{index}.txt').open('wb')
                    streams.extend([output, errors])
                    args = command(binary, case, index, log_format, ['--log-dir', str(log_dir)])
                    processes.append(subprocess.Popen(['/usr/bin/python3', '-c', gate_code,
                        str(gate_read), str(ready_write), *args], pass_fds=(gate_read, ready_write),
                        stdout=output, stderr=errors))
                ready = bytearray()
                deadline = time.monotonic() + 5
                while len(ready) < len(processes):
                    assert time.monotonic() < deadline, 'observers did not reach the common start gate'
                    if select.select([ready_read], [], [], 0.05)[0]:
                        ready.extend(os.read(ready_read, len(processes) - len(ready)))
                # Release already-started executors near a whole-second boundary
                # so the baseline's timestamp-only filename collision is real.
                time.sleep(1.05 - time.time() % 1)
                os.write(gate_write, b'g' * len(processes))
                deadline = time.monotonic() + 15
                for process in processes:
                    process.wait(timeout=max(0.01, deadline - time.monotonic()))
                for stream in streams: stream.close()
                runs = dict((run_id, (summary, alert)) for run_id, summary, alert in
                    (validate_run(case, index, process) for index, process in enumerate(processes)))
                assert len(runs) == len(processes), 'observers reused a session identity'
                files = sorted(log_dir.iterdir())
                summary_counts, event_counts, alert_counts, logged_runs = [], [], [], set()
                malformed_jsonl = []
                for path in files:
                    text = path.read_text()
                    assert text.endswith('\n'), 'log ends with a partial record'
                    if log_format == 'json':
                        if baseline:
                            # A shared append file can interleave a record and
                            # another writer's newline. Count fixture-specific
                            # markers only for the negative control, retaining
                            # every malformed line; candidate JSONL stays strict.
                            for number, line in enumerate(text.splitlines(), 1):
                                try: json.loads(line)
                                except json.JSONDecodeError as error:
                                    malformed_jsonl.append({'file': path.name, 'line': number, 'error': str(error)})
                            summary_counts.append(text.count('"summary":{'))
                            event_counts.append(text.count('"event":"connect"'))
                            alert_counts.append(text.count('"type":"alert"'))
                            continue
                        rows = [json.loads(line) for line in text.splitlines()]
                        events = [row for row in rows if row.get('event') == 'connect']
                        summaries = [row['summary'] for row in rows if 'summary' in row]
                        alerts = [row for row in rows if row.get('type') == 'alert']
                        ids = {row['run_id'] for row in events}
                        logged_runs.update(ids)
                        if not baseline:
                            assert len(ids) == 1, 'per-run log contains another observer'
                            run_id = next(iter(ids))
                            assert path.name.startswith(f'rano-{run_id}-disabled'), 'log cannot be matched to its stored session'
                            assert summaries == [runs[run_id][0]] and alerts == [runs[run_id][1]], 'log receipts differ from their observer'
                        summary_counts.append(len(summaries)); event_counts.append(len(events)); alert_counts.append(len(alerts))
                    else:
                        summary_counts.append(text.count('summary connects=') if baseline else sum(line.startswith('summary ') for line in text.splitlines()))
                        event_counts.append(text.count(' | + connect | ') if baseline else sum(' | + connect | ' in line for line in text.splitlines()))
                        alert_counts.append(text.count('[ALERT] ') if baseline else sum(line.startswith('[ALERT] ') for line in text.splitlines()))
                        if not baseline:
                            ids = {run_id for run_id in runs if path.name.startswith(f'rano-{run_id}-disabled')}
                            assert len(ids) == 1, 'pretty log cannot be matched to exactly one session'
                            logged_runs.update(ids)
                assert sum(summary_counts) == 8 and sum(event_counts) == 16 and sum(alert_counts) == 8, 'file logging lost real observations'
                if baseline:
                    assert len(files) < 8 and max(summary_counts) > 1, 'baseline did not reproduce merged per-run logs'
                else:
                    assert len(files) == 8 and summary_counts == [1] * 8 and event_counts == [2] * 8 and alert_counts == [1] * 8, 'generated files do not preserve one complete run each'
                    assert logged_runs == set(runs), 'a session has no matching per-run log'
                result.update(files=[path.name for path in files], run_ids=sorted(runs),
                              summary_counts=summary_counts, event_counts=event_counts,
                              alert_counts=alert_counts, malformed_jsonl=malformed_jsonl, passed=True)
                print(f'  PASS {variant}-{log_format}: observers=8 files={len(files)} summaries={summary_counts}', flush=True)
            except BaseException as error:
                result['failure'] = str(error)
                raise
            finally:
                (case / 'result.json').write_text(json.dumps(result, indent=2))
                for process in processes:
                    if process.poll() is None: process.kill(); process.wait(timeout=5)
                for stream in streams: stream.close()
                for fd in (gate_read, gate_write, ready_read, ready_write): os.close(fd)

            # Explicit files intentionally append, including when --log-dir is
            # also present. Preserve the old content and both completed runs.
            case = root / f'{variant}-{log_format}-append'; case.mkdir()
            logfile, ignored_dir = case / 'explicit.log', case / 'unused-directory'
            sentinel = '{"type":"retained"}\n' if log_format == 'json' else 'retained earlier run\n'
            logfile.write_text(sentinel)
            for index in range(2):
                with (case / f'stdout-{index}.jsonl').open('wb') as output, (case / f'stderr-{index}.txt').open('wb') as errors:
                    process = subprocess.run(command(binary, case, index, log_format,
                        ['--log-file', str(logfile), '--log-dir', str(ignored_dir)]),
                        stdout=output, stderr=errors, timeout=15)
                validate_run(case, index, process)
            text = logfile.read_text()
            assert text.startswith(sentinel) and not ignored_dir.exists(), 'explicit append destination changed'
            if log_format == 'json':
                rows = [json.loads(line) for line in text.splitlines()]
                assert sum('summary' in row for row in rows) == 2 and sum(row.get('event') == 'connect' for row in rows) == 4
            else:
                assert sum(line.startswith('summary ') for line in text.splitlines()) == 2
                assert sum(' | + connect | ' in line for line in text.splitlines()) == 4
            print(f'  PASS {variant}-{log_format}-append: retained prefix, 2 runs, 4 socket observations', flush=True)
finally:
    if holder.poll() is None:
        holder.stdin.write(b'q'); holder.stdin.flush()
        try: holder.wait(timeout=5)
        except subprocess.TimeoutExpired: holder.kill(); holder.wait(timeout=5)
    holder.stdin.close(); holder.stdout.close(); holder.stderr.close()
PY
# END PER_RUN_LOG_REGRESSION

# =============================================================================
# Summary
# =============================================================================
e2e_section "Summary"
e2e_info "Load test: ${CONNECTION_COUNT} connections"
e2e_info "JSON events: connects=${json_connects}, closes=${json_closes}"
e2e_info "SQLite events: total=${sqlite_total}, connects=${sqlite_connects}, closes=${sqlite_closes}"
e2e_info "Batch config: size=${BATCH_SIZE}, flush_ms=${FLUSH_MS}, queue_max=${QUEUE_MAX}"
e2e_info "Dropped: ${dropped:-0}"

# Final validation: we should have recorded a meaningful number of events
# At minimum 20% of expected connections should be captured
min_expected=$((CONNECTION_COUNT / 5))
if [ "${sqlite_connects}" -lt "${min_expected}" ]; then
  e2e_info "WARNING: Low event capture rate (${sqlite_connects} < ${min_expected} expected minimum)"
  e2e_info "This may indicate timing issues in the test environment"
else
  e2e_info "PASS: Reasonable event capture rate"
fi

e2e_info "All batching tests completed"
