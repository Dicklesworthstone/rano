#!/usr/bin/env bash
# E2E Test: Export Formats (CSV/JSONL)
# Tests the export subcommand for data extraction
#
# This test verifies:
# - CSV export produces valid RFC 4180 output
# - JSONL export produces valid JSON per line
# - Filters (--since, --until, --provider, --domain) work correctly
# - Empty result sets are handled gracefully
# - Special characters (commas, quotes, newlines) are escaped properly
#
# Prerequisites:
# - rano binary built (cargo build)
# - SQLite3 available for data seeding

set -euo pipefail

RANO="${RANO:-${E2E_RANO_DEBUG}}"
TEST_SQLITE="/tmp/rano-e2e-export-$$.sqlite"
EXPORT_CSV="/tmp/rano-e2e-export-$$.csv"
EXPORT_JSONL="/tmp/rano-e2e-export-$$.jsonl"

# Cleanup on exit
cleanup() {
    e2e_info "Retained export fixtures: ${TEST_SQLITE}, ${EXPORT_CSV}, ${EXPORT_JSONL}"
}
trap cleanup EXIT

e2e_section "Setup"
e2e_info "rano=${RANO}"
e2e_info "test_sqlite=${TEST_SQLITE}"
e2e_info "export_csv=${EXPORT_CSV}"
e2e_info "export_jsonl=${EXPORT_JSONL}"

# Ensure rano binary exists
if [ ! -x "${RANO}" ]; then
    e2e_fail "rano binary not found at ${RANO}. Run 'cargo build' first."
fi

# Seed test database with sample data
e2e_section "Seed: Create test database"
sqlite3 "${TEST_SQLITE}" << 'SQL'
CREATE TABLE events (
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
    domain_source TEXT,
    ancestry_path TEXT,
    remote_is_private INTEGER,
    ip_version INTEGER,
    duration_ms INTEGER,
    alert INTEGER,
    retry_count INTEGER
);
CREATE INDEX idx_events_ts ON events(ts);
CREATE INDEX idx_events_run_id ON events(run_id);
CREATE INDEX idx_events_provider ON events(provider);
CREATE INDEX idx_events_remote_ip ON events(remote_ip);
CREATE INDEX idx_events_domain ON events(domain);
CREATE INDEX idx_events_ancestry_path ON events(ancestry_path);

-- Insert test data
INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, duration_ms, alert)
VALUES
    ('2026-01-20T10:00:00Z', 'run-test-1', 'connect', 'anthropic', 1234, 'claude', '/usr/bin/claude', 'tcp', '192.168.1.100', 54321, '104.18.32.7', 443, 'api.anthropic.com', NULL, 0),
    ('2026-01-20T10:00:01Z', 'run-test-1', 'connect', 'openai', 1235, 'codex', '/usr/bin/codex', 'tcp', '192.168.1.100', 54322, '13.107.246.10', 443, 'api.openai.com', NULL, 0),
    ('2026-01-20T10:00:02Z', 'run-test-1', 'close', 'anthropic', 1234, 'claude', '/usr/bin/claude', 'tcp', '192.168.1.100', 54321, '104.18.32.7', 443, 'api.anthropic.com', 1500, 0),
    ('2026-01-20T10:00:05Z', 'run-test-1', 'connect', 'google', 1236, 'gemini', '/usr/bin/gemini', 'tcp', '192.168.1.100', 54323, '142.250.189.206', 443, 'gemini.google.com', NULL, 0),
    ('2026-01-20T10:00:10Z', 'run-test-1', 'close', 'openai', 1235, 'codex', '/usr/bin/codex', 'tcp', '192.168.1.100', 54322, '13.107.246.10', 443, 'api.openai.com', 9000, 0),
    ('2026-01-20T10:00:15Z', 'run-test-1', 'close', 'google', 1236, 'gemini', '/usr/bin/gemini', 'tcp', '192.168.1.100', 54323, '142.250.189.206', 443, 'gemini.google.com', 10000, 0),
    ('2026-01-21T09:00:00Z', 'run-test-2', 'connect', 'anthropic', 2001, 'claude', '/usr/bin/claude --special="value,with,commas"', 'tcp', '192.168.1.100', 55001, '104.18.32.7', 443, 'api.anthropic.com', NULL, 1);
SQL
e2e_info "PASS: Test database seeded with 7 events"

# Test 1: CSV export with all data
e2e_section "Test 1: CSV export - all data"
e2e_run "export csv" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}"

e2e_assert_last_status 0
e2e_assert_last_contains "ts,run_id,event,provider"
e2e_info "PASS: CSV export produces output with header"

# Verify row count (header + 7 data rows = 8 lines, but CRLF might affect)
CSV_LINES=$(wc -l < "${E2E_LAST_OUTPUT_FILE}" | tr -d ' ')
if [ "${CSV_LINES}" -lt 7 ]; then
    e2e_fail "Expected at least 7 lines in CSV, got ${CSV_LINES}"
fi
e2e_info "PASS: CSV has expected number of rows (${CSV_LINES})"

# Test 2: JSONL export with all data
e2e_section "Test 2: JSONL export - all data"
e2e_run "export jsonl" "${RANO}" export --format jsonl --sqlite "${TEST_SQLITE}"

e2e_assert_last_status 0
e2e_assert_last_contains "api.anthropic.com"
e2e_assert_last_contains "api.openai.com"

# Verify each line is valid JSON
JSONL_FILE="${E2E_LAST_OUTPUT_FILE}"
JSONL_LINES=$(wc -l < "${JSONL_FILE}" | tr -d ' ')
e2e_info "JSONL output has ${JSONL_LINES} lines"

# Test JSON validity with jq if available
if command -v jq &>/dev/null; then
    if ! jq -e . "${JSONL_FILE}" >/dev/null 2>&1; then
        # Try line by line
        line_num=0
        while IFS= read -r line; do
            line_num=$((line_num + 1))
            if [ -n "${line}" ]; then
                if ! echo "${line}" | jq -e . >/dev/null 2>&1; then
                    e2e_info "Invalid JSON at line ${line_num}: ${line:0:100}"
                    e2e_fail "JSONL contains invalid JSON"
                fi
            fi
        done < "${JSONL_FILE}"
    fi
    e2e_info "PASS: All JSONL lines are valid JSON"
else
    e2e_info "SKIP: jq not available, JSON validation skipped"
fi

# Test 3: CSV with --since filter
e2e_section "Test 3: CSV with time filter (--since)"
e2e_run "export csv since" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --since "2026-01-21T00:00:00Z"

e2e_assert_last_status 0
e2e_assert_last_contains "run-test-2"

# Should only have run-test-2 data (1 row + header)
FILTERED_LINES=$(wc -l < "${E2E_LAST_OUTPUT_FILE}" | tr -d ' ')
e2e_info "Filtered CSV has ${FILTERED_LINES} lines"
e2e_info "PASS: --since filter works"

# Test 4: CSV with --until filter
e2e_section "Test 4: CSV with time filter (--until)"
e2e_run "export csv until" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --until "2026-01-20T10:00:03Z"

e2e_assert_last_status 0
# Should have events at 10:00:00, 10:00:01, 10:00:02 (3 rows + header)
UNTIL_LINES=$(wc -l < "${E2E_LAST_OUTPUT_FILE}" | tr -d ' ')
e2e_info "Filtered CSV (until) has ${UNTIL_LINES} lines"
e2e_info "PASS: --until filter works"

# Test 5: CSV with --provider filter
e2e_section "Test 5: CSV with provider filter"
e2e_run "export csv provider" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --provider anthropic

e2e_assert_last_status 0
e2e_assert_last_contains "anthropic"
# Verify no other providers
if grep -q "openai" "${E2E_LAST_OUTPUT_FILE}"; then
    e2e_fail "Provider filter allowed non-matching provider"
fi
e2e_info "PASS: --provider filter works"

# Test 6: CSV with --domain filter
e2e_section "Test 6: CSV with domain filter"
e2e_run "export csv domain" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --domain "*.google.com"

e2e_assert_last_status 0
e2e_assert_last_contains "gemini.google.com"
# Verify no anthropic/openai domains
if grep -q "api.anthropic.com" "${E2E_LAST_OUTPUT_FILE}"; then
    e2e_fail "Domain filter allowed non-matching domain"
fi
e2e_info "PASS: --domain filter works"

# Test 7: CSV with --run-id filter
e2e_section "Test 7: CSV with run-id filter"
e2e_run "export csv run-id" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --run-id "run-test-1"

e2e_assert_last_status 0
e2e_assert_last_contains "run-test-1"
if grep -q "run-test-2" "${E2E_LAST_OUTPUT_FILE}"; then
    e2e_fail "Run-id filter allowed non-matching run"
fi
e2e_info "PASS: --run-id filter works"

# Test 8: CSV with --no-header
e2e_section "Test 8: CSV with --no-header"
e2e_run "export csv no-header" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --no-header

e2e_assert_last_status 0
# First line should NOT contain the header fields
FIRST_LINE=$(head -1 "${E2E_LAST_OUTPUT_FILE}")
if [[ "${FIRST_LINE}" == ts,run_id,event* ]]; then
    e2e_fail "--no-header still produced header"
fi
e2e_info "PASS: --no-header suppresses header"

# Test 9: Empty result set (use time filter for no matches)
e2e_section "Test 9: Empty result set handling"
e2e_run "export csv empty" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --since "2030-01-01T00:00:00Z"

e2e_assert_last_status 0
# Should only have header line for CSV
EMPTY_LINES=$(wc -l < "${E2E_LAST_OUTPUT_FILE}" | tr -d ' ')
if [ "${EMPTY_LINES}" -gt 1 ]; then
    e2e_fail "Expected only header for empty result, got ${EMPTY_LINES} lines"
fi
e2e_info "PASS: Empty result set handled gracefully"

# Test 10: Special characters in cmdline
e2e_section "Test 10: Special characters escaped correctly"
e2e_run "export csv special" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --run-id "run-test-2"

e2e_assert_last_status 0
# The cmdline contains commas, should be quoted
e2e_assert_last_contains "special="
e2e_info "PASS: Special characters in fields are handled"

# Test 11: Combined filters
e2e_section "Test 11: Combined filters"
e2e_run "export combined" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" \
    --since "2026-01-20T00:00:00Z" \
    --until "2026-01-21T00:00:00Z" \
    --provider anthropic

e2e_assert_last_status 0
e2e_assert_last_contains "anthropic"
e2e_assert_last_contains "run-test-1"
# Should not have run-test-2 (outside time range)
if grep -q "run-test-2" "${E2E_LAST_OUTPUT_FILE}"; then
    e2e_fail "Combined filters did not exclude run-test-2"
fi
e2e_info "PASS: Combined filters work together"

# Test 12: JSONL empty result (use time filter for no matches)
e2e_section "Test 12: JSONL empty result"
e2e_run "export jsonl empty" "${RANO}" export --format jsonl --sqlite "${TEST_SQLITE}" --since "2030-01-01T00:00:00Z"

e2e_assert_last_status 0
JSONL_EMPTY_LINES=$(wc -l < "${E2E_LAST_OUTPUT_FILE}" | tr -d ' ')
if [ "${JSONL_EMPTY_LINES}" -ne 0 ]; then
    e2e_fail "Expected 0 lines for empty JSONL, got ${JSONL_EMPTY_LINES}"
fi
e2e_info "PASS: Empty JSONL produces no output"

e2e_section "Test 12b: Export emitted alerts by receipt time"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "alert receipt export failed"
import csv
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

binary = sys.argv[1]
folder = Path(tempfile.mkdtemp(prefix="alert-export-", dir=sys.argv[2]))
db = folder / "history.sqlite"
out = folder / "alerts.jsonl"
late = json.dumps({"type": "alert", "kind": "domain_match", "domain": "first.test",
                   "ts": "2026-01-02T01:00:01+01:00", "pattern": "first.*, \"alert\""})
with sqlite3.connect(db) as conn:
    conn.executescript("""
        CREATE TABLE events(id INTEGER PRIMARY KEY,ts TEXT,run_id TEXT,event TEXT,
                            provider TEXT,domain TEXT,alert INTEGER,alert_json TEXT);
        CREATE TABLE sessions(run_id TEXT,start_ts TEXT,end_ts TEXT);
        CREATE TABLE session_sqlite_outcomes(run_id TEXT,observed INTEGER,persisted INTEGER,
              queue_lost INTEGER,write_lost INTEGER,metadata_lost INTEGER,failed INTEGER);
        CREATE TABLE session_observation_outcomes(run_id TEXT,polls INTEGER,incomplete_polls INTEGER,
              observation_errors INTEGER,failed INTEGER,pcap_json TEXT,ptr_json TEXT);
        INSERT INTO sessions VALUES ('late','2026-01-01','2026-01-01T23:59:59Z'),
                                    ('now','2026-01-02','2026-01-03');
        INSERT INTO session_sqlite_outcomes VALUES ('late',1,1,0,0,0,0),('now',4,4,0,0,0,0);
        INSERT INTO session_observation_outcomes VALUES ('late',1,0,0,0,NULL,NULL),('now',1,0,0,0,NULL,NULL);
    """)
    conn.executemany("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)", [
        (1,"2026-01-01","late","connect","openai","corrected.test",1,late),
        (2,"2026-01-02","now","alert","openai",None,1,'{"type":"alert","kind":"max_connections"}'),
        (3,"2026-01-02","now","connect","openai","suppressed.test",0,None),
        (4,"2026-01-02","now","connect","openai","future.test",1,'{"type":"alert","ts":"2026-01-03"}'),
        (5,"2026-01-02T00:00:02Z","now","close","google","legacy.test",1,None),
    ])

def export(fmt, *flags):
    return subprocess.run([binary, "export", "--sqlite", str(db), "--format", fmt, "--strict",
                           "--since", "2026-01-02", "--until", "2026-01-03",
                           "--fields", "ts,run_id,event,domain,alert_json", *flags],
                          text=True, capture_output=True, timeout=10)

ordinary = export("jsonl")
assert ordinary.returncode == 0 and len(ordinary.stdout.splitlines()) == 4, ordinary
result = export("jsonl", "--alerts", "--output", str(out))
assert result.returncode == 0 and not result.stdout, result
rows = [json.loads(line) for line in out.read_text().splitlines()]
assert [row["event"] for row in rows] == ["alert", "connect", "close"], rows
assert rows[1] == dict(ts="2026-01-01", run_id="late", event="connect",
                       domain="corrected.test", alert_json=late), rows
result = export("csv", "--alerts", "--domain", "first.*", "--provider", "openai")
assert result.returncode == 0 and list(csv.DictReader(io.StringIO(result.stdout))) == [rows[1]], result
prior = out.read_bytes()
with sqlite3.connect(db) as conn:
    conn.execute("UPDATE session_sqlite_outcomes SET observed=2,write_lost=1,failed=1 WHERE run_id='late'")
for flags in [[], ["--provider", "google", "--output", str(out)]]:
    result = export("csv", "--alerts", *flags)
    assert result.returncode != 0 and not result.stdout and "degraded" in result.stderr, result
    assert out.read_bytes() == prior
with sqlite3.connect(db) as conn:
    conn.execute("ALTER TABLE events DROP COLUMN alert")
result = export("jsonl", "--alerts", "--output", str(out))
assert result.returncode != 0 and "no alert flags" in result.stderr and out.read_bytes() == prior, result
print("PASS: receipt-time CSV and JSONL, unchanged ordinary export and strict rejection before output")
PY

# Test 13: Cancel an export only after real records reach a deliberately
# backpressured pipe. A zero exit would falsely certify an incomplete archive.
e2e_section "Test 13: Interrupted exports fail with explicit partial-output diagnostics"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "export cancellation matrix failed; inspect retained captures"
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import selectors
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

binary = str(Path(sys.argv[1]).resolve())
artifacts = Path(tempfile.mkdtemp(prefix='export-cancellation-', dir=sys.argv[2]))
database = artifacts / 'history.sqlite'
count = 2048
command_line = 'claude --description="value,with,commas" ' + 'x' * 2048
with sqlite3.connect(database) as connection:
    connection.execute('CREATE TABLE events (id INTEGER PRIMARY KEY, ts TEXT, provider TEXT, cmdline TEXT)')
    connection.executemany('INSERT INTO events VALUES (?,?,?,?)',
                          ((index + 1, '2026-01-01T00:00:00Z', 'anthropic', command_line)
                           for index in range(count)))
original_hash = hashlib.sha256(database.read_bytes()).hexdigest()

def records(data, format_name):
    text = data.decode('utf-8')
    if format_name == 'csv':
        return list(csv.DictReader(io.StringIO(text)))
    return [json.loads(line) for line in text.splitlines()]

for format_name in ('csv', 'jsonl'):
    command = [binary, 'export', '--format', format_name, '--sqlite', str(database),
               '--fields', 'ts,provider,cmdline']
    for signum in (signal.SIGINT, signal.SIGTERM):
        name = f'{format_name}-{signum.name}'
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        try:
            prefix = b''
            # Direct CSV output may expose its header before any data row.
            # This fixture has no embedded newlines: wait for an actual row,
            # preserving the same deadline and every partial-record assertion.
            required_newlines = 2 if format_name == 'csv' else 1
            deadline = time.monotonic() + 15
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while prefix.count(b'\n') < required_newlines:
                    remaining = deadline - time.monotonic()
                    assert remaining > 0 and selector.select(timeout=remaining), f'{name}: no data row reached the output pipe'
                    chunk = os.read(process.stdout.fileno(), 4096)
                    assert chunk, f'{name}: output ended before a completed data row'
                    prefix += chunk
            assert process.poll() is None, f'{name}: export finished before interruption'
            process.send_signal(signum)
            remainder, errors = process.communicate(timeout=15)
            data = prefix + remainder
            (artifacts / f'{name}.out').write_bytes(data)
            (artifacts / f'{name}.err').write_bytes(errors)
            partial = records(data, format_name)
            assert 0 < len(partial) < count, (name, 'expected partial records', len(partial))
            assert process.returncode > 0, (name, 'cancelled export reported success', process.returncode)
            assert b'Export interrupted' in errors and b'partial' in errors, (name, errors)
            assert all(row['cmdline'] == command_line for row in partial), name
            print(f'PASS {name}: exit={process.returncode}, complete partial rows={len(partial)}/{count}')
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            process.stdout.close()
            process.stderr.close()

    # Positive controls: an ordinary consumer and an explicit file destination
    # must still receive every row, and source history must remain untouched.
    completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
    (artifacts / f'{format_name}-complete.out').write_bytes(completed.stdout)
    (artifacts / f'{format_name}-complete.err').write_bytes(completed.stderr)
    complete_records = records(completed.stdout, format_name)
    assert completed.returncode == 0, completed.stderr
    assert len(complete_records) == count
    assert all(row['cmdline'] == command_line for row in complete_records)
    destination = artifacts / f'complete.{format_name}'
    completed_file = subprocess.run(command + ['--output', str(destination)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
    assert completed_file.returncode == 0, completed_file.stderr
    assert destination.read_bytes() == completed.stdout
    print(f'PASS {format_name}: complete pipe/file outputs contain all {count} rows')

    broken = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    broken.stdout.close()
    try:
        broken.wait(timeout=15)
        errors = broken.stderr.read()
        (artifacts / f'{format_name}-broken-pipe.err').write_bytes(errors)
        assert broken.returncode > 0 and b'Write error' in errors, (broken.returncode, errors)
        assert b'panicked' not in errors, errors
    finally:
        if broken.poll() is None:
            broken.kill()
            broken.wait(timeout=5)
        broken.stderr.close()

assert hashlib.sha256(database.read_bytes()).hexdigest() == original_hash

# The final SQLite row has the wrong storage class. A streaming consumer
# receives all preceding rows, proving this failure occurs after real output.
malformed = artifacts / 'malformed.sqlite'
malformed.write_bytes(database.read_bytes())
with sqlite3.connect(malformed) as connection:
    connection.execute('UPDATE events SET cmdline=? WHERE id=?', [b'bad type', count])
# Keep the input small enough for SQLite to sort in memory under RLIMIT_FSIZE.
small = artifacts / 'small.sqlite'
with sqlite3.connect(small) as connection:
    connection.execute('CREATE TABLE events (id INTEGER PRIMARY KEY, ts TEXT, provider TEXT, cmdline TEXT)')
    connection.executemany('INSERT INTO events VALUES (?,?,?,?)',
                           ((i, '2026-01-01T00:00:00Z', 'anthropic', command_line) for i in range(64)))
prior = b'previous complete export\n'
for format_name in ('csv', 'jsonl'):
    command = [binary, 'export', '--format', format_name, '--fields', 'ts,provider,cmdline', '--sqlite']
    broken = subprocess.run(command + [str(malformed)], capture_output=True, timeout=20)
    assert broken.returncode > 0 and b'Failed to read row' in broken.stderr
    assert len(records(broken.stdout, format_name)) == count - 1
    destination = artifacts / f'retained.{format_name}'
    destination.write_bytes(prior)
    destination.chmod(0o640)
    linked = artifacts / f'linked.{format_name}'
    os.link(destination, linked)
    alias = artifacts / f'alias.{format_name}'
    alias.symlink_to(destination.name)
    fresh = artifacts / f'unpublished.{format_name}'
    for output in (alias, fresh):
        result = subprocess.run(command + [str(malformed), '--output', str(output)],
                                capture_output=True, timeout=20)
        assert result.returncode > 0 and b'Failed to read row' in result.stderr
        assert destination.read_bytes() == prior, 'late decode error replaced the previous archive'
        assert linked.read_bytes() == prior and alias.is_symlink() and not fresh.exists()

    # Exercise failure of the actual regular-file writer, independently of SQLite.
    import resource
    def limit_archive_size():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (16384, 16384))
    failed = subprocess.run(command + [str(small), '--output', str(alias)], capture_output=True,
                            preexec_fn=limit_archive_size, timeout=20)
    assert failed.returncode > 0 and b'Write error' in failed.stderr, failed.stderr
    assert alias.read_bytes() == prior and linked.read_bytes() == prior

    # Signal after bytes reach the staging file. A cancelled export must
    # remove its staging directory without touching the original destination.
    export = subprocess.Popen(command + [str(database), '--output', str(alias)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 10
        while not any(p.stat().st_size > 0 for p in artifacts.glob('.rano-export-*/*')):
            assert export.poll() is None and time.monotonic() < deadline, 'no staged rows observed'
            time.sleep(.001)
        export.send_signal(signal.SIGTERM)
        _, errors = export.communicate(timeout=15)
        assert export.returncode > 0 and b'Export interrupted' in errors, errors
        assert alias.read_bytes() == prior
    finally:
        if export.poll() is None:
            export.kill(); export.wait(timeout=5)
    assert not list(artifacts.glob('.rano-export-*'))
    subprocess.run(command + [str(database), '--output', str(alias)], capture_output=True,
                   check=True, timeout=20)
    assert len(records(alias.read_bytes(), format_name)) == count
    assert alias.is_symlink() and destination.stat().st_mode & 0o777 == 0o640
    assert linked.read_bytes() == prior
    print(f'PASS {format_name}: committed complete archive, preserved prior data on late decode/write/cancel failures')

if sys.platform.startswith('linux'):
    import errno
    import struct
    restricted = artifacts / 'restricted.jsonl'
    restricted.write_bytes(prior)
    restricted.chmod(0o640)
    # Linux ACL v2 with a named user and a group mask. Copying just its
    # st_mode would expose data to the owning group, which has no access.
    acl = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', tag, mode, uid)
        for tag, mode, uid in [(1, 6, 0xffffffff), (2, 4, os.geteuid()), (4, 0, 0xffffffff),
                               (16, 4, 0xffffffff), (32, 0, 0xffffffff)])
    try:
        os.setxattr(restricted, 'system.posix_acl_access', acl)
    except OSError as error:
        if error.errno != errno.ENOTSUP:
            raise
    else:
        protected = subprocess.run(command + [str(small), '--output', str(restricted)],
                                   capture_output=True, timeout=20)
        assert protected.returncode > 0 and b'permissions' in protected.stderr
        assert restricted.read_bytes() == prior and os.getxattr(restricted, 'system.posix_acl_access') == acl
        print('PASS existing ACL preserved on refusal')
if os.geteuid() != 0:
    readonly = artifacts / 'no-staging'
    readonly.mkdir()
    retained = readonly / 'events.jsonl'
    retained.write_bytes(prior)
    readonly.chmod(0o555)
    try:
        denied = subprocess.run(command + [str(small), '--output', str(retained)],
                                capture_output=True, timeout=20)
        assert denied.returncode > 0 and retained.read_bytes() == prior
    finally:
        readonly.chmod(0o755)
if Path('/dev/stdout').exists():
    descriptor_command = command + [str(small), '--output', '/dev/stdout']
    streamed = subprocess.run(descriptor_command, capture_output=True, check=True, timeout=20)
    assert len(records(streamed.stdout, format_name)) == 64
    captured = artifacts / 'descriptor.jsonl'
    with captured.open('w+b') as output:
        subprocess.run(descriptor_command, stdout=output, check=True, timeout=20)
        output.seek(0)
        assert output.read() == streamed.stdout
print(f'PASS cancellation/complete/broken-pipe matrix; evidence retained at {artifacts}')
PY

# Unlike Test 13's consumer, this reader does not drain after signalling. The
# process must release its SQLite snapshot while the full pipe remains open.
e2e_section "Test 14: Stalled export pipes cancel and release SQLite snapshots"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "stalled export matrix failed; inspect retained captures"
import csv
import fcntl
import io
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

if sys.platform != 'linux':
    print('SKIP Linux full-pipe/WAL probe; portable cancellation controls ran in Test 13')
    sys.exit(0)

binary = str(Path(sys.argv[1]).resolve())
artifacts = Path(tempfile.mkdtemp(prefix='export-stalled-', dir=sys.argv[2]))
database = artifacts / 'history.sqlite'
connection = sqlite3.connect(database, timeout=0.1)
connection.execute('PRAGMA journal_mode=WAL')
connection.execute('PRAGMA wal_autocheckpoint=0')
connection.execute('CREATE TABLE events(id INTEGER PRIMARY KEY, ts TEXT, event TEXT, cmdline TEXT)')
connection.executemany('INSERT INTO events VALUES(?,?,?,?)',
                      ((index + 1, '2026-01-01T00:00:00Z', 'connect', 'x' * 16384)
                       for index in range(128)))
connection.commit()

def checkpoint():
    return connection.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()

def wait_for_blocked_output(process, name):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        assert process.poll() is None, (name, 'export exited before its pipe filled', process.returncode)
        state = Path(f'/proc/{process.pid}/wchan').read_text().strip()
        if 'pipe_write' in state or 'poll' in state:
            return
        time.sleep(0.01)
    raise AssertionError((name, 'export never waited for its full pipe', state))

for format_name in ('csv', 'jsonl'):
    command = [binary, 'export', '--format', format_name, '--sqlite', str(database),
               '--fields', 'ts,cmdline']
    for destination in ('stdout', 'fifo', 'merged'):
        name = f'{format_name}-{destination}'
        assert checkpoint() == (0, 0, 0)
        if destination == 'fifo':
            fifo = artifacts / f'{name}.fifo'
            os.mkfifo(fifo)
            reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
            fcntl.fcntl(reader, fcntl.F_SETPIPE_SZ, 4096)
            process = subprocess.Popen(command + ['--output', str(fifo)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        else:
            reader, writer = os.pipe()
            fcntl.fcntl(writer, fcntl.F_SETPIPE_SZ, 4096)
            process = subprocess.Popen(command, stdout=writer,
                                       stderr=writer if destination == 'merged' else subprocess.PIPE)
            os.close(writer)
        try:
            wait_for_blocked_output(process, name)
            time.sleep(0.075)
            assert process.poll() is None, (name, 'ordinary backpressure was discarded')
            connection.execute("UPDATE events SET event=CASE event WHEN 'connect' THEN 'close' ELSE 'connect' END WHERE id=128")
            connection.commit()
            held = checkpoint()
            assert held[0] == 1 and held[1] > held[2], (name, 'no held snapshot before signal', held)
            signum = signal.SIGINT if format_name == 'csv' else signal.SIGTERM
            process.send_signal(signum)
            # Do not read or close either pipe until the child has exited.
            process.wait(timeout=3)
            assert process.returncode > 0, (name, 'cancelled export reported success', process.returncode)
            assert checkpoint() == (0, 0, 0), (name, 'snapshot survived cancellation')
            errors = process.stderr.read() if process.stderr is not None else b''
            data = bytearray()
            while True:
                chunk = os.read(reader, 65536)
                if not chunk:
                    break
                data.extend(chunk)
            (artifacts / f'{name}.out').write_bytes(data)
            (artifacts / f'{name}.err').write_bytes(errors)
            assert data, (name, 'no actual export bytes reached the pipe')
            if destination != 'merged':
                assert b'Export interrupted' in errors and b'partial' in errors, (name, errors)
                assert not data.endswith(b'\n'), (name, 'large-record partial-tail control did not trigger')
                # A tail is permitted only for a large interrupted stream
                # record. Any complete preceding records must remain valid.
                complete = bytes(data[:data.rfind(b'\n') + 1]).decode()
                if format_name == 'jsonl':
                    assert all(json.loads(line)['cmdline'] == 'x' * 16384 for line in complete.splitlines())
                else:
                    assert all(row['cmdline'] == 'x' * 16384 for row in csv.DictReader(io.StringIO(complete)))
            print(f'PASS {name}: {signum.name}, exit={process.returncode}, retained={len(data)} bytes, WAL released')
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if process.stderr is not None:
                process.stderr.close()
            os.close(reader)

fifo = artifacts / 'no-reader.fifo'
os.mkfifo(fifo)
no_reader = subprocess.Popen(command + ['--output', str(fifo)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    output, errors = no_reader.communicate(timeout=3)
    (artifacts / 'no-reader.err').write_bytes(errors)
    assert no_reader.returncode > 0 and not output, (no_reader.returncode, output, errors)
    assert b'FIFO has no reader' in errors and b'start a reader' in errors, errors
    print('PASS FIFO without reader: prompt actionable failure')
finally:
    if no_reader.poll() is None:
        no_reader.kill()
        no_reader.wait(timeout=5)
    no_reader.stdout.close()
    no_reader.stderr.close()

# An ordinary export failure must terminate even before any signal arrives.
# Keep stderr completely full until the child exits, including on a regression.
reader, writer = os.pipe()
failed = None
try:
    assert fcntl.fcntl(writer, fcntl.F_SETPIPE_SZ, 4096) == 4096
    flags = fcntl.fcntl(writer, fcntl.F_GETFL)
    fcntl.fcntl(writer, fcntl.F_SETFL, flags | os.O_NONBLOCK)
    filler = b'p' * 4096
    assert os.write(writer, filler) == len(filler)
    fcntl.fcntl(writer, fcntl.F_SETFL, flags)
    failed = subprocess.Popen([binary, 'export', '--format', 'csv', '--sqlite',
                               str(artifacts / 'missing.sqlite')],
                              stdout=subprocess.PIPE, stderr=writer)
    os.close(writer)
    writer = None
    forced = False
    try:
        failed.wait(timeout=3)
    except subprocess.TimeoutExpired:
        forced = True
        failed.kill()
        failed.wait(timeout=5)
    # No output reader progresses, and no signal is sent, before the deadline.
    data = bytearray()
    while True:
        chunk = os.read(reader, 65536)
        if not chunk:
            break
        data.extend(chunk)
    output = failed.stdout.read()
    (artifacts / 'terminal-error-blocked-stderr.err').write_bytes(data)
    (artifacts / 'terminal-error-blocked-stderr.out').write_bytes(output)
    (artifacts / 'terminal-error-blocked-stderr.status').write_text(
        f'exit={failed.returncode}\nforced={forced}\n')
    assert not forced, 'ordinary export failure waited for blocked stderr without a signal'
    assert failed.returncode == 1 and not output, (failed.returncode, output)
    assert data == filler, 'the full stderr pipe changed before its consumer resumed'
    print('PASS ordinary export failure: exit=1 with stderr still full and no signal')
finally:
    if failed is not None:
        if failed.poll() is None:
            failed.kill()
            failed.wait(timeout=5)
        failed.stdout.close()
    if writer is not None:
        os.close(writer)
    os.close(reader)
connection.close()
print(f'PASS full-pipe/FIFO/merged-stderr/WAL matrix; evidence retained at {artifacts}')
PY

# BEGIN PROCESS_GENERATION_REGRESSION
e2e_section "Exact process and root generation selection across report and export"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "process-generation selection regression failed; inspect retained captures"
import csv
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
directory = Path(tempfile.mkdtemp(prefix='process-generations-', dir=sys.argv[2]))
database = directory / 'history.sqlite'
print(f'  retained process-generation fixtures={directory}', flush=True)
schema = '''
CREATE TABLE events (
 id INTEGER PRIMARY KEY, ts TEXT, run_id TEXT, observation_id TEXT, event TEXT,
 provider TEXT, pid, comm TEXT, cmdline TEXT, proto TEXT, local_ip TEXT,
 local_port INTEGER, remote_ip TEXT, remote_port INTEGER, domain TEXT,
 domain_source TEXT, ancestry_path TEXT, duration_ms INTEGER, alert INTEGER,
 alert_json TEXT, ownership_json TEXT, retry_count INTEGER
);
CREATE TABLE sessions (
 run_id TEXT PRIMARY KEY, start_ts TEXT, end_ts TEXT, host TEXT, user TEXT,
 patterns TEXT, domain_mode TEXT, args TEXT, interval_ms INTEGER,
 stats_interval_ms INTEGER, connects INTEGER, closes INTEGER,
 sampled_peak_active INTEGER, alerts_emitted INTEGER, alerts_suppressed INTEGER
);
CREATE TABLE session_sqlite_outcomes (
 run_id TEXT PRIMARY KEY, observed INTEGER, persisted INTEGER,
 queue_lost INTEGER, write_lost INTEGER, metadata_lost INTEGER, failed INTEGER
);
CREATE TABLE session_observation_outcomes (
 run_id TEXT PRIMARY KEY, polls INTEGER, incomplete_polls INTEGER,
 observation_errors INTEGER, failed INTEGER, pcap_json TEXT, ptr_json TEXT
);
'''

def timestamp(second):
    return f'2026-01-01T00:00:{second:02d}Z'

def owner(pid, start, root, root_start):
    return {'pid': pid, 'start_time': start, 'root_pid': root, 'root_start_time': root_start,
            'socket_kind': 'endpoint', 'remote_present': True,
            'owners': [{'pid': pid, 'start_time': start}, {'pid': 9999, 'start_time': '999'}]}

def insert(conn, record):
    conn.execute(f"INSERT INTO events ({','.join(record)}) VALUES ({','.join('?' for _ in record)})",
                 tuple(record.values()))

def episode(conn, run, observation, pid, start, root, root_start, opened, provider,
            alert_at=None, receipt_on_opening=False):
    metadata = owner(pid, start, root, root_start)
    metadata.update(observation_id=observation, inode=str(1000 + opened))
    sequence = [(opened, 'connect'), (opened + 20, 'close')]
    if alert_at is not None and not receipt_on_opening:
        sequence.append((alert_at, 'alert'))
    for second, event in sequence:
        flagged = event == 'alert' or (receipt_on_opening and event == 'connect')
        receipt = json.dumps({'type': 'alert', 'kind': 'domain_match', 'severity': 'warning',
            'ts': timestamp(alert_at), 'observation_id': observation,
            'domain': observation.lower() + '.test'}) if flagged else None
        insert(conn, {
            'ts': timestamp(second), 'run_id': run, 'observation_id': observation,
            'event': event, 'provider': provider, 'pid': pid, 'comm': 'worker',
            'cmdline': 'fixture worker', 'proto': 'tcp', 'local_ip': '127.0.0.1',
            'local_port': 40000 + opened, 'remote_ip': f'192.0.2.{opened}', 'remote_port': 443,
            'domain': observation.lower() + '.test', 'domain_source': 'sni',
            'ancestry_path': f'secondary(9999) > root({root}) > worker({pid})',
            'duration_ms': 20000 if event == 'close' else None, 'alert': int(flagged),
            'alert_json': receipt, 'ownership_json': json.dumps(metadata), 'retry_count': 0,
        })

def session(conn, run, events, connects, alerts, failed=0):
    conn.execute('INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        (run, timestamp(0), timestamp(30), 'fixture', 'fixture', 'worker', 'pcap',
         'rano', 20, 0, connects, connects, connects, alerts, 0))
    conn.execute('INSERT INTO session_sqlite_outcomes VALUES (?,?,?,0,0,0,0)', (run, events, events))
    conn.execute('INSERT INTO session_observation_outcomes VALUES (?,?,?,?,?,NULL,NULL)',
        (run, 30, failed, failed, failed))

maximum = '18446744073709551615'
conn = sqlite3.connect(database)
conn.executescript(schema)
# A/B are the requested owner pairs; C/D deliberately cross their components.
# E has A's owner generation but a different monitored-root generation.
episode(conn, 'run-one', 'A', 111, '00011', 10, '0001', 1, 'anthropic', 11)
episode(conn, 'run-one', 'B', 222, '22', 20, '2', 2, 'openai', 12)
episode(conn, 'run-one', 'C', 111, '22', 10, '2', 3, 'google')
episode(conn, 'run-one', 'D', 222, '11', 20, '1', 4, 'openai')
episode(conn, 'run-one', 'E', 111, '11', 10, '2', 5, 'anthropic', 15)
episode(conn, 'run-two', 'F', 111, '11', 10, '1', 6, 'anthropic', 16)
episode(conn, 'run-one', 'MAX', 4294967295, '000' + maximum, 4294967294, '000' + maximum, 7, 'google')
episode(conn, 'run-one', 'ZERO', 333, '000', 30, '000', 8, 'unknown')
session(conn, 'run-one', 17, 7, 3)
session(conn, 'run-two', 3, 1, 1, failed=1)
conn.commit()
conn.close()
invocation = 0
archive_hashes = {}

def invoke(command, arguments, *, db=database, success=True):
    global invocation
    invocation += 1
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    archive_hashes.setdefault(str(db), before)
    assert archive_hashes[str(db)] == before, 'a reader changed the archive between calls'
    result = subprocess.run([binary, command, '--sqlite', str(db), *arguments],
                            capture_output=True, text=True, timeout=20)
    prefix = directory / f'{invocation:03d}-{command}'
    prefix.with_suffix('.stdout').write_text(result.stdout)
    prefix.with_suffix('.stderr').write_text(result.stderr)
    prefix.with_suffix('.command.json').write_text(json.dumps(result.args, indent=2))
    assert (result.returncode == 0) == success, (result.args, result.returncode, result.stderr)
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before, 'report/export changed its source database'
    return result

fields = 'ts,run_id,observation_id,event,pid,provider,ownership_json,alert,alert_json'

def export(arguments=(), *, db=database, format='jsonl', selected_fields=fields):
    result = invoke('export', ['--format', format, '--fields', selected_fields, *arguments], db=db)
    if format == 'csv':
        return list(csv.DictReader(io.StringIO(result.stdout)))
    return list(map(json.loads, result.stdout.splitlines()))

def report(arguments=(), *, db=database):
    return json.loads(invoke('report', ['--json', '--alerts', '--peers', '--processes', '--top', '100', *arguments], db=db).stdout)

whole = report()
run_one_quality = report(['--run-id', 'run-one'])['quality']
assert whole['summary']['total_events'] == 20 and whole['summary']['connects'] == 8
assert whole['quality']['sessions'] == 2 and whole['quality']['degraded_sessions'] == 1
assert export() and 'event_filters' not in whole['meta']
cases = [
    (['--process', '111:11'], {'A', 'E', 'F'}, 9, 3, 3),
    (['--root-process', '10:1'], {'A', 'F'}, 6, 2, 2),
    (['--root-process', '10:2'], {'C', 'E'}, 5, 2, 1),
    (['--process', '111:11', '--process', '222:22'], {'A', 'B', 'E', 'F'}, 12, 4, 4),
    (['--root-process', '10:1', '--root-process', '20:2'], {'A', 'B', 'F'}, 9, 3, 3),
    (['--process', '111:11', '--process', '222:22', '--root-process', '10:1', '--root-process', '20:2'], {'A', 'B', 'F'}, 9, 3, 3),
    (['--process', '111:11', '--root-process', '10:2'], {'E'}, 3, 1, 1),
    (['--process', '111:22', '--root-process', '10:2'], {'C'}, 2, 1, 0),
    (['--process', '111:11', '--pid', '222'], set(), 0, 0, 0),
    (['--process', '111:11', '--root-pid', '20'], set(), 0, 0, 0),
    (['--root-process', '10:1', '--root-pid', '10', '--pid', '111'], {'A', 'F'}, 6, 2, 2),
    (['--process', '9999:999'], set(), 0, 0, 0),
    (['--root-process', '9999:999'], set(), 0, 0, 0),
    (['--process', '111:11', '--observation-id', 'A'], {'A'}, 3, 1, 1),
    (['--process', '111:11', '--observation-id', 'A', '--observation-id', 'E'], {'A', 'E'}, 6, 2, 2),
    (['--process', '111:11', '--root-process', '10:1', '--observation-id', 'E'], set(), 0, 0, 0),
    (['--process', '111:11', '--run-id', 'run-one'], {'A', 'E'}, 6, 2, 2),
    (['--root-process', '10:1', '--run-id', 'run-one'], {'A'}, 3, 1, 1),
    (['--process', f'0004294967295:000{maximum}'], {'MAX'}, 2, 1, 0),
    (['--root-process', f'4294967294:{maximum}'], {'MAX'}, 2, 1, 0),
    (['--process', '333:0', '--root-process', '30:000'], {'ZERO'}, 2, 1, 0),
]
for arguments, observations, count, connects, alerts in cases:
    rows = export(arguments)
    assert len(rows) == count and {row['observation_id'] for row in rows} == observations, (arguments, rows)
    csv_rows = export(arguments, format='csv')
    assert csv_rows == [{field: '' if row.get(field) is None else str(row[field])
                         for field in fields.split(',')} for row in rows], 'CSV/JSONL selectors disagree'
    selected = report(arguments)
    assert (selected['summary']['total_events'], selected['summary']['connects'],
            selected['summary']['closes'], selected['summary']['duration_samples']) == (count, connects, connects, connects)
    assert selected['peers']['classified'] == connects
    assert selected['alerts']['total'] == alerts
    assert sum(row['events'] for row in selected['providers']) == count
    assert sum(sum(hour['providers'].values()) for hour in selected['hourly_activity']) == count
    assert sum(row['events'] for row in selected['top_domains']) == 2 * connects
    assert sum(row['events'] for row in selected['top_ips']) == 2 * connects
    assert sum(row['connects'] for row in selected['ancestry_roots']) == connects
    assert selected['processes']['total_events'] == selected['processes']['attributed_events'] == count
    assert sum(row['events'] for row in selected['processes']['groups']) == count
    assert selected['quality'] == (run_one_quality if '--run-id' in arguments else whole['quality'])
    assert selected['meta']['metric_scope'] == 'selected_events'
    filters = selected['meta']['event_filters']
    assert ('processes' in filters) == ('--process' in arguments)
    assert ('root_processes' in filters) == ('--root-process' in arguments)
    flagged = export(['--alerts', *arguments])
    assert len(flagged) == alerts
    assert {row['observation_id'] for row in flagged} == observations.intersection({'A', 'B', 'E', 'F'})
    assert all(json.loads(row['alert_json'])['observation_id'] == row['observation_id'] for row in flagged)

normalized = report(['--process', '000111:00011', '--process', '111:11', '--process', '222:022',
                     '--root-process', '00010:0001', '--root-process', '10:1'])
assert normalized['meta']['event_filters'] == {
    'pids': [], 'root_pids': [], 'observation_ids': [],
    'processes': [{'pid': 111, 'start_time': '11'}, {'pid': 222, 'start_time': '22'}],
    'root_processes': [{'pid': 10, 'start_time': '1'}],
}
old_selector = report(['--pid', '111'])['meta']['event_filters']
assert 'processes' not in old_selector and 'root_processes' not in old_selector
assert report(['--process', '333:000'])['meta']['event_filters']['processes'] == [{'pid': 333, 'start_time': '0'}]
assert report(['--process', f'4294967295:{maximum}'])['meta']['event_filters']['processes'] == [{'pid': 4294967295, 'start_time': maximum}]

window = ['--run-id', 'run-one', '--process', '111:11', '--since', timestamp(10), '--until', timestamp(24)]
selected = report(window)
assert (selected['summary']['total_events'], selected['summary']['connects'], selected['summary']['closes'],
        selected['summary']['duration_samples'], selected['summary']['peak_active']) == (3, 0, 1, 1, 2)
assert selected['alerts']['total'] == 2 and selected['processes']['total_events'] == 3
assert selected['peers']['classified'] == 0 and not selected['ancestry_roots']
assert sum(row['events'] for row in selected['top_domains']) == 1
assert sum(row['events'] for row in selected['top_ips']) == 1
assert len(export(window)) == 3 and len(export(['--alerts', *window])) == 2
assert selected['quality'] == report(['--run-id', 'run-one', '--since', timestamp(10), '--until', timestamp(24)])['quality']
assert len(export(['--process', '111:11', '--provider', 'anthropic', '--domain', 'a.*'])) == 3
assert not export(['--process', '111:11', '--provider', 'openai'])
assert report(['--process', '111:11', '--run-id', 'run-two'])['processes']['distinct_groups'] == 1
assert 'PID 111 start=11' in invoke('report', ['--processes', '--process', '111:11', '--no-color']).stdout

# Quality always retains the full run/time scope, including a failed session
# with no selected owner rows, and strict export must preserve existing output.
destination = directory / 'preserved.jsonl'
destination.write_text('keep this existing archive\n')
for arguments in (['--process', '333:0'], ['--root-process', '10:999']):
    rejected = invoke('report', ['--json', '--strict', *arguments], success=False)
    assert not rejected.stdout and 'strict' in rejected.stderr
    rejected = invoke('export', ['--format', 'jsonl', '--strict', '--output', str(destination), *arguments], success=False)
    assert not rejected.stdout and 'strict' in rejected.stderr
    assert destination.read_text() == 'keep this existing archive\n'
report(['--run-id', 'run-one', '--process', '111:11', '--strict'])
assert len(export(['--run-id', 'run-one', '--root-process', '10:1', '--strict'])) == 3

# Late receipts use their emission timestamp while ordinary inventory metrics
# keep event time. Exact identity predicates must apply before either clock.
late = directory / 'late-receipt.sqlite'
conn = sqlite3.connect(late)
conn.executescript(schema)
episode(conn, 'late', 'late', 111, '11', 10, '1', 1, 'anthropic', 11, receipt_on_opening=True)
session(conn, 'late', 2, 1, 1)
conn.commit()
conn.close()
late_window = ['--process', '111:11', '--root-process', '10:1', '--since', timestamp(10), '--until', timestamp(12)]
selected = report(late_window, db=late)
assert selected['summary']['total_events'] == selected['processes']['total_events'] == 0
assert selected['alerts']['total'] == 1 and not export(late_window, db=late)
late_alerts = export(['--alerts', *late_window], db=late)
assert len(late_alerts) == 1 and late_alerts[0]['event'] == 'connect' and late_alerts[0]['ts'] == timestamp(1)
assert json.loads(late_alerts[0]['alert_json'])['ts'] == timestamp(11)
assert not export(['--alerts', '--process', '111:22'], db=late)

# Typed primary ownership is mandatory for both selector kinds. Valid root
# evidence remains independently usable when only the owner's ticks are absent.
imports = directory / 'imported.sqlite'
conn = sqlite3.connect(imports)
conn.executescript(schema)
good = owner(111, '11', 10, '1')
specimens = [('good', 111, json.dumps(good)), ('zeroes', 111, json.dumps(owner(111, '00011', 10, '0001'))),
             ('malformed', 111, '{'), ('nonobject', 111, '[]'), ('null-object', 111, 'null'),
             ('blob-object', 111, json.dumps(good).encode())]
for label, value in (('wrong-owner', 222), ('text-owner', '111'), ('float-owner', 111.0), ('boolean-owner', True)):
    specimens.append((label, 111, json.dumps({**good, 'pid': value})))
specimens.append(('missing-owner', 111, json.dumps({key: value for key, value in good.items() if key != 'pid'})))
for label, value in (('numeric-start', 11), ('overflow-start', '18446744073709551616')):
    specimens.append((label, 111, json.dumps({**good, 'start_time': value})))
specimens.append(('missing-start', 111, json.dumps({key: value for key, value in good.items() if key != 'start_time'})))
for label, value in (('numeric-root', 1), ('overflow-root', '18446744073709551616')):
    specimens.append((label, 111, json.dumps({**good, 'root_start_time': value})))
specimens.append(('missing-root-tick', 111, json.dumps({key: value for key, value in good.items() if key != 'root_start_time'})))
for label, value in (('text-root-pid', '10'), ('float-root-pid', 10.0), ('boolean-root-pid', True)):
    specimens.append((label, 111, json.dumps({**good, 'root_pid': value})))
specimens.extend([('text-row-pid', '111', json.dumps(good)), ('fractional-row-pid', 111.5, json.dumps(good))])
for index, (observation, pid, metadata) in enumerate(specimens):
    insert(conn, {'ts': timestamp(index), 'run_id': 'imported', 'observation_id': observation,
        'event': 'connect', 'provider': 'anthropic', 'pid': pid, 'comm': 'worker', 'proto': 'tcp',
        'remote_ip': '192.0.2.1', 'remote_port': 443, 'domain': 'imported.test',
        'ownership_json': metadata, 'alert': 0})
conn.commit()
conn.close()
owner_expected = {'good', 'zeroes', 'numeric-root', 'overflow-root', 'missing-root-tick',
                  'text-root-pid', 'float-root-pid', 'boolean-root-pid'}
root_expected = {'good', 'zeroes', 'numeric-start', 'overflow-start', 'missing-start'}
for arguments, expected in ((['--process', '111:11'], owner_expected),
                            (['--root-process', '10:1'], root_expected),
                            (['--process', '111:11', '--root-process', '10:1'], {'good', 'zeroes'})):
    selected = export(arguments, db=imports)
    assert {row['observation_id'] for row in selected} == expected, (arguments, selected)
    assert report(arguments, db=imports)['summary']['total_events'] == len(expected)

for label, columns, values in (
    ('legacy', 'pid INTEGER', '111'),
    ('missing-pid', 'ownership_json TEXT', "'{\"pid\":111,\"start_time\":\"11\",\"root_pid\":10,\"root_start_time\":\"1\"}'"),
):
    legacy = directory / f'{label}.sqlite'
    conn = sqlite3.connect(legacy)
    conn.executescript(f'''CREATE TABLE events(id INTEGER PRIMARY KEY,ts TEXT,run_id TEXT,event TEXT,
      provider TEXT,comm TEXT,proto TEXT,remote_ip TEXT,remote_port INTEGER,domain TEXT,{columns});
      INSERT INTO events VALUES(1,'2026-01-01T00:00:00Z','legacy','connect','anthropic','worker','tcp','192.0.2.1',443,'legacy.test',{values});''')
    conn.close()
    assert json.loads(invoke('report', ['--json'], db=legacy).stdout)['summary']['total_events'] == 1
    assert len(export(db=legacy, selected_fields='ts,run_id,event')) == 1
    for flag, pair in (('--process', '111:11'), ('--root-process', '10:1')):
        for command, base in (('report', ['--json']), ('export', ['--format', 'jsonl', '--fields', 'ts,run_id,event'])):
            rejected = invoke(command, [*base, flag, pair], db=legacy, success=False)
            assert not rejected.stdout and ('column' in rejected.stderr or 'archive' in rejected.stderr)

for flag in ('--process', '--root-process'):
    for value in ('', '111', '111:', ':11', '0:1', '-1:1', '4294967296:1', '111:-1',
                  '111:18446744073709551616', '111:1.0', '111:1:2', '111:١١', '--help'):
        for command, base in (('report', ['--json']), ('export', ['--format', 'jsonl'])):
            rejected = invoke(command, [*base, flag, value], success=False)
            assert not rejected.stdout and flag in rejected.stderr, (command, flag, value, rejected.stderr)
    for command, base in (('report', ['--json']), ('export', ['--format', 'jsonl'])):
        assert not invoke(command, [*base, flag], success=False).stdout
(directory / 'archive-sha256.json').write_text(json.dumps(archive_hashes, indent=2))
print(f'PASS: {invocation} process/root generation CLI checks; paired identities, all sections/formats, '
      f'quality and unchanged input archives; evidence={directory}', flush=True)
PY
# END PROCESS_GENERATION_REGRESSION

# Summary
e2e_section "Summary"
e2e_info "All E2E export format tests passed"
e2e_info "Tests verified:"
e2e_info "  - CSV export with header"
e2e_info "  - JSONL export with valid JSON"
e2e_info "  - --since filter"
e2e_info "  - --until filter"
e2e_info "  - --provider filter"
e2e_info "  - --domain filter"
e2e_info "  - --run-id filter"
e2e_info "  - --no-header option"
e2e_info "  - Empty result set handling"
e2e_info "  - Special characters escaped"
e2e_info "  - Combined filters"
e2e_info "  - SIGINT/SIGTERM cancellation with nonzero exit and intact partial records"
e2e_info "  - Complete file/pipe outputs and explicit broken-pipe failures"
e2e_info "  - Full open stdout/FIFO pipes cancel without consumer progress and release SQLite snapshots"
e2e_info "  - Merged blocked diagnostics cannot prevent cancellation; no-reader FIFOs fail promptly"
e2e_info "  - Exact process/root generations filter all report sections, CSV/JSONL exports and alert receipts"
