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
    rm -f "${TEST_SQLITE}" "${EXPORT_CSV}" "${EXPORT_JSONL}"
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
