#!/usr/bin/env bash
set -euo pipefail

# This test verifies that `rano report` correctly queries and reports on seeded SQLite data.
# It creates a fixture database with known event data and validates:
# 1. Pretty output format with session info, summary, providers, domains, IPs
# 2. JSON output format with all expected fields
# 3. Filtering by --latest, --run-id, --since, --until, --top

TMP_DIR=$(mktemp -d)
cleanup() {
  e2e_info "Retained report fixtures: ${TMP_DIR}"
}
trap cleanup EXIT

# Ensure binary is built before test
RANO_BIN="${RANO_BIN:-${E2E_RANO_RELEASE}}"
if [ ! -x "${RANO_BIN}" ]; then
  e2e_fail "rano binary missing at ${RANO_BIN}; build the intended revision first"
fi

SQLITE_PATH="${TMP_DIR}/test-report.sqlite"

export E2E_FIXTURES="Seeded SQLite at ${SQLITE_PATH}"

e2e_section "Seed fixture database"
e2e_info "path=${SQLITE_PATH}"

# Create and seed the SQLite database with known test data
sqlite3 "${SQLITE_PATH}" <<'SQL'
-- Create schema (matches rano init_sqlite)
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

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_run_id ON events(run_id);
CREATE INDEX IF NOT EXISTS idx_events_provider ON events(provider);
CREATE INDEX IF NOT EXISTS idx_events_remote_ip ON events(remote_ip);
CREATE INDEX IF NOT EXISTS idx_events_domain ON events(domain);

-- Seed session data
INSERT INTO sessions (run_id, start_ts, end_ts, host, user, patterns, domain_mode, interval_ms, stats_interval_ms, connects, closes)
VALUES
  ('test-run-001', '2026-01-15T10:00:00Z', '2026-01-15T11:00:00Z', 'testhost', 'testuser', 'claude,codex', 'ptr', 1000, 2000, 6, 3),
  ('test-run-002', '2026-01-17T14:00:00Z', '2026-01-17T15:30:00Z', 'testhost', 'testuser', 'claude', 'ptr', 1000, 2000, 4, 3);

-- Seed events for test-run-001 (older session)
-- Anthropic connections
INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version)
VALUES
  ('2026-01-15T10:05:00Z', 'test-run-001', 'connect', 'anthropic', 1234, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54321, '104.18.12.34', 443, 'api.anthropic.com', 0, 4),
  ('2026-01-15T10:10:00Z', 'test-run-001', 'connect', 'anthropic', 1234, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54322, '104.18.12.35', 443, 'api.anthropic.com', 0, 4);

INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version, duration_ms)
VALUES
  ('2026-01-15T10:15:00Z', 'test-run-001', 'close', 'anthropic', 1234, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54321, '104.18.12.34', 443, 'api.anthropic.com', 0, 4, 600000);

-- OpenAI connections
INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version)
VALUES
  ('2026-01-15T10:20:00Z', 'test-run-001', 'connect', 'openai', 2345, 'codex', '/usr/bin/codex', 'tcp', '127.0.0.1', 55001, '13.107.42.14', 443, 'api.openai.com', 0, 4),
  ('2026-01-15T10:25:00Z', 'test-run-001', 'connect', 'openai', 2345, 'codex', '/usr/bin/codex', 'tcp', '127.0.0.1', 55002, '13.107.42.14', 443, 'api.openai.com', 0, 4),
  ('2026-01-15T10:30:00Z', 'test-run-001', 'connect', 'openai', 2345, 'codex', '/usr/bin/codex', 'tcp', '127.0.0.1', 55003, '20.42.73.28', 443, 'cdn.openai.com', 0, 4);

INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version, duration_ms)
VALUES
  ('2026-01-15T10:35:00Z', 'test-run-001', 'close', 'openai', 2345, 'codex', '/usr/bin/codex', 'tcp', '127.0.0.1', 55001, '13.107.42.14', 443, 'api.openai.com', 0, 4, 900000),
  ('2026-01-15T10:40:00Z', 'test-run-001', 'close', 'openai', 2345, 'codex', '/usr/bin/codex', 'tcp', '127.0.0.1', 55002, '13.107.42.14', 443, 'api.openai.com', 0, 4, 900000);

-- Unknown provider connection
INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version)
VALUES
  ('2026-01-15T10:45:00Z', 'test-run-001', 'connect', 'unknown', 9999, 'curl', '/usr/bin/curl', 'tcp', '127.0.0.1', 60000, '8.8.8.8', 443, 'dns.google', 0, 4);

-- Seed events for test-run-002 (more recent session)
INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version)
VALUES
  ('2026-01-17T14:05:00Z', 'test-run-002', 'connect', 'anthropic', 5678, 'claude', '/usr/bin/claude --help', 'tcp', '127.0.0.1', 56001, '104.18.12.34', 443, 'api.anthropic.com', 0, 4),
  ('2026-01-17T14:10:00Z', 'test-run-002', 'connect', 'anthropic', 5678, 'claude', '/usr/bin/claude --help', 'tcp', '127.0.0.1', 56002, '104.18.12.36', 443, 'cdn.anthropic.com', 0, 4),
  ('2026-01-17T14:15:00Z', 'test-run-002', 'connect', 'google', 6789, 'gemini', '/usr/bin/gemini', 'tcp', '127.0.0.1', 57001, '142.250.80.46', 443, 'generativelanguage.googleapis.com', 0, 4),
  ('2026-01-17T14:20:00Z', 'test-run-002', 'connect', 'google', 6789, 'gemini', '/usr/bin/gemini', 'tcp', '127.0.0.1', 57002, '142.250.80.46', 443, 'generativelanguage.googleapis.com', 0, 4);

INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version, duration_ms)
VALUES
  ('2026-01-17T14:25:00Z', 'test-run-002', 'close', 'anthropic', 5678, 'claude', '/usr/bin/claude --help', 'tcp', '127.0.0.1', 56001, '104.18.12.34', 443, 'api.anthropic.com', 0, 4, 1200000),
  ('2026-01-17T14:30:00Z', 'test-run-002', 'close', 'google', 6789, 'gemini', '/usr/bin/gemini', 'tcp', '127.0.0.1', 57001, '142.250.80.46', 443, 'generativelanguage.googleapis.com', 0, 4, 900000),
  ('2026-01-17T14:35:00Z', 'test-run-002', 'close', 'google', 6789, 'gemini', '/usr/bin/gemini', 'tcp', '127.0.0.1', 57002, '142.250.80.46', 443, 'generativelanguage.googleapis.com', 0, 4, 900000);
SQL

e2e_info "Seeded 2 sessions, 16 events total"
e2e_info "test-run-001: 9 events (anthropic:3, openai:5, unknown:1)"
e2e_info "test-run-002: 7 events (anthropic:3, google:4)"

# Verify seed data
event_count=$(sqlite3 "${SQLITE_PATH}" "SELECT COUNT(*) FROM events")
session_count=$(sqlite3 "${SQLITE_PATH}" "SELECT COUNT(*) FROM sessions")
e2e_info "Verified: ${event_count} events, ${session_count} sessions"

# BEGIN SESSION_CATALOG_REGRESSION
e2e_section "Discover recorded sessions and select their history without SQL"
python3 - "$RANO_BIN" "$TMP_DIR" <<'PY' || e2e_fail "session catalog CLI regression failed"
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

binary = sys.argv[1]
root = Path(sys.argv[2]) / 'session-catalog'
root.mkdir()
database = root / 'catalog.sqlite'
hostile_id = 'unknown"\\\n\x1b[31m雪'
hostile_name = 'name"\\\n\x1b[32m雪'
with sqlite3.connect(database) as conn:
    conn.executescript("""
        CREATE TABLE events (
            id INTEGER PRIMARY KEY, ts TEXT, run_id TEXT, event TEXT,
            provider TEXT, comm TEXT, proto TEXT, remote_ip TEXT,
            remote_port INTEGER, domain TEXT, duration_ms INTEGER
        );
        CREATE TABLE sessions (
            run_id TEXT PRIMARY KEY, session_name TEXT COLLATE NOCASE,
            start_ts TEXT, end_ts TEXT, connects INTEGER, closes INTEGER
        );
        CREATE TABLE session_sqlite_outcomes (
            run_id TEXT PRIMARY KEY, observed INTEGER, persisted INTEGER,
            queue_lost INTEGER, write_lost INTEGER, metadata_lost INTEGER, failed INTEGER
        );
        CREATE TABLE session_observation_outcomes (
            run_id TEXT PRIMARY KEY, polls INTEGER, incomplete_polls INTEGER,
            observation_errors INTEGER, failed INTEGER, pcap_json TEXT, ptr_json TEXT
        );
        INSERT INTO sessions VALUES
          ('run-new','approved','2026-01-05T12:00:00+02:00','2026-01-05T10:02:00Z',1,0),
          ('run-empty','approved','2026-01-04T10:00:00Z','2026-01-04T10:02:00Z',0,0),
          ('run-lost','lost','2026-01-03T10:00:00Z','2026-01-03T10:02:00Z',3,0),
          ('run-unfinished','current','2026-01-02T10:00:00Z',NULL,NULL,NULL);
        INSERT INTO events(ts,run_id,event,provider,comm,proto,remote_ip,remote_port,domain) VALUES
          ('2026-01-05T10:01:00Z','run-new','connect','anthropic','claude','tcp','203.0.113.9',443,'new.example.test'),
          ('2026-01-01T10:01:00Z','run-legacy','connect','unknown','curl','udp','198.51.100.9',53,NULL),
          ('2026-01-01T10:02:00Z',NULL,'alert','unknown',NULL,NULL,NULL,NULL,NULL),
          ('2026-01-01T10:03:00Z','','alert','unknown',NULL,NULL,NULL,NULL,NULL);
        INSERT INTO session_sqlite_outcomes VALUES
          ('run-new',1,1,0,0,0,0),('run-empty',0,0,0,0,0,0),
          ('run-lost',3,0,0,3,0,1),('run-unfinished',99,99,0,0,0,0);
        INSERT INTO session_observation_outcomes VALUES
          ('run-new',2,0,0,0,NULL,NULL),('run-empty',2,0,0,0,NULL,NULL),
          ('run-lost',2,0,0,0,NULL,NULL),('run-unfinished',99,0,0,0,NULL,NULL);
    """)
    conn.execute('INSERT INTO sessions VALUES (?,?,NULL,NULL,NULL,NULL)', (hostile_id, hostile_name))
conn.close()
original_digest = hashlib.sha256(database.read_bytes()).hexdigest()

def invoke(label, options=(), *, command='sessions', db=database, success=True, pretty=False, executable=binary):
    args = [executable, command, '--sqlite', str(db), *options]
    args += ['--no-color'] if pretty else ['--json']
    result = subprocess.run(args, capture_output=True, text=True, timeout=20)
    (root / f'{label}.stdout').write_text(result.stdout)
    (root / f'{label}.stderr').write_text(result.stderr)
    assert (result.returncode == 0) == success, f'{label}: exit {result.returncode}: {result.stderr}'
    if not success:
        assert not result.stdout, f'{label}: failed command emitted partial stdout'
        assert result.stderr.strip(), f'{label}: failure omitted its diagnostic'
    return result

def catalog(label, options=(), **kwargs):
    return json.loads(invoke(label, options, **kwargs).stdout)

all_runs = catalog('all-runs')
expected_ids = ['run-new', 'run-empty', 'run-lost', 'run-unfinished', 'run-legacy', hostile_id]
assert [row['run_id'] for row in all_runs['sessions']] == expected_ids
assert all_runs['meta'] == {
    'version': '1.0', 'limit': 20, 'offset': 0, 'count': 6, 'truncated': False,
    'next_offset': None, 'name_filter': None, 'ordering': 'recorded_time_desc_unknown_last',
    'quality_validation': 'recorded_receipts', 'unidentified_events_scope': 'database',
}
assert all_runs['unidentified_events'] == 2
rows = {row['run_id']: row for row in all_runs['sessions']}
assert rows['run-new']['order_ts'] == '2026-01-05T10:00:00.000000000Z'
assert rows['run-new']['event_count'] == 1 and rows['run-new']['lifecycle'] == 'ended'
assert rows['run-empty']['event_count'] == 0 and rows['run-empty']['quality']['state'] == 'no_recorded_failures'
assert rows['run-lost']['event_count'] == 0 and rows['run-lost']['quality']['state'] == 'degraded'
assert rows['run-lost']['quality']['sqlite']['write_lost'] == 3
assert rows['run-unfinished']['lifecycle'] == 'unfinished'
assert rows['run-unfinished']['quality']['state'] == 'unknown'
assert rows['run-unfinished']['quality']['sqlite']['accounted_sessions'] == 0, 'stale unfinished receipt was exposed'
assert rows['run-legacy']['lifecycle'] == 'legacy' and rows['run-legacy']['order_basis'] == 'last_event'
assert rows['run-legacy']['quality']['legacy_sessions'] == 1
assert rows[hostile_id]['session_name'] == hostile_name
assert rows[hostile_id]['order_ts'] is None and rows[hostile_id]['order_basis'] == 'unknown'

paged_ids = []
for offset, expected_next in [(0, 2), (2, 4), (4, None)]:
    page = catalog(f'page-{offset}', ['--limit', '2', '--offset', str(offset)])
    assert len(page['sessions']) == page['meta']['count'] == 2
    assert page['meta']['next_offset'] == expected_next
    assert page['meta']['truncated'] == (expected_next is not None)
    assert page['unidentified_events'] == 2
    paged_ids.extend(row['run_id'] for row in page['sessions'])
assert paged_ids == expected_ids, 'pagination lost or repeated an identity'
assert catalog('past-end', ['--offset', '100'])['sessions'] == []
approved = catalog('approved', ['--name', 'approved'])
assert [row['run_id'] for row in approved['sessions']] == ['run-new', 'run-empty']
named_page = catalog('approved-page', ['--name', 'approved', '--limit', '1', '--offset', '1'])
assert named_page['meta']['name_filter'] == 'approved' and named_page['meta']['next_offset'] is None
assert named_page['sessions'][0]['run_id'] == 'run-empty' and named_page['unidentified_events'] == 2
for label, name in [('case-sensitive', 'Approved'), ('literal-name', "' OR 1=1 --")]:
    assert catalog(label, ['--name', name])['sessions'] == []
assert catalog('hostile-name', ['--name', hostile_name])['sessions'][0]['run_id'] == hostile_id
pretty = invoke('pretty', ['--limit', '3'], pretty=True).stdout
assert 'Recorded sessions' in pretty and 'quality=degraded' in pretty and '--offset 3' in pretty
assert 'run-empty' in pretty and 'stored events: 0' in pretty
pretty_hostile = invoke('pretty-hostile', ['--name', hostile_name], pretty=True).stdout
assert '\x1b' not in pretty_hostile, 'stored terminal control escaped into pretty output'

# The returned exact IDs disambiguate names and remain useful when --latest
# cannot choose between dated sessions and imported metadata without a start.
invoke('ambiguous-name', ['--run-id', 'approved'], command='report', success=False)
invoke('unknown-latest', ['--latest'], command='report', success=False)
new_id, empty_id = [row['run_id'] for row in approved['sessions']]
for run_id, count in [(new_id, 1), (empty_id, 0)]:
    report = catalog(f'report-{run_id}', ['--run-id', run_id, '--strict'], command='report')
    assert report['session']['run_id'] == run_id and report['summary']['total_events'] == count
    assert report['quality']['state'] == 'no_recorded_failures'
comparison = catalog('diff-returned-ids', ['--old', empty_id, '--new', new_id, '--strict'], command='diff')
assert comparison['old_run_id'] == empty_id and comparison['new_run_id'] == new_id
assert comparison['new_domains'] == ['new.example.test']
assert comparison['quality']['old']['state'] == comparison['quality']['new']['state'] == 'no_recorded_failures'

legacy = root / 'legacy.sqlite'
with sqlite3.connect(legacy) as conn:
    conn.execute('CREATE TABLE events(run_id TEXT,ts TEXT)')
conn.close()
empty = catalog('empty-database', db=legacy)
assert empty['sessions'] == [] and empty['meta']['count'] == 0 and not empty['meta']['truncated']
with sqlite3.connect(legacy) as conn:
    conn.executemany('INSERT INTO events VALUES (?,?)', [('legacy-a', '2026-01-01'), ('legacy-b', '2026-01-02')])
conn.close()
legacy_rows = catalog('events-only-legacy', db=legacy)['sessions']
assert [row['run_id'] for row in legacy_rows] == ['legacy-b', 'legacy-a']
assert all(row['lifecycle'] == 'legacy' and row['event_count'] == 1 and row['session_name'] is None for row in legacy_rows)
assert all(row['quality']['state'] == 'unknown' and row['order_basis'] == 'last_event' for row in legacy_rows)

missing = root / 'must-not-be-created.sqlite'
invoke('missing-database', db=missing, success=False)
assert not list(root.glob('must-not-be-created.sqlite*')), 'history lookup created a database or sidecar'
for label, options in [('zero-limit', ['--limit', '0']), ('large-limit', ['--limit', '1001']), ('negative-offset', ['--offset', '-1'])]:
    invoke(label, options, success=False)
corrupt = root / 'corrupt.sqlite'
with sqlite3.connect(database) as source, sqlite3.connect(corrupt) as destination:
    source.backup(destination)
    destination.execute("UPDATE session_sqlite_outcomes SET persisted=2 WHERE run_id='run-new'")
source.close()
destination.close()
for pretty_output in [False, True]:
    failed = invoke(f'corrupt-{pretty_output}', db=corrupt, success=False, pretty=pretty_output)
    assert failed.returncode == 1 and 'accounting' in failed.stderr
assert hashlib.sha256(database.read_bytes()).hexdigest() == original_digest, 'catalog/history reads changed the fixture'

baseline = os.environ.get('RANO_SESSIONS_BASELINE')
if baseline:
    prior = invoke('baseline-no-catalog', executable=baseline, success=False)
    assert 'sessions' in prior.stderr, 'baseline failed for an unrelated reason'
print('PASS session catalog: six discoverable runs, complete pages, exact names, healthy empty versus all-loss, legacy/unfinished evidence, returned IDs used by strict report/diff, read-only errors with no partial output', flush=True)
PY
# END SESSION_CATALOG_REGRESSION

e2e_section "Aggregate report retains known loss and unavailable session evidence"
python3 - "${RANO_BIN}" "${TMP_DIR}" <<'PY' || e2e_fail "aggregate report quality accounting failed"
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

binary = sys.argv[1]
root = Path(sys.argv[2]) / "report-quality"
root.mkdir()
database = root / "quality.sqlite"
with sqlite3.connect(database) as conn:
    conn.executescript("""
        CREATE TABLE events (
            id INTEGER PRIMARY KEY, ts TEXT NOT NULL, run_id TEXT,
            event TEXT NOT NULL, provider TEXT NOT NULL, remote_ip TEXT,
            remote_port INTEGER, domain TEXT
        );
        CREATE TABLE sessions (
            run_id TEXT PRIMARY KEY, start_ts TEXT NOT NULL, end_ts TEXT,
            host TEXT, user TEXT, patterns TEXT, connects INTEGER, closes INTEGER
        );
        CREATE TABLE session_sqlite_outcomes (
            run_id TEXT PRIMARY KEY, observed INTEGER, persisted INTEGER,
            queue_lost INTEGER, write_lost INTEGER, metadata_lost INTEGER, failed INTEGER
        );
        CREATE TABLE session_observation_outcomes (
            run_id TEXT PRIMARY KEY, polls INTEGER, incomplete_polls INTEGER,
            observation_errors INTEGER, failed INTEGER, pcap_json TEXT, ptr_json TEXT
        );
        INSERT INTO sessions(run_id,start_ts,end_ts) VALUES
          ('healthy','2026-01-10T09:00:00Z','2026-01-10T11:00:00Z'),
          ('lost','2026-01-10T10:00:00Z','2026-01-10T10:30:00Z'),
          ('empty','2026-01-10T10:15:00Z','2026-01-10T10:16:00Z'),
          ('unfinished','2026-01-10T08:00:00Z',NULL),
          ('missing','2026-01-10T10:20:00Z','2026-01-10T10:25:00Z'),
          ('outside','2026-01-10T12:00:00Z','2026-01-10T13:00:00Z');
        INSERT INTO session_sqlite_outcomes VALUES
          ('healthy',2,2,0,0,0,0), ('lost',5,0,2,3,1,1),
          ('empty',0,0,0,0,0,0), ('outside',99,0,99,0,0,1);
        INSERT INTO session_observation_outcomes VALUES
          ('healthy',3,0,0,0,NULL,NULL), ('lost',7,2,3,1,NULL,NULL),
          ('empty',1,0,0,0,NULL,NULL), ('outside',1,0,0,0,NULL,NULL);
        INSERT INTO events(ts,run_id,event,provider,remote_ip,remote_port,domain) VALUES
          ('2026-01-10T09:55:00Z','healthy','connect','openai','192.0.2.1',443,'api.example.test'),
          ('2026-01-10T10:05:00Z','healthy','close','openai','192.0.2.1',443,'api.example.test'),
          ('2026-01-10T10:30:00Z','legacy','connect','anthropic','192.0.2.2',443,'legacy.example.test'),
          ('2026-01-10T10:32:00Z',NULL,'connect','unknown','192.0.2.3',443,NULL);
    """)

def run(label, options=(), *, success=True, pretty=False, executable=binary, db=database):
    args = [executable, 'report', '--sqlite', str(db), *options]
    args += ['--no-color'] if pretty else ['--json']
    result = subprocess.run(args, capture_output=True, text=True, timeout=20)
    (root / f'{label}.stdout').write_text(result.stdout)
    (root / f'{label}.stderr').write_text(result.stderr)
    assert (result.returncode == 0) == success, f'{label}: {result.returncode}: {result.stderr}'
    return result

window = ['--since', '2026-01-10T12:00:00+02:00', '--until', '2026-01-10T06:00:00-05:00']
report = json.loads(run('window', window).stdout)
quality = report['quality']
assert report['summary']['total_events'] == 3, 'wrong clipped event count'
assert quality['scope'] == 'full_sessions_overlapping_selection'
assert quality['state'] == 'degraded', 'known losses disappeared behind ordinary aggregate counts'
assert {key: quality[key] for key in ['sessions','degraded_sessions','unknown_sessions','unfinished_sessions','legacy_sessions','unidentified_events']} == {
    'sessions': 6, 'degraded_sessions': 1, 'unknown_sessions': 3,
    'unfinished_sessions': 1, 'legacy_sessions': 1, 'unidentified_events': 1,
}, 'session selection, deduplication or unavailable evidence counts differ'
assert quality['sqlite'] == {
    'accounted_sessions': 3, 'unavailable_sessions': 3, 'failed_sessions': 1,
    'observed': 7, 'persisted': 2, 'queue_lost': 2, 'write_lost': 3, 'metadata_lost': 1,
}, 'full-session persistence receipts were clipped, omitted or counted twice'
assert quality['observation'] == {
    'accounted_sessions': 3, 'unavailable_sessions': 3, 'failed_sessions': 1,
    'polls': 11, 'incomplete_polls': 2, 'observation_errors': 3,
    'sampled_peak_sessions': 0, 'max_sampled_peak_active': None,
}, 'observation failures were hidden by aggregate selection'
all_quality = json.loads(run('all').stdout)['quality']
assert (all_quality['sessions'], all_quality['degraded_sessions'], all_quality['sqlite']['observed']) == (7, 2, 106)
lost = json.loads(run('lost-empty-history', ['--run-id', 'lost', *window]).stdout)
assert lost['summary']['total_events'] == 0 and lost['quality']['state'] == 'degraded', 'losing every row looked like a healthy empty session'
empty = json.loads(run('healthy-empty', ['--run-id', 'empty']).stdout)['quality']
assert empty['state'] == 'no_recorded_failures' and empty['sqlite']['accounted_sessions'] == 1
unfinished = json.loads(run('unfinished', ['--run-id', 'unfinished']).stdout)['quality']
assert unfinished['state'] == 'unknown' and unfinished['unfinished_sessions'] == 1
assert unfinished['sqlite']['unavailable_sessions'] == unfinished['observation']['unavailable_sessions'] == 1
legacy = json.loads(run('legacy', ['--run-id', 'legacy']).stdout)['quality']
assert legacy['state'] == 'unknown' and legacy['legacy_sessions'] == 1
outside = json.loads(run('empty-outside-window', ['--run-id', 'empty', '--since', '2026-01-10T12:00:00Z']).stdout)['quality']
assert outside['state'] == 'no_selected_sessions' and outside['sessions'] == 0
pretty = run('pretty-window', window, pretty=True).stdout
for expected in ['Observation and Persistence Quality', 'State: degraded', 'unknown=3', 'write_lost=3', 'incomplete_polls=2', 'accounting is not clipped to the event window']:
    assert expected in pretty, f'pretty report omitted {expected!r}'

def export(options, fmt='csv'):
    return subprocess.run(
        [binary, 'export', '--format', fmt, '--fields', 'event', '--sqlite', str(database), *options],
        capture_output=True, text=True, timeout=20,
    )

for fmt in ['csv', 'jsonl']:
    for run_id in ['healthy', 'empty']:
        opts = ['--run-id', run_id]
        ordinary = export(opts, fmt)
        strict = export(['--strict', *opts], fmt)
        assert ordinary.returncode == strict.returncode == 0
        assert ordinary.stdout == strict.stdout
    for run_id, state in [('lost', 'degraded'), ('legacy', 'unknown'),
                          ('unfinished', 'unknown'), ('missing', 'unknown')]:
        result = export(['--strict', '--run-id', run_id], fmt)
        assert result.returncode != 0 and not result.stdout and f'State: {state}' in result.stderr
    outside = export(['--strict', '--run-id', 'empty', '--since', '2026-01-11'], fmt)
    assert outside.returncode != 0 and not outside.stdout and 'no_selected_sessions' in outside.stderr

destination = root / 'existing-export.csv'
destination.write_bytes(b'previous archive\n')
result = export(['--strict', *window, '--provider', 'google', '--domain', 'absent.example.test',
                 '--output', str(destination)])
assert result.returncode != 0 and 'write_lost=3' in result.stderr
assert destination.read_bytes() == b'previous archive\n'
assert 'Events without run identity: 1' in result.stderr
print('PASS strict export checks whole-session quality before stdout and file writes', flush=True)

for label, opts, reason in [
        ('aggregate', [], 'State: degraded'),
        ('unfinished', ['--run-id', 'unfinished'], 'State: unknown'),
        ('missing', ['--run-id', 'missing'], 'State: unknown'),
        ('legacy', ['--run-id', 'legacy'], 'State: unknown'),
        ('unselected', ['--run-id', 'empty', '--since', '2026-01-11'], 'no_selected_sessions')]:
    result = run(f'strict-{label}', ['--strict', *opts], success=False)
    assert not result.stdout and reason in result.stderr, result.stderr

# Keep a clean two-session archive and alter only rows outside the selected interval.
strict_db = root / 'strict.sqlite'
with sqlite3.connect(database) as source, sqlite3.connect(strict_db) as conn:
    source.backup(conn)
    for table in ['events', 'sessions', 'session_sqlite_outcomes', 'session_observation_outcomes']:
        conn.execute(f"DELETE FROM {table} WHERE run_id IS NULL OR run_id NOT IN ('healthy','empty')")
    conn.execute("ALTER TABLE sessions ADD COLUMN session_name TEXT")
    conn.execute("UPDATE sessions SET session_name='build agent' WHERE run_id='healthy'")
    conn.execute("UPDATE sessions SET start_ts='2026-01-09', end_ts='2026-01-09' WHERE run_id='empty'")

selections = [
    ('all', [], 2), ('latest', ['--latest'], 2), ('named', ['--run-id', 'build agent'], 2),
    ('window', ['--since', '2026-01-10T10:00:00Z', '--until', '2026-01-10T10:10:00Z'], 1),
]
for pretty in [False, True]:
    for label, opts, expected in [*selections, ('empty', ['--run-id', 'empty'], 0)]:
        result = run(f'strict-clean-{label}-{pretty}', ['--strict', *opts], db=strict_db, pretty=pretty)
        if pretty:
            assert 'State: no_recorded_failures' in result.stdout
        else:
            assert json.loads(result.stdout)['summary']['total_events'] == expected

for change, actual in [('missing', 1), ('extra', 3)]:
    with sqlite3.connect(strict_db) as conn:
        if change == 'missing':
            conn.execute("DELETE FROM events WHERE event='connect'")
        else:
            conn.executemany("INSERT INTO events(ts,run_id,event,provider) VALUES (?,'healthy','connect','openai')",
                             [('2026-01-10T09:55:00Z',), ('2026-01-10T09:56:00Z',)])
    for label, opts, _ in selections:
        for pretty in [False, True]:
            result = run(f'strict-{change}-{label}-{pretty}', ['--strict', *opts], db=strict_db,
                         pretty=pretty, success=False)
            assert not result.stdout and 'session \'healthy\'' in result.stderr
            assert f'2 persisted events, but the archive contains {actual}' in result.stderr
    ordinary = json.loads(run(f'ordinary-{change}', selections[-1][1], db=strict_db).stdout)
    assert ordinary['summary']['total_events'] == 1 and ordinary['quality']['state'] == 'no_recorded_failures'
print('PASS strict report rejects missing or extra rows outside the event window before pretty or JSON output', flush=True)

with sqlite3.connect(database) as conn:
    conn.execute("INSERT INTO sessions(run_id,start_ts,end_ts) VALUES ('clock-rollback','2026-01-10T12:00:00Z','2026-01-10T11:00:00Z')")
    conn.execute("INSERT INTO session_sqlite_outcomes VALUES ('clock-rollback',5,0,0,5,0,1)")
    conn.execute("INSERT INTO session_observation_outcomes VALUES ('clock-rollback',2,0,0,0,NULL,NULL)")
rollback = json.loads(run('clock-rollback', ['--run-id','clock-rollback','--since','2026-01-10T12:00:00Z','--until','2026-01-10T13:00:00Z']).stdout)
assert rollback['summary']['total_events'] == 0 and rollback['quality']['sqlite']['write_lost'] == 5, 'clock rollback hid an eventless failed run starting inside the window'
assert rollback['quality']['state'] == 'degraded' and rollback['quality']['sessions'] == 1
for label, since, until in [('before','09:00:00Z','11:00:00Z'),('after','12:00:00.000000001Z','13:00:00Z')]:
    outside = json.loads(run(f'clock-rollback-{label}', ['--run-id','clock-rollback','--since',f'2026-01-10T{since}','--until',f'2026-01-10T{until}']).stdout)['quality']
    assert outside['state'] == 'no_selected_sessions', 'clock rollback polluted an unrelated window'

baseline = os.environ.get('RANO_REPORT_QUALITY_BASELINE')
if baseline:
    previous = json.loads(run('baseline', window, executable=baseline).stdout)
    assert 'quality' not in previous, 'baseline no longer discriminates missing aggregate quality'

with sqlite3.connect(database) as conn:
    conn.execute("UPDATE session_sqlite_outcomes SET observed=3,write_lost=1 WHERE run_id='healthy'")
rejected = run('contradictory-receipt', window, success=False)
assert not rejected.stdout and 'Inconsistent stored SQLite persistence accounting' in rejected.stderr, 'contradictory zero-failure receipt was reported as healthy'
rejected = export(['--strict', '--run-id', 'healthy'])
assert rejected.returncode != 0 and not rejected.stdout and 'Inconsistent stored SQLite' in rejected.stderr
print('PASS aggregate quality: zero-row loss, full-session/window distinction, reversed clock bounds, empty and unfinished runs, missing receipts, legacy IDs, anonymous rows, pretty/JSON output and invalid receipt rejection', flush=True)
PY

e2e_section "Read legacy capture without migrating its schema"
python3 - "${RANO_BIN}" "${SQLITE_PATH}" "${TMP_DIR}" <<'PY' || e2e_fail "legacy archive query changed history or lost data"
import csv
import io
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

binary, fixture, directory = sys.argv[1:]
archive = Path(directory) / "archive.sqlite"
with sqlite3.connect(fixture) as source, sqlite3.connect(archive) as target:
    source.backup(target)
    target.execute("PRAGMA journal_mode=DELETE")
archive.chmod(0o444)
original = archive.read_bytes()

def run(*args):
    result = subprocess.run([binary, *args, "--sqlite", str(archive)],
                            text=True, capture_output=True, timeout=20, check=True)
    assert archive.read_bytes() == original, f"{args[0]} modified the archived database"
    return result.stdout

report = json.loads(run("report", "--json"))
assert report["summary"]["total_events"] == 16
assert any(row["domain"] == "api.anthropic.com" for row in report["top_domains"])
rows = [json.loads(line) for line in run("export", "--format", "jsonl").splitlines()]
assert len(rows) == 16 and any(row["remote_port"] == 443 for row in rows)
assert all("domain_source" not in row and "ownership_json" not in row for row in rows)
csv_rows = list(csv.reader(io.StringIO(run("export", "--format", "csv", "--fields", "domain_source,domain"))))
assert csv_rows[0] == ["domain_source", "domain"]
assert len(csv_rows) == 17 and all(source == "" and domain for source, domain in csv_rows[1:])
PY

# =============================================================================
# Test 1: Report without filters (all data)
# =============================================================================
e2e_section "Expectations (all data)"
e2e_info "total_events=16"
e2e_info "providers=[anthropic, openai, google, unknown]"
e2e_info "top_domains should include api.anthropic.com, api.openai.com, generativelanguage.googleapis.com"

e2e_run "rano report (all data, pretty)" \
  "${RANO_BIN}" report --sqlite "${SQLITE_PATH}" --no-color

e2e_assert_last_status 0
e2e_assert_last_contains "rano report"
e2e_assert_last_contains "anthropic"
e2e_assert_last_contains "openai"
e2e_assert_last_contains "google"
e2e_assert_last_contains "api.anthropic.com"

# =============================================================================
# Test 2: JSON output format
# =============================================================================
e2e_section "Expectations (JSON output)"
e2e_info "JSON should have: meta, summary, providers, top_domains, top_ips"

e2e_run "rano report (all data, JSON)" \
  "${RANO_BIN}" report --sqlite "${SQLITE_PATH}" --json

e2e_assert_last_status 0
e2e_assert_last_contains '"summary"'
e2e_assert_last_contains '"providers"'
e2e_assert_last_contains '"top_domains"'
e2e_assert_last_contains '"top_ips"'
e2e_assert_last_contains '"total_events": 16'

# =============================================================================
# Test 3: --latest flag (most recent session)
# =============================================================================
e2e_section "Expectations (--latest)"
e2e_info "Should report on test-run-002 only"
e2e_info "events=7, providers=[anthropic, google]"

e2e_run "rano report --latest (JSON)" \
  "${RANO_BIN}" report --sqlite "${SQLITE_PATH}" --latest --json

e2e_assert_last_status 0
e2e_assert_last_contains '"run_id": "test-run-002"'
e2e_assert_last_contains '"total_events": 7'

# Verify openai is NOT in the latest session
if grep -q '"provider": "openai"' "${E2E_LAST_OUTPUT_FILE}"; then
  e2e_fail "Latest session should not contain openai provider"
fi
e2e_info "Confirmed: openai not in latest session"

# =============================================================================
# Test 4: --run-id filter
# =============================================================================
e2e_section "Expectations (--run-id test-run-001)"
e2e_info "Should report on test-run-001 only"
e2e_info "events=9, providers=[anthropic, openai, unknown]"

e2e_run "rano report --run-id test-run-001 (JSON)" \
  "${RANO_BIN}" report --sqlite "${SQLITE_PATH}" --run-id test-run-001 --json

e2e_assert_last_status 0
e2e_assert_last_contains '"run_id": "test-run-001"'
e2e_assert_last_contains '"total_events": 9'
e2e_assert_last_contains '"provider": "openai"'

# Verify google is NOT in run-001
if grep -q '"provider": "google"' "${E2E_LAST_OUTPUT_FILE}"; then
  e2e_fail "run-001 should not contain google provider"
fi
e2e_info "Confirmed: google not in run-001"

# =============================================================================
# Test 5: --top flag
# =============================================================================
e2e_section "Expectations (--top 2)"
e2e_info "top_domains and top_ips should have max 2 entries each"

e2e_run "rano report --top 2 (JSON)" \
  "${RANO_BIN}" report --sqlite "${SQLITE_PATH}" --top 2 --json

e2e_assert_last_status 0

# Count top_domains entries (count lines with "domain": followed by "events":)
# The top_domains array entries have format: {"domain": ..., "events": ..., "provider": ...}
# top_ips entries have: {"ip": ..., "events": ..., "domain": ...}
# So we look for entries starting with "domain": (use [[:space:]] for portability)
domain_count=$(grep -Ec '^[[:space:]]*\{"domain":' "${E2E_LAST_OUTPUT_FILE}" || true)
if [ "${domain_count}" -gt 2 ]; then
  e2e_fail "Expected max 2 top domains, got ${domain_count}"
fi
e2e_info "top_domains count: ${domain_count} (expected <= 2)"

# =============================================================================
# Test 6: --since time filter
# =============================================================================
e2e_section "Expectations (--since 2026-01-17)"
e2e_info "Should only include events from test-run-002"

e2e_run "rano report --since 2026-01-17 (JSON)" \
  "${RANO_BIN}" report --sqlite "${SQLITE_PATH}" --since 2026-01-17 --json

e2e_assert_last_status 0
e2e_assert_last_contains '"total_events": 7'

# =============================================================================
# Test 7: --until time filter
# =============================================================================
e2e_section "Expectations (--until 2026-01-16)"
e2e_info "Should only include events from test-run-001"

e2e_run "rano report --until 2026-01-16 (JSON)" \
  "${RANO_BIN}" report --sqlite "${SQLITE_PATH}" --until 2026-01-16 --json

e2e_assert_last_status 0
e2e_assert_last_contains '"total_events": 9'

# =============================================================================
# Test 8: Combined filters (--since + --until)
# =============================================================================
e2e_section "Expectations (--since 2026-01-15T10:20:00Z --until 2026-01-15T10:40:00Z)"
e2e_info "Should only include openai events from run-001 in that window"

e2e_run "rano report time window (JSON)" \
  "${RANO_BIN}" report --sqlite "${SQLITE_PATH}" \
    --since "2026-01-15T10:20:00Z" --until "2026-01-15T10:40:00Z" --json

e2e_assert_last_status 0
# Should have 4 events (3 openai connects + 1 openai close in that window)
e2e_assert_last_contains '"connects":'
e2e_assert_last_contains '"closes":'

# =============================================================================
# Test 9: Pretty output verification
# =============================================================================
e2e_section "Expectations (pretty output format)"
e2e_info "Should have structured sections with headers"

e2e_run "rano report --latest (pretty)" \
  "${RANO_BIN}" report --sqlite "${SQLITE_PATH}" --latest --no-color

e2e_assert_last_status 0
e2e_assert_last_contains "rano report"
e2e_assert_last_contains "Session"
e2e_assert_last_contains "Run ID:"
e2e_assert_last_contains "Summary"
e2e_assert_last_contains "Events:"
e2e_assert_last_contains "Providers"
e2e_assert_last_contains "Top Domains"
e2e_assert_last_contains "Top IPs"

# =============================================================================
# Test 10: Error handling - missing database
# =============================================================================
e2e_section "Expectations (missing database)"
e2e_info "Should fail gracefully with clear error message"

set +e
e2e_run "rano report (missing db)" \
  "${RANO_BIN}" report --sqlite "/nonexistent/path/db.sqlite"
set -e

if [ "${E2E_LAST_STATUS}" -eq 0 ]; then
  e2e_fail "Expected non-zero exit for missing database"
fi
e2e_assert_last_contains "not found"
e2e_info "Confirmed: graceful error for missing database"

# =============================================================================
# Test 11: Session metadata in pretty output
# =============================================================================
e2e_section "Expectations (session metadata)"
e2e_info "Pretty output should show host, patterns, start/end times"

e2e_run "rano report --run-id test-run-001 (session info)" \
  "${RANO_BIN}" report --sqlite "${SQLITE_PATH}" --run-id test-run-001 --no-color

e2e_assert_last_status 0
e2e_assert_last_contains "test-run-001"
e2e_assert_last_contains "testhost"
e2e_assert_last_contains "claude,codex"

e2e_section "Independent UTC/session/error query matrix"
python3 - "${RANO_BIN}" "${TMP_DIR}" <<'PY' || e2e_fail "UTC/session query matrix failed"
import csv,io,json,pathlib,sqlite3,subprocess,sys
binary=sys.argv[1];root=pathlib.Path(sys.argv[2])/'query-matrix';root.mkdir();database=root/'events.sqlite'
schema='''CREATE TABLE events(id INTEGER PRIMARY KEY,ts TEXT NOT NULL,run_id TEXT,event TEXT,provider TEXT,pid INTEGER,comm TEXT,cmdline TEXT,proto TEXT,local_ip TEXT,local_port INTEGER,remote_ip TEXT,remote_port INTEGER,domain TEXT,domain_source TEXT,ancestry_path TEXT,duration_ms INTEGER,alert INTEGER,retry_count INTEGER,ownership_json TEXT);
CREATE TABLE sessions(run_id TEXT PRIMARY KEY,start_ts TEXT,end_ts TEXT,host TEXT,user TEXT,patterns TEXT,domain_mode TEXT,args TEXT,interval_ms INTEGER,stats_interval_ms INTEGER,connects INTEGER,closes INTEGER,session_name TEXT);
CREATE INDEX events_run ON events(run_id);CREATE INDEX events_time ON events(ts);'''
with sqlite3.connect(database) as conn:
    conn.executescript(schema)
    conn.executemany('INSERT INTO sessions(run_id,start_ts,session_name) VALUES(?,?,?)',[
        ('a-old','2026-04-02T00:00:00Z','alpha'),('b-empty','2026-04-02T12:00:00+01:00','beta-empty'),('time','2026-04-01T00:00:00Z','time-cases')])
    conn.execute("INSERT INTO events(ts,run_id,event,provider,comm,remote_ip,remote_port,domain) VALUES('2026-04-03T00:00:00Z','a-old','connect','anthropic','old','127.0.0.1',443,'old.test')")
    times=['2026-04-02T01:00:00.000000001+01:00','2026-04-02T00:00:00.000000002Z','2026-04-01T19:00:00.000000003-05:00']
    conn.executemany("INSERT INTO events(ts,run_id,event,provider,comm,remote_ip,remote_port,domain) VALUES(?,'time','connect','openai',?,'127.0.0.1',443,?)",[(stamp,'長'*30,'雪'*30) for stamp in times])
def run(label,args,success=True,db=database):
    result=subprocess.run([binary,*args,'--sqlite',str(db)],capture_output=True,text=True,timeout=20)
    (root/f'{label}.stdout').write_text(result.stdout);(root/f'{label}.stderr').write_text(result.stderr)
    assert (result.returncode==0)==success,f'{label}: unexpected exit {result.returncode}: {result.stderr}'
    return result
latest=json.loads(run('latest-empty',['report','--latest','--json']).stdout)
assert latest['meta']['run_id']=='b-empty' and latest['summary']['total_events']==0,'latest ignored empty metadata or used newer old event'
status=run('latest-empty-status',['status','--format','{active}|{total}|{session_name}|{state}']).stdout.strip()
assert status=='0|0|beta-empty|unverified','status ignored newer empty metadata'
diff=json.loads(run('named-empty-diff',['diff','--old','alpha','--new','beta-empty','--json']).stdout)
assert (diff['old_run_id'],diff['new_run_id'])==('a-old','b-empty') and diff['removed_domains']==['old.test'],'named/empty diff semantics wrong'
bounds=['--run-id','time','--since','2026-04-02T00:00:00.000000001Z','--until','2026-04-02T00:00:00.000000003Z']
report=json.loads(run('offset-fraction-report',['report','--json',*bounds]).stdout)
assert report['summary']['total_events']==report['summary']['connects']==2,'UTC/fraction boundaries wrong'
export=run('offset-fraction-export',['export','--format','jsonl',*bounds]).stdout
assert [row['ts'] for row in map(json.loads,export.splitlines())]==times[:2],'export filter/order differs from specified UTC timeline'
csv_output=run('all-time-order',['export','--format','csv','--run-id','time']).stdout
assert [row['ts'] for row in csv.DictReader(io.StringIO(csv_output))]==times,'ordering uses raw offset text rather than UTC'
run('unicode-pretty',['report','--run-id','time','--color','never'])
for index,value in enumerate(['2026-99-99','2023-02-29','雪雪雪雪','18446744073709551615w','2026-04-02T00:00:60Z','2026-04-02T00:00:00-00:00']):
    for command in ['report','export']:
        invalid=run(f'invalid-{command}-{index}',[command,'--since',value],False)
        assert not invalid.stdout,'invalid filter emitted partial data'
for command in ['report','export']:
    run(f'missing-{command}',[command,'--run-id','absent'],False)
    run(f'reversed-{command}',[command,'--since','2026-04-03','--until','2026-04-02'],False)
    run(f'equal-{command}',[command,'--since','2026-04-02','--until','2026-04-02'],False)
for index,value in enumerate(['NaN','inf','-inf']):run(f'nonfinite-{index}',['diff','--old','alpha','--new','beta-empty','--threshold',value],False)
with sqlite3.connect(database) as conn:
    conn.execute("INSERT INTO sessions(run_id,start_ts,session_name) VALUES('c-empty','2026-04-02T11:00:00Z','beta-empty')")
ambiguous=run('ambiguous-name',['diff','--old','alpha','--new','beta-empty'],False)
assert 'b-empty' in ambiguous.stderr and 'c-empty' in ambiguous.stderr and 'exact run ID' in ambiguous.stderr,'ambiguity lacks actionable IDs'
latest=json.loads(run('deterministic-tie',['report','--latest','--json']).stdout)
assert latest['meta']['run_id']=='c-empty','equal-instant session tie not deterministic'
same=json.loads(run('zero-threshold-identical',['diff','--old','time','--new','time','--threshold','0','--json']).stdout)
assert not same['changed_domains'] and not same['provider_changes'],'identical sessions reported as changed'
legacy=root/'legacy.sqlite'
with sqlite3.connect(legacy) as conn:
    conn.executescript(schema.split('CREATE TABLE sessions')[0])
    conn.executemany("INSERT INTO events(ts,run_id,event,provider,remote_ip,domain) VALUES(?,?,'connect','unknown','127.0.0.1','legacy.test')",[
        ('2026-04-02T12:00:00+02:00','later-text'),('2026-04-02T10:30:00Z','later-utc'),('2026-04-02T09:00:00Z','later-text')])
latest=json.loads(run('legacy-interleaved',['report','--latest','--json'],db=legacy).stdout)
assert latest['meta']['run_id']=='later-utc','legacy fallback uses arbitrary or lexical event time'
skeletal = root / 'skeletal.sqlite'
with sqlite3.connect(skeletal) as conn:
    conn.executescript(schema.split('CREATE TABLE sessions')[0])
    conn.executescript("""
        CREATE TABLE sessions(run_id TEXT PRIMARY KEY,end_ts TEXT);
        INSERT INTO sessions VALUES ('lost','2026-04-01');
        CREATE TABLE session_sqlite_outcomes(run_id TEXT PRIMARY KEY,observed INTEGER,persisted INTEGER,
            queue_lost INTEGER,write_lost INTEGER,metadata_lost INTEGER,failed INTEGER);
        INSERT INTO session_sqlite_outcomes VALUES ('lost',4,0,0,4,0,1);
    """)
selected = json.loads(run('skeletal-latest',['report','--latest','--json'],db=skeletal).stdout)
assert selected['session']['start_ts'] is None
assert selected['session']['end_ts'] == '2026-04-01' and selected['session']['sqlite']['write_lost'] == 4
assert selected['quality']['state'] == 'degraded' and selected['summary']['total_events'] == 0
pretty = run('skeletal-pretty',['report','--run-id','lost','--no-color'],db=skeletal).stdout
assert 'Started:  unavailable' in pretty and 'write_lost=4' in pretty and '  Duration:' not in pretty
with sqlite3.connect(skeletal) as conn:
    conn.execute("ALTER TABLE sessions ADD COLUMN start_ts TEXT")
    conn.execute("INSERT INTO sessions VALUES ('dated','2026-04-03','2026-04-02')")
for cmd in [['report','--latest','--json'], ['status']]:
    rejected = run(f'skeletal-unordered-{cmd[0]}', cmd, success=False, db=skeletal)
    assert 'Cannot identify the latest session' in rejected.stderr and not rejected.stdout
bounds_after_end = ['--since','2026-04-05','--until','2026-04-06']
selected = json.loads(run('skeletal-null-start',['report','--run-id','lost','--json',*bounds_after_end],db=skeletal).stdout)
assert selected['session']['start_ts'] is None and selected['quality']['sqlite']['write_lost'] == 4
broken=root/'bad-schema.sqlite'
with sqlite3.connect(broken) as conn:conn.execute('CREATE TABLE events(id INTEGER,event TEXT)')
run('schema-error-status',['status'],False,broken)
run('schema-error-report',['report','--json'],False,broken)
print('PASS UTC offsets/nanoseconds/order, missing/empty/named/ambiguous sessions, legacy fallback, Unicode, malformed/range/nonfinite/schema negatives',flush=True)

peers_db = root / 'report-peers.sqlite'
with sqlite3.connect(peers_db) as conn:
    conn.executescript(schema)
    conn.executemany(
        "INSERT INTO events(ts,run_id,event,provider,comm,proto,remote_ip,remote_port) VALUES(?,?,?,?,?,?,?,?)",
        [
            ('2026-01-01T23:59:59Z','a','connect','openai','worker','tcp','192.0.2.1',443),
            ('2026-01-02T01:00:00+01:00','a','connect','openai','worker','tcp','192.0.2.1',443),
            ('2026-01-02','a','connect','openai','worker','TCP','::ffff:192.0.2.1',443),
            ('2026-01-02','a','close','openai','worker','tcp','192.0.2.1',443),
            ('2026-01-02','a','alert','openai','worker','tcp','192.0.2.1',443),
            ('2026-01-02','a','connect','openai','helper\n"','udp','2001:db8::1',53),
            ('2026-01-02','a','connect','openai','worker','udp','broken',53),
            ('2026-01-02','b','connect','openai','worker','tcp','192.0.2.1',443),
            ('2026-01-03','a','connect','openai','worker','tcp','192.0.2.1',443),
        ])
window = ['report','--since','2026-01-02','--until','2026-01-03']
assert 'peers' not in json.loads(run('peers-default', [*window,'--json'], db=peers_db).stdout)
with_peers = [*window,'--peers','--alerts']
limited = json.loads(run('peers-top', [*with_peers,'--run-id','a','--top','1','--json'], db=peers_db).stdout)
assert limited['peers'] == {
    'available':True,'classified':3,'unclassified':1,'distinct_groups':2,
    'groups':[{'provider':'openai','comm':'worker','proto':'tcp','remote_ip':'192.0.2.1','remote_port':443,'openings':2}]
},limited
assert limited['alerts']['total'] == 0
combined = json.loads(run('peers-combined', [*with_peers,'--json'], db=peers_db).stdout)['peers']
assert combined['classified'] == 4 and combined['groups'][0]['openings'] == 3,combined
assert combined['groups'][1]['comm'] == 'helper\n"'
pretty = run('peers-pretty', [*with_peers,'--no-color'], db=peers_db).stdout
assert 'udp [2001:db8::1]:53' in pretty and 'comm=helper\\n"' in pretty,pretty
print('PASS peer ranking, mapped addresses, time filters, aggregation, excluded rows and literal labels')

alerts_db = root / 'report-alerts.sqlite'
with sqlite3.connect(alerts_db) as conn:
    conn.executescript(schema)
    conn.execute('ALTER TABLE events ADD COLUMN alert_json TEXT')
    for event, stored, emitted, kind in [
        ('connect', '2026-01-01', '2026-01-02T01:00:00+01:00', 'domain_match'),
        ('alert', '2026-01-02', '2026-01-02T12:00:00Z', 'max_connections'),
        ('close', '2026-01-02', None, None),
        ('connect', '2026-01-02', '2026-01-03', 'unknown_domain'),
    ]:
        receipt = json.dumps({'type':'alert','ts':emitted,'kind':kind,'severity':'warning'}) if kind else None
        conn.execute('INSERT INTO events(ts,event,run_id,alert,alert_json) VALUES(?,?,?,?,?)',
                     (stored,event,'alert-run',1,receipt))
args = ['report','--run-id','alert-run','--since','2026-01-02','--until','2026-01-03']
assert 'alerts' not in json.loads(run('alerts-default', [*args,'--json'], db=alerts_db).stdout)
alerts = json.loads(run('alerts-window', [*args,'--alerts','--json'], db=alerts_db).stdout)['alerts']
assert (alerts['total'], alerts['event_time_fallbacks']) == (3,1)
assert [(g['kind'],g['severity'],g['count']) for g in alerts['groups']] == [
    ('domain_match','warning',1), ('max_connections','warning',1), ('unclassified','unclassified',1)]
pretty = run('alerts-pretty', [*args,'--alerts','--no-color'], db=alerts_db).stdout
assert 'Stored alerts: 3' in pretty and 'domain_match [warning]: 1' in pretty

insights=root/'insights.sqlite'
timeline=[
 ('2026-01-01T00:59:59Z','connect','anthropic','a.test','1.1.1.1',999000),
 ('2026-01-01T01:00:00Z','connect','openai','b.test','2.2.2.2',None),
 ('2026-01-01T02:00:00+01:00','close','anthropic','a.test','1.1.1.1',0),
 ('2026-01-01T01:00:01Z','connect','anthropic','c.test','1.1.1.1',None),
 ('2026-01-01T01:00:02Z','close','openai','b.test','2.2.2.2',1000),
 ('2026-01-01T01:00:03Z','close','anthropic','c.test','1.1.1.1',2000),
]
with sqlite3.connect(insights) as conn:
    conn.executescript(schema)
    conn.execute("INSERT INTO sessions(run_id,start_ts,end_ts,connects,closes,session_name) VALUES('timeline','2026-01-01T00:59:59Z','2026-01-01T01:00:04Z',3,3,'timeline')")
    conn.executemany("INSERT INTO events(ts,event,provider,domain,remote_ip,duration_ms,run_id) VALUES(?,?,?,?,?,?,'timeline')",timeline)
def insight(label,bounds=(),run_id='timeline',db=insights):
    return json.loads(run(label,['report','--json','--run-id',run_id,*bounds],db=db).stdout)
full=insight('insights-full');summary=full['summary']
assert (summary['total_events'],summary['connects'],summary['closes'])==(6,3,3),'insight count regression'
assert (summary['avg_duration_ms'],summary['max_duration_ms'],summary['duration_samples'])==(1000,2000,3),'connect durations incorrectly included or valid zero excluded'
assert summary['peak_active']==2 and summary['peak_unavailable_reason'] is None and summary['peak_basis']=='max_per_session_stored_episode_balance','timeline peak/basis incorrect'
assert full['hourly_activity']==[{'hour':'2026-01-01T00:00:00Z','providers':{'anthropic':1}},{'hour':'2026-01-01T01:00:00Z','providers':{'anthropic':3,'openai':2}}],'hour bins use original offsets or wrong counts'
providers={row['provider']:row for row in full['providers']}
assert (providers['anthropic']['domains'],providers['anthropic']['ips'])==(2,1) and (providers['openai']['domains'],providers['openai']['ips'])==(1,1),'distinct provider counts incorrect'
clipped=insight('insights-clipped',['--since','2026-01-01T01:00:02Z','--until','2026-01-01T01:00:04Z'])
assert (clipped['summary']['connects'],clipped['summary']['closes'],clipped['summary']['peak_active'])==(0,2,2),'opening window balance was discarded'
assert clipped['summary']['avg_duration_ms']==1500 and clipped['summary']['duration_samples']==2,'duration window includes earlier closes'
assert clipped['meta']['metric_scope']=='selected_window' and clipped['meta']['session_metadata_scope']=='full_session' and clipped['session']['connects']==clipped['session']['closes']==3,'window metrics misrepresent full session metadata'
no_close=insight('insights-no-close',['--since','2026-01-01T00:59:59Z','--until','2026-01-01T01:00:00Z'])['summary']
assert no_close['avg_duration_ms'] is None and no_close['max_duration_ms'] is None and no_close['duration_samples']==0 and no_close['peak_active']==1,'no-close window invented duration zero'
zero=insight('insights-zero',['--since','2026-01-01T01:00:00Z','--until','2026-01-01T01:00:01Z'])['summary']
assert (zero['avg_duration_ms'],zero['max_duration_ms'],zero['duration_samples'])==(0,0,1),'legitimate zero duration is unavailable'
pretty=run('insights-pretty',['report','--run-id','timeline','--no-color'],db=insights).stdout
assert 'Close durations: avg=1000.000ms max=2000ms samples=3' in pretty and 'Observed event peak: 2' in pretty and 'Hourly Activity (UTC' in pretty,'pretty and JSON insight semantics differ'
with sqlite3.connect(insights) as conn:
    for name,count in [('independent-a',2),('independent-b',3)]:
        conn.executemany("INSERT INTO events(ts,event,provider,domain,remote_ip,run_id) VALUES('2026-01-02T00:00:00Z','connect','unknown','independent.test','3.3.3.3',?)",[(name,)]*count)
    conn.execute("INSERT INTO events(ts,event,provider,domain,remote_ip,run_id) VALUES('2026-01-03T00:00:00Z','close','unknown','orphan.test','4.4.4.4','orphan')")
independent=json.loads(run('insights-independent',['report','--json','--since','2026-01-02','--until','2026-01-03'],db=insights).stdout)
assert independent['summary']['peak_active']==3,'separate observers were added into one invented network peak'
orphan=insight('insights-orphan',run_id='orphan')['summary']
assert orphan['peak_active'] is None and orphan['peak_unavailable_reason']=='unmatched_close_in_history','missing opening history produced a confident peak'
with sqlite3.connect(insights) as conn:
    conn.executemany("INSERT INTO events(ts,event,provider,domain,remote_ip,run_id) VALUES('2026-01-04T00:00:00Z','connect',?,?,?,'ties')",[
        ('openai','z.test','2.2.2.2'),('anthropic','a.test','1.1.1.1'),('openai','a.test','2.2.2.2'),('anthropic','z.test','1.1.1.1')])
ties=insight('insights-ties',run_id='ties')
assert [row['provider'] for row in ties['providers']]==['anthropic','openai'],'provider count ties unstable'
assert [row['domain'] for row in ties['top_domains']]==['a.test','a.test','z.test','z.test'],'domain ties unstable'
assert [row['ip'] for row in ties['top_ips']]==['1.1.1.1','2.2.2.2'] and all(row['domain']=='a.test' for row in ties['top_ips']),'IP ties/domain representative arbitrary'
with sqlite3.connect(insights) as conn:conn.execute("INSERT INTO events(ts,event,provider,run_id,duration_ms) VALUES('bad-time','close','unknown','malformed',-1)")
malformed=insight('insights-malformed',run_id='malformed')
assert malformed['unbucketed_events']==1 and malformed['summary']['peak_active'] is None and malformed['summary']['peak_unavailable_reason']=='invalid_event_timestamps','invalid history silently became ordered activity'
assert malformed['summary']['avg_duration_ms'] is None and malformed['summary']['duration_samples']==0,'invalid negative duration accepted'
run('insights-malformed-range',['report','--json','--run-id','malformed','--since','2026-01-01'],False,insights)
no_duration=root/'no-duration.sqlite'
with sqlite3.connect(no_duration) as conn:
    conn.execute('CREATE TABLE events(ts TEXT,run_id TEXT,event TEXT,provider TEXT,remote_ip TEXT,domain TEXT)')
    conn.execute("INSERT INTO events VALUES('2026-01-01T00:00:00Z','minimal','connect','unknown','1.1.1.1','minimal.test')")
minimal=insight('insights-no-duration',run_id='minimal',db=no_duration)
assert minimal['summary']['avg_duration_ms'] is None and minimal['summary']['max_duration_ms'] is None and minimal['summary']['duration_samples']==0 and minimal['summary']['peak_active']==1,'missing duration metadata invented values or broke stable rowid ordering'
with sqlite3.connect(no_duration) as conn:conn.execute("INSERT INTO events(ts,run_id,event,provider,remote_ip,domain) VALUES('2026-01-05T00:00:00Z',NULL,'connect','unknown','2.2.2.2','unidentified.test')")
missing_identity=json.loads(run('insights-missing-identity',['report','--json'],db=no_duration).stdout)
assert missing_identity['summary']['peak_active'] is None and missing_identity['summary']['peak_unavailable_reason']=='run_identity_unavailable','unidentified history yielded a confident peak'
without_order=root/'without-order.sqlite'
with sqlite3.connect(without_order) as conn:
    conn.execute('CREATE TABLE events(ts TEXT PRIMARY KEY,run_id TEXT,event TEXT,provider TEXT,remote_ip TEXT,domain TEXT) WITHOUT ROWID')
    conn.execute("INSERT INTO events VALUES('2026-01-01T00:00:00Z','unordered','connect','unknown','1.1.1.1','minimal.test')")
unordered=insight('insights-without-order',run_id='unordered',db=without_order)
assert unordered['summary']['peak_active'] is None and unordered['summary']['peak_unavailable_reason']=='stable_event_order_unavailable','missing stable order fabricated a peak'
baseline=__import__('os').environ.get('RANO_REPORT_BASELINE')
if baseline:
    result=subprocess.run([baseline,'report','--sqlite',str(insights),'--run-id','timeline','--json'],capture_output=True,text=True,timeout=20)
    (root/'insights-baseline.stdout').write_text(result.stdout);(root/'insights-baseline.stderr').write_text(result.stderr)
    assert result.returncode==0 and 'avg_duration_ms' not in json.loads(result.stdout)['summary'] and 'hourly_activity' not in json.loads(result.stdout),'baseline no longer discriminates omitted report capability'
mixed=root/'mixed-socket-lifetimes.sqlite'
with sqlite3.connect(mixed) as conn:
    conn.executescript(schema)
    conn.executemany('INSERT INTO events(ts,run_id,event,provider,remote_ip,remote_port,domain,duration_ms,ownership_json) VALUES(?,?,?,?,?,?,?,?,?)',[
        ('2026-01-01T00:00:00Z','mixed','listen','anthropic','0.0.0.0',0,None,None,json.dumps({'socket_kind':'listener','remote_present':False})),
        ('2026-01-01T00:00:01Z','mixed','bind','anthropic','::',0,None,None,json.dumps({'socket_kind':'bound_udp','remote_present':False})),
        ('2026-01-01T00:00:02Z','mixed','connect','anthropic','1.1.1.1',443,'peer.test',None,json.dumps({'socket_kind':'endpoint','remote_present':True})),
        ('2026-01-01T00:00:03Z','mixed','close','anthropic','0.0.0.0',0,None,9000,json.dumps({'socket_kind':'listener','remote_present':False})),
        ('2026-01-01T00:00:04Z','mixed','close','anthropic','::',0,None,12000,json.dumps({'socket_kind':'bound_udp','remote_present':False})),
        ('2026-01-01T00:00:05Z','mixed','close','anthropic','1.1.1.1',443,'peer.test',1000,json.dumps({'socket_kind':'endpoint','remote_present':True})),
        ('2026-01-01T00:00:06Z','mixed','alert','anthropic','0.0.0.0',0,'unknown',None,None),
    ])
full=insight('mixed-socket-lifetimes',run_id='mixed',db=mixed)
summary=full['summary']
assert (summary['total_events'],summary['connects'],summary['closes'],summary['active'],summary['peak_active'])==(7,1,1,0,1),'local closes consume endpoint connections'
assert (summary['duration_samples'],summary['avg_duration_ms'],summary['max_duration_ms'])==(1,1000,1000),'local socket duration entered endpoint statistics'
assert full['providers']==[{'provider':'anthropic','events':7,'connects':1,'closes':1,'domains':1,'ips':1}],'provider metrics conflate local sockets and endpoints'
assert full['top_domains']==[{'domain':'peer.test','events':2,'provider':'anthropic','source':None}],'synthetic threshold alert entered endpoint rankings'
assert full['hourly_activity']==[{'hour':'2026-01-01T00:00:00Z','providers':{'anthropic':7}}],'raw observation counts lost local socket/alert records'
clipped=insight('mixed-socket-clipped',['--since','2026-01-01T00:00:03Z','--until','2026-01-01T00:00:06Z'],run_id='mixed',db=mixed)['summary']
assert (clipped['total_events'],clipped['connects'],clipped['closes'],clipped['peak_active'],clipped['duration_samples'])==(3,0,1,1,1),'window lost earlier endpoint opening or counted local closes'
only_local=insight('mixed-local-only',['--since','2026-01-01T00:00:03Z','--until','2026-01-01T00:00:05Z'],run_id='mixed',db=mixed)['summary']
assert (only_local['total_events'],only_local['connects'],only_local['closes'],only_local['duration_samples'])==(2,0,0,0),'local-only window invented endpoint activity'
assert only_local['peak_active'] is None and only_local['peak_unavailable_reason']=='no_selected_endpoint_events','local-only window was treated as broken endpoint chronology'
endpoint_baseline=__import__('os').environ.get('RANO_ENDPOINT_BASELINE')
if endpoint_baseline:
    result=subprocess.run([endpoint_baseline,'report','--sqlite',str(mixed),'--run-id','mixed','--json'],capture_output=True,text=True,timeout=20)
    (root/'mixed-baseline.stdout').write_text(result.stdout);(root/'mixed-baseline.stderr').write_text(result.stderr)
    assert result.returncode==0,result.stderr
    old=json.loads(result.stdout)['summary']
    assert (old['closes'],old['active'],old['peak_active'],old['duration_samples'])==(3,-2,None,3),'baseline no longer discriminates local lifetime corruption'
print('PASS independently seeded UTC hourly/duration/zero/no-close/peak/window/distinct/tie/malformed/minimal-schema and mixed local/endpoint report insights; no live-packet peak claimed',flush=True)
PY

e2e_section "Report from actual held and churning TCP sockets"
python3 - "${RANO_BIN}" "${TMP_DIR}" <<'PY' || e2e_fail "Live socket report insights failed"
import collections,datetime,json,os,pathlib,signal,socket,sqlite3,subprocess,sys,time
binary=sys.argv[1];root=pathlib.Path(sys.argv[2])/'live-report';root.mkdir();database=root/'events.sqlite'
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
pairs=[]
def open_pair():
    client=socket.create_connection(listener.getsockname());server,_=listener.accept();pairs.append((client,server))
def counts():
    if not database.exists():return (0,0)
    try:
        with sqlite3.connect(database,timeout=1) as conn:
            return conn.execute("SELECT COUNT(CASE WHEN event='connect' THEN 1 END),COUNT(CASE WHEN event='close' THEN 1 END) FROM events").fetchone()
    except sqlite3.OperationalError:return (0,0)
def wait_counts(expected):
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        assert monitor.poll() is None,'observer exited before the live workload completed'
        actual=counts()
        if actual==expected:return
        assert actual[0]<=expected[0] and actual[1]<=expected[1],f'unexpected socket counts {actual}, expected {expected}'
        time.sleep(.05)
    raise AssertionError(f'observer did not reach {expected}; got {counts()}')
monitor=None
with (root/'monitor.stdout').open('w') as stdout,(root/'monitor.stderr').open('w') as stderr:
    try:
        open_pair();open_pair()
        monitor=subprocess.Popen([binary,'--no-config','--pid',str(os.getpid()),'--no-descendants','--no-dns','--no-banner','--json',
            '--interval-ms','50','--stats-interval-ms','0','--db-flush-ms','50','--sqlite',str(database)],stdout=stdout,stderr=stderr)
        wait_counts((4,0))
        for sock in pairs.pop(0):sock.close()
        wait_counts((4,2))
        open_pair();wait_counts((6,2))
        for pair in pairs:
            for sock in pair:sock.close()
        pairs.clear();wait_counts((6,6))
        monitor.send_signal(signal.SIGINT)
        assert monitor.wait(timeout=20)==0,'live observer completed unhealthy'
    finally:
        for pair in pairs:
            for sock in pair:sock.close()
        listener.close()
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGINT);monitor.wait(timeout=20)
summaries=[row['summary'] for row in map(json.loads,(root/'monitor.stdout').read_text().splitlines()) if isinstance(row.get('summary'),dict)]
assert len(summaries)==1 and summaries[0]['sqlite_dropped']==0,'missing summary or lost durable events'
with sqlite3.connect(database) as conn:
    run_id=conn.execute('SELECT run_id FROM sessions').fetchone()[0]
    rows=conn.execute("SELECT id,ts,event,provider,duration_ms,remote_ip,domain FROM events WHERE event IN ('connect','close') ORDER BY id").fetchall()
assert len(rows)==12 and counts()==(6,6),'live socket ledger does not reconcile'
def utc(stamp):return datetime.datetime.fromisoformat(stamp.replace('Z','+00:00')).astimezone(datetime.timezone.utc)
balance=0;peak=0;durations=[];hours=collections.defaultdict(collections.Counter)
for event_id,stamp,event,provider,duration,ip,domain in sorted(rows,key=lambda row:(utc(row[1]),row[0])):
    balance+=1 if event=='connect' else -1
    assert balance>=0,'live close lacks an opening observation'
    peak=max(peak,balance)
    hours[utc(stamp).strftime('%Y-%m-%dT%H:00:00Z')][provider]+=1
    if event=='close':
        assert isinstance(duration,int) and duration>=0,'live close duration missing or invalid'
        durations.append(duration)
assert balance==0 and peak==4 and len(durations)==6,'controlled held/churning socket phases changed'
result=subprocess.run([binary,'report','--sqlite',str(database),'--run-id',run_id,'--json'],capture_output=True,text=True,timeout=20)
(root/'report.stdout').write_text(result.stdout);(root/'report.stderr').write_text(result.stderr)
assert result.returncode==0,result.stderr
report=json.loads(result.stdout);summary=report['summary']
assert (summary['connects'],summary['closes'],summary['peak_active'])==(6,6,4),'report differs from controlled live phases'
assert summary['duration_samples']==6 and abs(summary['avg_duration_ms']-sum(durations)/6)<.000001 and summary['max_duration_ms']==max(durations),'report durations differ from real stored closes'
assert report['hourly_activity']==[{'hour':hour,'providers':dict(providers)} for hour,providers in sorted(hours.items())],'live UTC bins differ from independently parsed ledger'
assert sum(row['events'] for row in report['providers'])==12 and sum(row['ips'] for row in report['providers'])==1,'live provider/IP totals changed'
print('PASS live sockets: six endpoint opens, six closes, observed ledger peak four, six real durations, UTC bins, healthy lossless writer',flush=True)
PY

e2e_section "Local socket closes preserve the live endpoint report"
python3 - "${RANO_BIN}" "${TMP_DIR}" <<'PY' || e2e_fail "Mixed live socket report failed"
import collections,json,os,pathlib,signal,socket,sqlite3,subprocess,sys,time
binary=sys.argv[1];root=pathlib.Path(sys.argv[2])/'mixed-live-report';root.mkdir();database=root/'events.sqlite'
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);udp.bind(('127.0.0.1',0))
client=socket.create_connection(listener.getsockname());server,_=listener.accept()
monitor=None
def stored():
    if not database.exists():return collections.Counter()
    try:
        with sqlite3.connect(database,timeout=1) as conn:
            counts=collections.Counter()
            for event,port,count in conn.execute('SELECT event,remote_port,COUNT(*) FROM events GROUP BY event,remote_port'):
                counts[(event,port==0)]+=count
            return counts
    except sqlite3.OperationalError:return collections.Counter()
def await_counts(expected):
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        assert monitor.poll() is None,'observer exited before mixed socket lifetimes finished'
        if stored()==expected:return
        time.sleep(.05)
    raise AssertionError(f'mixed socket observations never reached {expected}: {stored()}')
def report(label):
    result=subprocess.run([binary,'report','--sqlite',str(database),'--latest','--json'],capture_output=True,text=True,timeout=20)
    (root/f'{label}.stdout').write_text(result.stdout);(root/f'{label}.stderr').write_text(result.stderr)
    assert result.returncode==0,result.stderr
    return json.loads(result.stdout)
with (root/'monitor.stdout').open('w') as stdout,(root/'monitor.stderr').open('w') as stderr:
    try:
        monitor=subprocess.Popen([binary,'--no-config','--pid',str(os.getpid()),'--no-descendants','--include-listening','--include-udp','--no-dns','--no-banner','--json',
            '--interval-ms','50','--stats-interval-ms','0','--db-flush-ms','50','--sqlite',str(database)],stdout=stdout,stderr=stderr)
        expected=collections.Counter({('listen',True):1,('bind',True):1,('connect',False):2})
        await_counts(expected)
        listener.close();udp.close();expected[('close',True)]=2;await_counts(expected)
        held=report('endpoints-still-held')['summary']
        assert (held['total_events'],held['connects'],held['closes'],held['active'],held['peak_active'],held['duration_samples'])==(6,2,0,2,2,0),'local closes changed the two still-held endpoint connections'
        client.close();server.close();expected[('close',False)]=2;await_counts(expected)
        monitor.send_signal(signal.SIGINT)
        assert monitor.wait(timeout=20)==0,'mixed observer completed unhealthy'
    finally:
        for sock in [listener,udp,client,server]:sock.close()
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGINT);monitor.wait(timeout=20)
final=report('final');summary=final['summary']
assert (summary['total_events'],summary['connects'],summary['closes'],summary['active'],summary['peak_active'],summary['duration_samples'])==(8,2,2,0,2,2),'mixed report does not reconcile with real endpoint lifecycle'
summaries=[row['summary'] for row in map(json.loads,(root/'monitor.stdout').read_text().splitlines()) if isinstance(row.get('summary'),dict)]
assert len(summaries)==1 and summaries[0]['sqlite_dropped']==0,'mixed history lost durable events'
with sqlite3.connect(database) as conn:
    assert conn.execute('SELECT events,connects,closes FROM provider_counts').fetchone()==(8,2,2),'provider view counted local closes'
    assert conn.execute('SELECT events,connects,closes FROM session_summary').fetchone()==(8,2,2),'session view counted local closes'
    durations=[row[0] for row in conn.execute("SELECT duration_ms FROM events WHERE event='close' AND remote_port>0")]
assert len(durations)==2 and summary['max_duration_ms']==max(durations) and abs(summary['avg_duration_ms']-sum(durations)/2)<.000001,'local durations entered live report'
print('PASS real TCP listener and UDP binding open/close, two held endpoints unaffected, two endpoint closes, eight retained events and matching SQLite views',flush=True)
PY

e2e_section "Unavailable procfs refuses monitoring before creating sinks"
python3 - "${RANO_BIN}" "${TMP_DIR}" "${SQLITE_PATH}" <<'PY' || e2e_fail "Procfs capability/independent history commands failed"
import json,os,pathlib,sqlite3,subprocess,sys
binary=sys.argv[1];root=pathlib.Path(sys.argv[2])/'proc-capability';root.mkdir();history=sys.argv[3]
# Every mount occurs after unshare creates a private mount namespace. No host
# procfs or user files are changed, and all output fixtures remain retained.
isolate='set -euo pipefail\nmount --make-rprivate /\nmount -t tmpfs -o size=1m tmpfs /proc\nexec "$@"'
def isolated(label,args,success):
    result=subprocess.run(['sudo','-n','unshare','--mount','--fork','bash','-c',isolate,'rano-proc-test',binary,*args],capture_output=True,text=True,timeout=30)
    (root/f'{label}.stdout').write_text(result.stdout);(root/f'{label}.stderr').write_text(result.stderr)
    assert (result.returncode==0)==success,f'{label}: unexpected exit {result.returncode}: {result.stderr}'
    return result
database=root/'refused.sqlite';log=root/'refused.jsonl'
refused=isolated('monitor-refused',['--no-config','--once','--no-dns','--json','--sqlite',str(database),'--log-file',str(log)],False)
assert not refused.stdout and not database.exists() and not log.exists(),'unsupported backend created monitoring output or sinks'
diagnostic=json.loads(refused.stderr)
assert diagnostic['type']=='backend_unavailable' and '/proc/self/stat' in diagnostic['message'] and 'readable procfs' in diagnostic['message'],'missing actionable typed backend diagnostic'
report=json.loads(isolated('history-report',['report','--sqlite',history,'--run-id','test-run-001','--json'],True).stdout)
assert report['summary']['connects']==6 and report['summary']['closes']==3,'history queries were gated on procfs'
export=isolated('history-export',['export','--sqlite',history,'--run-id','test-run-001','--format','jsonl'],True)
assert len(list(map(json.loads,export.stdout.splitlines())))==9,'export lost stored events without procfs'
comparison=json.loads(isolated('history-diff',['diff','--sqlite',history,'--old','test-run-001','--new','test-run-001','--json'],True).stdout)
assert not comparison['provider_changes'] and not comparison['changed_domains'],'same-history diff changed without procfs'
status=isolated('history-status',['status','--sqlite',history,'--format','{active}|{total}'],True)
assert status.stdout.strip()=='0|4','latest history status invented current activity or lost lifetime counts without procfs'
config=json.loads(isolated('configuration-show',['config','show','--no-config','--json'],True).stdout)
assert isinstance(config,dict) and config,'configuration inspection unavailable without procfs'
baseline=os.environ.get('RANO_PLATFORM_BASELINE')
if baseline:
    old_database=root/'baseline.sqlite'
    result=subprocess.run(['sudo','-n','unshare','--mount','--fork','bash','-c',isolate,'rano-proc-test',baseline,'--no-config','--once','--no-dns','--json','--sqlite',str(old_database)],capture_output=True,text=True,timeout=30)
    (root/'baseline.stdout').write_text(result.stdout);(root/'baseline.stderr').write_text(result.stderr)
    assert result.returncode!=0 and old_database.exists(),'baseline no longer discriminates initialization before backend failure'
    with sqlite3.connect(old_database) as conn:assert conn.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]==1,'baseline did not create the unobservable session'
print('PASS real private unavailable procfs: typed nonzero monitor refusal, no SQLite/file sinks; stored report/export/diff/status/config remain usable. Native Darwin remains unproven.',flush=True)
PY

e2e_section "Summary"
e2e_info "All report tests passed"
e2e_info "Tested: all data, JSON, --latest, --run-id, --top, --since, --until, pretty format, error handling"
