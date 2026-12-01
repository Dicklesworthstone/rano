#!/usr/bin/env bash
set -euo pipefail

TMP_DIR=$(mktemp -d)
cleanup() {
  e2e_info "Retained report fixtures: ${TMP_DIR}"
}
trap cleanup EXIT

RANO_BIN="${RANO_BIN:-${E2E_RANO_RELEASE:-./target/release/rano}}"
if [ ! -x "${RANO_BIN}" ]; then
  e2e_fail "Compiled rano binary not found: ${RANO_BIN}"
fi

DB_PATH="${TMP_DIR}/report.sqlite"

sqlite3 "${DB_PATH}" <<'SQL'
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
    remote_is_private INTEGER,
    ip_version INTEGER,
    duration_ms INTEGER
);
CREATE TABLE sessions (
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
SQL

sqlite3 "${DB_PATH}" <<'SQL'
INSERT INTO sessions (run_id, start_ts, end_ts, host, user, patterns, domain_mode, args, interval_ms, stats_interval_ms, connects, closes)
VALUES
  ('run-1', '2026-01-17T10:00:00Z', '2026-01-17T10:10:00Z', 'test-host', 'tester', 'codex', 'ptr', 'rano --pattern codex', 1000, 5000, 2, 1),
  ('run-2', '2026-01-18T11:00:00Z', '2026-01-18T11:10:00Z', 'test-host', 'tester', 'codex, claude', 'ptr', 'rano --pattern codex --pattern claude', 1000, 5000, 3, 2);

INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version, duration_ms)
VALUES
  ('2026-01-17T10:05:00Z', 'run-1', 'connect', 'openai', 111, 'codex', 'codex', 'tcp', '127.0.0.1', 50001, '1.1.1.1', 443, 'api.openai.com', 0, 4, 1200),
  ('2026-01-17T10:06:00Z', 'run-1', 'close',   'openai', 111, 'codex', 'codex', 'tcp', '127.0.0.1', 50001, '1.1.1.1', 443, 'api.openai.com', 0, 4, 1200),
  ('2026-01-17T10:07:00Z', 'run-1', 'connect', 'google', 112, 'gemini', 'gemini', 'tcp', '127.0.0.1', 50002, '8.8.8.8', 443, 'api.google.com', 0, 4, 900),
  ('2026-01-18T11:05:00Z', 'run-2', 'connect', 'openai', 211, 'codex', 'codex', 'tcp', '127.0.0.1', 50003, '1.1.1.1', 443, 'api.openai.com', 0, 4, 800),
  ('2026-01-18T11:06:00Z', 'run-2', 'connect', 'openai', 211, 'codex', 'codex', 'tcp', '127.0.0.1', 50003, '1.1.1.1', 443, 'api.openai.com', 0, 4, 700),
  ('2026-01-18T11:07:00Z', 'run-2', 'close',   'openai', 211, 'codex', 'codex', 'tcp', '127.0.0.1', 50003, '1.1.1.1', 443, 'api.openai.com', 0, 4, 600),
  ('2026-01-18T11:08:00Z', 'run-2', 'connect', 'anthropic', 212, 'claude', 'claude', 'tcp', '127.0.0.1', 50004, '2.2.2.2', 443, 'api.anthropic.com', 0, 4, 1100),
  ('2026-01-18T11:09:00Z', 'run-2', 'close',   'anthropic', 212, 'claude', 'claude', 'tcp', '127.0.0.1', 50004, '2.2.2.2', 443, 'api.anthropic.com', 0, 4, 1100);
SQL

E2E_FIXTURES="fixture sqlite at ${DB_PATH}"
export E2E_FIXTURES

e2e_section "Fixture summary"
e2e_info "db_path=${DB_PATH}"
e2e_info "run_latest=run-2"
e2e_info "range_since=2026-01-18"
e2e_info "range_until=2026-01-19"

events_run2=$(sqlite3 "${DB_PATH}" "SELECT COUNT(*) FROM events WHERE run_id='run-2';")
connects_run2=$(sqlite3 "${DB_PATH}" "SELECT COUNT(*) FROM events WHERE run_id='run-2' AND event='connect';")
closes_run2=$(sqlite3 "${DB_PATH}" "SELECT COUNT(*) FROM events WHERE run_id='run-2' AND event='close';")

e2e_info "events_run2=${events_run2}"
e2e_info "connects_run2=${connects_run2}"
e2e_info "closes_run2=${closes_run2}"

# Pretty output (golden). Stdout is compared against the fixture; schema-compat
# warnings are stderr-only by design and asserted positively right after.
e2e_run "report latest pretty" sh -c "\"${RANO_BIN}\" report --sqlite \"${DB_PATH}\" --latest --no-color 2>\"${TMP_DIR}/pretty.stderr\""
e2e_assert_last_status 0

e2e_section "Schema-compat warnings present on stderr"
for warning_needle in "missing sqlite views" "ancestry_path column missing"; do
  if grep -Fq "${warning_needle}" "${TMP_DIR}/pretty.stderr"; then
    e2e_info "ok: ${warning_needle}"
  else
    e2e_fail "expected stderr warning not found: ${warning_needle}"
  fi
done

e2e_section "Output snippet (pretty)"
head -n 12 "${E2E_LAST_OUTPUT_FILE}" | while IFS= read -r line; do
  e2e_info "${line}"
done

expected_pretty="$(cat tests/fixtures/report_latest.txt)"
e2e_assert_last_eq "${expected_pretty}"$'\n\n'

# JSON output + schema validation + golden

e2e_run "report latest json" sh -c "\"${RANO_BIN}\" report --sqlite \"${DB_PATH}\" --latest --json 2>\"${TMP_DIR}/json.stderr\""
e2e_assert_last_status 0

e2e_section "Output snippet (json)"
head -n 6 "${E2E_LAST_OUTPUT_FILE}" | while IFS= read -r line; do
  e2e_info "${line}"
done

python3 - "${E2E_LAST_OUTPUT_FILE}" <<'PY' || e2e_fail "report schema/count/duration/peak/hourly assertions failed"
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
data = json.loads(path.read_text())

for key in ["meta", "summary", "providers", "top_domains", "top_ips"]:
    if key not in data:
        raise SystemExit(f"missing key: {key}")

assert data['session']['observation'] is None, 'legacy history must not invent observation health'
summary = data["summary"]
assert summary['avg_duration_ms']==850 and summary['max_duration_ms']==1100 and summary['duration_samples']==2,'valid close duration formula incorrect'
assert summary['peak_active']==2 and summary['peak_basis']=='max_per_session_stored_episode_balance' and summary['peak_unavailable_reason'] is None,'observed event peak incorrect'
assert data['hourly_activity']==[{'hour':'2026-01-18T11:00:00Z','providers':{'anthropic':2,'openai':3}}],'UTC hourly activity incorrect'
assert data['unbucketed_events']==0 and data['meta']['metric_scope']=='selected_sessions','scope/invalid-time metadata incorrect'
if summary.get("total_events") != 5:
    raise SystemExit(f"unexpected total_events: {summary.get('total_events')}")
if summary.get("connects") != 3:
    raise SystemExit(f"unexpected connects: {summary.get('connects')}")
if summary.get("closes") != 2:
    raise SystemExit(f"unexpected closes: {summary.get('closes')}")

providers = {p["provider"]: p for p in data["providers"]}
assert all(provider['domains']==provider['ips']==1 for provider in providers.values()),'provider distinct counts incorrect'
if providers.get("openai", {}).get("events") != 3:
    raise SystemExit("openai event count mismatch")
if providers.get("anthropic", {}).get("events") != 2:
    raise SystemExit("anthropic event count mismatch")
PY

NORMALIZED_JSON="${TMP_DIR}/report_latest.normalized.json"
python3 - "${E2E_LAST_OUTPUT_FILE}" "${NORMALIZED_JSON}" <<'PY' || e2e_fail "report JSON normalization failed"
import json
import sys
from pathlib import Path

src = Path(sys.argv[1])
dst = Path(sys.argv[2])

data = json.loads(src.read_text())
meta = data.get("meta", {})
meta["generated_at"] = "PLACEHOLDER"
data["meta"] = meta

dst.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")
PY

E2E_LAST_OUTPUT_FILE="${NORMALIZED_JSON}"
expected_json="$(cat tests/fixtures/report_latest.json)"
e2e_assert_last_eq "${expected_json}"$'\n'

# Time range filter sanity check

e2e_run "report range json" sh -c "\"${RANO_BIN}\" report --sqlite \"${DB_PATH}\" --since 2026-01-18 --until 2026-01-19 --json 2>\"${TMP_DIR}/range.stderr\""
e2e_assert_last_status 0

python3 - "${E2E_LAST_OUTPUT_FILE}" <<'PY' || e2e_fail "filtered report summary failed"
import json
import sys
from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text())
summary = data.get("summary", {})
if summary.get("total_events") != 5:
    raise SystemExit(f"range total_events mismatch: {summary.get('total_events')}")
PY

e2e_section "Durable observation quality from real complete and incomplete polls"
python3 - "${RANO_BIN}" "${TMP_DIR}" <<'PY' || e2e_fail "durable observation health regression failed"
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys

if sys.platform != 'linux':
    print('SKIP live Linux observation health; seeded/legacy report checks completed')
    sys.exit(0)

binary = str(Path(sys.argv[1]).resolve())
artifacts = Path(sys.argv[2]) / 'observation-health'
artifacts.mkdir()
missing_pid = 2147483647
assert not Path(f'/proc/{missing_pid}').exists(), 'absent-PID negative control is not absent'

def run(name, command):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    (artifacts / f'{name}.out').write_bytes(result.stdout)
    (artifacts / f'{name}.err').write_bytes(result.stderr)
    (artifacts / f'{name}.status').write_text(f'{result.returncode}\n')
    return result

with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    listener.settimeout(5)
    client = socket.create_connection(listener.getsockname(), timeout=5)
    peer, _ = listener.accept()
    with client, peer:
        port = listener.getsockname()[1]
        for label, degraded in [('incomplete', True), ('healthy', False)]:
            database = artifacts / f'{label}.sqlite'
            command = [binary, '--no-config', '--once', '--json', '--no-banner', '--no-dns',
                       '--no-descendants', '--pattern', 'rano-observation-health-unmatched',
                       '--pid', str(os.getpid()), '--sqlite', str(database)]
            if degraded:
                command += ['--pid', str(missing_pid)]
            monitor = run(f'{label}-monitor', command)
            assert monitor.returncode == int(degraded), (label, monitor.returncode, monitor.stderr)
            summaries = [item['summary'] for line in monitor.stdout.splitlines()
                         if 'summary' in (item := json.loads(line))]
            assert len(summaries) == 1, (label, 'expected one final summary', summaries)
            summary = summaries[0]
            with sqlite3.connect(database) as connection:
                captured = connection.execute(
                    "SELECT COUNT(*) FROM events WHERE pid=? AND event='connect' AND (local_port=? OR remote_port=?)",
                    (os.getpid(), port, port)).fetchone()[0]
                assert captured == 2, (label, 'both held endpoints must be observed', captured)
                run_id, end = connection.execute('SELECT run_id,end_ts FROM sessions').fetchone()
                assert end is not None, (label, 'session did not finalize')
                event_count = connection.execute('SELECT COUNT(*) FROM events').fetchone()[0]
            connection.close()
            original = hashlib.sha256(database.read_bytes()).hexdigest()
            reported = run(f'{label}-report', [binary, 'report', '--sqlite', str(database),
                                             '--run-id', run_id, '--json'])
            assert reported.returncode == 0, reported.stderr
            data = json.loads(reported.stdout)
            observation = data['session'].get('observation')
            assert observation is not None, (label, 'durable observation outcome is missing')
            assert observation == {
                'polls': 1, 'incomplete_polls': int(degraded),
                'observation_errors': int(degraded), 'failed': degraded,
                'pcap': None, 'ptr': None,
            }, (label, observation)
            for field in ('polls', 'incomplete_polls', 'observation_errors'):
                assert summary[field] == observation[field], (label, field, summary, observation)
            assert summary['observation_failed'] == degraded
            persistence = data['session']['sqlite']
            assert persistence['failed'] is False, (label, persistence)
            assert persistence['observed'] == persistence['persisted'] == event_count
            assert persistence['queue_lost'] == persistence['write_lost'] == persistence['metadata_lost'] == 0
            assert data['summary']['connects'] == summary['connects'] >= 2
            assert data['summary']['closes'] == summary['closes'] == 0
            pretty = run(f'{label}-pretty', [binary, 'report', '--sqlite', str(database),
                                            '--run-id', run_id, '--no-color'])
            assert pretty.returncode == 0, pretty.stderr
            quality = b'degraded' if degraded else b'no recorded failures'
            assert b'Observation quality: ' + quality in pretty.stdout, pretty.stdout
            assert hashlib.sha256(database.read_bytes()).hexdigest() == original, 'report changed history'
            print(f'PASS {label}: two real endpoints, polls=1, incomplete={int(degraded)}, '
                  f'observation.failed={degraded}, SQLite failed=False, final report reconciles')
print(f'Observation health evidence retained at {artifacts}')
PY
