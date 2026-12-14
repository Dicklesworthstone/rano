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

e2e_section "Recorded process-tree and observation drilldown"
python3 - "${RANO_BIN}" "${TMP_DIR}" <<'PY'
import csv
import io
import json
import pathlib
import sqlite3
import subprocess
import sys

binary = str(pathlib.Path(sys.argv[1]).resolve())
directory = pathlib.Path(sys.argv[2]) / "history-selection"
directory.mkdir()
database = directory / "history.sqlite"
schema = """
CREATE TABLE events (
 id INTEGER PRIMARY KEY, ts TEXT NOT NULL, run_id TEXT,
 observation_id TEXT, event TEXT NOT NULL, provider TEXT,
 pid INTEGER, comm TEXT, cmdline TEXT, proto TEXT, local_ip TEXT,
 local_port INTEGER, remote_ip TEXT, remote_port INTEGER, domain TEXT,
 domain_source TEXT, ancestry_path TEXT, duration_ms INTEGER,
 alert INTEGER, alert_json TEXT, ownership_json TEXT, retry_count INTEGER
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
"""
connection = sqlite3.connect(database)
connection.executescript(schema)
records = []

def timestamp(second):
    return f"2026-01-01T00:00:{second:02d}Z"

def episode(run, observation, pid, start, root, root_start, opened, closed, alert_at=None):
    ordinal = len(records) + 1
    ownership = {
        "observation_id": observation, "inode": str(1000 + ordinal),
        "pid": pid, "start_time": str(start), "root_pid": root,
        "root_start_time": str(root_start), "socket_kind": "endpoint",
        "remote_present": True, "provider_origin": None,
        "owners": [{"pid": pid, "start_time": str(start)}],
    }
    if observation == "obs-A":
        ownership["owners"].append({"pid": 333, "start_time": "33"})
    sequence = [(opened, "connect"), (closed, "close")]
    if alert_at is not None:
        sequence.append((alert_at, "alert"))
    for second, event in sequence:
        receipt = None
        if event == "alert":
            receipt = json.dumps({
                "type": "alert", "kind": "domain_match", "severity": "warning",
                "ts": timestamp(second), "domain": observation + ".test",
                "observation_id": observation,
            })
        records.append({
            "ts": timestamp(second), "run_id": run, "observation_id": observation,
            "event": event, "provider": "anthropic", "pid": pid,
            "comm": "python", "cmdline": "python worker.py", "proto": "tcp",
            "local_ip": "127.0.0.1", "local_port": 40000 + ordinal,
            "remote_ip": "192.0.2.1", "remote_port": 443,
            "domain": observation + ".test", "domain_source": "sni",
            "ancestry_path": f"init(1) > claude({root}) > python({pid})",
            "duration_ms": (closed - opened) * 1000 if event == "close" else None,
            "alert": int(event == "alert"), "alert_json": receipt,
            "ownership_json": json.dumps(ownership), "retry_count": 0,
        })

# Identically named children, provider and peer, but different monitored roots.
# The same owner/root PID is then reused with a different recorded generation.
episode("run-one", "obs-A", 111, 11, 10, 1, 1, 10, 5)
episode("run-one", "obs-B", 222, 22, 20, 2, 2, 8, 6)
episode("run-one", "obs-C", 111, 111, 10, 99, 9, 14)
episode("run-two", "obs-D", 444, 44, 40, 4, 3, 4)
for record in records:
    columns = ",".join(record)
    connection.execute(
        f"INSERT INTO events ({columns}) VALUES ({','.join('?' for _ in record)})",
        tuple(record.values()),
    )
for run, count, connects, alerts, failed in [
    ("run-one", 8, 3, 2, 0), ("run-two", 2, 1, 0, 1),
]:
    connection.execute(
        "INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (run, timestamp(0), timestamp(20), "fixture", "fixture", "claude", "pcap",
         "rano", 100, 1000, connects, connects, 2, alerts, 0),
    )
    connection.execute("INSERT INTO session_sqlite_outcomes VALUES (?,?,?,0,0,0,0)",
                       (run, count, count))
    connection.execute("INSERT INTO session_observation_outcomes VALUES (?,?,?,?,?,NULL,NULL)",
                       (run, 5, failed, failed, failed))
connection.commit()
connection.close()
invocation = 0

def invoke(command, arguments, *, db=database, success=True):
    global invocation
    invocation += 1
    result = subprocess.run(
        [binary, command, "--sqlite", str(db), *arguments],
        capture_output=True, text=True, timeout=20,
    )
    prefix = directory / f"{invocation:03d}-{command}"
    prefix.with_suffix(".stdout").write_text(result.stdout)
    prefix.with_suffix(".stderr").write_text(result.stderr)
    prefix.with_suffix(".command.json").write_text(json.dumps(result.args))
    assert (result.returncode == 0) == success, (result.args, result.returncode, result.stderr)
    return result

fields = "observation_id,event,pid,run_id,ownership_json,alert,alert_json"

def export(arguments, *, db=database, format="jsonl"):
    result = invoke("export", ["--format", format, "--fields", fields, *arguments], db=db)
    if format == "csv":
        return list(csv.DictReader(io.StringIO(result.stdout)))
    return [json.loads(line) for line in result.stdout.splitlines()]

def report(arguments, *, db=database):
    return json.loads(invoke("report", ["--json", "--alerts", "--peers", *arguments], db=db).stdout)

whole = report([])
assert whole["summary"]["total_events"] == 10
assert whole["quality"]["sessions"] == 2
assert whole["quality"]["degraded_sessions"] == 1
cases = [
    (["--pid", "111"], {"obs-A", "obs-C"}, 5, 2, 1),
    (["--root-pid", "10"], {"obs-A", "obs-C"}, 5, 2, 1),
    (["--root-pid", "20"], {"obs-B"}, 3, 1, 1),
    (["--pid", "111", "--pid", "222"], {"obs-A", "obs-B", "obs-C"}, 8, 3, 2),
    (["--root-pid", "10", "--root-pid", "20"], {"obs-A", "obs-B", "obs-C"}, 8, 3, 2),
    (["--observation-id", "obs-A"], {"obs-A"}, 3, 1, 1),
    (["--observation-id", "obs-A", "--observation-id", "obs-B"], {"obs-A", "obs-B"}, 6, 2, 2),
    (["--pid", "111", "--root-pid", "10", "--observation-id", "obs-A"], {"obs-A"}, 3, 1, 1),
    (["--pid", "111", "--root-pid", "20"], set(), 0, 0, 0),
    (["--pid", "333"], set(), 0, 0, 0),
    (["--observation-id", "obs-a"], set(), 0, 0, 0),
    (["--observation-id", "obs-A' OR 1=1--"], set(), 0, 0, 0),
]
for arguments, observations, count, connects, alerts in cases:
    rows = export(arguments)
    assert len(rows) == count, (arguments, rows)
    assert {row["observation_id"] for row in rows} == observations
    csv_rows = export(arguments, format="csv")
    assert [(r["observation_id"], r["event"]) for r in csv_rows] == [
        (r["observation_id"], r["event"]) for r in rows
    ]
    selected = report(arguments)
    assert selected["summary"]["total_events"] == count, (arguments, selected)
    assert selected["summary"]["connects"] == connects
    assert selected["summary"]["closes"] == connects
    assert selected["alerts"]["total"] == alerts
    assert selected["peers"]["classified"] == connects
    assert sum(p["events"] for p in selected["providers"]) == count
    assert sum(sum(h["providers"].values()) for h in selected["hourly_activity"]) == count
    assert sum(d["events"] for d in selected["top_domains"]) == 2 * connects
    assert sum(ip["events"] for ip in selected["top_ips"]) == 2 * connects
    assert sum(root["connects"] for root in selected["ancestry_roots"]) == connects
    assert selected["meta"]["metric_scope"] == "selected_events"
    assert selected["quality"] == whole["quality"], arguments
    assert selected["alerts"]["session_totals"] == whole["alerts"]["session_totals"]
    alert_rows = export(["--alerts", *arguments])
    assert len(alert_rows) == alerts
    assert all(json.loads(row["alert_json"])["observation_id"] == row["observation_id"]
               for row in alert_rows)

# History before the time window establishes the selected process's balance.
window = ["--pid", "111", "--since", timestamp(4), "--until", timestamp(11)]
selected = report(window)
assert selected["summary"]["total_events"] == 3
assert selected["summary"]["peak_active"] == 2, selected
assert selected["summary"]["duration_samples"] == 1
assert len(export(window)) == 3
assert len(export(["--pid", "111", "--provider", "anthropic", "--domain", "obs-A.*"])) == 3
assert not export(["--pid", "111", "--provider", "openai"])
assert report(["--run-id", "run-two", "--pid", "111"])["summary"]["total_events"] == 0
assert report(["--run-id", "run-one", "--pid", "111"])["session"]["connects"] == 3
assert "111" in invoke("report", ["--no-color", "--pid", "111"]).stdout

# A clean selected session remains usable, but process filters cannot hide a
# different failed session in the same run/time selection or replace a file.
report(["--run-id", "run-one", "--root-pid", "10", "--strict"])
assert len(export(["--run-id", "run-one", "--root-pid", "10", "--strict"])) == 5
destination = directory / "preserved-export.jsonl"
destination.write_text("preserve this archive\n")
for selector in (["--pid", "111"], ["--pid", "999999"], ["--root-pid", "10"]):
    rejected = invoke("report", ["--json", "--strict", *selector], success=False)
    assert not rejected.stdout and "strict" in rejected.stderr
    rejected = invoke("export", ["--format", "jsonl", "--strict", "--output", str(destination), *selector], success=False)
    assert not rejected.stdout and "strict" in rejected.stderr
    assert destination.read_text() == "preserve this archive\n"

# Imported malformed identity evidence never creates a monitored-root match.
imports = directory / "imported.sqlite"
conn = sqlite3.connect(imports)
conn.executescript(schema)
for index, value in enumerate([
    '{"root_pid":10}', '{"root_pid":"10"}', '{"root_pid":10.0}',
    '{"root_pid":true}', '{', 'null', '[10]',
]):
    conn.execute(
        "INSERT INTO events(ts,run_id,observation_id,event,provider,pid,comm,proto,remote_ip,remote_port,domain,ownership_json) VALUES (?,?,?,'connect','anthropic',555,'python','tcp','192.0.2.1',443,'import.test',?)",
        (timestamp(index), "imported", "--help" if index == 0 else f"import-{index}", value),
    )
conn.commit()
conn.close()
assert len(export(["--pid", "555"], db=imports)) == 7
assert len(export(["--root-pid", "10"], db=imports)) == 1
assert report(["--root-pid", "10"], db=imports)["summary"]["total_events"] == 1
assert len(export(["--observation-id", "--help"], db=imports)) == 1
assert report(["--observation-id", "--help"], db=imports)["summary"]["total_events"] == 1

# Legacy archives retain their ordinary output. Requested unavailable identity
# selectors fail explicitly instead of silently returning an empty selection.
legacy = directory / "legacy.sqlite"
conn = sqlite3.connect(legacy)
conn.executescript("""
CREATE TABLE events(id INTEGER PRIMARY KEY,ts TEXT,run_id TEXT,event TEXT,
 provider TEXT,pid INTEGER,comm TEXT,proto TEXT,remote_ip TEXT,remote_port INTEGER,domain TEXT);
INSERT INTO events VALUES(1,'2026-01-01T00:00:00Z','legacy','connect',
 'anthropic',111,'python','tcp','192.0.2.1',443,'legacy.test');
""")
conn.close()
assert len(export(["--pid", "111"], db=legacy)) == 1
assert report(["--pid", "111"], db=legacy)["summary"]["total_events"] == 1
for arguments in (["--root-pid", "10"], ["--observation-id", "obs-A"]):
    for command, base in [("report", ["--json"]), ("export", ["--format", "jsonl"])]:
        result = invoke(command, [*base, *arguments], db=legacy, success=False)
        assert not result.stdout and ("column" in result.stderr or "archive" in result.stderr)
for arguments in (["--pid", "0"], ["--pid", "-1"], ["--pid", "bad"],
                  ["--pid", "4294967296"], ["--root-pid", "0"],
                  ["--observation-id", ""], ["--pid"]):
    for command, base in [("report", ["--json"]), ("export", ["--format", "jsonl"])]:
        assert not invoke(command, [*base, *arguments], success=False).stdout
print(f"PASS: {invocation} real CLI process/root/observation selection checks; evidence={directory}")
PY
if [ "${RANO_HISTORY_SELECTION_ONLY:-0}" = "1" ]; then
  exit 0
fi

# BEGIN PROCESS_INVENTORY_REGRESSION
e2e_section "Recorded process generations and monitored-root inventory"
python3 - "${RANO_BIN}" "${TMP_DIR}" <<'PY'
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

binary = str(Path(sys.argv[1]).resolve())
directory = Path(sys.argv[2]) / 'process-inventory'
directory.mkdir()
database = directory / 'history.sqlite'
schema = '''
CREATE TABLE events (
 id INTEGER PRIMARY KEY, ts TEXT, run_id, observation_id TEXT, event TEXT,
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

def ownership(pid, start, root, root_start, kind='endpoint'):
    return {'pid': pid, 'start_time': start, 'root_pid': root, 'root_start_time': root_start,
            'socket_kind': kind, 'remote_present': kind == 'endpoint',
            'owners': [{'pid': pid, 'start_time': start}, {'pid': 9999, 'start_time': '999'}]}

def insert(conn, *, run='alpha', observation='fixture', event='connect', second=0,
           pid=111, start='11', root=10, root_start='1', provider='anthropic',
           comm='worker', domain='a.test', ip='192.0.2.1', kind='endpoint', alert=False,
           metadata='default', ts=None):
    if metadata == 'default':
        metadata = json.dumps(ownership(pid, start, root, root_start, kind))
    receipt = json.dumps({'type': 'alert', 'kind': 'domain_match', 'severity': 'warning',
        'ts': timestamp(second), 'observation_id': observation, 'domain': domain}) if alert else None
    record = {
        'ts': timestamp(second) if ts is None else ts, 'run_id': run,
        'observation_id': observation, 'event': event, 'provider': provider, 'pid': pid,
        'comm': comm, 'cmdline': 'DO_NOT_EXPOSE_PROCESS_INVENTORY_COMMAND_LINE',
        'proto': 'udp' if kind == 'bound_udp' else 'tcp', 'local_ip': '127.0.0.1',
        'local_port': 40000 + second, 'remote_ip': ip, 'remote_port': 443 if kind == 'endpoint' else 0,
        'domain': domain, 'domain_source': 'sni', 'ancestry_path': None,
        'duration_ms': 2000 if event == 'close' else None, 'alert': int(alert),
        'alert_json': receipt, 'ownership_json': metadata, 'retry_count': 0,
    }
    conn.execute(f"INSERT INTO events ({','.join(record)}) VALUES ({','.join('?' for _ in record)})",
                 tuple(record.values()))

beta = 'beta"\\\n'
hostile_comm = 'worker"\\\n\x1b[31m'
hostile_provider = 'custom"\\\n'
maximum = '18446744073709551615'
conn = sqlite3.connect(database)
conn.executescript(schema)
# Two endpoint episodes plus a stored receipt share one recorded owner/root.
for observation, opened, closed, domain, ip in (
    ('a1', 1, 3, 'a.test', '192.0.2.1'),
    ('a2', 5, 7, 'b.test', '192.0.2.2'),
):
    insert(conn, observation=observation, second=opened, domain=domain, ip=ip)
    insert(conn, observation=observation, event='close', second=closed, domain=domain, ip=ip)
insert(conn, observation='a2', event='alert', second=6, domain='b.test', ip='192.0.2.2', alert=True)
# Reused primary PID, then reused root PID. Neither can alias an older generation.
for observation, start, root_start, opened in (('pid-reused', '111', '1', 8), ('root-reused', '111', '99', 11)):
    insert(conn, observation=observation, start=start, root_start=root_start, second=opened)
    insert(conn, observation=observation, start=start, root_start=root_start, second=opened + 2, event='close')
# Same owner/root generation, but separate labels after exec/provider changes.
insert(conn, observation='child', pid=222, start='22', root_start='99', second=14)
insert(conn, observation='exec', pid=222, start='22', root_start='99', second=15, comm='worker-exec')
insert(conn, observation='provider', pid=222, start='22', root_start='99', second=16,
       comm='worker-exec', provider='openai')
# JSON decimal strings retain the full u64 range and normalize leading zeroes.
for event, second, ticks in (('connect', 17, '000' + maximum), ('close', 19, maximum)):
    insert(conn, observation='huge', pid=4294967295, start=ticks, root=4294967294,
           root_start=ticks, second=second, event=event, comm=hostile_comm, provider=hostile_provider)
# Local sockets remain visible as process events, without invented peers/durations.
for observation, kind, opened in (('listener', 'listener', 20), ('bound', 'bound_udp', 23)):
    insert(conn, observation=observation, pid=333, start='33', root=30, root_start='3',
           comm='local', kind=kind, second=opened, event='listen' if kind == 'listener' else 'bind',
           domain='local-only-must-not-count.test', ip='0.0.0.0')
    insert(conn, observation=observation, pid=333, start='33', root=30, root_start='3',
           comm='local', kind=kind, second=opened + 2, event='close',
           domain='local-only-must-not-count.test', ip='0.0.0.0')
# Identical numeric identities from another run remain separate.
insert(conn, run=beta, observation='other-run', second=2)
insert(conn, run=beta, observation='other-run', second=4, event='close')
for run, start, events, connects, closes, peak, alerts, failed in (
    ('alpha', 0, 18, 8, 5, 4, 1, 0), (beta, 1, 2, 1, 1, 1, 0, 1),
):
    conn.execute('INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        (run, timestamp(start), timestamp(30), 'fixture', 'fixture', 'claude', 'pcap',
         'rano', 20, 0, connects, closes, peak, alerts, 0))
    conn.execute('INSERT INTO session_sqlite_outcomes VALUES (?,?,?,0,0,0,0)', (run, events, events))
    conn.execute('INSERT INTO session_observation_outcomes VALUES (?,?,?,?,?,NULL,NULL)',
        (run, 20, failed, failed, failed))
conn.commit()
conn.close()
invocation = 0
archive_hashes = {}

def invoke(arguments, *, db=database, success=True):
    global invocation
    invocation += 1
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    archive_hashes.setdefault(str(db), before)
    assert before == archive_hashes[str(db)], 'an earlier read changed the archive'
    result = subprocess.run([binary, 'report', '--sqlite', str(db), *arguments],
                            text=True, capture_output=True, timeout=20)
    prefix = directory / f'{invocation:03d}-report'
    prefix.with_suffix('.stdout').write_text(result.stdout)
    prefix.with_suffix('.stderr').write_text(result.stderr)
    prefix.with_suffix('.command.json').write_text(json.dumps(result.args, indent=2))
    assert (result.returncode == 0) == success, (result.args, result.returncode, result.stderr)
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before, 'report migrated or changed its input database'
    assert 'DO_NOT_EXPOSE_PROCESS_INVENTORY_COMMAND_LINE' not in result.stdout
    return result

def report(arguments=(), *, db=database):
    return json.loads(invoke(['--json', '--processes', '--top', '100', *arguments], db=db).stdout)

def group_key(group):
    return (group['run_id'], group['pid'], group['start_time'], group['root_pid'],
            group['root_start_time'], group['provider'], group['comm'])

plain = json.loads(invoke(['--json']).stdout)
assert 'processes' not in plain, 'process inventory changed default report output'
whole = report()
inventory = whole['processes']
assert inventory['available'] is True
assert {key: inventory[key] for key in ('total_events', 'attributed_events', 'unattributed_events',
    'identity_unknown_events', 'root_unknown_events', 'distinct_groups', 'distinct_roots')} == {
    'total_events': 20, 'attributed_events': 20, 'unattributed_events': 0,
    'identity_unknown_events': 0, 'root_unknown_events': 0, 'distinct_groups': 9, 'distinct_roots': 5,
}
assert whole['quality'] == plain['quality'] and whole['quality']['degraded_sessions'] == 1
expected_keys = [
    ('alpha', 111, '11', 10, '1', 'anthropic', 'worker'),
    ('alpha', 111, '111', 10, '1', 'anthropic', 'worker'),
    ('alpha', 111, '111', 10, '99', 'anthropic', 'worker'),
    ('alpha', 4294967295, maximum, 4294967294, maximum, hostile_provider, hostile_comm),
    (beta, 111, '11', 10, '1', 'anthropic', 'worker'),
    ('alpha', 222, '22', 10, '99', 'anthropic', 'worker'),
    ('alpha', 222, '22', 10, '99', 'anthropic', 'worker-exec'),
    ('alpha', 222, '22', 10, '99', 'openai', 'worker-exec'),
    ('alpha', 333, '33', 30, '3', 'anthropic', 'local'),
]
assert list(map(group_key, inventory['groups'])) == expected_keys, inventory['groups']
assert all(group['identity_complete'] is True and group['root_identity_complete'] is True
           for group in inventory['groups'])
first = inventory['groups'][0]
assert tuple(first[key] for key in ('events', 'connects', 'closes', 'domains', 'ips', 'alerts')) == (5, 2, 2, 2, 2, 1)
assert datetime.fromisoformat(first['first_event_ts'].replace('Z', '+00:00')) == datetime.fromisoformat(timestamp(1).replace('Z', '+00:00'))
assert datetime.fromisoformat(first['last_event_ts'].replace('Z', '+00:00')) == datetime.fromisoformat(timestamp(7).replace('Z', '+00:00'))
local = inventory['groups'][-1]
assert tuple(local[key] for key in ('events', 'connects', 'closes', 'domains', 'ips', 'alerts')) == (4, 0, 0, 0, 0, 0)
for top in (0, 1, 3, 100):
    bounded = report(['--top', str(top)])['processes']
    assert {key: value for key, value in bounded.items() if key != 'groups'} == {
        key: value for key, value in inventory.items() if key != 'groups'}
    assert list(map(group_key, bounded['groups'])) == expected_keys[:top]
assert report()['processes'] == inventory, 'equal-score group order is unstable'
pretty = invoke(['--processes', '--top', '100', '--no-color']).stdout
assert 'Recorded process inventory' in pretty and 'PID 4294967295' in pretty and maximum in pretty
assert '\x1b' not in pretty, 'stored process label injected terminal controls'

for flags, count, groups, roots in (
    (['--pid', '111'], 11, 4, 3),
    (['--root-pid', '10'], 14, 7, 3),
    (['--pid', '222', '--root-pid', '10'], 3, 3, 1),
    (['--observation-id', 'a1'], 2, 1, 1),
    (['--pid', '9999'], 0, 0, 0),
    (['--pid', '111', '--root-pid', '30'], 0, 0, 0),
    (['--pid', '111', '--pid', '222', '--observation-id', 'a2', '--observation-id', 'child'], 4, 2, 2),
    (['--root-pid', '10', '--root-pid', '30'], 18, 8, 4),
    (['--observation-id', 'A1'], 0, 0, 0),
    (['--observation-id', "a1' OR 1=1--"], 0, 0, 0),
):
    selected = report(flags)
    section = selected['processes']
    assert (section['total_events'], section['attributed_events'], section['distinct_groups'], section['distinct_roots']) == (count, count, groups, roots), (flags, section)
    assert selected['quality'] == whole['quality'], 'identity filtering hid failed session evidence'
    assert selected['summary']['total_events'] == count
selected = report(['--run-id', 'alpha', '--root-pid', '10'])
assert (selected['processes']['total_events'], selected['processes']['distinct_groups'], selected['processes']['distinct_roots']) == (12, 6, 2)
assert selected['session']['connects'] == 8, 'inventory filtering narrowed full-session totals'
assert report(['--run-id', beta])['processes']['groups'] == [inventory['groups'][4]]
assert report(['--latest'])['processes']['groups'] == [inventory['groups'][4]]
window = report(['--since', timestamp(5), '--until', timestamp(11), '--pid', '111'])
assert (window['processes']['total_events'], window['processes']['distinct_groups'], window['processes']['distinct_roots']) == (5, 2, 1)
assert [group['events'] for group in window['processes']['groups']] == [3, 2]
assert window['quality'] == report(['--since', timestamp(5), '--until', timestamp(11)])['quality']
assert not invoke(['--json', '--processes', '--strict', '--pid', '9999'], success=False).stdout
report(['--run-id', 'alpha', '--strict'])

# Preserve SQLite storage types here: INTEGER affinity would silently convert
# the string PID negative control into a valid primary owner before rano reads it.
imports = directory / 'imported.sqlite'
conn = sqlite3.connect(imports)
conn.executescript(schema)
bad_objects = [None, '{', 'null', '[]', '"object"']
for wrong_pid in (42, '41', 41.0, True):
    bad_objects.append(json.dumps(ownership(wrong_pid, '11', 10, '2')))
for index, value in enumerate(bad_objects):
    insert(conn, run='imported', pid=41, second=index, comm='bad-metadata', metadata=value)
for index, value in enumerate((11, '18446744073709551616', '-1', '1.0', '١١', ''), start=9):
    insert(conn, run='imported', pid=41, second=index, comm='bad-start',
           metadata=json.dumps(ownership(41, value, 10, '2')))
for index, value in enumerate((2, '', '18446744073709551616', '-1', 'not-ticks'), start=15):
    insert(conn, run='imported', pid=41, second=index, comm='bad-root-start',
           metadata=json.dumps(ownership(41, '11', 10, value)))
for index, value in enumerate(('10', True, 10.0, 0, -1, 4294967296), start=20):
    insert(conn, run='imported', pid=41, second=index, comm='bad-root-pid',
           metadata=json.dumps(ownership(41, '11', value, '2')))
for index, ticks in enumerate(('00011', '11'), start=26):
    insert(conn, run='imported', pid=41, second=index, comm='canonical',
           metadata=json.dumps(ownership(41, ticks, 10, '0002')))
insert(conn, run=' ', pid=41, second=28, comm='whitespace', metadata=json.dumps(ownership(41, '11', 10, '2')))
for index, run in enumerate((None, ''), start=29):
    insert(conn, run=run, pid=41, second=index)
for index, pid in enumerate((None, 0, -1, '41', 41.5, 4294967296), start=31):
    insert(conn, run='imported', pid=pid, second=index)
conn.commit()
conn.close()
imported = report(db=imports)['processes']
assert (imported['total_events'], imported['attributed_events'], imported['unattributed_events'],
        imported['identity_unknown_events'], imported['root_unknown_events'],
        imported['distinct_groups'], imported['distinct_roots']) == (37, 29, 8, 15, 20, 6, 2), imported
by_comm = {group['comm']: group for group in imported['groups']}
assert by_comm['bad-metadata']['events'] == 9
assert all(by_comm['bad-metadata'][key] is None for key in ('start_time', 'root_pid', 'root_start_time'))
assert by_comm['bad-start']['events'] == 6 and by_comm['bad-start']['start_time'] is None
assert by_comm['bad-start']['root_identity_complete'] is True
assert by_comm['bad-root-start']['events'] == 5 and by_comm['bad-root-start']['root_pid'] == 10
assert by_comm['bad-root-start']['root_start_time'] is None
assert by_comm['bad-root-pid']['events'] == 6 and by_comm['bad-root-pid']['root_pid'] is None
assert by_comm['bad-root-pid']['identity_complete'] is True and by_comm['bad-root-pid']['root_identity_complete'] is False
assert (by_comm['canonical']['events'], by_comm['canonical']['start_time'], by_comm['canonical']['root_start_time']) == (2, '11', '2')
assert by_comm['whitespace']['run_id'] == ' ', 'a nonempty literal run identity was silently trimmed'

# Non-text run IDs already violate the report quality contract. Reject the
# corrupt archive explicitly; do not invent an actor or narrow away its quality.
for label, run in (('numeric-run', 7), ('blob-run', b'opaque-run')):
    corrupt = directory / f'{label}.sqlite'
    conn = sqlite3.connect(corrupt)
    conn.executescript(schema)
    insert(conn, run=run)
    conn.commit()
    conn.close()
    rejected = invoke(['--json', '--processes'], db=corrupt, success=False)
    assert not rejected.stdout and 'run identity' in rejected.stderr

legacy = directory / 'legacy.sqlite'
conn = sqlite3.connect(legacy)
conn.executescript('''CREATE TABLE events(id INTEGER PRIMARY KEY,ts TEXT,run_id TEXT,event TEXT,
 provider TEXT,pid INTEGER,comm TEXT,proto TEXT,remote_ip TEXT,remote_port INTEGER,domain TEXT);
INSERT INTO events VALUES (1,'2026-01-01T00:00:00Z','legacy','connect','anthropic',41,NULL,'tcp','192.0.2.1',443,'legacy.test'),
 (2,'2026-01-01T00:00:02Z','legacy','close','anthropic',41,NULL,'tcp','192.0.2.1',443,'legacy.test');''')
conn.close()
legacy_section = report(db=legacy)['processes']
assert (legacy_section['total_events'], legacy_section['attributed_events'], legacy_section['identity_unknown_events'],
        legacy_section['root_unknown_events'], legacy_section['distinct_roots']) == (2, 2, 2, 2, 0)
assert len(legacy_section['groups']) == 1
legacy_group = legacy_section['groups'][0]
assert legacy_group['comm'] == 'unknown' and legacy_group['alerts'] is None
assert all(legacy_group[key] is None for key in ('start_time', 'root_pid', 'root_start_time'))
assert not legacy_group['identity_complete'] and not legacy_group['root_identity_complete']

missing_pid = directory / 'missing-pid.sqlite'
conn = sqlite3.connect(missing_pid)
conn.executescript('''CREATE TABLE events(id INTEGER PRIMARY KEY,ts TEXT,run_id TEXT,event TEXT,
 provider TEXT,comm TEXT,proto TEXT,remote_ip TEXT,remote_port INTEGER,domain TEXT);
INSERT INTO events VALUES(1,'2026-01-01T00:00:00Z','legacy','connect','anthropic','worker','tcp','192.0.2.1',443,'legacy.test');''')
conn.close()
unavailable = report(db=missing_pid)['processes']
assert unavailable['available'] is False and unavailable['groups'] == []
assert all(value is None for key, value in unavailable.items() if key not in ('available', 'groups'))
assert 'inventory unavailable' in invoke(['--processes', '--no-color'], db=missing_pid).stdout

invalid_time = directory / 'invalid-time.sqlite'
conn = sqlite3.connect(invalid_time)
conn.executescript(schema)
insert(conn, run='bad-time', observation='clock', second=0)
insert(conn, run='bad-time', observation='clock', event='close', second=2, ts='not-a-timestamp')
conn.commit()
conn.close()
timeless = report(db=invalid_time)['processes']['groups']
assert len(timeless) == 1 and timeless[0]['events'] == 2
assert timeless[0]['first_event_ts'] is None and timeless[0]['last_event_ts'] is None
assert not invoke(['--json', '--processes', '--since', timestamp(0)], db=invalid_time, success=False).stdout
empty = directory / 'empty.sqlite'
conn = sqlite3.connect(empty)
conn.executescript(schema)
conn.close()
empty_section = report(db=empty)['processes']
assert empty_section['available'] is True and empty_section['groups'] == []
assert all(value == 0 for key, value in empty_section.items() if key not in ('available', 'groups'))
(directory / 'archive-sha256.json').write_text(json.dumps(archive_hashes, indent=2))
print(f'PASS: {invocation} independent process-inventory CLI checks; all input hashes unchanged; evidence={directory}', flush=True)
PY
# END PROCESS_INVENTORY_REGRESSION
if [ "${RANO_PROCESS_INVENTORY_ONLY:-0}" = "1" ]; then
  exit 0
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
