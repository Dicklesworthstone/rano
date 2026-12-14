#!/usr/bin/env bash
# E2E Test: Alert Thresholds
# Tests the alert system for domain patterns, connection thresholds, and duration alerts
#
# This test verifies:
# - Domain watch alerts trigger on matching patterns
# - Max-connections alert fires at threshold
# - Cooldown prevents duplicate alerts
# - JSON alerts join stdout; pretty alerts use stderr
# - SQLite stores alert=true for alert-triggering events
#
# Prerequisites:
# - rano binary built (cargo build)
# - SQLite3 available for database verification

set -euo pipefail

RANO="${RANO:-${E2E_RANO_DEBUG}}"
TEST_SQLITE="/tmp/rano-e2e-alerts-$$.sqlite"
TEST_LOG="/tmp/rano-e2e-alerts-$$.log"

# Cleanup on exit
cleanup() {
    e2e_info "Retained alert fixtures: ${TEST_SQLITE}, ${TEST_LOG}"
}
trap cleanup EXIT

e2e_section "Setup"
e2e_info "rano=${RANO}"
e2e_info "test_sqlite=${TEST_SQLITE}"
e2e_info "test_log=${TEST_LOG}"

# Ensure rano binary exists
if [ ! -x "${RANO}" ]; then
    e2e_fail "rano binary not found at ${RANO}. Run 'cargo build' first."
fi

# Test 1: Verify alert CLI flags are accepted
e2e_section "Test 1: Alert CLI flags parsing"
e2e_run "parse alert flags" "${RANO}" --help

e2e_assert_last_status 0
e2e_assert_last_contains "--alert-domain"
e2e_assert_last_contains "--alert-max-connections"
e2e_assert_last_contains "--alert-duration-ms"
e2e_assert_last_contains "--alert-active-duration-ms"
e2e_assert_last_contains "--alert-unknown-domain"
e2e_assert_last_contains "--alert-unknown-grace-ms"
e2e_assert_last_contains "--alert-new-peer"
e2e_assert_last_contains "--alert-new-domain"
e2e_assert_last_contains "--alert-bell"
e2e_assert_last_contains "--alert-cooldown-ms"
e2e_info "PASS: All alert flags present in help"

# Test 2: Run rano with --once and alert config (no matching processes)
e2e_section "Test 2: Alert config with no matching processes"
e2e_run "once with alert config" "${RANO}" \
    --pattern "nonexistent-process-xyz" \
    --sqlite "${TEST_SQLITE}" \
    --alert-domain "*.malicious.com" \
    --alert-max-connections 100 \
    --alert-duration-ms 60000 \
    --once \
    --no-banner

# This should succeed even with no matching processes
# (It will just not find any connections)
e2e_info "PASS: rano accepts alert configuration"

# Test 3: Verify SQLite schema has alert column
e2e_section "Test 3: SQLite schema includes alert column"
e2e_run "check schema" sqlite3 "${TEST_SQLITE}" ".schema events"

e2e_assert_last_contains "alert"
e2e_assert_last_contains "alert_json"
e2e_info "PASS: SQLite events table has alert column"

# Test 4: Verify alert flags in JSON summary
e2e_section "Test 4: JSON summary includes alert counts"
e2e_run "json summary" "${RANO}" \
    --pattern "nonexistent-process-xyz" \
    --sqlite "${TEST_SQLITE}" \
    --json \
    --once \
    --no-banner 2>&1

e2e_assert_last_contains "alerts"
e2e_assert_last_contains "alerts_suppressed"
e2e_info "PASS: JSON summary includes alert count fields"

# Test 5: Verify --no-alerts disables alerting
e2e_section "Test 5: --no-alerts flag"
e2e_run "no-alerts mode" "${RANO}" \
    --pattern "nonexistent-process-xyz" \
    --alert-domain "*.evil.com" \
    --no-alerts \
    --once \
    --no-banner 2>&1

e2e_assert_last_status 0
e2e_info "PASS: --no-alerts flag accepted"

# Test 6: Verify alert cooldown flag
e2e_section "Test 6: Alert cooldown configuration"
e2e_run "custom cooldown" "${RANO}" \
    --pattern "nonexistent-process-xyz" \
    --alert-max-connections 10 \
    --alert-cooldown-ms 5000 \
    --once \
    --no-banner 2>&1

e2e_assert_last_status 0
e2e_info "PASS: --alert-cooldown-ms flag accepted"

# Test 7: Multiple alert domains
e2e_section "Test 7: Multiple alert domain patterns"
e2e_run "multiple domains" "${RANO}" \
    --pattern "nonexistent-process-xyz" \
    --alert-domain "*.evil.com" \
    --alert-domain "*.malware.org" \
    --alert-domain "bad.site.net" \
    --once \
    --no-banner 2>&1

e2e_assert_last_status 0
e2e_info "PASS: Multiple --alert-domain flags accepted"

# Test 8: Combined alert configuration
e2e_section "Test 8: Combined alert configuration"
e2e_run "all alert options" "${RANO}" \
    --pattern "nonexistent-process-xyz" \
    --alert-domain "*.suspicious.com" \
    --alert-max-connections 50 \
    --alert-max-per-provider 20 \
    --alert-duration-ms 30000 \
    --alert-unknown-domain \
    --alert-cooldown-ms 15000 \
    --sqlite "${TEST_SQLITE}" \
    --once \
    --no-banner 2>&1

e2e_assert_last_status 0
e2e_info "PASS: All alert options combined work together"

# Test 9: Verify alert column type in SQLite
e2e_section "Test 9: SQLite alert column stores integers"
e2e_run "check column type" sqlite3 "${TEST_SQLITE}" "PRAGMA table_info(events);"

e2e_assert_last_contains "alert"
e2e_info "PASS: Alert column present in SQLite schema"

e2e_section "Live alert triggers, cooldowns and concurrent negative control"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "live alert matrix failed; inspect retained captures"
import json
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

binary = str(Path(sys.argv[1]).resolve())
root = Path(tempfile.mkdtemp(prefix='alerts-', dir=sys.argv[2]))
print(f'  retained fixtures={root}')
holder_code = '''import json,socket,sys
s=socket.socket();s.bind(('127.0.0.1',0));s.listen()
print(json.dumps({'ready':True}),flush=True)
for _ in range(3):
 sys.stdin.read(1);c=socket.socket();c.connect(s.getsockname());a,_=s.accept()
 sys.stdin.read(1);c.close();a.close()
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
    raise AssertionError(f'no {description}; captures retained')

cases = [
    ('sequential', ['--no-dns', '--alert-max-connections', '3', '--alert-max-per-provider', '3'], {}),
    ('threshold', ['--no-dns', '--alert-max-connections', '2', '--alert-max-per-provider', '2'], {'max_connections':1, 'max_per_provider':1}),
    ('unknown', ['--no-dns', '--alert-unknown-domain'], {'unknown_domain':1}),
    ('domain', ['--domain-mode', 'ptr', '--alert-domain', '*'], {'domain_match':1}),
    ('duration', ['--no-dns', '--alert-duration-ms', '1'], {'long_duration':6}),
    ('disabled', ['--no-dns', '--alert-max-connections', '1', '--alert-max-per-provider', '1', '--alert-unknown-domain', '--alert-duration-ms', '1', '--no-alerts'], {}),
]
for name, flags, expected in cases:
    case = root / name; case.mkdir()
    # Keep argv[0] independent of the runtime installation path: a path containing
    # "codex" would conflict with the intentional Claude marker in this fixture.
    holder = subprocess.Popen(['python3', '-u', '-c', holder_code, 'claude'], executable=sys.executable,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    json.loads(holder.stdout.readline())
    monitor = None
    try:
        command = [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants', '--interval-ms', '20',
            '--json', '--no-banner', '--stats-interval-ms', '0', '--sqlite', str(case / 'events.sqlite'),
            '--log-format', 'json', '--log-file', str(case / 'file.jsonl'), '--alert-cooldown-ms', '100000', *flags]
        with (case / 'stdout.jsonl').open('w') as stdout, (case / 'stderr').open('w') as stderr:
            monitor = subprocess.Popen(command, stdout=stdout, stderr=stderr)
            for cycle in range(3):
                holder.stdin.write('o');holder.stdin.flush()
                until(lambda: sum(row.get('event')=='connect' for row in records(case/'stdout.jsonl'))==2*(cycle+1), monitor, 'confirmed connects')
                time.sleep(0.05)
                holder.stdin.write('c');holder.stdin.flush()
                until(lambda: sum(row.get('event')=='close' for row in records(case/'stdout.jsonl'))==2*(cycle+1), monitor, 'confirmed closes')
            monitor.send_signal(signal.SIGINT);assert monitor.wait(timeout=20)==0, 'monitor failed'
        output = records(case/'stdout.jsonl')
        alerts = [row for row in output if row.get('type')=='alert']
        actual = {}
        for alert in alerts: actual[alert['kind']] = actual.get(alert['kind'],0)+1
        assert actual == expected, f'{name}: unexpected alert kinds/counts {actual}'
        summary = next(row['summary'] for row in reversed(output) if 'summary' in row)
        assert summary['connects']==6 and summary['closes']==6 and summary['active']==0, 'workload did not complete'
        assert summary['per_provider']['anthropic']==6, 'lifetime totals changed'
        assert summary['peak_active']==2, 'per-row transient inflated sampled peak'
        if name == 'threshold':
            assert all(alert['actual']==2 for alert in alerts), 'threshold used lifetime count'
            assert summary['alerts_suppressed']>0, 'cooldown suppression not exercised'
        if name == 'domain': assert all(alert['domain'] for alert in alerts), 'empty domain trigger'
        file_alerts = [row for row in records(case/'file.jsonl') if row.get('type')=='alert']
        assert file_alerts == alerts, 'file alerts disagree with stdout'
        with sqlite3.connect(case/'events.sqlite') as conn:
            flagged = conn.execute('SELECT event, count(*) FROM events WHERE alert=1 GROUP BY event').fetchall()
            total = conn.execute('SELECT count(*) FROM events').fetchone()[0]
            receipts = [row[0] for row in conn.execute('SELECT alert_json FROM events WHERE alert=1')]
        emitted = [line for line in (case/'stdout.jsonl').read_text().splitlines()
            if json.loads(line).get('type')=='alert']
        assert all(isinstance(receipt, str) for receipt in receipts), f'{name}: missing alert receipt'
        assert sorted(receipts)==sorted(emitted), f'{name}: durable receipts differ from emitted JSON'
        flags_by_event = dict(flagged)
        expected_flag = 'alert' if name=='threshold' else 'close' if name=='duration' else 'connect'
        assert flags_by_event == ({expected_flag:len(alerts)} if alerts else {}), f'{name}: cooldown-aware flags disagree'
        assert summary['sqlite']['observed']==total and summary['sqlite']['persisted']==total and summary['sqlite_dropped']==0, 'alert rows did not reconcile'
        export = subprocess.run([binary,'export','--sqlite',str(case/'events.sqlite'),'--format','jsonl'],capture_output=True,text=True,timeout=20)
        (case/'export.jsonl').write_text(export.stdout);(case/'export.stderr').write_text(export.stderr)
        assert export.returncode==0 and len([row for row in map(json.loads,export.stdout.splitlines()) if row.get('alert')==1])==len(alerts), 'export lost flagged rows'
        exported = [row['alert_json'] for row in map(json.loads,export.stdout.splitlines()) if row.get('alert')==1]
        assert sorted(exported)==sorted(emitted), f'{name}: export changed alert receipts'
        print(f'  PASS {name}: six opens/closes, kinds={actual}, cooldown/durable/file/export semantics')
    finally:
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGINT);monitor.wait(timeout=20)
        holder.terminate();holder.wait(timeout=5)

# One held endpoint first warns while PTR is pending, then matches a watched
# hostname. Keep the listener outside the selected PID so cooldowns cannot
# accidentally put the two alerts on different endpoints.
case = root / 'late-domain-receipts'; case.mkdir()
listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen()
listener.settimeout(5)
holder_code = '''import json,socket,sys
current=socket.create_connection(('127.0.0.1',int(sys.argv[1])))
print(json.dumps({'ready':True}),flush=True)
sys.stdin.read(1)
'''
holder = subprocess.Popen(['python3', '-u', '-c', holder_code,
    str(listener.getsockname()[1]), 'claude'], executable=sys.executable,
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
accepted = None
monitor = None
try:
    accepted = listener.accept()[0]
    json.loads(holder.stdout.readline())
    command = [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants', '--interval-ms', '20',
        '--json', '--no-banner', '--stats-interval-ms', '0', '--domain-mode', 'ptr',
        '--alert-unknown-domain', '--alert-domain', '*', '--alert-cooldown-ms', '100000',
        '--sqlite', str(case/'events.sqlite'), '--log-format', 'json', '--log-file', str(case/'file.jsonl')]
    with (case/'stdout.jsonl').open('w') as stdout, (case/'stderr').open('w') as stderr:
        monitor = subprocess.Popen(command, stdout=stdout, stderr=stderr)
        until(lambda: sum(row.get('type')=='alert' for row in records(case/'stdout.jsonl'))==2,
            monitor, 'unknown and resolved alerts on one held endpoint')
        assert holder.poll() is None, 'endpoint closed before hostname correction'
        monitor.send_signal(signal.SIGTERM);assert monitor.wait(timeout=5)==0
    output = records(case/'stdout.jsonl')
    alerts = [row for row in output if row.get('type')=='alert']
    assert [row['kind'] for row in alerts]==['unknown_domain', 'domain_match'], alerts
    assert alerts[1]['domain'] and alerts[1]['domain_source']=='ptr'
    observation_id = alerts[0]['observation_id']
    assert alerts[1]['observation_id']==observation_id, 'alerts described different observations'
    assert sum(row.get('event')=='connect' for row in output)==1, 'fixture selected more than one endpoint'
    assert [row for row in records(case/'file.jsonl') if row.get('type')=='alert']==alerts
    emitted = [line for line in (case/'stdout.jsonl').read_text().splitlines()
        if json.loads(line).get('type')=='alert']
    with sqlite3.connect(case/'events.sqlite') as conn:
        rows = conn.execute('SELECT event,alert,alert_json,observation_id,pid,domain FROM events ORDER BY id').fetchall()
    assert len(rows)==2 and [row[0] for row in rows]==['connect','alert'], rows
    assert all(row[1]==1 and row[3]==observation_id and row[4]==holder.pid for row in rows), rows
    assert [row[2] for row in rows]==emitted, 'later domain alert replaced the original receipt'
    assert json.loads(rows[0][2])['kind']=='unknown_domain' and rows[0][5]==alerts[1]['domain']
    summary = next(row['summary'] for row in reversed(output) if 'summary' in row)
    assert summary['connects']==1 and summary['closes']==0 and summary['active']==1
    assert summary['alerts']==2 and summary['sqlite']['observed']==2 and summary['sqlite']['persisted']==2
    assert not summary['sqlite']['failed'] and summary['sqlite_dropped']==0
    assert all(summary['sqlite'][key]==0 for key in ('queue_lost','write_lost','metadata_lost'))
    export = subprocess.run([binary,'export','--sqlite',str(case/'events.sqlite'),
        '--format','jsonl','--fields','event,alert,alert_json'],capture_output=True,text=True,timeout=20)
    (case/'export.jsonl').write_text(export.stdout);(case/'export.stderr').write_text(export.stderr)
    assert export.returncode==0, export.stderr
    exported = list(map(json.loads, export.stdout.splitlines()))
    assert [row['alert_json'] for row in exported]==emitted
    print('  PASS held endpoint: unknown and resolved alerts retain two immutable receipts, one connection, no loss')
finally:
    if monitor is not None and monitor.poll() is None:
        monitor.send_signal(signal.SIGTERM)
        try: monitor.wait(timeout=5)
        except subprocess.TimeoutExpired: monitor.kill();monitor.wait()
    holder.terminate();holder.wait(timeout=5)
    if accepted is not None: accepted.close()
    listener.close()

# Provider attribution can change while one kernel socket stays established.
# These remain separate stored episodes, but must never enter retry history.
if sys.platform == 'linux':
    case = root / 'retry-held-socket'; case.mkdir()
    listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen()
    listener.settimeout(5)
    # Keep provider markers out of argv: the only changing input is the comm
    # name delivered over stdin, while the child holds the same descriptor.
    holder_code = '''import ctypes,json,os,socket,sys
current=socket.create_connection(('127.0.0.1',int(sys.argv[1])))
libc=ctypes.CDLL(None)
for line in sys.stdin:
 name=line.strip()
 assert libc.prctl(15,name.encode(),0,0,0)==0
 print(json.dumps({'pid':os.getpid(),'comm':name,'inode':os.fstat(current.fileno()).st_ino,'local':current.getsockname(),'remote':current.getpeername()}),flush=True)
'''
    holder = subprocess.Popen(['python3', '-u', '-c', holder_code,
        str(listener.getsockname()[1])], executable=sys.executable,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    accepted = None
    monitor = None
    identities = []
    try:
        accepted = listener.accept()[0]
        holder.stdin.write('claude\n');holder.stdin.flush()
        identities.append(json.loads(holder.stdout.readline()))
        command = [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants', '--interval-ms', '20',
            '--json', '--no-banner', '--no-dns', '--stats-interval-ms', '0',
            '--sqlite', str(case/'events.sqlite'), '--log-format', 'json', '--log-file', str(case/'file.jsonl'),
            '--retry-threshold', '3', '--retry-window-ms', '60000']
        with (case/'stdout.jsonl').open('w') as stdout, (case/'stderr').open('w') as stderr:
            monitor = subprocess.Popen(command, stdout=stdout, stderr=stderr)
            for episode, name in enumerate(['claude', 'codex', 'claude', 'codex', 'claude'], start=1):
                if episode > 1:
                    holder.stdin.write(name+'\n');holder.stdin.flush()
                    identities.append(json.loads(holder.stdout.readline()))
                until(lambda: sum(row.get('event')=='connect' for row in records(case/'stdout.jsonl'))==episode
                    and sum(row.get('event')=='close' for row in records(case/'stdout.jsonl'))==episode-1,
                    monitor, f'held-socket attribution episode {episode}')
                inode = identities[-1]['inode']
                kernel = [line.split() for line in Path(f'/proc/{holder.pid}/net/tcp').read_text().splitlines()[1:]
                    if line.split()[9]==str(inode)]
                assert len(kernel)==1 and kernel[0][3]=='01', 'held TCP socket stopped being established'
                identities[-1]['kernel_tuple'] = kernel[0][1:3]
            assert len({item['inode'] for item in identities})==1, 'fixture reconnected instead of changing metadata'
            assert len({tuple(item['local']) for item in identities})==1
            assert len({tuple(item['remote']) for item in identities})==1
            assert len({tuple(item['kernel_tuple']) for item in identities})==1
            assert holder.poll() is None, 'socket holder exited before monitor shutdown'
            monitor.send_signal(signal.SIGTERM);assert monitor.wait(timeout=5)==0
        (case/'held-identities.json').write_text(json.dumps(identities, indent=2))
        output = records(case/'stdout.jsonl')
        events = [row for row in output if row.get('event') in ('connect', 'close')]
        providers = [row['provider'] for row in events if row['event']=='connect']
        assert providers==['anthropic','openai','anthropic','openai','anthropic'], providers
        assert {json.loads(row['ownership_json'])['inode'] for row in events}=={str(identities[0]['inode'])}
        for path in [case/'stdout.jsonl', case/'file.jsonl']:
            assert not any(row.get('type')=='retry_warning' for row in records(path)), f'false retry warning in {path}'
        with sqlite3.connect(case/'events.sqlite') as conn:
            count = conn.execute('SELECT count(*) FROM events').fetchone()[0]
            retry_rows = conn.execute('SELECT count(*) FROM events WHERE retry_count IS NOT NULL').fetchone()[0]
        summary = next(row['summary'] for row in reversed(output) if 'summary' in row)
        assert count==9 and retry_rows==0, 'attribution turnover polluted durable retry history'
        assert summary['connects']==5 and summary['closes']==4, 'attribution episodes were lost'
        assert summary['sqlite']['persisted']==9 and summary['sqlite_dropped']==0 and summary['observation_errors']==0
        print('  PASS held socket: five attribution episodes, one established inode/flow, no stdout/file/SQLite retry warning')
    finally:
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGTERM)
            try: monitor.wait(timeout=5)
            except subprocess.TimeoutExpired: monitor.kill();monitor.wait()
        holder.terminate();holder.wait(timeout=5)
        if accepted is not None: accepted.close()
        listener.close()

    # A process can temporarily leave pattern/exclusion scope while its socket
    # remains established. Ending those attribution episodes is not a retry.
    # A separate exited-process case ensures genuine ownership loss still counts.
    scope_holder_code = '''import ctypes,json,os,socket,sys
proto=sys.argv[2]
current=socket.socket(socket.AF_INET,socket.SOCK_STREAM if proto=='tcp' else socket.SOCK_DGRAM)
current.connect(('127.0.0.1',int(sys.argv[1])))
libc=ctypes.CDLL(None)
for line in sys.stdin:
 name=line.strip()
 assert libc.prctl(15,name.encode(),0,0,0)==0
 print(json.dumps({'pid':os.getpid(),'comm':name,'inode':os.fstat(current.fileno()).st_ino,'local':current.getsockname(),'remote':current.getpeername()}),flush=True)
'''
    for selection, proto in [('pattern', 'tcp'), ('exclusion', 'udp'), ('exit', 'tcp')]:
        case = root / f'retry-scope-{selection}'; case.mkdir()
        listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen()
        listener.settimeout(5)
        holder = subprocess.Popen(['python3', '-u', '-c', scope_holder_code,
            str(listener.getsockname()[1]), proto], executable=sys.executable,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        accepted = None
        monitor = None
        identities = []
        try:
            if proto == 'tcp': accepted = listener.accept()[0]
            active_name = f'rnin{holder.pid}'
            inactive_name = f'rnout{holder.pid}'
            def rename(name):
                holder.stdin.write(name+'\n');holder.stdin.flush()
                identities.append(json.loads(holder.stdout.readline()))
            def verify_held():
                inode = identities[-1]['inode']
                rows = [line.split() for line in Path(f'/proc/{holder.pid}/net/{proto}').read_text().splitlines()[1:]
                    if line.split()[9] == str(inode)]
                assert len(rows) == 1 and rows[0][3] == '01', f'{selection}: fixture stopped being connected'
                identities[-1]['kernel_tuple'] = rows[0][1:3]
                assert len({item['inode'] for item in identities}) == 1, 'scope fixture reconnected'
                assert len({tuple(item['local']) for item in identities}) == 1
                assert len({tuple(item['remote']) for item in identities}) == 1
                assert len({tuple(item['kernel_tuple']) for item in identities}) == 1
            rename(active_name)
            scope_flags = (['--pattern', active_name] if selection == 'pattern' else
                ['--pid', str(holder.pid), '--exclude-pattern', inactive_name])
            threshold = '1' if selection == 'exit' else '3'
            command = [binary, '--no-config', *scope_flags, '--no-descendants', '--interval-ms', '20',
                '--json', '--no-banner', '--no-dns', '--stats-interval-ms', '0',
                '--sqlite', str(case/'events.sqlite'), '--log-format', 'json', '--log-file', str(case/'file.jsonl'),
                '--retry-threshold', threshold, '--retry-window-ms', '60000']
            episodes = 1 if selection == 'exit' else 4
            with (case/'stdout.jsonl').open('w') as stdout, (case/'stderr').open('w') as stderr:
                monitor = subprocess.Popen(command, stdout=stdout, stderr=stderr)
                for episode in range(1, episodes+1):
                    until(lambda: sum(row.get('event')=='connect' for row in records(case/'stdout.jsonl')) == episode
                        and sum(row.get('event')=='close' for row in records(case/'stdout.jsonl')) == episode-1,
                        monitor, f'{selection}: selected episode {episode}')
                    verify_held()
                    if episode < episodes:
                        rename(inactive_name)
                        until(lambda: sum(row.get('event')=='close' for row in records(case/'stdout.jsonl')) == episode,
                            monitor, f'{selection}: scope close {episode}')
                        verify_held()
                        rename(active_name)
                (case/'held-identities.json').write_text(json.dumps(identities, indent=2))
                assert not any(row.get('type') == 'retry_warning' for row in records(case/'stdout.jsonl')), \
                    f'{selection}: scope changes on one held socket produced false retries'
                if selection == 'exit':
                    holder.terminate();holder.wait(timeout=5)
                    until(lambda: sum(row.get('event')=='close' for row in records(case/'stdout.jsonl')) == 1,
                        monitor, 'confirmed process exit close')
                monitor.send_signal(signal.SIGTERM);assert monitor.wait(timeout=5) == 0
            output = records(case/'stdout.jsonl')
            warnings = [row for row in output if row.get('type') == 'retry_warning']
            expected_warnings = 1 if selection == 'exit' else 0
            assert len(warnings) == expected_warnings, f'{selection}: wrong retry count'
            if warnings:
                assert warnings[0]['count'] == 1 and warnings[0]['proto'] == proto and warnings[0]['pid'] == holder.pid
            assert [row for row in records(case/'file.jsonl') if row.get('type')=='retry_warning'] == warnings
            with sqlite3.connect(case/'events.sqlite') as conn:
                total = conn.execute('SELECT count(*) FROM events').fetchone()[0]
                retries = conn.execute('SELECT retry_count FROM events WHERE retry_count IS NOT NULL').fetchall()
            assert retries == ([(1,)] if selection == 'exit' else []), f'{selection}: durable false retry'
            expected_rows = 2 if selection == 'exit' else episodes*2-1
            summary = next(row['summary'] for row in reversed(output) if 'summary' in row)
            assert total == expected_rows and summary['sqlite']['persisted'] == expected_rows
            assert summary['sqlite_dropped'] == 0 and summary['observation_errors'] == 0
            print(f'  PASS {selection}: {episodes} attribution episodes, {expected_warnings} genuine retries, durable rows={total}')
        finally:
            if monitor is not None and monitor.poll() is None:
                monitor.send_signal(signal.SIGTERM)
                try: monitor.wait(timeout=5)
                except subprocess.TimeoutExpired: monitor.kill();monitor.wait()
            if holder.poll() is None: holder.terminate();holder.wait(timeout=5)
            if accepted is not None: accepted.close()
            listener.close()
else:
    print('  SKIP held-socket provider turnover: requires Linux prctl and /proc socket identity')

# TCP and UDP may share a port and PID, but must have separate retry histories
# and cooldowns. Every open/close is acknowledged by actual observer output.
case = root / 'retry-transports'; case.mkdir()
listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen()
listener.settimeout(5)
datagram = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
datagram.bind(listener.getsockname())
holder_code = '''import json,os,socket,sys
port=int(sys.argv[1]);current=None
print(json.dumps({'ready':True}),flush=True)
for line in sys.stdin:
 command=line.strip()
 if command in ('tcp','udp'):
  current=socket.socket(socket.AF_INET,socket.SOCK_STREAM if command=='tcp' else socket.SOCK_DGRAM)
  current.connect(('127.0.0.1',port))
  print(json.dumps({'proto':command,'inode':os.fstat(current.fileno()).st_ino,'local':current.getsockname(),'remote':current.getpeername()}),flush=True)
 elif command=='close':
  current.close();current=None
'''
holder = subprocess.Popen(['python3', '-u', '-c', holder_code,
    str(listener.getsockname()[1]), 'claude'], executable=sys.executable,
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
json.loads(holder.stdout.readline())
monitor = None
identities = []
try:
    command = [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants', '--interval-ms', '20',
        '--json', '--no-banner', '--no-dns', '--include-udp', '--stats-interval-ms', '0',
        '--sqlite', str(case/'events.sqlite'), '--log-format', 'json', '--log-file', str(case/'file.jsonl'),
        '--retry-threshold', '3', '--retry-window-ms', '60000']
    with (case/'stdout.jsonl').open('w') as stdout, (case/'stderr').open('w') as stderr:
        monitor = subprocess.Popen(command, stdout=stdout, stderr=stderr)
        for cycle, proto in enumerate(['tcp', 'tcp', 'udp', 'udp', 'udp', 'tcp']):
            holder.stdin.write(proto+'\n');holder.stdin.flush()
            identities.append(json.loads(holder.stdout.readline()))
            accepted = listener.accept()[0] if proto=='tcp' else None
            try:
                until(lambda: sum(row.get('event')=='connect' for row in records(case/'stdout.jsonl'))==cycle+1,
                    monitor, f'{proto} retry connect {cycle+1}')
                holder.stdin.write('close\n');holder.stdin.flush()
                until(lambda: sum(row.get('event')=='close' for row in records(case/'stdout.jsonl'))==cycle+1,
                    monitor, f'{proto} retry close {cycle+1}')
            finally:
                if accepted is not None: accepted.close()
            warnings = [row for row in records(case/'stdout.jsonl') if row.get('type')=='retry_warning']
            expected = [] if cycle<4 else ['udp'] if cycle==4 else ['udp','tcp']
            assert [row.get('proto') for row in warnings]==expected, 'retry histories or cooldowns crossed transports'
        monitor.send_signal(signal.SIGINT);assert monitor.wait(timeout=5)==0
    (case/'reconnected-identities.json').write_text(json.dumps(identities, indent=2))
    if sys.platform == 'linux':
        for proto in ['tcp', 'udp']:
            assert len({item['inode'] for item in identities if item['proto']==proto})==3, f'{proto} fixture did not replace sockets'
    output = records(case/'stdout.jsonl')
    warnings = [row for row in output if row.get('type')=='retry_warning']
    assert all(row['count']==3 and row['pid']==holder.pid and int(row['process_start_time'])>0 for row in warnings)
    assert [row for row in records(case/'file.jsonl') if row.get('type')=='retry_warning']==warnings
    with sqlite3.connect(case/'events.sqlite') as conn:
        retry_rows = conn.execute("SELECT proto,retry_count FROM events WHERE retry_count IS NOT NULL ORDER BY id").fetchall()
        count = conn.execute('SELECT count(*) FROM events').fetchone()[0]
    assert retry_rows==[('udp',3),('tcp',3)], f'incorrect durable retry rows: {retry_rows}'
    summary = next(row['summary'] for row in reversed(output) if 'summary' in row)
    assert count==12 and summary['sqlite']['persisted']==12 and summary['sqlite_dropped']==0
    print('  PASS retry transports: separate TCP/UDP histories/cooldowns, source identity, file and SQLite records')
finally:
    if monitor is not None and monitor.poll() is None:
        monitor.send_signal(signal.SIGTERM)
        try: monitor.wait(timeout=5)
        except subprocess.TimeoutExpired: monitor.kill();monitor.wait()
    holder.terminate();holder.wait(timeout=5)
    listener.close();datagram.close()

# A long poll interval must not postpone SIGTERM handling or durable finalization.
case = root / 'shutdown-long-interval'; case.mkdir()
holder = subprocess.Popen(['python3', '-u', '-c', '''import json,socket,sys
s=socket.socket();s.bind(('127.0.0.1',0));s.listen()
c=socket.socket();c.connect(s.getsockname());a,_=s.accept()
print(json.dumps({'ready':True}),flush=True)
sys.stdin.read(1)
''', 'claude'], executable=sys.executable, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
json.loads(holder.stdout.readline())
monitor = None
try:
    command = [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants', '--interval-ms', '60000',
        '--json', '--no-banner', '--no-dns', '--stats-interval-ms', '0', '--sqlite', str(case/'events.sqlite'),
        '--log-format', 'json', '--log-file', str(case/'file.jsonl')]
    with (case/'stdout.jsonl').open('w') as stdout, (case/'stderr').open('w') as stderr:
        monitor = subprocess.Popen(command, stdout=stdout, stderr=stderr)
        until(lambda: sum(row.get('event')=='connect' for row in records(case/'stdout.jsonl'))==2,
            monitor, 'held connections before long poll wait')
        time.sleep(0.1)
        started = time.monotonic()
        monitor.send_signal(signal.SIGTERM)
        assert monitor.wait(timeout=5)==0, 'SIGTERM failed to finalize the monitor'
        elapsed = time.monotonic()-started
    output = records(case/'stdout.jsonl')
    summary = next(row['summary'] for row in reversed(output) if 'summary' in row)
    assert summary['connects']==2 and summary['sqlite']['persisted']==2 and summary['sqlite_dropped']==0
    assert any('summary' in row for row in records(case/'file.jsonl')), 'file summary was not flushed'
    with sqlite3.connect(case/'events.sqlite') as conn:
        assert conn.execute('SELECT count(*) FROM events').fetchone()[0]==2
        assert conn.execute('SELECT end_ts FROM sessions').fetchone()[0] is not None, 'session was not finalized'
    print(f'  PASS long interval shutdown: SIGTERM finalized SQLite and file records in {elapsed:.3f}s')
finally:
    if monitor is not None and monitor.poll() is None:
        monitor.send_signal(signal.SIGTERM)
        try: monitor.wait(timeout=5)
        except subprocess.TimeoutExpired: monitor.kill();monitor.wait()
    holder.terminate();holder.wait(timeout=5)
PY

# BEGIN OBSERVATION_ALERT_REGRESSION
e2e_section "Partial process visibility, threshold suppression and recovery"
/usr/bin/python3 - "${RANO}" "${E2E_OUTPUT_DIR}" "${RANO_OBSERVATION_ALERT_BASELINE:-}" <<'PY' || e2e_fail "partial-observation alert regression failed; inspect retained captures"
import hashlib
import json
import os
import select
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

assert sys.platform == 'linux', 'partial-observation alert qualification requires Linux prctl and /proc'
root = Path(tempfile.mkdtemp(prefix='observation-alerts-', dir=sys.argv[2]))
print(f'  retained partial-observation fixtures={root}', flush=True)
caps = {line.split(':', 1)[0]: int(line.split()[1], 16)
        for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('Cap')}
prefix = []
if any(caps.get(name, 0) & (1 << 19) for name in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb')) or (
        os.geteuid() == 0 and caps.get('CapBnd', 0) & (1 << 19)):
    setpriv = shutil.which('setpriv')
    assert setpriv, 'setpriv is required to remove CAP_SYS_PTRACE from this privileged observer'
    prefix = [setpriv, '--bounding-set=-sys_ptrace', '--inh-caps=-sys_ptrace',
              '--ambient-caps=-sys_ptrace', '--']

holder_code = '''import ctypes,json,os,socket,sys
libc=ctypes.CDLL(None,use_errno=True)
current=[]
def reply(operation):
 print(json.dumps({'operation':operation,'pid':os.getpid(),'dumpable':libc.prctl(3,0,0,0,0),
  'sockets':[{'inode':os.fstat(s.fileno()).st_ino,'local':s.getsockname(),'remote':s.getpeername()} for s in current]}),flush=True)
reply('ready')
for line in sys.stdin:
 command=json.loads(line);operation=command['operation']
 if operation=='open':
  for _ in range(command['count']):
   current.append(socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=5))
 elif operation=='close':
  for s in current:s.close()
  current.clear()
 elif operation in ('hide','restore'):
  assert libc.prctl(4,int(operation=='restore'),0,0,0)==0,ctypes.get_errno()
 elif operation=='quit':
  break
 else:raise AssertionError(operation)
 reply(operation)
'''

def complete_records(path):
    if not path.exists(): return []
    return [json.loads(line) for line in path.read_text().splitlines(keepends=True) if line.endswith('\n')]

variants = []
if sys.argv[3]: variants.append(('baseline', str(Path(sys.argv[3]).resolve()), True))
variants.append(('candidate', str(Path(sys.argv[1]).resolve()), False))
for name, binary, baseline in variants:
    assert Path(binary).is_file() and os.access(binary, os.X_OK), f'{name}: executable unavailable: {binary}'
    case = root / name; case.mkdir()
    database = case / 'events.sqlite'
    output_path = case / 'stdout.jsonl'
    file_path = case / 'file.jsonl'
    error_path = case / 'stderr'
    listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen(16); listener.settimeout(5)
    children = []
    peers = {}
    transcript = []
    expected_endpoints = set()
    monitor = None
    stdout = output_path.open('w')
    stderr = error_path.open('w')

    def reply(child, operation):
        deadline = time.monotonic() + 5
        data = b''
        while not data.endswith(b'\n'):
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([child.stdout], [], [], remaining)[0], \
                f'{name}: target did not acknowledge {operation}'
            part = os.read(child.stdout.fileno(), 65536)
            assert part, f'{name}: target exited during {operation}'
            data += part
        result = json.loads(data)
        assert result['operation'] == operation and result['pid'] == child.pid, result
        transcript.append(result)
        (case / 'target-transcript.json').write_text(json.dumps(transcript, indent=2))
        return result

    def command(child, operation, count=None):
        request = {'operation': operation}
        if count is not None: request['count'] = count
        child.stdin.write((json.dumps(request) + '\n').encode()); child.stdin.flush()
        result = reply(child, operation)
        if operation == 'open':
            for _ in range(count):
                accepted, address = listener.accept()
                peers[(child.pid, address[1])] = accepted
            for endpoint in result['sockets']:
                expected_endpoints.add((child.pid, *endpoint['local'], *endpoint['remote']))
        if operation == 'close':
            for key in [key for key in peers if key[0] == child.pid]: peers.pop(key).close()
            assert not result['sockets'], f'{name}: target retained supposedly closed sockets'
        return result

    def snapshot():
        if not database.exists(): return None
        conn = sqlite3.connect(f'file:{database}?mode=ro', uri=True, timeout=1)
        try:
            conn.execute('BEGIN')
            if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='sessions'").fetchone(): return None
            columns = {row[1] for row in conn.execute('PRAGMA table_info(sessions)')}
            if not {'last_poll_ts', 'active_at_poll', 'poll_valid'} <= columns: return None
            poll = conn.execute('SELECT last_poll_ts,active_at_poll,poll_valid FROM sessions').fetchone()
            counts = dict(conn.execute('SELECT event,count(*) FROM events GROUP BY event'))
            alerts = [json.loads(row[0]) for row in conn.execute('SELECT alert_json FROM events WHERE alert=1 ORDER BY id')]
            return {'poll': poll, 'connects': counts.get('connect', 0), 'closes': counts.get('close', 0), 'alerts': alerts}
        finally:
            conn.close()

    def await_sample(label, active, valid, connects, closes, after=None):
        deadline = time.monotonic() + 20
        last = None
        while time.monotonic() < deadline:
            assert all(child.poll() is None for child in children), f'{name}: target exited before {label}'
            assert monitor.poll() is None, f'{name}: observer exited before {label}; see {error_path}'
            last = snapshot()
            if (last and last['poll'] and last['poll'][1:] == (active, int(valid))
                    and last['connects'] == connects and last['closes'] == closes
                    and (after is None or last['poll'][0] > after)):
                live = complete_records(output_path)
                assert sum(row.get('event') == 'connect' for row in live) == connects, f'{name}: {label} stdout lost connection openings'
                assert sum(row.get('event') == 'close' for row in live) == closes, f'{name}: {label} stdout invented or lost a close'
                result = subprocess.run([binary, 'status', '--sqlite', str(database), '--format',
                    '{active}|{total}|{anthropic}|{state}'], capture_output=True, text=True, timeout=5)
                expected = f'{active if valid else 0}|{connects}|{connects}|{"fresh" if valid else "degraded"}'
                assert result.returncode == 0 and result.stdout.strip() == expected, \
                    f'{name}: {label} status {result.returncode}: {result.stdout!r} {result.stderr!r}'
                (case / f'{label}.json').write_text(json.dumps({'sample': last, 'status': result.stdout}, indent=2))
                return last
            time.sleep(0.02)
        raise AssertionError(f'{name}: no {label} sample; last={last}')

    def assert_alerts(sample, expected_actual=None):
        alerts = sample['alerts']
        if expected_actual is None:
            assert not alerts, f'{name}: incomplete or below-threshold sample emitted {alerts}'
        else:
            assert len(alerts) == 2 and {alert['kind'] for alert in alerts} == {'max_connections', 'max_per_provider'}, alerts
            assert all(alert['threshold'] == 4 and alert['actual'] in expected_actual for alert in alerts), alerts
            assert next(alert for alert in alerts if alert['kind'] == 'max_per_provider')['provider'] == 'anthropic'

    try:
        for _ in range(2):
            child = subprocess.Popen(['/usr/bin/python3', '-u', '-c', holder_code,
                str(listener.getsockname()[1]), 'claude'], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=stderr, bufsize=0)
            children.append(child)
            ready = reply(child, 'ready')
            assert ready['dumpable'] == 1 and not ready['sockets'], ready
        hidden, visible = children
        assert len(command(hidden, 'open', 2)['sockets']) == 2
        assert len(command(visible, 'open', 1)['sockets']) == 1
        observer = prefix + [binary, '--no-config', '--pid', str(hidden.pid), '--pid', str(visible.pid),
            '--no-descendants', '--no-udp', '--no-dns', '--domain-mode', 'ptr', '--interval-ms', '20',
            '--json', '--no-banner', '--stats-interval-ms', '0', '--retry-threshold', '100',
            '--sqlite', str(database), '--log-format', 'json', '--log-file', str(file_path),
            '--alert-max-connections', '4', '--alert-max-per-provider', '4', '--alert-cooldown-ms', '600000']
        (case / 'invocation.json').write_text(json.dumps({'command': observer,
            'binary_sha256': hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
            'oracle': 'known false breach at f705aea' if baseline else 'no incomplete-sample breach',
            'parent_capabilities': caps, 'hidden_pid': hidden.pid, 'visible_pid': visible.pid}, indent=2))
        monitor = subprocess.Popen(observer, stdout=stdout, stderr=stderr)
        initial = await_sample('initial', 3, True, 3, 0)
        assert_alerts(initial)
        effective = int(next(line.split()[1] for line in Path(f'/proc/{monitor.pid}/status').read_text().splitlines()
                             if line.startswith('CapEff:')), 16)
        assert not effective & (1 << 19), 'observer retained CAP_SYS_PTRACE; hidden-target fixture is invalid'

        assert command(hidden, 'hide')['dumpable'] == 0
        assert_alerts(await_sample('hidden-before-close', 3, False, 3, 0))
        assert command(hidden, 'close')['dumpable'] == 0
        assert len(command(visible, 'open', 2)['sockets']) == 3
        # The hidden process acknowledges that its sockets are closed. The
        # observer must preserve their history until it can inspect that PID,
        # but the retained 2 + visible 3 is not a verified concurrent count.
        partial = await_sample('hidden-stale-count', 5, False, 5, 0)
        assert_alerts(partial, {4, 5} if baseline else None)
        for repeat in range(2):
            partial = await_sample(f'hidden-progress-{repeat}', 5, False, 5, 0, after=partial['poll'][0])
            assert_alerts(partial, {4, 5} if baseline else None)
        # Startup domain-mode warnings are plain stderr text even with JSON
        # event output. Parse every structured diagnostic without treating
        # those separately retained warning lines as JSON records.
        structured_errors = [json.loads(line) for line in error_path.read_text().splitlines() if line.startswith('{')]
        errors = [row for row in structured_errors if row.get('type') == 'observation_error']
        assert any(str(hidden.pid) in row['message'] for row in errors), 'target visibility failure was not reported'

        assert command(hidden, 'restore')['dumpable'] == 1
        recovered = await_sample('recovered-below-threshold', 3, True, 5, 2)
        assert_alerts(recovered, {4, 5} if baseline else None)
        with sqlite3.connect(database) as conn:
            assert conn.execute("SELECT pid,count(*) FROM events WHERE event='close' GROUP BY pid").fetchall() == [(hidden.pid, 2)], \
                'recovery did not close exactly the formerly hidden episodes'
        assert len(command(visible, 'open', 1)['sockets']) == 4
        genuine = await_sample('genuine-breach', 4, True, 6, 2)
        # A false baseline alert has already consumed its long cooldown. The
        # candidate must first emit here, using the actual four held endpoints.
        assert_alerts(genuine, {4, 5} if baseline else {4})
        if baseline:
            assert genuine['alerts'] == partial['alerts'], 'baseline false breach did not consume the configured cooldown'
        command(visible, 'close')
        drained = await_sample('healthy-empty', 0, True, 6, 6)
        assert drained['alerts'] == genuine['alerts'], 'closing endpoints produced another threshold alert'
        monitor.send_signal(signal.SIGTERM)
        assert monitor.wait(timeout=10) == 1, 'session concealed its earlier observation failures'
        stdout.close(); stderr.close()

        output = complete_records(output_path)
        summaries = [row['summary'] for row in output if 'summary' in row]
        assert len(summaries) == 1, 'missing or duplicate final summary'
        summary = summaries[0]
        assert summary['connects'] == summary['closes'] == 6 and summary['active'] == 0, summary
        assert summary['peak_active'] == (5 if baseline else 4), 'incomplete observation inflated the qualified peak'
        assert summary['per_provider'] == {'anthropic': 6} and summary['active_per_provider'] == {}, summary
        assert summary['observation_errors'] > 0 and summary['alerts'] == 2, summary
        assert not summary['stdout_failed'] and not summary['log_failed'], summary
        accounting = summary['sqlite']
        assert accounting['observed'] == accounting['persisted'] == 14, accounting
        assert not accounting['failed'] and all(accounting[key] == 0 for key in ('queue_lost', 'write_lost', 'metadata_lost')), accounting
        assert summary['sqlite_dropped'] == 0, summary
        alerts = [row for row in output if row.get('type') == 'alert']
        assert alerts == genuine['alerts'], 'stdout and durable alert payloads disagree'
        file_records = complete_records(file_path)
        assert [row for row in file_records if row.get('type') == 'alert'] == alerts, 'file omitted or changed an alert'
        assert [row for row in file_records if row.get('event') in ('connect', 'close')] == [
            row for row in output if row.get('event') in ('connect', 'close')], 'file changed the observed endpoint history'
        emitted = [line for line in output_path.read_text().splitlines() if json.loads(line).get('type') == 'alert']
        with sqlite3.connect(database) as conn:
            for event in ('connect', 'close'):
                endpoints = conn.execute('SELECT pid,local_ip,local_port,remote_ip,remote_port FROM events WHERE event=?', [event]).fetchall()
                assert len(endpoints) == 6 and set(endpoints) == expected_endpoints, f'{name}: {event} endpoint identities differ from the real sockets'
            receipts = conn.execute('SELECT event,alert_json FROM events WHERE alert=1 ORDER BY id').fetchall()
            assert receipts == [('alert', line) for line in emitted], 'durable receipts differ from emitted bytes'
            assert conn.execute('SELECT count(*) FROM events').fetchone()[0] == 14
            assert conn.execute('SELECT end_ts,connects,closes FROM sessions').fetchone()[1:] == (6, 6)
            assert conn.execute('SELECT end_ts FROM sessions').fetchone()[0], 'session was not finalized'
            assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
        ended = subprocess.run([binary, 'status', '--sqlite', str(database), '--format', '{active}|{total}|{state}'],
            capture_output=True, text=True, timeout=5)
        assert ended.returncode == 0 and ended.stdout.strip() == '0|6|ended', ended
        print(f'  PASS {name}: hidden stale5, recovered3, genuine4; peak={summary["peak_active"]}, six opens/closes, two matching alert receipts', flush=True)
    finally:
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGTERM)
            try: monitor.wait(timeout=10)
            except subprocess.TimeoutExpired: monitor.kill(); monitor.wait(timeout=5)
        for child in children:
            if child.poll() is None:
                child.terminate()
                try: child.wait(timeout=5)
                except subprocess.TimeoutExpired: child.kill(); child.wait(timeout=5)
            child.stdin.close(); child.stdout.close()
        for accepted in peers.values(): accepted.close()
        listener.close(); stdout.close(); stderr.close()
PY
# END OBSERVATION_ALERT_REGRESSION

# BEGIN WALL_CLOCK_REGRESSION
e2e_section "Elapsed durations and live stats survive wall-clock adjustments"
e2e_run "real socket lifetimes with isolated wall-clock steps" python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "wall-clock adjustment regression"
import datetime, json, os, signal, sqlite3, subprocess, sys, tempfile, time
from pathlib import Path

if sys.platform != 'linux':
    print('SKIP: process-local clock interception requires Linux')
    sys.exit(0)
binary = str(Path(sys.argv[1]).resolve())
root = Path(tempfile.mkdtemp(prefix='wall-clock-', dir=sys.argv[2]))
print(f'retained fixtures={root}', flush=True)
source = root / 'wall_clock.c'
source.write_text(r'''
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
int clock_gettime(clockid_t clock_id, struct timespec *value) {
    int result = syscall(SYS_clock_gettime, clock_id, value);
    if (result != 0 || clock_id != CLOCK_REALTIME) return result;
    int saved_errno = errno;
    const char *path = getenv("RANO_TEST_WALL_OFFSET");
    if (path) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            char buffer[32] = {0};
            ssize_t length = read(fd, buffer, sizeof(buffer) - 1);
            close(fd);
            if (length > 0) value->tv_sec += strtol(buffer, NULL, 10);
        }
    }
    errno = saved_errno;
    return result;
}
''')
library = root / 'wall_clock.so'
subprocess.run(['cc', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror', '-o', str(library), str(source)], check=True)
holder_code = r'''
import json, os, socket, sys
server=socket.socket();server.bind(('127.0.0.1',0));server.listen()
client=socket.create_connection(server.getsockname());peer,_=server.accept();server.close()
print(json.dumps({'pid':os.getpid()}),flush=True)
sys.stdin.readline();client.close();peer.close()
print('closed',flush=True);sys.stdin.readline()
'''

def query(database, sql):
    try:
        connection = sqlite3.connect(f'file:{database}?mode=ro', uri=True, timeout=.2)
        try: return connection.execute(sql).fetchone()
        finally: connection.close()
    except sqlite3.OperationalError:
        return None

def wait_for(check, label, monitor, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        assert monitor.poll() is None, f'{label}: observer exited early'
        result = check()
        if result: return result
        time.sleep(.02)
    raise AssertionError(f'timed out waiting for {label}')

def exercise(executable, label, shift, baseline=False):
    directory = root / label
    directory.mkdir()
    offset = directory / 'offset'
    offset.write_text('0')
    database = directory / 'history.sqlite'
    output_path, error_path = directory / 'stdout', directory / 'stderr'
    holder = subprocess.Popen([sys.executable, '-u', '-c', holder_code, 'claude'],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    ready = json.loads(holder.stdout.readline())
    environment = dict(os.environ, LD_PRELOAD=str(library), RANO_TEST_WALL_OFFSET=str(offset))
    monitor = None
    with output_path.open('w') as stdout, error_path.open('w') as stderr:
        try:
            monitor = subprocess.Popen([executable, '--no-config', '--pid', str(ready['pid']),
                '--no-descendants', '--no-dns', '--no-banner', '--no-color', '--interval-ms', '30',
                '--stats-interval-ms', '50', '--stats-cycle-ms', '50', '--stats-view', 'provider',
                '--stats-view', 'domain', '--alert-duration-ms', '30000', '--sqlite', str(database),
                '--log-file', str(directory / 'events.jsonl'), '--log-format', 'json'],
                env=environment, stdout=stdout, stderr=stderr)
            wait_for(lambda: query(database, "SELECT count(*) FROM events WHERE event='connect'") == (2,), 'two real opens', monitor)
            wait_for(lambda: 'Live Stats [provider]' in output_path.read_text(), 'initial live stats', monitor)
            offset.write_text(str(shift))
            def clock_stepped():
                row = query(database, 'SELECT last_poll_ts FROM sessions')
                if not row or not row[0]: return False
                timestamp = datetime.datetime.fromisoformat(row[0].replace('Z', '+00:00')).timestamp()
                return abs(timestamp - time.time() - shift) < 5
            wait_for(clock_stepped, 'poll after the clock step', monitor)
            stats_begin = output_path.stat().st_size
            def fresh_views():
                tail = output_path.read_bytes()[stats_begin:].decode()
                return all(f'Live Stats [{view}]' in tail for view in ('provider', 'domain'))
            if baseline and shift < 0:
                time.sleep(.3)
                assert not fresh_views(), 'baseline unexpectedly kept rotating after rollback'
            else:
                wait_for(fresh_views, 'both live views after the clock step', monitor)
            holder.stdin.write('close\n'); holder.stdin.flush()
            assert holder.stdout.readline().strip() == 'closed'
            wait_for(lambda: query(database, "SELECT count(*) FROM events WHERE event='close'") == (2,), 'two real closes', monitor)
            monitor.send_signal(signal.SIGTERM)
            assert monitor.wait(timeout=10) == 0, error_path.read_text()
            rows = [json.loads(line) for line in (directory / 'events.jsonl').read_text().splitlines()]
            closes = [row for row in rows if row.get('event') == 'close']
            alerts = [row for row in rows if row.get('type') == 'alert']
            report = json.loads(subprocess.check_output([executable, 'report', '--sqlite', str(database), '--latest', '--json'], text=True))
            summary = report['summary']
            if baseline:
                if shift > 0:
                    assert summary['avg_duration_ms'] > 80_000_000 and len(alerts) == 2, 'baseline did not reproduce inflated duration alerts'
                else:
                    assert summary['duration_samples'] == 0 and summary['avg_duration_ms'] is None, 'baseline did not reproduce missing duration samples'
            else:
                assert len(closes) == 2 and not alerts, 'clock adjustment created false long-duration alerts'
                assert all(0 < row['duration_ms'] < 30_000 for row in closes), closes
                assert summary['duration_samples'] == 2 and 0 < summary['avg_duration_ms'] < 30_000, summary
                assert summary['max_duration_ms'] == max(row['duration_ms'] for row in closes)
                accounting = report['session']['sqlite']
                assert accounting['observed'] == accounting['persisted'] == 4 and not accounting['failed'], accounting
            print(f'PASS {label}: clock step {shift}s, duration_samples={summary["duration_samples"]}, alerts={len(alerts)}', flush=True)
        finally:
            if monitor is not None and monitor.poll() is None:
                monitor.send_signal(signal.SIGTERM)
                try: monitor.wait(timeout=10)
                except subprocess.TimeoutExpired: monitor.kill(); monitor.wait(timeout=5)
            holder.stdin.write('exit\n'); holder.stdin.flush()
            try: holder.wait(timeout=5)
            except subprocess.TimeoutExpired: holder.kill(); holder.wait(timeout=5)
            holder.stdin.close(); holder.stdout.close()

baseline = os.environ.get('RANO_TIME_BASELINE')
if baseline:
    for shift, name in [(86_400, 'forward'), (-86_400, 'backward')]:
        exercise(str(Path(baseline).resolve()), f'baseline-{name}', shift, True)
for shift, name in [(86_400, 'forward'), (-86_400, 'backward')]:
    exercise(binary, f'candidate-{name}', shift)
PY
# END WALL_CLOCK_REGRESSION

# BEGIN PEER_BASELINE_REGRESSION
e2e_section "Live per-process peer alerts from a finalized history"
e2e_run "DNS-free known and new UDP peers, combined alert receipts and invalid baselines" \
  python3 - "${RANO}" claude <<'PY'
import json,os,socket,sqlite3,subprocess,sys,tempfile
from pathlib import Path
root=Path(tempfile.mkdtemp(prefix="peer-watch-"))
print(root)
db=root/"sessions.sqlite"
def run(session, *options, success=True):
    args=[sys.argv[1],"--no-config","--no-banner","--no-dns","--json","--once","--pid",str(os.getpid()),"--no-descendants","--include-udp","--sqlite",str(db),"--session-name",session,"--log-file",str(root/(session+".jsonl")),"--log-format","json",*options]
    p=subprocess.run(args,text=True,capture_output=True,timeout=12)
    (root/(session+".stdout")).write_text(p.stdout)
    (root/(session+".stderr")).write_text(p.stderr)
    assert (p.returncode==0)==success,(p.returncode,p.stderr,p.stdout)
    rows=[json.loads(r) for r in p.stdout.splitlines()]
    if not success:
        assert len(rows)==1 and rows[0]["type"]=="error" and "--alert-new-peer" in rows[0]["message"],rows
        assert not (root/(session+".jsonl")).exists()
        return
    alerts=[r for r in rows if r.get("type")=="alert"]
    assert alerts==[r for r in map(json.loads,(root/(session+".jsonl")).read_text().splitlines()) if r.get("type")=="alert"]
    return alerts,rows[-1]["summary"]
peers=[socket.socket(socket.AF_INET,socket.SOCK_DGRAM) for _ in range(3)]
clients=[]
for s in peers:
    s.bind(("127.0.0.1",0))
    s.settimeout(3)
def open_client(i):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    s.connect(peers[i].getsockname())
    clients.append(s)
    s.send(b"peer")
    assert peers[i].recvfrom(32)==(b"peer",s.getsockname())
open_client(0)
run("missing","--alert-new-peer","absent",success=False)
assert not db.exists()
assert run("known")[0]==[]
with sqlite3.connect(db) as c:
    reference=c.execute("SELECT run_id FROM sessions WHERE session_name='known'").fetchone()[0]
    assert c.execute("SELECT COUNT(*) FROM events WHERE event='connect'").fetchone()==(1,)
opts=["--alert-new-peer","known"]
assert run("same",*opts)[0]==[]
for i in [1,1,2]:
    open_client(i)
hits,summary=run("changed",*opts)
assert summary["alerts"]==2 and summary["alerts_suppressed"]==1 and summary["connects"]==4,summary
assert sorted(r["remote_port"] for r in hits)==sorted(p.getsockname()[1] for p in peers[1:])
assert all(r["kind"]=="new_peer" and r["baseline_run_id"]==reference and r["remote_ip"]=="127.0.0.1" and r["proto"]=="udp" for r in hits)
hits,summary=run("combined","--alert-new-peer",reference,"--alert-unknown-domain","--alert-cooldown-ms","0")
assert len(hits)==7 and summary["alerts"]==7 and summary["alerts_suppressed"]==0
with sqlite3.connect(db) as c:
    current=c.execute("SELECT run_id FROM sessions WHERE session_name='combined'").fetchone()[0]
    stored=c.execute("SELECT observation_id,alert_json FROM events WHERE run_id=? AND alert=1 ORDER BY id",(current,)).fetchall()
    assert [json.loads(row) for _,row in stored]==hits
    assert all(json.loads(row)["observation_id"]==oid for oid,row in stored)
    assert c.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND event='alert'",(current,)).fetchone()==(3,)
    assert c.execute("SELECT COUNT(*) FROM events WHERE run_id=?",(current,)).fetchone()==(summary["sqlite"]["persisted"],)
report=json.loads(subprocess.check_output([sys.argv[1],"report","--sqlite",str(db),"--run-id",current,"--strict","--alerts","--json"],text=True))
assert report["alerts"]["total"]==7 and report["summary"]["connects"]==4,report
inventory=json.loads(subprocess.check_output([sys.argv[1],"report","--sqlite",str(db),"--run-id",current,
    "--strict","--peers","--alerts","--json"],text=True))
assert "peers" not in report and inventory["alerts"]==report["alerts"]
ranked=inventory["peers"]
assert (ranked["classified"],ranked["unclassified"],ranked["distinct_groups"])==(4,0,3),ranked
assert ranked["groups"][0]["openings"]==2
assert {g["remote_port"]:g["openings"] for g in ranked["groups"]}=={
    s.getsockname()[1]:n for s,n in zip(peers,[1,2,1])}
assert all(g["proto"]=="udp" and g["remote_ip"]=="127.0.0.1" for g in ranked["groups"])
assert {(g["provider"],g["comm"]) for g in ranked["groups"]}=={(r["provider"],r["comm"]) for r in hits}
exported=subprocess.check_output([sys.argv[1],"export","--sqlite",str(db),"--run-id",current,
    "--alerts","--strict","--format","jsonl","--fields",
    "observation_id,alert_json,alert_kind,alert_ts,alert_severity,alert_baseline_run_id"],text=True)
alert_rows=list(map(json.loads,exported.splitlines()))
assert [json.loads(row["alert_json"]) for row in alert_rows]==sorted(hits,key=lambda hit:hit["ts"])
assert all(row["observation_id"]==json.loads(row["alert_json"])["observation_id"] for row in alert_rows)
for row in alert_rows:
    original=json.loads(row["alert_json"])
    assert (row["alert_ts"],row["alert_kind"],row["alert_severity"])==(
        original["ts"],original["kind"],original["severity"])
    assert row.get("alert_baseline_run_id")==original.get("baseline_run_id")

# Erasing an opening's alert need not remove or retype any socket row.
# Verify that the independent final totals still expose this loss.
for selection,expected in [
    (["--run-id","changed"],(1,0,2,1)),
    (["--run-id",current],(1,0,7,0)),
    ([],(4,0,9,1)),
]:
    alerts=json.loads(subprocess.check_output([sys.argv[1],"report","--sqlite",str(db),
        "--strict","--alerts","--json",*selection],text=True))["alerts"]
    counts=alerts["session_totals"]
    assert counts["scope"] and alerts["total"]==expected[2],alerts
    assert (counts["accounted_sessions"],counts["unavailable_sessions"],
            counts["emitted"],counts["suppressed"])==expected,counts
damaged=root/"missing-alert.sqlite"
with sqlite3.connect(db) as source, sqlite3.connect(damaged) as c:
    source.backup(c)
    totals=dict((name,(emitted,suppressed)) for name,emitted,suppressed in c.execute(
        "SELECT session_name,alerts_emitted,alerts_suppressed FROM sessions"))
    assert totals=={"known":(0,0),"same":(0,0),"changed":(2,1),"combined":(7,0)},totals
    changed=c.execute("""UPDATE events SET alert=0,alert_json=NULL WHERE id=(
        SELECT MIN(id) FROM events WHERE run_id=? AND event='connect' AND alert=1)""",(current,))
    assert changed.rowcount==1
    persisted=summary["sqlite"]["persisted"]  # Includes any local UDP binds.
    assert c.execute("""SELECT COUNT(*),SUM(event='connect'),SUM(alert),COUNT(alert_json)
        FROM events WHERE run_id=?""",(current,)).fetchone()==(persisted,4,6,6)
    assert c.execute("""SELECT persisted,alerts_emitted,alerts_suppressed
        FROM sessions JOIN session_sqlite_outcomes USING(run_id) WHERE run_id=?""",(current,)).fetchone()==(persisted,7,0)

def read_history(binary,command,*flags):
    return subprocess.run([binary,command,"--sqlite",str(damaged),*flags],
                          text=True,capture_output=True,timeout=12)

inspect=read_history(sys.argv[1],"export","--alerts","--format","jsonl","--run-id",current)
assert inspect.returncode==0 and len(inspect.stdout.splitlines())==6,inspect
previous=root/"previous.jsonl"
previous.write_bytes(b"earlier archive\n")
hidden=["--alerts","--format","jsonl","--run-id",current,"--provider","google"]
incumbent=os.environ.get("RANO_ALERT_COUNT_BASELINE")
if incumbent:
    original=read_history(incumbent,"export","--strict","--alerts","--format","jsonl","--run-id",current)
    assert original.returncode==0 and len(original.stdout.splitlines())==6,original
    filtered=read_history(incumbent,"export","--strict",*hidden)
    assert filtered.returncode==0 and not filtered.stdout,filtered
for command,flags in [
    ("report",["--run-id",current,"--alerts","--json"]),
    ("diff",["--old",reference,"--new",current,"--json"]),
    ("export",["--run-id",current,"--alerts","--format","csv"]),
    ("export",[*hidden,"--output",str(previous)]),
]:
    result=read_history(sys.argv[1],command,"--strict",*flags)
    assert result.returncode!=0 and not result.stdout,(command,result)
    assert current in result.stderr and "alert" in result.stderr.lower(),result.stderr
    assert previous.read_bytes()==b"earlier archive\n"
print("PASS: strict readers detect a missing alert at equal event counts before filtering or replacing a file")

assert run("silent","--no-alerts","--alert-new-peer","no-such-run","--no-sqlite")[0]==[]
assert len(run("read-only",*opts,"--no-sqlite")[0])==2
with sqlite3.connect(db) as c:
    assert c.execute("SELECT COUNT(*) FROM sessions").fetchone()==(4,)
    c.execute("UPDATE sessions SET end_ts=NULL WHERE run_id=?",(reference,))
run("unfinished",*opts,success=False)
with sqlite3.connect(db) as c:
    c.execute("UPDATE sessions SET end_ts=start_ts WHERE run_id=?",(reference,))
    c.execute("UPDATE session_observation_outcomes SET failed=1 WHERE run_id=?",(reference,))
run("degraded",*opts,success=False)
with sqlite3.connect(db) as c:
    c.execute("UPDATE session_observation_outcomes SET failed=0 WHERE run_id=?",(reference,))
    c.execute("UPDATE events SET remote_ip='unusable' WHERE event='connect' AND run_id=?",(reference,))
run("unclassified",*opts,success=False)
with sqlite3.connect(db) as c:
    assert c.execute("SELECT COUNT(*) FROM sessions").fetchone()==(4,)
for s in peers+clients:
    s.close()
print("PASS: new peers, known and duplicate controls, independent domain receipts, strict report and baseline failures")
PY
e2e_assert_last_status 0
# END PEER_BASELINE_REGRESSION

# BEGIN ACTIVE_DURATION_REGRESSION
e2e_section "Duration alerts on held endpoints and independent close receipts"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "active-duration regression failed; inspect retained captures"
import json
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

binary = str(Path(sys.argv[1]).resolve())
root = Path(tempfile.mkdtemp(prefix='active-duration-', dir=sys.argv[2]))
print(f'  retained active-duration fixtures={root}', flush=True)
holder_code = '''import json,socket,sys
proto=sys.argv[2]
current=socket.socket(socket.AF_INET,socket.SOCK_STREAM if proto=='tcp' else socket.SOCK_DGRAM)
current.connect(('127.0.0.1',int(sys.argv[1])))
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
bound=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);bound.bind(('127.0.0.1',0))
if proto=='udp':current.send(b'duration-ready')
print(json.dumps({'ready':True,'local':current.getsockname(),'remote':current.getpeername(),
 'listener':listener.getsockname(),'bound':bound.getsockname()}),flush=True)
for line in sys.stdin:
 if line.strip()=='close':
  current.close();current=None
  print(json.dumps({'closed':True}),flush=True)
 elif line.strip()=='quit':break
'''

def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines(keepends=True)
            if line.endswith('\n')]

def receive(holder):
    assert select.select([holder.stdout], [], [], 10)[0], 'socket holder did not acknowledge readiness'
    line = holder.stdout.readline()
    assert line, 'socket holder exited before acknowledging the operation'
    return json.loads(line)

def until(check, monitor, description):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if check():
            return
        assert monitor.poll() is None, f'monitor exited before {description}'
        time.sleep(0.02)
    raise AssertionError(f'timed out waiting for {description}; captures retained')

def healthy_polls(db, monitor, active, minimum_seconds=0):
    # Negative assertions need new observations, not a sleep during a stall.
    started = time.monotonic()
    seen = set()
    def progressed():
        if not db.exists():
            return False
        try:
            with sqlite3.connect(db, timeout=0.05) as conn:
                poll = conn.execute('SELECT last_poll_ts,active_at_poll,poll_valid FROM sessions').fetchone()
        except sqlite3.OperationalError:
            return False
        if poll and poll[0] is not None:
            assert poll[2] == 1, f'incomplete fixture observation: {poll}'
            if poll[1] == active:
                seen.add(poll[0])
        return len(seen) >= 4 and time.monotonic() - started >= minimum_seconds
    until(progressed, monitor, f'four advancing healthy polls with {active} endpoint(s)')
    return sorted(seen)

cases = [
    # Closing must still alert during the separate live alert's cooldown.
    ('tcp-cooldown-close', 'tcp', 60000, False, True, False),
    # Exercise config loading and nonzero cooldown expiry on a held socket.
    ('udp-repeat-config', 'udp', 120, False, False, True),
    ('tcp-repeat-zero', 'tcp', 0, False, False, False),
    ('tcp-disabled', 'tcp', 0, True, False, False),
]
for name, proto, cooldown, disabled, close_endpoint, from_config in cases:
    case = root / name; case.mkdir()
    db = case / 'events.sqlite'
    peer = socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM)
    peer.bind(('127.0.0.1', 0)); peer.settimeout(10)
    if proto == 'tcp':
        peer.listen()
    holder = subprocess.Popen(['python3', '-u', '-c', holder_code,
        str(peer.getsockname()[1]), proto, 'claude'], executable=sys.executable,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    accepted = None
    monitor = None
    try:
        if proto == 'tcp':
            accepted = peer.accept()[0]
        else:
            payload, sender = peer.recvfrom(64)
            assert payload == b'duration-ready'
        ready = receive(holder)
        assert ready['ready'] and ready['remote'] == list(peer.getsockname()), ready
        if proto == 'udp':
            assert ready['local'] == list(sender), 'UDP fixture did not reach its connected peer'
        (case / 'fixture.json').write_text(json.dumps(ready, indent=2))
        if from_config:
            config = case / 'monitor.conf'
            config.write_text('alert_active_duration_ms=60\n')
            alert_flags = ['--config', str(config)]
        else:
            alert_flags = ['--no-config', '--alert-active-duration-ms', '60']
        if disabled:
            alert_flags.append('--no-alerts')
        if close_endpoint:
            alert_flags += ['--alert-duration-ms', '1']
        command = [binary, *alert_flags, '--pid', str(holder.pid), '--no-descendants',
            '--interval-ms', '20', '--domain-mode', 'ptr', '--no-dns', '--include-udp', '--include-listening',
            '--json', '--no-banner', '--stats-interval-ms', '0', '--sqlite', str(db),
            '--db-batch-size', '1', '--db-flush-ms', '20', '--log-format', 'json',
            '--log-file', str(case / 'file.jsonl'), '--alert-cooldown-ms', str(cooldown)]
        (case / 'command.json').write_text(json.dumps(command, indent=2))
        with (case / 'stdout.jsonl').open('w') as stdout, (case / 'stderr').open('w') as stderr:
            monitor = subprocess.Popen(command, stdout=stdout, stderr=stderr)
            until(lambda: all(sum(row.get('event') == event for row in rows(case / 'stdout.jsonl')) == 1
                              for event in ('connect', 'listen', 'bind')),
                  monitor, 'one connected endpoint plus local listener and UDP bind')
            if disabled:
                progress = healthy_polls(db, monitor, 1, minimum_seconds=0.15)
            else:
                minimum = 1 if close_endpoint else 2
                until(lambda: sum(row.get('type') == 'alert' and row['kind'] == 'active_duration'
                                  for row in rows(case / 'stdout.jsonl')) >= minimum,
                      monitor, 'live duration alert before the endpoint closes')
                assert holder.poll() is None, 'fixture exited before its live alert'
                assert not any(row.get('event') == 'close' for row in rows(case / 'stdout.jsonl')), \
                    'duration alert waited for closure'
                progress = healthy_polls(db, monitor, 1) if close_endpoint else []
                if close_endpoint:
                    before_close = [row for row in rows(case / 'stdout.jsonl') if row.get('type') == 'alert']
                    assert [row['kind'] for row in before_close] == ['active_duration'], 'cooldown did not suppress repeats'
                    holder.stdin.write('close\n'); holder.stdin.flush()
                    assert receive(holder)['closed']
                    until(lambda: sum(row.get('event') == 'close' for row in rows(case / 'stdout.jsonl')) == 1,
                          monitor, 'confirmed endpoint close')
                    progress += healthy_polls(db, monitor, 0, minimum_seconds=0.15)
            monitor.send_signal(signal.SIGTERM)
            assert monitor.wait(timeout=10) == 0, 'active-duration monitor failed'
        (case / 'healthy-polls.json').write_text(json.dumps(progress, indent=2))
        output = rows(case / 'stdout.jsonl')
        alerts = [row for row in output if row.get('type') == 'alert']
        live = [row for row in alerts if row['kind'] == 'active_duration']
        opening = next(row for row in output if row.get('event') == 'connect')
        observation_id = json.loads(opening['ownership_json'])['observation_id']
        assert all(row['observation_id'] == observation_id and row['pid'] == holder.pid
                   and row['proto'] == proto for row in alerts), 'local-only socket produced a duration alert'
        assert all(row['threshold_ms'] == 60 and row['duration_ms'] > 60 for row in live), live
        if disabled:
            assert not alerts, '--no-alerts emitted a live duration alert'
        elif close_endpoint:
            assert [row['kind'] for row in alerts] == ['active_duration', 'long_duration'], alerts
            assert alerts[-1]['threshold_ms'] == 1 and alerts[-1]['duration_ms'] > 60
        else:
            assert len(live) >= 2 and len(live) == len(alerts), 'held endpoint did not repeat after cooldown'
            assert all(a['duration_ms'] < b['duration_ms'] for a, b in zip(live, live[1:])), live
        emitted = [line for line in (case / 'stdout.jsonl').read_text().splitlines()
                   if json.loads(line).get('type') == 'alert']
        assert [row for row in rows(case / 'file.jsonl') if row.get('type') == 'alert'] == alerts
        summaries = [row['summary'] for row in output if 'summary' in row]
        assert len(summaries) == 1, 'missing or duplicate final summary'
        summary = summaries[0]
        assert (summary['connects'], summary['closes'], summary['active']) == (1, int(close_endpoint), int(not close_endpoint))
        assert summary['listens'] == 1 and summary['binds'] == 1 and summary['peak_active'] == 1
        assert summary['alerts'] == len(alerts) and summary['observation_errors'] == 0
        assert not any(summary[key] for key in ('observation_failed', 'log_failed', 'stdout_failed', 'sqlite_dropped'))
        assert not summary['sqlite']['failed'] and all(summary['sqlite'][key] == 0
            for key in ('queue_lost', 'write_lost', 'metadata_lost'))
        if close_endpoint:
            assert summary['alerts_suppressed'] > 0, 'advancing polls never exercised cooldown suppression'
        if disabled or cooldown == 0:
            assert summary['alerts_suppressed'] == 0
        with sqlite3.connect(db) as conn:
            stored = conn.execute('SELECT event,alert_json,observation_id,duration_ms FROM events WHERE alert=1 ORDER BY id').fetchall()
            total = conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
            assert conn.execute("SELECT alert,alert_json FROM events WHERE event='connect'").fetchone() == (0, None)
            assert conn.execute("SELECT COUNT(*) FROM events WHERE event IN ('listen','bind') AND alert=1").fetchone() == (0,)
        assert [row[1] for row in stored] == emitted, 'SQLite changed or dropped a receipt'
        assert all(row[2] == observation_id for row in stored), 'receipt changed socket episode'
        assert all(row[0] == 'alert' and row[3] is None for row in stored
                   if json.loads(row[1])['kind'] == 'active_duration'), 'live alerts changed close-duration metrics'
        assert total == 3 + int(close_endpoint) + len(live), (total, alerts)
        assert summary['sqlite']['observed'] == total and summary['sqlite']['persisted'] == total
        report = subprocess.run([binary, 'report', '--sqlite', str(db), '--latest', '--strict', '--alerts', '--json'],
            text=True, capture_output=True, timeout=20)
        (case / 'report.json').write_text(report.stdout); (case / 'report.stderr').write_text(report.stderr)
        assert report.returncode == 0, report.stderr
        report = json.loads(report.stdout)
        assert report['alerts']['total'] == len(alerts) and report['summary']['connects'] == 1
        assert report['summary']['closes'] == int(close_endpoint) and report['summary']['duration_samples'] == int(close_endpoint)
        assert report['alerts']['session_totals']['emitted'] == len(alerts)
        assert report['alerts']['session_totals']['suppressed'] == summary['alerts_suppressed']
        export = subprocess.run([binary, 'export', '--sqlite', str(db), '--run-id', opening['run_id'], '--strict', '--alerts',
            '--format', 'jsonl', '--fields', 'event,observation_id,alert_json,alert_kind,alert_ts,alert_severity'],
            text=True, capture_output=True, timeout=20)
        (case / 'export.jsonl').write_text(export.stdout); (case / 'export.stderr').write_text(export.stderr)
        assert export.returncode == 0, export.stderr
        exported = list(map(json.loads, export.stdout.splitlines()))
        assert [row['alert_json'] for row in exported] == emitted, 'strict export lost receipt order or content'
        for row in exported:
            receipt = json.loads(row['alert_json'])
            assert (row['alert_kind'], row['alert_ts'], row['alert_severity']) == (
                receipt['kind'], receipt['ts'], receipt['severity'])
            assert row['observation_id'] == observation_id
        print(f'  PASS {name}: active alerts={len(live)}, closes={int(close_endpoint)}, '
              f'durable rows={total}; listener/bind, file, strict report and export controls', flush=True)
    finally:
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGTERM)
            try:
                monitor.wait(timeout=5)
            except subprocess.TimeoutExpired:
                monitor.kill(); monitor.wait()
        if holder.poll() is None:
            holder.terminate(); holder.wait(timeout=5)
        if accepted is not None:
            accepted.close()
        peer.close()
PY
# END ACTIVE_DURATION_REGRESSION

# BEGIN UNKNOWN_DOMAIN_GRACE_REGRESSION
e2e_section "Unknown-domain grace, positive observations and durable receipts"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "unknown-domain grace regression failed; inspect retained captures"
from collections import Counter
from datetime import datetime
import json
import os
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

binary = str(Path(sys.argv[1]).resolve())
root = Path(tempfile.mkdtemp(prefix='unknown-grace-', dir=sys.argv[2]))
print(f'  retained unknown-domain grace fixtures={root}', flush=True)
environment = os.environ.copy()
environment.pop('RANO_CONFIG', None)
environment.pop('RANO_CONFIG_TOML', None)
environment['XDG_CONFIG_HOME'] = str(root / 'config-home')
presets = root / 'config-home' / 'rano' / 'presets'
presets.mkdir(parents=True)

def cli(label, args, success=True):
    result = subprocess.run([binary, *args], env=environment, text=True,
                            capture_output=True, timeout=20)
    (root / f'{label}.stdout').write_text(result.stdout)
    (root / f'{label}.stderr').write_text(result.stderr)
    (root / f'{label}.command.json').write_text(json.dumps([binary, *args], indent=2))
    assert (result.returncode == 0) == success, (label, result.returncode, result.stderr)
    return result

assert '--alert-unknown-grace-ms' in cli('help', ['--help']).stdout
for index, value in enumerate(('0', '1', '18446744073709551615')):
    effective = json.loads(cli(f'valid-{index}', ['config', 'show', '--json', '--no-config',
        '--alert-unknown-grace-ms', value]).stdout)['effective']
    assert effective['alert_unknown_grace_ms'] == int(value)
    assert effective['alert_unknown_domain'] is False, 'a grace setting enabled the rule'
for index, value in enumerate(('-1', 'invalid', '18446744073709551616', '--help')):
    result = cli(f'invalid-{index}', ['--no-config', '--alert-unknown-grace-ms', value,
        '--once', '--no-sqlite'], success=False)
    assert 'alert_unknown_grace_ms' in result.stderr or 'alert-unknown-grace-ms' in result.stderr
cli('missing-value', ['--no-config', '--alert-unknown-grace-ms'], success=False)
config = root / 'grace.conf'
config.write_text('alert_unknown_domain=true\nalert_unknown_grace_ms=900\n')
cli('config-check', ['config', 'check', '--config', str(config)])
(presets / 'grace.conf').write_text('alert_unknown_grace_ms=600\n')
for label, options, expected in (
    ('config', [], 900),
    ('preset', ['--preset', 'grace'], 600),
    ('override', ['--preset', 'grace', '--alert-unknown-grace-ms', '150'], 150),
):
    shown = json.loads(cli(f'show-{label}', ['config', 'show', '--json', '--config',
        str(config), *options]).stdout)
    assert shown['effective']['alert_unknown_domain'] is True
    assert shown['effective']['alert_unknown_grace_ms'] == expected
print('  PASS grace validation: defaults, u64 bounds, literal flag values and config/preset/CLI precedence', flush=True)

holder_code = '''import json,socket,sys
proto=sys.argv[2]
connections=[]
def open_endpoint():
 current=socket.socket(socket.AF_INET,socket.SOCK_STREAM if proto=='tcp' else socket.SOCK_DGRAM)
 current.connect(('127.0.0.1',int(sys.argv[1])))
 if proto=='udp':current.send(b'unknown-grace-ready')
 connections.append(current)
 return {'local':current.getsockname(),'remote':current.getpeername()}
first=open_endpoint()
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
bound=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);bound.bind(('127.0.0.1',0))
print(json.dumps({'ready':True,**first,'listener':listener.getsockname(),'bound':bound.getsockname()}),flush=True)
for line in sys.stdin:
 if line.strip()=='close':
  for current in connections:current.close()
  connections.clear()
  print(json.dumps({'closed':True}),flush=True)
 elif line.strip()=='open':print(json.dumps({'opened':True,**open_endpoint()}),flush=True)
 elif line.strip()=='quit':break
'''

def complete_lines(path):
    return [line.rstrip('\n') for line in path.read_text().splitlines(keepends=True)
            if line.endswith('\n')]

def records(path):
    return list(map(json.loads, complete_lines(path)))

def receive(holder):
    assert select.select([holder.stdout], [], [], 10)[0], 'socket holder did not acknowledge readiness'
    line = holder.stdout.readline()
    assert line, 'socket holder exited before acknowledging the operation'
    return json.loads(line)

def until(check, monitor, description):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if check():
            return
        assert monitor.poll() is None, f'monitor exited before {description}'
        time.sleep(0.02)
    raise AssertionError(f'timed out waiting for {description}; captures retained')

def healthy_polls(db, monitor, active, minimum_seconds=0):
    # A quiet output stream alone cannot prove a negative: the observer could
    # have stopped. Require repeated advancing, complete socket samples.
    started = time.monotonic()
    seen = set()
    def progressed():
        if not db.exists():
            return False
        try:
            with sqlite3.connect(db, timeout=0.05) as conn:
                poll = conn.execute('SELECT last_poll_ts,active_at_poll,poll_valid FROM sessions').fetchone()
        except sqlite3.OperationalError:
            return False
        if poll and poll[0] is not None:
            assert poll[2] == 1, f'incomplete fixture observation: {poll}'
            if poll[1] == active:
                seen.add(poll[0])
        return len(seen) >= 4 and time.monotonic() - started >= minimum_seconds
    until(progressed, monitor, f'four advancing healthy polls with {active} endpoint(s)')
    return sorted(seen)

cases = [
    ('tcp-delayed', 'tcp', 350, 'held'),
    ('udp-config', 'udp', 150, 'config'),
    ('tcp-immediate-default', 'tcp', 0, 'default'),
    ('tcp-short-close', 'tcp', 2000, 'short'),
    ('tcp-once', 'tcp', 1, 'once'),
    ('tcp-disabled', 'tcp', 100, 'disabled'),
    ('tcp-grace-only', 'tcp', 100, 'grace-only'),
    ('tcp-resolves-before-grace', 'tcp', 1500, 'resolved'),
    ('tcp-cooldown-consumed', 'tcp', 120, 'cooldown'),
]
for name, proto, grace_ms, mode in cases:
    case = root / name
    case.mkdir()
    db = case / 'events.sqlite'
    peer = socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM)
    peer.bind(('127.0.0.1', 0))
    peer.settimeout(10)
    if proto == 'tcp':
        peer.listen()
    holder = subprocess.Popen(['python3', '-u', '-c', holder_code,
        str(peer.getsockname()[1]), proto, 'claude'], executable=sys.executable,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=(case / 'holder.stderr').open('w'), text=True)
    accepted = []
    monitor = None
    try:
        if proto == 'tcp':
            accepted.append(peer.accept()[0])
        else:
            payload, sender = peer.recvfrom(64)
            assert payload == b'unknown-grace-ready'
        ready = receive(holder)
        assert ready['ready'] and ready['remote'] == list(peer.getsockname()), ready
        if proto == 'udp':
            assert ready['local'] == list(sender), 'UDP fixture did not reach its connected peer'
        (case / 'fixture.json').write_text(json.dumps(ready, indent=2))
        if mode == 'config':
            config = case / 'monitor.conf'
            config.write_text(f'alert_unknown_domain=true\nalert_unknown_grace_ms={grace_ms}\n')
            flags = ['--config', str(config)]
        else:
            flags = ['--no-config']
            if mode != 'grace-only':
                flags.append('--alert-unknown-domain')
            if mode != 'default':
                flags += ['--alert-unknown-grace-ms', str(grace_ms)]
        if mode == 'disabled':
            flags.append('--no-alerts')
        if mode == 'once':
            flags.append('--once')
        if mode == 'resolved':
            # Resolve only a loopback address. A watched PTR hostname proves
            # that grace delays unknown checks without delaying named rules.
            expected_ptr = socket.getnameinfo(('127.0.0.1', 0), socket.NI_NAMEREQD)[0]
            assert expected_ptr, 'loopback has no local PTR fixture'
            flags += ['--alert-domain', '*']
        else:
            flags.append('--no-dns')
        cooldown_ms = 1200 if mode == 'cooldown' else 0
        command = [binary, *flags, '--pid', str(holder.pid), '--no-descendants',
            '--interval-ms', '20', '--domain-mode', 'ptr', '--include-udp', '--include-listening',
            '--json', '--no-banner', '--stats-interval-ms', '0', '--sqlite', str(db),
            '--db-batch-size', '1', '--db-flush-ms', '20', '--log-format', 'json',
            '--log-file', str(case / 'file.jsonl'), '--alert-cooldown-ms', str(cooldown_ms)]
        (case / 'command.json').write_text(json.dumps(command, indent=2))
        progress = []
        with (case / 'stdout.jsonl').open('w') as stdout, (case / 'stderr').open('w') as stderr:
            monitor = subprocess.Popen(command, stdout=stdout, stderr=stderr, env=environment)
            if mode == 'once':
                assert monitor.wait(timeout=20) == 0, 'one-poll monitor failed'
            else:
                until(lambda: all(sum(row.get('event') == event for row in records(case / 'stdout.jsonl')) == 1
                                  for event in ('connect', 'listen', 'bind')),
                      monitor, 'one connected endpoint plus a local listener and UDP bind')
                if mode == 'short':
                    progress += healthy_polls(db, monitor, 1, minimum_seconds=0.1)
                    holder.stdin.write('close\n')
                    holder.stdin.flush()
                    assert receive(holder)['closed']
                    until(lambda: sum(row.get('event') == 'close' for row in records(case / 'stdout.jsonl')) == 1,
                          monitor, 'confirmed endpoint close before grace')
                    progress += healthy_polls(db, monitor, 0, minimum_seconds=grace_ms / 1000 + 0.1)
                elif mode in ('disabled', 'grace-only'):
                    progress += healthy_polls(db, monitor, 1, minimum_seconds=grace_ms / 1000 + 0.15)
                else:
                    expected_kind = 'domain_match' if mode == 'resolved' else 'unknown_domain'
                    until(lambda: any(row.get('type') == 'alert' and row['kind'] == expected_kind
                                      for row in records(case / 'stdout.jsonl')),
                          monitor, f'{expected_kind} on a held endpoint')
                    assert holder.poll() is None, 'fixture closed before its alert'
                    assert not any(row.get('event') == 'close' for row in records(case / 'stdout.jsonl'))
                    if mode == 'cooldown':
                        # A second independently observed socket to the same IP
                        # matures during cooldown. Its check must be consumed,
                        # not retried after that cooldown expires.
                        holder.stdin.write('open\n')
                        holder.stdin.flush()
                        accepted.append(peer.accept()[0])
                        second = receive(holder)
                        assert second['opened'] and second['local'] != ready['local'], second
                        (case / 'second-fixture.json').write_text(json.dumps(second, indent=2))
                        until(lambda: sum(row.get('event') == 'connect' for row in records(case / 'stdout.jsonl')) == 2,
                              monitor, 'second same-IP endpoint observation')
                        progress += healthy_polls(db, monitor, 2,
                            minimum_seconds=(cooldown_ms + grace_ms) / 1000 + 0.2)
                    else:
                        progress += healthy_polls(db, monitor, 1,
                            minimum_seconds=grace_ms / 1000 + 0.1 if mode == 'resolved' else 0.2)
                monitor.send_signal(signal.SIGTERM)
                assert monitor.wait(timeout=10) == 0, 'grace monitor failed'
        (case / 'healthy-polls.json').write_text(json.dumps(progress, indent=2))
        output = records(case / 'stdout.jsonl')
        openings = [row for row in output if row.get('event') == 'connect']
        alerts = [row for row in output if row.get('type') == 'alert']
        unknown = [row for row in alerts if row['kind'] == 'unknown_domain']
        expected_opens = 2 if mode == 'cooldown' else 1
        expected_closes = int(mode == 'short')
        assert len(openings) == expected_opens, 'no positive connection observations or phantom openings'
        assert all(sum(row.get('event') == event for row in output) == 1 for event in ('listen', 'bind'))
        identities = {json.loads(row['ownership_json'])['observation_id'] for row in openings}
        assert len(identities) == expected_opens, 'same-IP sockets reused an observation identity'
        assert all(row['observation_id'] in identities and row['pid'] == holder.pid and row['proto'] == proto
                   for row in alerts), 'local-only socket produced an unknown alert'
        assert all(row['grace_ms'] == grace_ms and row['observed_duration_ms'] >= grace_ms
                   for row in unknown), 'unknown alert preceded its monotonic grace boundary'
        if mode in ('short', 'once', 'disabled', 'grace-only'):
            assert not alerts, f'{name}: negative control emitted {alerts}'
        elif mode == 'resolved':
            assert [row['kind'] for row in alerts] == ['domain_match'], alerts
            assert alerts[0]['domain'] == expected_ptr and alerts[0]['domain_source'] == 'ptr'
            elapsed = (datetime.fromisoformat(alerts[0]['ts'].replace('Z', '+00:00'))
                       - datetime.fromisoformat(openings[0]['ts'].replace('Z', '+00:00'))).total_seconds()
            assert 0 <= elapsed < grace_ms / 1000, 'named rule was delayed until the unknown grace expired'
        else:
            assert len(alerts) == 1 and alerts == unknown, f'{name}: repeated or missing unknown alert: {alerts}'
            if mode == 'default':
                assert unknown[0]['observed_duration_ms'] == 0, 'default stopped checking the opening sample'
        closes = [row for row in output if row.get('event') == 'close']
        assert len(closes) == expected_closes
        if mode == 'short':
            assert closes[0]['duration_ms'] < grace_ms, 'short fixture did not close before grace'
        emitted = [line for line in complete_lines(case / 'stdout.jsonl') if json.loads(line).get('type') == 'alert']
        assert [line for line in complete_lines(case / 'file.jsonl') if json.loads(line).get('type') == 'alert'] == emitted
        summaries = [row['summary'] for row in output if 'summary' in row]
        assert len(summaries) == 1, 'missing or duplicate final summary'
        summary = summaries[0]
        assert (summary['connects'], summary['closes'], summary['active']) == (
            expected_opens, expected_closes, expected_opens - expected_closes)
        assert summary['listens'] == 1 and summary['binds'] == 1 and summary['peak_active'] == expected_opens
        assert summary['alerts'] == len(alerts) and summary['alerts_suppressed'] == int(mode == 'cooldown')
        assert summary['observation_errors'] == 0
        assert not any(summary[key] for key in ('observation_failed', 'log_failed', 'stdout_failed', 'sqlite_dropped'))
        assert not summary['sqlite']['failed'] and all(summary['sqlite'][key] == 0
            for key in ('queue_lost', 'write_lost', 'metadata_lost'))
        with sqlite3.connect(db) as conn:
            stored = conn.execute('SELECT event,alert_json,observation_id,duration_ms FROM events WHERE alert=1 ORDER BY id').fetchall()
            total = conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
            assert conn.execute("SELECT COUNT(*) FROM events WHERE event IN ('listen','bind','close') AND alert=1").fetchone() == (0,)
            if mode == 'resolved':
                assert conn.execute("SELECT domain,domain_source FROM events WHERE event='connect'").fetchone() == (expected_ptr, 'ptr')
        assert [row[1] for row in stored] == emitted, 'SQLite changed or dropped an emitted receipt'
        assert all(row[0] == 'connect' and row[2] in identities and row[3] is None for row in stored), stored
        assert total == expected_opens + expected_closes + 2, 'a late check invented a connection or duration row'
        assert summary['sqlite']['observed'] == total and summary['sqlite']['persisted'] == total
        report = subprocess.run([binary, 'report', '--sqlite', str(db), '--latest', '--strict', '--alerts', '--json'],
            text=True, capture_output=True, timeout=20, env=environment)
        (case / 'report.json').write_text(report.stdout)
        (case / 'report.stderr').write_text(report.stderr)
        assert report.returncode == 0, report.stderr
        report = json.loads(report.stdout)
        assert report['alerts']['total'] == len(alerts) and report['alerts']['event_time_fallbacks'] == 0
        assert {(row['kind'], row['severity']): row['count'] for row in report['alerts']['groups']} == dict(
            Counter((row['kind'], row['severity']) for row in alerts))
        assert report['alerts']['session_totals']['emitted'] == len(alerts)
        assert report['alerts']['session_totals']['suppressed'] == summary['alerts_suppressed']
        assert report['summary']['connects'] == expected_opens and report['summary']['closes'] == expected_closes
        assert report['summary']['duration_samples'] == expected_closes
        export = subprocess.run([binary, 'export', '--sqlite', str(db), '--run-id', openings[0]['run_id'],
            '--strict', '--alerts', '--format', 'jsonl', '--fields',
            'event,observation_id,alert_json,alert_kind,alert_ts,alert_severity'],
            text=True, capture_output=True, timeout=20, env=environment)
        (case / 'export.jsonl').write_text(export.stdout)
        (case / 'export.stderr').write_text(export.stderr)
        assert export.returncode == 0, export.stderr
        exported = list(map(json.loads, export.stdout.splitlines()))
        assert [row['alert_json'] for row in exported] == emitted, 'strict export changed immutable receipts'
        for row in exported:
            receipt = json.loads(row['alert_json'])
            assert (row['alert_kind'], row['alert_ts'], row['alert_severity']) == (
                receipt['kind'], receipt['ts'], receipt['severity'])
            assert row['observation_id'] in identities
        print(f'  PASS {name}: unknown={len(unknown)}, alerts={len(alerts)}, '
              f'connects={expected_opens}, closes={expected_closes}, durable={total}; '
              'listener/bind, file, strict report and export controls', flush=True)
    finally:
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGTERM)
            try:
                monitor.wait(timeout=5)
            except subprocess.TimeoutExpired:
                monitor.kill()
                monitor.wait()
        if holder.poll() is None:
            holder.terminate()
            holder.wait(timeout=5)
        for connection in accepted:
            connection.close()
        peer.close()
print('PASS: nine live grace scenarios plus validation and precedence; all fixtures retained', flush=True)
PY
# END UNKNOWN_DOMAIN_GRACE_REGRESSION

# Summary
e2e_section "Summary"
e2e_info "All E2E alert threshold tests passed"
e2e_info "Tests verified:"
e2e_info "  - Alert CLI flags are recognized"
e2e_info "  - SQLite schema includes alert column"
e2e_info "  - JSON summary includes alert counts"
e2e_info "  - --no-alerts flag disables alerting"
e2e_info "  - Alert cooldown is configurable"
e2e_info "  - Multiple domain patterns supported"
e2e_info "  - Combined alert configuration works"
e2e_info "  - Held-socket provider changes preserve episodes without false retry warnings (Linux)"
e2e_info "  - Retry histories and cooldowns remain independent across TCP/UDP"
e2e_info "  - SIGTERM promptly finalizes durable sinks during a long poll interval"
e2e_info "  - Partial process visibility suppresses concurrency alerts/peaks and recovers without losing episodes (Linux)"
e2e_info "  - Wall-clock steps do not inflate durations, trigger false duration alerts, or pause live stats (Linux)"
e2e_info "  - Held TCP/UDP endpoints emit durable live duration alerts with independent cooldown and close policies"
e2e_info "  - Unknown-domain grace waits for positive observations and preserves complete immutable alert receipts"
