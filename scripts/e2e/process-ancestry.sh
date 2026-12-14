#!/usr/bin/env bash
# E2E Test: Process Ancestry
# Tests the process ancestry tracking feature
#
# This test verifies:
# - Ancestry path is captured for tracked processes
# - Ancestry appears in SQLite events table
# - Ancestry appears in JSON summary output
# - Format: "comm:pid,comm:pid,..." from init to process
#
# Prerequisites:
# - rano binary built (cargo build)
# - SQLite3 available for database verification

set -euo pipefail

RANO="${RANO:-${E2E_RANO_DEBUG}}"
TEST_SQLITE="/tmp/rano-e2e-ancestry-$$.sqlite"

# Cleanup on exit
cleanup() {
    e2e_info "Retained ancestry database: ${TEST_SQLITE}"
}
trap cleanup EXIT

e2e_section "Setup"
e2e_info "rano=${RANO}"
e2e_info "test_sqlite=${TEST_SQLITE}"

# Ensure rano binary exists
if [ ! -x "${RANO}" ]; then
    e2e_fail "rano binary not found at ${RANO}. Run 'cargo build' first."
fi

# RANO_SCOPE_DURATION_ONLY=1 runs this live scope/duration regression by itself.
if [[ "${RANO_TABLE_SCOPE_ONLY:-0}" != "1" ]]; then
if [[ "$(uname -s)" == "Linux" ]]; then
e2e_section "Scope retirement does not measure an unobserved socket close"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "Scope duration regression failed; inspect retained fixtures"
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

binary = str(Path(sys.argv[1]).resolve(strict=True))
root = Path(tempfile.mkdtemp(prefix='scope-duration-', dir=sys.argv[2])).resolve()
print(f'retained scope duration fixtures={root}', flush=True)
source = root / 'holder.c'
source.write_text(r'''
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int report(int fd) {
    if (fd < 0) {
        printf("{\"pid\":%ld,\"open\":false}\n", (long)getpid());
        return fflush(stdout);
    }
    struct sockaddr_in local, remote;
    socklen_t size = sizeof(local);
    struct stat stat;
    if (getsockname(fd, (struct sockaddr *)&local, &size) != 0) return 1;
    size = sizeof(remote);
    if (getpeername(fd, (struct sockaddr *)&remote, &size) != 0 || fstat(fd, &stat) != 0) return 1;
    printf("{\"pid\":%ld,\"open\":true,\"fd\":%d,\"inode\":\"%ju\",\"local_port\":%u,\"remote_port\":%u}\n",
        (long)getpid(), fd, (uintmax_t)stat.st_ino,
        (unsigned)ntohs(local.sin_port), (unsigned)ntohs(remote.sin_port));
    return fflush(stdout);
}

int main(void) {
    char line[128], name[16];
    unsigned port;
    if (!fgets(line, sizeof(line), stdin) || sscanf(line, "%15s %u", name, &port) != 2
        || port == 0 || port > 65535 || prctl(PR_SET_NAME, name, 0UL, 0UL, 0UL) != 0) return 1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port)};
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || connect(fd, (struct sockaddr *)&peer, sizeof(peer)) != 0 || report(fd) != 0) return 1;
    while (fgets(line, sizeof(line), stdin)) {
        if (strncmp(line, "name ", 5) == 0) {
            if (sscanf(line + 5, "%15s", name) != 1 || prctl(PR_SET_NAME, name, 0UL, 0UL, 0UL) != 0) return 1;
        } else if (strcmp(line, "proof\n") == 0) {
            if (fd < 0 || send(fd, "held", 4, 0) != 4) return 1;
        } else if (strcmp(line, "close\n") == 0) {
            if (fd < 0 || close(fd) != 0) return 1;
            fd = -1;
        } else if (strcmp(line, "quit\n") == 0) {
            break;
        } else {
            return 1;
        }
        if (report(fd) != 0) return 1;
    }
    return fd < 0 || close(fd) == 0 ? 0 : 1;
}
''')
holder_binary = root / 'holder'
compiled = subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', str(source),
                           '-o', str(holder_binary)], capture_output=True, text=True, timeout=30)
(root / 'compile.stdout').write_text(compiled.stdout)
(root / 'compile.stderr').write_text(compiled.stderr)
assert compiled.returncode == 0, compiled.stderr
binary_sha256 = hashlib.sha256(Path(binary).read_bytes()).hexdigest()

def exercise(kind):
    case = root / kind
    case.mkdir()
    database = case / 'events.sqlite'
    marker = 'rsd' + uuid.uuid4().hex[:11]
    departed = 'rse' + uuid.uuid4().hex[:11]
    monitor = None
    result = {'case': kind, 'binary_sha256': binary_sha256}
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(('127.0.0.1', 0))
    receiver.settimeout(5)
    holder = subprocess.Popen([str(holder_binary)], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def receive():
        assert select.select([holder.stdout], [], [], 10)[0], 'socket holder did not respond'
        line = holder.stdout.readline()
        assert line, f'socket holder exited with {holder.poll()}'
        return json.loads(line)

    def command(value):
        holder.stdin.write(value + '\n')
        holder.stdin.flush()
        return receive()

    def snapshot():
        if not database.exists():
            return [], None
        with sqlite3.connect(f'file:{database}?mode=ro', uri=True) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute('BEGIN')
            rows = [dict(row) for row in connection.execute(
                'SELECT event,pid,proto,duration_ms,retry_count,alert,alert_json,ownership_json FROM events ORDER BY id')]
            poll = connection.execute('SELECT last_poll_ts,active_at_poll,poll_valid FROM sessions').fetchone()
            return rows, tuple(poll) if poll else None

    def wait_until(predicate, description):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            assert holder.poll() is None, f'{kind}: holder exited before {description}'
            assert monitor is None or monitor.poll() is None, f'{kind}: observer exited before {description}'
            try:
                if predicate():
                    return
            except (sqlite3.OperationalError, FileNotFoundError):
                pass
            time.sleep(.02)
        raise AssertionError(f'{kind}: timed out waiting for {description}')

    def checkpoint(kinds, active):
        rows, poll = snapshot()
        return [row['event'] for row in rows] == kinds and poll is not None and poll[1:] == (active, 1)

    def proof(ready):
        observed = command('proof')
        data, endpoint = receiver.recvfrom(16)
        assert data == b'held' and endpoint == ('127.0.0.1', ready['local_port'])
        assert observed == ready, 'held socket identity or endpoints changed'
        assert os.readlink(f'/proc/{holder.pid}/fd/{ready["fd"]}') == f'socket:[{ready["inode"]}]'

    def next_held_poll(kinds):
        previous = snapshot()[1][0]
        wait_until(lambda: checkpoint(kinds, 1) and snapshot()[1][0] != previous,
                   'a second complete poll with the same held socket')

    def rename(value):
        # A completed poll receipt precedes the one-second wait. Pause this
        # observer while the holder changes its name, then resume normal polls.
        monitor.send_signal(signal.SIGSTOP)
        wait_until(lambda: Path(f'/proc/{monitor.pid}/stat').read_text().rsplit(')', 1)[1].split()[0] == 'T',
                   'observer pause between sampled scopes')
        try:
            assert command('name ' + value) == ready
            comm = Path(f'/proc/{holder.pid}/comm').read_text().rstrip('\n')
            assert comm == value
        finally:
            monitor.send_signal(signal.SIGCONT)

    try:
        holder.stdin.write(f'{marker} {receiver.getsockname()[1]}\n')
        holder.stdin.flush()
        ready = receive()
        result['holder'] = ready
        assert ready['pid'] == holder.pid and ready['open']
        assert marker.encode() not in Path(f'/proc/{holder.pid}/cmdline').read_bytes()
        proof(ready)
        selection = ['--pattern', marker]
        if kind == 'exclusion':
            selection += ['--pid', str(holder.pid), '--exclude-pattern', departed]
        argv = [binary, '--no-config', *selection, '--no-descendants', '--no-dns', '--include-udp',
                '--no-banner', '--json', '--interval-ms', '1000', '--stats-interval-ms', '0',
                '--alert-duration-ms', '100', '--alert-cooldown-ms', '0', '--retry-threshold', '1',
                '--db-batch-size', '1', '--db-flush-ms', '10', '--sqlite', str(database),
                '--log-file', str(case / 'file.jsonl'), '--log-format', 'json']
        result['command'] = argv
        with (case / 'stdout.jsonl').open('w') as output, (case / 'stderr').open('w') as errors:
            monitor = subprocess.Popen(argv, stdout=output, stderr=errors)
        wait_until(lambda: checkpoint(['connect'], 1), 'the selected UDP opening')
        next_held_poll(['connect'])
        original = json.loads(snapshot()[0][0]['ownership_json'])['observation_id']
        proof(ready)
        kinds = ['connect']
        if kind != 'unchanged':
            rename(departed)
            kinds += ['close']
            wait_until(lambda: checkpoint(kinds, 0), 'retirement after leaving the selected scope')
            proof(ready)
            retired = snapshot()[0][-1]
            assert retired['duration_ms'] is None, 'scope retirement invented a measured network close'
            assert retired['alert'] == 0 and retired['alert_json'] is None, 'scope retirement emitted a close-duration alert'
            assert retired['retry_count'] is None, 'scope retirement entered network retry history'
            rename(marker)
            kinds += ['connect']
            wait_until(lambda: checkpoint(kinds, 1), 'a fresh observation after scope restoration')
            reopened = json.loads(snapshot()[0][-1]['ownership_json'])
            assert reopened['observation_id'] != original and reopened['inode'] == ready['inode']
            next_held_poll(kinds)
        assert not [row for row in snapshot()[0] if row['alert']], 'held scope emitted an early close-duration alert'
        proof(ready)
        assert command('close') == {'pid': holder.pid, 'open': False}
        kinds += ['close']
        wait_until(lambda: checkpoint(kinds, 0), 'the actual socket close within the selected scope')
        closed = snapshot()[0][-1]
        assert isinstance(closed['duration_ms'], int) and closed['duration_ms'] > 100
        assert closed['alert'] == 1 and json.loads(closed['alert_json'])['kind'] == 'long_duration'
        assert closed['retry_count'] == 1, 'ordinary observed close lost its retry control'
        monitor.send_signal(signal.SIGTERM)
        monitor.wait(timeout=10)
        assert monitor.returncode == 0, (case / 'stderr').read_text()
        live = [json.loads(line) for line in (case / 'stdout.jsonl').read_text().splitlines()]
        logged = [json.loads(line) for line in (case / 'file.jsonl').read_text().splitlines()]
        summaries = [row['summary'] for row in live if 'summary' in row]
        assert len(summaries) == 1
        summary = summaries[0]
        assert [row['summary'] for row in logged if 'summary' in row] == summaries
        events = [row for row in live if 'event' in row]
        assert [row for row in logged if 'event' in row] == events
        assert [row['event'] for row in events] == kinds
        assert all(row['pid'] == holder.pid and row['proto'] == 'udp' for row in events)
        stored = snapshot()[0]
        assert all(row.get('duration_ms') == durable['duration_ms'] for row, durable in zip(events, stored))
        assert all(json.loads(row['ownership_json']) == json.loads(durable['ownership_json']) for row, durable in zip(events, stored))
        assert sum(row.get('type') == 'alert' for row in live) == 1
        assert sum(row.get('type') == 'retry_warning' for row in live) == 1
        assert summary['connects'] == summary['closes'] == len(kinds) // 2
        assert summary['active'] == 0 and summary['peak_active'] == 1 and summary['alerts'] == 1
        assert summary['observation_errors'] == 0 and not summary['observation_failed']
        assert summary['sqlite']['observed'] == summary['sqlite']['persisted'] == len(kinds)
        assert not summary['sqlite']['failed'] and not summary['log_failed'] and not summary['stdout_failed']
        for subcommand, options, filename in [
            ('report', ['--latest', '--json'], 'report.json'),
            ('export', ['--format', 'jsonl', '--fields',
                        'event,duration_ms,alert'], 'export.jsonl'),
        ]:
            query = subprocess.run([binary, subcommand, '--sqlite', str(database), '--strict', *options],
                                   capture_output=True, text=True, timeout=20)
            (case / filename).write_text(query.stdout)
            (case / (filename + '.stderr')).write_text(query.stderr)
            assert query.returncode == 0, query.stderr
            if subcommand == 'report':
                report = json.loads(query.stdout)['summary']
                assert report['duration_samples'] == 1
                assert report['avg_duration_ms'] == report['max_duration_ms'] == closed['duration_ms']
            else:
                exported = [json.loads(line) for line in query.stdout.splitlines()]
                assert [row['event'] for row in exported] == kinds
                # JSONL omits SQL NULL fields, including unmeasured durations.
                # A missing measured value must still fail the exact comparison.
                assert [row.get('duration_ms') for row in exported] == [row['duration_ms'] for row in stored]
                assert [row['alert'] for row in exported] == [row['alert'] for row in stored]
        result.update(summary=summary, passed=True)
        print(f'PASS {kind}: exact held UDP identity, truthful close duration, alert, retry and durable history', flush=True)
    except BaseException as error:
        result['failure'] = str(error)
        raise
    finally:
        (case / 'result.json').write_text(json.dumps(result, indent=2))
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGCONT)
            monitor.send_signal(signal.SIGTERM)
            try:
                monitor.wait(timeout=10)
            except subprocess.TimeoutExpired:
                monitor.kill()
                monitor.wait(timeout=5)
        if holder.poll() is None:
            try:
                holder.stdin.write('quit\n')
                holder.stdin.flush()
                holder.wait(timeout=5)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                holder.terminate()
                holder.wait(timeout=5)
        (case / 'holder.stderr').write_text(holder.stderr.read())
        holder.stdin.close()
        holder.stdout.close()
        holder.stderr.close()
        receiver.close()

for kind in ('pattern', 'exclusion', 'unchanged'):
    exercise(kind)
PY
else
    e2e_info "SKIP scope duration fixture: requires Linux procfs"
fi
if [[ "${RANO_SCOPE_DURATION_ONLY:-0}" == "1" ]]; then
    exit 0
fi
fi

# RANO_TABLE_SCOPE_ONLY=1 selects the live table-failure/scope regression below.
# Normal runs retain every existing process-ancestry case.
if [[ "${RANO_TABLE_SCOPE_ONLY:-0}" != "1" ]]; then
# Test 1: Verify SQLite schema has ancestry_path column
e2e_section "Test 1: SQLite schema includes ancestry_path column"

# First run rano to create the database
e2e_run "create db" "${RANO}" \
    --pattern "nonexistent-process-xyz" \
    --sqlite "${TEST_SQLITE}" \
    --once \
    --no-banner

e2e_run "check schema" sqlite3 "${TEST_SQLITE}" ".schema events"

e2e_assert_last_status 0
e2e_assert_last_contains "ancestry_path"
e2e_info "PASS: SQLite events table has ancestry_path column"

# Test 2: Ancestry path has correct index
e2e_section "Test 2: SQLite ancestry index exists"
e2e_run "check indices" sqlite3 "${TEST_SQLITE}" ".indices events"

e2e_assert_last_status 0
e2e_assert_last_contains "idx_events_ancestry_path"
e2e_info "PASS: ancestry_path index exists"

# Test 3: Seed database with ancestry data and verify export
e2e_section "Test 3: Ancestry path appears in CSV export"

# Seed with a test event that has ancestry
sqlite3 "${TEST_SQLITE}" << 'SQL'
INSERT INTO events (
    ts, run_id, event, provider, pid, comm, cmdline, proto,
    local_ip, local_port, remote_ip, remote_port, domain, ancestry_path, alert
) VALUES (
    '2026-01-20T12:00:00Z', 'test-run-ancestry', 'connect', 'anthropic',
    1234, 'claude', '/usr/bin/claude', 'tcp',
    '192.168.1.100', 54321, '104.18.32.7', 443,
    'api.anthropic.com', 'init:1,systemd:500,bash:1000,claude:1234', 0
);
SQL

e2e_run "export csv" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --run-id "test-run-ancestry"

e2e_assert_last_status 0
e2e_assert_last_contains "ancestry_path"
e2e_assert_last_contains "init:1,systemd:500,bash:1000,claude:1234"
e2e_info "PASS: Ancestry path appears in CSV export"

# Test 4: Ancestry path appears in JSONL export
e2e_section "Test 4: Ancestry path appears in JSONL export"
e2e_run "export jsonl" "${RANO}" export --format jsonl --sqlite "${TEST_SQLITE}" --run-id "test-run-ancestry"

e2e_assert_last_status 0
e2e_assert_last_contains "ancestry_path"
e2e_assert_last_contains "init:1,systemd:500,bash:1000,claude:1234"
e2e_info "PASS: Ancestry path appears in JSONL export"

# Test 5: Various ancestry path formats
e2e_section "Test 5: Various ancestry path formats"

sqlite3 "${TEST_SQLITE}" << 'SQL'
-- Short ancestry (direct from init)
INSERT INTO events (
    ts, run_id, event, provider, pid, comm, cmdline, proto,
    local_ip, local_port, remote_ip, remote_port, domain, ancestry_path, alert
) VALUES (
    '2026-01-20T12:01:00Z', 'test-run-ancestry-short', 'connect', 'openai',
    2000, 'codex', '/usr/bin/codex', 'tcp',
    '192.168.1.100', 54322, '13.107.246.10', 443,
    'api.openai.com', 'init:1,codex:2000', 0
);

-- Deep ancestry
INSERT INTO events (
    ts, run_id, event, provider, pid, comm, cmdline, proto,
    local_ip, local_port, remote_ip, remote_port, domain, ancestry_path, alert
) VALUES (
    '2026-01-20T12:02:00Z', 'test-run-ancestry-deep', 'connect', 'google',
    3000, 'gemini', '/usr/bin/gemini', 'tcp',
    '192.168.1.100', 54323, '142.250.189.206', 443,
    'gemini.google.com', 'init:1,systemd:100,login:200,bash:300,tmux:400,bash:500,python:600,gemini:3000', 0
);
SQL

# Verify short ancestry
e2e_run "export short" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --run-id "test-run-ancestry-short"
e2e_assert_last_status 0
e2e_assert_last_contains "init:1,codex:2000"
e2e_info "PASS: Short ancestry path captured"

# Verify deep ancestry
e2e_run "export deep" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --run-id "test-run-ancestry-deep"
e2e_assert_last_status 0
e2e_assert_last_contains "init:1,systemd:100,login:200,bash:300,tmux:400,bash:500,python:600,gemini:3000"
e2e_info "PASS: Deep ancestry path captured"

# Test 6: Null ancestry path handled gracefully
e2e_section "Test 6: Null ancestry path handled gracefully"

sqlite3 "${TEST_SQLITE}" << 'SQL'
INSERT INTO events (
    ts, run_id, event, provider, pid, comm, cmdline, proto,
    local_ip, local_port, remote_ip, remote_port, domain, ancestry_path, alert
) VALUES (
    '2026-01-20T12:03:00Z', 'test-run-no-ancestry', 'connect', 'anthropic',
    4000, 'claude', '/usr/bin/claude', 'tcp',
    '192.168.1.100', 54324, '104.18.32.7', 443,
    'api.anthropic.com', NULL, 0
);
SQL

e2e_run "export null ancestry" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --run-id "test-run-no-ancestry"
e2e_assert_last_status 0
e2e_info "PASS: Null ancestry path handled gracefully in CSV"

e2e_run "export null jsonl" "${RANO}" export --format jsonl --sqlite "${TEST_SQLITE}" --run-id "test-run-no-ancestry"
e2e_assert_last_status 0
e2e_info "PASS: Null ancestry path handled gracefully in JSONL"

# Test 7: Special characters in process names
e2e_section "Test 7: Special characters in ancestry comm names"

sqlite3 "${TEST_SQLITE}" << 'SQL'
INSERT INTO events (
    ts, run_id, event, provider, pid, comm, cmdline, proto,
    local_ip, local_port, remote_ip, remote_port, domain, ancestry_path, alert
) VALUES (
    '2026-01-20T12:04:00Z', 'test-run-special-chars', 'connect', 'anthropic',
    5000, 'my-app_v2', '/usr/bin/my-app_v2', 'tcp',
    '192.168.1.100', 54325, '104.18.32.7', 443,
    'api.anthropic.com', 'init:1,bash:100,my-app_v2:5000', 0
);
SQL

e2e_run "export special chars" "${RANO}" export --format csv --sqlite "${TEST_SQLITE}" --run-id "test-run-special-chars"
e2e_assert_last_status 0
e2e_assert_last_contains "my-app_v2:5000"
e2e_info "PASS: Special characters in process names handled"

e2e_section "Live process topology, exclusions and shared descriptors"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "live topology matrix failed; inspect retained captures"
import base64
import csv
import io
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

binary = str(Path(sys.argv[1]).resolve())
root = Path(tempfile.mkdtemp(prefix='topology-', dir=sys.argv[2]))
print(f'  retained fixtures={root}')
leaf_code = '''import base64,ctypes,json,os,socket,sys
ctypes.CDLL(None).prctl(15,base64.b64decode(sys.argv[1]),0,0,0)
s=socket.socket();s.bind(('127.0.0.1',0));s.listen()
c=socket.socket();c.connect(s.getsockname());a,_=s.accept()
print(json.dumps({'leaf':os.getpid()}),flush=True)
sys.stdin.read(1)
'''
middle_code = '''import base64,ctypes,json,os,subprocess,sys
ctypes.CDLL(None).prctl(15,base64.b64decode(sys.argv[1]),0,0,0)
p=subprocess.Popen([sys.executable,'-u','-c',base64.b64decode(sys.argv[2]).decode(),sys.argv[3]],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
ready=json.loads(p.stdout.readline());ready['middle']=os.getpid()
print(json.dumps(ready),flush=True)
try: sys.stdin.read(1)
finally: p.terminate();p.wait()
'''
parent_code = '''import base64,ctypes,json,os,signal,socket,subprocess,sys
ctypes.CDLL(None).prctl(15,b'root-holder',0,0,0)
mode=sys.argv[1]
if mode=='shared':
 s=socket.socket();s.bind(('127.0.0.1',0));s.listen()
 c=socket.socket();c.connect(s.getsockname());a,_=s.accept()
 r,w=os.pipe();child=os.fork()
 if child==0:
  os.close(r);ctypes.CDLL(None).prctl(15,b'shared-child',0,0,0)
  os.write(w,b'x');os.close(w);signal.pause();sys.exit(0)
 os.close(w);os.read(r,1);os.close(r)
 ready={'root':os.getpid(),'child':child}
 print(json.dumps(ready),flush=True)
 try: sys.stdin.read(1)
 finally: os.kill(child,signal.SIGTERM);os.waitpid(child,0)
else:
 code=base64.b64decode(sys.argv[2]).decode()
 args=[sys.executable,'-u','-c',code]+sys.argv[3:-1]
 p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
 ready=json.loads(p.stdout.readline());ready['root']=os.getpid()
 print(json.dumps(ready),flush=True)
 try: sys.stdin.read(1)
 finally:
  p.stdin.write('x');p.stdin.flush();p.wait(timeout=5)
'''

def encoded(value): return base64.b64encode(value if isinstance(value, bytes) else value.encode()).decode()
def launch(mode, comm, marker='claude', credential=False):
    if mode in ['excluded', 'nested']:
        arguments = [encoded(middle_code), encoded('codex' if mode=='nested' else 'skip-subtree'), encoded(leaf_code), encoded(comm)]
    else:
        arguments = [encoded(leaf_code), encoded(comm)]
    if credential: arguments += ['--password', 'FAKE MULTIWORD CREDENTIAL']
    # The marker is a real final argv argument. Helper source contains no provider names.
    holder = subprocess.Popen([sys.executable, '-u', '-c', parent_code, mode, *arguments, marker],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    return holder, json.loads(holder.stdout.readline())

def proc_identity(pid):
    raw = Path(f'/proc/{pid}/stat').read_bytes()
    fields = raw.rsplit(b') ', 1)[1].decode('ascii').split()
    return {'pid': pid, 'start_time': fields[19]}, int(fields[1])

def inspect(holder, ready, label, flags, expected, owner_ids, selected_root=None):
    case = root / label; case.mkdir()
    command = [binary, '--no-config', '--pid', str(holder.pid), '--once', '--json', '--no-banner',
        '--no-dns', '--show-ancestry', '--sqlite', str(case / 'events.sqlite'), *flags]
    result = subprocess.run(command, capture_output=True, text=True, timeout=20)
    (case / 'stdout.jsonl').write_text(result.stdout); (case / 'stderr').write_text(result.stderr)
    assert result.returncode == 0, f'{label}: monitor failed'
    events = [r for r in map(json.loads, result.stdout.splitlines()) if r.get('event') == 'connect']
    assert len(events) == expected, f'{label}: expected {expected} connects, got {len(events)}'
    with sqlite3.connect(case / 'events.sqlite') as conn:
        durable = conn.execute('SELECT pid, ancestry_path, ownership_json FROM events').fetchall()
    assert len(durable) == expected, f'{label}: missing durable rows'
    for event in events:
        ownership = json.loads(event['ownership_json'])
        primary = min(owner_ids)
        identity, ppid = proc_identity(primary)
        root_pid = holder.pid if selected_root is None else selected_root
        root_identity, _ = proc_identity(root_pid)
        assert event['pid'] == primary and ownership['pid'] == primary, f'{label}: nondeterministic owner'
        assert ownership['start_time'] == identity['start_time'], f'{label}: stale owner identity'
        assert ownership['root_pid'] == root_pid and ownership['root_start_time'] == root_identity['start_time'], f'{label}: wrong monitored root'
        expected_owners = [proc_identity(pid)[0] for pid in sorted(owner_ids)]
        assert ownership['owners'] == expected_owners, f'{label}: shared holders lost'
        assert f'root-holder({holder.pid})' in event['ancestry'], f'{label}: missing root ancestry'
        assert any(f'({ppid})' in name for name in event['ancestry']), f'{label}: missing immediate parent'
        assert any(json.loads(stored) == ownership for _, _, stored in durable), f'{label}: ownership not persisted'
    export = subprocess.run([binary, 'export', '--sqlite', str(case / 'events.sqlite'), '--format', 'csv'], capture_output=True, text=True, timeout=20)
    (case / 'export.csv').write_text(export.stdout); (case / 'export.stderr').write_text(export.stderr)
    assert export.returncode == 0, f'{label}: export failed'
    rows = list(csv.DictReader(io.StringIO(export.stdout)))
    assert len(rows) == expected, f'{label}: export dropped rows'
    for row in rows:
        assert row['ancestry_path'] and json.loads(row['ownership_json'])['root_pid'] == (holder.pid if selected_root is None else selected_root), f'{label}: export lost provenance'
    return events

for mode, comm in [('leaf', 'odd name)'), ('raw-name', b'worker\xff)'), ('excluded', 'socket-child'), ('shared', 'unused')]:
    holder, ready = launch(mode, comm)
    try:
        owners = [holder.pid, ready['child']] if mode == 'shared' else [ready['leaf']]
        events = inspect(holder, ready, f'{mode}-positive', [], 2, owners)
        if mode == 'raw-name':
            assert Path(f'/proc/{ready["leaf"]}/comm').read_bytes() == comm + b'\n'
            assert all(event['comm'] == comm.decode('utf-8', 'replace') for event in events)
        if mode == 'leaf':
            inspect(holder, ready, 'no-descendants', ['--no-descendants'], 0, [])
        if mode == 'excluded':
            inspect(holder, ready, 'excluded-subtree', ['--exclude-pattern', 'skip-subtree'], 0, [])
            inspect(holder, ready, 'explicit-excluded', ['--pid', str(ready['leaf']), '--exclude-pattern', 'skip-subtree'], 0, [])
        if mode == 'shared':
            for poll in range(3): inspect(holder, ready, f'shared-repeat-{poll}', [], 2, owners)
        print(f'  PASS {mode}: real sockets, ancestry, ownership, identities, SQLite and export')
    finally:
        holder.stdin.write('x'); holder.stdin.flush(); holder.wait(timeout=5)

for marker, expected in [('claude','anthropic'), ('codex','openai'), ('gemini','google'), ('unrelated','unknown')]:
    holder, ready = launch('leaf', 'helper', marker, True)
    try:
        events = inspect(holder, ready, f'provider-{marker}', ['--redact-cmdline','secrets'], 2, [ready['leaf']])
        for event in events:
            assert event['provider']==expected, f'{marker}: leaf did not inherit expected provider'
            origin = json.loads(event['ownership_json'])['provider_origin']
            if expected=='unknown': assert origin is None, 'unclassified root invented a provider'
            else: assert origin['pid']==holder.pid and origin['kind']=='ancestor', f'{marker}: wrong provider origin'
        case=root/f'provider-{marker}'
        with sqlite3.connect(case/'events.sqlite') as conn:
            rows=conn.execute('SELECT provider, cmdline FROM events').fetchall()
        assert all(provider==expected and 'FAKE MULTIWORD CREDENTIAL' not in cmdline and '<redacted>' in cmdline for provider,cmdline in rows), 'redaction changed attribution or leaked value'
        exported=list(csv.DictReader(io.StringIO((case/'export.csv').read_text())))
        assert all(row['provider']==expected and 'CREDENTIAL' not in row['cmdline'] for row in exported), 'export lost privacy/provider semantics'
        report=subprocess.run([binary,'report','--sqlite',str(case/'events.sqlite'),'--latest','--json'],capture_output=True,text=True,timeout=20)
        (case/'report.json').write_text(report.stdout);(case/'report.stderr').write_text(report.stderr)
        assert report.returncode==0 and json.loads(report.stdout)['providers'][0]['provider']==expected, 'report provider disagrees'
        print(f'  PASS provider-{marker}: inherited/direct origin, durable/export/report, privacy')
    finally:
        holder.stdin.write('x');holder.stdin.flush();holder.wait(timeout=5)

holder,ready=launch('leaf','codex','claude')
try:
    events=inspect(holder,ready,'provider-direct-conflict',[],2,[ready['leaf']])
    assert all(event['provider']=='openai' and json.loads(event['ownership_json'])['provider_origin']['pid']==ready['leaf'] for event in events), 'direct leaf did not override ancestor'
finally:
    holder.stdin.write('x');holder.stdin.flush();holder.wait(timeout=5)

holder,ready=launch('nested','helper','claude')
try:
    events=inspect(holder,ready,'provider-nested-roots',['--pid',str(ready['middle'])],2,[ready['leaf']],ready['middle'])
    assert all(event['provider']=='openai' and json.loads(event['ownership_json'])['provider_origin']['pid']==ready['middle'] for event in events), 'nearest nested provider/root failed'
    print('  PASS nested conflicting roots')
finally:
    holder.stdin.write('x');holder.stdin.flush();holder.wait(timeout=5)

holders=[launch('leaf','helper',marker) for marker in ['claude','codex','gemini','unrelated']]
try:
    case=root/'simultaneous-providers';case.mkdir()
    command=[binary,'--no-config','--once','--json','--no-banner','--no-dns','--show-ancestry','--sqlite',str(case/'events.sqlite')]
    expected={}
    for (holder,ready),provider in zip(holders[:3],['anthropic','openai','google']):
        command+=['--pid',str(holder.pid)];expected[ready['leaf']]=(provider,holder.pid)
    result=subprocess.run(command,capture_output=True,text=True,timeout=20)
    (case/'stdout.jsonl').write_text(result.stdout);(case/'stderr').write_text(result.stderr)
    assert result.returncode==0, 'simultaneous monitor failed'
    events=[row for row in map(json.loads,result.stdout.splitlines()) if row.get('event')=='connect']
    assert len(events)==6 and set(row['pid'] for row in events)==set(expected), 'simultaneous/unrelated isolation failed'
    for event in events:
        provider,origin_pid=expected[event['pid']]
        assert event['provider']==provider and json.loads(event['ownership_json'])['provider_origin']['pid']==origin_pid, 'global provider assumption contaminated tree'
    with sqlite3.connect(case/'events.sqlite') as conn:
        assert set(conn.execute('SELECT DISTINCT pid,provider FROM events'))=={(pid,provider) for pid,(provider,_) in expected.items()}, 'durable provider isolation failed'
    print('  PASS simultaneous providers and unrelated control')
finally:
    for holder,_ in holders:
        holder.stdin.write('x');holder.stdin.flush();holder.wait(timeout=5)
PY

e2e_section "Real TCP/listener and connected/bound UDP socket semantics"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "live socket semantics failed"
import csv, io, json, os, pathlib, socket, sqlite3, subprocess, sys, tempfile
binary=sys.argv[1]; root=pathlib.Path(tempfile.mkdtemp(prefix='socket-semantics-',dir=sys.argv[2]))
print(f'  retained fixtures={root}',flush=True)
code=r'''
import json,os,socket,sys
sockets=[]; rows=[]
def keep(sock,kind):
    sockets.append(sock)
    rows.append({'inode':os.readlink('/proc/self/fd/'+str(sock.fileno()))[8:-1],
        'kind':kind,'proto':'udp' if sock.type==socket.SOCK_DGRAM else 'tcp',
        'local_port':sock.getsockname()[1], 'family':sock.family})
for family,ip in [(socket.AF_INET,'127.0.0.1'),(socket.AF_INET6,'::1')]:
    listener=socket.socket(family);listener.bind((ip,0));listener.listen()
    client=socket.socket(family);client.connect(listener.getsockname());accepted,_=listener.accept()
    keep(listener,'listener');keep(client,'endpoint');keep(accepted,'endpoint')
    sink=socket.socket(family,socket.SOCK_DGRAM);sink.bind((ip,0))
    connected=socket.socket(family,socket.SOCK_DGRAM);connected.connect(sink.getsockname())
    sender=socket.socket(family,socket.SOCK_DGRAM);sender.sendto(b'actual datagram',sink.getsockname());sink.recvfrom(100)
    keep(sink,'bound_udp');keep(connected,'endpoint');keep(sender,'bound_udp')
print(json.dumps({'pid':os.getpid(),'sockets':rows}),flush=True)
sys.stdin.read(1)
'''
parent=r'''
import base64,subprocess,sys
child=subprocess.Popen([sys.executable,'-u','-c',base64.b64decode(sys.argv[1]).decode()],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
print(child.stdout.readline(),end='',flush=True)
sys.stdin.read(1);child.stdin.write('x');child.stdin.flush();child.wait(timeout=5)
'''
def launch(child=False):
    if child:
        import base64
        args=[sys.executable,'-u','-c',parent,base64.b64encode(code.encode()).decode(),'claude']
    else: args=[sys.executable,'-u','-c',code,'claude']
    proc=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    return proc,json.loads(proc.stdout.readline())
for label,flags,child in [
    ('default',[],False),('listening',['--include-listening'],False),
    ('no-udp',['--no-udp'],False),('tcp-all',['--include-listening','--no-udp'],False),
    ('descendant',['--include-listening'],True),('no-descendant',['--include-listening','--no-descendants'],True)]:
    proc,ready=launch(child)
    try:
        case=root/label;case.mkdir()
        expected={row['inode']:row for row in ready['sockets'] if
            (row['kind']!='listener' or '--include-listening' in flags) and
            (row['proto']!='udp' or '--no-udp' not in flags)}
        if child and '--no-descendants' in flags: expected={}
        # Independent fd inventory remains available while all sockets are held.
        kernel={os.readlink(path)[8:-1] for path in pathlib.Path(f"/proc/{ready['pid']}/fd").iterdir()
            if os.readlink(path).startswith('socket:[')}
        assert set(row['inode'] for row in ready['sockets'])==kernel, 'fixture fd inventory disagrees with kernel'
        result=subprocess.run([binary,'--no-config','--pid',str(proc.pid),'--once','--json','--no-banner','--no-dns',
            '--sqlite',str(case/'events.sqlite'),'--log-file',str(case/'events.jsonl'),'--log-format','json',*flags],capture_output=True,text=True,timeout=25)
        (case/'stdout.jsonl').write_text(result.stdout);(case/'stderr').write_text(result.stderr)
        assert result.returncode==0, f'{label}: monitor failed: {result.stderr}'
        objects=list(map(json.loads,result.stdout.splitlines()));events=[row for row in objects if 'event' in row]
        observed={json.loads(row['ownership_json'])['inode']:row for row in events}
        assert len(events)==len(expected) and set(observed)==set(expected), f'{label}: missed or invented sockets: {len(events)} versus {len(expected)}'
        for inode,event in observed.items():
            fixture=expected[inode];metadata=json.loads(event['ownership_json'])
            kind=fixture['kind'];assert metadata['socket_kind']==kind and metadata['direction']=='unknown', 'wrong state/direction'
            assert event['event']=={'endpoint':'connect','listener':'listen','bound_udp':'bind'}[kind], 'false connect event'
            assert event['pid']==ready['pid'] and event['proto']==fixture['proto'], 'wrong owner/protocol'
            assert metadata['remote_present']==(kind=='endpoint'), 'missing remote evidence flag'
            if kind!='endpoint': assert event['remote']=='none' and event['domain']=='unknown' and 'domain_source' not in event, 'fabricated destination/domain'
            if kind=='listener': assert metadata['kernel_state']=='0A', 'listener state lost'
        summary=next(row['summary'] for row in objects if 'summary' in row)
        assert summary['socket_active']==len(expected) and summary['observation_errors']==0, 'observation health/count mismatch'
        assert summary['connects']==sum(row['kind']=='endpoint' for row in expected.values()), 'local sockets inflated connection count'
        assert summary['listens']==sum(row['kind']=='listener' for row in expected.values()) and summary['binds']==sum(row['kind']=='bound_udp' for row in expected.values()), 'local observation counters wrong'
        with sqlite3.connect(case/'events.sqlite') as conn:
            durable=list(conn.execute('SELECT event,proto,local_port,remote_port,domain,ownership_json FROM events'))
        assert len(durable)==len(expected), 'durable socket rows lost'
        for event,proto,local_port,remote_port,domain,metadata in durable:
            metadata=json.loads(metadata);fixture=expected[metadata['inode']]
            assert event==observed[metadata['inode']]['event'] and proto==fixture['proto'] and local_port==fixture['local_port'], 'durable semantics differ'
            if fixture['kind']!='endpoint': assert remote_port==0 and domain is None and not metadata['remote_present'], 'durable local socket invented remote'
        logged=[row for row in map(json.loads,(case/'events.jsonl').read_text().splitlines()) if 'event' in row]
        assert logged==events, 'file event semantics differ'
        exported=subprocess.run([binary,'export','--sqlite',str(case/'events.sqlite'),'--format','csv'],capture_output=True,text=True,timeout=15)
        assert exported.returncode==0, 'export failed'
        rows=list(csv.DictReader(io.StringIO(exported.stdout)))
        assert len(rows)==len(expected) and {json.loads(row['ownership_json'])['inode'] for row in rows}==set(expected), 'export lost socket identity'
        print(f'  PASS {label}: {len(expected)} held IPv4/IPv6 kernel sockets, stdout/file/SQLite/export',flush=True)
    finally:
        proc.stdin.write('x');proc.stdin.flush();proc.wait(timeout=5)
case=root/'absent-pid';case.mkdir()
result=subprocess.run([binary,'--no-config','--pid','4294967295','--once','--json','--no-banner','--no-dns','--no-sqlite'],capture_output=True,text=True,timeout=25)
(case/'stdout.jsonl').write_text(result.stdout);(case/'stderr').write_text(result.stderr)
diagnostics=[json.loads(line) for line in result.stderr.splitlines() if line.startswith('{')]
assert result.returncode!=0 and any(row.get('type')=='observation_error' for row in diagnostics), 'unobservable requested target silently succeeded'
assert next(row['summary'] for row in map(json.loads,result.stdout.splitlines()) if 'summary' in row)['observation_errors']>0, 'failure absent from summary'
print('  PASS absent target: visible structured error, unhealthy summary and nonzero exit',flush=True)
PY
fi

e2e_section "Live socket preservation during process snapshot failures"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "process snapshot recovery regression failed; inspect retained evidence"
import hashlib,json,os,pathlib,select,signal,sqlite3,subprocess,sys,tempfile,time
binary=str(pathlib.Path(sys.argv[1]).resolve())
root=pathlib.Path(tempfile.mkdtemp(prefix='snapshot-failures-',dir=sys.argv[2]))
source=root/'proc_fault.c'
source.write_text(r'''
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
static int (*next_open)(const char *, int, ...);
static int (*next_open64)(const char *, int, ...);
static DIR *(*next_opendir)(const char *);
__attribute__((constructor)) static void initialize(void) {
    next_open=dlsym(RTLD_NEXT,"open");
    next_open64=dlsym(RTLD_NEXT,"open64");
    next_opendir=dlsym(RTLD_NEXT,"opendir");
}
static void record_probe(const char *probe) {
    if (probe) {
        int fd=syscall(SYS_openat,AT_FDCWD,probe,O_WRONLY|O_CREAT|O_APPEND,0600);
        if (fd>=0) { syscall(SYS_write,fd,"x",1); syscall(SYS_close,fd); }
    }
}
static int blocked(const char *path) {
    const char *target=getenv("RANO_TEST_BLOCK_PATH");
    const char *active=getenv("RANO_TEST_FAULT_ACTIVE");
    if (!target || !active || strcmp(path,target) || access(active,F_OK)) return 0;
    record_probe(getenv("RANO_TEST_FAULT_PROBE"));
    errno=EACCES;
    return 1;
}
static void recovered(const char *path) {
    const char *target=getenv("RANO_TEST_BLOCK_PATH");
    const char *active=getenv("RANO_TEST_FAULT_ACTIVE");
    if (target && active && !strcmp(path,target) && access(active,F_OK))
        record_probe(getenv("RANO_TEST_RECOVERY_PROBE"));
}
int open(const char *path,int flags,...) {
    va_list args; va_start(args,flags); mode_t mode=0;
    if ((flags&O_CREAT) || (flags&O_TMPFILE)==O_TMPFILE) mode=va_arg(args,mode_t);
    va_end(args);
    if (blocked(path)) return -1;
    int result=next_open(path,flags,mode);
    if (result>=0) recovered(path);
    return result;
}
int open64(const char *path,int flags,...) {
    va_list args; va_start(args,flags); mode_t mode=0;
    if ((flags&O_CREAT) || (flags&O_TMPFILE)==O_TMPFILE) mode=va_arg(args,mode_t);
    va_end(args);
    if (blocked(path)) return -1;
    int result=next_open64(path,flags,mode);
    if (result>=0) recovered(path);
    return result;
}
DIR *opendir(const char *path) {
    if (blocked(path)) return NULL;
    DIR *result=next_opendir(path);
    if (result) recovered(path);
    return result;
}
''')
library=root/'proc_fault.so'
subprocess.run([os.environ.get('CC','cc'),'-shared','-fPIC','-O2','-Wall','-Wextra',str(source),'-ldl','-o',str(library)],check=True)
holder_code='''import json,os,socket,sys
server=socket.socket();server.bind(('127.0.0.1',0));server.listen()
client=socket.create_connection(server.getsockname());peer,_=server.accept();server.close()
child=None
if 'shared-stat' in sys.argv[-3]:
    reader,writer=os.pipe();child=os.fork()
    if child==0:
        os.close(writer);os.read(reader,1);client.close();peer.close();os._exit(0)
    os.close(reader)
print(json.dumps({'pid':os.getpid()}),flush=True)
sys.stdin.readline()
if sys.argv[-3]=='tcp-table':
    udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);udp.connect(('127.0.0.1',9))
    print('udp ready',flush=True);sys.stdin.readline();udp.close()
    print('udp closed',flush=True);sys.stdin.readline()
client.close();peer.close()
if child is not None:os.write(writer,b'x');os.close(writer);os.waitpid(child,0)
print('closed',flush=True);sys.stdin.readline()
'''
def exercise(executable,kind,validate=True,warning_baseline=False):
    role='warning-baseline-' if warning_baseline else ('candidate-' if validate else 'baseline-')
    case=root/(role+kind);case.mkdir()
    marker='rano-snapshot-'+case.name+'-'+str(os.getpid())
    holder=subprocess.Popen([sys.executable,'-u','-c',holder_code,kind,marker,'claude'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    monitor=None
    try:
        assert select.select([holder.stdout],[],[],10)[0], 'socket holder failed to become ready'
        ready=json.loads(holder.stdout.readline());database=case/'events.sqlite'
        active=case/'fault-active';probe=case/'fault-probe';recovery=case/'recovery-probe'
        file_log=case/'events.jsonl'
        field='stat' if kind=='shared-stat' else kind
        blocked='/proc' if kind=='enumeration' else f"/proc/{ready['pid']}/{field}"
        if kind=='tcp-table':blocked='/proc/net/tcp'
        environment=dict(os.environ,LD_PRELOAD=str(library),RANO_TEST_BLOCK_PATH=blocked,
                         RANO_TEST_FAULT_ACTIVE=str(active),RANO_TEST_FAULT_PROBE=str(probe),
                         RANO_TEST_RECOVERY_PROBE=str(recovery))
        with open(case/'stdout.jsonl','w') as output,open(case/'stderr','w') as errors:
            monitor=subprocess.Popen([executable,'--no-config','--pattern',marker,'--no-descendants',
                '--no-dns',*(['--include-udp','--alert-max-connections','3','--retry-threshold','1'] if kind=='tcp-table' else ['--no-udp']),
                '--no-banner','--json','--interval-ms','25',
                '--db-flush-ms','10','--db-batch-size','1','--sqlite',str(database),
                '--log-file',str(file_log),'--log-format','json'],
                env=environment,stdout=output,stderr=errors)
        def events():
            with sqlite3.connect(database,timeout=1) as connection:
                return list(connection.execute('SELECT event,provider FROM events ORDER BY id'))
        def poll():
            with sqlite3.connect(database,timeout=1) as connection:
                return connection.execute('SELECT last_poll_ts,active_at_poll,poll_valid FROM sessions').fetchone()
        def wait_until(predicate,description,seconds=10):
            deadline=time.monotonic()+seconds
            while time.monotonic()<deadline:
                try:
                    if predicate():return
                except sqlite3.OperationalError:pass
                time.sleep(.025)
            raise AssertionError(description+'; stderr='+ (case/'stderr').read_text())
        diagnostic_prefix=(f"cannot attribute tracked PID {ready['pid']}: arguments of live PID {ready['pid']}"
            if kind=='cmdline' else f"cannot observe tracked PID {ready['pid']}: live PID {ready['pid']}")
        def messages(path,record_type):
            result=[]
            # The monitor is still writing. Only parse complete records.
            for line in path.read_text().splitlines(keepends=True):
                if not line.endswith('\n') or not line.startswith('{'):continue
                row=json.loads(line)
                if row.get('type')==record_type and row.get('message','').startswith(diagnostic_prefix):
                    result.append(row['message'])
            return result
        def warning_counts():
            return (len(messages(case/'stderr','observation_error')),len(messages(file_log,'warning')))
        def recover(label):
            fault_poll=poll()[0]
            before=recovery.stat().st_size if recovery.exists() else 0
            active.rename(case/label)
            # Successful argv reads occur once per poll; stat is read before
            # and after snapshot/fd collection. Require more than one poll's
            # reads so a single in-flight failure cannot count as recovery.
            required=2 if kind=='cmdline' else 8
            wait_until(lambda: recovery.exists() and recovery.stat().st_size>=before+required
                       and poll()[0]!=fault_poll,'process snapshot did not resume after recovery')
            assert events()==[('connect','anthropic')]*2, 'snapshot recovery duplicated a held socket'
            # poll_valid describes the current poll; lifetime observation loss
            # remains visible in the final summary and nonzero exit below.
            assert poll()[1:]==(2,1), 'recovery did not restore a valid poll with the same held endpoints'
        def initial_endpoints():
            rows=events()
            if kind=='tcp-table':
                # This case measures protocol continuity. The interpreter
                # installation path can itself match another provider.
                return [event for event,_ in rows]==['connect','connect']
            return rows==[('connect','anthropic')]*2
        wait_until(lambda: initial_endpoints() and poll()[1:]==(2,1),
                   'two healthy real endpoints were not captured')
        active.write_text('deny only the selected process lookup')
        required_probes=1 if kind=='enumeration' else 4
        wait_until(lambda: probe.exists() and probe.stat().st_size>=required_probes,
                   'independent libc fault did not reach the observer')
        if not validate:
            wait_until(lambda: len(events())>2,'baseline did not exhibit the expected false close/reclassification')
            return events()
        if kind=='tcp-table':
            wait_until(lambda: poll()[1:]==(2,0),'failed TCP table was reported healthy')
            holder.stdin.write('open udp\n');holder.stdin.flush()
            assert select.select([holder.stdout],[],[],10)[0] and holder.stdout.readline().strip()=='udp ready'
            def protocol_events():
                with sqlite3.connect(database,timeout=1) as connection:
                    return list(connection.execute('SELECT event,proto FROM events ORDER BY id'))
            tcp=[('connect','tcp')]*2
            udp=[('connect','udp'),('close','udp')]
            wait_until(lambda: protocol_events()==tcp+udp[:1] and poll()[1:]==(3,0),
                       'observer stopped or lost a new UDP endpoint while TCP was unreadable')
            holder.stdin.write('close udp\n');holder.stdin.flush()
            wait_until(lambda: protocol_events()==tcp+udp and poll()[1:]==(2,0),
                       'observer missed a UDP close or manufactured TCP closures')
            holder.stdin.write('close tcp\n');holder.stdin.flush()
            wait_until(lambda: protocol_events()==tcp+udp+[('close','tcp')]*2 and poll()[1:]==(0,0),
                       'complete descriptor scan failed to retire released TCP endpoints during table failure')
            active.rename(case/'fault-disabled')
            wait_until(lambda: protocol_events()==tcp+udp+[('close','tcp')]*2 and poll()[1:]==(0,1),
                       'recovery did not reconcile the earlier TCP socket episodes')
            monitor.send_signal(signal.SIGTERM);monitor.wait(timeout=10)
            assert monitor.returncode!=0,'recovery hid an incomplete observation session'
            objects=list(map(json.loads,(case/'stdout.jsonl').read_text().splitlines()))
            summary=next(row['summary'] for row in objects if 'summary' in row)
            assert summary['connects']==summary['closes']==3 and summary['observation_errors']>0
            assert summary['peak_active']==2 and summary['alerts']==0 and summary['sqlite']['persisted']==6
            with sqlite3.connect(database) as connection:
                closes=list(connection.execute("SELECT proto,duration_ms,retry_count FROM events WHERE event='close' ORDER BY id"))
            assert closes[0][0]=='udp' and isinstance(closes[0][1],int) and closes[0][2]==1, closes
            assert closes[1:]==[('tcp',None,None)]*2, closes
            assert [row['proto'] for row in objects if row.get('type')=='retry_warning']==['udp'], objects
            assert any('cannot observe /proc/net/tcp:' in line for line in (case/'stderr').read_text().splitlines())
            print('  PASS TCP table recovery: held TCP continuity, independent UDP, released fd retirement, validated peak and durable loss receipt',flush=True)
            return
        if kind=='enumeration':
            wait_until(lambda: monitor.poll() is not None,'global process enumeration failure silently continued')
            assert events()==[('connect','anthropic')]*2, 'enumeration failure fabricated socket closes'
            assert poll()[1:]==(2,0), 'fatal incomplete snapshot was not published as unhealthy'
        else:
            wait_until(lambda: poll()[2]==0,'partial process snapshot was reported healthy')
            assert events()==[('connect','anthropic')]*2, 'unreadable live process fabricated closes or provider changes'
            wait_until(lambda: warning_counts()==(1,1),'first failure warning missing or repeated within one episode')
            first_message=messages(case/'stderr','observation_error')[0]
            assert messages(file_log,'warning')==[first_message], 'file warning differs from stderr'
            recover('fault-disabled-first')
            assert warning_counts()==(1,1), 'first episode warning was emitted more than once'

            second_fault_poll=poll()[0];before=probe.stat().st_size
            active.write_text('repeat the same selected process lookup failure')
            wait_until(lambda: probe.stat().st_size>=before+required_probes
                       and poll()[0]!=second_fault_poll,'repeated fault did not complete new observer polls')
            assert events()==[('connect','anthropic')]*2, 'recurring fault changed held socket episodes'
            assert poll()[1:]==(2,0), 'recurring fault concealed sticky observation health'
            expected_warnings=1 if warning_baseline else 2
            wait_until(lambda: warning_counts()==(expected_warnings,expected_warnings),
                       'same failure after recovery was not reported once in each episode')
            recover('fault-disabled-second')
            assert messages(case/'stderr','observation_error')==[first_message]*expected_warnings, 'stderr recurrence warning mismatch'
            assert messages(file_log,'warning')==[first_message]*expected_warnings, 'file recurrence warning mismatch'
            holder.stdin.write('close\n');holder.stdin.flush()
            assert select.select([holder.stdout],[],[],10)[0] and holder.stdout.readline().strip()=='closed', 'holder did not close sockets'
            wait_until(lambda: events()==[('connect','anthropic')]*2+[('close','anthropic')]*2,
                       'genuine socket closes were not observed after recovery')
            monitor.send_signal(signal.SIGTERM);monitor.wait(timeout=10)
        assert monitor.returncode!=0,'incomplete observation session exited successfully'
        objects=[json.loads(line) for line in (case/'stdout.jsonl').read_text().splitlines()]
        summary=next(row['summary'] for row in objects if 'summary' in row)
        expected_closes=0 if kind=='enumeration' else 2
        assert summary['connects']==2 and summary['closes']==expected_closes and summary['observation_errors']>0, 'summary concealed snapshot loss or invented traffic'
        if kind!='enumeration':
            assert warning_counts()==(expected_warnings,expected_warnings), 'shutdown changed recurrence warning counts'
        print(f'  PASS {case.name}: held endpoints preserved, visible health failure, genuine closes retained',flush=True)
    finally:
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGTERM)
            try:monitor.wait(timeout=10)
            except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
        if holder.poll() is None:holder.terminate();holder.wait(timeout=5)

# Missing table evidence must not override a definite process exit or exclusion.
# Reuse the exact libc shim above, but change scope while real sockets are held.
scope_holder_code=r'''
import ctypes,json,os,socket,sys
libc=ctypes.CDLL(None,use_errno=True)
assert libc.prctl(15,b'rano-scope',0,0,0)==0
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
client=socket.create_connection(listener.getsockname());peer,_=listener.accept();listener.close()
sockets=[client,peer]
def proof():
    if sockets:
        client.settimeout(2);peer.settimeout(2)
        client.sendall(b'live');assert peer.recv(4)==b'live'
        peer.sendall(b'held');assert client.recv(4)==b'held'
    stat=open('/proc/self/stat').read();end=stat.rindex(')')
    return {'pid':os.getpid(),'comm':stat[stat.index('(')+1:end],
        'start_time':stat[end+1:].split()[19],
        'inodes':[os.readlink('/proc/self/fd/%d'%sock.fileno())[8:-1] for sock in sockets],
        'endpoints':[[*sock.getsockname(),*sock.getpeername()] for sock in sockets]}
print(json.dumps(proof()),flush=True)
try:
    for line in sys.stdin:
        command=line.strip()
        if command.startswith('comm '):
            assert libc.prctl(15,command[5:].encode(),0,0,0)==0
        elif command=='close':
            for sock in sockets:sock.close()
            sockets=[]
        elif command=='quit':break
        elif command!='proof':raise AssertionError(command)
        print(json.dumps(proof()),flush=True)
finally:
    for sock in sockets:sock.close()
'''

def table_scope_case(executable,kind,repaired=True):
    executable=str(pathlib.Path(executable).resolve(strict=True))
    label=('candidate-' if repaired else 'baseline-')+'table-scope-'+kind
    case=root/label;case.mkdir();database=case/'events.sqlite'
    marker='rano-table-scope-'+kind+'-'+str(os.getpid())
    excluded='rano-x'+format(os.getpid(),'x')
    digest=hashlib.sha256()
    with open(executable,'rb') as executable_file:
        for chunk in iter(lambda:executable_file.read(1024*1024),b''):digest.update(chunk)
    result={'binary_sha256':digest.hexdigest(),'case':kind,'repaired':repaired}
    holder=subprocess.Popen([sys.executable,'-u','-c',scope_holder_code,marker,'claude'],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
    monitor=None;active=case/'fault-active';probe=case/'fault-probe';recovery=case/'recovery-probe'
    def receive():
        assert select.select([holder.stdout],[],[],10)[0], f'{label}: holder did not respond'
        line=holder.stdout.readline();assert line, f'{label}: holder exited unexpectedly'
        return json.loads(line)
    def command(value):
        holder.stdin.write(value+'\n');holder.stdin.flush();return receive()
    def records(path):
        if not path.exists():return []
        return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b'\n')]
    def events(kind):return [row for row in records(case/'stdout.jsonl') if row.get('event')==kind]
    def retries():return [row for row in records(case/'stdout.jsonl') if row.get('type')=='retry_warning']
    def probes(path):return path.stat().st_size if path.exists() else 0
    def poll():
        with sqlite3.connect(f'file:{database}?mode=ro',uri=True,timeout=1) as connection:
            return connection.execute('SELECT active_at_poll,poll_valid FROM sessions').fetchone()
    def wait_until(predicate,description):
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            assert monitor.poll() is None, f'{label}: observer exited before {description}'
            try:
                if predicate():return
            except sqlite3.OperationalError:pass
            time.sleep(.01)
        raise AssertionError(f'{label}: {description}; stderr='+(case/'stderr').read_text())
    try:
        ready=receive();result['ready']=ready
        assert ready['pid']==holder.pid and len(set(ready['inodes']))==2 and excluded not in scope_holder_code
        environment=dict(os.environ,LD_PRELOAD=str(library),RANO_TEST_BLOCK_PATH='/proc/net/tcp',
            RANO_TEST_FAULT_ACTIVE=str(active),RANO_TEST_FAULT_PROBE=str(probe),
            RANO_TEST_RECOVERY_PROBE=str(recovery))
        argv=[executable,'--no-config','--pattern',marker,'--exclude-pattern',excluded,
            '--no-descendants','--no-dns','--no-udp','--no-banner','--json','--interval-ms','25',
            '--stats-interval-ms','0','--retry-threshold','1','--db-batch-size','1','--db-flush-ms','10',
            '--sqlite',str(database),'--log-file',str(case/'file.jsonl'),'--log-format','json']
        result['command']=argv
        with (case/'stdout.jsonl').open('w') as output,(case/'stderr').open('w') as errors:
            monitor=subprocess.Popen(argv,stdout=output,stderr=errors,env=environment)
        wait_until(lambda: len(events('connect'))==2 and poll()==(2,1) and probes(recovery)>=2,
            'initial real endpoints and successful table preflight')
        assert not probe.exists() and not active.exists()
        initial={json.loads(row['ownership_json'])['inode']:json.loads(row['ownership_json'])['observation_id']
            for row in events('connect')}
        assert set(initial)==set(ready['inodes'])
        active.write_text('deny TCP only after a healthy completed poll')
        wait_until(lambda: probes(probe)>=3 and poll()==(2,0),'table fault with held episodes preserved')
        assert not events('close') and command('proof')['inodes']==ready['inodes']
        before=probes(probe)
        if kind=='exit':
            holder.terminate();holder.wait(timeout=5)
            assert not pathlib.Path(f'/proc/{holder.pid}').exists(), 'target exit was not independently confirmed'
        else:
            changed=command('comm '+excluded);result['excluded']=changed
            assert changed['comm']==excluded and changed['inodes']==ready['inodes']
            assert changed['start_time']==ready['start_time'] and changed['endpoints']==ready['endpoints']
        expected_closes=2 if repaired else 0
        wait_until(lambda: probes(probe)>=before+5 and len(events('close'))==expected_closes
            and poll()==(2-expected_closes,0),'definite scope change while TCP remains unreadable')
        assert not retries(), 'scope retirement under failed table coverage fabricated network retries'
        assert len(events('connect'))==2 and active.exists()
        if kind=='excluded':assert command('proof')['inodes']==ready['inodes']
        result['faulted_scope_poll']=poll();result['faulted_scope_closes']=len(events('close'))
        if repaired:
            if kind=='excluded':
                restored=command('comm '+ready['comm']);result['restored']=restored
                assert restored['inodes']==ready['inodes']
                before=probes(probe)
                wait_until(lambda: probes(probe)>=before+3 and poll()==(0,0),'restored process scope without invented table evidence')
                assert len(events('connect'))==2, 'scope restoration reopened sockets without readable table evidence'
            before=probes(recovery);active.rename(case/'fault-disabled')
            connects=4 if kind=='excluded' else 2
            wait_until(lambda: probes(recovery)>=before+2 and poll()==(connects-2,1)
                and len(events('connect'))==connects and len(events('close'))==2,'healthy table recovery without stale episodes')
            if kind=='excluded':
                reopened={json.loads(row['ownership_json'])['inode']:json.loads(row['ownership_json'])['observation_id']
                    for row in events('connect')[2:]}
                assert set(reopened)==set(initial) and all(reopened[inode]!=initial[inode] for inode in initial)
                assert command('close')['inodes']==[]
                wait_until(lambda: len(events('close'))==4 and poll()==(0,1),'genuine closes of the new attribution episodes')
                assert len(retries())==2, 'healthy final socket closes did not provide the retry positive control'
        monitor.send_signal(signal.SIGTERM);monitor.wait(timeout=10)
        live=records(case/'stdout.jsonl');summaries=[row['summary'] for row in live if 'summary' in row]
        assert len(summaries)==1;summary=summaries[0]
        expected_connects=4 if repaired and kind=='excluded' else 2
        expected_closes=expected_connects if repaired else 0
        assert (summary['connects'],summary['closes'],summary['active'],summary['peak_active'])==(expected_connects,expected_closes,expected_connects-expected_closes,2)
        assert monitor.returncode==1 and summary['observation_failed'] and summary['incomplete_polls']>=7
        assert summary['polls']>summary['incomplete_polls'] and summary['observation_errors']>=summary['incomplete_polls']
        assert not summary['log_failed'] and not summary['stdout_failed'] and not summary['sqlite']['failed']
        observed=[row for row in live if 'event' in row]
        assert [row for row in records(case/'file.jsonl') if 'event' in row]==observed
        assert summary['sqlite']['observed']==summary['sqlite']['persisted']==len(observed)
        episodes={}
        for row in observed:
            owner=json.loads(row['ownership_json'])
            assert row['pid']==owner['pid']==owner['root_pid']==holder.pid and owner['start_time']==ready['start_time']
            assert owner['inode'] in initial
            episodes.setdefault(owner['observation_id'],[]).append(row['event'])
        assert len(episodes)==expected_connects and all(kinds==(['connect','close'] if repaired else ['connect']) for kinds in episodes.values())
        with sqlite3.connect(database) as connection:
            stored=connection.execute('SELECT event,pid,ownership_json,retry_count,duration_ms FROM events ORDER BY id').fetchall()
            assert len(stored)==expected_connects+expected_closes
            assert all(row[0]==event['event'] and row[1]==holder.pid and json.loads(row[2])==json.loads(event['ownership_json']) for row,event in zip(stored,observed))
            assert all(row[3] is None for row in stored if json.loads(row[2])['observation_id'] in initial.values()), 'retired scope acquired a durable retry count'
            assert all(row[4] is None for row in stored if row[0]=='close' and json.loads(row[2])['observation_id'] in initial.values()), 'missing table supplied a measured close duration'
            if repaired and kind=='excluded':assert [row[3] for row in stored if row[0]=='close' and json.loads(row[2])['observation_id'] not in initial.values()]==[1,1]
            assert connection.execute('SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed FROM session_sqlite_outcomes').fetchone()==(len(stored),len(stored),0,0,0,0)
            assert connection.execute('SELECT polls,incomplete_polls,observation_errors,failed FROM session_observation_outcomes').fetchone()==(summary['polls'],summary['incomplete_polls'],summary['observation_errors'],1)
            assert connection.execute('SELECT end_ts FROM sessions').fetchone()[0] is not None
        result.update(summary=summary,exit_code=monitor.returncode,passed=True)
        (case/'result.json').write_text(json.dumps(result,indent=2))
        detail='retired definite scope, suppressed unsupported retries, and recovered cleanly' if repaired else 'retained stale attribution despite definite scope removal'
        print(f'  PASS {label}: {detail}',flush=True)
    except BaseException as error:
        result['failure']=str(error);(case/'result.json').write_text(json.dumps(result,indent=2));raise
    finally:
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGTERM)
            try:monitor.wait(timeout=5)
            except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
        if holder.poll() is None:
            try:holder.stdin.write('quit\n');holder.stdin.flush()
            except BrokenPipeError:pass
            try:holder.wait(timeout=5)
            except subprocess.TimeoutExpired:holder.kill();holder.wait(timeout=5)
        (case/'holder.stderr').write_text(holder.stderr.read())
        try:holder.stdin.close()
        except BrokenPipeError:pass
        holder.stdout.close();holder.stderr.close()

scope_baseline=os.environ.get('RANO_TABLE_SCOPE_BASELINE')
for kind in ('exit','excluded'):
    if scope_baseline:table_scope_case(scope_baseline,kind,repaired=False)
    table_scope_case(binary,kind)
exercise(binary,'tcp-table')
if os.environ.get('RANO_TABLE_SCOPE_ONLY')=='1':raise SystemExit(0)

# Losing argv cannot undo a complete descriptor scan. Keep both sibling
# processes alive throughout the handoff so PID exit cannot explain it.
def shared_release(executable,baseline=False):
    import contextlib,socket
    case=root/('baseline-release' if baseline else 'candidate-release');case.mkdir()
    holder_code='''import os,sys
a,b=map(int,sys.argv[1:3])
for action in sys.stdin:
    if action.strip()=='close':
        os.close(a);os.close(b)
    else:
        os.write(a,b'x');assert os.read(b,1)==b'x'
    print('ok',flush=True)
'''
    def command(holder,action):
        print(action,file=holder.stdin,flush=True)
        assert select.select([holder.stdout],[],[],5)[0] and holder.stdout.readline()=='ok\n'
    def inventory(holder):
        links=[os.readlink(path) for path in pathlib.Path(f'/proc/{holder.pid}/fd').iterdir()]
        return {link[8:-1] for link in links if link.startswith('socket:[')}
    with contextlib.ExitStack() as stack:
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0));listener.listen()
            with socket.create_connection(listener.getsockname()) as client, listener.accept()[0] as peer:
                fds=(client.fileno(),peer.fileno())
                holders=[stack.enter_context(subprocess.Popen(
                    ['python3','-u','-c',holder_code,*map(str,fds),marker],pass_fds=fds,
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)) for marker in ('claude','codex')]
        primary,secondary=sorted(holders,key=lambda child:child.pid)
        providers=dict(zip([h.pid for h in holders],['anthropic','openai']))
        for holder in holders:command(holder,'proof')
        inodes=inventory(primary)
        assert len(inodes)==2 and inventory(secondary)==inodes
        active=case/'fault-active';probe=case/'fault-probe';database=case/'events.sqlite'
        env=dict(os.environ,LD_PRELOAD=str(library),RANO_TEST_BLOCK_PATH=f'/proc/{primary.pid}/cmdline',
                 RANO_TEST_FAULT_ACTIVE=str(active),RANO_TEST_FAULT_PROBE=str(probe))
        with open(case/'stdout.jsonl','w') as out,open(case/'stderr','w') as err:
            monitor=subprocess.Popen([executable,'--no-config','--pid',str(primary.pid),'--pid',str(secondary.pid),
                '--no-descendants','--no-dns','--no-udp','--no-banner','--json','--interval-ms','30',
                '--sqlite',str(database),'--db-flush-ms','10','--db-batch-size','1','--retry-threshold','1',
                '--log-file',str(case/'file.jsonl'),'--log-format','json'],env=env,stdout=out,stderr=err)
        def checkpoint(events,activity,failed=True):
            count=probe.stat().st_size if probe.exists() else 0
            deadline=time.monotonic()+10
            while time.monotonic()<deadline and monitor.poll() is None:
                if not failed or (probe.exists() and probe.stat().st_size>=count+4):
                    try:
                        with sqlite3.connect(database) as conn:
                            rows=conn.execute('SELECT event,pid FROM events ORDER BY id').fetchall()
                            poll=conn.execute('SELECT active_at_poll,poll_valid FROM sessions').fetchone()
                        if rows==events and poll==(activity,int(not failed)):return
                    except sqlite3.OperationalError:pass
                time.sleep(.025)
            raise AssertionError(f'{case}: expected {events}, activity={activity}, failed={failed}')
        try:
            initial=[('connect',primary.pid)]*2
            checkpoint(initial,2,False)
            active.write_text('deny only primary argv')
            checkpoint(initial,2)
            command(primary,'close');command(secondary,'proof')
            assert not inventory(primary) and inventory(secondary)==inodes
            switched=initial+[('connect',secondary.pid)]*2+[('close',primary.pid)]*2
            checkpoint(initial if baseline else switched,2)
            command(secondary,'close')
            assert not inventory(secondary) and all(h.poll() is None for h in holders)
            expected=initial if baseline else switched+[('close',secondary.pid)]*2
            checkpoint(expected,2 if baseline else 0)
        finally:
            if monitor.poll() is None:monitor.send_signal(signal.SIGTERM)
            try:monitor.wait(timeout=10)
            except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
        live=list(map(json.loads,(case/'stdout.jsonl').read_text().splitlines()))
        rows=[r for r in live if 'event' in r]
        assert [(r['event'],r['pid']) for r in rows]==expected
        assert [r for r in map(json.loads,(case/'file.jsonl').read_text().splitlines()) if 'event' in r]==rows
        summary=next(r['summary'] for r in live if 'summary' in r)
        assert monitor.returncode==1 and summary['observation_failed'] and summary['peak_active']==2
        assert summary['sqlite']['observed']==summary['sqlite']['persisted']==len(expected)
        assert summary['active']==(2 if baseline else 0)
        with sqlite3.connect(database) as conn:
            stored=conn.execute('SELECT event,pid,provider,ownership_json,retry_count FROM events ORDER BY id').fetchall()
            assert [(r[0],r[1]) for r in stored]==expected
            assert conn.execute('SELECT failed FROM session_observation_outcomes').fetchone()==(1,)
        episodes={}
        for r,(event,pid,provider,metadata,retry) in zip(rows,stored):
            owner=json.loads(metadata)
            assert owner==json.loads(r['ownership_json']) and owner['inode'] in inodes
            assert provider==providers[pid]==r['provider'] and owner['provider_origin']['pid']==pid
            if pid==primary.pid:assert retry is None
            else:assert [p['pid'] for p in owner['owners']]==[secondary.pid]
            episodes.setdefault((pid,owner['inode'],owner['observation_id']),[]).append(event)
        assert len(episodes)==(2 if baseline else 4)
        assert all(kinds==(['connect'] if baseline else ['connect','close']) for kinds in episodes.values())
        print(f'  PASS {case.name}: '+('stale primary hid the transfer and final closes' if baseline else
            'surviving provider acquired both endpoints and recorded both closes during primary argv loss'),flush=True)

release_baseline=os.environ.get('RANO_SHARED_RELEASE_BASELINE')
if release_baseline:shared_release(release_baseline,baseline=True)
shared_release(binary)


for kind in ('stat','cmdline','enumeration','shared-stat'):exercise(binary,kind)
baseline=os.environ.get('RANO_SNAPSHOT_BASELINE')
if baseline:
    rows=exercise(str(pathlib.Path(baseline).resolve()),'stat',False)
    assert any(event=='close' for event,_ in rows), 'baseline did not produce the discriminating false close'
    print('  PASS negative control: baseline fabricated closes for the same held sockets',flush=True)
warning_baseline=os.environ.get('RANO_WARNING_BASELINE')
if warning_baseline:
    exercise(str(pathlib.Path(warning_baseline).resolve()),'stat',warning_baseline=True)
    print('  PASS negative control: baseline preserved sockets but permanently suppressed the recurring warning',flush=True)
print('  Snapshot-failure evidence retained at '+str(root),flush=True)

# Exclusions can depend on an ancestor outside the monitored provider/root.
# Reuse the independent libc shim above, with its fault active before a poll.
import base64
exclusion_root=root/'exclusion-chain';exclusion_root.mkdir()
exclusion_marker='rano-excluded-wrapper-'+str(os.getpid())
exclusion_leaf_code=r'''
import json,os,socket,sys
server=socket.socket();server.bind(('127.0.0.1',0));server.listen()
client=socket.create_connection(server.getsockname());peer,_=server.accept();server.close()
print(json.dumps({'pid':os.getpid(),'parent':os.getppid(),'inodes':[
    os.readlink('/proc/self/fd/'+str(sock.fileno()))[8:-1] for sock in (client,peer)]}),flush=True)
sys.stdin.readline();client.close();peer.close()
'''
exclusion_parent_code=r'''
import base64,subprocess,sys
child=subprocess.Popen([sys.executable,'-u','-c',base64.b64decode(sys.argv[1]).decode(),'codex'],
    stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
print(child.stdout.readline(),end='',flush=True)
sys.stdin.readline();child.stdin.write('close\n');child.stdin.flush();child.wait(timeout=5)
'''
exclusion_parent=subprocess.Popen([sys.executable,'-u','-c',exclusion_parent_code,
    base64.b64encode(exclusion_leaf_code.encode()).decode(),exclusion_marker],
    stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,start_new_session=True)
try:
    assert select.select([exclusion_parent.stdout],[],[],10)[0], 'exclusion fixture not ready'
    exclusion_ready=json.loads(exclusion_parent.stdout.readline())
    assert exclusion_ready['parent']==exclusion_parent.pid, 'fixture ancestry differs'
    def exclusion_case(executable,label,exclude,fault,expected,uncertain):
        case=exclusion_root/label;case.mkdir()
        active=case/'fault-active';probe=case/'fault-probe'
        if fault:active.write_text('deny only the unmonitored ancestor lookup')
        environment=dict(os.environ,LD_PRELOAD=str(library),
            RANO_TEST_BLOCK_PATH=f"/proc/{exclusion_parent.pid}/{fault or 'cmdline'}",
            RANO_TEST_FAULT_ACTIVE=str(active),RANO_TEST_FAULT_PROBE=str(probe))
        database=case/'events.sqlite';file_log=case/'events.jsonl'
        command=[executable,'--no-config','--pid',str(exclusion_ready['pid']),
            '--no-descendants','--once','--json','--no-banner','--no-dns','--no-udp',
            '--sqlite',str(database),'--log-file',str(file_log),'--log-format','json']
        if exclude is not None:command+=['--exclude-pattern',exclude]
        result=subprocess.run(command,env=environment,capture_output=True,text=True,timeout=25)
        (case/'stdout.jsonl').write_text(result.stdout);(case/'stderr').write_text(result.stderr)
        if fault:
            assert probe.exists() and probe.stat().st_size>0, f'{label}: fault was never exercised'
        objects=[json.loads(line) for line in result.stdout.splitlines()]
        events=[row for row in objects if 'event' in row]
        summary=next(row['summary'] for row in objects if 'summary' in row)
        assert len(events)==expected, f'{label}: exclusion admitted {len(events)} endpoints, expected {expected}'
        assert all(row['event']=='connect' and row['pid']==exclusion_ready['pid'] for row in events), f'{label}: wrong process/event'
        assert summary['connects']==expected and summary['closes']==0, f'{label}: summary invented traffic'
        assert (summary['observation_errors']>0)==uncertain, f'{label}: uncertainty health mismatch'
        assert (result.returncode!=0)==uncertain, f'{label}: exit status concealed uncertainty: {result.stderr}'
        with sqlite3.connect(database) as connection:
            durable=list(connection.execute('SELECT event,pid,ownership_json FROM events ORDER BY id'))
            poll=connection.execute('SELECT active_at_poll,poll_valid FROM sessions').fetchone()
        assert len(durable)==expected and poll==(expected,0 if uncertain else 1), f'{label}: durable selection/health differs'
        assert all(event=='connect' and pid==exclusion_ready['pid'] for event,pid,_ in durable), f'{label}: durable owner differs'
        logged=[row for row in map(json.loads,file_log.read_text().splitlines()) if 'event' in row]
        assert logged==events, f'{label}: excluded data leaked into file output'
        if expected:
            kernel={os.readlink(path)[8:-1] for path in pathlib.Path(f"/proc/{exclusion_ready['pid']}/fd").iterdir()
                if os.readlink(path).startswith('socket:[')}
            assert kernel==set(exclusion_ready['inodes']), f'{label}: held fixture changed'
            assert {json.loads(row['ownership_json'])['inode'] for row in events}==kernel, f'{label}: observed endpoints differ'
            assert {json.loads(metadata)['inode'] for _,_,metadata in durable}==kernel, f'{label}: durable endpoints differ'
        if uncertain:
            diagnostics=[json.loads(line) for line in result.stderr.splitlines() if line.startswith('{')]
            assert any(row.get('type')=='observation_error' and str(exclusion_parent.pid) in row.get('message','')
                for row in diagnostics), f'{label}: missing ancestor diagnostic'
        print(f'  PASS {label}: {expected} held endpoints, exclusion and observation health agree across sinks',flush=True)

    exclusion_case(binary,'healthy-excluded',exclusion_marker,None,0,False)
    for fault in ('cmdline','stat'):
        exclusion_case(binary,'uncertain-'+fault,exclusion_marker,fault,0,True)
        exclusion_case(binary,'no-exclusion-'+fault,None,fault,2,False)
    exclusion_case(binary,'healthy-nonmatching',exclusion_marker+'-not-present',None,2,False)
    exclusion_baseline=os.environ.get('RANO_EXCLUSION_BASELINE')
    if exclusion_baseline:
        for fault in ('cmdline','stat'):
            exclusion_case(str(pathlib.Path(exclusion_baseline).resolve()),
                'baseline-leak-'+fault,exclusion_marker,fault,2,False)
        print('  PASS negative control: baseline leaked excluded child endpoints under both ancestor faults',flush=True)
finally:
    try:
        if exclusion_parent.poll() is None:
            exclusion_parent.stdin.write('close\n');exclusion_parent.stdin.flush()
            exclusion_parent.wait(timeout=5)
    finally:
        try:os.killpg(exclusion_parent.pid,signal.SIGTERM)
        except ProcessLookupError:pass
print('  Exclusion-chain evidence retained at '+str(exclusion_root),flush=True)
PY
if [[ "${RANO_TABLE_SCOPE_ONLY:-0}" == "1" ]]; then
    e2e_info "Selected table-failure scope tests passed"
    return 0
fi

e2e_section "Literal process names in terminal output and durable pretty logs"
if [[ "$(uname -s)" == "Linux" ]]; then
python3 - "${RANO}" <<'PY' || e2e_fail "literal process display regression failed; inspect retained evidence"
import ctypes,json,os,pathlib,re,socket,sqlite3,subprocess,sys,tempfile

binary=str(pathlib.Path(sys.argv[1]).resolve())
root=pathlib.Path(tempfile.mkdtemp(prefix='rano-display-controls-'))
name=b'x\n\r\t\x1b]52;FAKE\x07'
hostile=name.decode()
escaped=r'x\n\r\t\u{1b}]52;FAKE\u{7}'
libc=ctypes.CDLL(None,use_errno=True)
libc.prctl.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
libc.prctl.restype=ctypes.c_int
buffer=ctypes.create_string_buffer(name)
assert libc.prctl(15,ctypes.byref(buffer),0,0,0)==0, 'cannot set controlled process name'
assert pathlib.Path('/proc/self/comm').read_bytes()[:-1]==name, 'kernel comm differs from fixture'

def plain(text):
    # Only rano's deliberate SGR styling is permitted in a colored display.
    return re.sub(r'\x1b\[[0-9;]*m','',text)

def safe_display(text,label,colored=False):
    if colored:text=plain(text)
    forbidden=[ch for ch in text if (ord(ch)<32 and ch!='\n') or 127<=ord(ch)<=159
        or ord(ch) in (0x61c,0x200e,0x200f,0x2028,0x2029,0x202a,0x202b,0x202c,0x202d,0x202e,
            0x2066,0x2067,0x2068,0x2069)]
    assert not forbidden, f'{label}: active display controls escaped the field boundary: {[hex(ord(ch)) for ch in forbidden]}'
    assert hostile not in text, f'{label}: process name forged a multiline record'
    return text

def run(executable,args,label):
    result=subprocess.run([executable,*args],capture_output=True,timeout=25)
    (root/(label+'.stdout')).write_bytes(result.stdout)
    (root/(label+'.stderr')).write_bytes(result.stderr)
    assert result.returncode==0, f'{label}: observer failed ({result.returncode}); see retained stderr'
    # Decode bytes explicitly: text-mode subprocess IO would normalize CR and hide defects.
    return result.stdout.decode(),result.stderr.decode()

with socket.socket() as listener,socket.socket() as client:
    listener.bind(('127.0.0.1',0));listener.listen(1)
    client.connect(listener.getsockname())
    accepted,_=listener.accept()
    with accepted:
        inodes={os.readlink(f'/proc/self/fd/{fd}')[8:-1] for fd in (client.fileno(),accepted.fileno())}
        assert len(inodes)==2, 'fixture requires two distinct held endpoints'
        def monitor(executable,label,json_mode=False,colored=False,ancestry=False,baseline=False):
            database=root/(label+'.sqlite');log=root/(label+'.log')
            options=['--no-config','--pid',str(os.getpid()),'--no-descendants','--once',
                '--no-dns','--no-udp','--no-banner','--stats-interval-ms','0',
                '--sqlite',str(database),'--log-file',str(log),
                '--log-format','json' if json_mode else 'pretty','--color','always' if colored else 'never',
                '--alert-unknown-domain']
            if json_mode:options+=['--json']
            if ancestry:options+=['--show-ancestry']
            stdout,stderr=run(executable,options,label)
            logged=log.read_bytes().decode()
            with sqlite3.connect(database) as connection:
                rows=list(connection.execute("SELECT comm,ownership_json FROM events WHERE event='connect'"))
                session=connection.execute('SELECT run_id,connects FROM sessions').fetchone()
            assert len(rows)==2 and session[1]==2, f'{label}: missing actual socket observations'
            assert all(comm==hostile for comm,_ in rows), f'{label}: display rendering modified stored names'
            assert {json.loads(ownership)['inode'] for _,ownership in rows}==inodes, f'{label}: wrong sockets'
            if baseline:
                assert hostile in stdout and hostile in stderr, 'baseline did not reproduce process-name injection'
                assert '\r' in logged and '\t' in logged, 'baseline pretty-file injection was not reproduced'
                print('  PASS negative control: baseline injected process controls into live events, alerts and pretty files',flush=True)
            elif json_mode:
                events=[row for row in map(json.loads,stdout.splitlines()) if 'event' in row]
                logged_events=[row for row in map(json.loads,logged.splitlines()) if 'event' in row]
                assert len(events)==2 and logged_events==events, 'structured sink event mismatch'
                assert all(row['comm']==hostile for row in events), 'JSON did not preserve exact process names'
                alerts=[row for row in map(json.loads,stdout.splitlines()) if row.get('type')=='alert']
                assert alerts and all(row['comm']==hostile for row in alerts), 'JSON alert lost original name'
            else:
                for text,sink in ((stdout,'stdout'),(stderr,'stderr'),(logged,'file')):
                    rendered=safe_display(text,label+'/'+sink,colored and sink!='file')
                    assert escaped in rendered, f'{label}/{sink}: process name not rendered as literal evidence'
                assert plain(stdout).count('| + connect |')==2, f'{label}: pretty event boundary/count changed'
                if colored:assert '\x1b[' in stdout, 'requested colors were removed'
                else:assert '\x1b' not in stdout, 'unrequested terminal sequence'
            return database,session[0]

        baseline=os.environ.get('RANO_DISPLAY_BASELINE')
        if baseline:monitor(str(pathlib.Path(baseline).resolve()),'baseline',baseline=True)
        database,run_id=monitor(binary,'plain')
        monitor(binary,'colored-ancestry',colored=True,ancestry=True)
        monitor(binary,'structured',json_mode=True,ancestry=True)

# Seed hostile historical fields in a separate copy, preserving the real socket evidence above.
history=root/'history.sqlite'
metadata='meta\r\n\t\x1b]0;FAKE\x07\u2028\u202e雪'
shown=r'meta\r\n\t\u{1b}]0;FAKE\u{7}\u{2028}\u{202e}'+'雪'
with sqlite3.connect(database) as source,sqlite3.connect(history) as destination:
    source.backup(destination)
    destination.execute('UPDATE sessions SET host=?,user=?,patterns=?,session_name=? WHERE run_id=?',
        (metadata,metadata,metadata,metadata,run_id))
    destination.execute('UPDATE events SET provider=?,domain=?,domain_source=?,ancestry_path=? WHERE run_id=?',
        (metadata,metadata+'.test',metadata,metadata+':1',run_id))
    destination.execute("INSERT INTO sessions(run_id,start_ts,end_ts) VALUES('display-empty','2025-01-01T00:00:00Z','2025-01-01T00:00:00Z')")

report,_=run(binary,['report','--sqlite',str(history),'--run-id',run_id,'--no-color'],'history-report')
assert shown in safe_display(report,'report'), 'report lost escaped metadata'
report_json,_=run(binary,['report','--sqlite',str(history),'--run-id',run_id,'--json'],'history-report-json')
assert json.loads(report_json)['session']['host']==metadata, 'JSON report changed stored metadata'
diff,_=run(binary,['diff','--sqlite',str(history),'--old','display-empty','--new',run_id,'--no-color'],'history-diff')
assert shown in safe_display(diff,'diff') and escaped in diff, 'diff did not escape historical names'
status,_=run(binary,['status','--sqlite',str(history),'--format','prefix:{session_name}:suffix'],'history-status')
assert status=='prefix:'+shown+':suffix\n', 'status substituted active controls or changed its template'
export,_=run(binary,['export','--sqlite',str(history),'--run-id',run_id,'--format','jsonl',
    '--fields','comm,domain,provider'],'history-export')
exported=[json.loads(line) for line in export.split('\n') if line]
assert len(exported)==2 and all(row['comm']==hostile and row['domain']==metadata+'.test'
    and row['provider']==metadata for row in exported), 'export changed durable evidence'
print('  PASS real process display: plain/colored events, ancestry, alerts, pretty files, stats, report, diff and status are literal; SQLite/JSON/export preserve originals',flush=True)
print('  Display-control evidence retained at '+str(root),flush=True)
PY
else
    e2e_info "Linux PR_SET_NAME control-character probe skipped on this platform"
fi

e2e_section "Completed PTR evidence survives socket close and shutdown before the next poll"
if [ "$(uname -s)" = "Linux" ]; then
/usr/bin/python3 - "$RANO" "$E2E_OUTPUT_DIR" <<'PY' || e2e_fail "closed-socket PTR reconciliation failed; inspect retained fixtures"
import hashlib, json, os, select, signal, socket, sqlite3, subprocess, sys, tempfile, time, uuid
from pathlib import Path

root = Path(tempfile.mkdtemp(prefix='ptr-close-', dir=sys.argv[2]))
print(f'  retained fixtures={root}', flush=True)
probe = subprocess.run([sys.executable, '-c',
    "import socket; print(socket.getnameinfo(('127.0.0.1', 0), socket.NI_NAMEREQD)[0])"],
    capture_output=True, text=True, timeout=5)
assert probe.returncode == 0, 'localhost PTR prerequisite failed: ' + probe.stderr
expected_name = probe.stdout.strip()
assert expected_name and expected_name != '127.0.0.1', 'localhost PTR prerequisite returned no hostname'

def exercise(executable, label, repaired, closing=True):
    executable = str(Path(executable).resolve(strict=True))
    case = root / label; case.mkdir()
    database = case / 'events.sqlite'; file_log = case / 'events.jsonl'
    listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen()
    client = socket.create_connection(listener.getsockname()); peer, _ = listener.accept()
    listener.close()
    sockets = [client, peer]
    inodes = {os.readlink(f'/proc/self/fd/{sock.fileno()}')[8:-1] for sock in sockets}
    assert len(inodes) == 2 and all(inode.isdigit() for inode in inodes), 'fixture needs two distinct real owned sockets'
    interval_ms = 10_000
    command = [executable, '--no-config', '--pid', str(os.getpid()), '--no-descendants',
        '--pattern', 'ptr-close-unmatched-' + uuid.uuid4().hex, '--no-udp', '--no-alerts',
        '--domain-mode', 'ptr', '--interval-ms', str(interval_ms), '--stats-interval-ms', '0',
        '--no-banner', '--json', '--redact-cmdline', 'off', '--sqlite', str(database),
        '--log-file', str(file_log), '--log-format', 'json']
    (case / 'fixture.json').write_text(json.dumps({'command': command, 'pid': os.getpid(),
        'inodes': sorted(inodes), 'expected_ptr': expected_name,
        'binary_sha256': hashlib.sha256(Path(executable).read_bytes()).hexdigest()}, indent=2))
    records = []; pending = b''; monitor = None
    with (case / 'stdout.jsonl').open('wb') as output, (case / 'stderr').open('wb') as errors:
        def ingest(chunk):
            nonlocal pending
            output.write(chunk); output.flush(); pending += chunk
            while b'\n' in pending:
                line, pending = pending.split(b'\n', 1)
                if line.strip(): records.append(json.loads(line))
        def read_until(predicate):
            deadline = time.monotonic() + 30
            while not predicate():
                remaining = deadline - time.monotonic()
                assert remaining > 0, f'{label}: timed out; stderr=' + (case / 'stderr').read_text()
                if select.select([monitor.stdout], [], [], min(remaining, 1))[0]:
                    chunk = os.read(monitor.stdout.fileno(), 65536)
                    assert chunk, f'{label}: observer exited before required records; stderr=' + (case / 'stderr').read_text()
                    ingest(chunk)
        def events(kind): return [row for row in records if row.get('event') == kind]
        def ownership(row): return json.loads(row['ownership_json'])
        started = time.monotonic()
        try:
            monitor = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errors, bufsize=0)
            read_until(lambda: len(events('connect')) >= 2)
            opened = events('connect')
            assert len(opened) == 2 and all(row['pid'] == os.getpid() for row in opened), f'{label}: wrong initial observations'
            assert {ownership(row)['inode'] for row in opened} == inodes, f'{label}: observed inodes differ from held endpoints'
            assert all(row['domain'] == 'unknown' and row.get('domain_source') is None for row in opened), f'{label}: initial lookup was not pending'
            assert all(row.get('event') == 'connect' for row in records), f'{label}: another observation occurred before fixture closure'
            if closing:
                for sock in sockets: sock.close()
                closed_after = time.monotonic() - started
                assert closed_after < interval_ms / 1000, f'{label}: fixture did not close before the earliest possible second poll'
                (case / 'close-timing-seconds').write_text(str(closed_after))
                read_until(lambda: len(events('close')) >= 2)
            else:
                # The final health assertion proves the real lookup finished;
                # the long poll interval prevents a normal poll reconciling it.
                time.sleep(.5)
                assert time.monotonic() - started < interval_ms / 1000, f'{label}: shutdown missed the first poll interval'
            monitor.send_signal(signal.SIGTERM)
            read_until(lambda: any('summary' in row for row in records))
            monitor.wait(timeout=10)
            ingest(monitor.stdout.read())
            assert not pending, f'{label}: incomplete JSON record'
            assert monitor.returncode == 0, f'{label}: observer failed: ' + (case / 'stderr').read_text()
        finally:
            for sock in sockets: sock.close()
            if monitor is not None and monitor.poll() is None:
                monitor.send_signal(signal.SIGTERM)
                try: monitor.wait(timeout=10)
                except subprocess.TimeoutExpired: monitor.kill(); monitor.wait(timeout=5)

    summaries = [row['summary'] for row in records if 'summary' in row]
    assert len(summaries) == 1, f'{label}: missing or duplicate final summary'
    summary = summaries[0]; health = summary['ptr']
    assert (health['requested'], health['completed'], health['unresolved'], health['pending']) == (1, 1, 0, 0) and not health['failed'], f'{label}: PTR did not actually complete: {health}'
    close_count = 2 if closing else 0
    event_count = 2 + close_count
    assert (summary['connects'], summary['closes'], summary['active'], summary['observation_errors']) == (2, close_count, 2 - close_count, 0), f'{label}: observation counts changed'
    durable = summary['sqlite']
    assert (durable['observed'], durable['persisted'], durable['queue_lost'], durable['write_lost'], durable['metadata_lost']) == (event_count, event_count, 0, 0, 0) and not durable['failed'], f'{label}: durable accounting mismatch'
    assert not summary['log_failed'] and not summary['stdout_failed'], f'{label}: output sink failed'
    observed = [row for row in records if 'event' in row]
    updates = events('domain_update'); closes = events('close')
    assert len(events('connect')) == 2 and len(closes) == close_count and len(updates) == (2 if repaired else 0), f'{label}: missing correction or invented connection'
    assert len(observed) == event_count + (2 if repaired else 0), f'{label}: unexpected synthetic event'
    assert {ownership(row)['inode'] for row in closes} == (inodes if closing else set()), f'{label}: wrong closing endpoints'
    expected_domain, expected_source = (expected_name, 'ptr') if repaired else ('unknown', None)
    for row in updates + closes:
        assert row['domain'] == expected_domain and row.get('domain_source') == expected_source, f'{label}: closing evidence lost or overstated'
        evidence = ownership(row)['domain_evidence']
        assert evidence['capture_kind'] == 'none', f'{label}: PTR claimed captured traffic'
        assert evidence['scope'] == ('reverse-ip' if repaired else 'unresolved'), f'{label}: incorrect evidence scope'
    if repaired:
        assert {ownership(row)['inode'] for row in updates} == inodes, 'corrections did not identify both original endpoints'
    logged = [row for row in map(json.loads, file_log.read_text().splitlines()) if 'event' in row]
    assert logged == observed, f'{label}: file records differ from live records'
    with sqlite3.connect(database) as connection:
        rows = connection.execute('SELECT event,pid,domain,domain_source,ownership_json,observation_id FROM events ORDER BY id').fetchall()
        session = connection.execute('SELECT connects,closes,active_at_poll,poll_valid FROM sessions').fetchall()
    assert len(rows) == event_count and session == [(2, close_count, 2 - close_count, 1)], f'{label}: durable lifecycle differs'
    identities = {}
    for event, pid, domain, source, metadata, observation_id in rows:
        owner = json.loads(metadata)
        assert event in ('connect', 'close') and pid == os.getpid(), f'{label}: wrong durable event or owner'
        assert domain == expected_domain and source == expected_source, f'{label}: opening/close correction missing'
        assert owner['inode'] in inodes and owner['observation_id'] == observation_id, f'{label}: durable identity changed'
        assert owner['domain_evidence']['scope'] == ('reverse-ip' if repaired else 'unresolved'), f'{label}: durable provenance differs'
        identities.setdefault((owner['inode'], observation_id), []).append(event)
    expected_sequence = ['connect', 'close'] if closing else ['connect']
    assert len(identities) == 2 and all(sequence == expected_sequence for sequence in identities.values()), f'{label}: duplicate or reassigned observation'
    print(f'  PASS {label}: two real endpoints, completed PTR, exact lifecycle and all-sink evidence', flush=True)

exercise(sys.argv[1], 'candidate-close', True)
exercise(sys.argv[1], 'candidate-shutdown', True, closing=False)
baseline = os.environ.get('RANO_PTR_CLOSE_BASELINE')
if baseline:
    exercise(baseline, 'baseline-close', False)
    exercise(baseline, 'baseline-shutdown', False, closing=False)
    print('  PASS negative controls: baseline completed PTR but lost close/shutdown hostnames', flush=True)
PY
else
    e2e_info "SKIP closed-socket PTR fixture: requires Linux /proc socket inode identities"
fi

# BEGIN THREAD_SOCKET_OWNERSHIP_REGRESSION
e2e_section "Linux thread-private socket ownership and task churn"
if [[ "$(uname -s)" == "Linux" ]]; then
python3 - "$RANO" "$E2E_OUTPUT_DIR" <<'PY' || e2e_fail "thread socket ownership regression failed; inspect retained evidence"
import hashlib
import json
import os
import select
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

root = Path(tempfile.mkdtemp(prefix='thread-sockets-', dir=sys.argv[2]))
print(f'  retained thread socket fixtures={root}', flush=True)
holder_code = r'''
import ctypes,json,os,queue,socket,sys,threading
libc=ctypes.CDLL(None,use_errno=True)
libc.close_range.argtypes=[ctypes.c_uint,ctypes.c_uint,ctypes.c_int]
libc.close_range.restype=ctypes.c_int
replies=queue.Queue()
def unshare():
    if libc.close_range(1000000,1000000,2):
        raise OSError(ctypes.get_errno(),'close_range(CLOSE_RANGE_UNSHARE)')
def serve(commands,ready,sockets=None):
    retired=False
    if sockets is None:
        server=socket.socket();server.bind(('127.0.0.1',0));server.listen()
        client=socket.create_connection(server.getsockname());accepted,_=server.accept()
        server.close();sockets=[client,accepted]
    tid=threading.get_native_id()
    def state():
        return {'pid':os.getpid(),'tid':tid,'fds':[s.fileno() for s in sockets],
            'endpoints':[[*s.getsockname(),*s.getpeername()] for s in sockets],
            'inodes':[os.readlink('/proc/self/task/%d/fd/%d'%(tid,s.fileno()))[8:-1] for s in sockets]}
    ready.put(state())
    while True:
        command=commands.get()
        try:
            if command=='private':
                unshare();replies.put(state())
            elif command=='transfer':
                next_commands=queue.Queue();next_ready=queue.Queue()
                next_thread=threading.Thread(target=serve,args=(next_commands,next_ready,sockets))
                next_thread.start();new_state=next_ready.get(timeout=5)
                unshare()
                for sock in sockets:os.close(sock.fileno())
                retired=True
                replies.put((new_state,next_commands,next_thread))
            elif command=='proof':
                sockets[0].sendall(b'proof')
                assert sockets[1].recv(5)==b'proof'
                replies.put(state())
            elif command=='rename':
                assert libc.prctl(15,b'renamed-worker',0,0,0)==0
                replies.put(state())
            elif command=='close':
                for sock in sockets:sock.close()
                replies.put({'closed':True})
            elif command=='quit':
                if not retired:
                    for sock in sockets:sock.close()
                replies.put({'stopped':True});return
        except BaseException as error:
            replies.put({'error':str(error)})
commands=queue.Queue();ready=queue.Queue();retired=[];leader_sockets=[]
active=threading.Thread(target=serve,args=(commands,ready));active.start()
print(json.dumps({'kind':'ready',**ready.get(timeout=5)}),flush=True)
def request(command):
    commands.put(command);result=replies.get(timeout=5)
    if isinstance(result,dict) and 'error' in result:raise RuntimeError(result['error'])
    return result
try:
    for line in sys.stdin:
        command=line.strip()
        if command=='private':
            result=request(command)
            for fd in result['fds']:os.close(fd)
        elif command=='leader-open':
            assert not leader_sockets
            server=socket.socket();server.bind(('127.0.0.1',0));server.listen()
            client=socket.create_connection(server.getsockname());accepted,_=server.accept()
            server.close();leader_sockets=[client,accepted]
            result={'inodes':[os.readlink('/proc/self/fd/%d'%s.fileno())[8:-1] for s in leader_sockets],
                'endpoints':[[*s.getsockname(),*s.getpeername()] for s in leader_sockets]}
        elif command=='transfer':
            result,next_commands,next_thread=request(command)
            retired.append((commands,active));commands=next_commands;active=next_thread
        elif command=='retire':
            for old_commands,old_thread in retired:
                old_commands.put('quit');replies.get(timeout=5);old_thread.join(timeout=5)
                assert not old_thread.is_alive()
            retired=[];result={'retired':True}
        elif command=='quit':
            break
        else:result=request(command)
        print(json.dumps({'kind':command,**result}),flush=True)
finally:
    for sock in leader_sockets:sock.close()
    commands.put('quit');replies.get(timeout=5);active.join(timeout=5)
    for old_commands,old_thread in retired:
        old_commands.put('quit');replies.get(timeout=5);old_thread.join(timeout=5)
'''

# Pause one actual task-directory traversal after the initial task enumeration.
# The fixture then transfers the held descriptors to a newly created task.
shim_source = root / 'task_pause.c'
shim_source.write_text(r'''
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
static DIR *(*next_opendir)(const char *);
__attribute__((constructor)) static void initialize(void) {
    next_opendir=dlsym(RTLD_NEXT,"opendir");
}
DIR *opendir(const char *path) {
    const char *target=getenv("RANO_TEST_TASK_PATH");
    const char *armed=getenv("RANO_TEST_TASK_ARMED");
    const char *probe=getenv("RANO_TEST_TASK_PROBE");
    const char *release=getenv("RANO_TEST_TASK_RELEASE");
    if (target && armed && probe && release && !strcmp(path,target) && !access(armed,F_OK)) {
        int fd=syscall(SYS_openat,AT_FDCWD,probe,O_WRONLY|O_CREAT|O_APPEND,0600);
        if (fd>=0) { syscall(SYS_write,fd,"x",1); syscall(SYS_close,fd); }
        while (access(release,F_OK)) usleep(1000);
    }
    return next_opendir(path);
}
''')
shim = root / 'task_pause.so'
subprocess.run([os.environ.get('CC','cc'),'-shared','-fPIC','-O2','-Wall','-Wextra',
    str(shim_source),'-ldl','-o',str(shim)],check=True)

def exercise(executable, label, repaired, churn=False):
    executable = str(Path(executable).resolve(strict=True))
    case = root / label; case.mkdir()
    # Keep the interpreter installation path out of argv: a path containing a
    # provider name would make the controlled final marker ambiguous.
    holder = subprocess.Popen(['python3','-u','-c',holder_code,'claude'],executable=sys.executable,
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
    monitor = None
    release = case / 'scan-release'
    result = {'binary_sha256':hashlib.sha256(Path(executable).read_bytes()).hexdigest(),
              'repaired':repaired,'churn':churn}
    def receive():
        assert select.select([holder.stdout],[],[],10)[0], f'{label}: fixture did not respond'
        value = json.loads(holder.stdout.readline())
        assert 'error' not in value, value
        return value
    def command(value):
        holder.stdin.write(value+'\n');holder.stdin.flush()
        return receive()
    def records(path):
        if not path.exists(): return []
        return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b'\n')]
    def events(kind):
        return [row for row in records(case/'stdout.jsonl') if row.get('event')==kind]
    database = case / 'events.sqlite'
    def poll():
        with sqlite3.connect(f'file:{database}?mode=ro',uri=True,timeout=1) as conn:
            return conn.execute('SELECT last_poll_ts,active_at_poll,poll_valid FROM sessions').fetchone()
    def wait_until(predicate, description):
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            assert monitor.poll() is None, f'{label}: observer exited before {description}'
            try:
                if predicate(): return
            except sqlite3.OperationalError: pass
            time.sleep(.01)
        raise AssertionError(f'{label}: timed out waiting for {description}; '+(case/'stderr').read_text())
    try:
        ready=receive()
        assert ready['kind']=='ready' and ready['pid']==holder.pid and ready['tid']!=holder.pid, ready
        result['ready']=ready
        expected_inodes=set(ready['inodes'])
        assert len(expected_inodes)==2 and len(ready['endpoints'])==2
        expected={(holder.pid,'tcp',*endpoint) for endpoint in ready['endpoints']}
        armed=case/'scan-armed';probe=case/'scan-probe'
        environment=dict(os.environ)
        if churn:
            environment.update(LD_PRELOAD=str(shim),RANO_TEST_TASK_PATH=f'/proc/{holder.pid}/task/{holder.pid}/fd',
                RANO_TEST_TASK_ARMED=str(armed),RANO_TEST_TASK_PROBE=str(probe),RANO_TEST_TASK_RELEASE=str(release))
        argv=[executable,'--no-config','--pid',str(holder.pid),'--no-descendants','--no-dns',
            '--no-banner','--json','--interval-ms','100','--stats-interval-ms','0',
            '--sqlite',str(database),'--log-file',str(case/'file.jsonl'),'--log-format','json',
            '--alert-max-connections','3','--alert-max-per-provider','3',
            '--alert-duration-ms','1','--alert-cooldown-ms','0']
        result['command']=argv
        with (case/'stdout.jsonl').open('w') as output,(case/'stderr').open('w') as errors:
            monitor=subprocess.Popen(argv,stdout=output,stderr=errors,env=environment)
            wait_until(lambda:len(events('connect'))==2 and poll()[1:]==(2,1),'two shared-table endpoints')
            private=command('private');result['private']=private
            assert set(private['inodes'])==expected_inodes and private['endpoints']==ready['endpoints'], 'unsharing changed the sockets'
            leader_inodes={os.readlink(path)[8:-1] for path in Path(f'/proc/{holder.pid}/fd').iterdir()
                if os.readlink(path).startswith('socket:[')}
            assert not expected_inodes.intersection(leader_inodes), 'leader still owns the private descriptors'
            old_poll=poll()[0]
            if repaired:
                wait_until(lambda:poll()[0]!=old_poll and poll()[1:]==(2,1),'a complete private-table poll')
                assert len(events('connect'))==2 and not events('close'), 'private-table handoff invented an episode'
                assert not [row for row in records(case/'stdout.jsonl') if row.get('type')=='alert'], 'handoff fabricated an alert'
            else:
                wait_until(lambda:len(events('close'))==2 and poll()[1:]==(0,1),'baseline false closes')
            proof=command('proof');result['proof_after_handoff']=proof
            assert proof['endpoints']==ready['endpoints'] and set(proof['inodes'])==expected_inodes, 'held sockets no longer exchange data'

            # Start another observer only after the sockets became private.
            private_probe=subprocess.run([executable,'--no-config','--pid',str(holder.pid),
                '--no-descendants','--once','--no-sqlite','--json','--no-dns','--no-banner',
                '--stats-interval-ms','0'],capture_output=True,text=True,timeout=10)
            (case/'initially-private.jsonl').write_text(private_probe.stdout)
            (case/'initially-private.stderr').write_text(private_probe.stderr)
            initial=[row for row in map(json.loads,private_probe.stdout.splitlines()) if row.get('event')=='connect']
            assert private_probe.returncode==0 and len(initial)==(2 if repaired else 0), 'initial private socket coverage differs'
            if initial: assert {json.loads(row['ownership_json'])['inode'] for row in initial}==expected_inodes
            task_probe=subprocess.run([executable,'--no-config','--pid',str(private['tid']),
                '--no-descendants','--once','--no-sqlite','--json','--no-dns','--no-banner',
                '--stats-interval-ms','0'],capture_output=True,text=True,timeout=10)
            (case/'explicit-task.jsonl').write_text(task_probe.stdout)
            (case/'explicit-task.stderr').write_text(task_probe.stderr)
            task_rows=[row for row in map(json.loads,task_probe.stdout.splitlines()) if row.get('event')=='connect']
            assert task_probe.returncode==0 and len(task_rows)==2, 'explicit private worker TID lost its sockets'
            assert {json.loads(row['ownership_json'])['inode'] for row in task_rows}==expected_inodes
            assert {(row['local'],row['remote']) for row in task_rows}=={
                (f'{endpoint[0]}:{endpoint[1]}',f'{endpoint[2]}:{endpoint[3]}') for endpoint in ready['endpoints']}
            for row in task_rows:
                owner=json.loads(row['ownership_json'])
                assert row['pid']==owner['pid']==owner['root_pid']==private['tid']
                assert row['provider']=='anthropic' and owner['provider_origin']['pid']==private['tid']
            renamed=command('rename')
            assert renamed['tid']==proof['tid'] and set(renamed['inodes'])==expected_inodes

            if churn:
                armed.write_text('pause after the task list is sampled')
                wait_until(lambda:probe.exists() and probe.stat().st_size>0,'the actual task scan barrier')
                transferred=command('transfer');result['transfer']=transferred
                assert transferred['tid']!=private['tid'] and set(transferred['inodes'])==expected_inodes
                assert Path(f"/proc/{holder.pid}/task/{private['tid']}").exists(), 'old empty task must remain alive through the scan'
                armed.rename(case/'scan-armed-used');release.write_text('resume the sampled task scan')
                wait_until(lambda:poll()[1:]==(2,0),'an incomplete task-churn poll retaining both endpoints')
                assert not events('close') and len(events('connect'))==2, 'new task transfer fabricated lifecycle events'
                assert not [row for row in records(case/'stdout.jsonl') if row.get('type')=='alert'], 'partial task scan fabricated alerts'
                wait_until(lambda:poll()[1:]==(2,1),'stable task-scan recovery')
                assert 'tasks changed during fd scan' in (case/'stderr').read_text(), 'task-set change was not diagnosed'
                result['proof_after_churn']=command('proof')
                assert set(result['proof_after_churn']['inodes'])==expected_inodes
                # Retire the now-empty old task between polls, leaving the new
                # task's descriptors untouched and its process identity stable.
                monitor.send_signal(signal.SIGSTOP)
                command('retire')
                assert not Path(f"/proc/{holder.pid}/task/{private['tid']}").exists()
                old_poll=poll()[0];monitor.send_signal(signal.SIGCONT)
                wait_until(lambda:poll()[0]!=old_poll and poll()[1:]==(2,1),'stable task retirement')
                assert not events('close') and len(events('connect'))==2
            result['before_real_close']={'connects':len(events('connect')),'closes':len(events('close')),
                'alerts':[row for row in records(case/'stdout.jsonl') if row.get('type')=='alert']}
            command('close')
            wait_until(lambda:len(events('close'))==2 and poll()[1:]==(0,1),'actual socket closure')
            monitor.send_signal(signal.SIGTERM);monitor.wait(timeout=10)

        live=records(case/'stdout.jsonl')
        summary=[row['summary'] for row in live if 'summary' in row]
        assert len(summary)==1
        summary=summary[0];result['summary']=summary;result['exit_code']=monitor.returncode
        assert (summary['connects'],summary['closes'],summary['active'],summary['peak_active'])==(2,2,0,2), summary
        assert (summary['observation_errors']>0)==churn and monitor.returncode==(1 if churn else 0), summary
        assert not summary['log_failed'] and not summary['stdout_failed'], summary
        durable=summary['sqlite']
        assert (durable['observed'],durable['persisted'],durable['queue_lost'],durable['write_lost'],durable['metadata_lost'])==(4,4,0,0,0) and not durable['failed'], durable
        alerts=[row for row in live if row.get('type')=='alert']
        assert len(alerts)==summary['alerts']==2 and all(row['kind']=='long_duration' for row in alerts), 'missing duration proof or fabricated concurrency threshold'
        assert len(result['before_real_close']['alerts'])==(0 if repaired else 2), 'duration alerts did not distinguish the real close from the handoff'
        event_rows=[row for row in live if 'event' in row]
        assert [row for row in records(case/'file.jsonl') if 'event' in row]==event_rows
        identities={}
        for row in event_rows:
            owner=json.loads(row['ownership_json'])
            assert row['pid']==holder.pid and row['provider']=='anthropic'
            assert owner['pid']==owner['root_pid']==owner['provider_origin']['pid']==holder.pid
            assert [item['pid'] for item in owner['owners']]==[holder.pid], 'shared task tables became duplicate process owners'
            assert owner['inode'] in expected_inodes
            identities.setdefault(owner['observation_id'],[]).append(row['event'])
        assert len(identities)==2 and all(events==['connect','close'] for events in identities.values())
        with sqlite3.connect(database) as conn:
            stored=conn.execute('SELECT pid,proto,local_ip,local_port,remote_ip,remote_port FROM events WHERE event="connect"').fetchall()
            assert len(stored)==2 and set(stored)==expected
            assert conn.execute('SELECT count(*) FROM events').fetchone()[0]==4
            assert conn.execute('SELECT count(*) FROM events WHERE alert=1 AND event="close"').fetchone()[0]==2
            session=conn.execute('SELECT end_ts,connects,closes,active_at_poll,poll_valid FROM sessions').fetchone()
            assert session[0] and session[1:]==(2,2,0,1)
            assert conn.execute('SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed FROM session_sqlite_outcomes').fetchone()==(4,4,0,0,0,0)
            assert conn.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        result['passed']=True
        (case/'result.json').write_text(json.dumps(result,indent=2))
        proof = ('same two socket identities, process attribution, true-close alerts and durable lifecycle'
            if repaired else 'two false closes and premature duration alerts while the same sockets remain usable')
        print(f'  PASS {label}: {proof}',flush=True)
    except BaseException as error:
        result['failure']=str(error)
        (case/'result.json').write_text(json.dumps(result,indent=2))
        raise
    finally:
        release.write_text('release any stalled fixture traversal')
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGCONT);monitor.send_signal(signal.SIGTERM)
            try:monitor.wait(timeout=5)
            except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
        if holder.poll() is None:
            holder.stdin.write('quit\n');holder.stdin.flush()
            try:holder.wait(timeout=5)
            except subprocess.TimeoutExpired:holder.kill();holder.wait(timeout=5)
        (case/'holder.stderr').write_text(holder.stderr.read())
        holder.stdin.close();holder.stdout.close();holder.stderr.close()

def exercise_explicit_task_selection(executable, label, repaired=True):
    executable = str(Path(executable).resolve(strict=True))
    case = root / label; case.mkdir()
    holder = subprocess.Popen(['python3','-u','-c',holder_code,'claude'],executable=sys.executable,
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
    result = {'binary_sha256':hashlib.sha256(Path(executable).read_bytes()).hexdigest(),
        'repaired':repaired,'cases':[]}
    def receive():
        assert select.select([holder.stdout],[],[],10)[0], f'{label}: fixture did not respond'
        value=json.loads(holder.stdout.readline())
        assert 'error' not in value, value
        return value
    def command(value):
        holder.stdin.write(value+'\n');holder.stdin.flush()
        return receive()
    def socket_inodes(directory):
        links=[os.readlink(path) for path in Path(directory).iterdir()]
        return {link[8:-1] for link in links if link.startswith('socket:[')}
    try:
        ready=receive()
        assert ready['pid']==holder.pid and ready['tid']!=holder.pid, ready
        private=command('private')
        controls=command('leader-open')
        selected=set(private['inodes']);unselected=set(controls['inodes'])
        result.update(private=private,leader_controls=controls)
        assert len(selected)==len(unselected)==2 and selected.isdisjoint(unselected)
        assert socket_inodes(f'/proc/{holder.pid}/fd')==unselected
        assert socket_inodes(f'/proc/{holder.pid}/task/{private["tid"]}/fd')==selected
        # getdents on /proc omits nonleader TIDs even though /proc/TID exists.
        assert str(private['tid']) not in os.listdir('/proc')
        assert Path(f'/proc/{private["tid"]}/stat').exists()
        unrelated=f'rano-unrelated-task-{holder.pid}-{private["tid"]}'
        selections=[
            ('no-descendants',['--no-descendants'],True),
            ('descendants',[],repaired),
            ('no-descendants-with-pattern',['--no-descendants','--pattern',unrelated],repaired),
            ('descendants-with-pattern',['--pattern',unrelated],repaired),
        ]
        for name,selection,expected_visible in selections:
            run=case/name;run.mkdir()
            database=run/'events.sqlite'
            argv=[executable,'--no-config','--pid',str(private['tid']),*selection,
                '--once','--json','--no-dns','--no-banner','--show-ancestry','--stats-interval-ms','0',
                '--sqlite',str(database),'--log-file',str(run/'file.jsonl'),'--log-format','json']
            probe=subprocess.run(argv,capture_output=True,text=True,timeout=10)
            (run/'stdout.jsonl').write_text(probe.stdout)
            (run/'stderr').write_text(probe.stderr)
            observed={'case':name,'command':argv,'exit_code':probe.returncode,
                'expected_visible':expected_visible}
            result['cases'].append(observed)
            records=[json.loads(line) for line in probe.stdout.splitlines()]
            summaries=[row['summary'] for row in records if 'summary' in row]
            assert len(summaries)==1, f'{name}: no final summary'
            summary=summaries[0];observed['summary']=summary
            events=[row for row in records if 'event' in row]
            expected_count=2 if expected_visible else 0
            assert probe.returncode==(0 if expected_visible else 1), f'{name}: unexpected exit {probe.returncode}: {probe.stderr}'
            assert (summary['connects'],summary['closes'],summary['active'])==(expected_count,0,expected_count), f'{name}: {summary}'
            assert bool(summary['observation_errors'])!=expected_visible, f'{name}: {summary}'
            assert not summary['log_failed'] and not summary['stdout_failed'], f'{name}: {summary}'
            assert len(events)==expected_count and all(row['event']=='connect' for row in events), f'{name}: {events}'
            if expected_visible:
                assert {json.loads(row['ownership_json'])['inode'] for row in events}==selected, f'{name}: selected unrelated thread descriptors'
                assert {(row['local'],row['remote']) for row in events}=={
                    (f'{endpoint[0]}:{endpoint[1]}',f'{endpoint[2]}:{endpoint[3]}') for endpoint in private['endpoints']}
                for row in events:
                    owner=json.loads(row['ownership_json'])
                    assert row['pid']==owner['pid']==owner['root_pid']==private['tid'], f'{name}: {owner}'
                    assert [item['pid'] for item in owner['owners']]==[private['tid']], f'{name}: {owner}'
                    assert row['provider']=='anthropic' and owner['provider_origin']['pid']==private['tid']
            else:
                assert f'cannot observe requested PID {private["tid"]}' in probe.stderr, f'{name}: missing baseline failure'
            logged=[json.loads(line) for line in (run/'file.jsonl').read_text().splitlines()]
            assert [row for row in logged if 'event' in row]==events
            with sqlite3.connect(database) as conn:
                stored=conn.execute('SELECT pid,provider,ownership_json FROM events').fetchall()
                assert len(stored)==expected_count, f'{name}: durable event count mismatch'
                if expected_visible:
                    assert {json.loads(row[2])['inode'] for row in stored}==selected
                    assert all(row[:2]==(private['tid'],'anthropic') for row in stored)
                session=conn.execute('SELECT end_ts,connects,closes,active_at_poll,poll_valid FROM sessions').fetchone()
                assert session[0] and session[1:]==(expected_count,0,expected_count,int(expected_visible)), f'{name}: {session}'
                assert conn.execute('SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed FROM session_sqlite_outcomes').fetchone()==(expected_count,expected_count,0,0,0,0)
                assert conn.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
            proof=command('proof')
            assert set(proof['inodes'])==selected and proof['endpoints']==private['endpoints'], 'selection probe changed held sockets'
        result['passed']=True
        (case/'result.json').write_text(json.dumps(result,indent=2))
        detail=('all four selection modes retain only the requested worker sockets'
            if repaired else 'no-descendants succeeds; default and pattern selections lose the live worker')
        print(f'  PASS {label}: {detail}',flush=True)
    except BaseException as error:
        result['failure']=str(error)
        (case/'result.json').write_text(json.dumps(result,indent=2))
        raise
    finally:
        if holder.poll() is None:
            holder.stdin.write('quit\n');holder.stdin.flush()
            try:holder.wait(timeout=5)
            except subprocess.TimeoutExpired:holder.kill();holder.wait(timeout=5)
        (case/'holder.stderr').write_text(holder.stderr.read())
        holder.stdin.close();holder.stdout.close();holder.stderr.close()

baseline=os.environ.get('RANO_THREAD_SOCKET_BASELINE')
if baseline: exercise(baseline,'baseline-private-tables',False)
exercise(sys.argv[1],'candidate-private-tables',True)
exercise(sys.argv[1],'candidate-task-churn',True,True)
tid_baseline=os.environ.get('RANO_EXPLICIT_TID_BASELINE')
if tid_baseline: exercise_explicit_task_selection(tid_baseline,'baseline-explicit-tasks',False)
exercise_explicit_task_selection(sys.argv[1],'candidate-explicit-tasks')
PY
else
    e2e_info "SKIP thread-private socket fixture: requires Linux task descriptors"
fi
# END THREAD_SOCKET_OWNERSHIP_REGRESSION

# BEGIN LEADER_EXIT_REGRESSION
e2e_section "Linux process observation after main-thread exit"
if [[ "$(uname -s)" == "Linux" ]]; then
python3 - "$RANO" "$E2E_OUTPUT_DIR" <<'PY' || e2e_fail "leader exit regression failed; inspect retained evidence"
import hashlib
import json
import os
import select
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

root = Path(tempfile.mkdtemp(prefix='leader-exit-', dir=sys.argv[2]))
print(f'  retained leader exit fixtures={root}', flush=True)
holder_code = r'''
import ctypes,json,os,queue,socket,sys,threading,time
ready=queue.Queue();handoff=threading.Event()
def worker():
    tid=threading.get_native_id();sockets=[]
    def open_pair():
        listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
        client=socket.create_connection(listener.getsockname());accepted,_=listener.accept()
        listener.close();sockets.extend([client,accepted])
    def state():
        fields=open('/proc/%d/stat'%os.getpid()).read().rsplit(')',1)[1].split()
        return {'pid':os.getpid(),'tid':tid,'leader_state':fields[0],'start_time':fields[19],
            'inodes':[os.readlink('/proc/self/task/%d/fd/%d'%(tid,s.fileno()))[8:-1] for s in sockets],
            'endpoints':[[*s.getsockname(),*s.getpeername()] for s in sockets]}
    open_pair();ready.put(state());handoff.wait()
    while state()['leader_state']!='Z':time.sleep(.001)
    print(json.dumps({'kind':'leader_exited',**state()}),flush=True)
    for line in sys.stdin:
        command=line.strip()
        if command=='proof':
            sockets[0].sendall(b'alive');assert sockets[1].recv(5)==b'alive'
        elif command=='close':
            for sock in sockets:sock.close()
            sockets.clear()
        elif command=='open':
            assert not sockets;open_pair()
        elif command=='quit':os._exit(0)
        else:raise AssertionError(command)
        print(json.dumps({'kind':command,**state()}),flush=True)
    os._exit(0)
threading.Thread(target=worker).start()
print(json.dumps({'kind':'ready',**ready.get(timeout=5)}),flush=True)
if sys.stdin.readline().strip()!='leave':os._exit(1)
handoff.set()
libc=ctypes.CDLL(None);libc.pthread_exit.argtypes=[ctypes.c_void_p]
libc.pthread_exit(None)
'''

def records(path):
    if not path.exists():return []
    return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b'\n')]

def exercise(executable, label, selection, repaired):
    executable=str(Path(executable).resolve(strict=True))
    case=root/label;case.mkdir();marker='rano-leader-'+uuid.uuid4().hex+'-claude'
    holder=subprocess.Popen(['python3','-u','-c',holder_code,marker],executable=sys.executable,
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
    monitor=None;database=case/'events.sqlite'
    result={'binary_sha256':hashlib.sha256(Path(executable).read_bytes()).hexdigest(),
        'selection':selection,'repaired':repaired}
    def receive():
        assert select.select([holder.stdout],[],[],10)[0], f'{label}: holder did not respond'
        return json.loads(holder.stdout.readline())
    def command(value):
        holder.stdin.write(value+'\n');holder.stdin.flush();return receive()
    def events(kind):return [row for row in records(case/'stdout.jsonl') if row.get('event')==kind]
    def poll():
        with sqlite3.connect(f'file:{database}?mode=ro',uri=True,timeout=1) as conn:
            return conn.execute('SELECT last_poll_ts,active_at_poll,poll_valid FROM sessions').fetchone()
    def wait_until(predicate, description):
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            assert monitor.poll() is None, f'{label}: observer exited before {description}'
            try:
                if predicate():return
            except sqlite3.OperationalError:pass
            time.sleep(.01)
        raise AssertionError(f'{label}: timed out waiting for {description}; '+(case/'stderr').read_text())
    try:
        ready=receive();result['ready']=ready
        assert ready['kind']=='ready' and ready['pid']==holder.pid and ready['tid']!=holder.pid
        selected=['--pattern',marker] if selection=='pattern' else ['--pid',str(holder.pid)]
        if selection=='pid-only':selected+=['--no-descendants']
        argv=[executable,'--no-config',*selected,'--no-dns','--no-banner','--json',
            '--show-ancestry','--interval-ms','100','--stats-interval-ms','0',
            '--db-flush-ms','10','--db-batch-size','1','--sqlite',str(database),
            '--log-file',str(case/'file.jsonl'),'--log-format','json',
            '--alert-max-connections','3','--alert-max-per-provider','3',
            '--alert-duration-ms','1','--alert-cooldown-ms','0']
        result['command']=argv
        with (case/'stdout.jsonl').open('w') as output,(case/'stderr').open('w') as errors:
            monitor=subprocess.Popen(argv,stdout=output,stderr=errors)
            wait_until(lambda:len(events('connect'))==2 and poll()[1:]==(2,1),'initial two endpoints')
            # Make the stable post-exit state the next sampled input, rather
            # than depending on a poll landing inside the short exit syscall.
            monitor.send_signal(signal.SIGSTOP)
            wait_until(lambda:Path(f'/proc/{monitor.pid}/stat').read_text().rsplit(')',1)[1].split()[0]=='T',
                'observer pause before leader exit')
            old_poll=poll()[0];exited=command('leave');result['leader_exited']=exited
            assert exited['kind']=='leader_exited' and exited['leader_state']=='Z'
            assert exited['start_time']==ready['start_time'] and exited['inodes']==ready['inodes']
            assert Path(f'/proc/{holder.pid}/cmdline').read_bytes()==b'', 'leader still has argv'
            assert marker.encode() in Path(f'/proc/{holder.pid}/task/{ready["tid"]}/cmdline').read_bytes()
            assert command('proof')['endpoints']==ready['endpoints'], 'worker sockets stopped carrying data'
            monitor.send_signal(signal.SIGCONT)
            if repaired:
                wait_until(lambda:poll()[0]!=old_poll and poll()[1:]==(2,1),'healthy worker-only observation')
                assert len(events('connect'))==2 and not events('close'), 'leader exit invented a socket episode'
                assert not [row for row in records(case/'stdout.jsonl') if row.get('type')=='alert']
            elif selection=='pattern':
                wait_until(lambda:len(events('close'))==2 and poll()[1:]==(0,1),'baseline lost argv-pattern selection')
            else:
                wait_until(lambda:poll()[1:]==(2,0),'baseline permanently incomplete leader scan')

            # A fresh observer must discover the same group even though its
            # leader had already exited before the first process snapshot.
            # Explicit namespace selection must reach the workers as well.
            netns=['--pid-netns'] if repaired and selection=='pid-only' else []
            cold=subprocess.run([executable,'--no-config',*selected,*netns,'--once','--no-sqlite',
                '--no-dns','--no-banner','--json','--show-ancestry','--stats-interval-ms','0'],
                capture_output=True,text=True,timeout=10)
            (case/'cold.jsonl').write_text(cold.stdout);(case/'cold.stderr').write_text(cold.stderr)
            cold_rows=[row for row in map(json.loads,cold.stdout.splitlines()) if row.get('event')=='connect']
            result['cold']={'exit_code':cold.returncode,'connects':len(cold_rows)}
            assert len(cold_rows)==(2 if repaired else 0), result['cold']
            assert cold.returncode==(0 if repaired or selection=='pattern' else 1), result['cold']
            for row in cold_rows:
                owner=json.loads(row['ownership_json'])
                assert row['pid']==owner['pid']==owner['root_pid']==holder.pid
                assert owner['start_time']==owner['root_start_time']==ready['start_time']
                assert row['provider']=='anthropic' and owner['provider_origin']['pid']==holder.pid
                assert owner['inode'] in ready['inodes']

            old_poll=poll()[0];command('close')
            if repaired:
                wait_until(lambda:len(events('close'))==2 and poll()[1:]==(0,1),'first genuine close')
            else:
                wait_until(lambda:poll()[0]!=old_poll,'baseline post-close poll')
                assert len(events('close'))==(2 if selection=='pattern' else 0)
            reopened=command('open');result['reopened']=reopened
            assert len(set(reopened['inodes']))==2 and set(reopened['inodes']).isdisjoint(ready['inodes'])
            assert command('proof')['endpoints']==reopened['endpoints']
            old_poll=poll()[0]
            if repaired:
                wait_until(lambda:len(events('connect'))==4 and poll()[1:]==(2,1),'new sockets after leader exit')
            else:
                wait_until(lambda:poll()[0]!=old_poll,'baseline post-reconnect poll')
                assert len(events('connect'))==2, 'baseline unexpectedly discovered the new worker sockets'
            command('close')
            if repaired:
                wait_until(lambda:len(events('close'))==4 and poll()[1:]==(0,1),'second genuine close')
            monitor.send_signal(signal.SIGTERM);monitor.wait(timeout=10)

        live=records(case/'stdout.jsonl');summaries=[row['summary'] for row in live if 'summary' in row]
        assert len(summaries)==1;summaries=summaries[0]
        result.update(summary=summaries,exit_code=monitor.returncode)
        event_rows=[row for row in live if 'event' in row]
        assert [row for row in records(case/'file.jsonl') if 'event' in row]==event_rows
        if repaired:
            assert monitor.returncode==0 and summaries['observation_errors']==0, result
            assert (summaries['connects'],summaries['closes'],summaries['active'],summaries['peak_active'])==(4,4,0,2)
            alerts=[row for row in live if row.get('type')=='alert']
            assert len(alerts)==summaries['alerts']==4 and all(row['kind']=='long_duration' for row in alerts)
            episodes={}
            for row in event_rows:
                owner=json.loads(row['ownership_json'])
                assert row['pid']==owner['pid']==owner['root_pid']==holder.pid
                assert owner['start_time']==owner['root_start_time']==ready['start_time']
                assert owner['provider_origin']['pid']==holder.pid and row['provider']=='anthropic'
                assert [item['pid'] for item in owner['owners']]==[holder.pid]
                episodes.setdefault(owner['observation_id'],[]).append(row['event'])
            assert len(episodes)==4 and all(value==['connect','close'] for value in episodes.values())
            with sqlite3.connect(database) as conn:
                assert conn.execute('SELECT event,count(*) FROM events GROUP BY event ORDER BY event').fetchall()==[('close',4),('connect',4)]
                assert conn.execute('SELECT DISTINCT pid,provider FROM events').fetchall()==[(holder.pid,'anthropic')]
                assert conn.execute('SELECT end_ts,active_at_poll,poll_valid FROM sessions').fetchone()[0]
                assert conn.execute('SELECT active_at_poll,poll_valid FROM sessions').fetchone()==(0,1)
                assert conn.execute('SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed FROM session_sqlite_outcomes').fetchone()==(8,8,0,0,0,0)
                assert conn.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        else:
            assert (summaries['observation_errors']>0)==(selection!='pattern')
            assert monitor.returncode==(0 if selection=='pattern' else 1)
        result['passed']=True;(case/'result.json').write_text(json.dumps(result,indent=2))
        proof=('four real endpoint episodes with group ownership, retained provider and durable true closes'
            if repaired else 'lost cold/continued worker observations after a stable leader exit')
        print(f'  PASS {label}: {proof}',flush=True)
    except BaseException as error:
        result['failure']=str(error);(case/'result.json').write_text(json.dumps(result,indent=2));raise
    finally:
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGCONT);monitor.send_signal(signal.SIGTERM)
            try:monitor.wait(timeout=5)
            except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
        if holder.poll() is None:
            holder.stdin.write('quit\n');holder.stdin.flush()
            try:holder.wait(timeout=5)
            except subprocess.TimeoutExpired:holder.kill();holder.wait(timeout=5)
        (case/'holder.stderr').write_text(holder.stderr.read())
        holder.stdin.close();holder.stdout.close();holder.stderr.close()

baseline=os.environ.get('RANO_LEADER_EXIT_BASELINE')
for selection in ['pid','pid-only','pattern']:
    if baseline:exercise(baseline,'baseline-'+selection,selection,False)
    exercise(sys.argv[1],'candidate-'+selection,selection,True)
PY
else
    e2e_info "SKIP leader exit fixture: requires Linux task descriptors"
fi
# END LEADER_EXIT_REGRESSION

# BEGIN FD_RELOCATION_REGRESSION
e2e_section "Held socket relocation during descriptor enumeration"
if [[ "$(uname -s)" == "Linux" ]]; then
python3 - "$RANO" "$E2E_OUTPUT_DIR" <<'PY' || e2e_fail "descriptor relocation regression failed; inspect retained evidence"
import hashlib,json,os,select,signal,sqlite3,subprocess,sys,tempfile,time
from pathlib import Path

root=Path(tempfile.mkdtemp(prefix='fd-relocation-',dir=sys.argv[2]))
print(f'  retained descriptor relocation fixtures={root}',flush=True)
source=root/'readlink_pause.c'
source.write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
static ssize_t (*next_readlink)(const char *,char *,size_t);
static int paused,retried,recovery_paused;
__attribute__((constructor)) static void initialize(void) {
    next_readlink=dlsym(RTLD_NEXT,"readlink");
}
static void mark(const char *path,char value) {
    if (!path) return;
    int fd=syscall(SYS_openat,AT_FDCWD,path,O_WRONLY|O_CREAT|O_APPEND,0600);
    if (fd>=0) { syscall(SYS_write,fd,&value,1); syscall(SYS_close,fd); }
}
ssize_t readlink(const char *path,char *buffer,size_t size) {
    const char *armed=getenv("RANO_TEST_FD_ARMED");
    const char *low=getenv("RANO_TEST_FD_LOW");
    const char *high=getenv("RANO_TEST_FD_HIGH");
    const char *release=getenv("RANO_TEST_FD_RELEASE");
    const char *fail=getenv("RANO_TEST_FD_FAIL");
    if (fail && low && !strcmp(path,low) && !access(fail,F_OK)) {
        mark(getenv("RANO_TEST_FD_FAIL_PROBE"),'F');
        errno=getenv("RANO_TEST_FD_ENOENT") ? ENOENT : EACCES;
        return -1;
    }
    int selected=armed && !access(armed,F_OK);
    if (selected && low && !strcmp(path,low)) {
        if (!paused) mark(getenv("RANO_TEST_FD_LOW_PROBE"),'L');
        else if (getenv("RANO_TEST_FD_RETRY") && !retried) {
            // Let the candidate finish its immediate ownership recapture.
            retried=1;mark(getenv("RANO_TEST_FD_RETRY_PROBE"),'S');
        } else if (!recovery_paused) {
            recovery_paused=1;
            const char *recover=getenv("RANO_TEST_FD_RECOVERY_RELEASE");
            mark(getenv("RANO_TEST_FD_RECOVERY_PROBE"),'R');
            while(recover && access(recover,F_OK)) usleep(1000);
        }
    }
    int is_high=selected && high && release && !strcmp(path,high) && !paused;
    if (is_high) {
        paused=1;mark(getenv("RANO_TEST_FD_HIGH_PROBE"),'H');
        while(access(release,F_OK)) usleep(1000);
    }
    ssize_t result=next_readlink(path,buffer,size);
    int saved=errno;
    const char *peer=getenv("RANO_TEST_FD_PEER");
    if (selected && !paused && peer && !strcmp(path,peer) && result>0)
        mark(getenv("RANO_TEST_FD_PEER_PROBE"),'P');
    if (is_high) mark(getenv("RANO_TEST_FD_RESULT"),result<0 && saved==ENOENT ? 'N' : 'X');
    errno=saved;
    return result;
}
''')
library=root/'readlink_pause.so'
subprocess.run([os.environ.get('CC','cc'),'-shared','-fPIC','-O2','-Wall','-Wextra',
    str(source),'-ldl','-o',str(library)],check=True)

holder_code=r'''
import json,os,socket,sys
low=os.open('/dev/null',os.O_RDONLY)
server=socket.socket();server.bind(('127.0.0.1',0));server.listen()
original=socket.create_connection(server.getsockname());peer,_=server.accept();server.close()
os.dup2(original.fileno(),100);original.close();client=socket.socket(fileno=100)
progress=0;moved=False;extra=[]
if 'rename-holder' in sys.argv:
    import ctypes
    def set_comm(encoded):
        assert ctypes.CDLL(None).prctl(15,ctypes.c_char_p(bytes.fromhex(encoded)),0,0,0)==0
    # Keep both provider names out of the process's original command line.
    set_comm('636c61756465')
custodian=None
if 'retain-original' in sys.argv:
    # The socket table must still contain the old endpoints after this
    # selected process drops them. Its child is outside --no-descendants.
    receiver,notifier=os.pipe()
    custodian=os.fork()
    if custodian==0:
        os.close(notifier);os.read(receiver,1);os._exit(0)
    os.close(receiver)
def proof():
    global progress
    client.sendall(b'held');assert peer.recv(4)==b'held'
    peer.sendall(b'live');assert client.recv(4)==b'live'
    for other_client,other_peer in extra:
        other_client.sendall(b'held');assert other_peer.recv(4)==b'held'
        other_peer.sendall(b'live');assert other_client.recv(4)==b'live'
    progress+=1
def state(kind):
    stat=open('/proc/self/stat').read();fields=stat.rsplit(')',1)[1].split()
    sockets=([] if client is None else [client,peer])+[sock for pair in extra for sock in pair]
    return {'kind':kind,'pid':os.getpid(),'start_time':fields[19],
        'tasks':sorted(map(int,os.listdir('/proc/self/task'))),'low_fd':low,
        'fd':None if client is None else client.fileno(),
        'peer_fd':None if peer is None else peer.fileno(),'custodian':custodian,
        'inodes':[os.readlink('/proc/self/fd/%d'%sock.fileno())[8:-1] for sock in sockets],
        'endpoints':[[*sock.getsockname(),*sock.getpeername()] for sock in sockets],
        'payload_roundtrips':progress}
proof();print(json.dumps(state('ready')),flush=True)
try:
    for line in sys.stdin:
        command=line.strip()
        if command=='rename':
            set_comm('636f646578');proof()
        elif command=='move':
            assert not moved and client.fileno()==100
            os.dup2(100,low);os.close(client.detach());client=socket.socket(fileno=low);moved=True
            proof()
        elif command in ('extra','replace'):
            listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
            other_client=socket.create_connection(listener.getsockname());other_peer,_=listener.accept()
            listener.close()
            if command=='replace':
                assert custodian is not None
                client.close();peer.close();client=other_client;peer=other_peer
            else:extra.append((other_client,other_peer))
            proof()
        elif command=='proof':proof()
        elif command=='close':
            client.close();peer.close();client=None;peer=None
            for pair in extra:
                for sock in pair:sock.close()
            extra.clear()
        elif command=='quit':break
        else:raise AssertionError(command)
        print(json.dumps(state(command)),flush=True)
finally:
    if client is not None:client.close();peer.close()
    for pair in extra:
        for sock in pair:sock.close()
    if not moved:os.close(low)
    if custodian is not None:os.close(notifier);os.waitpid(custodian,0)
'''

def exercise(executable,label,outcome,replace=False):
    preserves=outcome!='false-close'
    retries=outcome=='recaptured'
    incomplete=outcome=='incomplete'
    executable=str(Path(executable).resolve(strict=True))
    case=root/label;case.mkdir();database=case/'events.sqlite'
    holder=subprocess.Popen(['python3','-u','-c',holder_code,'claude',*(['retain-original'] if replace else [])],executable=sys.executable,
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
    monitor=None;release=case/'release';recovery_release=case/'recovery-release'
    result={'binary_sha256':hashlib.sha256(Path(executable).read_bytes()).hexdigest(),'expected_outcome':outcome}
    def receive():
        assert select.select([holder.stdout],[],[],10)[0], f'{label}: holder did not respond'
        line=holder.stdout.readline();assert line, f'{label}: holder exited unexpectedly'
        return json.loads(line)
    def command(value):
        holder.stdin.write(value+'\n');holder.stdin.flush();return receive()
    def records(path):
        if not path.exists():return []
        return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b'\n')]
    def events(kind):return [row for row in records(case/'stdout.jsonl') if row.get('event')==kind]
    def poll():
        with sqlite3.connect(f'file:{database}?mode=ro',uri=True,timeout=1) as conn:
            return conn.execute('SELECT last_poll_ts,active_at_poll,poll_valid FROM sessions').fetchone()
    def wait_until(predicate,description):
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            assert monitor.poll() is None, f'{label}: observer exited before {description}'
            try:
                if predicate():return
            except sqlite3.OperationalError:pass
            time.sleep(.01)
        raise AssertionError(f'{label}: timed out waiting for {description}; '+(case/'stderr').read_text())
    try:
        ready=receive();result['ready']=ready
        assert ready['pid']==holder.pid and ready['tasks']==[holder.pid]
        assert ready['fd']==100 and ready['low_fd']<100 and len(set(ready['inodes']))==2
        armed=case/'armed';low_probe=case/'low-probe';high_probe=case/'high-probe'
        readlink_result=case/'readlink-result';recovery_probe=case/'recovery-probe'
        environment=dict(os.environ,LD_PRELOAD=str(library),RANO_TEST_FD_ARMED=str(armed),
            RANO_TEST_FD_LOW=f'/proc/{holder.pid}/task/{holder.pid}/fd/{ready["low_fd"]}',
            RANO_TEST_FD_HIGH=f'/proc/{holder.pid}/task/{holder.pid}/fd/100',
            RANO_TEST_FD_LOW_PROBE=str(low_probe),RANO_TEST_FD_HIGH_PROBE=str(high_probe),
            RANO_TEST_FD_RESULT=str(readlink_result),RANO_TEST_FD_RELEASE=str(release),
            RANO_TEST_FD_RECOVERY_PROBE=str(recovery_probe),RANO_TEST_FD_RECOVERY_RELEASE=str(recovery_release))
        if retries:
            environment.update(RANO_TEST_FD_RETRY='1',RANO_TEST_FD_RETRY_PROBE=str(case/'retry-probe'))
        if replace:
            environment.update(RANO_TEST_FD_PEER=f'/proc/{holder.pid}/task/{holder.pid}/fd/{ready["peer_fd"]}',
                RANO_TEST_FD_PEER_PROBE=str(case/'peer-probe'))
        argv=[executable,'--no-config','--pid',str(holder.pid),'--no-descendants','--no-dns',
            '--no-banner','--json','--interval-ms','100','--stats-interval-ms','0',
            '--db-batch-size','1','--db-flush-ms','10','--sqlite',str(database),
            '--log-file',str(case/'file.jsonl'),'--log-format','json',
            '--alert-duration-ms','1','--alert-cooldown-ms','0']
        result['command']=argv
        with (case/'stdout.jsonl').open('w') as output,(case/'stderr').open('w') as errors:
            monitor=subprocess.Popen(argv,stdout=output,stderr=errors,env=environment)
            wait_until(lambda:len(events('connect'))==2 and poll()[1:]==(2,1),'initial endpoints')
            armed.write_text('pause one read of the old socket descriptor')
            wait_until(lambda:high_probe.exists(),'socket readlink barrier')
            assert low_probe.exists() and low_probe.read_text(), 'destination FD was not scanned first'
            moved=command('replace' if replace else 'move');result['moved']=moved
            for key in ['start_time','tasks']:assert moved[key]==ready[key], key
            assert moved['payload_roundtrips']>ready['payload_roundtrips']
            if replace:
                assert (case/'peer-probe').read_text(), 'old peer was not read before the barrier'
                assert set(moved['inodes']).isdisjoint(ready['inodes'])
                for field,inode in zip(('fd','peer_fd'),ready['inodes']):
                    assert os.readlink(f'/proc/{ready["custodian"]}/fd/{ready[field]}')==f'socket:[{inode}]'
            else:
                assert moved['fd']==ready['low_fd'] and moved['inodes']==ready['inodes']
                assert moved['endpoints']==ready['endpoints']
            release.write_text('resume actual kernel readlink')
            wait_until(lambda:readlink_result.exists() and recovery_probe.exists(),'next scan after actual ENOENT')
            assert readlink_result.read_text()=='N', 'original FD did not vanish during inspection'
            # Hold the following scan so the preceding poll's completeness and
            # active count cannot be replaced before their durable inspection.
            expected_poll=(2,int(not incomplete)) if preserves else (1,1)
            wait_until(lambda:poll()[1:]==expected_poll,'the descriptor-race poll receipt')
            if retries:assert (case/'retry-probe').read_text()=='S'
            expected_race_closes=2 if replace else int(not preserves)
            assert len(events('connect'))==(4 if replace else 2) and len(events('close'))==expected_race_closes
            if replace:
                assert {json.loads(row['ownership_json'])['inode'] for row in events('close')}==set(ready['inodes'])
            early_alerts=[row for row in records(case/'stdout.jsonl') if row.get('type')=='alert']
            assert len(early_alerts)==expected_race_closes, 'duration alerts differ from actual episode closes'
            result['race_poll']=poll();result['alerts_before_real_close']=early_alerts
            recovery_release.write_text('permit a stable ownership scan')
            expected_count=4 if replace else (2 if preserves else 3)
            wait_until(lambda:poll()[1:]==(2,1) and len(events('connect'))==expected_count,
                'complete scan after relocation')
            # Pause only the observer while proving continued payload progress
            # and making the true close occur wholly before its next scan.
            monitor.send_signal(signal.SIGSTOP)
            wait_until(lambda:Path(f'/proc/{monitor.pid}/stat').read_text().rsplit(')',1)[1].split()[0]=='T',
                'observer pause before true close')
            proof=command('proof');result['proof_after_recovery']=proof
            for key in ['start_time','tasks','inodes','endpoints']:assert proof[key]==moved[key], key
            assert proof['payload_roundtrips']>moved['payload_roundtrips']
            closed=command('close');result['real_close']=closed
            assert not closed['inodes'] and not closed['endpoints']
            monitor.send_signal(signal.SIGCONT)
            wait_until(lambda:len(events('close'))==expected_count and poll()[1:]==(0,1),'genuine socket closure')
            monitor.send_signal(signal.SIGTERM);monitor.wait(timeout=10)
        live=records(case/'stdout.jsonl');summaries=[row['summary'] for row in live if 'summary' in row]
        assert len(summaries)==1
        summary=summaries[0];result.update(summary=summary,exit_code=monitor.returncode)
        assert (summary['connects'],summary['closes'],summary['active'],summary['peak_active'])==(expected_count,expected_count,0,2), summary
        assert (summary['incomplete_polls'],summary['observation_errors'])==(int(incomplete),int(incomplete)), summary
        assert summary['observation_failed']==incomplete and monitor.returncode==int(incomplete)
        assert not summary['log_failed'] and not summary['stdout_failed']
        durable=summary['sqlite'];row_count=expected_count*2
        assert (durable['observed'],durable['persisted'],durable['queue_lost'],durable['write_lost'],durable['metadata_lost'])==(row_count,row_count,0,0,0) and not durable['failed']
        alerts=[row for row in live if row.get('type')=='alert']
        assert len(alerts)==summary['alerts']==expected_count and all(row['kind']=='long_duration' for row in alerts)
        observed=[row for row in live if 'event' in row]
        assert [row for row in records(case/'file.jsonl') if 'event' in row]==observed
        episodes={}
        for row in observed:
            owner=json.loads(row['ownership_json'])
            assert row['pid']==owner['pid']==owner['root_pid']==holder.pid
            assert owner['inode'] in ready['inodes']+moved['inodes'] and row['provider']=='anthropic'
            episodes.setdefault(owner['observation_id'],[]).append(row['event'])
        assert len(episodes)==expected_count and all(events==['connect','close'] for events in episodes.values())
        with sqlite3.connect(database) as conn:
            stored=conn.execute('SELECT event,pid,ownership_json,alert FROM events ORDER BY id').fetchall()
            assert len(stored)==row_count and [row[0] for row in stored]==[row['event'] for row in observed]
            assert all(row[1]==holder.pid and json.loads(row[2])==json.loads(event['ownership_json']) for row,event in zip(stored,observed))
            assert sum(row[3] for row in stored)==expected_count
            session=conn.execute('SELECT end_ts,connects,closes,active_at_poll,poll_valid FROM sessions').fetchone()
            assert session[0] and session[1:]==(expected_count,expected_count,0,1), session
            health=conn.execute('SELECT polls,incomplete_polls,observation_errors,failed FROM session_observation_outcomes').fetchone()
            assert health==(summary['polls'],summary['incomplete_polls'],summary['observation_errors'],int(incomplete))
            assert conn.execute('SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed FROM session_sqlite_outcomes').fetchone()==(row_count,row_count,0,0,0,0)
            assert conn.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        report=subprocess.run([executable,'report','--sqlite',str(database),'--latest','--json'],capture_output=True,text=True,timeout=10)
        (case/'report.json').write_text(report.stdout);(case/'report.stderr').write_text(report.stderr)
        assert report.returncode==0
        report=json.loads(report.stdout);observation=report['session']['observation']
        assert observation['failed']==incomplete and observation['polls']==summary['polls']
        assert (observation['incomplete_polls'],observation['observation_errors'])==(summary['incomplete_polls'],summary['observation_errors'])
        assert (report['summary']['connects'],report['summary']['closes'],report['summary']['duration_samples'])==(expected_count,expected_count,expected_count)
        result['passed']=True;(case/'result.json').write_text(json.dumps(result,indent=2))
        detail={'recaptured':'fresh complete ownership scan, exact socket episodes and healthy final receipts',
            'incomplete':'held episode preserved but one recoverable FD race made the full session incomplete',
            'false-close':'same usable socket falsely closed/reopened with a duration alert and healthy success'}[outcome]
        print(f'  PASS {label}: {detail}',flush=True)
    except BaseException as error:
        result['failure']=str(error);(case/'result.json').write_text(json.dumps(result,indent=2));raise
    finally:
        release.write_text('release pending readlink');recovery_release.write_text('release pending recovery')
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGCONT);monitor.send_signal(signal.SIGTERM)
            try:monitor.wait(timeout=5)
            except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
        if holder.poll() is None:
            holder.stdin.write('quit\n');holder.stdin.flush()
            try:holder.wait(timeout=5)
            except subprocess.TimeoutExpired:holder.kill();holder.wait(timeout=5)
        (case/'holder.stderr').write_text(holder.stderr.read())
        holder.stdin.close();holder.stdout.close();holder.stderr.close()

def exercise_partial(executable,label,repaired,rename=False):
    executable=str(Path(executable).resolve(strict=True))
    case=root/label;case.mkdir();database=case/'events.sqlite'
    tag='rename-holder' if rename else 'claude'
    holder=subprocess.Popen(['python3','-u','-c',holder_code,tag],executable=sys.executable,
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
    monitor=None;failure=case/'fail-unrelated-fd';probe=case/'failed-reads'
    result={'binary_sha256':hashlib.sha256(Path(executable).read_bytes()).hexdigest(),'repaired':repaired}
    def receive():
        assert select.select([holder.stdout],[],[],10)[0], f'{label}: holder did not respond'
        line=holder.stdout.readline();assert line, f'{label}: holder exited unexpectedly'
        return json.loads(line)
    def command(value):
        holder.stdin.write(value+'\n');holder.stdin.flush();return receive()
    def records(path):
        if not path.exists():return []
        return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b'\n')]
    def events(kind):return [row for row in records(case/'stdout.jsonl') if row.get('event')==kind]
    def alerts():return [row for row in records(case/'stdout.jsonl') if row.get('type')=='alert']
    def failed_reads():return probe.stat().st_size if probe.exists() else 0
    def poll():
        with sqlite3.connect(f'file:{database}?mode=ro',uri=True,timeout=1) as conn:
            return conn.execute('SELECT last_poll_ts,active_at_poll,poll_valid FROM sessions').fetchone()
    def stored_connects():
        with sqlite3.connect(f'file:{database}?mode=ro',uri=True,timeout=1) as conn:
            return conn.execute("SELECT COUNT(*) FROM events WHERE event='connect'").fetchone()[0]
    def wait_until(predicate,description):
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            assert monitor.poll() is None, f'{label}: observer exited before {description}'
            try:
                if predicate():return
            except sqlite3.OperationalError:pass
            time.sleep(.01)
        raise AssertionError(f'{label}: timed out waiting for {description}; '+(case/'stderr').read_text())
    try:
        ready=receive();result['ready']=ready
        assert ready['pid']==holder.pid and ready['tasks']==[holder.pid] and len(ready['inodes'])==2
        fd=ready['fd'] if rename else ready['low_fd']
        denied=f'/proc/{holder.pid}/task/{holder.pid}/fd/{fd}'
        expected_link=f'socket:[{ready["inodes"][0]}]' if rename else '/dev/null'
        assert os.readlink(denied)==expected_link
        environment=dict(os.environ,LD_PRELOAD=str(library),RANO_TEST_FD_LOW=denied,
            RANO_TEST_FD_FAIL=str(failure),RANO_TEST_FD_FAIL_PROBE=str(probe))
        if repaired and not rename:
            # One invocation supplies one poll; count the actual link reads
            # to distinguish a bounded retry from an unbounded rescan or an
            # unnecessary retry on a permission failure.
            for fault,attempts in [('ENOENT',2),('EACCES',1)]:
                single=case/f'once-{fault}';single.mkdir()
                marker=single/'armed';marker.touch()
                reads=single/'reads';db=single/'events.sqlite'
                env=dict(environment,RANO_TEST_FD_FAIL=str(marker),RANO_TEST_FD_FAIL_PROBE=str(reads))
                if fault=='ENOENT':env['RANO_TEST_FD_ENOENT']='1'
                run=subprocess.run([executable,'--no-config','--pid',str(holder.pid),'--no-descendants',
                    '--no-dns','--no-banner','--once','--json','--sqlite',str(db)],
                    env=env,text=True,capture_output=True,timeout=10)
                (single/'stdout.jsonl').write_text(run.stdout);(single/'stderr').write_text(run.stderr)
                assert reads.read_text()=='F'*attempts and run.returncode==1, (fault,run.stderr)
                rows=list(map(json.loads,run.stdout.splitlines()))
                summary=next(row['summary'] for row in rows if 'summary' in row)
                assert summary['observation_failed'] and summary['polls']==summary['incomplete_polls']==1
                assert summary['observation_errors']>=1 and summary['peak_active']==0
                assert (summary['connects'],summary['closes'],summary['sqlite']['persisted'])==(2,0,2)
                with sqlite3.connect(db) as conn:
                    known={json.loads(row[0])['inode'] for row in conn.execute("SELECT ownership_json FROM events WHERE event='connect'")}
                    assert known==set(ready['inodes'])
                    assert conn.execute('SELECT polls,incomplete_polls,failed FROM session_observation_outcomes').fetchone()==(1,1,1)
                    assert conn.execute('SELECT active_at_poll,poll_valid FROM sessions').fetchone()==(2,0)
        argv=[executable,'--no-config','--pid',str(holder.pid),'--no-descendants','--no-dns',
            '--no-banner','--json','--interval-ms','100','--stats-interval-ms','0',
            '--db-batch-size','1','--db-flush-ms','10','--sqlite',str(database),
            '--log-file',str(case/'file.jsonl'),'--log-format','json',
            '--alert-max-connections','3','--alert-max-per-provider','3','--alert-cooldown-ms','60000']
        if rename:argv+=['--retry-threshold','1','--alert-duration-ms','1']
        result['command']=argv
        with (case/'stdout.jsonl').open('w') as output,(case/'stderr').open('w') as errors:
            monitor=subprocess.Popen(argv,stdout=output,stderr=errors,env=environment)
            wait_until(lambda:len(events('connect'))==2 and poll()[1:]==(2,1),'initial held endpoints')
            failure.write_text('keep one unrelated descriptor unreadable')
            wait_until(lambda:failed_reads()>=2 and poll()[1:]==(2,0),'persistent partial descriptor scans')
            initial_failures=failed_reads()
            if rename:
                hidden,visible=ready['inodes']
                def endpoint_rows():
                    with sqlite3.connect(database,timeout=1) as conn:
                        return conn.execute("SELECT event,provider,json_extract(ownership_json,'$.inode'),duration_ms,alert,retry_count FROM events WHERE event IN ('connect','close') ORDER BY id").fetchall()
                assert all(row[1]=='anthropic' for row in endpoint_rows())
                assert Path(f'/proc/{holder.pid}/comm').read_text().strip()=='claude'
                original_argv=Path(f'/proc/{holder.pid}/cmdline').read_bytes()
                assert all(name not in original_argv.lower() for name in (b'claude',b'codex',b'anthropic',b'openai'))
                # Make the metadata transition between polls. The fd fault
                # remains active throughout the old and new attributions.
                monitor.send_signal(signal.SIGSTOP)
                wait_until(lambda:Path(f'/proc/{monitor.pid}/stat').read_text().rsplit(')',1)[1].split()[0]=='T','pause before rename')
                renamed=command('rename');result['renamed']=renamed
                for field in ('pid','start_time','tasks','inodes','endpoints'):assert renamed[field]==ready[field],field
                assert renamed['payload_roundtrips']>ready['payload_roundtrips']
                assert Path(f'/proc/{holder.pid}/cmdline').read_bytes()==original_argv
                assert Path(f'/proc/{holder.pid}/comm').read_text().strip()=='codex'
                monitor.send_signal(signal.SIGCONT)
                if repaired:
                    wait_until(lambda:failed_reads()>=initial_failures+3 and poll()[1:]==(1,0)
                        and len(endpoint_rows())==5,'visible endpoint reattribution while the other fd is unreadable')
                    partial=endpoint_rows();result['partial_rows']=partial
                    old_closes={row[2]:row for row in partial if row[:2]==('close','anthropic')}
                    assert set(old_closes)=={visible,hidden}
                    assert old_closes[hidden][3:]==(None,0,None),'unseen former episode received a duration, alert, or retry'
                    assert old_closes[visible][3] is not None and old_closes[visible][3]>=1
                    assert old_closes[visible][4:]==(1,None),'visible former episode lost its duration alert or received a retry'
                    assert [(row[1],row[2]) for row in partial if row[:2]==('connect','openai')]==[('openai',visible)]
                    assert not any(row.get('type','').startswith('retry') for row in records(case/'stdout.jsonl'))
                    assert not any(row['kind']!='long_duration' for row in alerts()),'partial poll raised a concurrency alert'
                    failure.rename(case/'fault-retired')
                    wait_until(lambda:len(endpoint_rows())==6 and poll()[1:]==(2,1),'recovery of independently held hidden endpoint')
                    assert {row[2] for row in endpoint_rows() if row[:2]==('connect','openai')}=={visible,hidden}
                    assert command('proof')['inodes']==ready['inodes']
                    command('close')
                    wait_until(lambda:len(endpoint_rows())==8 and poll()[1:]==(0,1),'actual socket closures after recovery')
                else:
                    wait_until(lambda:failed_reads()>=initial_failures+3 and poll()[1:]==(2,0),'incumbent polls after provider rename')
                    assert [(row[0],row[1]) for row in endpoint_rows()]==[('connect','anthropic')]*2
                monitor.send_signal(signal.SIGTERM);monitor.wait(timeout=10)
                assert monitor.returncode==1
                live=records(case/'stdout.jsonl');summary=next(row['summary'] for row in live if 'summary' in row)
                stored=endpoint_rows()
                expected_rows=8 if repaired else 2
                assert summary['observation_failed'] and summary['observation_errors']>=2
                assert summary['sqlite']['observed']==summary['sqlite']['persisted']==len(stored)==expected_rows
                assert not summary['sqlite']['failed'] and summary['sqlite_dropped']==0 and summary['peak_active']==2
                live_events=[row for row in live if row.get('event') in ('connect','close')]
                assert [row for row in records(case/'file.jsonl') if row.get('event') in ('connect','close')]==live_events
                assert [(row['event'],row['provider'],json.loads(row['ownership_json'])['inode']) for row in live_events]==[row[:3] for row in stored]
                if repaired:
                    for provider in ('anthropic','openai'):
                        for inode in (hidden,visible):
                            assert [row[0] for row in stored if row[1:3]==(provider,inode)]==['connect','close']
                result.update(passed=True,summary=summary,stored=stored)
                (case/'result.json').write_text(json.dumps(result,indent=2))
                print(f'  PASS {label}: '+('attribution followed the renamed owner during partial visibility' if repaired else 'incumbent retained stale provider on both held sockets'),flush=True)
                return
            expanded=command('extra');result['expanded']=expanded
            assert len(set(expanded['inodes']))==4 and set(ready['inodes'])<set(expanded['inodes'])
            assert expanded['start_time']==ready['start_time'] and expanded['tasks']==ready['tasks']
            expected=4 if repaired else 2
            wait_until(lambda:failed_reads()>=initial_failures+3 and len(events('connect'))==expected
                and poll()[1:]==(expected,0) and stored_connects()==expected,
                'new verified endpoints during repeated incomplete polls')
            assert not events('close'), 'partial ownership invented a close of a held socket'
            assert not alerts(), 'incomplete ownership supplied a concurrency threshold proof'
            live=events('connect')
            assert {json.loads(row['ownership_json'])['inode'] for row in live}==set(
                expanded['inodes'] if repaired else ready['inodes'])
            assert all(row['pid']==holder.pid and row['provider']=='anthropic' for row in live)
            result.update(partial_poll=poll(),partial_connects=len(live),partial_failed_reads=failed_reads())
            assert len([row for row in records(case/'file.jsonl') if row.get('event')=='connect'])==expected

            # Restore only descriptor visibility. The same four live sockets
            # now establish concurrency, without reopening previously observed
            # endpoints or retroactively treating incomplete polls as complete.
            failure.rename(case/'failure-retired')
            wait_until(lambda:poll()[1:]==(4,1) and len(events('connect'))==4
                and stored_connects()==4 and len(alerts())==2,'complete observation recovery')
            proof=command('proof');result['proof_after_recovery']=proof
            assert proof['inodes']==expanded['inodes'] and proof['endpoints']==expanded['endpoints']
            assert proof['payload_roundtrips']>expanded['payload_roundtrips']
            assert not events('close')
            command('close')
            wait_until(lambda:len(events('close'))==4 and poll()[1:]==(0,1),'real endpoint closures')
            monitor.send_signal(signal.SIGTERM);monitor.wait(timeout=10)
        live=records(case/'stdout.jsonl');summaries=[row['summary'] for row in live if 'summary' in row]
        assert len(summaries)==1
        summary=summaries[0];result.update(summary=summary,exit_code=monitor.returncode)
        assert (summary['connects'],summary['closes'],summary['active'],summary['peak_active'])==(4,4,0,4), summary
        assert summary['incomplete_polls']>=5 and summary['observation_errors']>=5
        assert summary['observation_failed'] and monitor.returncode==1
        assert not summary['log_failed'] and not summary['stdout_failed']
        durable=summary['sqlite']
        assert (durable['observed'],durable['persisted'],durable['queue_lost'],durable['write_lost'],durable['metadata_lost'])==(10,10,0,0,0)
        assert not durable['failed'] and summary['alerts']==2
        observed=[row for row in live if row.get('event') in ('connect','close')]
        assert len(observed)==8 and [row for row in records(case/'file.jsonl') if row.get('event') in ('connect','close')]==observed
        episodes={}
        for row in observed:
            owner=json.loads(row['ownership_json'])
            assert owner['pid']==owner['root_pid']==holder.pid and owner['inode'] in expanded['inodes']
            episodes.setdefault(owner['observation_id'],[]).append(row['event'])
        assert len(episodes)==4 and all(events==['connect','close'] for events in episodes.values())
        with sqlite3.connect(database) as conn:
            stored=conn.execute("SELECT event,pid,provider,ownership_json FROM events WHERE event IN ('connect','close') ORDER BY id").fetchall()
            assert len(stored)==8
            for row,event in zip(stored,observed):
                assert row[:3]==(event['event'],holder.pid,'anthropic') and json.loads(row[3])==json.loads(event['ownership_json'])
            assert conn.execute('SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed FROM session_sqlite_outcomes').fetchone()==(10,10,0,0,0,0)
            assert conn.execute('SELECT active_at_poll,poll_valid FROM sessions').fetchone()==(0,1)
            assert conn.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        result['passed']=True;(case/'result.json').write_text(json.dumps(result,indent=2))
        detail=('verified new sockets observed during partial scans; prior episodes and failure health preserved'
            if repaired else 'unrelated unreadable descriptor hides both verified new endpoints until recovery')
        print(f'  PASS {label}: {detail}',flush=True)
    except BaseException as error:
        result['failure']=str(error);(case/'result.json').write_text(json.dumps(result,indent=2));raise
    finally:
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGTERM)
            try:monitor.wait(timeout=5)
            except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
        if holder.poll() is None:
            holder.stdin.write('quit\n');holder.stdin.flush()
            try:holder.wait(timeout=5)
            except subprocess.TimeoutExpired:holder.kill();holder.wait(timeout=5)
        (case/'holder.stderr').write_text(holder.stderr.read())
        holder.stdin.close();holder.stdout.close();holder.stderr.close()

baseline=os.environ.get('RANO_FD_RELOCATION_BASELINE')
if baseline:exercise(baseline,'baseline-fd-relocation','false-close')
incumbent=os.environ.get('RANO_FD_RECAPTURE_BASELINE')
if incumbent:exercise(incumbent,'incumbent-fd-relocation','incomplete')
exercise(sys.argv[1],'candidate-fd-relocation','recaptured')
exercise(sys.argv[1],'candidate-replaced-sockets','recaptured',replace=True)
partial_baseline=os.environ.get('RANO_PARTIAL_FD_BASELINE')
if partial_baseline:exercise_partial(partial_baseline,'baseline-partial-fds',False)
exercise_partial(sys.argv[1],'candidate-partial-fds',True)
reattribution_baseline=os.environ.get('RANO_PARTIAL_ATTRIBUTION_BASELINE')
if reattribution_baseline:exercise_partial(reattribution_baseline,'incumbent-partial-reattribution',False,rename=True)
exercise_partial(sys.argv[1],'candidate-partial-reattribution',True,rename=True)
PY
else
    e2e_info "SKIP descriptor relocation fixture: requires Linux procfs descriptors"
fi
# END FD_RELOCATION_REGRESSION

# BEGIN PARTIAL_FD_SCAN_REGRESSION
e2e_section "Positive socket observations during incomplete descriptor scans"
if [[ "$(uname -s)" == "Linux" ]]; then
python3 - "$RANO" "$E2E_OUTPUT_DIR" <<'PY' || e2e_fail "partial descriptor scan regression failed; inspect retained evidence"
import hashlib,json,os,select,signal,sqlite3,subprocess,sys,tempfile,time
from pathlib import Path

root=Path(tempfile.mkdtemp(prefix='partial-fd-scan-',dir=sys.argv[2]))
print(f'  retained partial descriptor scan fixtures={root}',flush=True)
source=root/'readlink_denied.c'
source.write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
static ssize_t (*next_readlink)(const char *,char *,size_t);
__attribute__((constructor)) static void initialize(void) {
    next_readlink=dlsym(RTLD_NEXT,"readlink");
}
ssize_t readlink(const char *path,char *buffer,size_t size) {
    const char *target=getenv("RANO_TEST_PARTIAL_FD_PATH");
    const char *active=getenv("RANO_TEST_PARTIAL_FD_ACTIVE");
    if (target && active && !strcmp(path,target) && !access(active,F_OK)) {
        const char *probe=getenv("RANO_TEST_PARTIAL_FD_PROBE");
        if (probe) {
            int fd=syscall(SYS_openat,AT_FDCWD,probe,O_WRONLY|O_CREAT|O_APPEND,0600);
            if (fd>=0) { syscall(SYS_write,fd,"x",1); syscall(SYS_close,fd); }
        }
        errno=EACCES;
        return -1;
    }
    return next_readlink(path,buffer,size);
}
''')
library=root/'readlink_denied.so'
subprocess.run([os.environ.get('CC','cc'),'-shared','-fPIC','-O2','-Wall','-Wextra',
    str(source),'-ldl','-o',str(library)],check=True,env=dict(os.environ,TMPDIR=str(root)))

# Only one unrelated /dev/null descriptor becomes unreadable to the observer.
# The independently held socket pairs keep exchanging bytes throughout the
# fault, and a complete pair opens and closes before recovery.
holder_code=r'''
import json,os,socket,sys
unrelated=os.open('/dev/null',os.O_RDONLY)
pairs=[]
def open_pair():
    listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
    client=socket.create_connection(listener.getsockname());peer,_=listener.accept()
    listener.close();pairs.append((client,peer))
def state(kind):
    for client,peer in pairs:
        client.sendall(b'live');assert peer.recv(4)==b'live'
        peer.sendall(b'held');assert client.recv(4)==b'held'
    sockets=[sock for pair in pairs for sock in pair]
    fields=open('/proc/self/stat').read().rsplit(')',1)[1].split()
    return {'kind':kind,'pid':os.getpid(),'start_time':fields[19],'unrelated_fd':unrelated,
        'inodes':[os.readlink('/proc/self/fd/%d'%sock.fileno())[8:-1] for sock in sockets],
        'endpoints':[[*sock.getsockname(),*sock.getpeername()] for sock in sockets]}
open_pair();print(json.dumps(state('ready')),flush=True)
try:
    for line in sys.stdin:
        command=line.strip()
        if command=='open':open_pair()
        elif command=='close-new':
            assert len(pairs)==2
            for sock in pairs.pop():sock.close()
        elif command=='close-all':
            while pairs:
                for sock in pairs.pop():sock.close()
        elif command=='proof':pass
        elif command=='quit':break
        else:raise AssertionError(command)
        print(json.dumps(state(command)),flush=True)
finally:
    for pair in pairs:
        for sock in pair:sock.close()
    os.close(unrelated)
'''

def exercise(executable,label,repaired):
    executable=str(Path(executable).resolve(strict=True))
    case=root/label;case.mkdir();database=case/'events.sqlite'
    holder=subprocess.Popen(['python3','-u','-c',holder_code,'claude'],executable=sys.executable,
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
    monitor=None
    result={'binary_sha256':hashlib.sha256(Path(executable).read_bytes()).hexdigest(),'repaired':repaired}
    def receive():
        assert select.select([holder.stdout],[],[],10)[0], f'{label}: socket holder did not respond'
        line=holder.stdout.readline();assert line, f'{label}: socket holder exited unexpectedly'
        return json.loads(line)
    def command(value):
        holder.stdin.write(value+'\n');holder.stdin.flush();return receive()
    def records(path):
        if not path.exists():return []
        return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b'\n')]
    def events(kind):return [row for row in records(case/'stdout.jsonl') if row.get('event')==kind]
    def poll():
        with sqlite3.connect(database,timeout=1) as connection:
            return connection.execute('SELECT last_poll_ts,active_at_poll,poll_valid FROM sessions').fetchone()
    def wait_until(predicate,description):
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            assert monitor.poll() is None, f'{label}: observer exited before {description}'
            try:
                if predicate():return
            except (sqlite3.OperationalError,TypeError):pass
            time.sleep(.01)
        raise AssertionError(f'{label}: timed out waiting for {description}; '+(case/'stderr').read_text())
    try:
        ready=receive();result['ready']=ready
        assert ready['pid']==holder.pid and len(set(ready['inodes']))==2
        denied=f'/proc/{holder.pid}/task/{holder.pid}/fd/{ready["unrelated_fd"]}'
        assert os.readlink(denied)=='/dev/null', 'fault must affect only an unrelated real descriptor'
        active=case/'fault-active';probe=case/'fault-probe';active.write_text('deny unrelated fd')
        environment=dict(os.environ,LD_PRELOAD=str(library),RANO_TEST_PARTIAL_FD_PATH=denied,
            RANO_TEST_PARTIAL_FD_ACTIVE=str(active),RANO_TEST_PARTIAL_FD_PROBE=str(probe))
        argv=[executable,'--no-config','--pid',str(holder.pid),'--no-descendants','--no-dns',
            '--no-udp','--no-banner','--json','--interval-ms','25','--stats-interval-ms','0',
            '--db-batch-size','1','--db-flush-ms','10','--sqlite',str(database),
            '--log-file',str(case/'file.jsonl'),'--log-format','json',
            '--alert-max-connections','3','--alert-max-per-provider','3']
        with open(case/'stdout.jsonl','w') as output,open(case/'stderr','w') as errors:
            monitor=subprocess.Popen(argv,env=environment,stdout=output,stderr=errors)
        first_count=2 if repaired else 0
        wait_until(lambda: probe.exists() and probe.stat().st_size>=3
            and poll()[1:]==(first_count,0) and len(events('connect'))==first_count,
            'initial positive evidence with an incomplete scan')
        assert not events('close')
        opened=command('open');result['opened']=opened
        assert opened['start_time']==ready['start_time'] and len(set(opened['inodes']))==4
        count=4 if repaired else 0
        wait_until(lambda: len(events('connect'))==count and poll()[1:]==(count,0),
            'new independently verified sockets during the same descriptor failure')
        # Require more completed faulted polls even for the baseline's zero rows.
        previous_poll=poll()[0];previous_probes=probe.stat().st_size
        wait_until(lambda: probe.stat().st_size>=previous_probes+3 and poll()[0]!=previous_poll,
            'continued positive scanning while the descriptor remains unreadable')
        proof=command('proof');assert proof['inodes']==opened['inodes']
        assert not events('close') and not [row for row in records(case/'stdout.jsonl') if row.get('type')=='alert']
        closed_new=command('close-new');assert closed_new['inodes']==ready['inodes']
        previous_poll=poll()[0];previous_probes=probe.stat().st_size
        wait_until(lambda: probe.stat().st_size>=previous_probes+3 and poll()[0]!=previous_poll,
            'incomplete scans after a genuine socket disappearance')
        assert poll()[1:]==(count,0) and not events('close'), 'incomplete scan invented absence evidence'
        active.rename(case/'fault-disabled')
        final_count=4 if repaired else 2
        wait_until(lambda: poll()[1:]==(2,1) and len(events('connect'))==final_count
            and len(events('close'))==(2 if repaired else 0), 'complete scan recovery without duplicate opens')
        assert not [row for row in records(case/'stdout.jsonl') if row.get('type')=='alert'], 'incomplete observations invented a concurrent threshold breach'
        assert command('close-all')['inodes']==[]
        wait_until(lambda: poll()[1:]==(0,1) and len(events('close'))==final_count,'genuine final closes')
        monitor.send_signal(signal.SIGTERM);monitor.wait(timeout=10)
        live=records(case/'stdout.jsonl');summary=next(row['summary'] for row in live if 'summary' in row)
        result.update(summary=summary,exit_code=monitor.returncode)
        assert monitor.returncode==1 and summary['observation_failed']
        assert summary['incomplete_polls']>=6 and summary['observation_errors']>=summary['incomplete_polls']
        assert (summary['connects'],summary['closes'],summary['active'],summary['peak_active'])==(final_count,final_count,0,2),summary
        assert summary['alerts']==0 and not summary['log_failed'] and not summary['stdout_failed']
        observed=[row for row in live if 'event' in row]
        assert [row for row in records(case/'file.jsonl') if 'event' in row]==observed
        expected_inodes=set(opened['inodes'] if repaired else ready['inodes']);episodes={}
        for row in observed:
            owner=json.loads(row['ownership_json'])
            assert row['pid']==owner['pid']==owner['root_pid']==holder.pid and row['provider']=='anthropic'
            assert owner['start_time']==ready['start_time'] and owner['inode'] in expected_inodes
            episodes.setdefault((owner['inode'],owner['observation_id']),[]).append(row['event'])
        assert len(episodes)==final_count and {key[0] for key in episodes}==expected_inodes
        assert all(kinds==['connect','close'] for kinds in episodes.values())
        with sqlite3.connect(database) as connection:
            stored=connection.execute('SELECT event,pid,ownership_json FROM events ORDER BY id').fetchall()
            assert len(stored)==final_count*2 and [row[0] for row in stored]==[row['event'] for row in observed]
            assert all(row[1]==holder.pid and json.loads(row[2])==json.loads(event['ownership_json']) for row,event in zip(stored,observed))
            assert connection.execute('SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed FROM session_sqlite_outcomes').fetchone()==(final_count*2,final_count*2,0,0,0,0)
            assert connection.execute('SELECT incomplete_polls,observation_errors,failed FROM session_observation_outcomes').fetchone()==(summary['incomplete_polls'],summary['observation_errors'],1)
            assert connection.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        assert denied in (case/'stderr').read_text() and 'Permission denied' in (case/'stderr').read_text()
        result['passed']=True;(case/'result.json').write_text(json.dumps(result,indent=2))
        detail=('verified four real socket episodes despite an unrelated unreadable fd; conservative closes and thresholds survived'
            if repaired else 'lost both socket episodes that opened and closed during unrelated fd failures')
        print(f'  PASS {label}: {detail}',flush=True)
    except BaseException as error:
        result['failure']=str(error);(case/'result.json').write_text(json.dumps(result,indent=2));raise
    finally:
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGTERM)
            try:monitor.wait(timeout=5)
            except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
        if holder.poll() is None:
            holder.stdin.write('quit\n');holder.stdin.flush()
            try:holder.wait(timeout=5)
            except subprocess.TimeoutExpired:holder.kill();holder.wait(timeout=5)
        (case/'holder.stderr').write_text(holder.stderr.read())
        holder.stdin.close();holder.stdout.close();holder.stderr.close()

baseline=os.environ.get('RANO_PARTIAL_FD_BASELINE')
if baseline:exercise(baseline,'baseline-partial-fd-scan',False)
exercise(sys.argv[1],'candidate-partial-fd-scan',True)
PY
else
    e2e_info "SKIP partial descriptor scan fixture: requires Linux procfs descriptors"
fi
# END PARTIAL_FD_SCAN_REGRESSION

# BEGIN SAME_COMM_EXEC_REGRESSION
e2e_section "Socket attribution across same-name exec and ancestor argument changes"
if [ "$(uname -s)" = "Linux" ]; then
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "same-name exec attribution regression failed; inspect retained evidence"
import hashlib,json,os,pathlib,signal,sqlite3,subprocess,sys,tempfile,time,uuid

root=pathlib.Path(tempfile.mkdtemp(prefix='same-comm-exec-',dir=sys.argv[2])).resolve()
print('  retained fixtures='+str(root),flush=True)
source=root/'exec_gate.c'
source.write_text(r'''
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static int (*next_open)(const char *,int,...);
static int (*next_open64)(const char *,int,...);
static int (*next_close)(int);
static ssize_t (*next_read)(int,void *,size_t);
static DIR *(*next_opendir)(const char *);
static _Atomic int watched_fd=-1;
static _Atomic int fired=0;
__attribute__((constructor)) static void initialize(void) {
    next_open=dlsym(RTLD_NEXT,"open");next_open64=dlsym(RTLD_NEXT,"open64");
    next_close=dlsym(RTLD_NEXT,"close");next_read=dlsym(RTLD_NEXT,"read");
    next_opendir=dlsym(RTLD_NEXT,"opendir");
}
static void record(const char *path,const void *bytes,size_t size) {
    if (!path || !*path) return;
    int fd=syscall(SYS_openat,AT_FDCWD,path,O_WRONLY|O_CREAT|O_APPEND,0600);
    if (fd>=0) { syscall(SYS_write,fd,bytes,size);syscall(SYS_close,fd); }
}
static int matches(const char *path,const char *variable) {
    const char *target=getenv(variable);
    return target && *target && !strcmp(path,target);
}
static int pause_once(void) {
    int expected=0;
    if (!atomic_compare_exchange_strong(&fired,&expected,1)) return 1;
    const char *release=getenv("RANO_TEST_EXEC_RELEASE");
    struct timespec started,current;
    clock_gettime(CLOCK_MONOTONIC,&started);
    record(getenv("RANO_TEST_EXEC_READY"),"entered\n",8);
    while (!release || access(release,F_OK)) {
        clock_gettime(CLOCK_MONOTONIC,&current);
        if (current.tv_sec-started.tv_sec>=15) {
            record(getenv("RANO_TEST_EXEC_READY"),"timeout\n",8);
            errno=ETIMEDOUT;return 0;
        }
        usleep(1000);
    }
    return 1;
}
int open(const char *path,int flags,...) {
    va_list args;va_start(args,flags);mode_t mode=0;
    if ((flags&O_CREAT) || (flags&O_TMPFILE)==O_TMPFILE) mode=va_arg(args,mode_t);
    va_end(args);
    int result=next_open(path,flags,mode);
    if (result>=0 && matches(path,"RANO_TEST_EXEC_READ_PATH")) atomic_store(&watched_fd,result);
    return result;
}
int open64(const char *path,int flags,...) {
    va_list args;va_start(args,flags);mode_t mode=0;
    if ((flags&O_CREAT) || (flags&O_TMPFILE)==O_TMPFILE) mode=va_arg(args,mode_t);
    va_end(args);
    int result=next_open64(path,flags,mode);
    if (result>=0 && matches(path,"RANO_TEST_EXEC_READ_PATH")) atomic_store(&watched_fd,result);
    return result;
}
ssize_t read(int fd,void *bytes,size_t size) {
    ssize_t result=next_read(fd,bytes,size);
    if (fd==atomic_load(&watched_fd) && !atomic_load(&fired)) {
        if (result>0) record(getenv("RANO_TEST_EXEC_BYTES"),bytes,(size_t)result);
        // Pause after EOF: all captured argv bytes must predate the exec. A
        // first-read pause could splice the old prefix onto the new arguments.
        else if (result==0 && size && !pause_once()) return -1;
    }
    return result;
}
int close(int fd) {
    int expected=fd;atomic_compare_exchange_strong(&watched_fd,&expected,-1);
    return next_close(fd);
}
DIR *opendir(const char *path) {
    if (matches(path,"RANO_TEST_EXEC_FD_PATH") && !pause_once()) return NULL;
    return next_opendir(path);
}
''')
library=root/'exec_gate.so'
subprocess.run([os.environ.get('CC','cc'),'-shared','-fPIC','-O2','-Wall','-Wextra',
    str(source),'-ldl','-o',str(library)],check=True,timeout=60)
holder_source=root/'holder.py'
holder_source.write_text(r'''
import ctypes,json,os,pathlib,socket,subprocess,sys,time
marker,mode,directory,stage=sys.argv[1:]
case=pathlib.Path(directory)
assert ctypes.CDLL(None).prctl(15,b'rano-exec-held',0,0,0)==0
def endpoints():
    listener=socket.socket();listener.settimeout(5);listener.bind(('127.0.0.1',0));listener.listen()
    client=socket.create_connection(listener.getsockname(),timeout=5);peer,_=listener.accept();listener.close()
    return [client,peer]
def receipt(sockets):
    return {'pid':os.getpid(),'ppid':os.getppid(),'inodes':[
        os.readlink('/proc/self/fd/'+str(sock.fileno()))[8:-1] for sock in sockets]}
def ready_leaf():
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        try:return json.loads((case/'leaf.json').read_text())
        except (FileNotFoundError,json.JSONDecodeError):time.sleep(.005)
    raise AssertionError('leaf never opened its endpoints')
if stage=='leaf':
    sockets=endpoints();(case/'leaf.json').write_text(json.dumps(receipt(sockets)))
    while not (case/'stop').exists():time.sleep(.005)
    sys.exit(0)
sockets=endpoints() if mode=='direct' else []
child_pid=None
if mode!='direct':
    if stage=='0':
        child=subprocess.Popen(['python3','-u',sys.argv[0],'plain_',mode,directory,'leaf'],
            executable=sys.executable)
        child_pid=child.pid
    else:child_pid=json.loads((case/'before.json').read_text())['leaf']['pid']
    leaf=ready_leaf()
else:leaf=receipt(sockets)
(case/('before.json' if stage=='0' else 'after.json')).write_text(json.dumps(
    {'actor':os.getpid(),'leaf':leaf}))
while not (case/'stop').exists():
    if stage=='0' and (case/'switch').exists():
        try:replacement=json.loads((case/'switch').read_text())['marker']
        except json.JSONDecodeError:
            time.sleep(.005);continue
        os.execv(sys.executable,['python3','-u',sys.argv[0],replacement,mode,directory,'1'])
    time.sleep(.005)
if child_pid is not None:os.waitpid(child_pid,0)
''')

def metadata(pid):
    raw=pathlib.Path(f'/proc/{pid}/stat').read_text();fields=raw.rsplit(') ',1)[1].split()
    return {'pid':pid,'comm':raw[raw.index('(')+1:raw.rindex(')')],
        'ppid':int(fields[1]),'start_time':fields[19]}

def binary_digest(executable):
    digest=hashlib.sha256()
    with open(executable,'rb') as binary:
        for chunk in iter(lambda:binary.read(1024*1024),b''):digest.update(chunk)
    return digest.hexdigest()

def wait_until(predicate,description,processes=(),seconds=10):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        try:
            value=predicate()
            if value:return value
        except (FileNotFoundError,json.JSONDecodeError):pass
        assert all(process.poll() is None for process in processes),description+'; fixture process exited'
        time.sleep(.005)
    raise AssertionError(description+'; bounded deadline elapsed')

def exercise(executable,kind,baseline=False,change=True):
    executable=str(pathlib.Path(executable).resolve(strict=True))
    label=('baseline-' if baseline else 'candidate-')+kind+('' if change else '-stable')
    case=root/label;case.mkdir()
    result={'case':label,'binary_sha256':binary_digest(executable)}
    exclusion='skip-'+uuid.uuid4().hex
    old_marker='claude-'+exclusion.replace('skip-','keep-') if kind=='exclusion' else 'claude'
    new_marker='codex_-'+exclusion if kind=='exclusion' else 'codex_'
    mode='direct' if kind in ('snapshot','descriptor') else 'parent'
    monitor=None
    holder_errors=(case/'holder.stderr').open('w')
    # A managed interpreter or checkout path can itself contain a provider name
    # (for example /opt/codex). Keep those paths out of the observed argv while
    # executing the actual interpreter and retaining the real same-name exec.
    holder=subprocess.Popen(['python3','-u',os.path.relpath(holder_source,case),old_marker,mode,'.','0'],
        executable=sys.executable,cwd=case,stderr=holder_errors,start_new_session=True)
    release=case/'gate-release';gate=case/'gate-entered';captured=case/'captured-argv.bin'
    try:
        before=wait_until(lambda:json.loads((case/'before.json').read_text()),'initial fixture missing',(holder,))
        leaf_pid=before['leaf']['pid']
        before_stat=metadata(holder.pid);before_argv=pathlib.Path(f'/proc/{holder.pid}/cmdline').read_bytes()
        assert len(set(before['leaf']['inodes']))==2,'fixture needs two distinct held TCP endpoints'
        if mode=='parent':assert before['leaf']['ppid']==holder.pid,'fixture parent identity differs'
        monitored_pid=leaf_pid if kind=='exclusion' else holder.pid
        # Explicit PIDs suppress default patterns. Keep the normal scoped path
        # rather than forcing every case to scan unrelated process arguments.
        flags=['--no-config','--pid',str(monitored_pid),
            '--once','--no-dns','--no-udp','--no-alerts','--no-banner','--json',
            '--redact-cmdline','off','--stats-interval-ms','0']
        if mode=='direct' or kind=='exclusion':flags+=['--no-descendants']
        if kind=='exclusion':flags+=['--exclude-pattern',exclusion]
        environment=dict(os.environ,LD_PRELOAD=str(library),RANO_TEST_EXEC_READY=str(gate),
            RANO_TEST_EXEC_RELEASE=str(release),RANO_TEST_EXEC_BYTES=str(captured),
            RANO_TEST_EXEC_READ_PATH=f'/proc/{holder.pid}/cmdline' if kind=='snapshot' else '',
            RANO_TEST_EXEC_FD_PATH=f'/proc/{leaf_pid}/task/{leaf_pid}/fd' if kind!='snapshot' else '')
        def command(prefix):
            return [executable,*flags,'--sqlite',str(case/(prefix+'.sqlite')),
                '--log-file',str(case/(prefix+'.jsonl')),'--log-format','json']
        result['command']=command('race')
        with (case/'race.stdout').open('w') as output,(case/'race.stderr').open('w') as errors:
            monitor=subprocess.Popen(command('race'),env=environment,stdout=output,stderr=errors)
        wait_until(lambda:gate.read_text()=='entered\n',
            'observer never reached the independently gated proc access',(holder,monitor))
        if kind=='snapshot':assert captured.read_bytes()==before_argv,'gate did not capture the complete old argv'
        if change:
            (case/'switch').write_text(json.dumps({'marker':new_marker}))
            after=wait_until(lambda:json.loads((case/'after.json').read_text()),
                'same-name exec never completed',(holder,monitor))
        else:after=before
        after_stat=metadata(holder.pid);after_argv=pathlib.Path(f'/proc/{holder.pid}/cmdline').read_bytes()
        assert after_stat==before_stat,'fixture changed PID/start time/parent/comm instead of isolating exec'
        assert (after_argv!=before_argv)==change,'fixture did not change exactly the requested argv generation'
        inodes=set(after['leaf']['inodes'])
        kernel={os.readlink(path)[8:-1] for path in pathlib.Path(f'/proc/{leaf_pid}/fd').iterdir()
            if os.readlink(path).startswith('socket:[')}
        assert kernel==inodes,'new held sockets disagree with independent kernel inventory'
        if change and mode=='direct':
            assert inodes.isdisjoint(before['leaf']['inodes']),'exec fixture reused the old endpoint inventory'
        result.update(before_stat=before_stat,after_stat=after_stat,
            before_argv=before_argv.decode(),after_argv=after_argv.decode(),inodes=sorted(inodes))
        release.write_text('resume the real proc access after fixture readiness')
        monitor.wait(timeout=15)
        assert gate.read_text()=='entered\n','injected gate timed out or fired more than once'

        def validate(prefix,status,expected,provider,uncertain):
            records=[json.loads(line) for line in (case/(prefix+'.stdout')).read_text().splitlines()]
            events=[row for row in records if 'event' in row]
            summaries=[row['summary'] for row in records if 'summary' in row]
            assert len(summaries)==1,f'{label}/{prefix}: missing terminal summary'
            summary=summaries[0]
            assert len(events)==expected,f'{label}/{prefix}: expected {expected} endpoint events, got {len(events)}'
            assert summary['connects']==summary['active']==expected and summary['closes']==0,f'{label}/{prefix}: invented/lost connection counters'
            assert (summary['observation_errors']>0)==uncertain and (status!=0)==uncertain,f'{label}/{prefix}: observation quality/exit mismatch'
            assert summary['sqlite']['observed']==summary['sqlite']['persisted']==expected and not summary['sqlite']['failed'],f'{label}/{prefix}: persistence failure'
            with sqlite3.connect(case/(prefix+'.sqlite')) as connection:
                durable=list(connection.execute('SELECT event,pid,provider,ownership_json FROM events ORDER BY id'))
                poll=connection.execute('SELECT active_at_poll,poll_valid FROM sessions').fetchone()
            assert len(durable)==expected and poll==(expected,int(not uncertain)),f'{label}/{prefix}: SQLite records/quality differ'
            logged=[row for row in map(json.loads,(case/(prefix+'.jsonl')).read_text().splitlines()) if 'event' in row]
            assert logged==events,f'{label}/{prefix}: file sink differs'
            exported=subprocess.run([executable,'export','--sqlite',str(case/(prefix+'.sqlite')),'--format','jsonl'],
                capture_output=True,text=True,timeout=15)
            (case/(prefix+'.export.jsonl')).write_text(exported.stdout)
            (case/(prefix+'.export.stderr')).write_text(exported.stderr)
            rows=[json.loads(line) for line in exported.stdout.splitlines()]
            assert exported.returncode==0 and len(rows)==expected,f'{label}/{prefix}: export differs'
            if expected:
                assert {json.loads(row['ownership_json'])['inode'] for row in events}==inodes,f'{label}/{prefix}: wrong real endpoints'
                assert all(row['pid']==leaf_pid and row['provider']==provider and row['event']=='connect' for row in events),f'{label}/{prefix}: stale provider/owner'
                assert all(event=='connect' and pid==leaf_pid and name==provider for event,pid,name,_ in durable),f'{label}/{prefix}: durable attribution differs'
                assert all(row['pid']==leaf_pid and row['provider']==provider for row in rows),f'{label}/{prefix}: export attribution differs'
                origins=[json.loads(row['ownership_json'])['provider_origin'] for row in events]
                if provider=='unknown':assert all(origin is None for origin in origins),f'{label}/{prefix}: invented provider origin'
                else:assert all(origin['pid']==holder.pid for origin in origins),f'{label}/{prefix}: wrong provider origin'
            if uncertain:
                diagnostics=[json.loads(line) for line in (case/(prefix+'.stderr')).read_text().splitlines() if line.startswith('{')]
                assert any(row.get('type')=='observation_error' and str(holder.pid) in row.get('message','') for row in diagnostics),f'{label}/{prefix}: missing changed-process diagnostic'
            return summary

        uncertain=change and not baseline
        original_provider='unknown' if kind=='exclusion' else 'anthropic'
        result['race_summary']=validate('race',monitor.returncode,0 if uncertain else 2,original_provider,uncertain)
        # A fresh stable observation must recover the new provider, or honor the
        # newly active ancestor exclusion. Rejecting every observation is not a fix.
        recovered=subprocess.run(command('stable'),capture_output=True,text=True,timeout=20)
        (case/'stable.stdout').write_text(recovered.stdout);(case/'stable.stderr').write_text(recovered.stderr)
        result['stable_summary']=validate('stable',recovered.returncode,
            0 if change and kind=='exclusion' else 2,'openai' if change else original_provider,False)
        result['passed']=True
        detail=('reproduced stale attribution with a healthy baseline session' if baseline else
            'rejected changed metadata across all sinks and recovered stable scope' if change else
            'observed the exact stable endpoints through the same injected gate')
        print(f'  PASS {label}: {detail}',flush=True)
    except BaseException as error:
        result['failure']=str(error);raise
    finally:
        (case/'result.json').write_text(json.dumps(result,indent=2))
        if not release.exists():release.write_text('release bounded fixture during cleanup')
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGTERM)
            try:monitor.wait(timeout=5)
            except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
        (case/'stop').write_text('stop held sockets and reap the child')
        try:holder.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(holder.pid,signal.SIGTERM);holder.wait(timeout=5)
        holder_errors.close()

baseline=os.environ.get('RANO_EXEC_BASELINE')
if baseline:
    for kind in ('snapshot','descriptor','provider','exclusion'):exercise(baseline,kind,baseline=True)
for kind in ('snapshot','descriptor','provider','exclusion'):exercise(sys.argv[1],kind,change=False)
for kind in ('snapshot','descriptor','provider','exclusion'):exercise(sys.argv[1],kind)
PY
else
    e2e_info "SKIP same-name exec fixture: requires Linux procfs and dynamic libc access"
fi
# END SAME_COMM_EXEC_REGRESSION

# Summary
e2e_section "Summary"
e2e_info "All E2E process ancestry tests passed"
e2e_info "Tests verified:"
e2e_info "  - SQLite schema includes ancestry_path column"
e2e_info "  - ancestry_path index exists for query performance"
e2e_info "  - Ancestry path appears in CSV export"
e2e_info "  - Ancestry path appears in JSONL export"
e2e_info "  - Short ancestry paths work (direct from init)"
e2e_info "  - Deep ancestry paths work (many levels)"
e2e_info "  - Null ancestry path handled gracefully"
e2e_info "  - Special characters in process names handled"
