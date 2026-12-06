#!/usr/bin/env bash
# Run with: bash scripts/e2e/run.sh pid-netns scripts/e2e/pid-netns.sh
# Requires Linux with unprivileged user namespaces or CAP_SYS_ADMIN.
set -euo pipefail

if [[ $(uname -s) != Linux ]]; then
    e2e_info "Skipping Linux PID network namespace fixture"
    return 0
fi

RANO="${RANO:-${E2E_RANO_DEBUG}}"
case_dir=$(mktemp -d "${E2E_OUTPUT_DIR}/pid-netns-XXXXXX")
e2e_info "Retaining PID network namespace observations in ${case_dir}"
# The observer and target share the owning user namespace, so an unprivileged
# account can enter the target's private network namespace without host sudo.
unshare --user --map-root-user --net python3 - "${RANO}" "${case_dir}" <<'PY'
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

binary = str(Path(sys.argv[1]).resolve())
baseline = os.environ.get("RANO_PID_NETNS_BASELINE", binary)
root = Path(sys.argv[2])
holder = """
import fcntl, json, os, socket, struct, sys
# Enable loopback in the fresh namespace. No iproute2 or host interface needed.
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
    req = struct.pack('16sH22x', b'lo', 0)
    flags = struct.unpack_from('H', fcntl.ioctl(control, 0x8913, req), 16)[0]
    fcntl.ioctl(control, 0x8914, struct.pack('16sH22x', b'lo', flags | 1))
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    client = socket.create_connection(listener.getsockname())
    peer, _ = listener.accept()
client.sendall(b'x')
assert peer.recv(1) == b'x'
endpoints = {str(os.fstat(sock.fileno()).st_ino):
             [sock.getsockname()[1], sock.getpeername()[1]] for sock in (client, peer)}
print(json.dumps(endpoints), flush=True)
sys.stdin.buffer.read(1)
peer.sendall(b'y')
assert client.recv(1) == b'y'
"""

def observe(program, label, pid, flags, prefix=()):
    case = root / label
    case.mkdir()
    result = subprocess.run([
        *prefix, program, '--no-config', '--once', '--no-banner', '--no-dns', '--json',
        '--no-descendants', '--pid', str(pid), '--sqlite', str(case / 'events.sqlite'),
        '--log-file', str(case / 'events.jsonl'), '--log-format', 'json', *flags,
    ], capture_output=True, text=True, timeout=20)
    (case / 'stdout').write_text(result.stdout)
    (case / 'stderr').write_text(result.stderr)
    return case, result

def objects(stream):
    return list(map(json.loads, stream.splitlines()))

def check_observations(rows, expected):
    assert len(rows) == len(expected), rows
    endpoints = {}
    for row in rows:
        assert row['event'] == 'connect' and row['pid'] == target.pid and row['proto'] == 'tcp', row
        addresses = [row[field].rsplit(':', 1) for field in ('local', 'remote')]
        assert all(address == '127.0.0.1' for address, port in addresses), addresses
        endpoints[json.loads(row['ownership_json'])['inode']] = [int(port) for address, port in addresses]
    assert endpoints == expected, [endpoints, expected]

target = subprocess.Popen(['unshare', '--net', sys.executable, '-c', holder, 'claude'],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
try:
    endpoints = json.loads(target.stdout.readline())
    namespace = os.readlink(f'/proc/{target.pid}/ns/net')
    assert len(endpoints) == 2 and os.readlink('/proc/self/ns/net') != namespace
    (root / 'held-sockets.json').write_text(json.dumps(dict(pid=target.pid, namespace=namespace, sockets=endpoints)))

    case, result = observe(baseline, 'foreign-default', target.pid, [])
    assert result.returncode != 0 and 'another network namespace' in result.stderr, result.stderr
    rows = objects(result.stdout)
    assert not any('event' in row for row in rows), rows
    assert next(row['summary'] for row in rows if 'summary' in row)['incomplete_polls'] == 1
    with sqlite3.connect(case / 'events.sqlite') as db:
        assert db.execute('SELECT COUNT(*) FROM events').fetchone() == (0,)

    case, result = observe(binary, 'pid-netns', target.pid, ['--pid-netns'])
    assert result.returncode == 0, result.stderr
    rows = objects(result.stdout)
    check_observations([row for row in rows if 'event' in row], endpoints)
    summary = next(row['summary'] for row in rows if 'summary' in row)
    assert summary['connects'] == 2 and summary['incomplete_polls'] == 0, summary
    logged = objects((case / 'events.jsonl').read_text())
    check_observations([row for row in logged if 'event' in row], endpoints)
    with sqlite3.connect(case / 'events.sqlite') as db:
        db.row_factory = sqlite3.Row
        records = db.execute("""SELECT event, pid, proto, ownership_json,
                                local_ip || ':' || local_port AS local,
                                remote_ip || ':' || remote_port AS remote FROM events""")
        check_observations(list(records), endpoints)
        sessions = list(db.execute('SELECT run_id, network_namespace FROM sessions'))
    assert len(sessions) == 1 and sessions[0]['network_namespace'] == namespace, sessions
    report = subprocess.run([binary, 'report', '--sqlite', str(case / 'events.sqlite'),
                             '--run-id', sessions[0]['run_id'], '--json'],
                            capture_output=True, text=True, timeout=20)
    (case / 'report.json').write_text(report.stdout)
    assert report.returncode == 0, report.stderr
    assert json.loads(report.stdout)['session']['network_namespace'] == namespace

    # Remove CAP_SYS_ADMIN from this observer only. A cross-namespace join must
    # now fail, while the identical option in an already-shared namespace works.
    drop_admin = ['setpriv', '--bounding-set=-sys_admin', '--inh-caps=-sys_admin',
                  '--ambient-caps=-sys_admin']
    without_admin = subprocess.check_output([*drop_admin, 'cat', '/proc/self/status'], text=True)
    cap_eff = next(line.split()[1] for line in without_admin.splitlines() if line.startswith('CapEff:'))
    assert not int(cap_eff, 16) & (1 << 21)
    case, result = observe(binary, 'denied', target.pid, ['--pid-netns'], prefix=drop_admin)
    assert result.returncode != 0 and 'cannot enter the network namespace' in result.stderr, result.stderr
    assert not (case / 'events.jsonl').exists() and not list(case.glob('events.sqlite*')), list(case.iterdir())
    join_then_drop = ['nsenter', '--target', str(target.pid), '--net', *drop_admin]
    case, result = observe(binary, 'already-selected', target.pid, ['--pid-netns'], prefix=join_then_drop)
    assert result.returncode == 0, result.stderr
    check_observations([row for row in objects(result.stdout) if 'event' in row], endpoints)

    missing = 2**31 - 1
    assert not Path(f'/proc/{missing}').exists()
    case, result = observe(binary, 'absent-target', missing, ['--pid-netns'])
    assert result.returncode != 0 and str(missing) in result.stderr, result.stderr
    assert not (case / 'events.jsonl').exists() and not list(case.glob('events.sqlite*')), list(case.iterdir())
finally:
    target.stdin.close()
    assert target.wait(timeout=5) == 0, 'held TCP connection failed'
print('Verified isolated socket ownership, durable namespace, and absent-target startup.')
PY
