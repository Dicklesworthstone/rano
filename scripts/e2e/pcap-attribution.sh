#!/usr/bin/env bash
# E2E Test: pcap attribution + fallback logging
#
# Verifies:
# - Offline pcap fixtures can drive domain attribution in --pcap mode
# - Privilege failure in pcap mode logs warnings and falls back to PTR
# - Logs include fixture path, expected domains, actual domains, and warnings

set -euo pipefail

RANO="${RANO:-${E2E_RANO_DEBUG}}"
if [ ! -x "${RANO}" ]; then
  e2e_fail "Compiled pcap-enabled rano not found: ${RANO}"
fi

if [[ "${RANO_NEW_DOMAIN_ONLY:-0}" == "1" || ( "${RANO_DNS_CANDIDATES_ONLY:-0}" != "1" && "${RANO_SNI_PORTS_ONLY:-0}" != "1" ) ]]; then
# BEGIN NEW_DOMAIN_BASELINE_REGRESSION
e2e_section "Hostname baselines, real held endpoints, independent receipts and late attribution"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "hostname baseline regression failed; inspect retained fixtures"
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import time

binary = str(Path(sys.argv[1]).resolve())
root = Path(tempfile.mkdtemp(prefix='domain-baseline-', dir=sys.argv[2]))
database = root / 'history.sqlite'
print(f'retained hostname-baseline fixtures={root}', flush=True)
listeners, accepted, holders = [], [], []
holder_code = '''import ctypes,json,socket,sys
sockets=[]
def connect(address):
 s=socket.create_connection(tuple(address));sockets.append(s)
 return [s.getsockname(),s.getpeername()]
try:
 print(json.dumps([connect(address) for address in json.loads(sys.argv[1])]),flush=True)
 for line in sys.stdin:
  instruction=json.loads(line)
  if instruction.get('exit'):break
  if 'rename' in instruction:
   assert ctypes.CDLL(None).prctl(15,instruction['rename'].encode(),0,0,0)==0
   print(json.dumps({'renamed':instruction['rename']}),flush=True);continue
  if 'replace' in instruction:
   index=instruction['replace'];sockets[index].close()
   endpoint=connect(instruction['address']);sockets[index]=sockets.pop()
  else:endpoint=connect(instruction['address'])
  print(json.dumps(endpoint),flush=True)
finally:
 for s in sockets:s.close()
'''

def listen(ip='127.0.0.1'):
    server = socket.socket()
    server.bind((ip, 0)); server.listen(); server.settimeout(10)
    listeners.append(server)
    assert server.getsockname()[1] > 1024
    return server

def receive(holder):
    assert select.select([holder.stdout], [], [], 10)[0], 'socket holder readiness timed out'
    line = holder.stdout.readline()
    assert line, 'socket holder exited before acknowledging readiness'
    return json.loads(line)

def start_holder(servers):
    holder = subprocess.Popen(
        [sys.executable, '-u', '-c', holder_code,
         json.dumps([server.getsockname() for server in servers]), 'claude'],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    holders.append(holder)
    endpoints = receive(holder)
    for server in servers:
        accepted.append(server.accept()[0])
    return holder, endpoints

def change_socket(holder, server, index=None):
    instruction = {'address': server.getsockname()}
    if index is not None:
        instruction['replace'] = index
    holder.stdin.write(json.dumps(instruction) + '\n'); holder.stdin.flush()
    endpoint = receive(holder)
    accepted.append(server.accept()[0])
    return endpoint

def hello(name):
    output = ssl.MemoryBIO()
    session = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), output, server_hostname=name)
    try:
        session.do_handshake()
    except ssl.SSLWantReadError:
        pass
    payload = output.read()
    assert name.encode() in payload
    return payload

def packet(local, remote, payload, udp=False):
    if udp:
        transport = struct.pack('!HHHH', local[1], remote[1], 8 + len(payload), 0) + payload
    else:
        transport = struct.pack('!HHIIBBHHH', local[1], remote[1], 1001, 5001,
                                0x50, 0x18, 65535, 0, 0) + payload
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(transport), 1, 0x4000,
                     64, 17 if udp else 6, 0,
                     socket.inet_aton(local[0]), socket.inet_aton(remote[0]))
    return bytes(12) + b'\x08\x00' + ip + transport

def capture(label, endpoints, names, candidates):
    frames = [packet(local, remote, hello(name))
              for (local, remote), name in zip(endpoints, names) if name]
    if candidates:
        for index, candidate in enumerate(['candidate.new.test', 'ordinary.candidate.test']):
            question = b''.join(bytes([len(part)]) + part.encode() for part in candidate.split('.')) + b'\0'
            dns = (struct.pack('!HHHHHH', index + 1, 0x8180, 1, 1, 0, 0) + question
                   + struct.pack('!HH', 1, 1) + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 300, 4)
                   + socket.inet_aton('127.0.0.4'))
            frames.append(packet(('192.0.2.53', 53), ('127.0.0.1', 53001), dns, udp=True))
    content = bytearray(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for index, frame in enumerate(frames):
        stamp = time.time() - 0.05 + index / 1000000
        seconds = int(stamp)
        content.extend(struct.pack('<IIII', seconds, int((stamp - seconds) * 1000000), len(frame), len(frame)))
        content.extend(frame)
    path = root / (label + '.pcap')
    path.write_bytes(content)
    return path

def run(label, holder, endpoints, names, *options, db=database, success=True, candidates=False):
    log = root / (label + '.file.jsonl')
    command = [binary, '--no-config', '--no-banner', '--no-dns', '--no-udp',
               '--json', '--once', '--pid', str(holder.pid), '--no-descendants',
               '--sqlite', str(db), '--session-name', label,
               '--log-file', str(log), '--log-format', 'json', '--pcap',
               '--pcap-sni-ports', ','.join(str(remote[1]) for _, remote in endpoints), *options]
    env = dict(os.environ, RANO_PCAP_FILE=str(capture(label, endpoints, names, candidates)))
    result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=20)
    (root / (label + '.stdout')).write_text(result.stdout)
    (root / (label + '.stderr')).write_text(result.stderr)
    assert (result.returncode == 0) == success, (label, result)
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    if not success:
        assert len(rows) == 1 and rows[0]['type'] == 'error' and '--alert-new-domain' in rows[0]['message'], rows
        assert not log.exists(), ('failed baseline created output sink', label)
        return None
    file_rows = [json.loads(line) for line in log.read_text().splitlines()]
    alerts = [row for row in rows if row.get('type') == 'alert']
    assert alerts == [row for row in file_rows if row.get('type') == 'alert'], label
    summaries = [row['summary'] for row in rows if 'summary' in row]
    assert len(summaries) == 1 and summaries == [row['summary'] for row in file_rows if 'summary' in row], label
    summary = summaries[0]
    assert summary['connects'] == summary['active'] == len(endpoints) and summary['closes'] == 0, summary
    assert summary['observation_errors'] == summary['sqlite_dropped'] == 0, summary
    assert summary['pcap']['state'] == 'complete' and not summary['pcap']['unhealthy'], summary
    assert summary['alerts'] == len(alerts), summary
    receipt = {'command': command, 'binary_sha256': hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
               'alerts': alerts, 'summary': summary}
    (root / (label + '.receipt.json')).write_text(json.dumps(receipt, indent=2))
    return alerts, summary

def verify_history(db, label, alerts, summary):
    with sqlite3.connect(db) as connection:
        run_id = connection.execute('SELECT run_id FROM sessions WHERE session_name=?', (label,)).fetchone()[0]
        stored = connection.execute('SELECT observation_id,alert_json FROM events WHERE run_id=? AND alert=1 ORDER BY id',
                                    (run_id,)).fetchall()
        assert [json.loads(payload) for _, payload in stored] == alerts, (label, stored, alerts)
        assert all(json.loads(payload)['observation_id'] == identity for identity, payload in stored)
        assert connection.execute('SELECT COUNT(*) FROM events WHERE run_id=?', (run_id,)).fetchone() == (
            summary['sqlite']['persisted'],)
    report = json.loads(subprocess.check_output(
        [binary, 'report', '--sqlite', str(db), '--run-id', run_id, '--strict', '--alerts', '--json'], text=True))
    assert report['alerts']['total'] == len(alerts) and report['summary']['connects'] == summary['connects'], report
    totals = report['alerts']['session_totals']
    assert (totals['accounted_sessions'], totals['unavailable_sessions'], totals['emitted'], totals['suppressed']) == (
        1, 0, len(alerts), summary['alerts_suppressed']), totals
    exported = subprocess.check_output(
        [binary, 'export', '--sqlite', str(db), '--run-id', run_id, '--strict', '--alerts',
         '--format', 'jsonl', '--fields', 'observation_id,alert_kind,alert_domain,alert_baseline_run_id,alert_json'],
        text=True)
    export_rows = [json.loads(line) for line in exported.splitlines()]
    assert [json.loads(row['alert_json']) for row in export_rows] == sorted(alerts, key=lambda row: row['ts'])
    for row in export_rows:
        original = json.loads(row['alert_json'])
        assert row['observation_id'] == original['observation_id']
        assert row['alert_kind'] == original['kind']
        assert row.get('alert_domain') == original.get('domain')
        assert row.get('alert_baseline_run_id') == original.get('baseline_run_id')
    return run_id

try:
    servers = [listen(ip) for ip in ['127.0.0.1', '127.0.0.1', '127.0.0.3', '127.0.0.4', '127.0.0.1']]
    holder, endpoints = start_holder(servers)
    names = ['alpha.known.test', 'beta.known.test', 'gamma.known.test', 'delta.known.test', 'epsilon.known.test']
    alerts, summary = run('approved', holder, endpoints, names)
    assert not alerts
    baseline = verify_history(database, 'approved', alerts, summary)
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT COUNT(*) FROM events WHERE domain_source='sni'").fetchone() == (5,)
        changed = connection.execute("UPDATE events SET domain='ALPHA.KNOWN.TEST.' WHERE domain='alpha.known.test'")
        assert changed.rowcount == 1

    # Same service on a different address, a new name on the same peer, a new
    # name and port, ambiguous host-IP DNS candidates, and a duplicate new name.
    endpoints[0] = change_socket(holder, listen('127.0.0.2'), 0)
    endpoints[2] = change_socket(holder, listen('127.0.0.3'), 2)
    endpoints.append(change_socket(holder, servers[1]))
    names = ['alpha.known.test', 'beta.new.test', 'gamma.new.test', None, 'epsilon.known.test', 'beta.new.test']
    options = ['--alert-new-domain', 'approved', '--alert-new-peer', baseline,
               '--alert-domain', '*.new.test', '--alert-unknown-domain']
    for label, cooldown, expected, suppressed in [('cooldown', '60000', 8, 2), ('zero', '0', 10, 0)]:
        alerts, summary = run(label, holder, endpoints, names, *options,
                              '--alert-cooldown-ms', cooldown, candidates=True)
        assert summary['alerts'] == expected and summary['alerts_suppressed'] == suppressed, (label, summary, alerts)
        counts = Counter(alert['kind'] for alert in alerts)
        assert counts == {'new_domain': 2 if suppressed else 3, 'domain_match': 2 if suppressed else 3,
                          'new_peer': 2, 'unknown_domain': 1, 'dns_candidate_match': 1}, counts
        domain_alerts = [alert for alert in alerts if alert['kind'] == 'new_domain']
        assert {alert['normalized_domain'] for alert in domain_alerts} == {'beta.new.test', 'gamma.new.test'}, domain_alerts
        assert all(alert['baseline_run_id'] == baseline and alert['baseline_scope'] == 'provider_process_hostname'
                   and alert['domain_source'] == 'sni' for alert in domain_alerts)
        current = verify_history(database, label, alerts, summary)
        with sqlite3.connect(database) as connection:
            assert connection.execute(
                "SELECT domain,domain_source FROM events WHERE run_id=? AND event='connect' AND remote_ip='127.0.0.4'",
                (current,)).fetchall() == [('unknown', None)]

    with sqlite3.connect(database) as connection:
        session_count = connection.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]
    assert not run('silent', holder, endpoints, names, '--no-alerts',
                   '--alert-new-domain', 'no-such-session', '--no-sqlite', candidates=True)[0]
    readonly, _ = run('readonly', holder, endpoints, names, '--alert-new-domain', baseline,
                      '--no-sqlite', candidates=True)
    assert len(readonly) == 2 and all(alert['kind'] == 'new_domain' for alert in readonly)
    with sqlite3.connect(database) as connection:
        assert connection.execute('SELECT COUNT(*) FROM sessions').fetchone() == (session_count,)

    failures = {
        'missing-name': None,
        'unfinished': "UPDATE sessions SET end_ts=NULL WHERE run_id=?",
        'degraded': "UPDATE session_observation_outcomes SET failed=1 WHERE run_id=?",
        'unresolved': "UPDATE events SET domain='unknown',domain_source=NULL WHERE run_id=?",
        'malformed-name': "UPDATE events SET domain='broken..example' WHERE run_id=?",
        'missing-evidence': "UPDATE events SET ownership_json='{}' WHERE run_id=?",
        'malformed-evidence': "UPDATE events SET ownership_json='{' WHERE run_id=?",
        'ambiguous-dns': """UPDATE events SET domain_source='dns',ownership_json=
            '{"domain_evidence":{"scope":"host-ip","dns_ambiguous":true,"dns_incomplete":false,"dns_candidate_count":2}}'
            WHERE run_id=?""",
        'lost-opening': "DELETE FROM events WHERE id=(SELECT MIN(id) FROM events WHERE run_id=?)",
    }
    for label, mutation in failures.items():
        damaged = root / (label + '.sqlite')
        with sqlite3.connect(database) as source, sqlite3.connect(damaged) as target:
            source.backup(target)
            if mutation:
                target.execute(mutation, (baseline,))
        before = hashlib.sha256(damaged.read_bytes()).hexdigest()
        run(label, holder, endpoints, names, '--alert-new-domain',
            'absent' if label == 'missing-name' else baseline, db=damaged, success=False)
        assert hashlib.sha256(damaged.read_bytes()).hexdigest() == before, ('baseline mutated', label)
    missing = root / 'missing.sqlite'
    run('missing-file', holder, endpoints, names, '--alert-new-domain', baseline, db=missing, success=False)
    assert not missing.exists()
    legacy = root / 'legacy.sqlite'
    with sqlite3.connect(legacy) as connection:
        connection.executescript("CREATE TABLE events(ts TEXT,run_id TEXT,event TEXT);"
                                 "INSERT INTO events VALUES('2026-01-01T00:00:00Z','legacy','connect');")
    run('legacy', holder, endpoints, names, '--alert-new-domain', 'legacy', db=legacy, success=False)

    # A genuine asynchronous PTR lookup starts after the opening. The unknown
    # receipt must survive the later hostname correction on this held endpoint.
    late_holder, late_endpoints = start_holder([listen()])
    late_database = root / 'late.sqlite'
    empty = subprocess.run(
        [binary, '--no-config', '--no-banner', '--json', '--once', '--no-dns',
         '--pattern', 'rano-no-matching-empty-baseline-4a97b015', '--sqlite', str(late_database),
         '--session-name', 'empty-approved'], text=True, capture_output=True, timeout=15)
    assert empty.returncode == 0, empty
    expected_ptr = socket.getnameinfo(('127.0.0.1', 0), socket.NI_NAMEREQD)[0]
    log = root / 'late.file.jsonl'
    command = [binary, '--no-config', '--no-banner', '--json', '--no-udp',
               '--domain-mode', 'ptr', '--pid', str(late_holder.pid), '--no-descendants',
               '--sqlite', str(late_database), '--session-name', 'late',
               '--log-file', str(log), '--log-format', 'json',
               '--interval-ms', '25', '--db-flush-ms', '25',
               '--alert-new-domain', 'empty-approved', '--alert-unknown-domain',
               '--alert-cooldown-ms', '0']
    env = dict(os.environ)
    env.pop('RANO_PCAP_FILE', None)
    monitor = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 15
        stored = []
        while time.monotonic() < deadline:
            assert monitor.poll() is None, 'PTR monitor exited before attribution'
            with sqlite3.connect(late_database) as connection:
                stored = connection.execute(
                    """SELECT event,domain,domain_source,alert_json FROM events
                       JOIN sessions USING(run_id) WHERE session_name='late' ORDER BY id""").fetchall()
            if len(stored) == 2 and stored[0][:3] == ('connect', expected_ptr, 'ptr'):
                break
            time.sleep(0.025)
        else:
            raise AssertionError(('late primary attribution did not reach durable rows', stored))
        if sys.platform == 'linux':
            late_holder.stdin.write('{"rename":"renamed-agent"}\n'); late_holder.stdin.flush()
            assert receive(late_holder) == {'renamed': 'renamed-agent'}
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                assert monitor.poll() is None, 'monitor exited during process-name correction'
                with sqlite3.connect(late_database) as connection:
                    stored = connection.execute(
                        """SELECT event,comm,alert_json FROM events JOIN sessions USING(run_id)
                           WHERE session_name='late' ORDER BY id""").fetchall()
                if len(stored) == 3 and stored[2][0:2] == ('alert', 'renamed-agent'):
                    break
                time.sleep(0.025)
            else:
                raise AssertionError(('held socket process-name change missed hostname rule', stored))
        time.sleep(0.15)
        monitor.send_signal(signal.SIGTERM)
        stdout, stderr = monitor.communicate(timeout=10)
    finally:
        if monitor.poll() is None:
            monitor.kill(); monitor.wait(timeout=5)
    (root / 'late.stdout').write_text(stdout)
    (root / 'late.stderr').write_text(stderr)
    assert monitor.returncode == 0, (monitor.returncode, stderr, stdout)
    rows = [json.loads(line) for line in stdout.splitlines()]
    alerts = [row for row in rows if row.get('type') == 'alert']
    expected_kinds = ['unknown_domain', 'new_domain'] + (['new_domain'] if sys.platform == 'linux' else [])
    assert [alert['kind'] for alert in alerts] == expected_kinds, alerts
    assert 'domain' not in alerts[0] and alerts[1]['domain'] == expected_ptr, alerts
    assert alerts[0]['observation_id'] == alerts[1]['observation_id']
    if sys.platform == 'linux':
        assert alerts[2]['observation_id'] == alerts[0]['observation_id']
        assert alerts[2]['comm'] == 'renamed-agent' and alerts[2]['domain'] == expected_ptr
    assert alerts[1]['normalized_domain'] == expected_ptr.rstrip('.').lower() and alerts[1]['domain_source'] == 'ptr'
    assert alerts == [row for row in map(json.loads, log.read_text().splitlines()) if row.get('type') == 'alert']
    summary = [row['summary'] for row in rows if 'summary' in row][0]
    assert summary['alerts'] == len(expected_kinds) and summary['alerts_suppressed'] == 0 and summary['connects'] == 1, summary
    assert summary['sqlite']['observed'] == summary['sqlite']['persisted'] == len(expected_kinds), summary
    verify_history(late_database, 'late', alerts, summary)
    print('PASS: hostname/CDN controls, independent receipts, cooldowns, strict baselines and real late PTR attribution', flush=True)
finally:
    for holder in holders:
        if holder.poll() is None:
            try:
                holder.stdin.write('{"exit":true}\n'); holder.stdin.flush()
                holder.wait(timeout=5)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                holder.kill(); holder.wait(timeout=5)
    for stream in accepted + listeners:
        stream.close()
PY
# END NEW_DOMAIN_BASELINE_REGRESSION
fi
if [[ "${RANO_NEW_DOMAIN_ONLY:-0}" == "1" ]]; then
  return 0
fi

if [[ "${RANO_DNS_CANDIDATES_ONLY:-0}" != "1" ]]; then
# BEGIN SNI_PORTS_AND_CONNECT_REGRESSION
e2e_section "Configured TLS ports attribute real held endpoints without widening defaults"
python3 - "${RANO}" "${RANO_SNI_PORTS_BASELINE:-}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "SNI port selection failed; inspect retained fixtures"
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import time

binary = str(Path(sys.argv[1]).resolve())
baseline = str(Path(sys.argv[2]).resolve()) if sys.argv[2] else None
root = Path(tempfile.mkdtemp(prefix='sni-ports-', dir=sys.argv[3]))
print(f'retained SNI port fixtures={root}', flush=True)
sockets = []
listeners = []
pairs = []

def held_pair(name, listener=None):
    if listener is None:
        listener = socket.socket()
        listeners.append(listener)
        listener.bind(('127.0.0.1', 0)); listener.listen()
    client = socket.create_connection(listener.getsockname())
    sockets.append(client)
    accepted, _ = listener.accept(); sockets.append(accepted)
    local, remote = client.getsockname(), client.getpeername()
    assert min(local[1], remote[1]) > 1024, (local, remote)
    pairs.append((local, remote, name))

def tcp_frame(local, remote, sequence, acknowledgement, flags, payload=b'', *, timestamp=None):
    options = b'' if timestamp is None else b'\x01\x01\x08\x0a' + struct.pack('!II', *timestamp)
    tcp = struct.pack('!HHIIBBHHH', local[1], remote[1], sequence, acknowledgement,
                      ((20 + len(options)) // 4) << 4, flags, 65535, 0, 0) + options + payload
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0,
                     socket.inet_aton(local[0]), socket.inet_aton(remote[0]))
    return bytes(12) + b'\x08\x00' + ip + tcp

def hello(name):
    output = ssl.MemoryBIO()
    session = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), output, server_hostname=name)
    try: session.do_handshake()
    except ssl.SSLWantReadError: pass
    payload = output.read()
    assert len(payload) > 77, 'standard TLS ClientHello missing'
    return payload

def write_capture(label, frames):
    data = bytearray(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    captured_at = time.time()
    for index, frame in enumerate(frames):
        timestamp = captured_at + index / 1000000
        seconds = int(timestamp)
        data.extend(struct.pack('<IIII', seconds, int((timestamp - seconds) * 1000000), len(frame), len(frame)))
        data.extend(frame)
    path = root / (label + '.pcap')
    path.write_bytes(data)
    return path

def fixture(segmented):
    frames = []
    for local, remote, name in pairs:
        payload = hello(name)
        if segmented:
            frames.extend([tcp_frame(local, remote, 1000, 0, 2),
                           tcp_frame(remote, local, 5000, 1001, 0x12)])
            offset = 0
            for part in [payload[:11], payload[11:77], payload[77:]]:
                frames.append(tcp_frame(local, remote, 1001 + offset, 5001, 0x18, part))
                offset += len(part)
        else:
            frames.append(tcp_frame(local, remote, 1001, 5001, 0x18, payload))
    # Independent DNS control: custom TLS selection must retain UDP port 53.
    name = b'\x03dns\x07fixture\x04test\0'
    dns = (struct.pack('!HHHHHH', 1, 0x8180, 1, 1, 0, 0) + name
           + struct.pack('!HH', 1, 1) + b'\xc0\x0c'
           + struct.pack('!HHIH', 1, 1, 300, 4) + socket.inet_aton('192.0.2.77'))
    udp = struct.pack('!HHHH', 53, 53000, len(dns) + 8, 0) + dns
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 2, 0x4000, 64, 17, 0,
                     socket.inet_aton('192.0.2.53'), socket.inet_aton('127.0.0.1'))
    frames.append(bytes(12) + b'\x08\x00' + ip + udp)
    return write_capture('segmented' if segmented else 'whole', frames)

def timestamp_fixture(label, *, negotiated, retry):
    frames, names = [], {}
    for index, (local, remote, _) in enumerate(pairs):
        old_name, fresh_name = f'old-epoch-{index}.test', f'new-epoch-{index}.test'
        old, fresh = hello(old_name), hello(fresh_name)
        assert len(old) == len(fresh), 'fixture requires equal framing lengths'
        frames.extend([
            tcp_frame(local, remote, 1000, 0, 2, timestamp=(1000, 0)),
            tcp_frame(remote, local, 5000, 1001, 0x12, timestamp=(5000, 1000)),
            tcp_frame(local, remote, 1001, 5001, 0x18, old[:20], timestamp=(1001, 5000)),
            tcp_frame(local, remote, 1021, 5001, 4),
            tcp_frame(local, remote, 1000, 0, 2, timestamp=(2000, 0)),
            tcp_frame(remote, local, 5000, 1001, 0x12, timestamp=(6000, 2000) if negotiated else None),
            tcp_frame(local, remote, 1001, 5001, 0x18, fresh[:20], timestamp=(2001, 6000)),
            tcp_frame(local, remote, 1021, 5001, 0x18, old[20:], timestamp=(1001, 5000)),
        ])
        if retry:
            frames.append(tcp_frame(local, remote, 1021, 5001, 0x18, fresh[20:], timestamp=(2002, 6000)))
        if retry or not negotiated:
            names[remote[1]] = fresh_name if negotiated else old_name
    return write_capture(label, frames), names

def observe(executable, label, capture, ports, expected, *, expected_names=None,
            extra_mappings=1, rejected=0):
    database = root / f'{label}.sqlite'
    file_log = root / f'{label}.file.jsonl'
    command = [executable, '--no-config', '--pcap', '--once', '--no-dns', '--json', '--no-banner',
               '--no-descendants', '--no-udp', '--pid', str(os.getpid()), '--sqlite', str(database),
               '--log-file', str(file_log), '--log-format', 'json']
    if ports is not None: command.extend(['--pcap-sni-ports', ports])
    result = subprocess.run(command, env=dict(os.environ, RANO_PCAP_FILE=str(capture)),
                            text=True, capture_output=True, timeout=45)
    (root / f'{label}.stdout.jsonl').write_text(result.stdout)
    (root / f'{label}.stderr').write_text(result.stderr)
    assert result.returncode == 0, (label, result.returncode, result.stderr)
    expected_peers = expected_names if expected_names is not None else {
        (local[0], local[1], remote[0], remote[1]): name
        for local, remote, name in pairs if remote[1] in expected
    }
    endpoints = {(a[0], a[1], b[0], b[1]) for local, remote, _ in pairs
                 for a, b in [(local, remote), (remote, local)]}
    summaries = []
    for sink, text in [('stdout', result.stdout), ('file', file_log.read_text())]:
        rows = [json.loads(line) for line in text.splitlines()]
        events = [row for row in rows if row.get('event') == 'connect']
        assert len(events) == len(endpoints) == len(pairs) * 2, (label, sink, events)
        seen = set()
        for row in events:
            lip, lp = row['local'].rsplit(':', 1); rip, rp = row['remote'].rsplit(':', 1)
            endpoint = (lip, int(lp), rip, int(rp)); seen.add(endpoint)
            expected_name = expected_peers.get(endpoint)
            assert row['pid'] == os.getpid() and row['proto'] == 'tcp', (label, sink, row)
            assert row['domain'] == (expected_name or 'unknown'), (label, sink, row)
            assert row.get('domain_source') == ('sni' if expected_name else None), (label, sink, row)
            evidence = json.loads(row['ownership_json'])['domain_evidence']
            if expected_name:
                assert evidence['scope'] == 'socket-tuple' and evidence['capture_kind'] == 'offline', evidence
        assert seen == endpoints, (label, sink, seen, endpoints)
        summary = [row['summary'] for row in rows if 'summary' in row]
        assert len(summary) == 1, (label, sink, summary)
        summaries.append(summary[0])
    assert summaries[0] == summaries[1], (label, 'sink summaries disagree')
    summary = summaries[0]
    assert summary['connects'] == summary['active'] == len(endpoints) and summary['closes'] == 0, summary
    assert summary['observation_errors'] == summary['sqlite_dropped'] == 0, summary
    assert summary['sqlite']['persisted'] == summary['sqlite']['observed'] == len(endpoints), summary
    health = summary['pcap']
    assert health['offline'] and health['state'] == 'complete' and not health['unhealthy'], health
    assert health['mappings'] == health['delivered'] == health['drained'] == len(expected_peers) + extra_mappings, health
    assert health['rejected_frames'] == rejected and health['mapping_lost'] == 0, health
    with sqlite3.connect(database) as connection:
        rows = connection.execute('SELECT local_ip,local_port,remote_ip,remote_port,domain,domain_source FROM events ORDER BY id').fetchall()
        assert len(rows) == len(endpoints) and {row[:4] for row in rows} == endpoints, (label, rows)
        for row in rows:
            expected_name = expected_peers.get(row[:4])
            assert row[4:] == (expected_name or 'unknown', 'sni' if expected_name else None), (label, row)
    receipt = {'label': label, 'command': command, 'binary_sha256': hashlib.sha256(Path(executable).read_bytes()).hexdigest(),
               'capture_sha256': hashlib.sha256(capture.read_bytes()).hexdigest(), 'expected_sni_ports': sorted(expected),
               'expected_names': [[*endpoint, name] for endpoint, name in sorted(expected_peers.items())],
               'expected_rejected_frames': rejected,
               'summary': summary, 'durable': rows}
    (root / f'{label}.receipt.json').write_text(json.dumps(receipt, indent=2))
    print(f'PASS {label}: {len(expected_peers)} selected TLS peers, {len(endpoints)} real endpoints, {extra_mappings} extra mappings, {rejected} rejected frames', flush=True)
    return receipt

connect_authority = 'authority-only.connect.fixture.test'
connect_credential = 'ZmFrZTpmYWtl'

def connect_fixture(label, response, *, timestamped=False):
    local, remote, name = pairs[0]
    client_options = {'timestamp': (2001, 6000)} if timestamped else {}
    server_options = {'timestamp': (6001, 2001)} if timestamped else {}
    request = (f'CONNECT {connect_authority}:443 HTTP/1.1\r\n'
               f'Host: {connect_authority}:443\r\n'
               f'Proxy-Authorization: Basic {connect_credential}\r\n\r\n').encode('ascii')
    frames = [tcp_frame(local, remote, 1000, 0, 0x02, timestamp=(2000, 0) if timestamped else None),
              tcp_frame(remote, local, 5000, 1001, 0x12, timestamp=(6000, 2000) if timestamped else None)]
    # Segment the method, response header, and inner OpenSSL ClientHello
    # independently; no network proxy or external destination is contacted.
    frames.extend([tcp_frame(local, remote, 1001, 5001, 0x18, request[:7], **client_options),
                   tcp_frame(local, remote, 1008, 5001, 0x18, request[7:], **client_options)])
    request_end = 1001 + len(request)
    acknowledgement = 5001
    if response is not None:
        if timestamped:
            # An old failure response must be dropped before it can poison
            # the tunnel state; a valid response at the same position recovers.
            frames.append(tcp_frame(remote, local, 5001, request_end, 0x18,
                                    b'HTTP/1.1 407 Proxy Authentication Required\r\n\r\n',
                                    timestamp=(5999, 2001)))
        frames.extend([tcp_frame(remote, local, 5001, request_end, 0x18, response[:12], **server_options),
                       tcp_frame(remote, local, 5013, request_end, 0x18, response[12:], **server_options)])
        acknowledgement += len(response)
    payload = hello(name)
    offset = 0
    for part in [payload[:11], payload[11:77], payload[77:]]:
        frames.append(tcp_frame(local, remote, request_end + offset, acknowledgement, 0x18, part, **client_options))
        offset += len(part)
    # Every negative case must still attribute an independently held direct
    # TLS flow; a disabled capture engine cannot satisfy these assertions.
    local, remote, name = pairs[1]
    payload = hello(name)
    frames.extend([tcp_frame(local, remote, 1000, 0, 0x02),
                   tcp_frame(remote, local, 5000, 1001, 0x12),
                   tcp_frame(local, remote, 1001, 5001, 0x18, payload[:29]),
                   tcp_frame(local, remote, 1030, 5001, 0x18, payload[29:])])
    return write_capture(label, frames)

def connect_case(executable, label, capture, ports, successful, rejected):
    expected = {(*local, *remote): name for local, remote, name in pairs[:2]
                if remote[1] == pairs[1][1][1] or successful}
    receipt = observe(executable, label, capture, ','.join(map(str, ports)), set(ports),
                      expected_names=expected, extra_mappings=0, rejected=rejected)
    # Packet fixtures deliberately contain these fake markers. Product output
    # and the whole durable SQLite file must contain neither marker.
    for suffix in ['stdout.jsonl', 'stderr', 'file.jsonl', 'sqlite']:
        output = (root / f'{label}.{suffix}').read_bytes()
        assert connect_authority.encode() not in output, (label, suffix, 'CONNECT authority leaked')
        assert connect_credential.encode() not in output, (label, suffix, 'CONNECT credential leaked')
    return receipt


try:
    held_pair('first.proxy.fixture.test'); held_pair('second.proxy.fixture.test')
    ports = [remote[1] for _, remote, _ in pairs]
    assert len(set(ports + [local[1] for local, _, _ in pairs])) == 4, 'fixture needs four distinct ports'
    for segmented in [False, True]:
        capture = fixture(segmented)
        kind = 'segmented' if segmented else 'whole'
        observe(binary, kind + '-default', capture, None, set())
        observe(binary, kind + '-one-port', capture, str(ports[0]), {ports[0]})
        observe(binary, kind + '-two-ports', capture, f'{ports[1]},443,{ports[0]},{ports[1]}', set(ports))
        observe(binary, kind + '-443-only', capture, '443', set())
        if baseline: observe(baseline, kind + '-baseline-default', capture, None, set())
    # Repeat both sequence spaces. Stale suffixes must not be spliced into a
    # new ClientHello once timestamps are negotiated, and a valid retransmit
    # must still recover. The explicit opt-out control records the remaining
    # ambiguity when the handshake supplies no timestamp discriminator.
    for label, negotiated, retry, rejected in [
        ('timestamp-stale-only', True, False, 6),
        ('timestamp-fresh-retry', True, True, 4),
        ('timestamp-opt-out-control', False, False, 2),
    ]:
        capture, names = timestamp_fixture(label, negotiated=negotiated, retry=retry)
        expected_names = {(*local, *remote): names[remote[1]]
                          for local, remote, _ in pairs if remote[1] in names}
        observe(binary, label, capture, ','.join(map(str, ports)), set(names),
                expected_names=expected_names, rejected=rejected, extra_mappings=0)
    # A second held socket to the same proxy IP and port has no matching
    # captured ClientHello. It must never inherit the first flow's inner SNI.
    held_pair('unmatched-held-flow.fixture.test', listeners[0])
    assert pairs[0][1] == pairs[2][1] and pairs[0][0] != pairs[2][0]
    successful = connect_fixture('connect-success', b'HTTP/1.1 200 Connection established\r\n\r\n')
    connect_case(binary, 'connect-success', successful, ports, True, 0)
    failed = connect_fixture('connect-failed', b'HTTP/1.1 407 Proxy Authentication Required\r\n\r\n')
    connect_case(binary, 'connect-failed', failed, ports, False, 1)
    missing = connect_fixture('connect-missing-response', None)
    connect_case(binary, 'connect-missing-response', missing, ports, False, 1)
    connect_case(binary, 'connect-unselected-port', successful, [ports[1]], False, 0)
    timestamped = connect_fixture('connect-timestamp-retry',
                                  b'HTTP/1.1 200 Connection established\r\n\r\n', timestamped=True)
    connect_case(binary, 'connect-timestamp-retry', timestamped, ports, True, 1)
    if os.environ.get('RANO_CONNECT_BASELINE'):
        connect_case(str(Path(os.environ['RANO_CONNECT_BASELINE']).resolve()),
                     'connect-baseline', successful, ports, False, 1)
    print('PASS CONNECT replay: only the matching held flow receives inner TLS SNI after a successful anchored reply; failed/missing replies and the same-proxy control remain unresolved, direct TLS is preserved, authority and credentials never reach output or SQLite', flush=True)
finally:
    for sock in sockets: sock.close()
    for listener in listeners: listener.close()
PY
# END SNI_PORTS_AND_CONNECT_REGRESSION
fi

if [[ "${RANO_SNI_PORTS_ONLY:-0}" == "1" ]]; then
  return 0
fi

e2e_section "Watched DNS names beyond the display sample retain honest alert receipts"
python3 - "${RANO}" "${RANO_DNS_CANDIDATES_BASELINE:-}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "DNS candidate alerts failed; inspect retained fixtures"
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import time

binary = str(Path(sys.argv[1]).resolve())
baseline = str(Path(sys.argv[2]).resolve()) if sys.argv[2] else None
root = Path(tempfile.mkdtemp(prefix='dns-candidates-', dir=sys.argv[3]))
print(f'retained DNS candidate fixtures={root}', flush=True)
listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen()
client = socket.create_connection(listener.getsockname()); peer, _ = listener.accept(); listener.close()
local, remote = client.getsockname(), client.getpeername()
watched = 'z.watched.test'

def ethernet(protocol, transport, source, destination):
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(transport), 1, 0x4000, 64, protocol, 0,
                     socket.inet_aton(source), socket.inet_aton(destination))
    return bytes(12) + b'\x08\x00' + ip + transport

def capture(label, names, primary, duplicate):
    frames = []
    for name in names:
        wire = b''.join(bytes([len(part)]) + part.encode('ascii') for part in name.split('.')) + b'\0'
        message = (struct.pack('!HHHHHH', 1, 0x8180, 1, 1, 0, 0) + wire + struct.pack('!HH', 1, 1)
                   + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 300, 4) + socket.inet_aton(remote[0]))
        udp = struct.pack('!HHHH', 53, 53000, 8 + len(message), 0) + message
        frames.append(ethernet(17, udp, '192.0.2.53', local[0]))
    if duplicate: frames.append(frames[-1])
    if primary:
        output = ssl.MemoryBIO()
        session = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), output, server_hostname=primary)
        try: session.do_handshake()
        except ssl.SSLWantReadError: pass
        payload = output.read(); assert payload
        tcp = struct.pack('!HHIIBBHHH', local[1], remote[1], 1001, 5001, 5 << 4, 0x18, 65535, 0, 0) + payload
        frames.append(ethernet(6, tcp, local[0], remote[0]))
    now = time.time(); seconds = int(now); micros = int((now - seconds) * 1000000)
    data = bytearray(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for frame in frames:
        data.extend(struct.pack('<IIII', seconds, micros, len(frame), len(frame))); data.extend(frame)
    path = root / f'{label}.pcap'; path.write_bytes(data)
    return path

def call(executable, arguments, label, environment=None):
    result = subprocess.run([executable, *arguments], text=True, capture_output=True,
                            env=environment, timeout=45)
    (root / f'{label}.stdout').write_text(result.stdout)
    (root / f'{label}.stderr').write_text(result.stderr)
    assert result.returncode == 0, (label, result.returncode, result.stderr)
    return result.stdout

def exercise(label, names, candidate_count, primary_count=0, primary=None, cooldown=0,
             disabled=False, pattern='*.watched.test', duplicate=False, executable=binary):
    fixture = capture(label, names, primary, duplicate)
    database = root / f'{label}.sqlite'; file_log = root / f'{label}.file.jsonl'
    arguments = ['--no-config', '--pcap', '--once', '--no-dns', '--json', '--no-banner', '--no-udp',
                 '--no-descendants', '--pid', str(os.getpid()), '--sqlite', str(database),
                 '--log-file', str(file_log), '--log-format', 'json', '--alert-domain', pattern,
                 '--alert-cooldown-ms', str(cooldown)]
    if primary: arguments.extend(['--pcap-sni-ports', str(remote[1])])
    if disabled: arguments.append('--no-alerts')
    output = call(executable, arguments, label, dict(os.environ, RANO_PCAP_FILE=str(fixture)))
    sinks = [[json.loads(line) for line in text.splitlines()] for text in [output, file_log.read_text()]]
    expected_alerts = candidate_count + primary_count
    all_receipts = []
    for rows in sinks:
        openings = [row for row in rows if row.get('event') == 'connect']
        alerts = [row for row in rows if row.get('type') == 'alert']
        candidates = [row for row in alerts if row.get('kind') == 'dns_candidate_match']
        definitive = [row for row in alerts if row.get('kind') == 'domain_match']
        assert len(openings) == 2 and len(alerts) == expected_alerts, (label, openings, alerts)
        assert len(candidates) == candidate_count and len(definitive) == primary_count, (label, alerts)
        ids = {json.loads(row['ownership_json'])['observation_id'] for row in openings}
        assert all(row['observation_id'] in ids for row in alerts), (label, alerts, ids)
        for row in candidates:
            assert row['candidate_domain'] == watched and row['severity'] == 'warning', row
            assert row['candidate_scope'] == 'host-ip' and row['candidate_source'] == 'dns', row
            assert row['candidate_capture_kind'] == 'offline' and row['candidate_captured_at'], row
            assert row['dns_candidate_count'] == 10 and row['dns_candidates_sampled'] == 8, row
            assert row['dns_candidates_truncated'] and not row['dns_incomplete'], row
        for row in openings:
            evidence = json.loads(row['ownership_json'])['domain_evidence']
            if len(names) == 10:
                assert evidence['dns_candidate_count'] == 10 and watched not in evidence['dns_candidates'], evidence
                is_client = row['local'] == f'{local[0]}:{local[1]}'
                expected = primary if primary and is_client else 'unknown'
                assert row['domain'] == expected, (label, row)
        summary = [row['summary'] for row in rows if 'summary' in row]
        assert len(summary) == 1 and summary[0]['alerts'] == expected_alerts, (label, summary)
        assert summary[0]['connects'] == summary[0]['active'] == 2 and summary[0]['closes'] == 0, summary
        assert summary[0]['sqlite']['observed'] == summary[0]['sqlite']['persisted'] == 2 + candidate_count, summary
        assert summary[0]['observation_errors'] == summary[0]['sqlite_dropped'] == 0, summary
        assert summary[0]['pcap']['state'] == 'complete' and not summary[0]['pcap']['unhealthy'], summary
        all_receipts.append(sorted(json.dumps(row, sort_keys=True) for row in alerts))
    assert all_receipts[0] == all_receipts[1], (label, 'live/file receipts differ')
    with sqlite3.connect(database) as connection:
        records = connection.execute('SELECT event,observation_id,alert,alert_json FROM events ORDER BY id').fetchall()
        receipts = sorted(json.dumps(json.loads(row[3]), sort_keys=True) for row in records if row[2])
        assert len(records) == 2 + candidate_count and receipts == all_receipts[0], (label, records)
    if executable == binary:
        report = json.loads(call(binary, ['report', '--sqlite', str(database), '--latest', '--alerts', '--json'], label + '-report'))
        assert report['alerts']['total'] == expected_alerts, (label, report)
        fields = 'observation_id,alert_kind,alert_domain,alert_candidate_domain,alert_candidate_scope,alert_pattern,alert_json'
        for format_name in ['jsonl', 'csv']:
            exported = call(binary, ['export', '--sqlite', str(database), '--alerts', '--strict',
                                    '--format', format_name, '--fields', fields], label + '-' + format_name)
            rows = [json.loads(line) for line in exported.splitlines()] if format_name == 'jsonl' else list(csv.DictReader(io.StringIO(exported)))
            assert len(rows) == expected_alerts, (label, format_name, rows)
            assert sorted(json.dumps(json.loads(row['alert_json']), sort_keys=True) for row in rows) == all_receipts[0]
            candidate_rows = [row for row in rows if row.get('alert_kind') == 'dns_candidate_match']
            assert all(row['alert_candidate_domain'] == watched and row['alert_candidate_scope'] == 'host-ip'
                       and row['alert_pattern'] == pattern for row in candidate_rows), candidate_rows
    (root / f'{label}.receipt.json').write_text(json.dumps({'binary_sha256': hashlib.sha256(Path(executable).read_bytes()).hexdigest(),
        'capture_sha256': hashlib.sha256(fixture.read_bytes()).hexdigest(), 'candidate_alerts': candidate_count,
        'primary_alerts': primary_count, 'receipt_count': expected_alerts}, indent=2))
    print(f'PASS {label}: candidate={candidate_count}, primary={primary_count}; stdout/file/SQLite receipts agree', flush=True)

try:
    names = [f'a{index}.fixture.test' for index in range(9)] + [watched]
    exercise('unsampled-zero-cooldown', names, 2)
    exercise('unsampled-default-cooldown', names, 1, cooldown=10000)
    exercise('identical-dns-replay', names, 2, duplicate=True)
    exercise('primary-and-candidate', names, 2, primary_count=1, primary='primary.watched.test')
    exercise('primary-only', [watched], 0, primary_count=2)
    exercise('nonmatching', names, 0, pattern='*.unmatched.test')
    exercise('disabled', names, 0, disabled=True)
    if baseline: exercise('baseline-unsampled', names, 0, executable=baseline)
finally:
    client.close(); peer.close()
PY

if [[ "${RANO_DNS_CANDIDATES_ONLY:-0}" == "1" ]]; then
  return 0
fi

e2e_section "Only complete successful DNS messages supply hostname evidence"
python3 - "${RANO}" "${RANO_PCAP_DNS_BASELINE:-}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "DNS section attribution proof failed; inspect retained fixtures"
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time

binary = str(Path(sys.argv[1]).resolve())
baseline = str(Path(sys.argv[2]).resolve()) if sys.argv[2] else None
root = Path(tempfile.mkdtemp(prefix="dns-sections-", dir=sys.argv[3]))
print(f"retained DNS section fixtures={root}", flush=True)
binary_hashes = {path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
                 for path in [binary, baseline] if path is not None}

holder_source = '''import json,os,socket,sys
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
client=socket.create_connection(listener.getsockname());accepted,_=listener.accept()
print(json.dumps({'pid':os.getpid(),'local':client.getsockname(),'remote':client.getpeername()}),flush=True)
sys.stdin.read(1)
'''

def wire_name(name):
    return b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.split('.')) + b'\0'

def record(owner, rtype, rclass, ttl, data):
    return owner + struct.pack('!HHIH', rtype, rclass, ttl, len(data)) + data

def response(label):
    name = f'{label}.fixture.test'
    answer = record(b'\xc0\x0c', 1, 1, 300, socket.inet_aton('127.0.0.1'))
    authority = b''
    additional = b''
    nscount = arcount = 0
    if label == 'valid-edns':
        authority = record(wire_name('fixture.test'), 2, 1, 300, wire_name('ns.fixture.test'))
        nscount = 1
        options = struct.pack('!HH', 65001, 2) + b'\xaa\xbb' + struct.pack('!HH', 12, 2) + b'\0\0'
        additional = (record(b'\0', 41, 1232, 0x8000, options)
                      + record(wire_name('ns.fixture.test'), 1, 1, 300, socket.inet_aton('127.0.0.53')))
        arcount = 2
    elif label == 'truncated-authority':
        authority = b'\xc0\x0c'
        nscount = 1
    elif label == 'truncated-additional':
        additional = b'\0' + struct.pack('!HHIH', 41, 1232, 0, 4) + b'\0'
        arcount = 1
    elif label == 'edns-badvers':
        additional = record(b'\0', 41, 1232, 1 << 24, b'')
        arcount = 1
    else:
        raise AssertionError(label)
    message = (struct.pack('!HHHHHH', 1, 0x8180, 1, 1, nscount, arcount)
               + wire_name(name) + struct.pack('!HH', 1, 1) + answer + authority + additional)
    return name, message

def capture(label, message):
    udp = struct.pack('!HHHH', 53, 53000, 8 + len(message), 0) + message
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0x4000, 64, 17, 0,
                     socket.inet_aton('192.0.2.53'), socket.inet_aton('127.0.0.1'))
    frame = bytes(12) + b'\x08\x00' + ip + udp
    now = time.time()
    seconds = int(now)
    data = (struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
            + struct.pack('<IIII', seconds, int((now - seconds) * 1_000_000), len(frame), len(frame))
            + frame)
    path = root / f'{label}.pcap'
    path.write_bytes(data)
    return path, hashlib.sha256(data).hexdigest()

def observe(label, executable, fixture, fixture_hash, expected_domain, expected_source, mappings):
    database = root / f'{label}.sqlite'
    file_log = root / f'{label}.file.jsonl'
    arguments = [executable, '--no-config', '--pcap', '--once', '--no-dns', '--json', '--no-banner',
                 '--no-descendants', '--no-udp', '--pid', str(holder.pid), '--sqlite', str(database),
                 '--log-file', str(file_log), '--log-format', 'json']
    result = subprocess.run(arguments, env=dict(os.environ, RANO_PCAP_FILE=str(fixture)),
                            capture_output=True, text=True, timeout=30)
    (root / f'{label}.stdout.jsonl').write_text(result.stdout)
    (root / f'{label}.stderr').write_text(result.stderr)
    assert result.returncode == 0, f'{label}: exit={result.returncode}: {result.stderr}'
    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == fixture_hash, 'input capture changed'
    outputs = [[json.loads(line) for line in result.stdout.splitlines()],
               [json.loads(line) for line in file_log.read_text().splitlines()]]
    expected_endpoints = {tuple(ready['local'] + ready['remote']), tuple(ready['remote'] + ready['local'])}
    summaries = []
    for sink, rows in zip(['stdout', 'file'], outputs):
        events = [row for row in rows if 'event' in row]
        assert len(events) == 2 and all(row['event'] == 'connect' for row in events), (label, sink, events)
        observed_endpoints = set()
        for row in events:
            assert row['pid'] == holder.pid and row['proto'] == 'tcp', (label, sink, row)
            assert row['domain'] == expected_domain and row.get('domain_source') == expected_source, (label, sink, row)
            local_ip, local_port = row['local'].rsplit(':', 1)
            remote_ip, remote_port = row['remote'].rsplit(':', 1)
            observed_endpoints.add((local_ip, int(local_port), remote_ip, int(remote_port)))
            evidence = json.loads(row['ownership_json'])['domain_evidence']
            assert evidence['dns_candidate_count'] == mappings, (label, sink, evidence)
            if expected_source is not None:
                assert evidence['scope'] == 'host-ip' and evidence['capture_kind'] == 'offline', evidence
        assert observed_endpoints == expected_endpoints, (label, sink, observed_endpoints, ready)
        sink_summaries = [row['summary'] for row in rows if 'summary' in row]
        assert len(sink_summaries) == 1, (label, sink, sink_summaries)
        summaries.append(sink_summaries[0])
    assert summaries[0] == summaries[1], f'{label}: stdout/file summaries differ'
    summary = summaries[0]
    assert summary['connects'] == summary['active'] == summary['socket_active'] == 2, summary
    assert summary['closes'] == summary['socket_closes'] == summary['listens'] == summary['binds'] == 0, summary
    assert summary['observation_errors'] == summary['sqlite_dropped'] == 0, summary
    assert not summary['log_failed'] and not summary['stdout_failed'], summary
    assert summary['sqlite']['observed'] == summary['sqlite']['persisted'] == 2, summary
    assert not summary['sqlite']['failed'], summary
    assert summary['domain_mode'] == 'pcap', summary
    health = summary['pcap']
    assert health['offline'] and health['state'] == 'complete' and not health['unhealthy'], health
    assert health['packets'] == 1 and health['mappings'] == health['delivered'] == health['drained'] == mappings, health
    assert health['mapping_lost'] == 0, health
    with sqlite3.connect(database) as connection:
        counts = connection.execute('SELECT event,COUNT(*) FROM events GROUP BY event').fetchall()
        assert counts == [('connect', 2)], (label, counts)
        durable = connection.execute('SELECT pid,proto,local_ip,local_port,remote_ip,remote_port,domain,domain_source FROM events').fetchall()
        assert {(row[2], row[3], row[4], row[5]) for row in durable} == expected_endpoints, (label, durable)
        assert all(row[0] == holder.pid and row[1] == 'tcp' and row[6:] == (expected_domain, expected_source)
                   for row in durable), (label, durable)
    receipt = {'label': label, 'binary': executable, 'binary_sha256': binary_hashes[executable],
               'capture': str(fixture), 'pcap_sha256': fixture_hash, 'expected_domain': expected_domain,
               'expected_source': expected_source, 'summary': summary, 'durable': durable, 'returncode': result.returncode}
    (root / f'{label}.receipt.json').write_text(json.dumps(receipt, indent=2))
    print(f'PASS {label}: two real TCP observations, domain={expected_domain}, source={expected_source}, mappings={mappings}', flush=True)
    return receipt

with (root / 'holder.stderr').open('w') as errors:
    holder = subprocess.Popen([sys.executable, '-u', '-c', holder_source, 'claude'],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, text=True)
    try:
        assert select.select([holder.stdout], [], [], 5)[0], 'high-port holder not ready'
        line = holder.stdout.readline()
        assert line, f'holder failed: {(root / "holder.stderr").read_text()}'
        ready = json.loads(line)
        assert ready['pid'] == holder.pid and all(endpoint[1] > 1024 for endpoint in [ready['local'], ready['remote']]), ready
        (root / 'holder-ready.json').write_text(json.dumps(ready, indent=2))
        receipts = []
        for label in ['valid-edns', 'truncated-authority', 'truncated-additional', 'edns-badvers']:
            hostname, message = response(label)
            fixture, fixture_hash = capture(label, message)
            valid = label == 'valid-edns'
            receipts.append(observe('candidate-' + label, binary, fixture, fixture_hash,
                                    hostname if valid else 'unknown', 'dns' if valid else None, int(valid)))
            if baseline:
                receipts.append(observe('baseline-' + label, baseline, fixture, fixture_hash, hostname, 'dns', 1))
        (root / 'summary.json').write_text(json.dumps({'binary_hashes': binary_hashes, 'cases': receipts}, indent=2))
        print('PASS DNS section validation across stdout/file/SQLite; malformed/error responses never fabricate a hostname', flush=True)
    finally:
        if holder.stdin is not None:
            holder.stdin.close()
        try:
            holder.wait(timeout=5)
        except subprocess.TimeoutExpired:
            holder.kill()
            holder.wait(timeout=5)
PY

e2e_section "Offline capture inputs survive conflicting log and SQLite paths"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "offline input/log protection failed; inspect retained fixtures"
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time

binary = str(Path(sys.argv[1]).resolve())
root = Path(tempfile.mkdtemp(prefix='pcap-log-protection-', dir=sys.argv[2]))
print(f'retained input/log protection fixtures={root}', flush=True)

# A current, regular Ethernet pcap with one DNS response. No live capture,
# privileged interface, external DNS server or traffic generator is required.
hostname = 'log-protection.fixture.test'
name = b''.join(bytes([len(label)]) + label.encode('ascii') for label in hostname.split('.')) + b'\0'
dns = (struct.pack('!HHHHHH', 1, 0x8180, 1, 1, 0, 0) + name
       + struct.pack('!HH', 1, 1) + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 3600, 4)
       + socket.inet_aton('127.0.0.1'))
udp = struct.pack('!HHHH', 53, 53000, 8 + len(dns), 0) + dns
ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0x4000, 64, 17, 0,
                 socket.inet_aton('192.0.2.53'), socket.inet_aton('127.0.0.1'))
frame = bytes(12) + b'\x08\x00' + ip + udp
now = time.time()
seconds = int(now)
capture_bytes = (struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
                 + struct.pack('<IIII', seconds, int((now - seconds) * 1_000_000), len(frame), len(frame))
                 + frame)
capture = root / 'input.pcap'
capture.write_bytes(capture_bytes)
symbolic = root / 'input.symlink'
symbolic.symlink_to(capture.name)
hard = root / 'input.hardlink'
os.link(capture, hard)

def run_case(label, mode, input_value, witness, destination, target_pid):
    before = witness.read_bytes()
    arguments = [binary, '--no-config', *mode, '--once', '--no-dns', '--json', '--no-banner',
                 '--no-sqlite', '--no-descendants', '--pid', str(target_pid),
                 '--log-file', str(destination), '--log-format', 'json']
    environment = dict(os.environ, RANO_PCAP_FILE=input_value)
    result = subprocess.run(arguments, env=environment, capture_output=True, text=True, timeout=30)
    (root / f'{label}.stdout.jsonl').write_text(result.stdout)
    (root / f'{label}.stderr').write_text(result.stderr)
    after = witness.read_bytes()
    receipt = {
        'label': label, 'arguments': arguments, 'RANO_PCAP_FILE': input_value,
        'returncode': result.returncode,
        'input_sha256_before': hashlib.sha256(before).hexdigest(),
        'input_sha256_after': hashlib.sha256(after).hexdigest(),
    }
    (root / f'{label}.receipt.json').write_text(json.dumps(receipt, indent=2))
    assert after == before, f'{label}: monitor mutated its offline input; receipt={receipt}'
    return result

def refused(label, mode, input_value, witness, destination):
    result = run_case(label, mode, input_value, witness, destination, os.getpid())
    assert result.returncode != 0, f'{label}: conflicting log was accepted'
    assert 'offline pcap input' in result.stderr, f'{label}: wrong refusal: {result.stderr}'
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert any(row.get('type') == 'error' for row in records), f'{label}: missing JSON error'
    assert not any('summary' in row for row in records), f'{label}: misleading successful session'
    print(f'PASS {label}: refused before appending; source bytes unchanged', flush=True)

for mode_name, mode in [('flag', ['--pcap']), ('domain-mode', ['--domain-mode', 'pcap'])]:
    for alias_name, destination in [('exact', capture), ('symlink', symbolic), ('hardlink', hard)]:
        refused(f'{mode_name}-{alias_name}', mode, str(capture), capture, destination)
for alias_name, source in [('source-symlink', symbolic), ('source-hardlink', hard)]:
    refused(alias_name, ['--pcap'], str(source), capture, capture)
refused('trimmed-input', ['--domain-mode', 'pcap'], f' \t{capture}\n ', capture, hard)

# A failed libpcap open must not remove protection when the requested pcap mode
# degrades to PTR/unresolved names before the log writer starts.
invalid = root / 'invalid.pcap'
invalid.write_bytes(b'not a pcap file\x00preserve these exact bytes\n')
refused('invalid-input-fallback', ['--pcap'], str(invalid), invalid, invalid)

# SQLite may truncate a hard-linked WAL or SHM file and remove any of its
# journal files during ordinary startup/recovery. Use a saved, closed archive
# so even the no-log case exercises the real monitor's SQLite startup path.
for suffix in ['', '-wal', '-shm', '-journal']:
    for alias in ['direct', 'symlink', 'hardlink']:
        case = root / ('database' + suffix + '-' + alias)
        case.mkdir()
        database = case / 'history.sqlite'
        with sqlite3.connect(database) as seed:
            seed.execute('PRAGMA journal_mode=WAL').fetchone()
            seed.execute('CREATE TABLE witness(value)')
        seed.close()
        artifact = Path(str(database) + suffix)
        if suffix:
            artifact.write_bytes(capture_bytes)
        source = artifact
        if alias != 'direct':
            source = case / 'input.pcap'
            if alias == 'hardlink':
                os.link(artifact, source)
            else:
                source.symlink_to(artifact.name)
        before = {p: p.read_bytes() for p in [source, artifact, database]}
        result = subprocess.run([binary, '--no-config', '--pcap', '--once', '--no-dns',
                                 '--json', '--no-banner', '--sqlite', str(database),
                                 '--no-descendants', '--pid', str(os.getpid())],
                                env=dict(os.environ, RANO_PCAP_FILE=str(source)),
                                capture_output=True, text=True, timeout=30)
        assert result.returncode != 0 and 'offline pcap input' in result.stderr, (case, result)
        records = list(map(json.loads, result.stdout.splitlines()))
        assert any(r.get('type') == 'error' for r in records) and all('summary' not in r for r in records)
        assert all(path.read_bytes() == original for path, original in before.items()), case
print('PASS SQLite database, WAL, SHM and rollback-journal conflicts preserve every input byte', flush=True)

holder_source = '''import json,os,socket,sys
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
client=socket.create_connection(listener.getsockname());accepted,_=listener.accept()
print(json.dumps({'pid':os.getpid(),'port':listener.getsockname()[1]}),flush=True)
sys.stdin.read(1)
'''
with (root / 'holder.stderr').open('w') as holder_errors:
    holder = subprocess.Popen([sys.executable, '-u', '-c', holder_source, 'claude'],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=holder_errors, text=True)
    try:
        assert select.select([holder.stdout], [], [], 5)[0], 'positive-control socket holder not ready'
        ready = json.loads(holder.stdout.readline())
        assert ready['pid'] == holder.pid and ready['port'] > 0, 'invalid socket readiness'
        (root / 'holder-ready.json').write_text(json.dumps(ready))
        separate_log = root / 'input.pcap.jsonl'
        result = run_case('separate-log', ['--domain-mode', 'pcap'], f' \t{capture}\n ',
                          capture, separate_log, holder.pid)
        assert result.returncode == 0, f'separate-log: monitor failed: {result.stderr}'
        records = [json.loads(line) for line in result.stdout.splitlines()]
        logged = [json.loads(line) for line in separate_log.read_text().splitlines()]
        summaries = [row['summary'] for row in records if 'summary' in row]
        file_summaries = [row['summary'] for row in logged if 'summary' in row]
        assert len(summaries) == len(file_summaries) == 1, 'positive control needs both final summaries'
        summary = summaries[0]
        assert summary == file_summaries[0], 'stdout/file summaries disagree'
        assert summary['connects'] == summary['active'] == 2, 'held TCP endpoints were not observed'
        assert summary['observation_errors'] == 0 and not summary['log_failed'], 'positive control degraded'
        assert summary['domain_mode'] == 'pcap', 'positive control requires pcap-enabled replay'
        health = summary['pcap']
        assert health['offline'] and health['state'] == 'complete' and not health['unhealthy'], health
        assert health['packets'] == health['mappings'] == health['delivered'] == health['drained'] == 1, health
        expected = None
        for sink_name, rows in [('stdout', records), ('file', logged)]:
            connects = [row for row in rows if row.get('event') == 'connect']
            assert len(connects) == 2, f'{sink_name}: missing real socket observations'
            assert all(row['pid'] == holder.pid and row['proto'] == 'tcp'
                       and row['domain'] == hostname and row['domain_source'] == 'dns'
                       for row in connects), f'{sink_name}: wrong target or replay attribution'
            endpoints = {(row['local'], row['remote']) for row in connects}
            assert len(endpoints) == 2, f'{sink_name}: duplicate endpoint instead of both TCP ends'
            assert any(remote.endswith(f":{ready['port']}") for _, remote in endpoints), 'listener endpoint absent'
            if expected is None:
                expected = endpoints
            else:
                assert endpoints == expected, 'file log changed observed endpoints'
        assert capture.read_bytes() == capture_bytes, 'positive control changed source capture'
        print('PASS separate-log: ready TCP endpoints, replay provenance and matching JSON summaries; source unchanged', flush=True)
    finally:
        if holder.stdin is not None:
            holder.stdin.close()
        try:
            holder.wait(timeout=5)
        except subprocess.TimeoutExpired:
            holder.kill()
            holder.wait(timeout=5)
PY

e2e_section "Observed DNS history survives cache expiry without attributing new sockets"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "observed DNS retention failed; inspect retained fixtures"
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time

binary = str(Path(sys.argv[1]).resolve())
root = Path(tempfile.mkdtemp(prefix='pcap-dns-retention-', dir=sys.argv[2]))
hostname = 'retained.history.test'
print(f'retained DNS history fixtures={root}', flush=True)

def capture(path):
    name = b''.join(bytes([len(label)]) + label.encode() for label in hostname.split('.')) + b'\0'
    dns = (struct.pack('!HHHHHH', 1, 0x8180, 1, 1, 0, 0) + name + struct.pack('!HH', 1, 1)
           + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 2, 4) + socket.inet_aton('127.0.0.1'))
    udp = struct.pack('!HHHH', 53, 53000, 8 + len(dns), 0) + dns
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0x4000, 64, 17, 0,
                     socket.inet_aton('192.0.2.53'), socket.inet_aton('127.0.0.1'))
    frame = bytes(12) + b'\x08\x00' + ip + udp
    now = time.time()
    path.write_bytes(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
                     + struct.pack('<IIII', int(now), int((now - int(now)) * 1_000_000), len(frame), len(frame))
                     + frame)

def metadata(row):
    return json.loads(row.get('ownership_json', '{}'))

for ptr_enabled in (False, True):
    label = 'ptr-enabled' if ptr_enabled else 'no-ptr'
    directory = root / label
    directory.mkdir()
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    sockets = [listener]

    def pairs():
        client = socket.create_connection(listener.getsockname())
        server, _ = listener.accept()
        first = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        second = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        first.bind(('127.0.0.1', 0))
        second.bind(('127.0.0.1', 0))
        first.connect(second.getsockname())
        second.connect(first.getsockname())
        endpoints = [client, server, first, second]
        sockets.extend(endpoints)
        return endpoints

    original_sockets = pairs()
    original_inodes = {sock.fileno(): os.readlink(f'/proc/self/fd/{sock.fileno()}') for sock in original_sockets}
    fixture = directory / 'dns-ttl2.pcap'
    capture(fixture)
    database = directory / 'history.sqlite'
    stdout = directory / 'stdout.jsonl'
    stderr = directory / 'stderr'
    file_log = directory / 'file.jsonl'
    command = [binary, '--no-config', '--no-descendants', '--pattern', '_dns_retention_fixture_',
               '--pid', str(os.getpid()), '--json', '--no-banner', '--pcap',
               '--interval-ms', '50', '--stats-interval-ms', '0', '--db-flush-ms', '20',
               '--sqlite', str(database), '--log-file', str(file_log), '--log-format', 'json']
    if not ptr_enabled:
        command.append('--no-dns')

    def records():
        text = stdout.read_text()
        return [json.loads(line) for line in text[:text.rfind('\n') + 1].splitlines()]

    def wait_for(predicate, description):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            current = records()
            if predicate(current):
                return current
            assert process.poll() is None, (label, description, process.returncode, stderr.read_text())
            time.sleep(0.025)
        raise AssertionError((label, description, 'deadline', current))

    with stdout.open('w') as output, stderr.open('w') as errors:
        process = subprocess.Popen(command, stdout=output, stderr=errors,
                                   env=dict(os.environ, RANO_PCAP_FILE=str(fixture)))
        try:
            current = wait_for(lambda rows: len([row for row in rows if row.get('event') == 'connect']) == 4,
                               'initial TCP and UDP observations')
            openings = [row for row in current if row.get('event') == 'connect']
            assert all(row['domain'] == hostname and row.get('domain_source') == 'dns' for row in openings), (label, openings)
            original = {metadata(row)['observation_id']: metadata(row)['domain_evidence'] for row in openings}
            tcp_ids = {metadata(row)['observation_id'] for row in openings if row['proto'] == 'tcp'}
            assert len(original) == 4 and len(tcp_ids) == 2
            current = wait_for(
                lambda rows: {metadata(row).get('observation_id') for row in rows
                              if row.get('event') == 'domain_update'
                              and metadata(row)['domain_evidence']['dns_candidate_count'] == 0} >= original.keys(),
                'observed DNS cache expiry')
            assert all(os.readlink(f'/proc/self/fd/{fd}') == inode for fd, inode in original_inodes.items()), 'socket generation changed'
            expired_updates = [row for row in current if row.get('event') == 'domain_update']
            assert all(row['domain'] == hostname and row.get('domain_source') == 'dns' for row in expired_updates), (label, 'expiry erased observed DNS', expired_updates)

            pairs()
            current = wait_for(lambda rows: len([row for row in rows if row.get('event') == 'connect']) == 8,
                               'new TCP and UDP observations after expiry')
            new_ids = {metadata(row)['observation_id'] for row in current if row.get('event') == 'connect'} - original.keys()
            assert len(new_ids) == 4
            if ptr_enabled:
                wait_for(lambda rows: {metadata(row).get('observation_id') for row in rows
                                      if row.get('domain_source') == 'ptr'} >= new_ids,
                         'new sockets receive independent PTR fallback')
            # Exercise close-time reconciliation for TCP and final shutdown
            # reconciliation for the still-held original UDP observations.
            for sock in original_sockets[:2]:
                sock.close()
            wait_for(lambda rows: {metadata(row).get('observation_id') for row in rows
                                   if row.get('event') == 'close'} >= tcp_ids,
                     'original TCP observations close')
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
            process.wait(timeout=15)
            for sock in sockets:
                sock.close()
    assert process.returncode == 0, (label, process.returncode, stderr.read_text())
    streams = [('stdout', records()), ('file', [json.loads(line) for line in file_log.read_text().splitlines()])]
    exported = subprocess.run([binary, 'export', '--sqlite', str(database), '--format', 'jsonl'],
                              capture_output=True, text=True, timeout=15)
    (directory / 'export.jsonl').write_text(exported.stdout)
    (directory / 'export.stderr').write_text(exported.stderr)
    assert exported.returncode == 0, exported.stderr
    streams.append(('SQLite/export', [json.loads(line) for line in exported.stdout.splitlines()]))
    for sink, rows in streams:
        old_rows = [row for row in rows if metadata(row).get('observation_id') in original]
        assert len([row for row in old_rows if row['event'] == 'connect']) == 4, (label, sink)
        assert len([row for row in old_rows if row['event'] == 'close']) == 2, (label, sink)
        for row in old_rows:
            assert row['domain'] == hostname and row.get('domain_source') == 'dns', (label, sink, row)
            evidence = metadata(row)['domain_evidence']
            observed = original[metadata(row)['observation_id']]
            assert all(evidence[key] == observed[key] for key in ('scope', 'captured_at', 'capture_kind')), (label, sink, evidence)
        new_rows = [row for row in rows if metadata(row).get('observation_id') in new_ids]
        assert len([row for row in new_rows if row['event'] == 'connect']) == 4, (label, sink)
        assert all(row.get('domain_source') != 'dns' and row['domain'] != hostname for row in new_rows), (label, sink, 'expired DNS reused')
    summary = next(row['summary'] for row in streams[0][1] if 'summary' in row)
    assert summary['connects'] == 8 and summary['closes'] == 2, summary
    assert summary['sqlite']['observed'] == summary['sqlite']['persisted'] == 10, summary
    assert summary['sqlite']['metadata_lost'] == 0 and not summary['sqlite']['failed'], summary
    assert summary['pcap']['state'] == 'complete' and not summary['pcap']['unhealthy'], summary
    report = subprocess.run([binary, 'report', '--latest', '--json', '--sqlite', str(database)],
                            capture_output=True, text=True, timeout=15)
    (directory / 'report.json').write_text(report.stdout)
    assert report.returncode == 0, report.stderr
    assert sum(row['events'] for row in json.loads(report.stdout)['top_domains'] if row['domain'] == hostname) == 6, (label, 'report lost observed DNS')
    print(f'PASS {label}: held TCP/UDP DNS survives TTL, close and shutdown in stdout/file/SQLite/export/report; new sockets never reuse it', flush=True)
PY

e2e_section "IPv4 capture evidence on mapped dual-stack sockets"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "mapped IPv4 attribution proof failed"
import json,os,pathlib,socket,sqlite3,struct,subprocess,sys,tempfile,time

binary=str(pathlib.Path(sys.argv[1]).resolve())
root=pathlib.Path(tempfile.mkdtemp(prefix='pcap-mapped-ipv4-',dir=sys.argv[2]))
print(f'retained mapped-address fixtures={root}',flush=True)
sockets=[]
def owned(family=socket.AF_INET,kind=socket.SOCK_STREAM):
    sock=socket.socket(family,kind);sockets.append(sock);return sock
def dns_packet(name,mapped=False):
    encoded=b''.join(bytes([len(label)])+label.encode('ascii') for label in name.split('.'))+b'\0'
    kind=28 if mapped else 1
    address=socket.inet_pton(socket.AF_INET6,'::ffff:127.0.0.1') if mapped else socket.inet_aton('127.0.0.1')
    dns=(struct.pack('!HHHHHH',1,0x8180,1,1,0,0)+encoded+struct.pack('!HH',kind,1)
         +b'\xc0\x0c'+struct.pack('!HHIH',kind,1,300,len(address))+address)
    udp=struct.pack('!HHHH',53,53000,8+len(dns),0)+dns
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),1,0x4000,64,17,0,
                   socket.inet_aton('192.0.2.53'),socket.inet_aton('127.0.0.1'))
    return bytes(12)+b'\x08\x00'+ip+udp
def capture(label,packets):
    path=root/f'{label}.pcap'
    with path.open('wb') as output:
        output.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for packet in packets:
            now=time.time();seconds=int(now)
            output.write(struct.pack('<IIII',seconds,int((now-seconds)*1000000),len(packet),len(packet)))
            output.write(packet)
    return path
def run(label,fixture,executable=binary):
    database=root/f'{label}.sqlite';file_log=root/f'{label}.file.jsonl'
    args=[executable,'--no-config','--pid',str(os.getpid()),'--no-descendants','--once',
          '--json','--no-banner','--no-dns','--include-udp','--pcap','--sqlite',str(database),
          '--log-file',str(file_log),'--log-format','json']
    result=subprocess.run(args,env=dict(os.environ,RANO_PCAP_FILE=str(fixture)),capture_output=True,text=True,timeout=30)
    (root/f'{label}.stdout.jsonl').write_text(result.stdout);(root/f'{label}.stderr').write_text(result.stderr)
    assert result.returncode==0,f'{label}: monitor failed: {result.stderr}'
    records=list(map(json.loads,result.stdout.splitlines()))
    summary=next(row['summary'] for row in records if 'summary' in row)
    health=summary['pcap']
    assert summary['domain_mode']=='pcap' and health['state']=='complete' and not health['unhealthy'],summary
    assert summary['connects']==summary['active']==summary['sqlite']['observed']==summary['sqlite']['persisted']==7,summary
    assert health['mappings']==health['delivered']==health['drained'] and health['mapping_lost']==0,health
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT COUNT(*) FROM events WHERE event='connect'").fetchone()[0]==7
    export=subprocess.run([executable,'export','--sqlite',str(database),'--format','jsonl'],capture_output=True,text=True,timeout=15)
    (root/f'{label}.export.jsonl').write_text(export.stdout);(root/f'{label}.export.stderr').write_text(export.stderr)
    assert export.returncode==0,f'{label}: export failed: {export.stderr}'
    logged=list(map(json.loads,file_log.read_text().splitlines()))
    assert next(row['summary'] for row in logged if 'summary' in row)==summary,'file summary disagrees'
    return [records,logged,list(map(json.loads,export.stdout.splitlines()))]
def connections(rows,exported=False):
    rows=[row for row in rows if row.get('event')=='connect']
    assert len(rows)==7 and all(row['pid']==os.getpid() for row in rows),'expected seven actual held endpoints'
    def remote(row):return row['remote_ip'] if exported else row['remote'].rsplit(':',1)[0]
    mapped=[row for row in rows if remote(row)=='::ffff:127.0.0.1']
    ipv4=[row for row in rows if remote(row)=='127.0.0.1']
    ipv6=[row for row in rows if remote(row)=='::1']
    assert len(mapped)==2 and {row['proto'] for row in mapped}=={'tcp','udp'},'dual-stack TCP/UDP fixture absent'
    assert len(ipv4)==3 and len(ipv6)==2,'native IPv4/IPv6 controls absent'
    return mapped,ipv4,ipv6
try:
    listener=owned();listener.bind(('127.0.0.1',0));listener.listen()
    native=owned();native.connect(listener.getsockname());accepted,_=listener.accept();sockets.append(accepted)
    mapped=owned(socket.AF_INET6);mapped.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0)
    mapped.connect(('::ffff:127.0.0.1',listener.getsockname()[1]));accepted,_=listener.accept();sockets.append(accepted)
    udp=owned(socket.AF_INET6,socket.SOCK_DGRAM);udp.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0)
    udp.connect(('::ffff:127.0.0.1',listener.getsockname()[1]))
    listener6=owned(socket.AF_INET6);listener6.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
    listener6.bind(('::1',0));listener6.listen()
    native6=owned(socket.AF_INET6);native6.connect(listener6.getsockname());accepted,_=listener6.accept();sockets.append(accepted)

    fixture=capture('ipv4-dns',[dns_packet('mapped.fixture.test')])
    for index,rows in enumerate(run('ipv4-dns',fixture)):
        mapped,ipv4,ipv6=connections(rows,index==2)
        assert all(row['domain']=='mapped.fixture.test' and row['domain_source']=='dns' for row in mapped+ipv4),'IPv4 DNS evidence was lost at the mapped socket boundary'
        assert all(row['domain']=='unknown' and not row.get('domain_source') for row in ipv6),'native IPv6 inherited unrelated IPv4 evidence'
    print('PASS real mapped IPv6 TCP/UDP sockets receive IPv4 DNS in stdout/file/SQLite export; native IPv6 remains unresolved',flush=True)

    baseline=os.environ.get('RANO_PCAP_MAPPED_BASELINE')
    if baseline:
        for index,rows in enumerate(run('baseline-ipv4-dns',fixture,baseline)):
            mapped,ipv4,ipv6=connections(rows,index==2)
            assert all(row['domain']=='unknown' and not row.get('domain_source') for row in mapped),'baseline did not reproduce mapped-socket evidence loss'
            assert all(row['domain']=='mapped.fixture.test' for row in ipv4),'baseline positive IPv4 control failed'
        print('PASS same-fixture baseline attributes native IPv4 but loses both mapped TCP/UDP sockets; candidate attributes all five IPv4 endpoints',flush=True)

    ambiguous=capture('ambiguous',[dns_packet('first.fixture.test'),dns_packet('second.fixture.test',mapped=True)])
    for index,rows in enumerate(run('ambiguous',ambiguous)):
        mapped,ipv4,ipv6=connections(rows,index==2)
        assert all(row['domain']=='unknown' and not row.get('domain_source') for row in mapped+ipv4+ipv6),'mixed A/mapped-AAAA evidence falsely became unique'
        for row in mapped+ipv4:
            evidence=json.loads(row['ownership_json'])['domain_evidence']
            assert evidence['dns_ambiguous'] and evidence['dns_candidate_count']==2,evidence
            assert evidence['dns_candidates']==['first.fixture.test','second.fixture.test'],evidence
    print('PASS mapped AAAA and native A candidates share one ambiguous DNS identity in stdout/file/durable export',flush=True)
finally:
    for sock in sockets:sock.close()
PY

# BEGIN LOOPBACK_RAW_LINK_REGRESSION
e2e_section "Loopback and raw-IP captures preserve real socket hostname evidence"
python3 - "${RANO}" "${RANO_PCAP_LINK_BASELINE:-}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "loopback/raw-IP capture proof failed; inspect retained fixtures"
import hashlib,json,os
from pathlib import Path
import select,socket,sqlite3,ssl,struct,subprocess,sys,tempfile,time

binary=str(Path(sys.argv[1]).resolve())
baseline=str(Path(sys.argv[2]).resolve()) if sys.argv[2] else None
root=Path(tempfile.mkdtemp(prefix='pcap-ip-links-',dir=sys.argv[3]))
print(f'retained loopback/raw-IP fixtures={root}',flush=True)
hashes={path:hashlib.sha256(Path(path).read_bytes()).hexdigest()
        for path in [binary,baseline] if path is not None}
holders={};ready={};results=[]
holder_source=r'''
import json,os,socket,sys
family=socket.AF_INET6 if sys.argv[1]=='v6' else socket.AF_INET
address='::1' if family==socket.AF_INET6 else '127.77.0.1'
listener=socket.socket(family);listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
if family==socket.AF_INET6:listener.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
listener.bind((address,0));listener.listen()
client=socket.socket(family);client.bind((address,0));client.connect(listener.getsockname())
peer,_=listener.accept()
client.sendall(b'held');assert peer.recv(4)==b'held'
peer.sendall(b'live');assert client.recv(4)==b'live'
print(json.dumps({'pid':os.getpid(),'address':address,'local':client.getsockname(),
                  'remote':client.getpeername()}),flush=True)
sys.stdin.read(1)
peer.close();client.close();listener.close()
'''

def wire_name(name):
    return b''.join(bytes([len(label)])+label.encode('ascii') for label in name.split('.'))+b'\0'

def ip_packet(family,protocol,payload):
    address=ready[family]['address']
    if family=='v4':
        # Exercise variable IPv4 IHL, including the loopback BPF port offsets.
        ip=struct.pack('!BBHHHBBH4s4s',0x46,0,24+len(payload),1,0x4000,64,protocol,0,
                       socket.inet_aton(address),socket.inet_aton(address))
        return ip+b'\x01'*4+payload
    # The port primitives alone cannot see through these extension headers.
    for extension in (60,0):
        payload=bytes([protocol,0])+bytes(6)+payload
        protocol=extension
    packed=socket.inet_pton(socket.AF_INET6,address)
    return struct.pack('!IHBB16s16s',6<<28,len(payload),protocol,64,packed,packed)+payload

def packets(family):
    address=ready[family]['address'];rtype=28 if family=='v6' else 1
    packed=socket.inet_pton(socket.AF_INET6 if family=='v6' else socket.AF_INET,address)
    name=f'dns-{family}.fixture.test'
    dns=(struct.pack('!HHHHHH',1,0x8180,1,1,0,0)+wire_name(name)+struct.pack('!HH',rtype,1)
         +b'\xc0\x0c'+struct.pack('!HHIH',rtype,1,300,len(packed))+packed)
    dns=ip_packet(family,17,struct.pack('!HHHH',53,53000,8+len(dns),0)+dns)
    output=ssl.MemoryBIO()
    session=ssl.create_default_context().wrap_bio(ssl.MemoryBIO(),output,
                                                 server_hostname=f'sni-{family}.fixture.test')
    try:session.do_handshake()
    except ssl.SSLWantReadError:pass
    hello=output.read();assert hello,'standard TLS implementation emitted no ClientHello'
    # The visible ClientHello deliberately belongs to a different tuple from
    # both real high-port sockets. It must be delivered without naming either.
    tcp=struct.pack('!HHIIBBHHH',ready[family]['local'][1],443,1,0,0x50,0x18,65535,0,0)+hello
    return [dns,ip_packet(family,6,tcp)]

def capture(label,link,frames,order='<'):
    path=root/f'{label}.pcap'
    with path.open('wb') as output:
        output.write(struct.pack(order+'IHHIIII',0xa1b2c3d4,2,4,0,0,65535,link))
        for frame in frames:
            now=time.time()-1;seconds=int(now);micros=int((now-seconds)*1_000_000)
            output.write(struct.pack(order+'IIII',seconds,micros,len(frame),len(frame)))
            output.write(frame)
    return path

def run(label,family,fixture,executable=binary,durable=False):
    args=[executable,'--no-config','--pid',str(ready[family]['pid']),'--no-descendants',
          '--no-udp','--once','--json','--no-banner','--stats-interval-ms','0','--no-dns','--pcap']
    if durable:
        args+=['--sqlite',str(root/f'{label}.sqlite'),'--log-file',str(root/f'{label}.file.jsonl'),
               '--log-format','json','--db-batch-size','1']
    else:args+=['--no-sqlite']
    result=subprocess.run(args,env=dict(os.environ,RANO_PCAP_FILE=str(fixture)),
                          capture_output=True,text=True,timeout=20)
    (root/f'{label}.stdout.jsonl').write_text(result.stdout)
    (root/f'{label}.stderr').write_text(result.stderr)
    assert result.returncode==0,f'{label}: {result.returncode}: {result.stderr}'
    rows=[json.loads(line) for line in result.stdout.splitlines()]
    summaries=[row['summary'] for row in rows if 'summary' in row]
    assert len(summaries)==1,f'{label}: missing final summary'
    summary=summaries[0]
    connects=[row for row in rows if row.get('event')=='connect']
    assert len(connects)==2 and summary['connects']==summary['active']==2 and summary['closes']==0,(label,summary,connects)
    endpoint=lambda value:(value.rsplit(':',1)[0],int(value.rsplit(':',1)[1]))
    assert {(endpoint(row['local']),endpoint(row['remote'])) for row in connects}==endpoint_pairs(family),(label,connects)
    assert all(row['pid']==ready[family]['pid'] and row['proto']=='tcp' for row in connects),(label,connects)
    return result,connects,summary

def endpoint_pairs(family):
    local=tuple(ready[family]['local'][:2]);remote=tuple(ready[family]['remote'][:2])
    return {(local,remote),(remote,local)}

def dns_rows(rows,family):
    actual=sorted((row.get('domain'),row.get('domain_source')) for row in rows)
    expected=[(f'dns-{family}.fixture.test','dns')]*2
    assert actual==expected,(actual,expected)
    for row in rows:
        ownership=json.loads(row['ownership_json'])
        assert ownership['pid']==ready[family]['pid'],ownership
        evidence=ownership['domain_evidence']
        assert evidence['capture_kind']=='offline' and evidence['captured_at'],evidence
        assert evidence['scope']=='host-ip' and not evidence['sni_ambiguous'],evidence
        assert evidence['dns_candidate_count']==1 and evidence['dns_candidates']==[expected[0][0]],evidence

def positive(label,family,fixture):
    _,connects,summary=run(label,family,fixture,durable=True)
    dns_rows(connects,family)
    health=summary['pcap']
    assert summary['domain_mode']=='pcap' and health['state']=='complete' and health['offline'],health
    assert health['packets']==health['mappings']==health['delivered']==health['drained']==2,health
    assert health['rejected_frames']==health['mapping_lost']==0 and not health['unhealthy'],health
    persistence=summary['sqlite']
    assert persistence['observed']==persistence['persisted']==2 and not persistence['failed'],persistence
    assert persistence['queue_lost']==persistence['write_lost']==persistence['metadata_lost']==0,persistence
    logged=[json.loads(line) for line in (root/f'{label}.file.jsonl').read_text().splitlines()]
    assert next(row['summary'] for row in logged if 'summary' in row)['pcap']==health
    logged=[row for row in logged if row.get('event')=='connect'];dns_rows(logged,family)
    with sqlite3.connect(root/f'{label}.sqlite') as conn:
        conn.row_factory=sqlite3.Row
        stored=[dict(row) for row in conn.execute("SELECT pid,proto,local_ip,local_port,remote_ip,remote_port,domain,domain_source,ownership_json FROM events WHERE event='connect'")]
        assert conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]==2
        assert {((row['local_ip'],row['local_port']),(row['remote_ip'],row['remote_port'])) for row in stored}==endpoint_pairs(family),stored
        assert all(row['pid']==ready[family]['pid'] and row['proto']=='tcp' for row in stored),stored
        assert conn.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        assert tuple(conn.execute('SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed FROM session_sqlite_outcomes').fetchone())==(2,2,0,0,0,0)
        assert json.loads(conn.execute('SELECT pcap_json FROM session_observation_outcomes').fetchone()[0])==health
    dns_rows(stored,family)
    identities=lambda rows:sorted(json.loads(row['ownership_json'])['observation_id'] for row in rows)
    assert identities(connects)==identities(logged)==identities(stored),label
    result={'label':label,'binary_sha256':hashes[binary],'summary':summary,'passed':True}
    if baseline:
        old,old_connects,old_summary=run('baseline-'+label,family,fixture,executable=baseline)
        assert 'unsupported pcap datalink' in old.stderr and old_summary['domain_mode']=='disabled',old.stderr
        assert all(row['domain']=='unknown' and not row.get('domain_source') for row in old_connects),old_connects
        result['baseline_sha256']=hashes[baseline];result['baseline_domain_mode']=old_summary['domain_mode']
    results.append(result)

try:
    for family in ['v4','v6']:
        holder=subprocess.Popen([sys.executable,'-u','-c',holder_source,family,'claude'],
                                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        holders[family]=holder
        assert select.select([holder.stdout],[],[],5)[0],f'{family}: socket holder did not become ready'
        line=holder.stdout.readline()
        assert line,f'{family}: socket holder failed: {holder.stderr.read()}'
        ready[family]=json.loads(line)
        assert ready[family]['pid']==holder.pid and all(ready[family][endpoint][1]>1024 for endpoint in ['local','remote'])
    wire={family:packets(family) for family in ready}
    if baseline:
        control=capture('baseline-ethernet-control',1,[bytes(12)+b'\x08\x00'+packet for packet in wire['v4']])
        _,connects,summary=run('baseline-ethernet-control','v4',control,executable=baseline)
        dns_rows(connects,'v4')
        assert summary['domain_mode']=='pcap' and summary['pcap']['mappings']==2,'baseline must contain working pcap support'
    for family,families in [('v4',[2]),('v6',[24,28,30])]:
        for af in families:
            for order,label in [('<','le'),('>','be')]:
                name=f'null-{family}-af{af}-{label}'
                positive(name,family,capture(name,0,[struct.pack(order+'I',af)+packet for packet in wire[family]],order))
            name=f'loop-{family}-af{af}'
            positive(name,family,capture(name,108,[struct.pack('!I',af)+packet for packet in wire[family]],'>' if family=='v6' else '<'))
        name=f'raw-{family}'
        positive(name,family,capture(name,101,wire[family]))
        name=f'raw-fixed-{family}'
        positive(name,family,capture(name,228 if family=='v4' else 229,wire[family]))

    # Well-formed inner DNS/SNI must not override a conflicting or unknown
    # encapsulation. Other negatives exercise short headers and IP truncation.
    negative=[
        ('null-unknown-family',0,'v4',[struct.pack('<I',7)+packet for packet in wire['v4']]),
        ('null-v4-family-v6-payload',0,'v6',[struct.pack('<I',2)+packet for packet in wire['v6']]),
        ('null-v6-family-v4-payload',0,'v4',[struct.pack('<I',30)+packet for packet in wire['v4']]),
        ('null-short-header',0,'v4',[b'\x02\x00\x00']),
        ('loop-wrong-byte-order',108,'v4',[struct.pack('<I',2)+packet for packet in wire['v4']]),
        ('loop-unknown-family',108,'v4',[struct.pack('!I',23)+packet for packet in wire['v4']]),
        ('loop-family-version-mismatch',108,'v6',[struct.pack('!I',2)+packet for packet in wire['v6']]),
        ('loop-short-header',108,'v4',[b'\0\0\0']),
        ('raw-unknown-version',101,'v4',[bytes([0x56])+packet[1:] for packet in wire['v4']]),
        ('raw-fixed-v4-wrong-version',228,'v6',wire['v6']),
        ('raw-fixed-v6-wrong-version',229,'v4',wire['v4']),
    ]
    for link,family,header in [(0,'v4',struct.pack('<I',2)),(108,'v6',struct.pack('!I',30)),
                               (101,'v4',b''),(228,'v4',b''),(229,'v6',b'')]:
        negative.append((f'truncated-ip-{link}',link,family,[header+packet[:-1] for packet in wire[family]]))
    for label,link,family,frames in negative:
        _,connects,summary=run(label,family,capture(label,link,frames))
        assert summary['domain_mode']=='pcap' and summary['pcap']['state']=='complete',summary
        assert summary['pcap']['mappings']==summary['pcap']['delivered']==summary['pcap']['drained']==0,summary
        assert not summary['pcap']['unhealthy'],summary
        assert all(row['domain']=='unknown' and not row.get('domain_source') for row in connects),(label,connects)
        results.append({'label':label,'binary_sha256':hashes[binary],'summary':summary,'passed':True})
    unknown=capture('unsupported-user0',147,wire['v4'])
    rejected,connects,summary=run('unsupported-user0','v4',unknown)
    assert 'unsupported pcap datalink' in rejected.stderr and summary['domain_mode']=='disabled',rejected.stderr
    assert all(row['domain']=='unknown' and not row.get('domain_source') for row in connects),connects
    (root/'results.json').write_text(json.dumps({'binaries':hashes,'holders':ready,'cases':results,
        'qualification':'real high-port DNS attribution and unmatched SNI delivery; real :443 association and native interfaces remain unqualified'},indent=2)+'\n')
    print('PASS actual libpcap NULL both byte orders/all BSD IPv6 families, LOOP, RAW and fixed IPv4/IPv6: real DNS attribution, unmatched SNI delivery without false socket attribution, selective options/extension filters, exact durable receipts and malformed/unsupported rejection',flush=True)
finally:
    for family,holder in holders.items():
        if holder.poll() is None:
            holder.stdin.write('\n');holder.stdin.flush()
            try:holder.wait(timeout=5)
            except subprocess.TimeoutExpired:holder.kill();holder.wait(timeout=5)
        (root/f'holder-{family}.stderr').write_text(holder.stderr.read())
        holder.stdin.close();holder.stdout.close();holder.stderr.close()
PY
# END LOOPBACK_RAW_LINK_REGRESSION

e2e_section "Actual libpcap replay, loss, frame and fallback checks"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "pcap attribution/health proof failed"
import json,os,pathlib,select,signal,socket,sqlite3,ssl,struct,subprocess,sys,tempfile,time
binary=str(pathlib.Path(sys.argv[1]).resolve());root=pathlib.Path(tempfile.mkdtemp(prefix='pcap-attribution-',dir=sys.argv[2]))
print(f'retained fixtures={root}',flush=True)
holder_code=r'''
import json,os,socket,sys
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
client=socket.create_connection(listener.getsockname());accepted,_=listener.accept()
print(json.dumps({'pid':os.getpid(),'port':listener.getsockname()[1]}),flush=True)
sys.stdin.read(1)
'''
holder=subprocess.Popen([sys.executable,'-u','-c',holder_code,'claude'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
assert select.select([holder.stdout],[],[],5)[0],'socket fixture never became ready'
ready=json.loads(holder.stdout.readline())
def dns_name(name):
    return b''.join(bytes([len(label)])+label.encode('ascii') for label in name.split('.'))+b'\0'
def dns_frame(dns):
    udp=struct.pack('!HHHH',53,53000,8+len(dns),0)+dns
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),1,0x4000,64,17,0,socket.inet_aton('8.8.8.8'),socket.inet_aton('127.0.0.1'))
    return bytes.fromhex('00112233445566778899aabb0800')+ip+udp
def dns_packet(name='fixture.test',answer='127.0.0.1',ttl=30):
    encoded=dns_name(name)
    dns=struct.pack('!HHHHHH',1,0x8180,1,1,0,0)+encoded+struct.pack('!HH',1,1)+b'\xc0\x0c'+struct.pack('!HHIH',1,1,ttl,4)+socket.inet_aton(answer)
    return dns_frame(dns)
def dns_answer_packet(question,records):
    dns=struct.pack('!HHHHHH',1,0x8180,1,len(records),0,0)+dns_name(question)+struct.pack('!HH',1,1)
    for owner,kind,ttl,data in records:
        dns+=dns_name(owner)+struct.pack('!HHIH',kind,1,ttl,len(data))+data
    return dns_frame(dns)
def ipv6_frame(transport,protocol,headers=(),tags=()):
    for kind in reversed(headers):
        size=24 if kind==51 else 8
        transport=bytes([protocol,4 if kind==51 else 0])+bytes(size-2)+transport
        protocol=kind
    ip=struct.pack('!IHBB16s16s',6<<28,len(transport),protocol,64,socket.inet_pton(socket.AF_INET6,'::1'),socket.inet_pton(socket.AF_INET6,'::1'))
    ethernet=bytes(12)+b''.join(struct.pack('!HH',tag,100) for tag in tags)+bytes.fromhex('86dd')
    return ethernet+ip+transport
def cooked_frame(ethernet,link):
    protocol=struct.unpack('!H',ethernet[12:14])[0]
    if link==113:
        header=struct.pack('!HHH8sH',0,1,6,bytes(8),protocol)
    elif link==276:
        header=struct.pack('!HHIHBB8s',protocol,0,7,1,0,6,bytes(8))
    else:raise AssertionError(f'unsupported cooked fixture type {link}')
    return header+ethernet[14:]
def tls_frame(payload,ipv6=False,headers=()):
    tcp=struct.pack('!HHIIBBHHH',40001,443,1,0,0x50,0x18,65535,0,0)+payload
    if ipv6:return ipv6_frame(tcp,6,headers)
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(tcp),1,0x4000,64,6,0,socket.inet_aton('127.0.0.1'),socket.inet_aton('127.0.0.1'))
    return bytes.fromhex('00112233445566778899aabb0800')+ip+tcp
def standard_client_hello(name):
    output=ssl.MemoryBIO();session=ssl.create_default_context().wrap_bio(ssl.MemoryBIO(),output,server_hostname=name)
    try:session.do_handshake()
    except ssl.SSLWantReadError:pass
    return output.read()
def client_hello_extensions(hello):
    body=hello[9:9+int.from_bytes(hello[6:9],'big')]
    pos=34;pos+=1+body[pos]
    pos+=2+int.from_bytes(body[pos:pos+2],'big')
    pos+=1+body[pos]
    length=int.from_bytes(body[pos:pos+2],'big');start=pos+2
    assert start+length==len(body),'standard TLS fixture has unexpected extension framing'
    return body[:pos],body[start:]
def replace_client_hello_extensions(hello,extensions,tail=b''):
    prefix,_=client_hello_extensions(hello)
    body=prefix+struct.pack('!H',len(extensions))+extensions+tail
    return hello[:3]+struct.pack('!H',len(body)+4)+b'\x01'+len(body).to_bytes(3,'big')+body
def capture(name,packets,link=1,tail=b'',age=0):
    path=root/name
    with path.open('wb') as output:
        output.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,link))
        for packet in packets:
            now=time.time()-age;seconds=int(now);micros=int((now-seconds)*1000000)
            output.write(struct.pack('<IIII',seconds,micros,len(packet),len(packet)));output.write(packet)
        output.write(tail)
    return path
def run(label,arguments,fixture=None,success=True,live_target=True,ptr=False,executable=binary):
    env=dict(os.environ);env.pop('RANO_PCAP_FILE',None)
    if fixture is not None:env['RANO_PCAP_FILE']=str(fixture)
    args=[executable,'--no-config','--no-descendants','--json','--no-banner','--stats-interval-ms','0','--pcap',*arguments]
    if ptr:args+=['--interval-ms','50']
    else:args.append('--once')
    if not ptr:args.append('--no-dns')
    args+=['--pid',str(ready['pid'])] if live_target else ['--pattern','nonexistent-pcap-fixture-root']
    if ptr:
        with open(root/f'{label}.live.jsonl','w') as output,open(root/f'{label}.live.stderr','w') as errors:
            process=subprocess.Popen(args,stdout=output,stderr=errors,env=env)
            try:
                deadline=time.monotonic()+10
                while time.monotonic()<deadline:
                    rows=[json.loads(line) for line in (root/f'{label}.live.jsonl').read_text().splitlines()]
                    if len([row for row in rows if row.get('event')=='domain_update' and row.get('domain_source')=='ptr'])==2:break
                    assert process.poll() is None,'PTR monitor exited before late attribution'
                    time.sleep(.05)
                else:raise AssertionError('both held endpoints never received late PTR attribution')
            finally:
                if process.poll() is None:process.send_signal(signal.SIGTERM)
                process.wait(timeout=20)
        result=subprocess.CompletedProcess(args,process.returncode,(root/f'{label}.live.jsonl').read_text(),(root/f'{label}.live.stderr').read_text())
    else:result=subprocess.run(args,capture_output=True,text=True,env=env,timeout=30)
    (root/f'{label}.stdout.jsonl').write_text(result.stdout);(root/f'{label}.stderr').write_text(result.stderr)
    assert (result.returncode==0)==success,f'{label}: status={result.returncode}; stderr={result.stderr}'
    records=list(map(json.loads,result.stdout.splitlines()));summary=next(row['summary'] for row in records if 'summary' in row)
    return result,records,summary
try:
    database=root/'dns.sqlite';file_log=root/'dns.file.jsonl'
    result,records,summary=run('dns',['--sqlite',str(database),'--log-file',str(file_log),'--log-format','json'],capture('dns.pcap',[dns_packet()]))
    assert summary['domain_mode']=='pcap' and 'pcap' in summary,'this proof requires a pcap-enabled binary'
    connects=[row for row in records if row.get('event')=='connect']
    assert len(connects)==2 and all(row['domain']=='fixture.test' and row['domain_source']=='dns' for row in connects),'actual held endpoints did not receive DNS provenance'
    health=summary['pcap'];assert health['state']=='complete' and health['offline'] and health['mappings']==health['delivered']==health['drained']==1 and health['mapping_lost']==0 and not health['unhealthy'],'offline completion accounting incorrect'
    file_records=list(map(json.loads,file_log.read_text().splitlines()));assert next(row['summary'] for row in file_records if 'summary' in row)['pcap']==health,'file summary lost capture health'
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT COUNT(*) FROM events WHERE event='connect' AND domain='fixture.test' AND domain_source='dns'").fetchone()[0]==2,'SQLite lost actual attributed endpoints'
    export=subprocess.run([binary,'export','--sqlite',str(database),'--format','jsonl'],capture_output=True,text=True,timeout=10)
    (root/'dns.export.jsonl').write_text(export.stdout);(root/'dns.export.stderr').write_text(export.stderr)
    assert export.returncode==0 and len(list(map(json.loads,export.stdout.splitlines())))==2,'attributed export failed'
    print('PASS ready dynamic held sockets: live JSON/file/SQLite/export retain fixture.test/dns and healthy offline EOF',flush=True)

    unrelated=dns_answer_packet('queried.test',[('other.test',1,300,socket.inet_aton('127.0.0.1'))])
    _,records,summary=run('unrelated-answer',['--no-sqlite'],capture('unrelated-answer.pcap',[unrelated]))
    connects=[row for row in records if row.get('event')=='connect']
    assert len(connects)==2 and all(row['domain']=='unknown' and 'domain_source' not in row for row in connects),'an unrelated answer RR was attributed to the queried hostname'
    assert summary['pcap']['mappings']==0 and not summary['pcap']['unhealthy'],'unrelated answer produced captured hostname evidence'

    def cname_packet(alias_ttl):
        return dns_answer_packet('Alias.Test',[
            ('CANONICAL.TEST',1,300,socket.inet_aton('127.0.0.1')),
            ('unrelated.test',1,300,socket.inet_aton('127.0.0.2')),
            ('middle.test',5,40,dns_name('canonical.test')),
            ('alias.test',5,alias_ttl,dns_name('MIDDLE.TEST')),
        ])
    alias_database=root/'cname.sqlite';alias_log=root/'cname.file.jsonl'
    _,records,summary=run('cname',['--sqlite',str(alias_database),'--log-file',str(alias_log),'--log-format','json'],capture('cname.pcap',[cname_packet(30)]))
    connects=[row for row in records if row.get('event')=='connect']
    assert len(connects)==2 and all(row['domain']=='alias.test' and row['domain_source']=='dns' for row in connects),'unordered mixed-case CNAME chain failed to identify the requested alias'
    assert summary['pcap']['mappings']==summary['pcap']['drained']==1,'unrelated RR polluted the CNAME address set'
    file_connects=[row for row in map(json.loads,alias_log.read_text().splitlines()) if row.get('event')=='connect']
    assert len(file_connects)==2 and all(row['domain']=='alias.test' and row['domain_source']=='dns' for row in file_connects),'file log lost CNAME attribution'
    with sqlite3.connect(alias_database) as conn:
        assert conn.execute("SELECT COUNT(*) FROM events WHERE event='connect' AND domain='alias.test' AND domain_source='dns'").fetchone()[0]==2,'SQLite lost owner-qualified CNAME evidence'
    for label,ttl,age in [('expired-cname',1,3),('zero-ttl-cname',0,0)]:
        _,records,summary=run(label,['--no-sqlite'],capture(f'{label}.pcap',[cname_packet(ttl)],age=age))
        connects=[row for row in records if row.get('event')=='connect']
        assert len(connects)==2 and all(row['domain']=='unknown' and 'domain_source' not in row for row in connects),f'{label} outlived its alias despite the longer address TTL'
    print('PASS actual libpcap DNS RR ownership, unordered CNAME chains, file/SQLite attribution and shortest-link/zero-TTL expiry',flush=True)

    for index,tags in enumerate([(0x8100,),(0x88a8,),(0x9100,),(0x88a8,0x8100),(0x8100,0x9100)]):
        packet=dns_packet();tagged=packet[:12]+b''.join(struct.pack('!HH',tag,100+position) for position,tag in enumerate(tags))+packet[12:]
        _,records,summary=run(f'vlan-{index}',['--no-sqlite'],capture(f'vlan-{index}.pcap',[tagged]))
        connects=[row for row in records if row.get('event')=='connect']
        assert summary['pcap']['mappings']==summary['pcap']['drained']==1 and len(connects)==2 and all(row['domain']=='fixture.test' and row['domain_source']=='dns' for row in connects),f'supported VLAN tags {tags} were filtered out before parsing'
    print('PASS actual libpcap filter admits supported single/stacked802.1Q/802.1ad/9100 VLAN DNS frames',flush=True)

    for link in (113,276):
        for variant in ('ipv4','ipv4-vlan','ipv6-extensions','ipv6-stacked'):
            packet=dns_packet()
            if variant=='ipv4-vlan':
                packet=packet[:12]+struct.pack('!HH',0x8100,100)+packet[12:]
            elif variant.startswith('ipv6'):
                tags=(0x88a8,0x8100) if variant=='ipv6-stacked' else ()
                packet=ipv6_frame(packet[34:],17,(0,60),tags)
            label=f'cooked-{link}-{variant}'
            database=root/f'{label}.sqlite';file_log=root/f'{label}.file.jsonl'
            _,records,summary=run(label,['--sqlite',str(database),'--log-file',str(file_log),'--log-format','json'],capture(f'{label}.pcap',[cooked_frame(packet,link)],link=link))
            connects=[row for row in records if row.get('event')=='connect']
            assert summary['domain_mode']=='pcap' and len(connects)==2 and all(row['domain']=='fixture.test' and row['domain_source']=='dns' for row in connects),f'{label}: cooked DNS did not attribute both held endpoints'
            health=summary['pcap']
            assert health['state']=='complete' and health['offline'] and health['packets']==health['mappings']==health['delivered']==health['drained']==1 and not health['unhealthy'],f'{label}: cooked capture health is incomplete'
            file_records=list(map(json.loads,file_log.read_text().splitlines()))
            assert next(row['summary'] for row in file_records if 'summary' in row)['pcap']==health,f'{label}: file summary lost cooked capture health'
            assert len([row for row in file_records if row.get('event')=='connect' and row.get('domain')=='fixture.test' and row.get('domain_source')=='dns'])==2,f'{label}: file log lost cooked DNS evidence'
            with sqlite3.connect(database) as conn:
                assert conn.execute("SELECT COUNT(*) FROM events WHERE event='connect' AND domain='fixture.test' AND domain_source='dns'").fetchone()[0]==2,f'{label}: SQLite lost cooked DNS evidence'
    print('PASS real libpcap SLL/SLL2 IPv4, IPv6 extension and VLAN replay attributes held sockets with healthy JSON/file/SQLite evidence',flush=True)

    extension_fixture=None
    for index,(headers,tags) in enumerate([
        ((),()),((0,),()),((43,),()),((44,),()),((51,),()),((60,),()),
        ((0,43,60),(0x8100,)),((0,51,60),(0x88a8,0x8100)),
    ]):
        fixture=capture(f'ipv6-extensions-{index}.pcap',[ipv6_frame(dns_packet()[34:],17,headers,tags)])
        _,records,summary=run(f'ipv6-extensions-{index}',['--no-sqlite'],fixture)
        connects=[row for row in records if row.get('event')=='connect']
        health=summary['pcap']
        assert health['packets']==health['mappings']==health['delivered']==health['drained']==1 and not health['unhealthy'],f'IPv6 chain {headers}, tags {tags} never reached the DNS parser'
        assert len(connects)==2 and all(row['domain']=='fixture.test' and row['domain_source']=='dns' for row in connects),'IPv6-transport DNS did not attribute both real held socket endpoints'
        if headers==(0,):extension_fixture=fixture
    dns=dns_packet()[42:]
    tcp_dns=struct.pack('!HHIIBBHHH',53,53000,1,0,0x50,0x18,65535,0,0)+struct.pack('!H',len(dns))+dns
    _,records,summary=run('ipv6-tcp-dns',['--no-sqlite'],capture('ipv6-tcp-dns.pcap',[ipv6_frame(tcp_dns,6,(0,60))]))
    assert summary['pcap']['mappings']==1 and len([row for row in records if row.get('event')=='connect' and row['domain']=='fixture.test'])==2,'extended-header TCP DNS was filtered or lost'
    print('PASS real libpcap IPv6 UDP/TCP DNS through supported extension headers, chained headers and VLANs attributes both held endpoints',flush=True)

    other_port=struct.pack('!HH',40000,40001)+dns_packet()[38:]
    fragment=bytearray(ipv6_frame(dns_packet()[34:],17,(44,)));fragment[56:58]=struct.pack('!H',1)
    def malformed_ah(size):
        return ipv6_frame(bytes([17,size//4-2])+bytes(size-2)+dns_packet()[34:],51)
    for label,packet,expected_packets in [
        ('ipv6-other-port',ipv6_frame(other_port,17),0),
        ('ipv6-extended-other-port',ipv6_frame(other_port,17,(0,60)),1),
        ('ipv6-partial-fragment',bytes(fragment),1),
        ('ipv6-deep-extensions',ipv6_frame(dns_packet()[34:],17,(60,)*11),1),
        ('ipv6-truncated',ipv6_frame(dns_packet()[34:],17,(0,))[:-1],1),
        ('ipv6-unsupported-header',ipv6_frame(dns_packet()[34:],50),0),
        ('ipv6-ah-missing-fixed-fields',malformed_ah(8),1),
        ('ipv6-ah-unaligned',malformed_ah(12),1),
    ]:
        _,records,summary=run(label,['--no-sqlite'],capture(f'{label}.pcap',[packet]))
        assert summary['pcap']['packets']==expected_packets and summary['pcap']['mappings']==0,f'{label} bypassed capture/parser scope'
        connects=[row for row in records if row.get('event')=='connect']
        assert len(connects)==2 and all(row['domain']=='unknown' for row in connects),f'{label} invented hostname evidence'
    print('PASS IPv6 wider admission cannot turn unrelated ports, partial/truncated frames, excessive chains or unsupported headers into hostname evidence',flush=True)

    hello=standard_client_hello('complete.audit.test');_,extensions=client_hello_extensions(hello)
    pos=0;sni=None
    while pos<len(extensions):
        kind,length=struct.unpack_from('!HH',extensions,pos)
        if kind==0:sni=extensions[pos:pos+4+length]
        pos+=4+length
    assert sni is not None,'standard TLS fixture did not contain SNI'
    duplicate_name=sni[6:]+sni[6:]
    duplicate_list=struct.pack('!HHH',0,2+len(duplicate_name),len(duplicate_name))+duplicate_name
    malformed_hellos={
        'duplicate-sni-extension':replace_client_hello_extensions(hello,extensions+sni),
        'duplicate-sni-name':replace_client_hello_extensions(hello,duplicate_list),
        'truncated-later-extension':replace_client_hello_extensions(hello,extensions+b'\x00\x10\x00'),
        'trailing-handshake-byte':replace_client_hello_extensions(hello,extensions,b'\x00'),
    }
    for label,packet in [('valid-standard-tls',tls_frame(hello)),('ipv6-extended-standard-tls',tls_frame(hello,True,(0,60)))]:
        _,_,summary=run(label,['--no-sqlite'],capture(f'{label}.pcap',[packet]))
        assert summary['pcap']['mappings']==summary['pcap']['drained']==1,'standard TLS ClientHello was not parsed into one flow mapping'
    malformed_fixture=None
    for label,malformed in malformed_hellos.items():
        fixture=capture(f'{label}.pcap',[tls_frame(malformed)])
        _,_,summary=run(label,['--no-sqlite'],fixture)
        assert summary['pcap']['packets']==1 and summary['pcap']['mappings']==0,f'{label} supplied a misleading SNI mapping'
        if label=='duplicate-sni-extension':malformed_fixture=fixture
    print('PASS independently generated standard TLS ClientHello maps through IPv4/extended IPv6; duplicate SNI/names and malformed trailing framing produce no mappings',flush=True)

    capture_baseline=os.environ.get('RANO_PCAP_CAPTURE_BASELINE')
    if capture_baseline:
        _,old_records,old_summary=run('baseline-ipv6-extension',['--no-sqlite'],extension_fixture,executable=capture_baseline)
        assert old_summary['pcap']['packets']==old_summary['pcap']['mappings']==0,'declared baseline did not reproduce IPv6 filter loss'
        old_connects=[row for row in old_records if row.get('event')=='connect']
        assert len(old_connects)==2 and all(row['domain']=='unknown' for row in old_connects),'baseline negative lacked actual socket observations'
        _,_,old_summary=run('baseline-malformed-tls',['--no-sqlite'],malformed_fixture,executable=capture_baseline)
        assert old_summary['pcap']['packets']==old_summary['pcap']['mappings']==1,'declared baseline did not reproduce malformed SNI acceptance'
        print('PASS same-fixture compiled baseline loses extended-header DNS and accepts malformed duplicate SNI; candidate reverses both outcomes',flush=True)

    ambiguous=capture('ambiguous-dns.pcap',[dns_packet('a.fixture.test'),dns_packet('b.fixture.test')])
    _,records,_=run('ambiguous-dns',['--no-sqlite'],ambiguous)
    connects=[row for row in records if row.get('event')=='connect']
    assert len(connects)==2 and all(row['domain']=='unknown' and 'domain_source' not in row for row in connects),'host-global ambiguity became a process-specific hostname'
    assert all(json.loads(row['ownership_json'])['domain_evidence']['dns_ambiguous'] and json.loads(row['ownership_json'])['domain_evidence']['dns_candidates']==['a.fixture.test','b.fixture.test'] for row in connects),'DNS candidates or scope lost'
    expected_ptr=socket.getnameinfo(('127.0.0.1',443),socket.NI_NAMEREQD)[0]
    _,records,ptr_summary=run('ambiguous-dns-ptr',['--no-sqlite'],ambiguous,ptr=True)
    connects=[row for row in records if row.get('event')=='connect']
    updates=[row for row in records if row.get('event')=='domain_update']
    assert len(connects)==2 and all(row['domain']=='unknown' and 'domain_source' not in row for row in connects),'initial poll waited on PTR'
    assert len(updates)==2 and all(row['domain']==expected_ptr and row['domain_source']=='ptr' and json.loads(row['ownership_json'])['domain_evidence']['scope']=='reverse-ip' and json.loads(row['ownership_json'])['domain_evidence']['dns_ambiguous'] for row in updates),'late PTR fallback erased ambiguity or claimed DNS provenance'
    assert ptr_summary['connects']==2 and ptr_summary['closes']==0 and ptr_summary['ptr']['requested']==ptr_summary['ptr']['completed']==1,'late resolution duplicated socket events or PTR requests'
    for label,fixture in [('expired-dns',capture('expired-dns.pcap',[dns_packet(ttl=1)],age=2)),('zero-ttl-dns',capture('zero-ttl-dns.pcap',[dns_packet(ttl=0)])),('future-dns',capture('future-dns.pcap',[dns_packet()],age=-60))]:
        _,records,_=run(label,['--no-sqlite'],fixture)
        connects=[row for row in records if row.get('event')=='connect']
        assert len(connects)==2 and all(row['domain']=='unknown' and 'domain_source' not in row for row in connects),f'{label} supplied untrustworthy cached evidence'
    print('PASS actual captured DNS multi-name ambiguity, independently resolved PTR fallback, observed short/zero TTL and future-time refusal',flush=True)

    # Capacity eviction must not turn a partially forgotten DNS candidate set
    # into unique hostname proof. Reinsert once, then repeat the eviction cycle.
    for count in [102,203]:
        label=f'dns-pressure-{count}'
        pressure=capture(f'{label}.pcap',[dns_packet(f'alias-{index}.fixture.test') for index in range(count)])
        database=root/f'{label}.sqlite';file_log=root/f'{label}.file.jsonl'
        _,records,summary=run(label,['--pcap-cache-max','100','--sqlite',str(database),'--log-file',str(file_log),'--log-format','json'],pressure)
        health=summary['pcap']
        assert health['mappings']==health['delivered']==health['drained']==count and not health['unhealthy'],f'{label}: incomplete capture cannot prove cache eviction behavior'
        assert summary['connects']==2 and summary['closes']==0 and summary['sqlite']['persisted']==2,summary
        live=[row for row in records if row.get('event')=='connect']
        logged=[row for row in map(json.loads,file_log.read_text().splitlines()) if row.get('event')=='connect']
        with sqlite3.connect(database) as connection:
            connection.row_factory=sqlite3.Row
            stored=[dict(row) for row in connection.execute("SELECT domain,domain_source,ownership_json FROM events WHERE event='connect'")]
        exported=subprocess.run([binary,'export','--sqlite',str(database),'--format','jsonl'],capture_output=True,text=True,timeout=10)
        (root/f'{label}.export.jsonl').write_text(exported.stdout)
        (root/f'{label}.export.stderr').write_text(exported.stderr)
        assert exported.returncode==0,exported.stderr
        for sink,rows in [('live',live),('file',logged),('sqlite',stored),('export',list(map(json.loads,exported.stdout.splitlines())))]:
            assert len(rows)==2,(label,sink,rows)
            for row in rows:
                assert row['domain']=='unknown' and not row.get('domain_source'),f'{label}/{sink}: forgotten DNS names became unique proof: {row}'
                evidence=json.loads(row['ownership_json'])['domain_evidence']
                assert evidence['dns_incomplete'] and evidence['dns_candidate_count']==1,evidence
                assert evidence['dns_candidates']==[f'alias-{count-1}.fixture.test'],evidence
        baseline=os.environ.get('RANO_DNS_CACHE_BASELINE')
        if baseline:
            _,old_records,old_summary=run(f'baseline-{label}',['--pcap-cache-max','100','--no-sqlite'],pressure,executable=baseline)
            old_connects=[row for row in old_records if row.get('event')=='connect']
            assert old_summary['pcap']['mappings']==count and not old_summary['pcap']['unhealthy'],old_summary
            assert len(old_connects)==2 and all(row['domain']==f'alias-{count-1}.fixture.test' and row.get('domain_source')=='dns' for row in old_connects),'declared baseline did not reproduce false uniqueness after DNS eviction'
    print('PASS cache pressure and repeated eviction preserve incomplete DNS evidence across live/file/SQLite/export without false hostname attribution',flush=True)

    large=capture('large-3001.pcap',[dns_packet(answer=f'10.0.{index//256}.{index%256}') for index in range(3000)]+[dns_packet()])
    _,records,summary=run('large-replay',['--no-sqlite'],large)
    health=summary['pcap'];assert health['mappings']==health['delivered']==health['drained']==3001 and health['mapping_lost']==0 and health['state']=='complete' and not health['unhealthy'],'large replay silently discarded mappings'
    assert len([row for row in records if row.get('event')=='connect' and row['domain']=='fixture.test'])==2,'large replay broke positive attribution'
    print('PASS actual libpcap3001-mapping --once replay exceeds1000 queue capacity with zero loss',flush=True)
    baseline=os.environ.get('RANO_PCAP_BASELINE')
    if baseline:
        env=dict(os.environ,RANO_PCAP_FILE=str(large))
        old=subprocess.run([baseline,'--no-config','--pid',str(ready['pid']),'--no-descendants','--once','--json','--no-banner','--no-dns','--no-sqlite','--pcap'],capture_output=True,text=True,env=env,timeout=30)
        (root/'baseline-large.stdout.jsonl').write_text(old.stdout);(root/'baseline-large.stderr').write_text(old.stderr)
        old_connects=[row for row in map(json.loads,old.stdout.splitlines()) if row.get('event')=='connect']
        assert old.returncode==0 and len(old_connects)==2 and all(row['domain']!='fixture.test' for row in old_connects),'baseline failed to reproduce the dropped tail mapping'
        print('PASS declared baseline executes same3001-packet replay and misses the last relevant mapping; candidate retains it',flush=True)

    for label,fixture,expected in [
        ('unsupported-link',capture('unsupported-user0.pcap',[dns_packet()[14:]],147),'unsupported pcap datalink'),
        ('missing-file',root/'missing.pcap','pcap file metadata failed')]:
        result,_,summary=run(label,['--no-sqlite'],fixture)
        assert expected in result.stderr and summary['domain_mode']=='disabled','startup refusal did not report honest fallback'
    result,_,summary=run('missing-interface',['--no-sqlite','--pcap-interface','rano-nonexistent-interface'])
    assert 'not found' in result.stderr and summary['domain_mode']=='disabled','missing interface was silent'
    broken=capture('truncated.pcap',[dns_packet()],tail=b'\x01\x02\x03')
    result,records,summary=run('runtime-read-error',['--no-sqlite'],broken,False)
    assert summary['pcap']['state']=='failed' and summary['pcap']['error'] and summary['domain_mode']=='disabled','fatal libpcap read error did not degrade visibly'
    assert 'pcap capture degraded' in result.stderr and len([row for row in records if row.get('event')=='connect'])==2,'fatal capture error hid valid socket observations'
    print('PASS unsupported user-defined link, absent file/interface, real truncated-dump read failure and continuing valid socket observations',flush=True)

    # The ordinary unprivileged process must retain the original permission
    # warning and PTR fallback behavior; select no targets to isolate capture.
    env=dict(os.environ);env.pop('RANO_PCAP_FILE',None)
    prefix=[]
    if os.geteuid()==0:prefix=['sudo','-n','-u','nobody']
    result=subprocess.run([*prefix,binary,'--no-config','--pattern','nonexistent-pcap-fixture-root','--once','--json','--no-banner','--no-sqlite','--pcap'],capture_output=True,text=True,env=env,timeout=20)
    (root/'permission.stdout.jsonl').write_text(result.stdout);(root/'permission.stderr').write_text(result.stderr)
    summary=next(row['summary'] for row in map(json.loads,result.stdout.splitlines()) if 'summary' in row)
    assert result.returncode==0 and summary['domain_mode']=='ptr' and 'pcap capture unavailable' in result.stderr and 'elevated privileges' in result.stderr,'permission warning/PTR fallback regression'
    print('PASS actual unprivileged permission warning and PTR fallback',flush=True)

    # A private network namespace keeps the live DNS fixture isolated from host
    # services. The actual libpcap worker must survive an idle interval first.
    live_helper=root/'live-idle.py'
    live_helper.write_text(r'''
import datetime,json,os,pathlib,signal,socket,sqlite3,struct,subprocess,sys,time
binary=sys.argv[1];root=pathlib.Path(sys.argv[2]);subprocess.run(['ip','link','set','lo','up'],check=True)
listener=socket.socket();listener.bind(('127.0.0.1',443));listener.listen()
client=socket.create_connection(listener.getsockname());accepted,_=listener.accept()
dns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);dns.bind(('127.0.0.1',53))
request=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);request.bind(('127.0.0.1',0))
database=root/'live-idle.sqlite';stdout=open(root/'live-idle.stdout.jsonl','w');stderr=open(root/'live-idle.stderr','w')
monitor=subprocess.Popen([binary,'--no-config','--pid',str(os.getpid()),'--no-descendants','--no-udp','--no-dns','--no-banner','--json','--pcap','--pcap-interface','lo','--interval-ms','25','--sqlite',str(database)],stdout=stdout,stderr=stderr)
try:
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        assert monitor.poll() is None,'monitor exited before idle capture proof'
        try:
            with sqlite3.connect(database,timeout=1) as conn:count=conn.execute("SELECT COUNT(*) FROM events WHERE event='connect'").fetchone()[0]
        except sqlite3.OperationalError:count=0
        if count==2:break
        time.sleep(.05)
    assert count==2,'held TCP endpoints were not persisted'
    time.sleep(.35)
    name=b'\x04idle\x07fixture\x04test\0'
    payload=struct.pack('!HHHHHH',1,0x8180,1,1,0,0)+name+struct.pack('!HH',1,1)+b'\xc0\x0c'+struct.pack('!HHIH',1,1,30,4)+socket.inet_aton('127.0.0.1')
    sent=datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00','Z')
    for _ in range(5):dns.sendto(payload,request.getsockname());time.sleep(.1)
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        assert monitor.poll() is None,'monitor died during actual DNS capture'
        with sqlite3.connect(database,timeout=1) as conn:poll=conn.execute('SELECT last_poll_ts FROM sessions').fetchone()[0]
        if poll and datetime.datetime.fromisoformat(poll.replace('Z','+00:00'))>datetime.datetime.fromisoformat(sent.replace('Z','+00:00'))+datetime.timedelta(seconds=1):break
        time.sleep(.05)
    else:raise AssertionError('monitor did not keep polling after actual DNS response')
    monitor.send_signal(signal.SIGTERM);assert monitor.wait(timeout=15)==0,'live capture did not finalize healthy'
    stdout.close();stderr.close()
    summary=next(row['summary'] for row in map(json.loads,(root/'live-idle.stdout.jsonl').read_text().splitlines()) if 'summary' in row)
    health=summary['pcap']
    assert summary['domain_mode']=='pcap' and health['state']=='stopped' and not health['offline'] and health['idle_polls']>0,'worker did not survive idle timeouts'
    assert health['mappings']==health['delivered']==health['drained']>=5 and health['mapping_lost']==0 and not health['unhealthy'],'actual delayed DNS mappings were lost or never captured'
    assert summary['connects']==2 and summary['sqlite']['persisted']==summary['sqlite']['observed']==2,'capture metadata invented socket connections'
    print('PASS actual isolated libpcap live idle -> five delayed DNS responses -> healthy shutdown, two real endpoint rows',flush=True)
finally:
    if monitor.poll() is None:
        monitor.send_signal(signal.SIGTERM)
        try:monitor.wait(timeout=15)
        except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
    stdout.close();stderr.close();request.close();dns.close();accepted.close();client.close();listener.close()
''')
    env=dict(os.environ);env.pop('RANO_PCAP_FILE',None)
    live=subprocess.run(['sudo','-n','unshare','-n','--',sys.executable,str(live_helper),binary,str(root),'claude'],capture_output=True,text=True,env=env,timeout=50)
    (root/'live-helper.stdout').write_text(live.stdout);(root/'live-helper.stderr').write_text(live.stderr)
    assert live.returncode==0,f'isolated real live capture failed: {live.stdout} {live.stderr}'
    print(live.stdout,flush=True)

    flow_helper=root/'flow-attribution.py'
    flow_helper.write_text(r'''
import json,os,pathlib,signal,socket,sqlite3,ssl,struct,subprocess,sys,time
binary=sys.argv[1];root=pathlib.Path(sys.argv[2]);baseline=sys.argv[3]
subprocess.run(['ip','link','set','lo','up'],check=True)
listener=socket.socket();listener.bind(('127.0.0.1',443));listener.listen()
clients=[];servers=[]
for _ in range(2):
    client=socket.socket();client.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);client.connect(listener.getsockname());server,_=listener.accept()
    clients.append(client);servers.append(server)
ports=[client.getsockname()[1] for client in clients];names=['a.audit.test','b.audit.test']
env=dict(os.environ);env.pop('RANO_PCAP_FILE',None)
def hello(name):
    output=ssl.MemoryBIO();session=ssl.create_default_context().wrap_bio(ssl.MemoryBIO(),output,server_hostname=name)
    try:session.do_handshake()
    except ssl.SSLWantReadError:pass
    return output.read()
def frame(port,name):
    payload=hello(name);tcp=struct.pack('!HHIIBBHHH',port,443,1,0,0x50,0x18,65535,0,0)+payload
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(tcp),1,0x4000,64,6,0,socket.inet_aton('127.0.0.1'),socket.inet_aton('127.0.0.1'))
    return bytes.fromhex('00112233445566778899aabb0800')+ip+tcp
def capture(label,entries,age=0):
    path=root/f'{label}.pcap'
    with path.open('wb') as output:
        output.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for port,name in entries:
            packet=frame(port,name);now=time.time()-age;seconds=int(now);micros=int((now-seconds)*1000000)
            output.write(struct.pack('<IIII',seconds,micros,len(packet),len(packet)));output.write(packet)
    return path
def replay(label,fixture,executable=binary):
    result=subprocess.run([executable,'--no-config','--pid',str(os.getpid()),'--no-descendants','--once','--json','--no-banner','--no-dns','--no-sqlite','--pcap'],env=dict(env,RANO_PCAP_FILE=str(fixture)),capture_output=True,text=True,timeout=30)
    (root/f'{label}.stdout.jsonl').write_text(result.stdout);(root/f'{label}.stderr').write_text(result.stderr)
    assert result.returncode==0,f'{label}: {result.stderr}'
    records=list(map(json.loads,result.stdout.splitlines()));outbound=[row for row in records if row.get('event')=='connect' and row['remote']=='127.0.0.1:443']
    assert len(outbound)==2,'two actual held outbound endpoint tuples missing'
    return outbound
fixture=capture('two-flows',list(zip(ports,names)))
outbound=replay('two-flows',fixture)
expected=dict(zip(ports,names))
assert {int(row['local'].rsplit(':',1)[1]):row['domain'] for row in outbound}==expected,'remote-only cache conflated local ports'
assert all(row['domain_source']=='sni' and json.loads(row['ownership_json'])['domain_evidence']['scope']=='socket-tuple' and json.loads(row['ownership_json'])['domain_evidence']['capture_kind']=='offline' and json.loads(row['ownership_json'])['domain_evidence']['captured_at'] for row in outbound),'flow/capture provenance missing'
if baseline:
    old=replay('baseline-two-flows',fixture,baseline)
    assert all(row['domain']=='b.audit.test' for row in old),'baseline did not reproduce the declared same-server collision'
reversed_capture=capture('reversed-flow-order',list(zip(ports,names))[::-1])
assert {int(row['local'].rsplit(':',1)[1]):row['domain'] for row in replay('reversed-flow-order',reversed_capture)}==expected,'different-flow capture order changed attribution'
assert all(row['domain']=='unknown' for row in replay('expired-flow',capture('expired-flow',list(zip(ports,names)),601))),'expired replay resurrected SNI'
alien=next(port for port in range(1,65536) if port not in ports and port!=443)
assert all(row['domain']=='unknown' for row in replay('wrong-local-tuple',capture('wrong-local-tuple',[(alien,'wrong.audit.test')]))),'unrelated local port supplied a hostname'
print('PASS two actual held local ports/stdTLS ClientHello fixtures, reversed order, expired and wrong-tuple controls; offline scope explicit',flush=True)

udp_sockets=[]
try:
    for client in clients:
        udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        udp.bind(client.getsockname());udp.connect(client.getpeername());udp_sockets.append(udp)
    database=root/'transport-tuples.sqlite';file_log=root/'transport-tuples.file.jsonl'
    fixture=capture('transport-tuples',list(zip(ports,names)))
    result=subprocess.run([binary,'--no-config','--pid',str(os.getpid()),'--no-descendants','--once','--json','--no-banner','--no-dns','--include-udp','--pcap','--sqlite',str(database),'--log-file',str(file_log),'--log-format','json'],env=dict(env,RANO_PCAP_FILE=str(fixture)),capture_output=True,text=True,timeout=30)
    (root/'transport-tuples.stdout.jsonl').write_text(result.stdout);(root/'transport-tuples.stderr').write_text(result.stderr)
    assert result.returncode==0,f'transport tuple replay failed: {result.stderr}'
    records=list(map(json.loads,result.stdout.splitlines()));summary=next(row['summary'] for row in records if 'summary' in row)
    for source in [records,list(map(json.loads,file_log.read_text().splitlines()))]:
        outbound=[row for row in source if row.get('event')=='connect' and row['remote']=='127.0.0.1:443']
        tcp=[row for row in outbound if row['proto']=='tcp'];udp=[row for row in outbound if row['proto']=='udp']
        assert len(tcp)==len(udp)==2,'TCP and UDP did not expose the same two real endpoint tuples'
        assert {row['local'] for row in tcp}=={row['local'] for row in udp},'transport collision fixture did not share the complete endpoints'
        assert {int(row['local'].rsplit(':',1)[1]):row['domain'] for row in tcp}==expected and all(row['domain_source']=='sni' for row in tcp),'UDP lookup invalidated TCP SNI evidence'
        assert all(row['domain']=='unknown' and 'domain_source' not in row for row in udp),'connected UDP inherited TCP TLS evidence'
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT COUNT(*) FROM events WHERE proto='udp' AND domain='unknown' AND domain_source IS NULL").fetchone()[0]==2,'durable UDP observations inherited TCP SNI'
        assert conn.execute("SELECT local_port,domain FROM events WHERE proto='tcp' AND remote_port=443 AND domain_source='sni' ORDER BY local_port").fetchall()==sorted(expected.items()),'durable TCP SNI was invalidated by UDP'
    assert summary['connects']==summary['sqlite']['observed']==summary['sqlite']['persisted']==6,'protocol attribution changed endpoint counts'
    print('PASS actual TCP/UDP identical endpoint tuples: per-TCP SNI retained, UDP unresolved, live/file/SQLite agree on six observations',flush=True)
finally:
    for udp in udp_sockets:udp.close()

mapped_client=socket.socket(socket.AF_INET6);mapped_server=None
try:
    mapped_client.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0)
    mapped_client.connect(('::ffff:127.0.0.1',443));mapped_server,_=listener.accept()
    mapped_port=mapped_client.getsockname()[1]
    mapped_expected={**expected,mapped_port:'mapped.audit.test'}
    fixture=capture('mapped-sni',list(mapped_expected.items()))
    mapped_database=root/'mapped-sni.sqlite';mapped_log=root/'mapped-sni.file.jsonl'
    result=subprocess.run([binary,'--no-config','--pid',str(os.getpid()),'--no-descendants','--once','--json','--no-banner','--no-dns','--no-udp','--pcap','--sqlite',str(mapped_database),'--log-file',str(mapped_log),'--log-format','json'],env=dict(env,RANO_PCAP_FILE=str(fixture)),capture_output=True,text=True,timeout=30)
    (root/'mapped-sni.stdout.jsonl').write_text(result.stdout);(root/'mapped-sni.stderr').write_text(result.stderr)
    assert result.returncode==0,f'mapped SNI replay failed: {result.stderr}'
    for source in [list(map(json.loads,result.stdout.splitlines())),list(map(json.loads,mapped_log.read_text().splitlines()))]:
        outbound=[row for row in source if row.get('event')=='connect' and row['remote'].rsplit(':',1)[1]=='443']
        assert len(outbound)==3,'native and mapped TLS endpoints were not all observed'
        assert {int(row['local'].rsplit(':',1)[1]):row['domain'] for row in outbound}==mapped_expected,'mapped socket lost or borrowed same-server SNI'
        assert all(row['domain_source']=='sni' and json.loads(row['ownership_json'])['domain_evidence']['scope']=='socket-tuple' for row in outbound),'mapped TLS provenance changed'
        mapped_row=next(row for row in outbound if int(row['local'].rsplit(':',1)[1])==mapped_port)
        assert mapped_row['local'].startswith('::ffff:127.0.0.1:') and mapped_row['remote']=='::ffff:127.0.0.1:443','correlation rewrote original proc endpoint addresses'
        summary=next(row['summary'] for row in source if 'summary' in row)
        assert summary['connects']==summary['sqlite']['observed']==summary['sqlite']['persisted']==6,'mapped attribution changed connection counts'
    with sqlite3.connect(mapped_database) as conn:
        assert conn.execute("SELECT local_port,domain FROM events WHERE remote_port=443 AND domain_source='sni' ORDER BY local_port").fetchall()==sorted(mapped_expected.items()),'durable mapped SNI evidence missing'
    print('PASS actual mapped dual-stack TLS socket shares IPv4 wire evidence; three same-server flows keep independent SNI in stdout/file/SQLite and preserve original addresses',flush=True)
finally:
    mapped_client.close()
    if mapped_server is not None:mapped_server.close()

database=root/'late-flow.sqlite';file_log=root/'late-flow.file.jsonl';stdout=open(root/'late-flow.stdout.jsonl','w');stderr=open(root/'late-flow.stderr','w')
monitor=subprocess.Popen([binary,'--no-config','--pid',str(os.getpid()),'--no-descendants','--no-udp','--no-dns','--no-banner','--json','--pcap','--pcap-interface','lo','--interval-ms','25','--sqlite',str(database),'--log-file',str(file_log),'--log-format','json'],env=env,stdout=stdout,stderr=stderr)
def rows():
    with sqlite3.connect(database,timeout=5) as conn:
        return conn.execute("SELECT local_port,domain,domain_source,ownership_json,observation_id FROM events WHERE event='connect' AND remote_port=443 ORDER BY id").fetchall()
def await_rows(predicate,label):
    deadline=time.monotonic()+20;last=[]
    while time.monotonic()<deadline:
        assert monitor.poll() is None,f'monitor exited before {label}'
        try:last=rows()
        except sqlite3.OperationalError:last=[]
        if predicate(last):return last
        time.sleep(.05)
    raise AssertionError(f'no {label}: {last}')
try:
    initial=await_rows(lambda rows:len(rows)==2 and all(row[1]=='unknown' for row in rows),'initial unresolved observations')
    original_ids={row[0]:row[4] for row in initial};assert len(set(original_ids.values()))==2 and all(original_ids.values()),'socket observation IDs absent or duplicate'
    time.sleep(.3)
    for client,name in zip(clients,names):client.sendall(hello(name))
    corrected=await_rows(lambda rows:len(rows)==2 and {row[0]:row[1] for row in rows}==expected and all(row[2]=='sni' for row in rows),'late exact-flow SNI')
    assert {row[0]:row[4] for row in corrected}==original_ids,'late association replaced the original observations'
    assert all(json.loads(row[3])['domain_evidence']['capture_kind']=='live' for row in corrected),'real wire observations mislabeled as replay'
    old_port=ports[0]
    clients[0].setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0));servers[0].setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
    clients[0].close();servers[0].close()
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        with sqlite3.connect(database,timeout=5) as conn:closed=conn.execute("SELECT COUNT(*) FROM events WHERE event='close'").fetchone()[0]
        if closed==2:break
        assert monitor.poll() is None;time.sleep(.05)
    assert closed==2,'old physical endpoints were not observed closing before tuple reuse'
    new_client=socket.socket();new_client.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);new_client.bind(('127.0.0.1',old_port));new_client.connect(listener.getsockname());new_server,_=listener.accept();clients[0]=new_client;servers[0]=new_server
    reused=await_rows(lambda rows:len(rows)==3 and rows[-1][0]==old_port and rows[-1][1]=='unknown','unresolved reused tuple')
    assert reused[-1][4]!=original_ids[old_port],'reused tuple inherited an old observation ID'
    new_client.sendall(hello('next.audit.test'))
    reused=await_rows(lambda rows:len(rows)==3 and rows[-1][1]=='next.audit.test' and rows[-1][2]=='sni','new capture on reused tuple')
    assert next(row for row in reused if row[4]==original_ids[old_port])[1]=='a.audit.test','new capture rewrote the closed original observation'
    monitor.send_signal(signal.SIGTERM);assert monitor.wait(timeout=15)==0,'late flow monitor failed to finalize'
    stdout.close();stderr.close()
    records=list(map(json.loads,(root/'late-flow.stdout.jsonl').read_text().splitlines()));summary=next(row['summary'] for row in records if 'summary' in row)
    assert summary['connects']==6 and summary['closes']==2 and summary['per_provider']=={'anthropic':6},'hostname corrections inflated endpoint/provider counters'
    assert summary['sqlite']['observed']==summary['sqlite']['persisted']==8 and summary['sqlite']['metadata_lost']==0 and not summary['sqlite']['failed'],'durable event denominator changed or correction lost'
    with sqlite3.connect(database) as conn:assert conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]==8,'hostname metadata became extra network rows'
    updates=[row for row in records if row.get('event')=='domain_update'];assert len(updates)==3 and all(row['domain_source']=='sni' for row in updates),'late corrections were not observable separately'
    file_records=list(map(json.loads,file_log.read_text().splitlines()));assert len([row for row in file_records if row.get('event')=='domain_update'])==3,'file log lost corrections'
    for command,args in [('export',['--format','jsonl']),('report',['--latest','--json']),('status',['--format','{total}|{anthropic}|{active}|{state}'])]:
        result=subprocess.run([binary,command,'--sqlite',str(database),*args],capture_output=True,text=True,timeout=15)
        (root/f'late-flow.{command}.stdout').write_text(result.stdout);(root/f'late-flow.{command}.stderr').write_text(result.stderr)
        assert result.returncode==0,f'{command} failed after live correction: {result.stderr}'
        if command=='export':assert len(list(map(json.loads,result.stdout.splitlines())))==8 and 'next.audit.test' in result.stdout,'export lost corrected history'
        elif command=='report':
            report=json.loads(result.stdout);assert report['summary']['connects']==6 and report['summary']['closes']==2 and 'next.audit.test' in result.stdout,'report inflated counts or lost corrected provenance'
        else:assert result.stdout.strip()=='6|6|0|ended','status inflated history or claimed finalized activity'
    print('PASS real delayed stdTLS ClientHello per flow, separate live/file corrections, actual closed/reused tuple, preserved old history, exact6 connects/2 closes/8 durable rows and report/export/status',flush=True)

    # A fresh monitor has no earlier capture cache. Force the real SQLite
    # correction to fail while its original endpoint rows still persist.
    fault_db=root/'hostname-fault.sqlite';stdout=open(root/'hostname-fault.stdout.jsonl','w');stderr=open(root/'hostname-fault.stderr','w')
    monitor=subprocess.Popen([binary,'--no-config','--pid',str(os.getpid()),'--no-descendants','--no-udp','--no-dns','--no-banner','--json','--pcap','--pcap-interface','lo','--interval-ms','25','--sqlite',str(fault_db)],env=env,stdout=stdout,stderr=stderr)
    deadline=time.monotonic()+20;count=0
    while time.monotonic()<deadline:
        assert monitor.poll() is None,'fault monitor exited before positive observations'
        try:
            with sqlite3.connect(fault_db,timeout=5) as conn:count=conn.execute("SELECT COUNT(*) FROM events WHERE event='connect'").fetchone()[0]
        except sqlite3.OperationalError:count=0
        if count==4:break
        time.sleep(.05)
    assert count==4,'fault fixture never persisted four real held endpoints'
    with sqlite3.connect(fault_db) as conn:
        conn.execute("CREATE TRIGGER reject_hostname BEFORE UPDATE OF domain ON events WHEN NEW.domain_source='sni' BEGIN SELECT RAISE(ABORT,'forced live hostname correction failure'); END;")
    clients[0].sendall(hello('failed.audit.test'))
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        assert monitor.poll() is None,'fault monitor exited before graceful accounting'
        if 'forced live hostname correction failure' in (root/'hostname-fault.stderr').read_text():break
        time.sleep(.05)
    else:raise AssertionError('real hostname write failure was not observable')
    monitor.send_signal(signal.SIGTERM);assert monitor.wait(timeout=15)==1,'metadata failure returned success'
    stdout.close();stderr.close()
    records=list(map(json.loads,(root/'hostname-fault.stdout.jsonl').read_text().splitlines()));summary=next(row['summary'] for row in records if 'summary' in row)
    outcome=summary['sqlite'];assert outcome['observed']==outcome['persisted']==4 and outcome['queue_lost']==outcome['write_lost']==0 and outcome['metadata_lost']==1 and outcome['failed'],'correction loss hid behind a healthy event denominator'
    assert summary['connects']==4 and summary['closes']==0,'failed metadata invented network events'
    with sqlite3.connect(fault_db) as conn:
        assert conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]==4 and conn.execute("SELECT COUNT(*) FROM events WHERE domain='unknown'").fetchone()[0]==4,'rejected correction corrupted original observations'
    print('PASS real late ClientHello + SQLite UPDATE abort: nonzero exit, metadata_lost1, preserved4 actual durable endpoint rows',flush=True)
finally:
    if monitor.poll() is None:
        monitor.send_signal(signal.SIGTERM)
        try:monitor.wait(timeout=15)
        except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
    stdout.close();stderr.close()
    for client in clients:client.close()
    for server in servers:server.close()
    listener.close()
''')
    flow_result=subprocess.run(['sudo','-n','unshare','-n','--',sys.executable,str(flow_helper),binary,str(root),os.environ.get('RANO_PCAP_BASELINE',''),'claude'],capture_output=True,text=True,env=env,timeout=100)
    (root/'flow-helper.stdout').write_text(flow_result.stdout);(root/'flow-helper.stderr').write_text(flow_result.stderr)
    assert flow_result.returncode==0,f'flow attribution proof failed: {flow_result.stdout} {flow_result.stderr}'
    print(flow_result.stdout,flush=True)
finally:
    if holder.poll() is None:holder.stdin.write('x');holder.stdin.flush();holder.wait(timeout=5)
PY

e2e_section "Closing and shutdown reconcile capture inside the observed socket interval"
/usr/bin/python3 - "$RANO" "$E2E_OUTPUT_DIR" <<'PY' || e2e_fail "capture close/shutdown reconciliation failed; inspect retained fixtures"
import os, pathlib, subprocess, sys, tempfile

binary = str(pathlib.Path(sys.argv[1]).resolve())
root = pathlib.Path(tempfile.mkdtemp(prefix='capture-final-', dir=sys.argv[2]))
print(f'retained fixtures={root}', flush=True)
helper = root / 'capture-final.py'
helper.write_text(r'''
import datetime, hashlib, json, os, pathlib, signal, socket, sqlite3, ssl, struct, subprocess, sys, time

binary = sys.argv[1]; root = pathlib.Path(sys.argv[2]); baseline = sys.argv[3]
subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
environment = dict(os.environ); environment.pop('RANO_PCAP_FILE', None)

def walltime():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def epoch(timestamp):
    return datetime.datetime.fromisoformat(timestamp.replace('Z', '+00:00')).timestamp()

def client_hello(hostname):
    output = ssl.MemoryBIO()
    session = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), output, server_hostname=hostname)
    try: session.do_handshake()
    except ssl.SSLWantReadError: pass
    return output.read()

def dns_response(hostname):
    name = b''.join(bytes([len(label)]) + label.encode('ascii') for label in hostname.split('.')) + b'\0'
    message = (struct.pack('!HHHHHH', 1, 0x8180, 1, 1, 0, 0) + name
               + struct.pack('!HH', 1, 1) + b'\xc0\x0c'
               + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton('127.0.0.1'))
    return struct.pack('!H', len(message)) + message

def exercise(executable, label, source, closing, observed, repaired):
    executable = str(pathlib.Path(executable).resolve(strict=True))
    case = root / label; case.mkdir()
    database = case / 'events.sqlite'; file_log = case / 'events.file.jsonl'
    output_path = case / 'stdout.jsonl'; error_path = case / 'stderr'
    hostname = label + '.fixture.test'; interval_ms = 3000
    listener = socket.socket(); listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(('127.0.0.1', 443 if source == 'sni' else 53)); listener.listen()
    command = [executable, '--no-config', '--pid', str(os.getpid()), '--no-descendants',
        '--no-udp', '--no-dns', '--no-alerts', '--no-banner', '--json', '--pcap',
        '--pcap-interface', 'lo', '--interval-ms', str(interval_ms), '--stats-interval-ms', '0',
        '--sqlite', str(database), '--log-file', str(file_log), '--log-format', 'json']
    receipt = {'command': command, 'pid': os.getpid(), 'expected_hostname': hostname,
        'source': source, 'closing': closing, 'captured_inside_observation': observed,
        'binary_sha256': hashlib.sha256(pathlib.Path(executable).read_bytes()).hexdigest()}
    monitor = None; sockets = []
    with output_path.open('w') as output, error_path.open('w') as errors:
        def snapshot():
            if not database.exists(): return None, []
            try:
                with sqlite3.connect(database, timeout=1) as connection:
                    connection.row_factory = sqlite3.Row
                    session = connection.execute('SELECT last_poll_ts,active_at_poll,poll_valid FROM sessions').fetchone()
                    rows = connection.execute('SELECT event,pid,domain,domain_source,ownership_json,observation_id FROM events ORDER BY id').fetchall()
                    return dict(session) if session else None, [dict(row) for row in rows]
            except sqlite3.OperationalError: return None, []
        def await_snapshot(predicate, reason):
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                assert monitor.poll() is None, f'{label}: observer exited before {reason}: ' + error_path.read_text()
                state, rows = snapshot()
                if predicate(state, rows): return state, rows
                time.sleep(.025)
            raise AssertionError(f'{label}: timeout waiting for {reason}; last={(state, rows)}')
        def send_bytes(sender, receiver, payload):
            sender.sendall(payload); received = b''
            while len(received) < len(payload):
                chunk = receiver.recv(len(payload) - len(received))
                assert chunk, f'{label}: peer closed during real transport'
                received += chunk
            assert received == payload, f'{label}: wire payload differs'
        try:
            monitor = subprocess.Popen(command, stdout=output, stderr=errors, env=environment)
            # Capture must be running before SYN: fragmented streams require an
            # independently observed TCP sequence anchor.
            await_snapshot(lambda state, rows: state and state['last_poll_ts']
                           and state['poll_valid'] == 1 and not rows, 'initial empty poll')
            time.sleep(.15)
            client = socket.create_connection(listener.getsockname()); peer, _ = listener.accept()
            sockets = [client, peer]; listener.close()
            for sock in sockets:
                sock.settimeout(5)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            inodes = {os.readlink(f'/proc/self/fd/{sock.fileno()}')[8:-1] for sock in sockets}
            client_inode = os.readlink(f'/proc/self/fd/{client.fileno()}')[8:-1]
            assert len(inodes) == 2 and all(inode.isdigit() for inode in inodes), 'fixture needs two physical sockets'
            state, initial = await_snapshot(lambda state, rows: state and state['active_at_poll'] == 2
                and state['poll_valid'] == 1 and len(rows) == 2, 'two sampled endpoints')
            assert all(row['event'] == 'connect' and row['domain'] == 'unknown'
                       and row['domain_source'] is None for row in initial), f'{label}: initial evidence was not unresolved'
            original_ids = {json.loads(row['ownership_json'])['inode']: row['observation_id'] for row in initial}
            assert set(original_ids) == inodes and len(set(original_ids.values())) == 2 and all(original_ids.values()), 'actual endpoint identities missing'
            receipt.update(inodes=sorted(inodes), original_ids=original_ids, opening_poll=state['last_poll_ts'])
            payload = client_hello(hostname) if source == 'sni' else dns_response(hostname)
            (case / 'transport-payload.bin').write_bytes(payload)
            sender, receiver = (client, peer) if source == 'sni' else (peer, client)
            first_packet_begin = walltime()
            if observed:
                # First-byte capture time is retained by TCP reassembly. Keep
                # this incomplete message across another real /proc sample.
                send_bytes(sender, receiver, payload[:20])
                first_packet_end = walltime()
                opening_poll = state['last_poll_ts']
                state, rows = await_snapshot(lambda state, rows: state
                    and state['last_poll_ts'] != opening_poll
                    and epoch(state['last_poll_ts']) > epoch(first_packet_end) + .3
                    and state['active_at_poll'] == 2 and state['poll_valid'] == 1,
                    'held endpoints after the first captured bytes')
                assert rows == initial, f'{label}: incomplete message unexpectedly supplied a hostname'
                completion_started = walltime()
                send_bytes(sender, receiver, payload[20:])
            else:
                # An entire new message after the last sample is insufficient
                # evidence for a closing inode, even when its tuple matches.
                first_packet_end = walltime(); completion_started = first_packet_begin
                send_bytes(sender, receiver, payload)
            final_observed_poll = state['last_poll_ts']
            receipt.update(first_packet_begin=first_packet_begin, first_packet_end=first_packet_end,
                           completion_started=completion_started, final_observed_poll=final_observed_poll)
            time.sleep(.35)
            unchanged, rows = snapshot()
            assert unchanged == state and rows == initial, f'{label}: a normal poll reconciled before the boundary under test'
            assert time.time() - epoch(final_observed_poll) < interval_ms / 1000 * .75, f'{label}: boundary missed its polling window'
            if closing:
                for sock in sockets: sock.close()
                receipt['closed_at'] = walltime()
                await_snapshot(lambda state, rows: state and state['active_at_poll'] == 0
                    and state['poll_valid'] == 1 and len(rows) == 4, 'two physical endpoint closes')
            receipt['signalled_at'] = walltime()
            (case / 'fixture.json').write_text(json.dumps(receipt, indent=2))
            monitor.send_signal(signal.SIGTERM)
            assert monitor.wait(timeout=15) == 0, f'{label}: unhealthy finalization: ' + error_path.read_text()
        finally:
            (case / 'fixture.json').write_text(json.dumps(receipt, indent=2))
            if monitor is not None and monitor.poll() is None:
                monitor.send_signal(signal.SIGTERM)
                try: monitor.wait(timeout=15)
                except subprocess.TimeoutExpired: monitor.kill(); monitor.wait(timeout=5)
            for sock in sockets: sock.close()
            listener.close()

    records = list(map(json.loads, output_path.read_text().splitlines()))
    summaries = [row['summary'] for row in records if 'summary' in row]
    assert len(summaries) == 1, f'{label}: missing final health'
    summary = summaries[0]; health = summary['pcap']
    assert summary['domain_mode'] == 'pcap' and health['state'] == 'stopped' and not health['offline'], f'{label}: real live capture required'
    assert health['packets'] >= health['mappings'] >= 1 and health['mappings'] == health['delivered'] == health['drained'], f'{label}: actual message never parsed and drained'
    assert health['mapping_lost'] == 0 and not health['unhealthy'], f'{label}: capture degraded'
    close_count = 2 if closing else 0; event_count = 2 + close_count
    assert (summary['connects'], summary['closes'], summary['active'], summary['observation_errors']) == (2, close_count, 2 - close_count, 0), f'{label}: lifecycle counts changed'
    durable = summary['sqlite']
    assert (durable['observed'], durable['persisted'], durable['queue_lost'], durable['write_lost'], durable['metadata_lost']) == (event_count, event_count, 0, 0, 0) and not durable['failed'], f'{label}: durable accounting changed'
    assert not summary['stdout_failed'] and not summary['log_failed'], f'{label}: output lost'
    attributed = (inodes if source == 'dns' else {client_inode}) if repaired and observed else set()
    events = [row for row in records if 'event' in row]
    updates = [row for row in events if row['event'] == 'domain_update']
    assert len([row for row in events if row['event'] == 'connect']) == 2 and len([row for row in events if row['event'] == 'close']) == close_count, f'{label}: missing real endpoint events'
    assert len(updates) == len(attributed) and len(events) == event_count + len(attributed), f'{label}: correction missing or synthetic connection emitted'
    assert {json.loads(row['ownership_json'])['inode'] for row in updates} == attributed, f'{label}: correction targeted wrong inode'
    for row in events:
        owner = json.loads(row['ownership_json']); inode = owner['inode']
        assert inode in inodes and owner['observation_id'] == original_ids[inode], f'{label}: live observation identity changed'
        named = inode in attributed and row['event'] != 'connect'
        assert row['domain'] == (hostname if named else 'unknown') and row.get('domain_source') == (source if named else None), f'{label}: wrong live evidence'
    logged = list(map(json.loads, file_log.read_text().splitlines()))
    assert [row for row in logged if 'event' in row] == events, f'{label}: file and stdout events differ'
    assert next(row['summary'] for row in logged if 'summary' in row) == summary, f'{label}: final sink summaries differ'
    state, rows = snapshot()
    assert len(rows) == event_count and state['active_at_poll'] == 2 - close_count and state['poll_valid'] == 1, f'{label}: durable lifecycle changed'
    identities = {}
    for row in rows:
        owner = json.loads(row['ownership_json']); inode = owner['inode']; evidence = owner['domain_evidence']
        assert inode in inodes and row['pid'] == os.getpid() and owner['observation_id'] == row['observation_id'] == original_ids[inode], f'{label}: durable ownership changed'
        named = inode in attributed
        assert row['domain'] == (hostname if named else 'unknown') and row['domain_source'] == (source if named else None), f'{label}: opening or close correction missing'
        assert evidence['scope'] == (('socket-tuple' if source == 'sni' else 'host-ip') if named else 'unresolved'), f'{label}: incorrect evidence scope'
        assert evidence['capture_kind'] == ('live' if named else 'none'), f'{label}: incorrect capture provenance'
        if named:
            captured = epoch(evidence['captured_at'])
            assert epoch(first_packet_begin) - .25 <= captured <= epoch(first_packet_end) + .25, f'{label}: mapping lost first-byte capture time'
            assert captured < epoch(completion_started) and captured <= epoch(final_observed_poll), f'{label}: hostname came from outside observed interval'
        identities.setdefault((inode, row['observation_id']), []).append(row['event'])
    assert len(identities) == 2 and all(sequence == (['connect', 'close'] if closing else ['connect']) for sequence in identities.values()), f'{label}: observation rows duplicated'
    print(f'PASS {label}: actual captured {source}, observed-interval evidence, exact endpoint counts and live/file/SQLite identity', flush=True)

for source in ['sni', 'dns']:
    for closing in [True, False]:
        boundary = 'close' if closing else 'shutdown'
        exercise(binary, f'candidate-{source}-{boundary}', source, closing, True, True)
        if baseline:
            exercise(baseline, f'baseline-{source}-{boundary}', source, closing, True, False)
for closing in [True, False]:
    exercise(binary, 'outside-observation-' + ('close' if closing else 'shutdown'), 'sni', closing, False, True)
''')
environment = dict(os.environ); environment.pop('RANO_PCAP_FILE', None)
baseline = os.environ.get('RANO_PCAP_RECONCILE_BASELINE', '')
if baseline: baseline = str(pathlib.Path(baseline).resolve(strict=True))
prefix = ['sudo', '-n'] if os.geteuid() else []
result = subprocess.run([*prefix, 'unshare', '-n', '--', '/usr/bin/python3', str(helper),
                         binary, str(root), baseline, 'claude'],
                        capture_output=True, text=True, env=environment, timeout=190)
(root / 'helper.stdout').write_text(result.stdout); (root / 'helper.stderr').write_text(result.stderr)
assert result.returncode == 0, f'capture boundary proof failed: {result.stdout} {result.stderr}'
print(result.stdout, flush=True)
PY

e2e_section "Summary"
e2e_info "Actual pcap attribution, bounded replay, health and fallback checks passed; fixtures retained"
