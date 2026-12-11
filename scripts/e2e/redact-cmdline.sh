#!/usr/bin/env bash
# Real TCP connects/closes, all redaction modes, every durable command-line sink.
# Fixtures and captures are retained for diagnosis; only fake credentials are used.

set -euo pipefail

RANO="${RANO:-${E2E_RANO_DEBUG}}"
e2e_section "Existing help and preset command coverage"
e2e_run "help mentions redact" "${RANO}" --help
e2e_assert_last_status 0
e2e_assert_last_contains "--redact-cmdline"
e2e_run "list presets" "${RANO}" --list-presets
e2e_assert_last_status 0
e2e_section "Live privacy matrix (off, secrets, all, audit preset)"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "live privacy matrix failed; inspect retained captures"
import csv
import io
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
root = Path(tempfile.mkdtemp(prefix='redact-', dir=sys.argv[2]))
print(f'  retained fixtures={root}')
holder_code = '''import json,socket,sys
s=socket.socket();s.bind(('127.0.0.1',0));s.listen()
c=socket.socket();c.connect(s.getsockname());a,_=s.accept()
print(json.dumps({'port':s.getsockname()[1]}),flush=1)
sys.stdin.read(1);c.close();a.close();s.close();sys.stdin.read(1)
'''
fake = ['FAKE MULTIWORD\n雪 CREDENTIAL', 'FAKE ASSIGNMENT VALUE',
        'ghp_FAKE0123456789abcdefghijklmnop',
        'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.FAKE0123456789abcd',
        'sk-ant-api03-FAKE0123456789abcdef',
        'quiet apricot', 'small plum', 'mild pear', 'pale fig', 'soft peach',
        'amber mango', 'sweet cherry', 'mellow melon',
        'quiet cedar', 'small maple', 'gentle-birch', 'plain willow',
        'light oak', 'mellow pine', 'soft elm',
        'quiet-azalea', 'mild-wisteria', 'soft-linden', 'pale-juniper', 'calm-cypress',
        'muted-holly', 'quiet-aspen', 'plain-sage', 'mild-thyme', 'calm-mint',
        'faint-acacia', 'hushed-myrtle', 'still-spruce', 'quiet-sequoia', 'soft-cedar',
        'quiet-plum', 'soft-coral', 'pale-fern', 'quiet violet\nsecond line', 'still walnut',
        'muted sorrel', 'quiet-elm', 'calm-poppy', 'pale-iris']
benign_shell_url = "curl --url='https://example.test/?page=one&email=guest@example.test'"
benign_json = json.dumps({'model': 'demo', 'max_tokens': 100, 'messages': [{'content': 'ordinary input'}]})
holder_argv = ['python3', '-u', '-c', holder_code, 'claude', '--password', fake[0],
               f'API_KEY={fake[1]}', f'--token={fake[2]}', fake[3], '', '--model', 'two words',
               '-H', f'Authorization: Bearer {fake[5]}', '--header', f'Cookie: sid={fake[6]}',
               f'-HX-API-Key: {fake[7]}', f'--proxy-header=Proxy-Authorization: Basic {fake[8]}',
               '--client-secret', fake[9], f'wrapper --password {fake[10]}',
               '-u', f'guest:{fake[13]}', f'-Uproxy:{fake[14]}',
               f'--url=https://guest:{fake[15]}@[::1]:443/path',
               '-c', f'http.https://example.test/.extraHeader=Authorization: Basic {fake[16]}',
               f'-chttp.extraHeader=Cookie: sid={fake[17]}',
               '--http-password', fake[18], f'--user=guest:{fake[19]}',
               f'--url=https://example.test/?page=one&access_token={fake[20]}&view=full',
               f'endpoint=https://example.test/?page=one&%61pi%5fkey={fake[21]}',
               f'https://example.test/#/callback?view=full&client_secret={fake[22]}',
               f'https://example.test/?page=one&x-amz-signature={fake[23]}',
               f'https://example.test/?page=one&code={fake[24]}',
               f"curl 'https://example.test/?page=one&access_token={fake[25]}'",
               f"curl --password {fake[26]} '--url=https://example.test/?page=one&access_token={fake[20]}'",
               '--data-raw', f'grant_type=authorization_code&code={fake[27]}',
               f'-dpage=one&%63ode={fake[28]}',
               f"curl --data 'comment=two words&code={fake[29]}'",
               '--json', json.dumps({'client_secret': fake[30]}),
               '--data-raw', json.dumps({'items': [{'password': fake[31]}]}),
               '--json=' + r'{"\u0061pi_key":"' + fake[32] + '"}',
               r'curl --json "{\"client_secret\":\"' + fake[33] + r'\"}"',
               "printf '%s' '\"'; curl --json '" + json.dumps({'password': fake[34]}) + "'",
               '--json', benign_json,
               '-b', f'sid={fake[35]}; theme=dark', f'--cookie=sid={fake[36]}',
               f"curl -b 'sid={fake[37]}; theme=blue'", '--cookie', 'cookies.txt',
               '--anthropic-api-key', fake[38], '--password', '--azure-client-secret', fake[39],
               f"agent '--custom_auth_token' '{fake[40]}'",
               f'url="https://guest:{fake[41]}@example.test/path"; curl "$url"',
               f"curl --url='https://example.test/?page=one&sig={fake[42]}'",
               benign_shell_url,
               '--data-raw=page=one&view=full',
               '--url=https://example.test/path@version',
               '--url=https://example.test/?page=one&view=full#chapter',
               '--url=https://example.test/?q=why?code=example',
               '--header=Accept: text/plain']

def read_records(path):
    # The last record may still be being written by the monitor.
    text = path.read_text()
    return [json.loads(line) for line in text.splitlines(keepends=True) if line.endswith('\n')]

def await_event(path, event, monitor, database=False):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if database:
            try:
                with sqlite3.connect(path) as conn:
                    observed = conn.execute('SELECT count(*) FROM events WHERE event=?', [event]).fetchone()[0] > 0
            except sqlite3.Error:
                observed = False
        else:
            observed = any(row.get('event') == event for row in read_records(path))
        if observed:
            return
        assert monitor.poll() is None, f'monitor exited before {event}'
        time.sleep(0.02)
    raise AssertionError(f'no confirmed {event}; captures retained')

for mode in ['secrets', 'off', 'all', 'audit']:
    case = root / mode
    case.mkdir()
    holder = subprocess.Popen(holder_argv, executable=sys.executable,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    json.loads(holder.stdout.readline())
    monitor = None
    try:
        command = [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants',
                   '--pattern', fake[4], '--pattern', f'fixture --password {fake[11]}',
                   '--pattern', f"curl --url='https://example.test/?view=two&sig={fake[43]}'",
                   '--session-name', f'fixture TOKEN={fake[12]}',
                   '--interval-ms', '20', '--no-dns', '--no-banner',
                   '--json', '--stats-interval-ms', '0', '--sqlite', str(case / 'events.sqlite'),
                   '--log-file', str(case / 'file.jsonl'), '--log-format', 'json']
        command += ['--preset', 'audit'] if mode == 'audit' else ['--redact-cmdline', mode]
        with (case / 'stdout.jsonl').open('w') as stdout, (case / 'stderr').open('w') as stderr:
            monitor = subprocess.Popen(command, stdout=stdout, stderr=stderr)
            observed_path = case / ('events.sqlite' if mode == 'audit' else 'stdout.jsonl')
            await_event(observed_path, 'connect', monitor, mode == 'audit')
            holder.stdin.write('c'); holder.stdin.flush()
            await_event(observed_path, 'close', monitor, mode == 'audit')
            monitor.send_signal(signal.SIGINT)
            assert monitor.wait(timeout=20) == 0, 'monitor failed'
        with sqlite3.connect(case / 'events.sqlite') as conn:
            events = conn.execute('SELECT event, provider, cmdline FROM events').fetchall()
            sessions = conn.execute('SELECT args, patterns, session_name FROM sessions').fetchall()
        assert sum(event == 'connect' for event, _, _ in events) > 0, 'no durable connects'
        assert sum(event == 'close' for event, _, _ in events) > 0, 'no durable closes'
        assert all(provider == 'anthropic' for _, provider, _ in events), 'attribution changed'
        file_records = read_records(case / 'file.jsonl')
        live = read_records(case / 'stdout.jsonl')
        durable = [cmdline for _, _, cmdline in events]
        durable += [r['cmdline'] for r in file_records if r.get('event') in ['connect', 'close']]
        expected_file_count = 0 if mode == 'audit' else len(events)
        assert len(durable) == len(events) + expected_file_count, 'missing durable file records'
        assert any('summary' in row for row in file_records), 'missing file summary'
        for export_format in ['csv', 'jsonl']:
            export = subprocess.run([binary, 'export', '--sqlite', str(case / 'events.sqlite'),
                                     '--format', export_format], capture_output=True, text=True)
            (case / f'export.{export_format}').write_text(export.stdout)
            (case / f'export.{export_format}.stderr').write_text(export.stderr)
            assert export.returncode == 0, 'export failed'
            rows = list(csv.DictReader(io.StringIO(export.stdout))) if export_format == 'csv' else [json.loads(line) for line in export.stdout.splitlines()]
            assert len(rows) == len(events), 'export omitted events'
            durable += [row['cmdline'] for row in rows]
        if mode == 'off':
            assert all(value == ' '.join(holder_argv) for value in durable), 'off changed argv'
            assert all(fake[4] in value for value in sessions[0][:2]), 'off changed session metadata'
        elif mode == 'all':
            assert all(value == f'<redacted:{len(holder_argv)} args>' for value in durable), 'all leaked argv or counted wrong'
            assert sessions[0][0].startswith('<redacted:') and sessions[0][1] == '<redacted:3 patterns>'
            assert sessions[0][2] == '<redacted>', 'all leaked session name'
        else:
            for value in durable + list(sessions[0]):
                assert not any(secret in value for secret in fake), 'credential leaked (value withheld)'
                assert all(tail not in value for tail in ('mango', 'cherry', 'melon')), 'composite credential tail leaked'
                assert 'MULTIWORD' not in value and 'CREDENTIAL' not in value, 'partial-value leak'
            assert all('--cookie cookies.txt' in value for value in durable), 'cookie file argument changed'
            assert all('--model two words' in value for value in durable), 'benign argument changed'
            assert all('--header=Accept: text/plain' in value for value in durable), 'benign header changed'
            assert all('--data-raw=page=one&view=full' in value for value in durable), 'benign form changed'
            assert all(benign_json in value for value in durable), 'benign JSON body changed'
            assert all('--url=https://example.test/path@version' in value for value in durable), 'benign URL changed'
            assert all('--url=https://example.test/?page=one&view=full#chapter' in value for value in durable), 'benign query changed'
            assert all('--url=https://example.test/?q=why?code=example' in value for value in durable), 'query value treated as a new field'
            assert all(benign_shell_url in value for value in durable), 'benign quoted URL changed'
            assert all('-u -c import json,socket,sys' in value for value in durable), 'Python option mistaken for basic auth'
            assert all('http.https://example.test/.extraHeader=Authorization: <redacted>' in value for value in durable), 'Git header mask missing'
            assert all('-u <redacted> -U<redacted> --url=<redacted>' in value for value in durable), 'HTTP credential masks missing'
            assert all('Authorization: <redacted>' in value for value in durable), 'header mask missing'
            assert all('<redacted>' in value for value in durable), 'mask missing'
        if mode != 'audit':
            assert any(fake[0] in row.get('cmdline', '') for row in live), 'live display policy changed'
            assert any(fake[20] in row.get('cmdline', '') for row in live), 'live URL display policy changed'
            assert all(any(fake[i] in row.get('cmdline', '') for row in live) for i in (41,42)), 'live quoted URL display policy changed'
            assert any(fake[27] in row.get('cmdline', '') for row in live), 'live form display policy changed'
            assert any(fake[30] in row.get('cmdline', '') for row in live), 'live JSON display policy changed'
        else:
            assert not any(row.get('event') for row in live), 'audit summary-only policy changed'
        print(f'  PASS {mode}: connects/closes, attribution, SQLite, file, CSV, JSONL, session metadata')
    finally:
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGINT); monitor.wait(timeout=20)
        holder.terminate(); holder.wait(timeout=5)

if sys.platform.startswith('linux'):
    # exec keeps the original TCP socket. A new listener is positive proof that
    # the monitor sampled the replacement process before we close that socket.
    case = root / 'inherited'
    case.mkdir()
    (case / 'holder.py').write_text("""
import os, socket, sys
from pathlib import Path
stage = sys.argv[2]
Path('/proc/self/comm').write_text('owner-' + stage)
if stage == 'first':
    conn = socket.create_connection(('127.0.0.1', int(sys.argv[1])))
    conn.set_inheritable(True)
    os.environ['HELD_SOCKET'] = str(conn.fileno())
    input()
    os.execv(sys.executable, ['python3', 'holder.py', sys.argv[1],
             'second', 'claude', '--password', 'second test credential'])
conn = socket.socket(fileno=int(os.environ['HELD_SOCKET']))
marker = socket.socket()
marker.bind(('127.0.0.1', 0))
marker.listen()
input()
conn.close()
input()
""")
    with socket.socket() as server:
        server.bind(('127.0.0.1', 0))
        server.listen()
        holder = subprocess.Popen(
            ['python3', 'holder.py', str(server.getsockname()[1]), 'first',
             'claude', '--password', 'first test credential'],
            executable=sys.executable, cwd=case, stdin=subprocess.PIPE, text=True)
        monitor = None
        try:
            database, live, log = [case / name for name in ('events.sqlite', 'live.jsonl', 'log.jsonl')]
            command = [binary, '--no-config', '--pid', str(holder.pid), '--no-descendants',
                       '--pattern', root.name + '-unmatched', '--interval-ms', '20', '--no-dns',
                       '--no-banner', '--json', '--include-listening', '--redact-cmdline', 'secrets',
                       '--sqlite', str(database), '--log-file', str(log), '--log-format', 'json']
            with live.open('w') as stdout, (case / 'stderr').open('w') as stderr:
                monitor = subprocess.Popen(command, stdout=stdout, stderr=stderr)
                await_event(live, 'connect', monitor)
                holder.stdin.write('\n'); holder.stdin.flush()
                await_event(live, 'listen', monitor)
                holder.stdin.write('\n'); holder.stdin.flush()
                await_event(live, 'close', monitor)
                monitor.send_signal(signal.SIGINT)
                status = monitor.wait(timeout=20)
            # A sample racing the exec may be rejected. Later positive samples
            # must still update the retained episode and reach all three sinks.
            summary = read_records(live)[-1]['summary']
            assert status == int(summary['incomplete_polls'] > 0)
            assert summary['sqlite']['persisted'] == 3 and not summary['sqlite']['failed']
            if status:
                diagnostics = (json.loads(line) for line in (case / 'stderr').read_text().splitlines()
                               if line.startswith('{'))
                errors = [e for e in diagnostics if e.get('type') == 'observation_error']
                assert errors and all(f'tracked PID {holder.pid}:' in e['message'] for e in errors)
            with sqlite3.connect(database) as conn:
                conn.row_factory = sqlite3.Row
                stored = conn.execute('SELECT * FROM events ORDER BY id').fetchall()
            for records, durable in [(read_records(live), False), (read_records(log), True), (stored, True)]:
                events = [r for r in records if 'event' in r.keys() and r['event'] in ('connect', 'close')]
                assert [r['event'] for r in events] == ['connect', 'close'], 'inherited socket episode split'
                owners = [json.loads(r['ownership_json']) for r in events]
                assert owners[0]['observation_id'] == owners[1]['observation_id']
                assert owners[0]['inode'] == owners[1]['inode']
                for record, stage in zip(events, ('first', 'second')):
                    assert record['pid'] == holder.pid and record['provider'] == 'anthropic'
                    assert record['comm'] == 'owner-' + stage, f"stale {record['event']} comm: {record['comm']}"
                    credential = '<redacted>' if durable else stage + ' test credential'
                    assert record['cmdline'].endswith(f'{stage} claude --password {credential}'), 'wrong sampled argv'
            print('  PASS inherited socket: stable episode, sampled process name and argv, durable redaction')
        finally:
            if monitor is not None and monitor.poll() is None:
                monitor.send_signal(signal.SIGINT); monitor.wait(timeout=20)
            holder.terminate(); holder.wait(timeout=5)
PY

e2e_section "Summary"
e2e_info "redact-cmdline e2e verified: secrets masked durably, attribution unaffected"
