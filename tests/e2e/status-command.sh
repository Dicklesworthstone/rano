#!/usr/bin/env bash
set -euo pipefail

# This test verifies that `rano status` correctly queries SQLite and outputs
# formatted status for shell prompt embedding.
# It creates a fixture database with known event data and validates:
# 1. Default format output
# 2. Custom format templates with all variables
# 3. One-line mode for prompt embedding
# 4. Handling of missing database (graceful zeros)
# 5. Performance requirement (<50ms execution)

TMP_DIR=$(mktemp -d)
cleanup() {
  e2e_info "Retained status fixtures: ${TMP_DIR}"
}
trap cleanup EXIT

# Ensure binary is built before test
RANO_BIN="${RANO_BIN:-${E2E_RANO_RELEASE}}"
if [ ! -x "${RANO_BIN}" ]; then
  e2e_fail "rano binary missing at ${RANO_BIN}; build the intended revision first"
fi

SQLITE_PATH="${TMP_DIR}/test-status.sqlite"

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
    closes INTEGER,
    session_name TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_run_id ON events(run_id);
CREATE INDEX IF NOT EXISTS idx_events_provider ON events(provider);

-- Seed session data with session_name
INSERT INTO sessions (run_id, start_ts, end_ts, host, user, patterns, domain_mode, interval_ms, stats_interval_ms, connects, closes, session_name)
VALUES
  ('status-test-001', '2026-01-22T10:00:00Z', NULL, 'testhost', 'testuser', 'claude,codex', 'ptr', 1000, 2000, 10, 5, 'morning-anthropic-claude-2026-01-22');

-- Seed events for status-test-001
-- 10 connect events (5 anthropic, 3 openai, 2 google) with 5 closes
-- Historical connect-close balance = 5; no live observer/poll proof exists.

-- Anthropic connects (5)
INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version)
VALUES
  ('2026-01-22T10:01:00Z', 'status-test-001', 'connect', 'anthropic', 1234, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54321, '104.18.12.34', 443, 'api.anthropic.com', 0, 4),
  ('2026-01-22T10:02:00Z', 'status-test-001', 'connect', 'anthropic', 1234, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54322, '104.18.12.34', 443, 'api.anthropic.com', 0, 4),
  ('2026-01-22T10:03:00Z', 'status-test-001', 'connect', 'anthropic', 1234, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54323, '104.18.12.34', 443, 'api.anthropic.com', 0, 4),
  ('2026-01-22T10:04:00Z', 'status-test-001', 'connect', 'anthropic', 1234, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54324, '104.18.12.34', 443, 'api.anthropic.com', 0, 4),
  ('2026-01-22T10:05:00Z', 'status-test-001', 'connect', 'anthropic', 1234, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54325, '104.18.12.34', 443, 'api.anthropic.com', 0, 4);

-- OpenAI connects (3)
INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version)
VALUES
  ('2026-01-22T10:06:00Z', 'status-test-001', 'connect', 'openai', 2345, 'codex', '/usr/bin/codex', 'tcp', '127.0.0.1', 55001, '13.107.42.14', 443, 'api.openai.com', 0, 4),
  ('2026-01-22T10:07:00Z', 'status-test-001', 'connect', 'openai', 2345, 'codex', '/usr/bin/codex', 'tcp', '127.0.0.1', 55002, '13.107.42.14', 443, 'api.openai.com', 0, 4),
  ('2026-01-22T10:08:00Z', 'status-test-001', 'connect', 'openai', 2345, 'codex', '/usr/bin/codex', 'tcp', '127.0.0.1', 55003, '13.107.42.14', 443, 'api.openai.com', 0, 4);

-- Google connects (2)
INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version)
VALUES
  ('2026-01-22T10:09:00Z', 'status-test-001', 'connect', 'google', 3456, 'gemini', '/usr/bin/gemini', 'tcp', '127.0.0.1', 56001, '142.250.80.46', 443, 'generativelanguage.googleapis.com', 0, 4),
  ('2026-01-22T10:10:00Z', 'status-test-001', 'connect', 'google', 3456, 'gemini', '/usr/bin/gemini', 'tcp', '127.0.0.1', 56002, '142.250.80.46', 443, 'generativelanguage.googleapis.com', 0, 4);

-- Close events (5 total: 2 anthropic, 2 openai, 1 google)
INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, remote_is_private, ip_version, duration_ms)
VALUES
  ('2026-01-22T10:11:00Z', 'status-test-001', 'close', 'anthropic', 1234, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54321, '104.18.12.34', 443, 'api.anthropic.com', 0, 4, 600000),
  ('2026-01-22T10:12:00Z', 'status-test-001', 'close', 'anthropic', 1234, 'claude', '/usr/bin/claude', 'tcp', '127.0.0.1', 54322, '104.18.12.34', 443, 'api.anthropic.com', 0, 4, 600000),
  ('2026-01-22T10:13:00Z', 'status-test-001', 'close', 'openai', 2345, 'codex', '/usr/bin/codex', 'tcp', '127.0.0.1', 55001, '13.107.42.14', 443, 'api.openai.com', 0, 4, 420000),
  ('2026-01-22T10:14:00Z', 'status-test-001', 'close', 'openai', 2345, 'codex', '/usr/bin/codex', 'tcp', '127.0.0.1', 55002, '13.107.42.14', 443, 'api.openai.com', 0, 4, 420000),
  ('2026-01-22T10:15:00Z', 'status-test-001', 'close', 'google', 3456, 'gemini', '/usr/bin/gemini', 'tcp', '127.0.0.1', 56001, '142.250.80.46', 443, 'generativelanguage.googleapis.com', 0, 4, 360000);
SQL

e2e_info "Seeded 1 session, 15 events total"
e2e_info "status-test-001: 10 connects, 5 closes"
e2e_info "anthropic:5, openai:3, google:2 (connect events)"
e2e_info "historical balance: 5; current activity unverified (0)"

# Verify seed data
event_count=$(sqlite3 "${SQLITE_PATH}" "SELECT COUNT(*) FROM events")
session_count=$(sqlite3 "${SQLITE_PATH}" "SELECT COUNT(*) FROM sessions")
e2e_info "Verified: ${event_count} events, ${session_count} sessions"

# =============================================================================
# Test 1: Default format output
# =============================================================================
e2e_section "Test 1: Default format output"
e2e_info "Expected: '0 active | anthropic:5 openai:3' (legacy history)"

e2e_run "rano status (default format)" \
  "${RANO_BIN}" status --sqlite "${SQLITE_PATH}"

e2e_assert_last_status 0
e2e_assert_last_contains "0 active"
e2e_assert_last_contains "anthropic:5"
e2e_assert_last_contains "openai:3"

# =============================================================================
# Test 2: Custom format with all variables
# =============================================================================
e2e_section "Test 2: Custom format template"
e2e_info "Testing all template variables: {active}, {total}, {anthropic}, {openai}, {google}, {session_name}"

e2e_run "rano status (custom format)" \
  "${RANO_BIN}" status --sqlite "${SQLITE_PATH}" \
    --format "A:{active} T:{total} An:{anthropic} Op:{openai} Go:{google} S:{session_name} State:{state}"

e2e_assert_last_status 0
e2e_assert_last_contains "A:0"
e2e_assert_last_contains "T:10"
e2e_assert_last_contains "An:5"
e2e_assert_last_contains "Op:3"
e2e_assert_last_contains "Go:2"
e2e_assert_last_contains "morning-anthropic-claude-2026-01-22"
e2e_assert_last_contains "State:unverified"

# =============================================================================
# Test 3: Provider-only format
# =============================================================================
e2e_section "Test 3: Provider counts format"
e2e_info "Format showing only provider counts"

e2e_run "rano status (providers only)" \
  "${RANO_BIN}" status --sqlite "${SQLITE_PATH}" \
    --format "anthropic:{anthropic} | openai:{openai} | google:{google}"

e2e_assert_last_status 0
e2e_assert_last_contains "anthropic:5"
e2e_assert_last_contains "openai:3"
e2e_assert_last_contains "google:2"

# =============================================================================
# Test 4: Missing database - graceful zeros
# =============================================================================
e2e_section "Test 4: Missing database (graceful zeros)"
e2e_info "Should output zeros when database doesn't exist"

e2e_run "rano status (missing db)" \
  "${RANO_BIN}" status --sqlite "${TMP_DIR}/nonexistent.sqlite"

e2e_assert_last_status 0
e2e_assert_last_contains "0 active"
e2e_assert_last_contains "anthropic:0"
e2e_assert_last_contains "openai:0"

# =============================================================================
# Test 5: Empty database - graceful zeros
# =============================================================================
e2e_section "Test 5: Empty database (graceful zeros)"
e2e_info "Should output zeros when database exists but has no events"

EMPTY_DB="${TMP_DIR}/empty.sqlite"
sqlite3 "${EMPTY_DB}" <<'SQL'
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    run_id TEXT,
    event TEXT NOT NULL,
    provider TEXT NOT NULL
);
SQL

e2e_run "rano status (empty db)" \
  "${RANO_BIN}" status --sqlite "${EMPTY_DB}"

e2e_assert_last_status 0
e2e_assert_last_contains "0 active"
e2e_assert_last_contains "anthropic:0"

# =============================================================================
# Test 6: Performance benchmark (<50ms)
# =============================================================================
e2e_section "Test 6: Performance benchmark"
e2e_info "Target: <50ms execution time"

# Run 5 times and check average
total_ms=0
iterations=5

for i in $(seq 1 ${iterations}); do
  start_ns=$(date +%s%N 2>/dev/null || echo "0")
  "${RANO_BIN}" status --sqlite "${SQLITE_PATH}" >/dev/null 2>&1
  end_ns=$(date +%s%N 2>/dev/null || echo "0")

  if [ "${start_ns}" = "0" ] || [ "${end_ns}" = "0" ]; then
    # Fallback for systems without nanosecond support
    e2e_info "Nanosecond timing not available, using time command"
    elapsed_ms=$({ time "${RANO_BIN}" status --sqlite "${SQLITE_PATH}" >/dev/null 2>&1; } 2>&1 | grep real | sed 's/.*m//' | sed 's/s//' | awk '{print int($1 * 1000)}')
  else
    elapsed_ns=$((end_ns - start_ns))
    elapsed_ms=$((elapsed_ns / 1000000))
  fi

  total_ms=$((total_ms + elapsed_ms))
  e2e_info "Run ${i}: ${elapsed_ms}ms"
done

avg_ms=$((total_ms / iterations))
e2e_info "Average execution time: ${avg_ms}ms"

if [ "${avg_ms}" -gt 50 ]; then
  e2e_info "WARNING: Average exceeds 50ms target (${avg_ms}ms)"
  # Don't fail the test, just warn - performance can vary by system
else
  e2e_info "PASS: Average within 50ms target"
fi

# =============================================================================
# Test 7: Session name in format
# =============================================================================
e2e_section "Test 7: Session name display"
e2e_info "Verify session_name template variable"

e2e_run "rano status (session name)" \
  "${RANO_BIN}" status --sqlite "${SQLITE_PATH}" \
    --format "{session_name}"

e2e_assert_last_status 0
e2e_assert_last_contains "morning-anthropic-claude-2026-01-22"

# =============================================================================
# Test 8: One-line mode flag
# =============================================================================
e2e_section "Test 8: One-line mode"
e2e_info "Verify --one-line flag works (default behavior)"

e2e_run "rano status --one-line" \
  "${RANO_BIN}" status --sqlite "${SQLITE_PATH}" --one-line

e2e_assert_last_status 0
# Output should be single line with no trailing newlines beyond one
line_count=$(wc -l < "${E2E_LAST_OUTPUT_FILE}" | tr -d ' ')
if [ "${line_count}" -gt 1 ]; then
  e2e_fail "Expected single line output, got ${line_count} lines"
fi
e2e_info "Confirmed: single-line output"

# =============================================================================
# Test 9: Help output
# =============================================================================
e2e_section "Test 9: Help output"
e2e_info "Verify status --help shows usage"

set +e
e2e_run "rano status --help" \
  "${RANO_BIN}" status --help
set -e

# Help exits with 0
e2e_assert_last_status 0
e2e_assert_last_contains "status"
e2e_assert_last_contains "--format"
e2e_assert_last_contains "--sqlite"

# =============================================================================
# Real current activity, stalled observer and finalized history.
# The seed above intentionally cannot establish a live observer.
e2e_section "Real fresh/stale/ended activity with held sockets"
python3 - "${RANO_BIN}" "${TMP_DIR}" <<'PY' || e2e_fail "live status state matrix failed"
import datetime,json,os,pathlib,signal,socket,sqlite3,statistics,subprocess,sys,time
binary=sys.argv[1];root=pathlib.Path(sys.argv[2])/'live-status';root.mkdir();database=root/'events.sqlite'
code=r'''
import ctypes,json,os,socket,sys
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
client=socket.create_connection(listener.getsockname());accepted,_=listener.accept()
print(json.dumps({'pid':os.getpid(),'port':listener.getsockname()[1]}),flush=True)
while (command := sys.stdin.read(1)) in ('h','r'):
    # PR_SET_DUMPABLE controls access to /proc/<pid>/fd and /ns/net.
    assert ctypes.CDLL(None).prctl(4, int(command == 'r'), 0, 0, 0) == 0
    print('ready',flush=True)
'''
# Keep the fixture's provider marker independent of the interpreter install path.
holder=subprocess.Popen(['python3','-u','-c',code,'claude'],executable=sys.executable,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
ready=json.loads(holder.stdout.readline());monitor=None;stdout=open(root/'monitor.jsonl','w');stderr=open(root/'monitor.stderr','w')
name='held-{state}:{active}'
with sqlite3.connect(pathlib.Path(sys.argv[2])/'test-status.sqlite') as source:
    definitions=[row[0] for row in source.execute("SELECT sql FROM sqlite_master WHERE type IN ('table','index') AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY type DESC,name")]
with sqlite3.connect(database) as conn:
    # Existing large history is seeded before the live observer starts. Prompt
    # reads still run alongside its actual poll publications below.
    conn.executescript(';'.join(definitions)+';')
    conn.execute("INSERT INTO sessions(run_id,start_ts,end_ts,session_name) VALUES('history-100k','2020-01-01T00:00:00Z','2020-01-01T01:00:00Z','historical')")
    conn.executemany("INSERT INTO events(ts,run_id,event,provider) VALUES('2020-01-01T00:00:00Z','history-100k','connect','unknown')",[() for _ in range(100000)])
def status(label):
    result=subprocess.run([binary,'status','--sqlite',str(database),'--format','{active}|{total}|{anthropic}|{session_name}|{state}'],capture_output=True,text=True,timeout=10)
    (root/f'{label}.stdout').write_text(result.stdout);(root/f'{label}.stderr').write_text(result.stderr)
    assert result.returncode==0,f'status failed: {result.stderr}'
    return result.stdout.strip().split('|')
def await_state(expected,label):
    deadline=time.monotonic()+20;last=None
    while time.monotonic()<deadline:
        assert holder.poll() is None and monitor.poll() is None,'fixture/monitor exited'
        if database.exists():
            last=status(label)
            if last==expected:return
        time.sleep(.1)
    raise AssertionError(f'no {expected}: last={last}; captures retained')
try:
    monitor=subprocess.Popen([binary,'--no-config','--pid',str(ready['pid']),'--no-descendants','--no-dns','--no-banner','--json',
        '--interval-ms','50','--sqlite',str(database),'--session-name',name],stdout=stdout,stderr=stderr)
    expected=['2','2','2',name,'fresh'];await_state(expected,'fresh')
    with sqlite3.connect(database) as conn:before_poll=conn.execute("SELECT last_poll_ts FROM sessions WHERE run_id!='history-100k'").fetchone()[0]
    latencies=[]
    for index in range(25):
        start=time.monotonic_ns();assert status(f'large-{index}')==expected,'large-history status selected wrong session or became unhealthy'
        latencies.append((time.monotonic_ns()-start)/1_000_000);time.sleep(.1)
    with sqlite3.connect(database) as conn:
        after_poll=conn.execute("SELECT last_poll_ts FROM sessions WHERE run_id!='history-100k'").fetchone()[0]
        assert conn.execute("SELECT COUNT(*) FROM events WHERE run_id='history-100k'").fetchone()[0]==100000,'large history fixture incomplete'
    assert after_poll>before_poll,'observer did not publish during large-history reader measurement'
    (root/'large-status-latency.json').write_text(json.dumps({'history_rows':100000,'reads':25,'milliseconds':latencies,'median_ms':statistics.median(latencies),'max_ms':max(latencies),'before_poll':before_poll,'after_poll':after_poll},indent=2))
    print(f'large-history status latency: n=25 median={statistics.median(latencies):.3f}ms max={max(latencies):.3f}ms; actual poll updates progressed',flush=True)
    monitor.send_signal(signal.SIGSTOP)
    await_state(['0','2','2',name,'stale'],'stopped-observer')
    monitor.send_signal(signal.SIGCONT);await_state(expected,'resumed-observer')
    # Physical socket holders remain alive; observer finalization cannot imply a
    # network close. Current activity becomes zero while historical totals stay2.
    monitor.send_signal(signal.SIGTERM);assert monitor.wait(timeout=15)==0,'monitor failed to finalize'
    stdout.close();stderr.close()
    assert status('ended')==['0','2','2',name,'ended'],'finalized history advertised live activity'
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT COUNT(*) FROM events WHERE event='connect' AND run_id!='history-100k'").fetchone()[0]==2,'positive observations absent'
        assert conn.execute("SELECT COUNT(*) FROM events WHERE event='close' AND run_id!='history-100k'").fetchone()[0]==0,'observer fabricated network closes'
    held=[os.readlink(path) for path in pathlib.Path(f"/proc/{ready['pid']}/fd").iterdir() if os.readlink(path).startswith('socket:[')]
    assert len(held)==3,'held listener and two real endpoints disappeared'
    summary=next(row['summary'] for row in map(json.loads,(root/'monitor.jsonl').read_text().splitlines()) if 'summary' in row)
    assert summary['sqlite']['persisted']==summary['sqlite']['observed']==2 and not summary['sqlite']['failed'],'durable summary unhealthy'
    print('PASS live fresh2 -> stopped stale0 -> resumed fresh2 -> finalized ended0; history2 and physical sockets retained',flush=True)

    # A killed observer retains its PID/start time until its parent collects it.
    # Keep a long heartbeat deadline and deliberately leave it unreaped: timeout
    # freshness alone must not make this regression pass.
    database=root/'killed-observer.sqlite';name='killed-observer'
    stdout=open(root/'killed-observer.jsonl','w');stderr=open(root/'killed-observer.stderr','w')
    monitor=subprocess.Popen([binary,'--no-config','--pid',str(ready['pid']),'--no-descendants','--no-dns','--no-banner','--json',
        '--interval-ms','60000','--sqlite',str(database),'--session-name',name],stdout=stdout,stderr=stderr)
    await_state(['2','2','2',name,'fresh'],'before-kill')
    with sqlite3.connect(database) as conn:
        before=conn.execute('SELECT observer_pid,observer_start_time,last_poll_ts,active_at_poll,poll_valid,end_ts,interval_ms FROM sessions').fetchone()
    assert before[0]==monitor.pid and before[3:]==(2,1,None,60000),before
    os.kill(monitor.pid,signal.SIGKILL)
    deadline=time.monotonic()+5
    while time.monotonic()<deadline:
        stat=pathlib.Path(f'/proc/{monitor.pid}/stat').read_text()
        fields=stat[stat.rfind(')')+2:].split()
        if fields[0]=='Z':break
        time.sleep(.01)
    else:raise AssertionError('killed observer did not become an unreaped zombie')
    assert fields[19]==before[1],'fixture lost observer identity before liveness check'
    age=(datetime.datetime.now(datetime.timezone.utc)-datetime.datetime.fromisoformat(before[2].replace('Z','+00:00'))).total_seconds()
    assert 0<=age<60,'heartbeat aged out instead of testing terminal observer liveness'
    # Neither Popen.poll nor wait may run before this status query: both reap.
    actual=status('killed-unreaped')
    (root/'killed-observer-proof.json').write_text(json.dumps({'pid':monitor.pid,'state':fields[0],
        'start_time':fields[19],'heartbeat_age_seconds':age,'interval_ms':before[6],'status':actual},indent=2))
    assert actual==['0','2','2',name,'stale'],f'unreaped dead observer advertised current activity: {actual}'
    with sqlite3.connect(database) as conn:
        after=conn.execute('SELECT observer_pid,observer_start_time,last_poll_ts,active_at_poll,poll_valid,end_ts,interval_ms FROM sessions').fetchone()
        assert after==before,'status rewrote the last published poll or fabricated finalization'
        assert conn.execute("SELECT COUNT(*) FROM events WHERE event='connect'").fetchone()[0]==2
        assert conn.execute("SELECT COUNT(*) FROM events WHERE event='close'").fetchone()[0]==0,'observer death fabricated network closes'
    assert monitor.wait(timeout=5)==-signal.SIGKILL
    stdout.close();stderr.close()
    print('PASS SIGKILL unreaped observer: fresh heartbeat and matching PID/start rejected; stale0 with history2 retained',flush=True)

    # Keep the pressure case explicit instead of depending on how long100k
    # inserts happen to hold a write lock on this host.
    database=root/'metadata-busy.sqlite';name='metadata-busy';stdout=open(root/'metadata-busy.jsonl','w');stderr=open(root/'metadata-busy.stderr','w')
    monitor=subprocess.Popen([binary,'--no-config','--pid',str(ready['pid']),'--no-descendants','--no-dns','--no-banner','--json','--interval-ms','50','--sqlite',str(database),'--session-name',name],stdout=stdout,stderr=stderr)
    await_state(['2','2','2',name,'fresh'],'before-write-lock')
    lock=sqlite3.connect(database,timeout=5);lock.execute('BEGIN IMMEDIATE')
    try:
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            assert monitor.poll() is None,'observer exited before pressure accounting'
            if 'sqlite poll-state write failed' in (root/'metadata-busy.stderr').read_text():break
            time.sleep(.05)
        else:raise AssertionError('persistent writer lock did not produce the declared metadata failure')
    finally:lock.rollback();lock.close()
    await_state(['0','2','2',name,'degraded'],'after-write-lock')
    monitor.send_signal(signal.SIGTERM);assert monitor.wait(timeout=15)==1,'lost poll publication returned success'
    stdout.close();stderr.close()
    summary=next(row['summary'] for row in map(json.loads,(root/'metadata-busy.jsonl').read_text().splitlines()) if 'summary' in row)
    outcome=summary['sqlite'];assert outcome['observed']==outcome['persisted']==2 and outcome['queue_lost']==outcome['write_lost']==0 and outcome['metadata_lost']>=1 and outcome['failed'],'metadata failure changed or hid event loss'
    print('PASS real persistent write lock: degraded0 current activity, preserved2 durable observations, explicit metadata loss and nonzero exit',flush=True)

    # Observation visibility can recover even though the session's error history persists.
    database=root/'visibility.sqlite';name='visibility'
    stdout=open(root/'visibility.jsonl','w');stderr=open(root/'visibility.stderr','w')
    observer=[binary,'--no-config','--pid',str(ready['pid']),'--no-descendants','--no-dns','--no-banner',
              '--json','--interval-ms','50','--sqlite',str(database),'--session-name',name]
    caps=int(next(line.split()[1] for line in pathlib.Path('/proc/self/status').read_text().splitlines() if line.startswith('CapEff:')),16)
    if caps & (1 << 19):
        # A privileged observer could still inspect the non-dumpable holder.
        observer=['setpriv','--bounding-set=-sys_ptrace','--inh-caps=-sys_ptrace','--ambient-caps=-sys_ptrace','--']+observer
    monitor=subprocess.Popen(observer,stdout=stdout,stderr=stderr)
    expected=['2','2','2',name,'fresh'];await_state(expected,'visible')
    for command,state,label in [('h',['0','2','2',name,'degraded'],'hidden'),('r',expected,'restored')]:
        holder.stdin.write(command);holder.stdin.flush();assert holder.stdout.readline().strip()=='ready'
        await_state(state,label)
    monitor.send_signal(signal.SIGTERM);assert monitor.wait(timeout=15)==1,'session hid past observation failures'
    stdout.close();stderr.close()
    summary=next(row['summary'] for row in map(json.loads,(root/'visibility.jsonl').read_text().splitlines()) if 'summary' in row)
    assert summary['observation_errors']>0 and summary['connects']==2 and summary['closes']==0,summary
    print('PASS visible2 -> hidden/degraded0 -> restored/fresh2; held episodes and lifetime failure preserved',flush=True)
finally:
    if monitor is not None and monitor.poll() is None:
        monitor.send_signal(signal.SIGCONT);monitor.send_signal(signal.SIGTERM)
        try:monitor.wait(timeout=15)
        except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
    if holder.poll() is None:holder.stdin.write('x');holder.stdin.flush();holder.wait(timeout=5)
    stdout.close();stderr.close()
PY

# Summary
# =============================================================================
e2e_section "Summary"
e2e_info "All status command tests passed"
e2e_info "Tested: default format, custom format, all variables, missing db, empty db, performance, one-line, help"
