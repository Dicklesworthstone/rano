#!/usr/bin/env bash
# E2E Test: SQLite concurrent reader/writer access
#
# Verifies that read-side commands (status, report) succeed while the monitor
# is actively writing events. busy_timeout (PRAGMA on every connection) must
# turn transient SQLITE_BUSY into bounded waits instead of errors.
#
# Regression guard for: "SQLite file is locked" documented as unavoidable in
# README Troubleshooting; shell-prompt status usage dying under load.

set -euo pipefail

RANO="${RANO:-${E2E_RANO_DEBUG:-./target/debug/rano}}"
STATUS_RUNS=25

if [ ! -x "${RANO}" ]; then
    e2e_fail "rano binary not found at ${RANO}. Run 'cargo build' first."
fi

e2e_section "Setup"
e2e_info "rano=${RANO}"

e2e_section "Concurrent readers against a ready, progressing writer"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" "${STATUS_RUNS}" <<'PY' || e2e_fail "concurrent writer/reader proof failed"
import json,pathlib,select,signal,sqlite3,subprocess,sys,tempfile,time
binary=sys.argv[1];root=pathlib.Path(tempfile.mkdtemp(prefix='sqlite-concurrency-',dir=sys.argv[2]));database=root/'events.sqlite'
print(f'retained fixtures={root}',flush=True)
code=r'''
import json,os,select,socket,sys,time
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen();held=[];generated=0
print(json.dumps({'pid':os.getpid(),'port':listener.getsockname()[1]}),flush=True)
while True:
    now=time.monotonic()
    for _ in range(5):
        client=socket.create_connection(listener.getsockname());server,_=listener.accept();held.append((now,client,server));generated+=1
    while held and now-held[0][0]>3:
        _,client,server=held.pop(0);client.close();server.close()
    if select.select([sys.stdin],[],[],.25)[0]:
        if sys.stdin.readline().strip()=='stop':break
        print(json.dumps({'generated':generated}),flush=True)
'''
# Keep the fixture's provider marker independent of the interpreter install path.
holder=subprocess.Popen(['python3','-u','-c',code,'claude'],executable=sys.executable,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
monitor=None;stdout=open(root/'writer.stdout.jsonl','w');stderr=open(root/'writer.stderr','w')
def count():
    with sqlite3.connect(f'file:{database}?mode=ro',uri=True,timeout=5) as conn:return conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
def alive():assert monitor.poll() is None and holder.poll() is None,'writer or fixture stopped during reader proof'
try:
    assert select.select([holder.stdout],[],[],5)[0],'fixture never became ready'
    ready=json.loads(holder.stdout.readline())
    monitor=subprocess.Popen([binary,'--no-config','--pid',str(ready['pid']),'--no-descendants','--no-dns','--no-banner',
        '--interval-ms','50','--db-flush-ms','50','--db-batch-size','20','--sqlite',str(database),'--json','--stats-interval-ms','0'],stdout=stdout,stderr=stderr)
    deadline=time.monotonic()+20;before=0
    while time.monotonic()<deadline:
        alive()
        try:before=count()
        except sqlite3.OperationalError:before=0
        if before>0:break
        time.sleep(.05)
    assert before>0,'writer never persisted positive observations'
    for index in range(int(sys.argv[3])):
        alive();result=subprocess.run([binary,'status','--sqlite',str(database),'--format','{total}|{anthropic}|{openai}|{google}|{active}|{state}'],capture_output=True,text=True,timeout=10)
        (root/f'status-{index}.stdout').write_text(result.stdout);(root/f'status-{index}.stderr').write_text(result.stderr)
        assert result.returncode==0,f'status read failed: {result.stderr}'
        total,anthropic,openai,google,active,state=result.stdout.strip().split('|')
        assert int(total)==int(anthropic)>0 and int(openai)==int(google)==0,'status returned incoherent historical counts during writes'
        assert state=='fresh' and 0<=int(active)<=int(total),'status lost current valid observation proof during writes'
        time.sleep(.1)
    after=count();assert after>before,'status reads ran against a stopped writer'
    for index in range(3):
        alive();before_report=count()
        result=subprocess.run([binary,'report','--latest','--json','--sqlite',str(database)],capture_output=True,text=True,timeout=10)
        (root/f'report-{index}.json').write_text(result.stdout);(root/f'report-{index}.stderr').write_text(result.stderr)
        assert result.returncode==0 and json.loads(result.stdout)['summary']['total_events']>0,f'report read failed: {result.stderr}'
        deadline=time.monotonic()+5
        while count()<=before_report and time.monotonic()<deadline:alive();time.sleep(.05)
        assert count()>before_report,'report reads ran against a stopped writer'
    holder.stdin.write('progress\n');holder.stdin.flush();assert select.select([holder.stdout],[],[],3)[0],'generator did not respond'
    generated=json.loads(holder.stdout.readline())['generated'];assert generated>0,'no actual generated/accepted sockets'
    monitor.send_signal(signal.SIGTERM);assert monitor.wait(timeout=15)==0,'writer exited unsuccessfully'
    stdout.close();stderr.close()
    records=list(map(json.loads,(root/'writer.stdout.jsonl').read_text().splitlines()))
    summary=next(row['summary'] for row in records if 'summary' in row);durable=summary['sqlite']
    assert summary['observation_errors']==0 and not durable['failed'] and durable['queue_lost']==durable['write_lost']==0,'unhealthy writer'
    assert durable['persisted']==durable['observed']==count()>after,'final count does not reconcile or writer stopped early'
    print(f"PASS {sys.argv[3]} status reads and3 parsed reports during actual writes; durable rows {before}->{after}->{count()}; generated/accepted pairs {generated}",flush=True)
finally:
    if monitor is not None and monitor.poll() is None:
        monitor.send_signal(signal.SIGTERM)
        try:monitor.wait(timeout=15)
        except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
    if holder.poll() is None:
        holder.stdin.write('stop\n');holder.stdin.flush();holder.wait(timeout=5)
    stdout.close();stderr.close()
PY

e2e_section "Shutdown with a locked SQLite backlog"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" "${RANO_SHUTDOWN_BASELINE:-}" <<'PY' || e2e_fail "locked-backlog shutdown proof failed"
import hashlib,json,os,pathlib,select,signal,sqlite3,subprocess,sys,tempfile,time

candidate=sys.argv[1]
root=pathlib.Path(tempfile.mkdtemp(prefix='sqlite-shutdown-',dir=sys.argv[2]))
baseline=sys.argv[3]
pairs_to_add=20
shutdown_limit=8
print(f'retained shutdown fixtures={root}',flush=True)
holder_code=r'''
import json,os,socket,sys
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
held=[]
def add_pair():
    client=socket.create_connection(listener.getsockname(),timeout=5)
    server,_=listener.accept();held.append((client,server))
    return len(held)
add_pair()
print(json.dumps({'pid':os.getpid(),'port':listener.getsockname()[1],'pairs':len(held)}),flush=True)
for line in sys.stdin:
    if line.strip()=='stop':break
    if line.strip()=='open':print(json.dumps({'pairs':add_pair()}),flush=True)
for client,server in held:client.close();server.close()
listener.close()
'''

def run_case(binary,label,expect_bounded):
    binary=str(pathlib.Path(binary).resolve())
    assert os.access(binary,os.X_OK),f'{label} binary is not executable: {binary}'
    directory=root/label;directory.mkdir()
    database=directory/'events.sqlite'
    output_path=directory/'monitor.stdout.jsonl'
    error_path=directory/'monitor.stderr'
    stdout=open(output_path,'w');stderr=open(error_path,'w')
    holder=None;monitor=None;blocker=None
    receipt={'binary':binary,'sha256':hashlib.sha256(pathlib.Path(binary).read_bytes()).hexdigest(),
             'pairs_to_add':pairs_to_add,'shutdown_limit_seconds':shutdown_limit,
             'expect_bounded':expect_bounded}

    def records():
        # A concurrently written final line is not evidence until its newline.
        return [json.loads(line) for line in output_path.read_text().split('\n')[:-1] if line]

    def row_count():
        with sqlite3.connect(f'file:{database}?mode=ro',uri=True,timeout=1) as conn:
            return conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]

    def alive():
        assert holder.poll() is None,'held socket fixture stopped'
        assert monitor.poll() is None,f'monitor stopped before shutdown: {error_path.read_text()}'

    def wait_for_connections(expected):
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            alive()
            count=sum(row.get('event')=='connect' for row in records())
            assert count<=expected,f'unexpected duplicate connections: {count}>{expected}'
            if count==expected:return
            time.sleep(.01)
        raise AssertionError(f'{label} did not observe all {expected} held endpoints')

    try:
        holder=subprocess.Popen(['python3','-u','-c',holder_code,'claude'],executable=sys.executable,
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=open(directory/'holder.stderr','w'),text=True)
        assert select.select([holder.stdout],[],[],5)[0],'held socket fixture did not become ready'
        ready=json.loads(holder.stdout.readline());assert ready['pairs']==1
        command=[binary,'--no-config','--pid',str(ready['pid']),'--no-descendants','--no-dns','--no-banner',
            '--interval-ms','10','--db-flush-ms','1000','--db-batch-size','1000','--db-queue-max','10000',
            '--sqlite',str(database),'--json','--stats-interval-ms','0']
        receipt['command']=command;receipt['ready']=ready
        monitor=subprocess.Popen(command,stdout=stdout,stderr=stderr)
        wait_for_connections(2)
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            alive()
            try:
                with sqlite3.connect(f'file:{database}?mode=ro',uri=True,timeout=1) as conn:
                    before=conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
                    poll=conn.execute('SELECT last_poll_ts,poll_valid FROM sessions').fetchone()
                if before==2 and poll[0] is not None and poll[1]==1:break
            except sqlite3.OperationalError:pass
            time.sleep(.01)
        else:raise AssertionError('writer never published the initial two rows and valid poll')
        receipt['durable_before_lock']=before

        blocker=sqlite3.connect(database,timeout=5)
        blocker.execute('BEGIN IMMEDIATE')
        # Each acknowledged pair is held until the monitor emits its two opens.
        # This proves progressing polls, instead of assuming a sleep filled the queue.
        for pair in range(2,pairs_to_add+2):
            holder.stdin.write('open\n');holder.stdin.flush()
            assert select.select([holder.stdout],[],[],5)[0],'socket fixture failed to accept a pair'
            assert json.loads(holder.stdout.readline())['pairs']==pair
            wait_for_connections(2*pair)
        assert row_count()==before,'the external writer lock did not prevent persistence'
        receipt['observed_before_shutdown']=2*(pairs_to_add+1)
        started=time.monotonic();monitor.send_signal(signal.SIGTERM)
        exceeded=False
        try:status=monitor.wait(timeout=shutdown_limit)
        except subprocess.TimeoutExpired:exceeded=True;status=None
        receipt['held_lock_shutdown_seconds']=time.monotonic()-started
        receipt['exceeded_shutdown_limit']=exceeded
        if expect_bounded:
            assert not exceeded,f'candidate failed to exit within {shutdown_limit}s with the lock held'
            assert status==1,f'failed durable shutdown must exit 1, got {status}'
        else:
            assert exceeded,'baseline unexpectedly met the shutdown bound; counterexample did not discriminate'
            # Release the same real lock and let the old writer finish normally.
            # Its timed-out observation is retained without leaking a process.
            blocker.rollback()
            status=monitor.wait(timeout=15)
            assert status==1,f'baseline must report the real write failures, got {status}'

        stdout.flush();stderr.flush()
        observed=records()
        summaries=[row['summary'] for row in observed if 'summary' in row]
        assert len(summaries)==1,'missing or duplicate terminal summary'
        summary=summaries[0];durable=summary['sqlite']
        network=[row for row in observed if row.get('event') in ('connect','close','listen','bind')]
        assert len(network)==2*(pairs_to_add+1),'fixture did not produce the promised endpoint observations'
        assert all(row['event']=='connect' for row in network),'held sockets spuriously closed during shutdown'
        assert summary['connects']==summary['active']==len(network) and summary['closes']==0
        assert summary['observation_errors']==0 and not summary['log_failed'],'non-SQLite observation/output failure'
        assert durable['enabled'] and durable['failed'],'locked sink must be reported as failed'
        assert durable['observed']==len(network),'durable accounting does not match emitted observations'
        assert durable['queue_lost']==0,'this small fixture must not saturate the event queue'
        assert durable['write_lost']>0 and durable['metadata_lost']>0,'missing backlog loss accounting'
        assert durable['observed']==durable['persisted']+durable['queue_lost']+durable['write_lost']
        assert summary['sqlite_dropped']==durable['queue_lost']+durable['write_lost']
        with sqlite3.connect(f'file:{database}?mode=ro',uri=True,timeout=1) as conn:
            rows=conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
            sessions=conn.execute('SELECT end_ts,connects,closes FROM sessions').fetchall()
        assert rows==durable['persisted'],'persisted counter differs from independent SQLite query'
        assert len(sessions)==1,'unexpected monitoring sessions'
        error=durable.get('error','')
        assert 'database is locked' in error,'original SQLite error was lost'
        if expect_bounded:
            assert rows==before and durable['write_lost']==2*pairs_to_add
            assert sessions[0][0] is None,'locked finalization must not invent a successful end marker'
            assert 'shutdown retry budget exhausted' in error,'shared shutdown budget was not exercised'
            assert 'sqlite finalize failed' in error,'failed finalization was hidden'
        else:
            assert sessions[0][0] is not None and sessions[0][1:]==(len(network),0)
        receipt.update({'exit_status':status,'summary':summary,'durable_rows':rows,'session':sessions[0]})
        print(f"PASS {label}: held-lock shutdown={receipt['held_lock_shutdown_seconds']:.3f}s "
              f"exceeded_limit={exceeded} observed={durable['observed']} persisted={rows} "
              f"write_lost={durable['write_lost']} metadata_lost={durable['metadata_lost']}",flush=True)
    finally:
        # Unlock before waiting for either binary; only terminate our own children.
        if blocker is not None:
            blocker.rollback();blocker.close()
        if monitor is not None and monitor.poll() is None:
            monitor.send_signal(signal.SIGTERM)
            try:monitor.wait(timeout=15)
            except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=5)
        if holder is not None and holder.poll() is None:
            holder.stdin.write('stop\n');holder.stdin.flush()
            try:holder.wait(timeout=5)
            except subprocess.TimeoutExpired:holder.kill();holder.wait(timeout=5)
        stdout.close();stderr.close()
        (directory/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')

if baseline:run_case(baseline,'baseline',False)
run_case(candidate,'candidate',True)
PY

e2e_section "Final receipts survive a transient shutdown lock"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "Finalization retry regression failed"
import json,pathlib,signal,sqlite3,subprocess,sys,tempfile,time
binary=sys.argv[1]
root=pathlib.Path(tempfile.mkdtemp(prefix='finalization-retry-',dir=sys.argv[2]))
database=root/'events.sqlite'
stdout=(root/'stdout.jsonl').open('w')
stderr=(root/'stderr.log').open('w')
monitor=None
blocker=None
try:
    monitor=subprocess.Popen([binary,'--no-config','--pattern','__rano_absent_finalization_target__',
        '--domain-mode','ptr','--no-dns','--interval-ms','60000','--stats-interval-ms','0',
        '--summary-only','--json','--sqlite',str(database)],stdout=stdout,stderr=stderr)
    deadline=time.monotonic()+10
    while True:
        assert monitor.poll() is None,'monitor exited before the ready poll'
        try:
            with sqlite3.connect(database,timeout=.05) as conn:
                ready=conn.execute('SELECT run_id FROM sessions WHERE last_poll_ts IS NOT NULL').fetchall()
            if ready:
                assert len(ready)==1
                break
        except sqlite3.OperationalError:
            pass
        assert time.monotonic()<deadline,'initial poll was not published'
        time.sleep(.01)
    blocker=sqlite3.connect(database,timeout=1)
    blocker.execute('BEGIN IMMEDIATE')
    monitor.send_signal(signal.SIGTERM)
    # Polling sleeps observe shutdown within 50ms. Hold the lock past the
    # first 250ms finalization attempt, then release it during the retry.
    try:
        monitor.wait(timeout=.4)
        abandoned=True
    except subprocess.TimeoutExpired:
        abandoned=False
    blocker.rollback()
    blocker.close()
    blocker=None
    status=monitor.wait(timeout=3)
    stdout.flush()
    assert not abandoned,'writer abandoned the final receipts after one busy timeout'
    assert status==0,(root/'stderr.log').read_text()
    report=subprocess.run([binary,'report','--sqlite',str(database),'--latest','--strict','--json'],
        text=True,capture_output=True,timeout=5)
    (root/'report.json').write_text(report.stdout)
    (root/'report.stderr').write_text(report.stderr)
    assert report.returncode==0,report.stderr
    result=json.loads(report.stdout)
    assert result['session']['end_ts']
    assert result['session']['sqlite']['persisted']==result['summary']['total_events']==0
    assert result['quality']['state']=='no_recorded_failures'
    assert result['quality']['observation']['accounted_sessions']==1
    print('PASS finalization retries, atomic receipts, finalized empty session, strict report',flush=True)
finally:
    if blocker is not None:
        blocker.rollback()
        blocker.close()
    if monitor is not None and monitor.poll() is None:
        monitor.send_signal(signal.SIGTERM)
        try:monitor.wait(timeout=5)
        except subprocess.TimeoutExpired:monitor.kill();monitor.wait(timeout=2)
    stdout.close()
    stderr.close()
PY

e2e_section "Summary"
e2e_info "All SQLite concurrency tests passed"
