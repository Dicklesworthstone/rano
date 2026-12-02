#!/usr/bin/env bash
set -euo pipefail

INSTALLER_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/install.sh"
if [[ "${RANO_REAL_SOURCE_INSTALL:-0}" == 1 ]]; then
  SOURCE_BUILD_JOBS=1
  if [[ "$#" -gt 0 ]]; then
    [[ "$#" -eq 2 && "$1" == -j && "$2" =~ ^[1-9][0-9]*$ ]] || e2e_fail "Source-install mode accepts -j POSITIVE_JOBS"
    SOURCE_BUILD_JOBS="$2"
  fi
  e2e_section "Real pinned-source installation with redirected Cargo output"
  python3 - "$INSTALLER_PATH" "$E2E_OUTPUT_DIR" "$SOURCE_BUILD_JOBS" <<'PY' || e2e_fail "Real source installation failed"
import hashlib,json,os,pathlib,socket,subprocess,sys
installer=pathlib.Path(sys.argv[1]);root=pathlib.Path(sys.argv[2])/'source-install';root.mkdir()
temporary=root/'retained-tmp';temporary.mkdir();target=root/'redirected-cargo-output';destination=root/'bin'
env=os.environ.copy();env.update({'TMPDIR':str(temporary.resolve()),'CARGO_TARGET_DIR':str(target.resolve()),'CARGO_BUILD_JOBS':sys.argv[3],'RUSTUP_INIT_SKIP':'1','OWNER':'Dicklesworthstone','REPO':'rano','VERSION':'','SOURCE_REF':'','ARTIFACT_URL':'','CHECKSUM':'','CHECKSUM_URL':''})
result=subprocess.run(['bash',str(installer),'--from-source','--version','v0.2.0','--dest',str(destination.resolve()),'--verify','--no-gum'],capture_output=True,text=True,env=env,timeout=900)
(root/'install.stdout').write_text(result.stdout);(root/'install.stderr').write_text(result.stderr)
assert result.returncode==0,f'real source install failed: {result.stderr}'
checkouts=list(temporary.glob('*/src/.git'));assert len(checkouts)==1,'expected one retained source checkout'
checkout=checkouts[0].parent
revision=subprocess.check_output(['git','-C',str(checkout),'rev-parse','HEAD'],text=True).strip()
assert revision=='35041a2ea4304a63b012b32ab16e11e2a7b6b7b7','selected release was replaced by another ref'
assert f'resolved to {revision}' in result.stdout and f'source {revision};' in result.stdout,'installer reported tag object or another ref instead of actual source commit'
artifact_rows=list(map(json.loads,(checkout.parent/'build.jsonl').read_text().splitlines()))
executables=[row['executable'] for row in artifact_rows if row.get('reason')=='compiler-artifact' and row.get('target',{}).get('name')=='rano' and row.get('executable')]
assert len(executables)==1 and pathlib.Path(executables[0]).is_relative_to(target.resolve()),'actual Cargo artifact ignored the redirected output directory'
installed=destination/'rano'
assert hashlib.sha256(installed.read_bytes()).hexdigest()==hashlib.sha256(pathlib.Path(executables[0]).read_bytes()).hexdigest(),'installed bytes differ from the actual compiled executable'
assert subprocess.check_output([str(installed),'--version'],text=True).strip()=='rano 0.2.0','installed source version mismatch'
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen();client=socket.create_connection(listener.getsockname());server,_=listener.accept()
try:
    observed=subprocess.run([str(installed),'--no-config','--once','--no-dns','--no-sqlite','--json','--no-banner','--pid',str(os.getpid()),'--no-descendants'],capture_output=True,text=True,timeout=30)
    (root/'socket.stdout').write_text(observed.stdout);(root/'socket.stderr').write_text(observed.stderr)
    assert observed.returncode==0,observed.stderr
    rows=list(map(json.loads,observed.stdout.splitlines()));opens=[row for row in rows if row.get('event')=='connect'];summaries=[row['summary'] for row in rows if isinstance(row.get('summary'),dict)]
    assert len(opens)==2 and len(summaries)==1 and summaries[0]['connects']==2,'source-installed binary did not observe both actual held endpoints'
finally:client.close();server.close();listener.close()
(root/'receipt.json').write_text(json.dumps({'requested_tag':'v0.2.0','source_revision':revision,'executable':executables[0],'installed_sha256':hashlib.sha256(installed.read_bytes()).hexdigest(),'observed_endpoints':2},indent=2))
print('PASS real Git tag/immutable source, actual Cargo release executable in redirected directory, installed bytes/version and two held TCP endpoints; retained '+str(root),flush=True)
PY
  return 0
fi

RANO_BIN="${RANO_BIN:-${E2E_RANO_RELEASE}}"
[[ -x "$RANO_BIN" ]] || e2e_fail "Build the intended rano revision before installer tests"
e2e_section "Isolated real-binary archive installation and failure preservation"
python3 - "$RANO_BIN" "$INSTALLER_PATH" <<'PY' || e2e_fail "Installer archive/ref/tool/failure matrix failed"
import hashlib,json,os,pathlib,shutil,subprocess,sys,tarfile,tempfile
binary=pathlib.Path(sys.argv[1]).resolve();installer=pathlib.Path(sys.argv[2]).resolve()
root=pathlib.Path(tempfile.mkdtemp(prefix='rano-installer-'));print(f'Retained installer fixtures: {root}',flush=True)
version=subprocess.check_output([str(binary),'--version'],text=True).strip().removeprefix('rano ')
archive=root/'rano.tar'
with tarfile.open(archive,'w') as tar:tar.add(binary,arcname='rano')
digest=hashlib.sha256(archive.read_bytes()).hexdigest();sidecar=root/'rano.sha256';sidecar.write_text(f'{digest}  rano.tar\n')
def run(label,args,success,extra=None,path=None):
    destination=root/label;destination.mkdir();existing=destination/'rano';existing.write_text('preserved previous operator fixture\n')
    env=os.environ.copy();env.update({'OWNER':'Dicklesworthstone','REPO':'rano','VERSION':'','SOURCE_REF':'','ARTIFACT_URL':'','CHECKSUM':'','CHECKSUM_URL':'','RUSTUP_INIT_SKIP':'1'})
    if extra:env.update(extra)
    if path:env['PATH']=str(path)
    result=subprocess.run(['bash',str(installer),'--dest',str(destination),*args],capture_output=True,text=True,env=env,timeout=45)
    (root/f'{label}.stdout').write_text(result.stdout);(root/f'{label}.stderr').write_text(result.stderr)
    assert (result.returncode==0)==success,f'{label}: exit {result.returncode}, stderr={result.stderr}, stdout={result.stdout}'
    if success:
        assert hashlib.sha256(existing.read_bytes()).hexdigest()==hashlib.sha256(binary.read_bytes()).hexdigest(),'installed bytes differ from the actual compiled artifact'
        assert subprocess.check_output([str(existing),'--version'],text=True).strip()==f'rano {version}','installed executable version differs'
    else:assert existing.read_bytes()==b'preserved previous operator fixture\n',f'{label}: failed verification overwrote the prior fixture'
    assert not (destination/'.rano-install.lock').exists(),f'{label}: own lock was not retained/released'
    return result
base=['--version','v'+version,'--artifact-url',archive.as_uri(),'--checksum',digest,'--no-gum']
run('real-artifact',base+['--verify'],True)
quiet=run('real-artifact-quiet',base+['--verify','--quiet'],True);assert not quiet.stdout,'quiet install emitted ordinary output'
run('sidecar',['--version','v'+version,'--artifact-url',archive.as_uri(),'--checksum-url',sidecar.as_uri(),'--verify','--quiet'],True)
run('wrong-checksum',[*base[:-3],'--checksum','0'*64],False)
run('missing-archive',['--version','v'+version,'--artifact-url',(root/'absent.tar').as_uri(),'--checksum',digest],False)
truncated=root/'truncated.tar';truncated.write_bytes(archive.read_bytes()[:1024]);bad_digest=hashlib.sha256(truncated.read_bytes()).hexdigest()
run('truncated-archive',['--version','v'+version,'--artifact-url',truncated.as_uri(),'--checksum',bad_digest],False)
run('wrong-version',['--version','v99.0.0','--artifact-url',archive.as_uri(),'--checksum',digest],False)
collateral=root/'operator-data.txt';collateral.write_text('preserved operator data\n')
unsafe_archive=root/'unsafe.tar'
with tarfile.open(unsafe_archive,'w') as tar:
    info=tarfile.TarInfo('../operator-data.txt');payload=b'overwritten\n';info.size=len(payload)
    tar.addfile(info,__import__('io').BytesIO(payload));tar.add(binary,arcname='rano')
run('unsafe-archive-path',['--version','v'+version,'--artifact-url',unsafe_archive.as_uri(),'--checksum',hashlib.sha256(unsafe_archive.read_bytes()).hexdigest()],False)
assert collateral.read_text()=='preserved operator data\n','archive traversal changed unrelated fixture data'
link_archive=root/'linked.tar'
with tarfile.open(link_archive,'w') as tar:
    info=tarfile.TarInfo('rano');info.type=tarfile.SYMTYPE;info.linkname=str(binary);tar.addfile(info)
run('archive-symlink',['--version','v'+version,'--artifact-url',link_archive.as_uri(),'--checksum',hashlib.sha256(link_archive.read_bytes()).hexdigest()],False)
for index,args in enumerate([['--version'],['--dest'],['--ref'],['--unknown'],['--version','not-a-version'],['--ref','main'],['--from-source','--ref','main','--version','v'+version]]):
    run(f'invalid-argument-{index}',args,False)
def tools_dir(label,checksum_tool=None):
    directory=root/label;directory.mkdir()
    for name in ['bash','curl','uname','tr','awk','tar','find','head','install','mkdir','mktemp','mv','cat','cp','sed','grep','sh']:
        target=shutil.which(name);assert target,f'test prerequisite missing: {name}'
        (directory/name).symlink_to(target)
    if checksum_tool:
        target=shutil.which(checksum_tool);assert target,f'test prerequisite missing: {checksum_tool}'
        (directory/checksum_tool).symlink_to(target)
    return directory
run('stock-shasum',base+['--verify','--quiet'],True,path=tools_dir('shasum-tools','shasum'))
run('absent-sha-tool',base,False,path=tools_dir('no-sha-tools'))
broken=root/'broken-rano';broken.write_text('#!/usr/bin/env bash\nexit 7\n');broken.chmod(0o755)
bad_archive=root/'broken.tar'
with tarfile.open(bad_archive,'w') as tar:tar.add(broken,arcname='rano')
run('broken-verify',['--version','v'+version,'--artifact-url',bad_archive.as_uri(),'--checksum',hashlib.sha256(bad_archive.read_bytes()).hexdigest(),'--verify'],False)

# This controlled transport seam proves release-resolution refusal, not a live
# GitHub outage. The actual binary/archive/installed executions above are real.
transport=root/'transport-tools';transport.mkdir();curl=transport/'curl'
curl.write_text('#!/usr/bin/env python3\nimport json,os,sys\nopen(os.environ["CURL_CAPTURE"],"a").write(json.dumps(sys.argv[1:])+"\\n")\nprint("controlled unavailable transport",file=sys.stderr)\nsys.exit(22)\n');curl.chmod(0o755)
capture=root/'resolution-curl.jsonl'
run('resolution-failure',[],False,extra={'CURL_CAPTURE':str(capture)},path=str(transport)+os.pathsep+os.environ['PATH'])
calls=list(map(json.loads,capture.read_text().splitlines()))
assert len(calls)==2 and all('rano-installer (+https://github.com/Dicklesworthstone/rano)' in call for call in calls),'resolution transport/user-agent policy wrong'
# GitHub serves the latest release as minified JSON, with quoted name/body after
# tag_name. The tag must come from tag_name, not from the line's last quoted string.
api=root/'api-transport';api.mkdir();api_curl=api/'curl'
api_curl.write_text('''#!/usr/bin/env python3
import json,os,sys
if any(arg.endswith('/releases/latest') for arg in sys.argv[1:]):
    tag='v'+os.environ['API_VERSION']
    print(json.dumps({'url':'https://api.github.com/repos/Dicklesworthstone/rano/releases/1','tag_name':tag,'name':'Release '+tag[1:],'body':'notes with "quotes"'},separators=(',',':')))
    sys.exit(0)
print('controlled unavailable asset',file=sys.stderr)
sys.exit(22)
''');api_curl.chmod(0o755)
latest=run('minified-latest',['--no-gum'],False,extra={'API_VERSION':version},path=str(api)+os.pathsep+os.environ['PATH'])
assert f'Resolved latest version: v{version}' in latest.stdout+latest.stderr,'latest tag not read from minified release JSON'
assert 'Invalid version' not in latest.stdout+latest.stderr,'release name/body mistaken for the tag'
baseline=os.environ.get('RANO_INSTALLER_BASELINE')
if baseline:
    # The old installer reaches an unrequested source clone after inventing a
    # release. Stop that controlled clone before any real Git/Cargo operation.
    baseline_git=transport/'git'
    baseline_git.write_text('#!/usr/bin/env python3\nimport json,os,sys\nopen(os.environ["BASELINE_GIT_CAPTURE"],"a").write(json.dumps(sys.argv[1:])+"\\n")\nsys.exit(128)\n');baseline_git.chmod(0o755)
    baseline_calls=root/'baseline-git.jsonl';destination=root/'baseline-refused';destination.mkdir()
    env=os.environ.copy();env.update({'PATH':str(transport)+os.pathsep+os.environ['PATH'],'VERSION':'','OWNER':'Dicklesworthstone','REPO':'rano','RUSTUP_INIT_SKIP':'1','CURL_CAPTURE':str(root/'baseline-curl.jsonl'),'BASELINE_GIT_CAPTURE':str(baseline_calls)})
    old=subprocess.run(['bash',baseline,'--dest',str(destination),'--no-gum'],capture_output=True,text=True,env=env,timeout=30)
    (root/'baseline-resolution.stdout').write_text(old.stdout);(root/'baseline-resolution.stderr').write_text(old.stderr)
    assert old.returncode!=0 and 'defaulting to v0.2.1' in old.stdout and 'falling back to build-from-source' in old.stdout,'declared baseline no longer reproduces invented version/source fallback'
    git_calls=list(map(json.loads,baseline_calls.read_text().splitlines()))
    assert len(git_calls)==1 and git_calls[0][0]=='clone' and '--branch' not in git_calls[0],'baseline did not select uncontrolled default source'
    print('PASS declared baseline invents unreleasedv0.2.1 and attempts unrequested default-source clone; candidate refuses before either',flush=True)

# Controlled Git/Cargo protocol seams test ref selection and artifact-path
# routing. They do not claim to compile Rust or qualify a source-built release.
source_tools=root/'source-tools';source_tools.mkdir();git_capture=root/'git-calls.jsonl';cargo_capture=root/'cargo-calls.jsonl'
fake_git=source_tools/'git'
fake_git.write_text('''#!/usr/bin/env python3
import json,os,pathlib,sys
args=sys.argv[1:];open(os.environ['GIT_CAPTURE'],'a').write(json.dumps(args)+'\\n')
if 'init' in args or 'clone' in args:pathlib.Path(args[-1]).mkdir(parents=True,exist_ok=True)
if 'fetch' in args and os.environ.get('MISSING_SOURCE_REF')=='1':
    print('controlled nonexistent requested ref',file=sys.stderr);sys.exit(128)
if 'rev-parse' in args:print('0123456789abcdef0123456789abcdef01234567')
''');fake_git.chmod(0o755)
fake_cargo=source_tools/'cargo'
fake_cargo.write_text('''#!/usr/bin/env python3
import json,os,pathlib,shutil,sys
open(os.environ['CARGO_CAPTURE'],'a').write(json.dumps({'args':sys.argv[1:],'cwd':os.getcwd(),'target_dir':os.environ.get('CARGO_TARGET_DIR')})+'\\n')
target=pathlib.Path(os.environ['CARGO_TARGET_DIR'])/'custom-triple'/'release'/'rano';target.parent.mkdir(parents=True,exist_ok=True)
# The preserved input may be read-only; a Cargo output remains executable and
# replaceable by the next invocation of this controlled artifact-path seam.
shutil.copyfile(os.environ['REAL_RANO_FIXTURE'],target);target.chmod(0o755)
print(json.dumps({'reason':'compiler-artifact','target':{'name':'rano','kind':['bin']},'executable':str(target)}))
''');fake_cargo.chmod(0o755)
source_env={'GIT_CAPTURE':str(git_capture),'CARGO_CAPTURE':str(cargo_capture),'REAL_RANO_FIXTURE':str(binary),'CARGO_TARGET_DIR':str(root/'redirected target')}
source_path=str(source_tools)+os.pathsep+os.environ['PATH']
run('source-ref-seam',['--from-source','--ref','reviewed-branch','--quiet','--verify'],True,extra=source_env,path=source_path)
git_calls=list(map(json.loads,git_capture.read_text().splitlines()))
assert any('fetch' in call and call[-1]=='refs/heads/reviewed-branch' for call in git_calls),'selected source branch was ignored'
assert any('rev-parse' in call and '--verify' in call and call[-1]=='FETCH_HEAD^{commit}' for call in git_calls),'source ref was not peeled to a verified commit'
assert any('checkout' in call and call[-1]=='0123456789abcdef0123456789abcdef01234567' for call in git_calls),'resolved immutable source commit was not checked out'
assert any('http.userAgent=rano-installer (+https://github.com/Dicklesworthstone/rano)' in call for call in git_calls),'Git transport user agent missing'
cargo_calls=list(map(json.loads,cargo_capture.read_text().splitlines()))
assert cargo_calls[-1]['args']==['build','--locked','--release','--message-format=json-render-diagnostics'],'source build flags changed'
assert cargo_calls[-1]['target_dir']==str(root/'redirected target'),'Cargo target override lost'
run('source-tag-seam',['--from-source','--version','v'+version,'--quiet'],True,extra=source_env,path=source_path)
git_calls=list(map(json.loads,git_capture.read_text().splitlines()))
assert any('fetch' in call and call[-1]=='refs/tags/v'+version for call in git_calls),'source install ignored the selected release tag'
run('nonexistent-tag-seam',['--from-source','--version','v99.0.0','--quiet'],False,extra={**source_env,'MISSING_SOURCE_REF':'1'},path=source_path)
run('source-version-mismatch-seam',['--from-source','--version','v99.0.0','--quiet'],False,extra=source_env,path=source_path)

# Exercise failures after the verified artifact is ready, while the real
# platform install command copies it. Limit only that command's file writes;
# downloads, extraction, and the prior executable are not test substitutes.
fault_tools=root/'copy-fault-tools';fault_tools.mkdir()
fault_install=fault_tools/'install'
fault_install.write_text('#!'+sys.executable+'''\nimport json,os,pathlib,resource,signal,subprocess,sys
mode=os.environ['INSTALL_COPY_FAULT']
capture=pathlib.Path(os.environ['INSTALL_COPY_CAPTURE'])
if mode=='file-size-limit':
    resource.setrlimit(resource.RLIMIT_FSIZE,(4096,4096))
    signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
result=subprocess.run([os.environ['REAL_INSTALL_COMMAND'],*sys.argv[1:]],restore_signals=False)
destination=pathlib.Path(sys.argv[-1])
record={'mode':mode,'args':sys.argv[1:],'returncode':result.returncode,
        'copied_bytes':destination.stat().st_size if destination.exists() else None}
capture.write_text(json.dumps(record))
if result.returncode:sys.exit(1)
if mode=='corrupt-copy':
    with destination.open('r+b') as output:
        output.seek(-1,2);last=output.read(1);output.seek(-1,2)
        output.write(bytes([last[0]^1]))
elif mode=='interrupt-copy':
    os.kill(os.getppid(),signal.SIGTERM)
''')
fault_install.chmod(0o755)
for route in ('archive','source'):
    for fault in ('file-size-limit','corrupt-copy','interrupt-copy'):
        label=f'{route}-{fault}'
        fault_capture=root/f'{label}-copy.json'
        fault_env={'INSTALL_COPY_FAULT':fault,'INSTALL_COPY_CAPTURE':str(fault_capture),
                   'REAL_INSTALL_COMMAND':shutil.which('install')}
        args=base+['--verify','--quiet']
        fault_path=str(fault_tools)+os.pathsep+os.environ['PATH']
        if route=='source':
            fault_env.update(source_env)
            args=['--from-source','--ref','reviewed-branch','--verify','--quiet']
            fault_path=str(fault_tools)+os.pathsep+source_path
        result=run(label,args,False,extra=fault_env,path=fault_path)
        assert fault_capture.exists(),f'{label}: fixture never reached the actual install copy'
        receipt=json.loads(fault_capture.read_text())
        if fault=='file-size-limit':
            assert receipt['returncode']!=0 and receipt['copied_bytes']==4096,receipt
        else:
            assert receipt['returncode']==0 and receipt['copied_bytes']==binary.stat().st_size,receipt
        if fault=='corrupt-copy':
            assert 'Staged executable checksum mismatch' in result.stderr,result.stderr
        print(f'PASS {label}: actual copy fault leaves previous destination intact',flush=True)
print('PASS actual archive/checksum/install/version/quiet/shasum; missing/truncated/mismatched/broken/argument failures preserve prior fixture; controlled release-resolution refusal',flush=True)
print('PASS controlled Git/Cargo seams: exact branch/tag/commit routing and actual Cargo executable path; absent refs/version mismatches refuse. No Rust source-build qualification claimed.',flush=True)
PY

e2e_section "Updater transport failure and installer environment/argv routing"
python3 - "$RANO_BIN" <<'PY' || e2e_fail "Updater transport/environment/argv matrix failed"
import json,os,pathlib,subprocess,sys,tempfile
binary=str(pathlib.Path(sys.argv[1]).resolve());root=pathlib.Path(tempfile.mkdtemp(prefix='rano-updater-'));tools=root/'tools';tools.mkdir()
curl=tools/'curl'
script='''#!/usr/bin/env bash
python3 - "$@" <<'CAPTURE'
import json,os,pathlib,sys
pathlib.Path(os.environ['INSTALLER_CAPTURE']).write_text(json.dumps({'args':sys.argv[1:],'owner':os.environ.get('OWNER'),'repo':os.environ.get('REPO')}))
CAPTURE
exit "${INSTALLER_EXIT:-0}"
'''
curl.write_text('''#!/usr/bin/env python3
import json,os,pathlib,sys
pathlib.Path(os.environ['CURL_CAPTURE']).write_text(json.dumps({'args':sys.argv[1:],'owner':os.environ.get('OWNER'),'repo':os.environ.get('REPO')}))
mode=os.environ.get('CURL_MODE','success')
if mode!='empty':sys.stdout.write(os.environ['CONTROLLED_INSTALLER'])
if mode=='failure':print('controlled transport failure',file=sys.stderr);sys.exit(22)
''');curl.chmod(0o755)
destination=str(root/"literal '$PATH;\ninstaller destination")
args=['update','--owner','audited-owner','--repo','audited-repo','--branch','feature/routing','--version','v0.2.1','--dest',destination,'--from-source','--verify','--quiet','--no-gum','--easy-mode']
for label,mode,installer_exit,success in [('success','success','0',True),('curl-failure','failure','0',False),('empty-download','empty','0',False),('installer-failure','success','17',False)]:
    capture=root/f'{label}-installer.json';curl_capture=root/f'{label}-curl.json'
    env=os.environ.copy();env.update({'PATH':str(tools)+os.pathsep+env['PATH'],'OWNER':'parent-owner','REPO':'parent-repo','INSTALLER_CAPTURE':str(capture),'CURL_CAPTURE':str(curl_capture),'CONTROLLED_INSTALLER':script,'CURL_MODE':mode,'INSTALLER_EXIT':installer_exit})
    result=subprocess.run([binary,*args],capture_output=True,text=True,env=env,timeout=20)
    (root/f'{label}.stdout').write_text(result.stdout);(root/f'{label}.stderr').write_text(result.stderr)
    assert (result.returncode==0)==success,f'{label}: exit {result.returncode}: {result.stderr}'
    downloaded=json.loads(curl_capture.read_text())
    assert 'https://raw.githubusercontent.com/audited-owner/audited-repo/feature/routing/install.sh' in downloaded['args'],'custom installer URL routing incorrect'
    assert any(arg.startswith('rano-updater/') and arg.endswith(' (+https://github.com/Dicklesworthstone/rano)') for arg in downloaded['args']),'updater transport user agent missing'
    if mode in ('failure','empty'):assert not capture.exists(),'installer started despite failed/empty download'
    else:
        installed=json.loads(capture.read_text())
        assert (installed['owner'],installed['repo'])==('audited-owner','audited-repo'),'OWNER/REPO applied to transport rather than installer'
        assert installed['args']==['--version','v0.2.1','--easy-mode','--dest',destination,'--from-source','--verify','--quiet','--no-gum'],'literal arguments were changed or evaluated'

# Use a real unrelated Git working tree: normal updater invocation must never
# promote its origin into executable installation policy. The transport seam
# only returns the harmless receipt script above; no network or install occurs.
project=root/'unrelated-project';project.mkdir()
git_env=os.environ.copy()
for key in ('GIT_DIR','GIT_WORK_TREE','GIT_COMMON_DIR','GIT_INDEX_FILE'):
    git_env.pop(key,None)
subprocess.run(['git','init','--quiet','-b','main',str(project)],env=git_env,check=True)
subprocess.run(['git','-C',str(project),'remote','add','origin','https://github.com/unrelated-fixture-owner/unrelated-fixture-project.git'],env=git_env,check=True)

def source_case(label,arguments=(),overrides=None,expected=None,error=None,executable=binary):
    capture=root/f'{label}-installer.json';curl_capture=root/f'{label}-curl.json'
    env=git_env.copy()
    for key in ('RANO_OWNER','RANO_REPO','RANO_BRANCH'):
        env.pop(key,None)
    env.update({'PATH':str(tools)+os.pathsep+env['PATH'],'OWNER':'ambient-installer-owner','REPO':'ambient-installer-repo',
                'INSTALLER_CAPTURE':str(capture),'CURL_CAPTURE':str(curl_capture),
                'CONTROLLED_INSTALLER':script,'CURL_MODE':'success','INSTALLER_EXIT':'0'})
    if overrides:env.update(overrides)
    result=subprocess.run([executable,'update',*arguments],cwd=project,capture_output=True,text=True,env=env,timeout=20)
    (root/f'{label}.stdout').write_text(result.stdout);(root/f'{label}.stderr').write_text(result.stderr)
    if error:
        assert result.returncode!=0 and error in result.stderr,f'{label}: invalid source was accepted or diagnostic was unhelpful: {result}'
        assert not curl_capture.exists() and not capture.exists(),f'{label}: invalid source reached transport or execution'
    else:
        assert result.returncode==0 and expected is not None,f'{label}: {result.stderr}'
        downloaded=json.loads(curl_capture.read_text());installed=json.loads(capture.read_text())
        owner,repo,reference=expected
        assert downloaded['args'][downloaded['args'].index('--url')+1]==f'https://raw.githubusercontent.com/{owner}/{repo}/{reference}/install.sh',downloaded
        assert (installed['owner'],installed['repo'])==(owner,repo),installed
    return result

official=('Dicklesworthstone','rano','main')
source_case('fixed-default-inside-unrelated-project',expected=official)
source_case('explicit-env-pair',overrides={'RANO_OWNER':'env-owner','RANO_REPO':'rano.fork_2','RANO_BRANCH':'feature/env'},expected=('env-owner','rano.fork_2','feature/env'))
source_case('explicit-cli-overrides-partial-env',['--owner','cli-owner','--repo','cli-repo'],{'RANO_OWNER':'invalid/ignored'},('cli-owner','cli-repo','main'))
source_case('explicit-cli-overrides-env-pair',['--owner','cli-owner','--repo','cli-repo','--branch','feature/cli'],{'RANO_OWNER':'env-owner','RANO_REPO':'env-repo','RANO_BRANCH':'feature/env'},('cli-owner','cli-repo','feature/cli'))
source_case('partial-env-owner',overrides={'RANO_OWNER':'owner'},error='must be set together')
source_case('partial-env-repo',overrides={'RANO_REPO':'repo'},error='must be set together')
source_case('partial-cli-owner',['--owner','owner'],{'RANO_OWNER':'env-owner','RANO_REPO':'env-repo'},error='--repo')
source_case('partial-cli-repo',['--repo','repo'],{'RANO_OWNER':'env-owner','RANO_REPO':'env-repo'},error='--owner')
for index,invalid in enumerate(('', '..', 'owner/repo', 'owner%2Frepo', 'owner?query', 'owner#fragment', 'owner\\repo', 'owner name', 'owner\n', 'équipe')):
    source_case(f'invalid-cli-owner-{index}',['--owner',invalid,'--repo','rano'],error='--owner')
    source_case(f'invalid-cli-repo-{index}',['--owner','owner','--repo',invalid],error='--repo')
    source_case(f'invalid-env-owner-{index}',overrides={'RANO_OWNER':invalid,'RANO_REPO':'rano'},error='RANO_OWNER')
    source_case(f'invalid-env-repo-{index}',overrides={'RANO_OWNER':'owner','RANO_REPO':invalid},error='RANO_REPO')
for index,reference in enumerate(('', '../other', 'main/../other', '/main', 'main//other', '.hidden', 'main.lock', 'main\n', 'main?query')):
    source_case(f'invalid-cli-ref-{index}',['--branch',reference],error='--branch/RANO_BRANCH')
    source_case(f'invalid-env-ref-{index}',overrides={'RANO_BRANCH':reference},error='--branch/RANO_BRANCH')
for index,(reference,encoded) in enumerate((('feature/routing','feature/routing'),('refs/tags/v0.2.2','refs/tags/v0.2.2'),('topic#one','topic%23one'),('topic%2Fone','topic%252Fone'),('münchen/topic','m%C3%BCnchen/topic'))):
    source_case(f'literal-ref-{index}',['--branch',reference],expected=('Dicklesworthstone','rano',encoded))
if os.name=='posix':
    non_utf8=os.fsdecode(b'\xff')
    source_case('non-utf8-env-owner',overrides={'RANO_OWNER':non_utf8,'RANO_REPO':'repo'},error='RANO_OWNER must be valid UTF-8')
    source_case('non-utf8-env-repo',overrides={'RANO_OWNER':'owner','RANO_REPO':non_utf8},error='RANO_REPO must be valid UTF-8')
    source_case('non-utf8-env-ref',overrides={'RANO_BRANCH':non_utf8},error='RANO_BRANCH must be valid UTF-8')
    source_case('explicit-cli-overrides-non-utf8-env',['--owner','cli-owner','--repo','cli-repo','--branch','chosen-ref'],{'RANO_OWNER':non_utf8,'RANO_REPO':non_utf8,'RANO_BRANCH':non_utf8},('cli-owner','cli-repo','chosen-ref'))
baseline=os.environ.get('RANO_UPDATE_SOURCE_BASELINE')
if baseline:
    baseline=str(pathlib.Path(baseline).resolve())
    source_case('baseline-executes-unrelated-origin',expected=('unrelated-fixture-owner','unrelated-fixture-project','main'),executable=baseline)
    source_case('baseline-unescaped-ref',['--owner','chosen-owner','--repo','chosen-repo','--branch','topic#one'],expected=('chosen-owner','chosen-repo','topic#one'),executable=baseline)
    print('PASS baseline discrimination: ambient working tree selected executable code and literal ref fragment changed URL meaning; candidate rejects implicit source selection and preserves ref bytes',flush=True)
print('PASS fixed default source, explicit CLI/env precedence, early rejection before transport, and literal Git ref routing from an unrelated working tree',flush=True)
print(f'PASS controlled updater transport/environment/literal argv and failure propagation; fixtures retained: {root}. No remote service or operator binary modified.',flush=True)
PY
