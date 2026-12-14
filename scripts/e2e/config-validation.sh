#!/usr/bin/env bash
# E2E Test: Config Validation
# Tests the configuration validation system
#
# This test verifies:
# - 'rano config check' validates config files
# - Valid config files pass validation
# - Unknown keys produce warnings
# - Invalid values produce errors
# - Invalid TOML produces errors
# - 'rano config show' displays resolved config
# - 'rano config paths' lists correct paths
#
# Prerequisites:
# - rano binary built (cargo build)

set -euo pipefail

RANO="${RANO:-${E2E_RANO_DEBUG}}"
TEMP_CONFIG_DIR=""

# Cleanup on exit
cleanup() {
    e2e_info "Retained config fixtures: ${TEMP_CONFIG_DIR}"
}
trap cleanup EXIT

e2e_section "Setup"
e2e_info "rano=${RANO}"

# Ensure rano binary exists
if [ ! -x "${RANO}" ]; then
    e2e_fail "rano binary not found at ${RANO}. Run 'cargo build' first."
fi

# Create temporary config directory
TEMP_CONFIG_DIR="$(mktemp -d)"
export XDG_CONFIG_HOME="${TEMP_CONFIG_DIR}/.config"
unset RANO_CONFIG RANO_CONFIG_TOML
mkdir -p "${TEMP_CONFIG_DIR}/.config/rano/presets"
e2e_info "temp_config_dir=${TEMP_CONFIG_DIR}"

# Test 1: Valid config file passes validation
e2e_section "Test 1: Valid config file passes validation"

cat > "${TEMP_CONFIG_DIR}/.config/rano/config.conf" << 'EOF'
# Valid configuration
pattern=claude,codex
interval_ms=1000
json=false
no_banner=true
stats_interval_ms=2000
stats_view=provider,domain
EOF
e2e_info "Created valid config at ${TEMP_CONFIG_DIR}/.config/rano/config.conf"

e2e_run "check valid config" "${RANO}" config check

e2e_assert_last_status 0
e2e_assert_last_contains "Configuration is valid"
e2e_info "PASS: Valid config passes validation"

# Test 2: Unknown key produces warning
e2e_section "Test 2: Unknown key produces warning"

cat > "${TEMP_CONFIG_DIR}/.config/rano/config.conf" << 'EOF'
pattern=claude
unknwon_typo=value
interval_ms=1000
EOF

e2e_run "check unknown key" "${RANO}" config check

# Should succeed but with warnings
e2e_assert_last_status 0
e2e_assert_last_contains "warning"
e2e_assert_last_contains "unknown key"
e2e_assert_last_contains "unknwon_typo"
e2e_info "PASS: Unknown key produces warning"

# Test 3: Invalid number produces error
e2e_section "Test 3: Invalid number produces error"

cat > "${TEMP_CONFIG_DIR}/.config/rano/config.conf" << 'EOF'
interval_ms=not_a_number
EOF

e2e_run "check invalid number" "${RANO}" config check || true

# Should fail with error
if [ "${E2E_LAST_STATUS}" -eq 0 ]; then
    e2e_fail "Expected error for invalid number, but got success"
fi
e2e_assert_last_contains "error"
e2e_assert_last_contains "integer"
e2e_info "PASS: Invalid number produces error"

# Test 4: Invalid boolean produces error
e2e_section "Test 4: Invalid boolean produces error"

cat > "${TEMP_CONFIG_DIR}/.config/rano/config.conf" << 'EOF'
json=maybe
EOF

e2e_run "check invalid boolean" "${RANO}" config check || true

# Should fail with error
if [ "${E2E_LAST_STATUS}" -eq 0 ]; then
    e2e_fail "Expected error for invalid boolean, but got success"
fi
e2e_assert_last_contains "error"
e2e_assert_last_contains "boolean"
e2e_info "PASS: Invalid boolean produces error"

# Test 5: Invalid enum value produces error
e2e_section "Test 5: Invalid enum value produces error"

cat > "${TEMP_CONFIG_DIR}/.config/rano/config.conf" << 'EOF'
domain_mode=invalid_mode
EOF

e2e_run "check invalid enum" "${RANO}" config check || true

# Should fail with error
if [ "${E2E_LAST_STATUS}" -eq 0 ]; then
    e2e_fail "Expected error for invalid enum, but got success"
fi
e2e_assert_last_contains "error"
e2e_assert_last_contains "auto, ptr, pcap"
e2e_info "PASS: Invalid enum value produces error"

# Test 6: Invalid TOML produces error
e2e_section "Test 6: Invalid TOML produces error"

# Remove the conf file first
mv "${TEMP_CONFIG_DIR}/.config/rano/config.conf" "${TEMP_CONFIG_DIR}/case5-config.conf"

# Create invalid TOML
cat > "${TEMP_CONFIG_DIR}/.config/rano/rano.toml" << 'EOF'
[providers
mode = "merge"
invalid toml syntax {{{{
EOF

e2e_run "check invalid toml" "${RANO}" config check || true

# Should fail with error
if [ "${E2E_LAST_STATUS}" -eq 0 ]; then
    e2e_fail "Expected error for invalid TOML, but got success"
fi
e2e_assert_last_contains "error"
e2e_assert_last_contains "TOML"
e2e_info "PASS: Invalid TOML produces error"

# Test 7: Valid TOML passes validation
e2e_section "Test 7: Valid TOML passes validation"

cat > "${TEMP_CONFIG_DIR}/.config/rano/rano.toml" << 'EOF'
[providers]
mode = "merge"
anthropic = ["claude", "acme-claude"]
openai = ["codex"]
EOF

e2e_run "check valid toml" "${RANO}" config check

e2e_assert_last_status 0
e2e_assert_last_contains "valid"
e2e_info "PASS: Valid TOML passes validation"

# Test 8: 'config show' displays resolved config
e2e_section "Test 8: config show displays resolved config"

cat > "${TEMP_CONFIG_DIR}/.config/rano/config.conf" << 'EOF'
pattern=test-pattern
interval_ms=500
EOF

e2e_run "config show" "${RANO}" config show

e2e_assert_last_status 0
e2e_assert_last_contains "pattern"
e2e_assert_last_contains "test-pattern"
e2e_assert_last_contains "interval_ms"
e2e_assert_last_contains "500"
e2e_info "PASS: config show displays resolved config"

# Test 9: 'config show --json' outputs JSON
e2e_section "Test 9: config show --json outputs JSON"

e2e_run "config show json" "${RANO}" config show --json

e2e_assert_last_status 0
e2e_assert_last_contains "{"
e2e_assert_last_contains "}"
e2e_assert_last_contains "pattern"
e2e_info "PASS: config show --json outputs JSON"

# Test 10: 'config paths' lists search locations
e2e_section "Test 10: config paths lists search locations"

e2e_run "config paths" "${RANO}" config paths

e2e_assert_last_status 0
e2e_assert_last_contains "config.conf"
e2e_assert_last_contains "rano.toml"
e2e_assert_last_contains ".config/rano"
e2e_info "PASS: config paths lists search locations"

# Test 11: Invalid stats_view value produces error
e2e_section "Test 11: Invalid stats_view value produces error"

cat > "${TEMP_CONFIG_DIR}/.config/rano/config.conf" << 'EOF'
stats_view=provider,invalid_view
EOF

e2e_run "check invalid stats_view" "${RANO}" config check || true

# Should fail with error
if [ "${E2E_LAST_STATUS}" -eq 0 ]; then
    e2e_fail "Expected error for invalid stats_view, but got success"
fi
e2e_assert_last_contains "error"
e2e_assert_last_contains "invalid value"
e2e_info "PASS: Invalid stats_view value produces error"

# Test 12: Zero value for db_batch_size produces error
e2e_section "Test 12: Zero value for required positive integer produces error"

cat > "${TEMP_CONFIG_DIR}/.config/rano/config.conf" << 'EOF'
db_batch_size=0
EOF

e2e_run "check zero db_batch_size" "${RANO}" config check || true

# Should fail with error
if [ "${E2E_LAST_STATUS}" -eq 0 ]; then
    e2e_fail "Expected error for zero db_batch_size, but got success"
fi
e2e_assert_last_contains "error"
e2e_assert_last_contains ">= 1"
e2e_info "PASS: Zero value for required positive integer produces error"

# Test 13: Invalid TOML provider mode produces error
e2e_section "Test 13: Invalid TOML provider mode produces error"

mv "${TEMP_CONFIG_DIR}/.config/rano/config.conf" "${TEMP_CONFIG_DIR}/case12-config.conf"
cat > "${TEMP_CONFIG_DIR}/.config/rano/rano.toml" << 'EOF'
[providers]
mode = "invalid_mode"
EOF

e2e_run "check invalid provider mode" "${RANO}" config check || true

# Should fail with error
if [ "${E2E_LAST_STATUS}" -eq 0 ]; then
    e2e_fail "Expected error for invalid provider mode, but got success"
fi
e2e_assert_last_contains "error"
e2e_assert_last_contains "merge, replace"
e2e_info "PASS: Invalid TOML provider mode produces error"

e2e_section "Effective settings, actual sources and real monitored sockets"
python3 - "${RANO}" "${TEMP_CONFIG_DIR}" <<'PY' || e2e_fail "effective configuration CLI matrix failed"
import json,os,pathlib,socket,sqlite3,subprocess,sys,time
# Each case changes cwd; retain the runner's actual executable location.
binary=str(pathlib.Path(sys.argv[1]).resolve(strict=True))
root=pathlib.Path(sys.argv[2])/'effective';root.mkdir()
xdg=root/'xdg';settings=xdg/'rano';presets=settings/'presets';presets.mkdir(parents=True)
env=os.environ.copy()
for key in ['HOME','RANO_CONFIG','RANO_CONFIG_TOML']:env.pop(key,None)
env['XDG_CONFIG_HOME']=str(xdg)
sequence=0
def call(args,label,environment=None,executable=None):
    global sequence
    sequence+=1
    result=subprocess.run([executable or binary,*args],cwd=root,env=environment or env,capture_output=True,text=True,timeout=30)
    (root/f'{sequence:03d}-{label}.stdout').write_text(result.stdout)
    (root/f'{sequence:03d}-{label}.stderr').write_text(result.stderr)
    return result
def show(options=(),environment=None):
    result=call(['config','show','--json','--',*options],'show',environment)
    assert result.returncode==0,f'show failed: {result.stderr}'
    parsed=json.loads(result.stdout)
    assert isinstance(parsed['effective'],dict) and isinstance(parsed['origins'],dict) and isinstance(parsed['sources'],list),'not effective configuration'
    return parsed,result
defaults,_=show(['--no-config'])
for key,value in {'interval_ms':1000,'db_flush_ms':1000,'db_batch_size':200,'db_queue_max':10000,'include_udp':True,'include_listening':False,'stats_interval_ms':5000,'stats_width':40,'stats_top':5,'stats_view':['provider'],'pcap_cache_max':10000,'pcap_sni_ports':[443],'retry_threshold':3,'retry_window_ms':60000,'redact_cmdline':'off','alert_unknown_grace_ms':0}.items():
    assert defaults['effective'][key]==value,f'wrong typed default {key}'
    assert defaults['origins'][key]=='defaults',f'wrong default origin {key}'
assert defaults['effective']['pattern']==['claude','codex','gemini'],'wrong default process roster'
assert defaults['introspection_redacted'] is True,'masking policy omitted'
schema={
 'pattern':['first','second'],'exclude_pattern':['ignore-a','ignore-b'],'pid':[4294967295],
 'pid_netns':True,'no_descendants':True,'interval_ms':17,'json':True,'summary_only':False,'pcap':False,'domain_mode':'ptr',
 'no_dns':True,'include_udp':True,'include_listening':True,'show_ancestry':True,
 'log_file':str(root/'schema.jsonl'),'log_dir':str(root/'schema-logs'),'log_format':'json','once':True,
 'color':'never','sqlite':str(root/'schema.sqlite'),'no_sqlite':True,'db_batch_size':3,'db_flush_ms':7,
 'db_queue_max':11,'pcap_interface':'lo','pcap_cache_max':100,'pcap_sni_ports':[443,8443,9443],'stats_interval_ms':0,'stats_width':19,
 'stats_top':2,'stats_view':['provider','process'],'stats_cycle_ms':0,'no_banner':True,'theme':'mono',
 'session_name':'schema','alert_domain':['one.test','two.test'],'alert_new_peer':'baseline','alert_max_connections':2,
 'alert_max_per_provider':1,'alert_duration_ms':3,'alert_active_duration_ms':5,'alert_unknown_domain':True,'alert_unknown_grace_ms':1500,'alert_bell':False,
 'alert_cooldown_ms':0,'no_alerts':True,'redact_cmdline':'all','retry_threshold':2,'retry_window_ms':3,
}
schema_path=root/'all-keys.conf'
def encoded(value):
    if isinstance(value,bool):return str(value).lower()
    if isinstance(value,list):return ','.join(map(str,value))
    return str(value)
schema_path.write_text('# Every public KV setting, with independently declared typed expectations.\n'+''.join(f' {key} = {encoded(value)} # setting\n' for key,value in schema.items()))
all_keys,_=show(['--config',str(schema_path)])
assert all_keys['effective']==schema,'a supported setting was omitted, mistyped or wired to the wrong field'
assert all(all_keys['origins'][key]==str(schema_path) for key in schema),'source origin omitted for a supported key'
assert call(['config','check','--config',str(schema_path)],'check-all-keys').returncode==0,'checker rejected valid all-key schema'
ports_override,_=show(['--config',str(schema_path),'--pcap-sni-ports','9443,8443,9443'])
assert ports_override['effective']['pcap_sni_ports']==[8443,9443],'CLI SNI ports did not replace and normalize the config list'
assert ports_override['origins']['pcap_sni_ports']=='cli','SNI port override source omitted'
marker='rano-config-'+root.parent.name.lower()
secret='sk-ant-api03-fixture-credential-never-real'
kv=settings/'config.conf';kv.write_text(f'interval_ms=333\ninclude_udp=false\npattern=from-kv\nstats_view=domain\nunknown_api_key={secret}\n')
(presets/'audit.conf').write_text('summary_only=false\ninclude_udp=true\ninterval_ms=222\npattern=from-audit\nstats_view=port\nredact_cmdline=secrets\n')
(presets/'team.conf').write_text('interval_ms=111\ninclude_udp=false\npattern=from-team\nstats_view=process\nstats_top=7\n')
provider=settings/'rano.toml';provider.write_text(f'[providers]\nmode="replace"\nanthropic=["xdg-provider"]\ndummy_api_key="{secret}"\n')
(root/'rano.toml').write_text('[providers]\nmode="merge"\nopenai=["cwd-provider"]\n')
explicit_provider=root/'explicit.toml';explicit_provider.write_text(f'[providers]\nmode="replace"\nanthropic=["{marker}"]\n')
env_provider=root/'env.toml';env_provider.write_text('[providers]\nmode="merge"\ngoogle=["env-provider"]\n')
env['RANO_CONFIG_TOML']=str(env_provider)
merged,result=show(['--preset','audit','--preset','team','--interval-ms','55','--include-udp','--pattern',marker,'--stats-view','provider','--config-toml',str(explicit_provider)])
for key,value in {'interval_ms':55,'include_udp':True,'pattern':[marker],'stats_view':['provider'],'stats_top':7,'summary_only':False,'redact_cmdline':'secrets'}.items():
    assert merged['effective'][key]==value,f'wrong merged value {key}'
assert merged['origins']['interval_ms']=='cli' and merged['origins']['stats_top']==str(presets/'team.conf'),'source origin incorrect'
assert merged['providers']=={'anthropic':[marker],'openai':[],'google':['env-provider']},'TOML discovery/replace/merge/explicit/env order incorrect'
assert merged['origins']['providers.anthropic']==[str(explicit_provider)],'replaced provider origins retained discarded defaults'
assert merged['origins']['providers.google']==[str(explicit_provider),str(env_provider)],'provider merge origins missing'
provider_sources=[entry for entry in merged['sources'] if entry['kind']=='providers']
assert [entry['origin'] for entry in provider_sources]==[str(provider),str(root/'rano.toml'),str(explicit_provider),str(env_provider)],'actual provider source inventory incorrect'
assert [entry['provider_mode'] for entry in provider_sources]==['replace','merge','replace','merge'],'provider source modes absent'
assert secret not in result.stdout and 'contents' not in result.stdout,'introspection leaked raw sources/credentials'
assert any('unknown_api_key' in warning for warning in merged['warnings']),'unknown KV warning lost'
assert any('dummy_api_key' in warning for warning in merged['warnings']),'unknown TOML warning lost'
assert call(['config','check','--preset','audit','--preset','team','--interval-ms','55','--include-udp','--config-toml',str(explicit_provider)],'check-merged').returncode==0,'checker rejected actual merged sources'
override=root/'env.conf';override.write_text('interval_ms=456\n')
env_kv=env.copy();env_kv['RANO_CONFIG']=str(override)
assert show(environment=env_kv)[0]['effective']['interval_ms']==456,'RANO_CONFIG did not override XDG default'
explicit=root/'cli.conf';explicit.write_text('interval_ms=789\n')
assert show(['--config',str(explicit)],env_kv)[0]['effective']['interval_ms']==789,'CLI KV path did not override RANO_CONFIG'
assert show(['--preset','team','--preset','audit'])[0]['effective']['interval_ms']==222,'later preset lost precedence'
isolated=env.copy();isolated['XDG_CONFIG_HOME']=str(root/'empty-xdg')
assert show(['--no-config','--preset','audit'],isolated)[0]['effective']['include_udp'] is True,'builtin audit omitted UDP'
live=show(['--no-config','--preset','live'],isolated)[0]['effective']
assert live['stats_interval_ms']==500 and live['stats_top']==10,'builtin live differs from public contract'
literal=show(['--no-config','--pattern','--help'])[0]
assert literal['effective']['pattern']==['--help'],'flag value turned into help/control action'
masked,masked_result=show(['--no-config','--pattern','tool --password multi word credential','--session-name',f'API_KEY={secret}'])
assert masked['effective']['pattern']==['<redacted>'] and 'multi word credential' not in masked_result.stdout and secret not in masked_result.stdout,'known credentials leaked via effective values'
def refuse_all(options,environment,label):
    commands=[['config','check',*options],['config','show','--json','--',*options],[*options,'--once','--no-dns','--no-sqlite','--no-banner']]
    for index,args in enumerate(commands):
        result=call(args,f'{label}-{index}',environment)
        assert result.returncode!=0 and 'error' in result.stderr.lower(),f'{label}: check/show/runtime accepted invalid source/options'
bad_cases=[('db_flush_ms','0'),('db_batch_size','0'),('db_queue_max','0'),('stats_top','0'),('pid','0'),('pid','4294967296'),('interval_ms','18446744073709551616'),('interval_ms','-1'),('json','maybe'),('domain_mode','other'),('stats_view','port,invalid'),('stats_view',',,,'),('pcap_cache_max','99'),('retry_threshold','0'),('retry_window_ms','0'),('alert_max_connections','0'),('alert_max_per_provider','0'),('alert_duration_ms','0'),('redact_cmdline','invalid'),('log_format','xml'),('theme','other'),('color','other'),('pattern',',,,'),('pcap_interface','')]
bad_cases.extend(('pcap_sni_ports',value) for value in ['0','53','443,53','65536','443,,8443','https',','.join(map(str,range(1000,1065)))])
for index,(key,value) in enumerate(bad_cases):
    path=root/f'invalid-{index}.conf';path.write_text(f'{key}={value}\n')
    refuse_all(['--config',str(path)],env,f'invalid-{key}')
missing=root/'missing.conf';refuse_all(['--config',str(missing)],env,'missing-kv')
refuse_all(['--config-toml',str(missing)],env,'missing-toml')
invalid_toml=root/'invalid.toml';invalid_toml.write_text('[providers]\nanthropic="not-an-array"\n')
refuse_all(['--config-toml',str(invalid_toml)],env,'invalid-toml-type')
invalid_toml.write_text('[providers]\nmode="invalid"\n')
refuse_all(['--config-toml',str(invalid_toml)],env,'invalid-toml-mode')
invalid_toml.write_text(f'[providers\nsecret="{secret}"\n')
refuse_all(['--config-toml',str(invalid_toml)],env,'invalid-toml-syntax')
for variable in ['RANO_CONFIG','RANO_CONFIG_TOML']:
    for value in ['',str(missing)]:
        bad_env=env.copy();bad_env[variable]=value
        refuse_all([],bad_env,f'invalid-env-{variable}')
        assert show(['--no-config'],bad_env)[0]['effective']['interval_ms']==1000,'no-config did not suppress file/env discovery'
bad_preset=presets/'bad.conf';bad_preset.write_text('db_flush_ms=0\n')
refuse_all(['--preset','bad'],env,'invalid-preset')
print(f'PASS parsed defaults/ordered presets/XDG/env/CLI/provider origins/masking; {len(bad_cases)} invalid KV cases and explicit/env/preset/TOML negatives agree across check/show/runtime',flush=True)
baseline=os.environ.get('RANO_CONFIG_BASELINE')
if baseline:
    baseline_zero=call(['config','check','--config',str(root/'invalid-0.conf')],'baseline-check-zero',executable=baseline)
    baseline_runtime=call(['--config',str(root/'invalid-0.conf'),'--once','--no-dns','--no-sqlite','--no-banner'],'baseline-runtime-zero',executable=baseline)
    baseline_show=call(['config','show','--json'],'baseline-show',executable=baseline)
    assert baseline_zero.returncode==0 and baseline_runtime.returncode!=0,'baseline no longer discriminates flush-zero validity'
    assert baseline_show.returncode==0 and 'effective' not in json.loads(baseline_show.stdout) and secret in baseline_show.stdout,'baseline source dump no longer reproduces missing resolution/secret disclosure'
    print('PASS declared baseline executes same files: false flush-zero acceptance and raw-source credential disclosure reproduced',flush=True)
code=r'''
import json,os,socket,sys
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
client=socket.create_connection(listener.getsockname());accepted,_=listener.accept()
udp_a=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);udp_a.bind(('127.0.0.1',0))
udp_b=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);udp_b.bind(('127.0.0.1',0))
udp_a.connect(udp_b.getsockname());udp_b.connect(udp_a.getsockname())
print(json.dumps({'pid':os.getpid()}),flush=True);sys.stdin.read(1)
'''
holder=subprocess.Popen([sys.executable,'-u','-c',code,marker,f'API_KEY={secret}'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
try:
    ready=json.loads(holder.stdout.readline());database=root/'observed.sqlite';log=root/'observed.jsonl'
    options=['--pid',str(ready['pid']),'--no-descendants','--preset','audit','--preset','team','--interval-ms','55','--include-udp','--pattern',marker,'--stats-view','provider','--config-toml',str(explicit_provider),'--sqlite',str(database),'--log-file',str(log),'--log-format','json','--no-dns','--no-banner','--json','--once']
    actual,_=show(options)
    assert actual['effective']['pid']==[ready['pid']] and actual['effective']['json'] is True and actual['effective']['include_udp'] is True and actual['effective']['interval_ms']==55,'show did not expose actual monitor request'
    assert call(['config','check',*options],'check-real').returncode==0,'real monitor request failed check'
    run=call(options,'real-monitor')
    assert run.returncode==0,f'real monitor failed: {run.stderr}'
    records=list(map(json.loads,run.stdout.splitlines()));events=[row for row in records if row.get('event')=='connect'];summary=next(row['summary'] for row in records if 'summary' in row)
    assert len(events)==4 and all(row['pid']==ready['pid'] and row['provider']=='anthropic' for row in events),'resolved process/provider/UDP configuration not used by monitoring'
    assert sorted(row['proto'] for row in events)==['tcp','tcp','udp','udp'],'UDP override did not affect real sockets'
    outcome=summary['sqlite'];assert summary['connects']==4 and outcome['observed']==outcome['persisted']==4 and not outcome['failed'] and outcome['metadata_lost']==outcome['queue_lost']==outcome['write_lost']==0,'real configuration run unhealthy or counts incorrect'
    with sqlite3.connect(database) as conn:
        assert conn.execute('SELECT interval_ms FROM sessions').fetchone()[0]==55,'effective poll interval not persisted'
        rows=conn.execute('SELECT provider,cmdline FROM events').fetchall();assert len(rows)==4 and all(provider=='anthropic' and secret not in cmdline for provider,cmdline in rows),'effective matcher/privacy not used by SQLite'
    logged=list(map(json.loads,log.read_text().splitlines()))
    assert sum(row.get('event')=='connect' for row in logged)==4 and secret not in log.read_text(),'effective log format/privacy not used by requested file sink'
    print('PASS same resolved/check/show request monitors four actual held TCP/UDP endpoints, exact provider/interval, four durable rows and masked JSON file records',flush=True)
finally:
    if holder.poll() is None:holder.stdin.write('x');holder.stdin.flush();holder.wait(timeout=5)
print(f'Retained effective configuration matrix: {root}',flush=True)
PY

# BEGIN CONFIG_DISCOVERY_REGRESSION
e2e_section "Configuration discovery preserves selected privacy and provider policies"
python3 - "${RANO}" "${TEMP_CONFIG_DIR}" "${RANO_CONFIG_DISCOVERY_BASELINE:-}" <<'PY' || e2e_fail "configuration discovery regression failed"
import hashlib,json,os,pathlib,select,sqlite3,subprocess,sys,tempfile

candidate,evidence,baseline=sys.argv[1:]
candidate=str(pathlib.Path(candidate).resolve(strict=True))
if baseline:baseline=str(pathlib.Path(baseline).resolve(strict=True))
root=pathlib.Path(tempfile.mkdtemp(prefix='config-discovery-',dir=evidence))
secret='FAKE PRIVATE VALUE FOR CONFIG DISCOVERY'
base_env=os.environ.copy()
for key in ['HOME','RANO_CONFIG','RANO_CONFIG_TOML']:
    base_env.pop(key,None)
provider_text='[providers]\nmode="replace"\nanthropic=[]\nopenai=["claude"]\ngoogle=[]\n'
later_text='[providers]\nmode="replace"\nanthropic=[]\nopenai=[]\ngoogle=["claude"]\n'
holder_code='''import json,os,socket,sys
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
client=socket.create_connection(listener.getsockname());accepted,_=listener.accept()
print(json.dumps({'pid':os.getpid(),'endpoints':[[*s.getsockname(),*s.getpeername()] for s in [client,accepted]]}),flush=True)
sys.stdin.read(1)
'''
# A runtime path containing "codex" would make the builtin provider match
# ambiguous. Give this owned process an explicit neutral argv[0].
holder=subprocess.Popen(['python3','-u','-c',holder_code,'claude','--password',secret],executable=sys.executable,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
results=[]

def display_path(path):
    return os.fsencode(path).decode('utf-8','replace')

def invoke(binary,args,env,directory,label,timeout=5):
    try:
        run=subprocess.run([binary,*args],cwd=directory,env=env,capture_output=True,text=True,timeout=timeout)
        code,out,err=run.returncode,run.stdout,run.stderr
    except subprocess.TimeoutExpired as error:
        code=None
        out=error.stdout or b'';err=error.stderr or b''
        if isinstance(out,bytes):out=out.decode('utf-8','replace')
        if isinstance(err,bytes):err=err.decode('utf-8','replace')
    (directory/f'{label}.stdout').write_text(out)
    (directory/f'{label}.stderr').write_text(err)
    return code,out,err

def exercise(binary,variant,kind,mode):
    name=f'{kind}-{mode}'
    directory=root/variant/name;directory.mkdir(parents=True)
    env=base_env.copy();xdg=directory/'xdg';config_dir=xdg/'rano'
    config_dir.mkdir(parents=True);env['XDG_CONFIG_HOME']=str(xdg)
    options=[];protected=None
    redaction='all';summary_only=False;provider='anthropic';origins=[]
    if kind=='kv':
        source=config_dir/'config.conf';content='redact_cmdline=all\n';source_kind='kv'
    elif kind=='preset':
        source=config_dir/'presets'/'audit.conf';source.parent.mkdir()
        content='redact_cmdline=all\nsummary_only=false\n';source_kind='user_preset'
        options=['--preset','audit']
    else:
        source=config_dir/'rano.toml';content=provider_text;source_kind='providers'
        options=['--redact-cmdline','all'];provider='openai'
    expected_source=source
    bad=mode in ['permission','dangling','directory','fifo','dangling-parent','not-directory','bad-earlier-valid-later','no-config-preset']
    if mode=='absent':
        if kind=='kv':redaction='off'
        elif kind=='preset':redaction='secrets';summary_only=True
        else:provider='anthropic'
        expected_source=None
    elif mode in ['dangling-parent','not-directory']:
        # Preset lookup must inspect its parent even when the leaf seems absent.
        # Move the empty original directory aside; retain every fixture.
        source.parent.rename(config_dir/'presets-original')
        if mode=='dangling-parent':source.parent.symlink_to(directory/'missing-parent',target_is_directory=True)
        else:source.parent.write_text('a regular file cannot hold presets\n')
    elif mode in ['dangling','bad-earlier-valid-later','explicit-replaces-bad-default','no-config','no-config-preset']:
        source.symlink_to(directory/'missing-policy')
    elif mode=='directory':
        source.mkdir()
    elif mode=='fifo':
        os.mkfifo(source)
    elif mode in ['symlink','permission']:
        private=directory/'private';private.mkdir()
        target=private/source.name;target.write_text(content);source.symlink_to(target)
        if mode=='permission':
            private.chmod(0);protected=private
            try:
                with source.open():pass
            except PermissionError:
                pass
            else:
                protected.chmod(0o700)
                results.append({'variant':variant,'case':name,'outcome':'UNPROVEN: host bypasses fixture permissions'})
                print(f'UNPROVEN {variant} {name}: host can open chmod-denied policy',flush=True)
                return
    elif mode=='native-env':
        expected_source=directory/os.fsdecode(b'policy-\xff.conf')
        expected_source.write_text(content)
        env['RANO_CONFIG' if kind=='kv' else 'RANO_CONFIG_TOML']=str(expected_source)
    elif mode=='native-xdg':
        native=directory/os.fsdecode(b'xdg-\xff');(native/'rano').mkdir(parents=True)
        env['XDG_CONFIG_HOME']=str(native)
        expected_source=native/'rano'/'config.conf';expected_source.write_text(content)
    else:
        source.write_text(content)
    if mode in ['layered','bad-earlier-valid-later']:
        later=directory/'later.toml';later.write_text(later_text)
        options+=['--config-toml',str(later)];provider='google'
        origins=[source,later]
    if mode=='explicit-replaces-bad-default':
        expected_source=directory/'explicit.conf';expected_source.write_text(content)
        options+=['--config',str(expected_source)]
    if mode=='no-config':
        (config_dir/'rano.toml').symlink_to(directory/'missing-providers')
        options+=['--no-config','--redact-cmdline','all'];expected_source=None
    if mode in ['no-config-valid-preset','no-config-preset']:
        options+=['--no-config']
    outcome='refused' if bad else 'loaded'
    if variant=='baseline':
        if mode=='fifo':outcome='timed_out'
        elif bad and mode!='directory':
            outcome='fallback'
            expected_source=None
            if kind=='kv':redaction='off'
            elif kind=='preset':redaction='secrets';summary_only=True
            elif mode=='bad-earlier-valid-later':origins=[later]
            else:provider='anthropic'
        elif mode in ['native-env','native-xdg']:
            outcome='fallback';expected_source=None
            if kind=='kv':redaction='off'
            else:provider='anthropic'
    database=directory/'history.sqlite';log=directory/'events.jsonl'
    monitor=[*options,'--pid',str(ready['pid']),'--no-descendants','--once','--json','--no-dns','--no-banner','--sqlite',str(database),'--log-file',str(log),'--log-format','json']
    commands=[('check',['config','check',*options]),('show',['config','show','--json','--',*options]),('monitor',monitor)]
    record={'variant':variant,'case':name,'outcome':outcome}
    try:
        calls={label:invoke(binary,args,env,directory,label,1 if outcome=='timed_out' else 5) for label,args in commands}
        record['exit_codes']={label:value[0] for label,value in calls.items()}
        if outcome in ['refused','timed_out']:
            for label,(code,out,err) in calls.items():
                if outcome=='timed_out':assert code is None,f'{variant}/{name}/{label}: baseline FIFO did not block'
                else:
                    assert code is not None and code!=0,f'{variant}/{name}/{label}: invalid selected source accepted or hung'
                    diagnostic_path=source.parent if mode in ['dangling-parent','not-directory'] else source
                    assert 'error' in err.lower() and display_path(diagnostic_path) in err,f'{variant}/{name}/{label}: source diagnostic missing: {err}'
                assert secret not in out+err,f'{variant}/{name}/{label}: diagnostic leaked fixture credential'
            assert not database.exists() and not log.exists(),f'{variant}/{name}: source failure started persistence'
            if variant=='candidate' and kind in ['kv','provider']:
                code,out,err=invoke(binary,['config','paths'],env,directory,'paths')
                assert code is not None and code!=0 and '[error]' in out,f'{name}: config paths silently hid invalid source'
        else:
            assert all(code==0 for code,_,_ in calls.values()),f'{variant}/{name}: valid configuration failed: {calls}'
            shown=json.loads(calls['show'][1])
            assert shown['effective']['redact_cmdline']==redaction and shown['effective']['summary_only']==summary_only,f'{variant}/{name}: effective policy mismatch'
            if expected_source is not None:
                assert any(item['kind']==source_kind and item['origin']==display_path(expected_source) for item in shown['sources']),f'{variant}/{name}: actual loaded source missing'
            if kind=='preset' and expected_source is None:
                assert any(item['kind']=='builtin_preset' and item['origin']=='builtin:audit' for item in shown['sources']),f'{variant}/{name}: builtin provenance missing'
            if origins:
                assert [item['origin'] for item in shown['sources'] if item['kind']=='providers']==list(map(display_path,origins)),f'{variant}/{name}: provider layering changed'
            stdout_records=[json.loads(line) for line in calls['monitor'][1].splitlines()]
            summaries=[row['summary'] for row in stdout_records if 'summary' in row]
            assert len(summaries)==1,f'{variant}/{name}: missing or duplicate summary'
            summary=summaries[0];health=summary['sqlite']
            assert summary['connects']==2 and health['observed']==health['persisted']==2 and not health['failed'] and health['queue_lost']==health['write_lost']==health['metadata_lost']==0,f'{variant}/{name}: incomplete durable socket observation'
            with sqlite3.connect(database) as conn:
                rows=conn.execute("SELECT pid,proto,local_ip,local_port,remote_ip,remote_port,provider,cmdline FROM events WHERE event='connect'").fetchall()
                assert len(rows)==2 and {row[:6] for row in rows}==expected_endpoints,f'{variant}/{name}: unexpected durable endpoints'
                assert all(row[6]==provider for row in rows),f'{variant}/{name}: provider policy not applied'
                assert conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]==2,f'{variant}/{name}: extra durable events'
                assert conn.execute('SELECT COUNT(*) FROM sessions WHERE end_ts IS NOT NULL').fetchone()[0]==1,f'{variant}/{name}: session not finalized'
            logged=[json.loads(line) for line in log.read_text().splitlines()]
            live=[row for row in stdout_records if row.get('event')=='connect']
            file_events=[row for row in logged if row.get('event')=='connect']
            assert len(live)==len(file_events)==(0 if summary_only else 2),f'{variant}/{name}: output policy mismatch'
            assert all(secret in row['cmdline'] for row in live),f'{variant}/{name}: live display no longer preserves original argv'
            if redaction=='all':
                assert all(row[7].startswith('<redacted:') for row in rows) and secret not in log.read_text(),f'{variant}/{name}: selected full redaction lost'
            credential_rows=sum(secret in row[7] for row in rows)
            if redaction=='all':
                assert credential_rows==0,f'{variant}/{name}: full redaction retained the fixture credential'
            if redaction=='off':
                assert credential_rows==2 and secret in log.read_text(),f'{variant}/{name}: negative privacy control no longer discriminates'
            record.update(redaction=redaction,summary_only=summary_only,provider=provider,persisted=2,credential_rows=credential_rows,file_connects=len(file_events))
        results.append(record)
    finally:
        if protected is not None:protected.chmod(0o700)
        (root/'results.json').write_text(json.dumps({'holder':ready,'results':results},indent=2)+'\n')

try:
    assert select.select([holder.stdout],[],[],5)[0],'socket fixture did not become ready'
    ready=json.loads(holder.stdout.readline())
    expected_endpoints={(ready['pid'],'tcp',*endpoint) for endpoint in ready['endpoints']}
    assert len(expected_endpoints)==2,'socket fixture does not hold two distinct endpoints'
    binaries=[('candidate',candidate)]+([('baseline',baseline)] if baseline else [])
    for variant,binary in binaries:
        print(f'{variant}: {binary} sha256={hashlib.sha256(pathlib.Path(binary).read_bytes()).hexdigest()}',flush=True)
        for kind in ['kv','preset','provider']:
            for mode in ['regular','symlink','absent','permission','dangling','directory','fifo']:
                exercise(binary,variant,kind,mode)
        for kind,mode in [('preset','dangling-parent'),('preset','not-directory'),('kv','native-env'),('provider','native-env'),('kv','native-xdg'),('provider','layered'),('provider','bad-earlier-valid-later'),('kv','explicit-replaces-bad-default'),('kv','no-config'),('preset','no-config-valid-preset'),('preset','no-config-preset')]:
            exercise(binary,variant,kind,mode)
        rows=[row for row in results if row['variant']==variant]
        counts={label:sum(row['outcome']==label for row in rows) for label in ['loaded','refused','fallback','timed_out']}
        counts['unproven_permissions']=sum(row['outcome'].startswith('UNPROVEN') for row in rows)
        print(f'PASS {variant}: {len(rows)} discovery cases; {json.dumps(counts,sort_keys=True)}; actual durable rows={sum(row.get("persisted",0) for row in rows)}',flush=True)
finally:
    if holder.poll() is None:
        holder.stdin.write('x');holder.stdin.flush();holder.wait(timeout=5)
    print(f'Retained configuration discovery evidence: {root}',flush=True)
PY
# END CONFIG_DISCOVERY_REGRESSION

# Summary
e2e_section "Summary"
e2e_info "All E2E config validation tests passed"
e2e_info "Tests verified:"
e2e_info "  - Valid config passes validation"
e2e_info "  - Unknown key produces warning"
e2e_info "  - Invalid number produces error"
e2e_info "  - Invalid boolean produces error"
e2e_info "  - Invalid enum value produces error"
e2e_info "  - Invalid TOML produces error"
e2e_info "  - Valid TOML passes validation"
e2e_info "  - config show displays resolved config"
e2e_info "  - config show --json outputs JSON"
e2e_info "  - config paths lists search locations"
e2e_info "  - Invalid stats_view value produces error"
e2e_info "  - Zero value for required positive integer produces error"
e2e_info "  - Invalid TOML provider mode produces error"
