#!/usr/bin/env python3
"""Reproduce fixed continuation checks on the configured authorized Mac.

Usage: python3 scripts/remediation/continuation-native.py FULL_COMMIT GROUP
Stdout is JSON-lines; raw logs/result.json remain in the printed private Mac
artifact_directory. This is direct SSH evidence, not a queue job. It imports the
configured runner's command/execution/classification helpers, uses a fresh exact
Git checkout and an explicitly shared dependency cache. The integrated group
cleans only the four affected packages before its sequential tests. Do not run
that group concurrently with other builds sharing this cache. No sudo or host
service/account/network mutation is performed. Thermal fault libraries affect
only the disposable probe process; hydration tests mount/detach private images.
The target native source and cache paths are intentionally the session's known
paths; a different host must supply its own authorized configuration and cache.
"""
import sys
import subprocess
import textwrap
script = r'''
import sys,os,json,time,uuid,hashlib,importlib.util,re
from pathlib import Path
state=Path(os.environ.get('ENCLAVE_RUNNER_STATE', str(Path.home() / 'Library/Application Support/depotRunner')))
source=Path(os.environ.get('ENCLAVE_SOURCE_REPO', str(Path(__file__).resolve().parents[2])))
tool=Path(os.environ.get('ENCLAVE_NATIVE_RUNNER', str(Path.home() / 'Repository/triton-toolkit-11e8146/tools/macos-runner/mac_runner.py')))
spec=importlib.util.spec_from_file_location('runner',tool); runner=importlib.util.module_from_spec(spec); spec.loader.exec_module(runner)
revision=sys.argv[1]; group=sys.argv[2]; runner.validate_revision(revision)
cached=state/'compile-validation-419dd716b3c94be4897a722bfbe678b1/checkout/target'
evidence=state/('continuation-'+group+'-'+uuid.uuid4().hex); evidence.mkdir(mode=0o700)
checkout=evidence/'checkout'; original=runner.command_environment
runner.command_environment=lambda:dict(original(),CARGO_TARGET_DIR=str(cached))
report={'revision':revision,'group':group,'evidence_kind':'native','execution':'direct SSH; isolated committed checkout; reused Cargo cache','started_at':runner.timestamp(),'runner_sha256':runner.LOADED_RUNNER_SHA256,'host':{'system':runner.platform.system(),'release':runner.platform.release(),'machine':runner.platform.machine()},'records':[],'artifact_directory':str(evidence)}
def run(name,argv,tests=False,timeout=1800):
 step=runner.run_command(argv,checkout if checkout.exists() else evidence,evidence/(name+'.log'),time.monotonic()+timeout)
 data=(evidence/(name+'.log')).read_text(errors='replace')
 step['status'],step['reason']=runner.classify(step,data,tests)
 step['rust_test_summaries']=[{'passed':int(a),'failed':int(b),'ignored':int(c)} for a,b,c in re.findall(r'test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored;',data)]
 step['python_test_summary']=re.findall(r'Ran (\d+) tests? in ([0-9.]+)s',data)
 if tests and step['exit_code']==0 and step['python_test_summary'] and re.search(r'(?m)^OK$',data) and not re.search(r'(?i)skipped|NOT RUN',data):
  step['status'],step['reason']='PASS','PYTHON_TESTS_EXECUTED'
 step['check']=name; report['records'].append(step); runner.atomic_json(evidence/'result.json',report); print(json.dumps(step),flush=True); return step
if run('clone',['git','clone','--no-local','--no-checkout','--',str(source),str(checkout)])['exit_code']: sys.exit(2)
if run('checkout',['git','switch','--detach',revision])['exit_code']:sys.exit(2)
if group=='integrated':
 run('rebuild-affected',['cargo','clean','-p','enclave-agent-runtime','-p','enclave-swarm-syncd','-p','mcp-enclave','-p','enclave-model-runnerd'])
 for package in ['enclave-agent-runtime','enclave-swarm-syncd','mcp-enclave','enclave-model-runnerd','enclave-tool-host','enclave-client-gateway']:
  run(package,['cargo','test','--locked','-p',package,'-j2','--','--nocapture','--test-threads=1'],True)
 run('f70-stress',['cargo','test','--locked','-p','enclave-agent-runtime','--lib','--','--ignored','--nocapture','--test-threads=1'],True)
 run('native-python',['/opt/homebrew/bin/python3','-m','unittest','scripts.tests.test_direct_script_tools','scripts.tests.test_installer_preflight','scripts.tests.test_root_wrapper_lookup','scripts.tests.test_native_adapter_parser','scripts.tests.test_munki_hydration','scripts.tests.test_advisory_gate','-v'],True)
 run('thermal',['bash','scripts/remediation/native-thermal-checks.sh',str(evidence/'thermal')],False)
 run('final-revision',['git','rev-parse','HEAD'])
elif group=='coordinator':
 run('deploy-cli',['cargo','test','--locked','-p','mcp-enclave','--lib','--test','f90_deploy_scripts','--test','f91_preflight_gates','--test','f96_host_config_inputs','--test','tuf_host_config','--test','f116_browser_path','--test','adapters','--test','pf','--test','deploy','-j2','--','--nocapture','--test-threads=1'],True)
 run('ledger',['cargo','test','--locked','-p','ledger-gateway','--lib','-j2','--','--nocapture','--test-threads=1'],True)
 run('advisory-policy',['/opt/homebrew/anaconda3/bin/python3','scripts/check-advisories.py','--policy-only'])
elif group=='formal':
 run('formal-regressions',['cargo','test','--locked','-p','enclave-zk-auditor','--test','proof_scope','--test','verifier_trust','--test','forged_witness','--test','budget_width','--test','air_range','--test','rollup','-j2','--','--nocapture','--test-threads=1'],True)
 run('cohort',['cargo','test','--locked','-p','enclave-zk-auditor','--lib','cohort::tests','-j2','--','--nocapture','--test-threads=1'],True)
 run('zk-unit',['cargo','test','--locked','-p','enclave-zk-auditor','--lib','zk::','-j2','--','--nocapture','--test-threads=1'],True)
 run('fsm-vectors',['cargo','run','--locked','-q','-p','enclave-agent-runtime','--example','formal-correspondence'])
 run('protocol-vectors',['cargo','run','--locked','-q','-p','enclave-tool-host','--example','proof-vectors'])
elif group=='f107-after':
 run('force-model-rebuild',['cargo','clean','-p','enclave-model-runnerd'])
 run('model',['cargo','test','--locked','-p','enclave-model-runnerd','-j2','--','--nocapture','--test-threads=1'],True)
elif group=='f107':
 run('force-model-rebuild',['cargo','clean','-p','enclave-model-runnerd'])
 run('f107-errors',['cargo','test','--locked','-p','enclave-model-runnerd','--lib','f107_','-j2','--','--nocapture','--test-threads=1'],True)
 run('f139-cancel',['cargo','test','--locked','-p','enclave-model-runnerd','--lib','f139_status_remains_live_and_zeroize_cancels_worker_before_release','-j2','--','--nocapture','--test-threads=1'],True)
elif group=='wrapper':
 run('wrapper',['/opt/homebrew/bin/python3','-m','unittest','scripts.tests.test_root_wrapper_lookup','-v'],False)
elif group=='parser':
 run('native-parser',['/opt/homebrew/bin/python3','-m','unittest','scripts.tests.test_native_adapter_parser','-v'],True)
elif group=='deploy-extra':
 run('hydrate',['cargo','test','--locked','-p','mcp-enclave','--test','hydrate','--test','fleet','--test','intent','-j2','--','--nocapture','--test-threads=1'],True)
 run('f92-ohttp',['cargo','test','--locked','-p','ledger-gateway','--test','f92_replay_and_order','-j2','--','--nocapture','--test-threads=1'],True)
 run('advisory-policy-314',['/opt/homebrew/bin/python3','scripts/check-advisories.py','--policy-only'])
 run('cargo-deny',['cargo','deny','check','advisories'],False,300)
elif group=='audit-vectors':
 run('audit-vectors',['cargo','run','--locked','-q','-p','enclave-zk-auditor','--example','audit-constraints'])
elif group=='thermal':
 run('thermal',['bash','scripts/remediation/native-thermal-checks.sh',str(evidence/'thermal')],False,1800)
elif group=='runtime-all':
 run('runtime-all',['cargo','test','--locked','-p','enclave-agent-runtime','-j2','--','--nocapture','--test-threads=1'],True)
 run('f70-stress',['cargo','test','--locked','-p','enclave-agent-runtime','--lib','--','--ignored','--nocapture','--test-threads=1'],True)
elif group=='f39-before':
 run('f39-open-contract',['cargo','test','--locked','-p','enclave-swarm-syncd','--lib','transport::iroh::tests::f39_untrusted_issuer_and_spoofed_request_must_not_receive_slice','-j2','--','--ignored','--exact','--nocapture'],True)
elif group=='f39-after':
 run('swarm-regression',['cargo','test','--locked','-p','enclave-swarm-syncd','-j2','--','--nocapture','--test-threads=1'],True)
elif group=='runtime':
 for i,argv in enumerate(runner.native_commands('runtime-regression')+runner.native_commands('runtime-unit')):
  run('runtime-'+str(i),argv,True)
else: raise ValueError('unknown fixed group')
report['finished_at']=runner.timestamp(); runner.atomic_json(evidence/'result.json',report); print(json.dumps(report),flush=True)
'''
remote = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'depot-host',
          '/opt/homebrew/anaconda3/bin/python3 - ' + ' '.join(__import__('shlex').quote(x) for x in sys.argv[1:])]
raise SystemExit(subprocess.run(remote, input=script, text=True).returncode)
