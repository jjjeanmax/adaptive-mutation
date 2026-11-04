"""Explicit native-v2 capture operator; importing/planning never starts traffic.

Use run(closed_stimulus_callback, episode_id=..., staging_receipt=...,
staging_receipt_sha256=...). The caller separately reviews the one fixed client
action. Callback output is control only, never native evidence or ground truth.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import shlex
import sys
import time

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
V1 = HERE.parent/'native-state-sensor'
sys.path.insert(0, str(V1))
import native_pilot_operator as pilot

TARGETS = dict(pilot.TARGETS)
CAPTURE_SECONDS = 14
RTT_BUDGET_S = .25
SOURCE_NAMES = {'authz_context.py', 'collector.py', 'native_v2_context.py', 'native_v2_contract.py',
                'native_v2_producer.py', 'prepare_windows.py', 'service.py'}
RAW_NAMES = {'capture.json', 'journal.jsonl', 'audit.log', 'native-enrollment.json',
             'signed-registry.json', 'issuer.pub', 'context-enrollment.json'}
MAX_FILE = 32*1024*1024
RUNTIME = '/opt/lab02/native-state-sensor-v2'

CHECK_SOURCE = r'''
import hashlib,json,os,stat,subprocess,sys
from pathlib import Path
p=json.load(sys.stdin)
if os.uname().nodename!=p['asset']:raise ValueError('wrong native-v2 producer asset')
expected={'authz_context.py','collector.py','native_v2_context.py','native_v2_contract.py','native_v2_producer.py','prepare_windows.py','service.py'}
if set(p['source_sha256'])!=expected:raise ValueError('wrong native-v2 public source inventory')
observed={}
for name in sorted(expected):
 path=Path('/opt/lab02/native-state-sensor-v2')/name;s=path.lstat()
 if path.resolve()!=path or path.is_symlink() or not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=0 or s.st_mode&0o022 or s.st_size>1048576:raise ValueError('native-v2 public source custody mismatch')
 observed[name]=hashlib.sha256(path.read_bytes()).hexdigest()
if observed!=p['source_sha256']:raise ValueError('native-v2 public source revision mismatch')
raw=subprocess.run(['/usr/bin/systemctl','show','lab02-data-agent-v2.service','--property=ActiveState,SubState,UnitFileState,MainPID,User,Group'],capture_output=True,check=True,text=True,timeout=5).stdout
unit=dict(line.split('=',1) for line in raw.splitlines() if '=' in line)
if any(unit.get(k)!=v for k,v in {'ActiveState':'active','SubState':'running','UnitFileState':'disabled','User':'lab02data','Group':'lab02data'}.items()) or int(unit.get('MainPID','0'))<=1:raise ValueError('native-v2 listener not the reviewed active disabled unit')
print(json.dumps({'asset_id':p['asset'],'source_sha256':observed,'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'unit':unit}))
'''

CAPTURE_METADATA = r'''
import hashlib,json,re,stat,sys
from pathlib import Path
p=json.load(sys.stdin);root=Path(p['root'])
if not re.fullmatch(r'/root/lab02-native-v2-capture-\d{8}T\d{6}Z-(dmz|internal)',str(root)) or root.resolve()!=root or root.is_symlink():raise ValueError('native-v2 capture path mismatch')
s=root.stat()
if s.st_uid!=0 or s.st_mode&0o077:raise ValueError('native-v2 capture directory not private root-owned')
expected={'capture.json','journal.jsonl','audit.log','native-enrollment.json','signed-registry.json','issuer.pub','context-enrollment.json'}
if {path.name for path in root.iterdir()}!=expected:raise ValueError('native-v2 capture inventory mismatch')
files={}
for name in sorted(expected):
 path=root/name;s=path.lstat()
 if path.is_symlink() or not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1 or s.st_mode&0o077 or s.st_size>33554432:raise ValueError('native-v2 capture file custody mismatch')
 raw=path.read_bytes();files[name]={'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'uid':s.st_uid,'mode':oct(stat.S_IMODE(s.st_mode))}
manifest=json.loads((root/'capture.json').read_bytes())
if manifest.get('schema_version')!=2 or manifest.get('kind')!='root_native_authorization_capture_v2' or manifest.get('asset_id')!=p['asset'] or manifest.get('boot_id')!=p['boot_id'] or manifest.get('native_unit')!='lab02-data-agent-v2.service':raise ValueError('native-v2 manifest source mismatch')
if manifest['protected_custody_before']!=manifest['protected_custody_after']:raise ValueError('native-v2 publication custody changed')
artifacts=manifest['artifacts']
if len(artifacts)!=6 or {item['path'] for item in artifacts}!=expected-{'capture.json'}:raise ValueError('native-v2 artifact descriptors mismatch')
for item in artifacts:
 if item['bytes']!=files[item['path']]['bytes'] or item['sha256']!=files[item['path']]['sha256']:raise ValueError('native-v2 artifact digest mismatch')
print(json.dumps({'root':str(root),'files':files,'manifest':manifest}))
'''

FETCH_ONE = r'''
import base64,hashlib,json,re,stat,sys
from pathlib import Path
p=json.load(sys.stdin);root=Path(p['root']);name=p['name']
if not re.fullmatch(r'/root/lab02-native-v2-capture-\d{8}T\d{6}Z-(dmz|internal)',str(root)) or root.resolve()!=root or name not in {'capture.json','journal.jsonl','audit.log','native-enrollment.json','signed-registry.json','issuer.pub','context-enrollment.json'}:raise ValueError('native-v2 read scope mismatch')
path=root/name;s=path.lstat()
if path.is_symlink() or not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1 or s.st_mode&0o077 or s.st_size>33554432:raise ValueError('native-v2 read custody changed')
raw=path.read_bytes()
if len(raw)!=p['bytes'] or hashlib.sha256(raw).hexdigest()!=p['sha256']:raise ValueError('native-v2 read changed since metadata')
sys.stdout.buffer.write(base64.b64encode(raw));sys.stdout.buffer.flush()
'''


def _json(path, value):
    with path.open('x', encoding='utf-8') as output:
        json.dump(value, output, sort_keys=True, indent=2, allow_nan=False);output.write('\n')


def source_pins(path, expected_sha256):
    if not isinstance(expected_sha256, str) or re.fullmatch('[a-f0-9]{64}', expected_sha256) is None:
        raise ValueError('independent staging receipt SHA256 required')
    raw = Path(path).read_bytes()
    if len(raw) > 1024*1024 or hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError('unreviewed native-v2 staging receipt')
    receipt = json.loads(raw)
    pins = receipt.get('module_sha256', {})
    if (receipt.get('schema_version') != 2 or receipt.get('kind') != 'public_native_v2_source_staging_not_activation'
            or set(pins) != SOURCE_NAMES or set(receipt.get('targets', {})) != set(TARGETS)
            or any(not isinstance(value, str) or re.fullmatch('[a-f0-9]{64}', value) is None for value in pins.values())):
        raise ValueError('native-v2 staging source inventory mismatch')
    for asset in TARGETS:
        target = receipt['targets'][asset]
        if target.get('asset_id') != asset or any(target.get('module_metadata', {}).get(name, {}).get('sha256') != pin for name, pin in pins.items()):
            raise ValueError('native-v2 staging role source mismatch')
    return dict(pins)


def _verified_source(asset, value, pins):
    if value.get('asset_id') != asset or value.get('source_sha256') != pins or not value.get('boot_id'):
        raise ValueError('native-v2 live source mismatch before clock or stimulus')


def _new_root(base, name):
    base = Path(base)
    if not base.is_absolute() or not base.is_dir() or base.resolve(strict=True) != base or any((parent/'.git').exists() for parent in (base, *base.parents)):
        raise ValueError('capture/control parents must be canonical existing directories outside Git')
    root = base/name;root.mkdir(mode=0o700)
    return root


def _acquire(guest, asset, remote_root, boot, raw_root, control_root, samples, clocks, evidence):
    before, qpc = clocks.operator_wall_ns()/1e9, time.perf_counter_ns()
    metadata = json.loads(pilot.root_command(guest, CAPTURE_METADATA, {'asset': asset, 'root': remote_root, 'boot_id': boot}))
    metadata_received = clocks.operator_wall_ns()/1e9
    if set(metadata.get('files', {})) != RAW_NAMES:raise ValueError('incomplete native-v2 acquisition metadata')
    destination = raw_root/asset.lower();destination.mkdir(mode=0o700)
    receipts = {}
    for name in sorted(RAW_NAMES):
        item = metadata['files'][name]
        start, counter = clocks.operator_wall_ns()/1e9, time.perf_counter_ns()
        encoded = pilot.root_command(guest, FETCH_ONE, {'root': remote_root, 'name': name, **item}, maximum=(MAX_FILE+2)//3*4+16)
        received = clocks.operator_wall_ns()/1e9
        receipts[name] = {'reference_before_epoch': start, 'reference_received_epoch': received,
                         'qpc_duration_ns': time.perf_counter_ns()-counter, 'sha256': item['sha256'], 'bytes': item['bytes']}
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) != item['bytes'] or hashlib.sha256(raw).hexdigest() != item['sha256']:raise ValueError('native-v2 retrieved bytes differ from root metadata')
        with (destination/name).open('xb') as output:output.write(raw)
    complete = clocks.operator_wall_ns()/1e9
    receipt = {'schema_version': 2, 'asset_id': asset, 'raw_manifest_sha256': metadata['files']['capture.json']['sha256'],
        'reference_before_epoch': before, 'reference_received_epoch': complete, 'metadata_reference_received_epoch': metadata_received,
        'qpc_duration_ns': time.perf_counter_ns()-qpc, 'receipt_kind': 'first_complete_operator_raw_authorization_acquisition_v2',
        'files': receipts, 'not_controller_response_or_capture_end': True}
    _json(destination/'operator-receipt.json', receipt)
    _json(control_root/(asset.lower()+'-source-acquisition.json'), metadata)
    accepted = [row for row in samples if row.get('accepted')]
    manifest = metadata['manifest']
    calibration = {'schema_version': 1, 'asset_id': asset, 'boot_id': manifest['boot_id'], 'method': 'reference-bracketed-native-clock',
        'samples': [{'reference_before_epoch': row['reference_before_epoch'], 'native_epoch': row['native']['native_epoch'],
                     'reference_after_epoch': row['reference_after_epoch']} for row in accepted],
        'valid_raw_start_epoch': manifest['native_start_epoch'], 'valid_raw_end_epoch': manifest['native_end_epoch']}
    _json(destination/'clock-calibration.json', calibration)
    if (not any(row['phase'] == 'before' for row in accepted) or not any(row['phase'] == 'after' for row in accepted)
            or any(row['native']['boot_id'] != boot for row in accepted)):
        raise ValueError('native-v2 clock boot/bracketing refusal; raw acquisition preserved')
    evidence.clock_calibration(calibration, asset, boot)
    return {'files_acquired': 7, 'clock_valid': True, 'first_complete_reference_received_epoch': complete,
            'capture_manifest_sha256': receipt['raw_manifest_sha256']}


def run(stimulus_callback, *, episode_id, staging_receipt, staging_receipt_sha256,
        raw_base=pilot.RAW_BASE, control_base=pilot.CONTROL_BASE, run_start_epoch=None):
    """Explicitly authorized caller supplies ONE closed, fixed client action.

    Failed/unknown collectors, callback or clocks preserve independent evidence
    and refusals. No callback result can create a native fact or change a clock.
    """
    if not callable(stimulus_callback) or not isinstance(episode_id, str) or re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,63}', episode_id) is None:
        raise ValueError('closed stimulus callback and bounded opaque episode ID required')
    if run_start_epoch is not None and (type(run_start_epoch) not in (int, float) or not math.isfinite(run_start_epoch) or run_start_epoch < 0):
        raise ValueError('finite common observed reference origin required')
    timestamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    name = 'native-v2-'+timestamp+'-'+episode_id
    raw_root, control_root = _new_root(raw_base, name), _new_root(control_base, name)
    receipt_path = control_root/'receipt.json'
    report = {'schema_version': 2, 'kind': 'actual_native_authorization_raw_capture_not_classifier_evaluation',
        'episode_id': episode_id, 'phase': 'verify_explicit_staging_pins', 'status': 'in_progress',
        'capture_seconds': 14, 'clock_rtt_budget_s': .25, 'stimulus_attempted': False,
        'control_is_native_evidence': False, 'metrics_claimed': False, 'raw_root': str(raw_root), 'targets': {}, 'refusals': []}
    guests, channels, streams = {}, {}, {}
    samples = {asset: [] for asset in TARGETS}
    outcomes = {};soc = None;clocks = None;evidence = None
    def refusal(phase, error):
        report['refusals'].append({'phase': phase, 'error_class': type(error).__name__})
    def clock_phase(phase):
        for asset, channel in channels.items():
            for _ in range(6):
                row = channel.sample(phase);samples[asset].append(row)
                with (control_root/'clock-queries.jsonl').open('a', encoding='utf-8') as log:
                    log.write(json.dumps({'asset_id': asset, **row}, sort_keys=True, allow_nan=False)+'\n')
    try:
        pins = source_pins(staging_receipt, staging_receipt_sha256)
        _json(control_root/'frozen-plan.json', {'source_sha256': pins, 'staging_receipt_sha256': staging_receipt_sha256,
            'operator_source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), 'capture_seconds': 14,
            'clock_rtt_budget_s': .25, 'callback_is_native_evidence': False})
        import paramiko
        clocks = pilot.imported('native_v2_operator_precise_clock', LAB/'deployment/corporate-services/capture_observations.py')
        evidence = pilot.imported('native_v2_operator_clock_validation', V1/'evidence.py')
        key = paramiko.Ed25519Key.from_private_key_file(str(pilot.KEY))
        soc = pilot.pinned_client()
        soc.connect('192.168.125.20', username='lab02', pkey=key, look_for_keys=False, allow_agent=False, timeout=10)
        report['phase'] = 'verify_both_live_sources_before_clock'
        for asset, address in TARGETS.items():
            tunnel = soc.get_transport().open_channel('direct-tcpip', (address, 22), ('192.168.125.1', 0), timeout=10)
            guest = pilot.pinned_client();guests[asset] = guest
            guest.connect(address, username='lab02', pkey=key, sock=tunnel, look_for_keys=False, allow_agent=False, timeout=10)
            result = json.loads(pilot.root_command(guest, CHECK_SOURCE, {'asset': asset, 'source_sha256': pins}))
            _verified_source(asset, result, pins);_json(control_root/(asset.lower()+'-source-before.json'), result)
            report['targets'][asset] = {'boot_id': result['boot_id'], 'source_verified': True}
        for asset, guest in guests.items():channels[asset] = pilot.ClockChannel(guest, clocks.operator_wall_ns)
        report['phase'] = 'clock_before_capture';clock_phase('before')
        if any(not any(row.get('accepted') for row in rows) for rows in samples.values()):raise ValueError('before clock budget refused')
        if any(row['native'].get('boot_id') != report['targets'][asset]['boot_id']
               for asset, rows in samples.items() for row in rows if row.get('accepted')):
            raise ValueError('before clock boot differs from checked producer')
        now = clocks.operator_wall_ns()/1e9
        if run_start_epoch is not None and run_start_epoch > now:raise ValueError('common origin cannot be a future observation')
        report['run_start_reference_epoch'] = now if run_start_epoch is None else run_start_epoch
        report['phase'] = 'start_both_collectors'
        for asset, guest in guests.items():
            remote = '/root/lab02-native-v2-capture-'+timestamp+'-'+asset.lower()
            command = shlex.join(['sudo', '-n', '/usr/bin/python3', '-B', '-u', RUNTIME+'/collector.py', '--output', remote, '--seconds', '14'])
            stdin, stdout, stderr = guest.exec_command(command, timeout=30);stdin.close();stdout.channel.settimeout(25)
            streams[asset] = (stdout, stderr, remote)
            ready = json.loads(stdout.readline(16384))
            _json(control_root/(asset.lower()+'-ready.json'), ready)
            if ready.get('status') != 'native_authorization_capture_ready_v2' or ready.get('asset_id') != asset or ready.get('boot_id') != report['targets'][asset]['boot_id']:
                raise ValueError('both native-v2 collectors must be ready before stimulus')
        report['phase'] = 'closed_stimulus_once';report['stimulus_attempted'] = True
        started = clocks.operator_wall_ns()/1e9
        try:
            response = stimulus_callback()
            _json(control_root/'callback-control-not-native-evidence.json', response)
            report['callback_completed'] = True
        except Exception as error:
            report['callback_completed'] = False;refusal('closed_stimulus_once', error)
        _json(control_root/'stimulus-interval-not-native-evidence.json', {'native_evidence': False,
            'reference_before_epoch': started, 'reference_received_epoch': clocks.operator_wall_ns()/1e9})
    except Exception as error:
        refusal(report['phase'], error)
    finally:
        # Even a partial ready/callback failure must not abandon running capture.
        for asset, (stdout, stderr, remote) in streams.items():
            try:
                tail, error = stdout.read(65536), stderr.read(16384)
                code = stdout.channel.recv_exit_status()
                outcomes[asset] = {'returncode': code, 'stderr_present': bool(error), 'remote_root': remote,
                                   'stdout_tail': tail.decode('utf-8', errors='replace')}
                if error:
                    with (control_root/(asset.lower()+'-collector-stderr.private')).open('xb') as diagnostic:diagnostic.write(error)
                if code or error:raise ValueError('native-v2 collector failed; remote partial files preserved')
                report['targets'][asset]['capture_completed'] = True
            except Exception as error:refusal('complete_'+asset, error)
        if streams and clocks:
            try:clock_phase('after')
            except Exception as error:refusal('clock_after_capture', error)
        for asset, guest in guests.items():
            if not streams:break
            try:
                result = json.loads(pilot.root_command(guest, CHECK_SOURCE, {'asset': asset, 'source_sha256': pins}))
                _verified_source(asset, result, pins)
                if result['boot_id'] != report['targets'][asset]['boot_id']:raise ValueError('native-v2 boot changed during capture')
                _json(control_root/(asset.lower()+'-source-after.json'), result)
            except Exception as error:refusal('source_after_'+asset, error)
        for asset, outcome in outcomes.items():
            if not report['targets'].get(asset, {}).get('capture_completed'):continue
            try:
                acquired = _acquire(guests[asset], asset, outcome['remote_root'], report['targets'][asset]['boot_id'],
                                    raw_root, control_root, samples[asset], clocks, evidence)
                report['targets'][asset].update(acquired)
            except Exception as error:refusal('acquire_'+asset, error)
        _json(control_root/'collector-outcomes.json', outcomes)
        _json(control_root/'clock-queries.json', samples)
        for channel in channels.values():
            try:channel.close()
            except Exception:pass
        for guest in guests.values():
            try:guest.close()
            except Exception:pass
        if soc is not None:
            try:soc.close()
            except Exception:pass
        complete = all(report['targets'].get(asset, {}).get('files_acquired') == 7 for asset in TARGETS)
        report['status'] = 'actual_raw_capture_complete' if complete and not report['refusals'] else 'failed_or_refused_preserved'
        report['phase'] = 'finished_with_original_measurements'
        _json(receipt_path, report)
    return receipt_path


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    print(json.dumps({'status': 'source_only_no_capture_or_traffic', 'capture_seconds': 14,
                      'requires': 'explicit reviewed staging pins and caller-supplied closed stimulus callback'}))
