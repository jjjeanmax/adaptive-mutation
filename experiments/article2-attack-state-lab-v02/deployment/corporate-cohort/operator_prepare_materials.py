"""Explicit EVE-only material creation over pinned SSH; no guest/service action.

The operator supplies the SSH password in memory. Private material bytes and
the TLS CA private key remain on EVE. Failed/partial source stages are retained.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import time

LAB = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(LAB/'deployment/native-state-sensor'))
from operator_prepare_install import ssh_client, EVE_PINS, execute, fingerprint


def run(password, *, start_epoch=None, case_seconds=60):
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    source, bundle = '/root/lab02-cohort-source-'+stamp, '/root/lab02-cohort-private-'+stamp
    start = (int(time.time())//60+16)*60 if start_epoch is None else start_epoch
    paths = ('authz_context.py', 'deployment/corporate-cohort/provision_materials.py',
             'deployment/corporate-cohort/install_directory.py')
    bodies = {name:(LAB/name).read_bytes().replace(b'\r\n', b'\n') for name in paths}
    report = {'kind':'actual_eve_only_cohort_material_preparation', 'timestamp_utc':stamp,
        'source':source, 'bundle':bundle, 'scheduled_start_epoch':start, 'case_seconds':case_seconds,
        'source_sha256':{name:hashlib.sha256(raw).hexdigest() for name,raw in bodies.items()},
        'ca_private_key_exported':False, 'private_credentials_exported':False,
        'service_actions_performed':False, 'phase':'started'}
    output = LAB/'deployment/corporate-cohort/validation'/('eve-materials-preparation-'+stamp+'.json')
    output.parent.mkdir(exist_ok=True)
    with output.open('x', encoding='utf-8') as stream:json.dump(report, stream, indent=2)
    client = ssh_client(EVE_PINS)
    try:
        client.connect('192.168.125.10', username='root', password=password,
                       look_for_keys=False, allow_agent=False, timeout=10)
        init = ('from pathlib import Path;import os,json;root=Path('+repr(source)+');'
            'assert os.geteuid()==0 and Path("/opt/unetlab").is_dir();root.mkdir(mode=0o700);'
            '(root/"deployment").mkdir(mode=0o700);(root/"deployment/corporate-cohort").mkdir(mode=0o700);'
            'print(json.dumps({"new_private_source_tree":True}))')
        execute(client, ['/usr/bin/python3','-'], source=init)
        sftp = client.open_sftp()
        try:
            for name, raw in bodies.items():
                # Paramiko requires explicit write mode in addition to x/O_EXCL.
                with sftp.open(source+'/'+name, 'wx') as stream:stream.write(raw)
                sftp.chmod(source+'/'+name, 0o600)
        finally:sftp.close()
        check = ('from pathlib import Path;import hashlib,json;root=Path('+repr(source)+');expected='
            +repr(report['source_sha256'])+';assert all(hashlib.sha256((root/n).read_bytes()).hexdigest()==h '
            'for n,h in expected.items());print(json.dumps({"source_hashes_verified":True}))')
        execute(client, ['/usr/bin/python3','-B','-'], source=check)
        result = execute(client, ['/usr/bin/python3','-B',source+'/deployment/corporate-cohort/provision_materials.py',
            '--apply','--output',bundle,'--start-epoch',str(start),'--case-seconds',str(case_seconds)], timeout=60)
        public = execute(client, ['/usr/bin/python3','-c','import json;from pathlib import Path;print(json.dumps(json.loads(Path('
            +repr(bundle+'/public-receipt.json')+').read_text())))'])
        report.update(preparer_result=result, public_materials=public, transport_public_key=fingerprint(client),
                      phase='materials_created_no_guest_deployment')
        output.write_text(json.dumps(report, indent=2, sort_keys=True)+'\n', encoding='utf-8')
        return report, output
    finally:client.close()
