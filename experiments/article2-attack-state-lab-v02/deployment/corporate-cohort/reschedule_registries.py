"""Publish a NEW future schedule with existing identities/issuer, never retrofit.

Default plan creates nothing. --apply is EVE-root-only. No CA, credential,
native-private-key, guest, LDAP, service or captured-activity operation.
"""
from __future__ import annotations

import argparse
import base64
import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
if str(LAB) not in sys.path:sys.path.insert(0, str(LAB))
import authz_context as authz
SPEC = importlib.util.spec_from_file_location('cohort_materials_for_schedule', HERE/'provision_materials.py')
materials = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(materials)
ROOT = Path('/root')


def plan():
    return {'status': 'plan_only_no_writes', 'registries': 39, 'new_identities_or_keys': 0,
            'explicit_future_start_required': True, 'default_case_seconds': 60,
            'original_materials_modified': False, 'historical_capture_inputs': False,
            'output_pattern': '/root/lab02-cohort-schedule-YYYYMMDDTHHMMSSZ',
            'scope': 'publish before new activity only; never reinterpret past captures'}


def _read_pinned(root, name, pins, limit):
    pin = pins.get(name)
    if not isinstance(pin, str) or re.fullmatch('[a-f0-9]{64}', pin) is None:
        raise ValueError('missing original material custody pin')
    raw = authz._read_root_file(root/name, limit)
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError('original material checksum mismatch')
    return raw


def inspect_materials(root, expected_manifest_sha256, openssl):
    """Only metadata, issuer public/keypair proof, registries and operator plans.

    LDAP credential/LDIF and native private key bodies are deliberately unopened.
    The issuer key is used read-only by OpenSSL, never copied or regenerated.
    """
    root = Path(root)
    if root.parent != ROOT or re.fullmatch(r'lab02-cohort-private-\d{8}T\d{6}Z', root.name) is None:
        raise ValueError('existing private cohort material root required')
    if not isinstance(expected_manifest_sha256, str) or re.fullmatch('[a-f0-9]{64}', expected_manifest_sha256) is None:
        raise ValueError('independent original material manifest pin required')
    manifest_raw = authz._read_root_file(root/'private-materials-manifest.json', 131072)
    if hashlib.sha256(manifest_raw).hexdigest() != expected_manifest_sha256:
        raise ValueError('original material manifest checksum mismatch')
    manifest = authz._json(manifest_raw)
    if (set(manifest) != {'schema_version', 'kind', 'files_sha256'} or type(manifest['schema_version']) is not int
            or manifest['schema_version'] != 1 or manifest['kind'] != 'private_material_custody_not_corpus_or_metrics'
            or not isinstance(manifest['files_sha256'], dict)):
        raise ValueError('unsupported original material manifest')
    pins = manifest['files_sha256']
    receipt = authz._json(_read_pinned(root, 'public-receipt.json', pins, 16384))
    if (receipt.get('status') != 'private_materials_prepared_not_deployed' or receipt.get('case_count') != 39
            or receipt.get('main_cases') != 36 or receipt.get('ambiguous_challenges') != 3
            or receipt.get('existing_ca_modified') is not False or receipt.get('ca_private_key_copied') is not False):
        raise ValueError('original material receipt is not enrolled')
    public = _read_pinned(root, 'issuer/issuer.pub', pins, 4096)
    if hashlib.sha256(public).hexdigest() != receipt.get('authorization_issuer_public_key_sha256'):
        raise ValueError('original issuer public key pin mismatch')
    key = root/'issuer/issuer.key'
    # Check private file custody without reading its body into the preparer.
    if key.resolve(strict=True) != key or key.is_symlink():raise ValueError('issuer key custody mismatch')
    info = key.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or os.name == 'posix' and (info.st_uid != 0 or info.st_mode & 0o077):
        raise ValueError('original issuer key must remain root-only')
    if materials._command(openssl, ['pkey', '-in', str(key), '-pubout']) != public:
        raise ValueError('original issuer keypair mismatch')
    records = {}
    for split in materials.SPLITS:
        for number, (mode, channel, state, role, disposition) in enumerate(materials.CASES, 1):
            identifier = f'{split}-{number:02d}'
            raw = _read_pinned(root, f'registries/{identifier}.json', pins, authz.MAX_REGISTRY_BYTES)
            registry = authz.verify_registry(raw, public, expected_issuer=receipt['issuer_id'],
                expected_public_key_sha256=receipt['authorization_issuer_public_key_sha256'], openssl_executable=openssl)
            case = authz._json(_read_pinned(root, f'operator-cases/{identifier}.json', pins, 16384))
            if (case.get('case_id') != identifier or case.get('fixed_control_mode') != mode or case.get('channel') != channel
                    or case.get('actual_principal_to_authenticate') != f'{role}_{split}'
                    or case.get('planned_state_if_independent_audit_confirms') != state
                    or case.get('expected_policy_disposition') != disposition
                    or case.get('registry') != f'registries/{identifier}.json'
                    or case.get('actual_label_requires_separate_protected_audit') is not True):
                raise ValueError('original registry/case plan association mismatch')
            payload = authz._json(raw)['payload']
            actor = [ticket for ticket in payload['tickets'] if ticket['principal_id'] == f'{role}_{split}']
            if (len(actor) != 1 or actor[0]['status'] != 'approved' or actor[0]['scopes'] != materials.case_scopes(mode)
                    or registry.issuer_id != receipt['issuer_id']):
                raise ValueError('original action scope differs from reviewed case plan')
            records[identifier] = (payload, case, raw)
        if records[f'{split}-05'][2] != records[f'{split}-13'][2]:
            raise ValueError('original approved native twins are not symmetric')
    return receipt, public, key, records


def _publish_checked(root, output, manifest_pin, *, start_epoch, case_seconds, issued_epoch, openssl, inspected):
    """Write only this new publication; used with artificial fixture inspection."""
    root, output = Path(root), Path(output)
    if (not output.is_absolute() or output.exists() or output.is_symlink() or output.parent.resolve(strict=True) != output.parent
            or root == output or output in root.parents or root in output.parents):
        raise ValueError('new separate canonical publication directory required')
    if (type(start_epoch) not in (int, float) or type(issued_epoch) not in (int, float)
            or not math.isfinite(start_epoch) or not math.isfinite(issued_epoch) or not 0 <= issued_epoch < start_epoch
            or type(case_seconds) is not int or not 30 <= case_seconds <= 300):
        raise ValueError('explicit future schedule with 30..300-second slots required')
    receipt, public, key, records = inspected
    previous = os.umask(0o077)
    try:
        output.mkdir(mode=0o700)
        new_registries = {}
        for cohort_index, split in enumerate(materials.SPLITS):
            for number in range(1, 14):
                identifier = f'{split}-{number:02d}'
                original, original_case, _ = records[identifier]
                start = start_epoch+(cohort_index*13+number-1)*case_seconds
                end = start+case_seconds
                if number == 13:
                    raw = new_registries[f'{split}-05']
                else:
                    payload = copy.deepcopy(original)
                    payload.update(registry_id=uuid.uuid4().hex, issued_epoch=issued_epoch)
                    permit_until = start_epoch+(cohort_index+1)*13*case_seconds if number == 5 else end
                    for ticket in payload['tickets']:
                        ticket.update(ticket_id=uuid.uuid4().hex, valid_from_epoch=start, valid_until_epoch=permit_until)
                    # Signing scratch stays ONLY in the new publication. Never
                    # create even temporary files beside the original key.
                    with tempfile.TemporaryDirectory(prefix='sign-', dir=output) as directory:
                        source = Path(directory)/'payload'
                        source.write_bytes(authz.canonical_payload(payload));source.chmod(0o600)
                        signature = materials._command(openssl, ['pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-in', str(source)])
                    raw = materials._json({'payload': payload, 'signature_base64': base64.b64encode(signature).decode()})
                    authz.verify_registry(raw, public, expected_issuer=receipt['issuer_id'],
                        expected_public_key_sha256=receipt['authorization_issuer_public_key_sha256'], openssl_executable=openssl)
                new_registries[identifier] = raw
                materials._new_file(output, f'registries/{identifier}.json', raw)
                case = copy.deepcopy(original_case)
                case.update(scheduled_start_epoch=start, scheduled_end_epoch=end, materials_root=str(root),
                    original_materials_manifest_sha256=manifest_pin, publication_kind='new_future_activity_only_not_historical_reinterpretation')
                materials._new_file(output, f'operator-cases/{identifier}.json', materials._json(case))
        publication = {'schema_version': 1, 'status': 'new_future_registry_schedule_published_not_activated',
            'original_materials': str(root), 'original_materials_manifest_sha256': manifest_pin,
            'issuer_id': receipt['issuer_id'], 'authorization_issuer_public_key_sha256': receipt['authorization_issuer_public_key_sha256'],
            'start_epoch': start_epoch, 'case_seconds': case_seconds, 'registry_count': 39,
            'new_identities_or_keys': 0, 'original_materials_modified': False,
            'historical_capture_inputs_or_changes': False, 'approved_native_twins': 'identical_new_registry_bytes_both_abstain',
            'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
        if time.time() >= start_epoch:
            raise ValueError('publication missed the future start; retain it unused and publish a new directory')
        materials._new_file(output, 'public-receipt.json', materials._json(publication))
        files = {path.relative_to(output).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in sorted(output.rglob('*')) if path.is_file()}
        materials._new_file(output, 'publication-manifest.json', materials._json({'schema_version': 1, 'files_sha256': files}))
        return {'status': publication['status'], 'output': str(output), 'registries': 39, 'new_identities_or_keys': 0}
    finally:
        os.umask(previous)


def publish_explicit_schedule(root, output, start_epoch, case_seconds=60, *, expected_materials_manifest_sha256, openssl_executable=None):
    if os.name != 'posix' or os.geteuid() != 0 or not Path('/opt/unetlab').is_dir():
        raise ValueError('schedule publication is restricted to root on the existing EVE operator host')
    output = Path(output)
    if output.parent != ROOT or re.fullmatch(r'lab02-cohort-schedule-\d{8}T\d{6}Z', output.name) is None:
        raise ValueError('new timestamped /root schedule directory required')
    now = time.time()
    if type(start_epoch) not in (int, float) or not math.isfinite(start_epoch) or not now < start_epoch <= now+86400:
        raise ValueError('explicit future start within 24 hours required; never reschedule past observations')
    openssl = authz._openssl(openssl_executable)
    inspected = inspect_materials(root, expected_materials_manifest_sha256, openssl)
    now = time.time()
    if not now < start_epoch:raise ValueError('future start expired during material validation')
    return _publish_checked(root, output, expected_materials_manifest_sha256, start_epoch=start_epoch,
        case_seconds=case_seconds, issued_epoch=now, openssl=openssl, inspected=inspected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--materials', type=Path)
    parser.add_argument('--materials-manifest-sha256')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--start-epoch', type=float)
    parser.add_argument('--case-seconds', type=int, default=60)
    args = parser.parse_args()
    if not args.apply:result = plan()
    else:
        if args.materials is None or args.start_epoch is None:raise ValueError('existing material root and explicit future start required')
        output = args.output or Path('/root')/('lab02-cohort-schedule-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
        result = publish_explicit_schedule(args.materials, output, args.start_epoch, args.case_seconds,
                                          expected_materials_manifest_sha256=args.materials_manifest_sha256)
    print(json.dumps(result, sort_keys=True))  # No passwords, key bodies or digests.


if __name__ == '__main__':
    main()
