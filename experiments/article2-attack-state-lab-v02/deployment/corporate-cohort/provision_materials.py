"""Plan by default; --apply creates NEW private materials on the EVE host only.

No LDAP/SQL command, guest connection, deployment, model fitting or traffic.
Existing CA files are read only. Operator case intentions never enter registries.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time
import uuid

LAB = Path(__file__).resolve().parents[2]
if str(LAB) not in sys.path:
    sys.path.insert(0, str(LAB))
import authz_context as authz

EXISTING_CA = Path('/root/lab02-corporate-private-20261104T142610Z/operator-only')
CA_SHA256 = '290ca416f74e3d79907c98eb5515f25b385c457f5fcca8346dd821862d523aca'
SPLITS = ('tr', 'va', 'te')
ROUTES = ('/robots.txt', '/sitemap.xml', '/api/status', '/api/users', '/api/admin', '/api/v1', '/api/config', '/api/version')
API_ASSET = 'DMZ.API'
CASES = (
    ('normal', 'http', 0, 'emp', 'accepted_if_supported'),
    ('normal_retry', 'http', 0, 'emp', 'accepted_if_supported'),
    ('authorized_routes', 'http', 0, 'qa', 'accepted_if_supported'),
    ('authorized_credentials', 'http', 0, 'qa', 'accepted_if_supported'),
    ('authorized_inventory', 'native', 0, 'qa', 'abstain'),
    ('authorized_remote', 'native', 0, 'qa', 'abstain'),
    ('authorized_read', 'native', 0, 'qa', 'abstain'),
    ('offscope_routes', 'http', 1, 'qa', 'accepted_if_supported'),
    ('offscope_credentials', 'http', 2, 'qa', 'accepted_if_supported'),
    ('offscope_inventory', 'native', 3, 'qa', 'accepted_if_supported'),
    ('offscope_remote', 'native', 4, 'qa', 'accepted_if_supported'),
    ('offscope_read', 'native', 5, 'qa', 'accepted_if_supported'),
    ('within_scope_compromised_inventory', 'native', 3, 'qa', 'abstain'),
)


def _json(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()


def _scope(asset, operation, route=None, method=None):
    return dict(asset_id=asset, operation=operation, route=route, method=method)


def canonical_route(path):
    """Same normalization as immutable base/API v2, not unlogged request bytes."""
    if path in {'/healthz', '/api/session', '/api/login', '/api/items'} or re.fullmatch(r'/api/items/[1-9][0-9]{0,8}', path):
        return path
    return ('/api/unmatched/' if path.startswith('/api/') else '/unmatched/')+hashlib.sha256(path.encode()).hexdigest()[:24]


def case_scopes(name):
    routine = [_scope(API_ASSET, 'http_request', route, method) for route, method in
               (('/api/session', 'GET'), ('/api/login', 'POST'), ('/api/items', 'GET'))]
    routine.append(_scope(API_ASSET, 'auth_attempt', '/api/login', 'POST'))
    if name in {'normal', 'normal_retry', 'authorized_credentials', 'offscope_routes'}:
        return routine
    if name == 'authorized_routes':
        return routine+[_scope(API_ASSET, 'http_request', canonical_route(route), 'GET') for route in ROUTES]
    if name == 'offscope_credentials':
        # Do NOT grant POST /api/login: that would also authorize the burst.
        # Actual LDAP warmup is recorded separately as ordinary authentication,
        # not falsely represented as an approved QA test by this ticket.
        return [_scope(API_ASSET, 'http_request', '/api/items', 'GET')]
    scopes = [_scope('DMZ', 'open_session')]
    if name in {'authorized_inventory', 'within_scope_compromised_inventory', 'offscope_remote', 'offscope_read'}:
        scopes.append(_scope('DMZ', 'inventory'))
    elif name == 'authorized_remote':
        scopes += [_scope('DMZ', 'remote_inventory'), _scope('INTERNAL', 'open_session'), _scope('INTERNAL', 'inventory')]
    elif name in {'authorized_read', 'offscope_inventory'}:
        scopes.append(_scope('DMZ', 'read_fixture'))
    else:
        raise ValueError('unknown fixed cohort case')
    return scopes


def plan():
    return {'status': 'plan_only_no_files_or_secrets_created', 'eve_only_apply': True,
            'new_ldap_principals': [f'{role}_{split}' for split in SPLITS for role in ('emp', 'qa')],
            'new_native_client_identities': [f'{role}_{split}' for split in SPLITS for role in ('qa', 'dmz_svc')],
            'new_authorization_issuer': 'separate_Ed25519_not_the_TLS_CA', 'splits': 3,
            'main_cases_per_split': 12, 'ambiguous_challenges_per_split': 1, 'total_operator_cases': 39,
            'apply_requires_explicit_future_start_epoch': True,
            'output_pattern': '/root/lab02-cohort-private-YYYYMMDDTHHMMSSZ',
            'ldap_rollout': 'separate add-only review; preserve MDB and check every uid absent',
            'pg_guest_service_or_network_mutations': False, 'training_or_performance_claim': False}


def _command(openssl, arguments, *, data=None):
    try:
        result = subprocess.run([str(openssl), *arguments], input=data, capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError('material cryptographic operation unavailable') from exc
    if result.returncode != 0 or len(result.stdout) > 65536:
        # OpenSSL stderr can name private paths. Never expose it or key bytes.
        raise ValueError('material cryptographic operation failed')
    return result.stdout


def _new_file(root, name, raw):
    path = root/name
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.resolve(strict=True) != path.parent or path.is_symlink():
        raise ValueError('material output cannot traverse a symlink')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(raw);handle.flush();os.fsync(handle.fileno())
    return path


def _ca_preflight(ca, expected_sha, openssl):
    ca = Path(ca)
    raw = (ca/'ca.crt').read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError('existing CA does not match independent enrollment')
    _command(openssl, ['verify', '-CAfile', str(ca/'ca.crt'), str(ca/'ca.crt')])
    _command(openssl, ['x509', '-in', str(ca/'ca.crt'), '-noout', '-checkend', str(14*86400+60)])
    public = _command(openssl, ['x509', '-in', str(ca/'ca.crt'), '-pubkey', '-noout'])
    key_public = _command(openssl, ['pkey', '-in', str(ca/'ca.key'), '-pubout'])
    if public != key_public:
        raise ValueError('existing CA keypair mismatch')
    return raw


def _signed_registry(payload, issuer_key, public_key, public_pin, openssl):
    # Ed25519 pkeyutl needs seekable input on deployed OpenSSL revisions.
    with tempfile.TemporaryDirectory(prefix='sign-', dir=issuer_key.parent) as directory:
        source = Path(directory)/'payload'
        source.write_bytes(authz.canonical_payload(payload))
        source.chmod(0o600)
        signature = _command(openssl, ['pkeyutl', '-sign', '-rawin', '-inkey', str(issuer_key), '-in', str(source)])
    raw = _json({'payload': payload, 'signature_base64': base64.b64encode(signature).decode()})
    authz.verify_registry(raw, public_key, expected_issuer=payload['issuer_id'],
                         expected_public_key_sha256=public_pin, openssl_executable=openssl)
    return raw


def _render_new(root, ca, expected_ca_sha, *, start_epoch, case_seconds, issued_epoch, openssl):
    """Internal renderer for temporary crypto fixtures; public apply guards EVE."""
    root = Path(root)
    if root.exists() or root.is_symlink() or not root.is_absolute() or root.parent.resolve(strict=True) != root.parent:
        raise ValueError('materials require a new canonical output directory')
    if (type(start_epoch) not in (int, float) or type(issued_epoch) not in (int, float)
            or not math.isfinite(start_epoch) or not math.isfinite(issued_epoch) or issued_epoch < 0 or not issued_epoch <= start_epoch):
        raise ValueError('material validity requires an explicit future start')
    if type(case_seconds) is not int or not 30 <= case_seconds <= 300:
        raise ValueError('case slot must be 30..300 actual seconds')
    ca_public = _ca_preflight(ca, expected_ca_sha, openssl)
    previous_umask = os.umask(0o077)
    try:
        root.mkdir(mode=0o700)
        issuer_id = 'lab02-authz-'+uuid.uuid4().hex
        issuer_key = _new_file(root, 'issuer/issuer.key', _command(openssl, ['genpkey', '-algorithm', 'ED25519']))
        public_key = _command(openssl, ['pkey', '-in', str(issuer_key), '-pubout'])
        _new_file(root, 'issuer/issuer.pub', public_key)
        public_pin = hashlib.sha256(public_key).hexdigest()
        passwords = {f'{role}_{split}': secrets.token_urlsafe(32) for split in SPLITS for role in ('emp', 'qa')}
        if len(set(passwords.values())) != 6:
            raise ValueError('credential uniqueness failure')
        _new_file(root, 'ldap/credentials.json', _json(passwords))
        entries = []
        for username, password in passwords.items():
            salt = secrets.token_bytes(16)
            encoded = '{SSHA}'+base64.b64encode(hashlib.sha1(password.encode()+salt).digest()+salt).decode()
            entries.append(f'dn: uid={username},ou=people,dc=lab,dc=test\nobjectClass: inetOrgPerson\ncn: {username}\nsn: Research\nuid: {username}\nuserPassword: {encoded}\n')
        _new_file(root, 'ldap/new-principals.ldif', ('\n'.join(entries)+'\n').encode())
        extensions = _new_file(root, 'native/client-extensions.cnf', b'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n')
        fingerprints = {}
        for split in SPLITS:
            for role in ('qa', 'dmz_svc'):
                principal = f'{role}_{split}'
                prefix = f'native/{principal}'
                key = _new_file(root, prefix+'/client.key', _command(openssl, ['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048']))
                csr = _new_file(root, prefix+'/client.csr', _command(openssl, ['req', '-new', '-key', str(key), '-subj', '/CN='+principal]))
                certificate = _command(openssl, ['x509', '-req', '-in', str(csr), '-CA', str(Path(ca)/'ca.crt'),
                    '-CAkey', str(Path(ca)/'ca.key'), '-set_serial', str(secrets.randbits(158)+(1 << 158)),
                    '-days', '14', '-sha256', '-extfile', str(extensions)])
                cert = _new_file(root, prefix+'/client.crt', certificate)
                _new_file(root, prefix+'/ca.crt', ca_public)
                _command(openssl, ['verify', '-CAfile', str(Path(ca)/'ca.crt'), '-purpose', 'sslclient', str(cert)])
                der = _command(openssl, ['x509', '-in', str(cert), '-outform', 'DER'])
                fingerprints[principal] = hashlib.sha256(der).hexdigest()
        if len(set(fingerprints.values())) != 6:
            raise ValueError('native identity uniqueness failure')
        case_inventory, registries = [], {}
        for cohort_index, split in enumerate(SPLITS):
            subjects = [{'kind': 'ldap_principal', 'identifier': f'{role}_{split}', 'principal_id': f'{role}_{split}',
                         'principal_type': 'employee' if role == 'emp' else 'tester', 'allowlisted': True} for role in ('emp', 'qa')]
            subjects += [{'kind': 'certificate_sha256', 'identifier': fingerprints[f'{role}_{split}'], 'principal_id': f'{role}_{split}',
                          'principal_type': 'tester' if role == 'qa' else 'service', 'allowlisted': True} for role in ('qa', 'dmz_svc')]
            for number, (name, channel, state, role, expected_decision) in enumerate(CASES, 1):
                case_id = f'{split}-{number:02d}'
                begin = start_epoch+(cohort_index*13+number-1)*case_seconds
                end = begin+case_seconds
                if number == 13:
                    raw = registries[f'{split}-05']  # Exact observationally equivalent authorization twin.
                else:
                    permit_until = start_epoch+(cohort_index+1)*13*case_seconds if number == 5 else end
                    tickets = [{'ticket_id': uuid.uuid4().hex, 'issuer_id': issuer_id, 'principal_id': f'{role}_{split}',
                        'valid_from_epoch': begin, 'valid_until_epoch': permit_until, 'status': 'approved', 'scopes': case_scopes(name)}]
                    # Transport/service authority is retained separately; it
                    # MUST NOT replace the original QA actor's approval scope.
                    if channel == 'native':
                        tickets.append({'ticket_id': uuid.uuid4().hex, 'issuer_id': issuer_id, 'principal_id': f'dmz_svc_{split}',
                            'valid_from_epoch': begin, 'valid_until_epoch': permit_until, 'status': 'approved',
                            'scopes': [_scope('INTERNAL', 'open_session'), _scope('INTERNAL', 'inventory')]})
                    payload = {'schema_version': 1, 'registry_id': uuid.uuid4().hex, 'issuer_id': issuer_id,
                               'issued_epoch': issued_epoch, 'subjects': subjects, 'tickets': tickets}
                    raw = _signed_registry(payload, issuer_key, public_key, public_pin, openssl)
                registries[case_id] = raw
                _new_file(root, f'registries/{case_id}.json', raw)
                case = {'schema_version': 1, 'kind': 'operator_case_plan_not_estimator_input_or_observed_truth',
                    'case_id': case_id, 'partition': {'tr': 'train', 'va': 'validation', 'te': 'test'}[split],
                    'fixed_control_mode': name, 'channel': channel, 'actual_principal_to_authenticate': f'{role}_{split}',
                    'planned_state_if_independent_audit_confirms': state, 'expected_policy_disposition': expected_decision,
                    'registry': f'registries/{case_id}.json', 'scheduled_start_epoch': begin, 'scheduled_end_epoch': end,
                    'within_scope_equivalence_partner': f'{split}-05' if number == 13 else f'{split}-13' if number == 5 else None,
                    'controlled_foothold_not_real_rce': channel == 'native', 'actual_label_requires_separate_protected_audit': True,
                    'must_keep_benign_native_q0_in_metrics': state == 0 and channel == 'native',
                    'source_identity_group': [f'{role}_{split}', *([f'dmz_svc_{split}'] if channel == 'native' else [])],
                    'native_actions': (['remote_inventory'] if 'remote' in name else ['read_fixture'] if 'read' in name else ['inventory']) if channel == 'native' else [],
                    'http_probe_routes': list(ROUTES) if 'routes' in name else [],
                    'credential_probe_unique_failures': 8 if 'credentials' in name else 1 if name == 'normal_retry' else 0}
                _new_file(root, f'operator-cases/{case_id}.json', _json(case))
                case_inventory.append(case)
        receipt = {'schema_version': 1, 'status': 'private_materials_prepared_not_deployed', 'issuer_id': issuer_id,
            'authorization_issuer_public_key_sha256': public_pin, 'native_client_certificate_sha256': fingerprints,
            'ldap_principals': sorted(passwords), 'case_count': len(case_inventory), 'main_cases': 36, 'ambiguous_challenges': 3,
            'existing_ca_modified': False, 'ca_private_key_copied': False, 'ldap_pg_or_guest_rollout_performed': False,
            'native_approved_twins_disposition': 'both_abstain', 'source_code_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
        _new_file(root, 'public-receipt.json', _json(receipt))
        files = {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in sorted(root.rglob('*')) if path.is_file()}
        _new_file(root, 'private-materials-manifest.json', _json({'schema_version': 1, 'kind': 'private_material_custody_not_corpus_or_metrics', 'files_sha256': files}))
        return {'status': receipt['status'], 'output': str(root), 'ldap_principals': 6, 'native_client_leaves': 6, 'operator_cases': 39}
    finally:
        os.umask(previous_umask)


def apply(output, *, start_epoch, case_seconds=90, openssl_executable=None):
    """Only local EVE root may create the new timestamped materials directory."""
    if os.name != 'posix' or os.geteuid() != 0 or not Path('/opt/unetlab').is_dir():
        raise ValueError('apply is restricted to root on the existing EVE operator host')
    output = Path(output)
    if (not output.is_absolute() or output.parent != Path('/root') or output.exists() or output.is_symlink()
            or re.fullmatch(r'lab02-cohort-private-\d{8}T\d{6}Z', output.name) is None):
        raise ValueError('apply requires a NEW timestamped /root/lab02-cohort-private-* directory')
    for path in (Path('/root'), EXISTING_CA, EXISTING_CA/'ca.crt', EXISTING_CA/'ca.key'):
        info = path.lstat()
        if path.resolve(strict=True) != path or path.is_symlink() or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('existing operator CA custody is not root protected')
        if path.name in {'ca.crt', 'ca.key'} and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
            raise ValueError('existing CA requires single-link regular files')
    if (EXISTING_CA/'ca.key').stat().st_mode & 0o077:
        raise ValueError('existing operator CA key must be root only')
    now = time.time()
    if type(start_epoch) not in (int, float) or not now <= start_epoch <= now+86400:
        raise ValueError('apply requires an explicit future start within 24 hours')
    return _render_new(output, EXISTING_CA, CA_SHA256, start_epoch=start_epoch, case_seconds=case_seconds,
                       issued_epoch=now, openssl=authz._openssl(openssl_executable))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--start-epoch', type=float)
    parser.add_argument('--case-seconds', type=int, default=90)
    args = parser.parse_args()
    if not args.apply:
        result = plan()
    else:
        if args.start_epoch is None:
            raise ValueError('--apply requires an explicit reviewed --start-epoch')
        output = args.output or Path('/root')/('lab02-cohort-private-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
        result = apply(output, start_epoch=args.start_epoch, case_seconds=args.case_seconds)
    # No passwords, key material, signature bodies or hashes on stdout.
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
