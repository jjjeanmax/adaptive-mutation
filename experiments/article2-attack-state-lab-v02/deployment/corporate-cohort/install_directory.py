"""Bounded INTERNAL LDAP delta. Default is a plan, never a service operation.

Only the six new cohort entries are added. PostgreSQL is unchanged: the current
API correctly returns HTTP200 and [] for an owner with no items. Existing MDB
and API activity are preserved or restored; no SSH, audit/native or CA action.
The six explicit authentication checks use loopback LDAP only.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

CONFIG = Path('/etc/ldap/lab02/slapd.conf')
MDB = Path('/var/lib/ldap/lab02')
ROOT = Path('/root')
LDAP = 'lab02-ldap.service'
APIS = ('lab02-api.service', 'lab02-api-v2.service')
UNITS = (LDAP, *APIS)
NAMES = {f'{role}_{part}' for role in ('emp', 'qa') for part in ('tr', 'va', 'te')}
SUFFIX = 'dc=lab,dc=test'
FILES = {'data.mdb', 'lock.mdb'}
MAX_EXPORT = 8*1024*1024
MAX_MDB = 1024*1024*1024
EXPECTED_CONFIG = b'''include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
pidfile /run/slapd/lab02-slapd.pid
argsfile /run/slapd/lab02-slapd.args
modulepath /usr/lib/ldap
moduleload back_mdb
database mdb
maxsize 1073741824
suffix "dc=lab,dc=test"
directory /var/lib/ldap/lab02
index objectClass eq
index uid eq
access to attrs=userPassword by anonymous auth by self write by * none
access to * by self read by * none
'''
CONFIG_SHA256 = hashlib.sha256(EXPECTED_CONFIG).hexdigest()
BIND_SCRIPT = '''import sys
from pathlib import Path
import ldap3
p=Path(sys.argv[2]).read_text()
c=ldap3.Connection(ldap3.Server("127.0.0.1",port=389,connect_timeout=3),
 user="uid="+sys.argv[1]+",ou=people,dc=lab,dc=test",password=p,
 raise_exceptions=False,receive_timeout=3,auto_bind=False)
try: ok=c.bind()
finally: c.unbind()
raise SystemExit(0 if ok else 2)
'''
HEALTH_SCRIPT = '''import ldap3
c=ldap3.Connection(ldap3.Server("127.0.0.1",port=389,connect_timeout=3),
 raise_exceptions=False,receive_timeout=3,auto_bind=False)
try: ok=c.bind()
finally: c.unbind()
raise SystemExit(0 if ok else 2)
'''


class Refused(ValueError):
    pass


def plan():
    return {'status': 'plan_only_no_service_or_file_changes', 'target': 'INTERNAL', 'new_ldap_entries': 6,
            'configuration': str(CONFIG), 'database': str(MDB), 'allowed_service_actions': list(UNITS),
            'postgresql_changes': False, 'other_network_ssh_native_audit_actions': False,
            'authentication_checks': 'six private-file-password LDAP binds to loopback only',
            'offline_uid_absence_check': 'after LDAP is stopped during explicit apply',
            'backup': 'NEW root-private consistent MDB backup; fixed-file checked rollback'}


def _write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())


def _protected(path, *, directory=False, uid=0, gid=None):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise Refused('noncanonical_directory_input')
    info = path.lstat()
    if path.is_symlink() or info.st_uid != uid or gid is not None and info.st_gid != gid or info.st_mode & 0o022:
        raise Refused('directory_input_ownership_or_permissions')
    if directory:
        if not stat.S_ISDIR(info.st_mode):raise Refused('directory_required')
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise Refused('single_regular_file_required')
    return info


def _run(arguments, *, stdout_path=None, stdin_path=None, timeout=20):
    """Fixed local commands only; never expose LDAP export/stderr/passwords."""
    def limits():
        import resource
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_EXPORT, MAX_EXPORT))
    source = open(stdin_path, 'rb') if stdin_path is not None else subprocess.DEVNULL
    output = open(stdout_path, 'xb') if stdout_path is not None else subprocess.PIPE
    if stdout_path is not None:os.chmod(stdout_path, 0o600)
    # This cap bounds the private slapcat EXPORT, not backend database files.
    # Inheriting it in slapadd/slaptest/systemctl can break legitimate MDB I/O.
    limited_export = stdout_path is not None and '/usr/sbin/slapcat' in arguments
    try:
        result = subprocess.run(arguments, stdin=source, stdout=output, stderr=subprocess.PIPE,
            timeout=timeout, check=False, cwd='/', env={'PATH': '/usr/sbin:/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'PYTHONNOUSERSITE': '1'},
            preexec_fn=limits if os.name == 'posix' and limited_export else None)
        if result.returncode != 0 or len(result.stderr or b'') > MAX_EXPORT or len(result.stdout or b'') > MAX_EXPORT:
            raise Refused('local_directory_command_failed')
        if stdout_path is not None and Path(stdout_path).stat().st_size > MAX_EXPORT:
            raise Refused('directory_export_exceeds_bound')
        return result.stdout or b''
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Refused('local_directory_command_unavailable') from exc
    finally:
        if stdin_path is not None:source.close()
        if stdout_path is not None:output.close()


def _unit(unit):
    if unit not in UNITS:raise Refused('unapproved_service')
    raw = _run(['/usr/bin/systemctl', 'show', unit, '--no-pager', '--property=LoadState,ActiveState,SubState,User,Group,ExecStart,MainPID'])
    values = dict(line.split('=', 1) for line in raw.decode().splitlines() if '=' in line)
    if unit == LDAP:
        expected = '/usr/sbin/slapd -d 0 -f /etc/ldap/lab02/slapd.conf -h ldap://127.0.0.1:389/'
        argv = re.search(r'argv\[\]=([^;]+)', values.get('ExecStart', ''))
        if (values.get('LoadState') != 'loaded' or values.get('User') != 'openldap' or values.get('Group') != 'openldap'
                or argv is None or argv[1].strip() != expected):
            raise Refused('ldap_unit_enrollment_mismatch')
    if values.get('ActiveState') not in {'active', 'inactive', 'failed'}:
        raise Refused('service_transition_in_progress')
    return values.get('ActiveState') == 'active'


def _service(action, unit):
    if action not in {'start', 'stop'} or unit not in UNITS:raise Refused('unapproved_service_action')
    _run(['/usr/bin/systemctl', action, unit])
    if _unit(unit) != (action == 'start'):raise Refused('service_state_did_not_settle')


def _read_health():
    """Loopback LDAP protocol liveness; private slapcat validates contents."""
    _run(['/usr/bin/python3', '-c', HEALTH_SCRIPT], timeout=8)


def _entries(raw):
    if len(raw) > MAX_EXPORT:raise Refused('directory_export_exceeds_bound')
    folded = []
    for line in raw.decode('utf-8').splitlines():
        if line.startswith(' '):
            if not folded:raise Refused('malformed_directory_ldif')
            folded[-1] += line[1:]
        else:folded.append(line)
    records, current = {}, {}
    for line in [*folded, '']:
        if not line:
            if current:
                names = current.get('dn', [])
                if len(names) != 1:raise Refused('malformed_directory_dn')
                dn = names[0].decode('utf-8').lower()
                if dn != SUFFIX and not dn.endswith(','+SUFFIX) or dn in records:raise Refused('unexpected_or_duplicate_directory_dn')
                records[dn] = current;current = {}
            continue
        if line.startswith('#'):continue
        key, separator, value = line.partition(':')
        if not separator or not re.fullmatch('[A-Za-z][A-Za-z0-9-]*', key):raise Refused('malformed_directory_attribute')
        if value.startswith(':'):
            try:decoded = base64.b64decode(value[1:].lstrip(), validate=True)
            except ValueError as exc:raise Refused('invalid_directory_base64') from exc
        elif value.startswith('<'):raise Refused('external_ldif_reference_forbidden')
        else:decoded = value.lstrip(' ').encode()
        current.setdefault(key.lower(), []).append(decoded)
    if len(records) > 1024:raise Refused('directory_entry_inventory_exceeds_bound')
    return records


def _validate_delta(ldif_raw, credentials_raw):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:raise Refused('duplicate_credential_key')
            value[key] = item
        return value
    passwords = json.loads(credentials_raw, object_pairs_hook=pairs)
    if not isinstance(passwords, dict) or set(passwords) != NAMES:
        raise Refused('exact_six_distinct_cohort_credentials_required')
    if any(not isinstance(value, str) or not re.fullmatch('[A-Za-z0-9_-]{32,128}', value) for value in passwords.values()):
        raise Refused('invalid_private_credential')
    if len(set(passwords.values())) != 6:raise Refused('exact_six_distinct_cohort_credentials_required')
    entries = _entries(ldif_raw)
    if set(entries) != {f'uid={name},ou=people,{SUFFIX}' for name in NAMES}:raise Refused('add_only_six_dn_delta_required')
    for name, password in passwords.items():
        entry = entries[f'uid={name},ou=people,{SUFFIX}']
        if (set(entry) != {'dn', 'objectclass', 'cn', 'sn', 'uid', 'userpassword'} or entry['uid'] != [name.encode()]
                or entry['cn'] != [name.encode()] or entry['objectclass'] != [b'inetOrgPerson'] or len(entry['sn']) != 1
                or len(entry['userpassword']) != 1 or not entry['userpassword'][0].startswith(b'{SSHA}')):
            raise Refused('delta_contains_unapproved_attributes_or_operation')
        try:hashed = base64.b64decode(entry['userpassword'][0][6:], validate=True)
        except ValueError as exc:raise Refused('invalid_delta_password_encoding') from exc
        if len(hashed) < 36 or not hmac.compare_digest(hashed[:20], hashlib.sha1(password.encode()+hashed[20:]).digest()):
            raise Refused('delta_password_mismatch')
    return entries, passwords


def _stage(stage, ldif_pin, credentials_pin):
    stage = Path(stage)
    if stage.parent != ROOT or re.fullmatch(r'lab02-ldap-delta-\d{8}T\d{6}Z', stage.name) is None:
        raise Refused('fixed_private_delta_stage_required')
    _protected(ROOT, directory=True);_protected(stage, directory=True)
    if set(path.name for path in stage.iterdir()) != {'new-principals.ldif', 'credentials.json'}:
        raise Refused('stage_must_contain_only_ldap_delta_and_credentials')
    values = []
    for name, pin in (('new-principals.ldif', ldif_pin), ('credentials.json', credentials_pin)):
        info = _protected(stage/name)
        if info.st_mode & 0o077 or not re.fullmatch('[a-f0-9]{64}', pin or '') or not 0 < info.st_size <= 16384:
            raise Refused('private_bounded_pinned_stage_file_required')
        raw = (stage/name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != pin:raise Refused('stage_checksum_mismatch')
        values.append(raw)
    delta, passwords = _validate_delta(*values)
    return delta, passwords


def _mdb_files(uid, gid):
    _protected(MDB, directory=True, uid=uid, gid=gid)
    if set(path.name for path in MDB.iterdir()) != FILES:raise Refused('unexpected_mdb_inventory')
    for name in FILES:
        info = _protected(MDB/name, uid=uid, gid=gid)
        if info.st_size > MAX_MDB:raise Refused('mdb_exceeds_enrolled_bound')


def preflight(stage, ldif_pin, credentials_pin):
    if os.name != 'posix' or os.geteuid() != 0 or os.uname().nodename != 'INTERNAL':raise Refused('internal_root_only')
    import pwd
    account = pwd.getpwnam('openldap')
    info = _protected(CONFIG, gid=account.pw_gid)
    if info.st_size != len(EXPECTED_CONFIG):raise Refused('exact_existing_ldap_configuration_required')
    raw = CONFIG.read_bytes()
    if hashlib.sha256(raw).hexdigest() != CONFIG_SHA256 or raw != EXPECTED_CONFIG or re.search(rb'(?im)^\s*root(?:dn|pw)\b', raw):
        raise Refused('exact_existing_ldap_configuration_required')
    _mdb_files(account.pw_uid, account.pw_gid)
    delta, passwords = _stage(stage, ldif_pin, credentials_pin)
    states = {unit: _unit(unit) for unit in UNITS}
    if sum(states[unit] for unit in APIS) > 1 or not states[LDAP] and any(states[unit] for unit in APIS):
        raise Refused('inconsistent_prior_api_ldap_activity')
    return delta, passwords, states, account.pw_uid, account.pw_gid


def _slapcat(path):
    _run(['/usr/sbin/runuser', '-u', 'openldap', '--', '/usr/sbin/slapcat', '-f', str(CONFIG), '-b', SUFFIX], stdout_path=path)
    return _entries(path.read_bytes())


def _copy(source, target):
    with source.open('rb') as incoming:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(fd, 'wb') as outgoing:
            shutil.copyfileobj(incoming, outgoing, 1024*1024);outgoing.flush();os.fsync(outgoing.fileno())


def _hash(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024*1024), b''):digest.update(chunk)
    return digest.hexdigest()


def _set_owner(path, uid, gid):
    os.chown(path, uid, gid)


def _restore_services(states):
    for unit in APIS:
        if _unit(unit) and not states[unit]:_service('stop', unit)
    if states[LDAP] and not _unit(LDAP):_service('start', LDAP)
    if not states[LDAP] and _unit(LDAP):_service('stop', LDAP)
    for unit in APIS:
        if states[unit] and not _unit(unit):_service('start', unit)


def _same_old(before, after):
    for dn, entry in before.items():
        if dn not in after:raise Refused('old_directory_entry_removed')
        # MDB global contextCSN may advance on additions; user entries may not.
        ignored = {'contextcsn'} if dn == SUFFIX else set()
        left = {key: sorted(values) for key, values in entry.items() if key not in ignored}
        right = {key: sorted(values) for key, values in after[dn].items() if key not in ignored}
        if left != right:raise Refused('old_directory_entry_modified')


def _rollback(backup, snapshot, uid, gid):
    """Only two exact MDB targets, from this checked new consistent backup."""
    if backup.parent != ROOT or re.fullmatch(r'lab02-ldap-backup-\d{8}T\d{6}Z', backup.name) is None or backup.resolve() != backup:
        raise Refused('rollback_backup_scope_mismatch')
    # A failed writer's database need not pass healthy-MDB size/inventory
    # checks. Retain exact path/owner/type/link guards before replacing ONLY
    # these two files from the checked consistent backup.
    _protected(MDB, directory=True, uid=uid, gid=gid)
    if not {path.name for path in MDB.iterdir()}.issubset(FILES):raise Refused('rollback_unexpected_target_inventory')
    for name in FILES:
        if (MDB/name).exists():_protected(MDB/name, uid=uid, gid=gid)
    for name in FILES:
        source = backup/'mdb'/name
        _protected(source)
        if source.parent.resolve() != backup/'mdb' or _hash(source) != snapshot[name]:raise Refused('rollback_backup_digest_mismatch')
    for name in FILES:
        target = MDB/name
        if target.resolve() != target or target.parent != MDB:raise Refused('rollback_target_scope_mismatch')
        temporary = MDB/('.restore-'+name)
        _copy(backup/'mdb'/name, temporary)
        _set_owner(temporary, uid, gid);os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    if os.name == 'posix':
        fd = os.open(MDB, os.O_RDONLY | os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)


def _transaction(stage, backup, delta, passwords, states, uid, gid):
    if backup.parent != ROOT or backup.exists() or backup.is_symlink() or re.fullmatch(r'lab02-ldap-backup-\d{8}T\d{6}Z', backup.name) is None:
        raise Refused('new_fixed_scope_backup_required')
    changed = False; snapshot = None
    result = {'status': 'refused_before_mutation', 'new_entries': 0, 'postgresql_changed': False,
              'backup': str(backup), 'consistent_backup_available': False, 'rollback_performed': False, 'rollback_validated': False,
              'previous_service_activity_restored': False, 'other_network_ssh_native_audit_actions': False}
    created = False
    try:
        _service('stop', LDAP)
        backup.mkdir(mode=0o700);created = True
        if _unit(LDAP) or any(_unit(unit) for unit in APIS):raise Refused('offline_directory_not_quiescent')
        before = _slapcat(backup/'pre-add.ldif')
        uids = {value.decode().lower() for entry in before.values() for value in entry.get('uid', [])}
        if not {'alice', 'bob'}.issubset(uids) or uids & NAMES or set(before) & set(delta):raise Refused('existing_uid_or_unexpected_base_directory')
        _mdb_files(uid, gid)
        (backup/'mdb').mkdir(mode=0o700)
        snapshot = {}
        for name in FILES:
            source = MDB/name
            prior = source.stat()
            _copy(source, backup/'mdb'/name)
            snapshot[name] = _hash(backup/'mdb'/name)
            after = source.stat()
            if (prior.st_ino, prior.st_size, prior.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns) or snapshot[name] != _hash(source):
                raise Refused('mdb_changed_during_offline_backup')
        result['consistent_backup_available'] = True
        _write(backup/'private-backup-manifest.json', (json.dumps({'files_sha256': snapshot}, sort_keys=True)+'\n').encode())
        changed = True  # slapadd can make partial changes even on failure.
        _run(['/usr/sbin/runuser', '-u', 'openldap', '--', '/usr/sbin/slapadd', '-f', str(CONFIG), '-b', SUFFIX], stdin_path=stage/'new-principals.ldif')
        # RuntimeDirectory=/run/slapd disappears on stop. Offline proof is
        # slapcat + canonical entry checks, never slaptest before unit start.
        after = _slapcat(backup/'post-add.ldif')
        _same_old(before, after)
        if set(after) != set(before) | set(delta):raise Refused('unexpected_post_add_entry_inventory')
        for dn, entry in delta.items():
            if any(after[dn].get(key) != value for key, value in entry.items()):raise Refused('new_entry_does_not_match_add_only_delta')
        _mdb_files(uid, gid)
        _service('start', LDAP)
        _run(['/usr/sbin/runuser', '-u', 'openldap', '--', '/usr/sbin/slaptest', '-u', '-f', str(CONFIG)])
        _read_health()
        for name in sorted(NAMES):
            secret = backup/('bind-'+name+'.private')
            _write(secret, passwords[name].encode())
            try:_run(['/usr/bin/python3', '-c', BIND_SCRIPT, name, str(secret)], timeout=8)
            finally:secret.unlink()
        result.update(status='six_principals_added_and_loopback_binds_verified', new_entries=6, old_entries_preserved=True)
    except Exception as failure:
        result['status'] = 'directory_delta_failed'
        result['failure_reason'] = str(failure) if isinstance(failure, Refused) else 'unexpected_local_failure'
        if changed and snapshot is not None and result['consistent_backup_available']:
            try:
                for unit in APIS:
                    if _unit(unit):_service('stop', unit)
                if _unit(LDAP):_service('stop', LDAP)
                _rollback(backup, snapshot, uid, gid)
                # The byte restoration happened even if later health checks
                # fail. Never hide that fact behind a subsequent test result.
                result['rollback_performed'] = True
                restored = _slapcat(backup/'rollback-verify.ldif')
                _same_old(before, restored)
                if set(restored) != set(before):raise Refused('rollback_entry_inventory_mismatch')
                _service('start', LDAP)  # Recreates the unit-owned runtime dir.
                _run(['/usr/sbin/runuser', '-u', 'openldap', '--', '/usr/sbin/slaptest', '-u', '-f', str(CONFIG)])
                _read_health()
                result.update(status='directory_delta_failed_consistent_backup_restored', rollback_validated=True)
            except Exception as recovery_failure:
                result['status'] = 'directory_delta_failed_manual_recovery_required'
                result['rollback_failure_reason'] = str(recovery_failure) if isinstance(recovery_failure, Refused) else 'unexpected_local_recovery_failure'
                # Do not resume APIs against a database whose validation failed.
                for unit in (*APIS, LDAP):
                    try:
                        if _unit(unit):_service('stop', unit)
                    except Exception:pass
    finally:
        try:
            if result['status'] != 'directory_delta_failed_manual_recovery_required':
                _restore_services(states);result['previous_service_activity_restored'] = True
        except Exception:result['status'] = 'directory_delta_service_restore_failed'
        if created:_write(backup/'public-receipt.json', (json.dumps(result, sort_keys=True, indent=2)+'\n').encode())
    return result


def apply(stage, ldif_pin, credentials_pin, backup):
    delta, passwords, states, uid, gid = preflight(stage, ldif_pin, credentials_pin)
    import fcntl
    lock = Path('/run/lock/lab02-directory-delta.lock')
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        info = os.fstat(fd)
        if info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:raise Refused('unsafe_directory_lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Rerun all custody/service checks after acquiring the exclusive lock.
        delta, passwords, states, uid, gid = preflight(stage, ldif_pin, credentials_pin)
        previous = os.umask(0o077)
        try:return _transaction(Path(stage), Path(backup), delta, passwords, states, uid, gid)
        finally:os.umask(previous)
    finally:os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--preflight', action='store_true')
    parser.add_argument('--stage', type=Path)
    parser.add_argument('--ldif-sha256')
    parser.add_argument('--credentials-sha256')
    parser.add_argument('--backup', type=Path)
    args = parser.parse_args()
    if args.apply and args.preflight:raise Refused('choose_apply_or_preflight')
    if not args.apply and not args.preflight:result = plan()
    else:
        if args.stage is None:raise Refused('private_stage_required')
        if args.apply:
            backup = args.backup or ROOT/('lab02-ldap-backup-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
            result = apply(args.stage, args.ldif_sha256, args.credentials_sha256, backup)
        else:
            _, _, states, _, _ = preflight(args.stage, args.ldif_sha256, args.credentials_sha256)
            result = {'status': 'configuration_materials_ownership_checked_read_only', 'ldap_active': states[LDAP],
                      'offline_uid_absence_check': 'deferred_until_exclusive_apply_stop', 'postgresql_changed': False}
    print(json.dumps(result, sort_keys=True))
    return 0 if 'failed' not in result['status'] else 2


if __name__ == '__main__':
    try:raise SystemExit(main())
    except Exception:
        print(json.dumps({'status': 'directory_delta_refused', 'details': 'private_stage_and_local_service_preconditions_required'}))
        raise SystemExit(2)
