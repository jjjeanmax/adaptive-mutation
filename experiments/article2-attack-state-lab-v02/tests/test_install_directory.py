"""Temporary MDB/command simulations only; no services, binds or guest writes."""
import ast
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).parents[1]/'deployment/corporate-cohort/install_directory.py'
SPEC = importlib.util.spec_from_file_location('install_cohort_directory', SOURCE)
install = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(install)


def delta_fixture():
    passwords = {name: name+'_'+'X'*40 for name in install.NAMES}
    entries = []
    for name, password in passwords.items():
        salt = b'artificial-salt!'
        hashed = '{SSHA}'+base64.b64encode(hashlib.sha1(password.encode()+salt).digest()+salt).decode()
        entries.append(f'dn: uid={name},ou=people,{install.SUFFIX}\nobjectClass: inetOrgPerson\ncn: {name}\nsn: Research\nuid: {name}\nuserPassword: {hashed}\n')
    raw = ('\n'.join(entries)+'\n').encode()
    return raw, json.dumps(passwords).encode()


def old_entries():
    records = {}
    for name in ('alice', 'bob'):
        dn = f'uid={name},ou=people,{install.SUFFIX}'
        records[dn] = {'dn': [dn.encode()], 'objectclass': [b'inetOrgPerson'], 'uid': [name.encode()], 'sn': [b'Employee'], 'userpassword': [b'ARTIFICIAL_OLD_HASH']}
    return records


class FakeLocalDirectory:
    def __init__(self, root, delta, passwords, failure=None, existing=False, prior_active=True, active_api=0):
        self.root, self.delta, self.passwords, self.failure = root, delta, passwords, failure
        self.entries = old_entries()
        if existing:self.entries.update({next(iter(delta)): next(iter(delta.values()))})
        self.original_entries = copy.deepcopy(self.entries)
        self.states = {install.LDAP: prior_active, install.APIS[0]: prior_active and active_api == 0,
                       install.APIS[1]: prior_active and active_api == 1}
        self.runtime_directory = prior_active
        self.write_attempted = False
        self.fail_rollback_validation = False
        self.before_states = dict(self.states)
        self.commands, self.binds = [], []

    def unit(self, unit):
        return self.states[unit]

    def dump(self):
        return b'\n'.join(b'\n'.join(key.encode()+b': '+value for key, values in entry.items() for value in values)+b'\n'
                           for entry in self.entries.values())+b'\n'

    def run(self, args, **kwargs):
        self.commands.append(list(args))
        if args[0] == '/usr/bin/systemctl':
            action, unit = args[1:3]
            self.states[unit] = action == 'start'
            if unit == install.LDAP:self.runtime_directory = action == 'start'
            if unit == install.LDAP and action == 'stop':
                for api in install.APIS:self.states[api] = False
        elif '/usr/sbin/slapcat' in args:
            self.assert_offline()
            if self.write_attempted and (install.MDB/'data.mdb').read_bytes() == b'original consistent data':
                self.entries = copy.deepcopy(self.original_entries)
            kwargs['stdout_path'].write_bytes(self.dump())
        elif '/usr/sbin/slapadd' in args:
            self.assert_offline()
            assert args[:4] == ['/usr/sbin/runuser', '-u', 'openldap', '--']
            assert kwargs.get('stdin_path') is not None
            self.write_attempted = True
            self.entries.update(copy.deepcopy(self.delta))
            (install.MDB/'data.mdb').write_bytes(b'new MDB bytes from artificial slapadd')
            if self.failure == 'slapadd':self.failure = None;raise install.Refused('fixture_partial_slapadd')
            if self.failure == 'old-entry':
                self.entries[f'uid=alice,ou=people,{install.SUFFIX}']['sn'] = [b'changed']
        elif '/usr/sbin/slaptest' in args:
            # Reproduce the actual RuntimeDirectory service lifecycle: stop
            # removes /run/slapd; even slaptest-u then fails opening its pidfile.
            if not self.runtime_directory or not self.states[install.LDAP]:
                raise install.Refused('fixture_runtime_directory_missing')
            assert '-u' in args
            if self.fail_rollback_validation:raise install.Refused('fixture_recovery_validation_failed')
        elif args[0] == '/usr/bin/python3':
            assert self.runtime_directory and self.states[install.LDAP]
            if args[2] == install.HEALTH_SCRIPT:
                if self.failure == 'health':self.failure = None;raise install.Refused('fixture_health_failed')
                return b''
            name, secret = args[-2:]
            assert Path(secret).read_text() == self.passwords[name]
            self.binds.append(name)
            if self.failure == 'bind':self.failure = None;raise install.Refused('fixture_bind_failed')
            if self.failure == 'rollback-validation':
                self.failure = None;self.fail_rollback_validation = True
                raise install.Refused('fixture_bind_failed')
            if self.failure == 'tampered-backup':
                next(self.root.glob('lab02-ldap-backup-*/mdb/data.mdb')).write_bytes(b'tampered')
                raise install.Refused('fixture_bind_failed')
        else:raise AssertionError('unexpected local command')
        return b''

    def assert_offline(self):
        assert not self.states[install.LDAP]
        assert not any(self.states[unit] for unit in install.APIS)


class DirectoryInstallTests(unittest.TestCase):
    def test_default_is_read_only_and_enrolled_config_matches_immutable_preparer(self):
        result = subprocess.run([sys.executable, str(SOURCE)], capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout)['status'], 'plan_only_no_service_or_file_changes')
        self.assertNotRegex(result.stdout.decode(), r'[a-f0-9]{64}|userPassword|SSHA')
        source = SOURCE.parent.parent/'corporate-services/prepare_bundle.py'
        values = [node.args[1].value for node in ast.walk(ast.parse(source.read_text()))
                  if isinstance(node, ast.Call) and len(node.args) >= 2 and isinstance(node.args[0], ast.Constant)
                  and node.args[0].value == 'internal/etc/ldap/lab02/slapd.conf']
        self.assertEqual(values[0].encode(), install.EXPECTED_CONFIG)
        self.assertNotRegex(install.EXPECTED_CONFIG.decode(), r'(?m)^root(?:dn|pw)')

    def test_delta_requires_exact_six_add_only_entries_and_matching_private_passwords(self):
        raw, credentials = delta_fixture()
        entries, passwords = install._validate_delta(raw, credentials)
        self.assertEqual(len(entries), 6)
        changed = json.loads(credentials);changed['qa_tr'] = 'A'*43
        with self.assertRaisesRegex(install.Refused, 'password_mismatch'):
            install._validate_delta(raw, json.dumps(changed).encode())
        with self.assertRaises(install.Refused):
            install._validate_delta(raw.replace(b'uid=qa_tr,', b'uid=alice,'), credentials)
        with self.assertRaises(install.Refused):
            install._validate_delta(raw.replace(b'objectClass:', b'changetype:'), credentials)

    def transaction(self, root, failure=None, existing=False, prior_active=True, active_api=0):
        stage = root/'stage';stage.mkdir()
        raw, credentials = delta_fixture()
        (stage/'new-principals.ldif').write_bytes(raw)
        (stage/'credentials.json').write_bytes(credentials)
        delta, passwords = install._validate_delta(raw, credentials)
        mdb = root/'mdb';mdb.mkdir()
        original = {'data.mdb': b'original consistent data', 'lock.mdb': b'original consistent lock'}
        for name, value in original.items():(mdb/name).write_bytes(value)
        backup = root/'lab02-ldap-backup-20261105T010203Z'
        fake = FakeLocalDirectory(root, delta, passwords, failure, existing, prior_active, active_api)
        def mdb_check(*_):
            assert set(path.name for path in mdb.iterdir()) == install.FILES
            assert all(path.is_file() and not path.is_symlink() for path in mdb.iterdir())
        with patch.object(install, 'ROOT', root), patch.object(install, 'MDB', mdb), \
             patch.object(install, '_run', side_effect=fake.run), patch.object(install, '_unit', side_effect=fake.unit), \
             patch.object(install, '_mdb_files', side_effect=mdb_check), \
             patch.object(install, '_protected', side_effect=lambda path, **_: Path(path).stat()), \
             patch.object(install, '_set_owner'):
            result = install._transaction(stage, backup, delta, passwords, dict(fake.states), 0, 0)
        return result, fake, mdb, backup, original

    def test_success_adds_as_openldap_preserves_old_entries_and_prior_units(self):
        with tempfile.TemporaryDirectory() as directory:
            result, fake, mdb, backup, original = self.transaction(Path(directory).resolve())
            self.assertEqual(result['new_entries'], 6)
            self.assertTrue(result['old_entries_preserved'])
            self.assertEqual(fake.states, fake.before_states)
            self.assertEqual(set(fake.binds), install.NAMES)
            self.assertEqual({name: (backup/'mdb'/name).read_bytes() for name in install.FILES}, original)
            self.assertFalse(list(backup.glob('bind-*.private')))
            for command in fake.commands:
                self.assertNotIn('psql', command)
                if command[0] == '/usr/bin/systemctl':self.assertIn(command[-1], install.UNITS)
                self.assertFalse(any(value in ' '.join(command) for value in fake.passwords.values()))

    def test_partial_add_bind_failure_and_changed_old_entry_restore_consistent_bytes(self):
        for failure in ('slapadd', 'bind', 'old-entry', 'health'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                result, fake, mdb, backup, original = self.transaction(Path(directory).resolve(), failure=failure)
                self.assertTrue(result['rollback_performed'])
                self.assertTrue(result['rollback_validated'])
                self.assertTrue(result['previous_service_activity_restored'])
                self.assertEqual(fake.states, fake.before_states)
                self.assertEqual({name: (mdb/name).read_bytes() for name in install.FILES}, original)
                self.assertFalse(list(backup.glob('bind-*.private')))

    def test_runtime_directory_is_created_by_unit_and_inactive_prior_state_is_restored(self):
        for prior_active, active_api in ((False, 0), (True, 1)):
            with self.subTest(prior_active=prior_active, active_api=active_api), tempfile.TemporaryDirectory() as directory:
                result, fake, _, _, _ = self.transaction(Path(directory).resolve(), prior_active=prior_active, active_api=active_api)
                self.assertEqual(result['new_entries'], 6)
                self.assertEqual(fake.states, fake.before_states)
                self.assertEqual(fake.runtime_directory, prior_active)
                tests = [i for i, args in enumerate(fake.commands) if '/usr/sbin/slaptest' in args]
                start = next(i for i, args in enumerate(fake.commands) if args == ['/usr/bin/systemctl', 'start', install.LDAP])
                self.assertTrue(tests and all(index > start for index in tests))

    def test_restore_flag_records_bytes_before_failing_later_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            result, fake, mdb, _, original = self.transaction(Path(directory).resolve(), failure='rollback-validation')
            self.assertTrue(result['rollback_performed'])
            self.assertFalse(result['rollback_validated'])
            self.assertEqual(result['status'], 'directory_delta_failed_manual_recovery_required')
            self.assertEqual({name: (mdb/name).read_bytes() for name in install.FILES}, original)
            self.assertFalse(any(fake.states.values()))

    def test_file_size_limit_is_only_passed_to_private_slapcat_export(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)/'private.ldif'
            done = SimpleNamespace(returncode=0, stdout=b'', stderr=b'')
            with patch.object(install.os, 'name', 'posix'), patch.object(install, 'Path', side_effect=lambda path: path), \
                 patch.object(install.subprocess, 'run', return_value=done) as run:
                install._run(['/usr/sbin/slapadd'])
                self.assertIsNone(run.call_args.kwargs['preexec_fn'])
                install._run(['/usr/sbin/slaptest', '-u'])
                self.assertIsNone(run.call_args.kwargs['preexec_fn'])
                install._run(['/usr/sbin/slapcat'], stdout_path=output)
                self.assertTrue(callable(run.call_args.kwargs['preexec_fn']))

    def test_existing_uid_refuses_before_mutation_and_backup_tamper_is_not_restored(self):
        with tempfile.TemporaryDirectory() as directory:
            result, fake, mdb, _, original = self.transaction(Path(directory).resolve(), existing=True)
            self.assertFalse(result['consistent_backup_available'])
            self.assertFalse(any('/usr/sbin/slapadd' in args for args in fake.commands))
            self.assertEqual({name: (mdb/name).read_bytes() for name in install.FILES}, original)
            self.assertEqual(fake.states, fake.before_states)
        with tempfile.TemporaryDirectory() as directory:
            result, fake, _, _, _ = self.transaction(Path(directory).resolve(), failure='tampered-backup')
            self.assertEqual(result['status'], 'directory_delta_failed_manual_recovery_required')
            self.assertFalse(result['rollback_performed'])
            self.assertFalse(any(fake.states.values()))

    def test_public_apply_cannot_operate_from_this_non_internal_test_host(self):
        with patch.object(install, '_run') as commands, self.assertRaises(install.Refused):
            install.apply(Path('/root/stage'), 'a'*64, 'b'*64, Path('/root/backup'))
        commands.assert_not_called()


if __name__ == '__main__':
    unittest.main()
