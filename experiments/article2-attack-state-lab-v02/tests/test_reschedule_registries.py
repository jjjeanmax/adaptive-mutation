"""Future-only signed publication fixtures, not measured activity or labels."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

import test_cohort_materials as fixtures

HERE = Path(__file__).parents[1]/'deployment/corporate-cohort'
sys.path.insert(0, str(HERE))
_spec = importlib.util.spec_from_file_location('schedule_publication_fixture', HERE/'reschedule_registries.py')
schedule = importlib.util.module_from_spec(_spec);_spec.loader.exec_module(schedule)


class RegistryScheduleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.CohortMaterialTests.setUpClass()
        cls.fixture = fixtures.CohortMaterialTests()
        cls.root = cls.fixture.root
        cls.materials = cls.root/'lab02-cohort-private-20261104T000000Z'
        cls.fixture.output.rename(cls.materials)
        cls.public = cls.fixture.public
        cls.receipt = cls.fixture.receipt
        cls.openssl = cls.fixture.openssl
        cls.manifest_pin = hashlib.sha256((cls.materials/'private-materials-manifest.json').read_bytes()).hexdigest()

    @classmethod
    def tearDownClass(cls):fixtures.CohortMaterialTests.tearDownClass()

    def inspected(self):
        allowed = []
        def fixture_read(path, limit):
            path = Path(path);self.assertTrue(path.is_relative_to(self.materials))
            name = path.relative_to(self.materials).as_posix()
            self.assertFalse(name.startswith(('ldap/', 'native/')))
            allowed.append(name);raw = path.read_bytes();self.assertLessEqual(len(raw), limit);return raw
        actual_stat = Path.stat
        def fixture_stat(path, *args, **kwargs):
            info = actual_stat(path, *args, **kwargs)
            if path == self.materials/'issuer/issuer.key':
                # CI runs without root. Simulate only this temporary issuer's
                # owner; keep real mode, link count, bytes and crypto checks.
                fields = list(info);fields[4] = 0
                return os.stat_result(fields)
            return info
        with patch.object(schedule, 'ROOT', self.root), patch.object(schedule.authz, '_read_root_file', side_effect=fixture_read), patch.object(Path, 'stat', fixture_stat):
            result = schedule.inspect_materials(self.materials, self.manifest_pin, self.openssl)
        self.assertEqual(len([name for name in allowed if name.startswith('registries/')]), 39)
        return result

    def test_new_future_schedule_keeps_all_original_bytes_keys_scopes_and_twin_symmetry(self):
        inspected = self.inspected()
        before = {p.relative_to(self.materials).as_posix():(p.read_bytes(), p.stat().st_mtime_ns)
                  for p in self.materials.rglob('*') if p.is_file()}
        start = time.time()+600
        output = self.root/'new-publication'
        result = schedule._publish_checked(self.materials, output, self.manifest_pin,
            start_epoch=start, case_seconds=60, issued_epoch=time.time(), openssl=self.openssl, inspected=inspected)
        self.assertEqual(result['new_identities_or_keys'], 0)
        self.assertEqual(before, {p.relative_to(self.materials).as_posix():(p.read_bytes(), p.stat().st_mtime_ns)
                                 for p in self.materials.rglob('*') if p.is_file()})
        self.assertFalse(any(p.suffix=='.key' for p in output.rglob('*')))
        for split in ('tr', 'va', 'te'):
            self.assertEqual((output/f'registries/{split}-05.json').read_bytes(), (output/f'registries/{split}-13.json').read_bytes())
            for number in range(1, 14):
                name=f'{split}-{number:02d}'
                raw=(output/f'registries/{name}.json').read_bytes()
                registry=schedule.authz.verify_registry(raw, self.public, expected_issuer=self.receipt['issuer_id'],
                    expected_public_key_sha256=self.receipt['authorization_issuer_public_key_sha256'])
                current=json.loads(raw)['payload'];old=json.loads((self.materials/f'registries/{name}.json').read_bytes())['payload']
                self.assertEqual(current['subjects'], old['subjects'])
                self.assertNotEqual(current['registry_id'], old['registry_id'])
                self.assertEqual([t['scopes'] for t in current['tickets']], [t['scopes'] for t in old['tickets']])
                self.assertTrue(all(t['valid_from_epoch']>=start for t in current['tickets']))
        self.assertEqual(len(list((output/'operator-cases').glob('*.json'))), 39)

    def test_manifest_tamper_or_past_schedule_refuses_before_output(self):
        with patch.object(schedule, 'ROOT', self.root), self.assertRaises(ValueError):
            schedule.inspect_materials(self.materials, '0'*64, self.openssl)
        output=self.root/'past-publication'
        with self.assertRaises(ValueError):schedule._publish_checked(self.materials, output, self.manifest_pin,
            start_epoch=100., case_seconds=60, issued_epoch=200., openssl=self.openssl, inspected=self.inspected())
        self.assertFalse(output.exists())

    def test_default_is_read_only_and_public_apply_cannot_run_on_this_host(self):
        output=self.root/'unused-publication'
        result=subprocess.run([sys.executable, str(HERE/'reschedule_registries.py'), '--output', str(output)], check=True,capture_output=True)
        self.assertEqual(json.loads(result.stdout)['status'], 'plan_only_no_writes')
        self.assertFalse(output.exists())
        with self.assertRaises(ValueError):schedule.publish_explicit_schedule(self.materials, output, time.time()+600,
            expected_materials_manifest_sha256=self.manifest_pin)


if __name__=='__main__':unittest.main()
