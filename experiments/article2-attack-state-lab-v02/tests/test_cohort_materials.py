"""Private temporary crypto fixtures; never EVE, LDAP, guests or real accounts."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import authz_context as authz

SOURCE = Path(__file__).parents[1]/'deployment/corporate-cohort/provision_materials.py'
SPEC = importlib.util.spec_from_file_location('cohort_materials', SOURCE)
materials = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(materials)


class CohortMaterialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name).resolve()
        cls.ca = cls.root/'fixture-ca';cls.ca.mkdir()
        cls.openssl = authz._openssl(None)
        subprocess.run([cls.openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30',
            '-subj', '/CN=Artificial unit fixture CA', '-addext', 'basicConstraints=critical,CA:TRUE',
            '-keyout', str(cls.ca/'ca.key'), '-out', str(cls.ca/'ca.crt')], check=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.ca_before = {file.name: file.read_bytes() for file in cls.ca.iterdir()}
        cls.ca_pin = hashlib.sha256((cls.ca/'ca.crt').read_bytes()).hexdigest()
        cls.output = cls.root/'private-artificial-fixture'
        cls.issued = time.time();cls.start = cls.issued+600.
        cls.summary = materials._render_new(cls.output, cls.ca, cls.ca_pin, start_epoch=cls.start,
            case_seconds=90, issued_epoch=cls.issued, openssl=cls.openssl)
        cls.receipt = json.loads((cls.output/'public-receipt.json').read_bytes())
        cls.public = (cls.output/'issuer/issuer.pub').read_bytes()

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def registry(self, case):
        return authz.verify_registry((self.output/f'registries/{case}.json').read_bytes(), self.public,
            expected_issuer=self.receipt['issuer_id'], expected_public_key_sha256=self.receipt['authorization_issuer_public_key_sha256'],
            openssl_executable=self.openssl)

    def test_default_cli_is_read_only_and_outputs_no_secret_or_digest(self):
        target = self.root/'must-not-exist'
        result = subprocess.run([sys.executable, str(SOURCE), '--output', str(target)], check=True, capture_output=True)
        value = json.loads(result.stdout)
        self.assertEqual(value['status'], 'plan_only_no_files_or_secrets_created')
        self.assertFalse(target.exists())
        self.assertNotRegex(result.stdout.decode(), r'[a-f0-9]{64}|BEGIN .*KEY|userPassword')
        self.assertNotRegex(json.dumps(self.summary), r'[a-f0-9]{64}|BEGIN .*KEY|userPassword')

    def test_six_add_only_ldap_entries_have_distinct_passwords_and_valid_ssha(self):
        passwords = json.loads((self.output/'ldap/credentials.json').read_bytes())
        expected = {f'{role}_{split}' for role in ('emp', 'qa') for split in materials.SPLITS}
        self.assertEqual(set(passwords), expected)
        self.assertEqual(len(set(passwords.values())), 6)
        ldif = (self.output/'ldap/new-principals.ldif').read_text()
        self.assertNotIn('uid=alice,', ldif);self.assertNotIn('uid=bob,', ldif)
        self.assertNotIn('changetype:', ldif);self.assertNotIn('replace:', ldif)
        for block in ldif.strip().split('\n\n'):
            fields = dict(line.split(': ', 1) for line in block.splitlines())
            encoded = base64.b64decode(fields['userPassword'].removeprefix('{SSHA}'))
            self.assertEqual(hashlib.sha1(passwords[fields['uid']].encode()+encoded[20:]).digest(), encoded[:20])
            self.assertGreaterEqual(len(encoded[20:]), 16)

    def test_native_leaves_are_distinct_client_auth_and_existing_ca_is_unchanged(self):
        fingerprints = self.receipt['native_client_certificate_sha256']
        self.assertEqual(len(set(fingerprints.values())), 6)
        for principal, fingerprint in fingerprints.items():
            cert = self.output/f'native/{principal}/client.crt'
            der = materials._command(self.openssl, ['x509', '-in', str(cert), '-outform', 'DER'])
            self.assertEqual(hashlib.sha256(der).hexdigest(), fingerprint)
            text = materials._command(self.openssl, ['x509', '-in', str(cert), '-text', '-noout']).decode()
            self.assertIn('TLS Web Client Authentication', text)
            self.assertNotIn('TLS Web Server Authentication', text)
        self.assertEqual({file.name: file.read_bytes() for file in self.ca.iterdir()}, self.ca_before)
        self.assertFalse((self.ca/'ca.srl').exists())
        self.assertFalse((self.output/'ca.key').exists())

    def test_all_registries_verify_without_gt_or_partition_fields(self):
        files = list((self.output/'registries').glob('*.json'))
        self.assertEqual(len(files), 39)
        for path in files:
            registry = self.registry(path.stem)
            self.assertEqual(registry.issuer_id, self.receipt['issuer_id'])
            encoded = json.dumps(json.loads(path.read_bytes()))
            for forbidden in ('state_label', 'planned_state', 'partition', 'scenario', 'fixed_control_mode', 'expected_policy'):
                self.assertNotIn(forbidden, encoded)
        cases = [json.loads(path.read_bytes()) for path in (self.output/'operator-cases').glob('*.json')]
        self.assertEqual(len(cases), 39)
        self.assertEqual(sum(case['must_keep_benign_native_q0_in_metrics'] for case in cases), 9)

    def test_native_approved_twins_use_identical_registry_and_both_abstain(self):
        profile = {'native_authorization_contract': {'schema_version': 1, 'mode': authz.DUAL_USE_MODE,
            'issuer_id': self.receipt['issuer_id'], 'public_key_sha256': self.receipt['authorization_issuer_public_key_sha256']}}
        for split in materials.SPLITS:
            self.assertEqual((self.output/f'registries/{split}-05.json').read_bytes(), (self.output/f'registries/{split}-13.json').read_bytes())
            registry = self.registry(split+'-05')
            ticket = registry.tickets[0]
            context = authz.assess_context(registry, peer_certificate_sha256=self.receipt['native_client_certificate_sha256']['qa_'+split],
                asset_id='DMZ', operation='inventory', server_epoch=ticket['valid_from_epoch']+1.)
            row = {'events': [{'event_id': 'actual-fixture-effect', 'operation': 'discovery_action', 'target': 'DMZ'}]}
            for state in (0, 3, 4, 5):
                self.assertFalse(authz.assess_native_authorization(row, state, profile, {'actual-fixture-effect': context})['applicable'])

    def test_http_and_native_permits_match_actual_assets_and_offscope_effects(self):
        for suffix, asset, operation, route, method in (
            ('03', materials.API_ASSET, 'http_request', materials.canonical_route('/api/admin'), 'GET'),
            ('04', materials.API_ASSET, 'auth_attempt', '/api/login', 'POST'),
            ('06', 'DMZ', 'remote_inventory', None, None),
            ('06', 'INTERNAL', 'open_session', None, None),
        ):
            registry = self.registry('tr-'+suffix)
            context = authz.assess_context(registry, authenticated_principal='qa_tr', asset_id=asset, operation=operation,
                route=route, method=method, server_epoch=registry.tickets[0]['valid_from_epoch']+1.)
            self.assertTrue(context.source_context['scope_match'])
        registry = self.registry('tr-09')
        context = authz.assess_context(registry, authenticated_principal='qa_tr', asset_id=materials.API_ASSET,
            operation='auth_attempt', route='/api/login', method='POST', server_epoch=registry.tickets[0]['valid_from_epoch']+1.)
        self.assertFalse(context.source_context['scope_match'])

    def test_wrong_ca_existing_destination_and_non_eve_apply_refuse(self):
        with self.assertRaisesRegex(ValueError, 'new canonical'):
            materials._render_new(self.output, self.ca, self.ca_pin, start_epoch=self.start, case_seconds=90,
                                  issued_epoch=self.issued, openssl=self.openssl)
        target = self.root/'wrong-ca-output'
        with self.assertRaisesRegex(ValueError, 'independent enrollment'):
            materials._render_new(target, self.ca, 'b'*64, start_epoch=self.start, case_seconds=90,
                                  issued_epoch=self.issued, openssl=self.openssl)
        self.assertFalse(target.exists())
        with patch.object(materials.Path, 'is_dir', return_value=False), self.assertRaisesRegex(ValueError, 'EVE operator'):
            materials.apply(target, start_epoch=self.start)


if __name__ == '__main__':
    unittest.main()
