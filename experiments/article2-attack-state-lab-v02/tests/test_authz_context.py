"""Real Ed25519 signatures and temporary fixtures; no guest or traffic access."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import authz_context as authz
from enterprise_context import build_windows
from source_trust import assess_source_context
import test_r07_anonymous_context as sessions


class AuthorizationContextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name)
        cls.openssl = authz._openssl(None)
        subprocess.run([cls.openssl, 'genpkey', '-algorithm', 'ED25519', '-out', str(cls.root/'issuer.key')],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run([cls.openssl, 'pkey', '-in', str(cls.root/'issuer.key'), '-pubout', '-out', str(cls.root/'issuer.pub')],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.public = (cls.root/'issuer.pub').read_bytes()
        cls.pin = hashlib.sha256(cls.public).hexdigest()

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def payload(self):
        return {'schema_version': 1, 'registry_id': 'registry-opaque-a', 'issuer_id': 'lab02-change-authority',
                'issued_epoch': 100., 'subjects': [
                    {'kind': 'ldap_principal', 'identifier': 'qa_a', 'principal_id': 'qa_a', 'principal_type': 'tester', 'allowlisted': True},
                    {'kind': 'certificate_sha256', 'identifier': 'a'*64, 'principal_id': 'qa_a', 'principal_type': 'tester', 'allowlisted': True}],
                'tickets': [{'ticket_id': 'opaque-permit-a', 'issuer_id': 'lab02-change-authority', 'principal_id': 'qa_a',
                    'valid_from_epoch': 100., 'valid_until_epoch': 200., 'status': 'approved', 'scopes': [
                        {'asset_id': 'DMZ', 'operation': 'inventory', 'route': None, 'method': None},
                        {'asset_id': 'INTERNAL', 'operation': 'http_request', 'route': '/api/items', 'method': 'GET'}]}]}

    def signed(self, payload=None):
        payload = self.payload() if payload is None else payload
        (self.root/'message').write_bytes(authz.canonical_payload(payload))
        subprocess.run([self.openssl, 'pkeyutl', '-sign', '-rawin', '-inkey', str(self.root/'issuer.key'),
            '-in', str(self.root/'message'), '-out', str(self.root/'signature')], check=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return json.dumps({'payload': payload, 'signature_base64': base64.b64encode((self.root/'signature').read_bytes()).decode()}).encode()

    def registry(self, payload=None):
        return authz.verify_registry(self.signed(payload), self.public, expected_issuer='lab02-change-authority',
                                     expected_public_key_sha256=self.pin, openssl_executable=self.openssl)

    def context(self, registry, **changes):
        arguments = dict(authenticated_principal='qa_a', asset_id='DMZ', operation='inventory', server_epoch=150.)
        arguments.update(changes)
        return authz.assess_context(registry, **arguments)

    def profile(self):
        return {'native_authorization_contract': {'schema_version': 1, 'mode': authz.DUAL_USE_MODE,
                'issuer_id': 'lab02-change-authority', 'public_key_sha256': self.pin}}

    def test_actual_subject_action_time_produce_context_and_issuer_proof(self):
        registry = self.registry()
        assessment = self.context(registry, peer_certificate_sha256='a'*64)
        self.assertTrue(assessment.available)
        self.assertEqual(assess_source_context(assessment.source_context)['source_authorized_test'], 1)
        export = assessment.to_dict()
        self.assertEqual(export['registry_sha256'], registry.registry_sha256)
        self.assertEqual(export['public_key_sha256'], self.pin)
        self.assertEqual(export['ticket_id'], 'opaque-permit-a')
        self.assertNotIn('predicted_state', export)
        export['source_context']['identity_verified'] = False
        self.assertTrue(assessment.source_context['identity_verified'])

    def test_signature_pin_size_schema_and_registry_factory_cannot_be_bypassed(self):
        raw = self.signed()
        changed = json.loads(raw);changed['payload']['tickets'][0]['status'] = 'revoked'
        for value, pin in ((json.dumps(changed).encode(), self.pin), (raw, 'b'*64), (b' '*65537, self.pin)):
            with self.subTest(pin=pin), self.assertRaises(ValueError):
                authz.verify_registry(value, self.public, expected_issuer='lab02-change-authority', expected_public_key_sha256=pin)
        payload = self.payload();payload['state_label'] = 3
        with self.assertRaises(ValueError):self.registry(payload)
        with self.assertRaises(ValueError):authz.AuthorizationRegistry({}, 'x', 'y', 'z')
        with self.assertRaises(ValueError):authz.ContextAssessment({})

    def test_wrong_action_asset_route_method_and_expired_ticket_never_authorize(self):
        registry = self.registry()
        changes = [{'asset_id': 'INTERNAL'}, {'operation': 'read_fixture'}, {'server_epoch': 200.},
                   {'asset_id': 'INTERNAL', 'operation': 'http_request', 'route': '/api/other', 'method': 'GET'},
                   {'asset_id': 'INTERNAL', 'operation': 'http_request', 'route': '/api/items', 'method': 'POST'}]
        for change in changes:
            with self.subTest(change=change):
                assessment = self.context(registry, **change)
                self.assertTrue(assessment.available)
                self.assertEqual(assess_source_context(assessment.source_context)['source_authorized_test'], 0)
        self.assertFalse(self.context(registry, server_epoch=99.).available)

    def test_no_cross_ticket_laundering_and_revoked_ticket_cannot_authorize(self):
        payload = self.payload()
        payload['tickets'][0]['valid_until_epoch'] = 120.
        other = copy.deepcopy(payload['tickets'][0]);other.update(ticket_id='opaque-permit-b', valid_until_epoch=200.)
        other['scopes'] = [{'asset_id': 'DMZ', 'operation': 'read_fixture', 'route': None, 'method': None}]
        payload['tickets'].append(other)
        assessment = self.context(self.registry(payload))
        self.assertTrue(assessment.source_context['window_valid'])
        self.assertFalse(assessment.source_context['scope_match'])
        payload['tickets'][0].update(status='revoked', valid_until_epoch=200.)
        self.assertEqual(assess_source_context(self.context(self.registry(payload)).source_context)['source_authorized_test'], 0)

    def test_unavailable_unknown_and_conflicting_subjects_fail_closed(self):
        registry = self.registry()
        for context in (self.context(None), self.context(registry, authenticated_principal='not_registered'),
                        self.context(registry, peer_certificate_sha256='b'*64)):
            self.assertFalse(context.available)
            self.assertFalse(context.source_context['identity_verified'])
        payload = self.payload();payload['subjects'][1]['principal_id'] = 'another_principal'
        self.assertFalse(self.context(self.registry(payload), peer_certificate_sha256='a'*64).available)

    def test_approved_native_twins_are_symmetric_unknown_for_all_relevant_candidates(self):
        registry = self.registry()
        for state, native_operation, action in ((3, 'discovery_action', 'inventory'),
                                                (4, 'remote_session_open', 'open_session'),
                                                (5, 'collection_action', 'read_fixture')):
            payload = self.payload()
            payload['tickets'][0]['scopes'] = [{'asset_id': 'DMZ', 'operation': action, 'route': None, 'method': None}]
            assessment = self.context(self.registry(payload), operation=action)
            row = {'events': [{'event_id': 'native-a', 'source': 'endpoint', 'operation': native_operation, 'target': 'DMZ'}]}
            for candidate in (0, 3, 4, 5):
                # Neither a hidden operator intent nor a client flag enters
                # this API; observationally identical twins are identical.
                legitimate = authz.assess_native_authorization(row, candidate, self.profile(), {'native-a': assessment})
                compromised = authz.assess_native_authorization(copy.deepcopy(row), candidate, self.profile(), {'native-a': assessment})
                self.assertEqual(legitimate, compromised)
                self.assertFalse(legitimate['applicable'])
                self.assertIn(authz.DUAL_USE_MODE, legitimate['reasons'])

    def test_known_offscope_effect_can_continue_to_audited_gate_but_not_q0(self):
        assessment = self.context(self.registry(), asset_id='INTERNAL')
        row = {'events': [{'event_id': 'native-a', 'operation': 'discovery_action', 'target': 'INTERNAL'}]}
        self.assertTrue(authz.assess_native_authorization(row, 3, self.profile(), {'native-a': assessment})['applicable'])
        self.assertFalse(authz.assess_native_authorization(row, 0, self.profile(), {'native-a': assessment})['applicable'])
        self.assertFalse(authz.assess_native_authorization(row, 3, self.profile(), {'native-a': {'approved': True}})['applicable'])
        self.assertIsNone(authz.assess_native_authorization(row, 3, {}))

    def test_approved_foothold_does_not_hide_independent_offscope_effect(self):
        payload = self.payload()
        payload['tickets'][0]['scopes'] = [{'asset_id': 'DMZ', 'operation': 'open_session', 'route': None, 'method': None}]
        registry = self.registry(payload)
        contexts = {'exec': self.context(registry, operation='open_session'), 'discovery': self.context(registry)}
        row = {'events': [{'event_id': 'exec', 'operation': 'execution_context', 'target': 'DMZ'},
                          {'event_id': 'discovery', 'operation': 'discovery_action', 'target': 'DMZ'}]}
        self.assertTrue(authz.assess_native_authorization(row, 3, self.profile(), contexts)['applicable'])
        self.assertFalse(authz.assess_native_authorization(row, 0, self.profile(), contexts)['applicable'])
        self.assertFalse(authz.assess_native_authorization(row, 4, self.profile(), contexts)['applicable'])
        self.assertFalse(authz.assess_native_authorization(row, 3, self.profile(), {'discovery': contexts['discovery']})['applicable'])

    def test_operator_temp_files_cannot_claim_root_protected_producer_custody(self):
        (self.root/'registry.json').write_bytes(self.signed())
        # On Windows POSIX root ownership is unavailable; on Linux /tmp is
        # writable by other users. Captured-byte verification is a separate API.
        with self.assertRaises(ValueError):
            authz.load_registry(self.root/'registry.json', self.root/'issuer.pub',
                expected_issuer='lab02-change-authority', expected_public_key_sha256=self.pin)

    def test_remote_connection_scope_binds_execution_asset_not_network_destination(self):
        registry = self.registry()
        context = self.context(registry, operation='remote_inventory')
        row = {'events': [{'event_id': 'source-connect', 'operation': 'remote_connection', 'target': 'INTERNAL'}],
               'native_observations': [{'event_id': 'source-connect', 'asset_id': 'DMZ'}]}
        # q0 cannot accept the independently known off-scope effect. The
        # context is available; its action happened on DMZ, targeting INTERNAL.
        result = authz.assess_native_authorization(row, 0, self.profile(), {'source-connect': context})
        self.assertEqual(result['reasons'], ['unexpected_native_effects_no_benign_support'])
        wrong = self.context(registry, asset_id='INTERNAL', operation='remote_inventory')
        self.assertEqual(authz.assess_native_authorization(row, 0, self.profile(),
            {'source-connect': wrong})['reasons'], ['native_authorization_context_unavailable'])

    def test_signed_unknown_fields_and_conflicting_subjects_are_rejected(self):
        for change in (lambda payload: payload['tickets'][0].update(state_label=3),
                       lambda payload: payload['subjects'].append(copy.deepcopy(payload['subjects'][0])),
                       lambda payload: payload['tickets'][0]['scopes'][0].update(route='/*', method='GET')):
            payload = self.payload();change(payload)
            with self.assertRaises(ValueError):self.registry(payload)

    def test_authenticated_server_session_preserves_source_identity_and_session_scope(self):
        assessment = self.context(self.registry())
        binding = sessions.session_binding(entity_kind='authenticated_session', principal_id='qa_a',
            source_context=dict(assessment.source_context), authentication_proof={
                'method': 'mutual_tls', 'sensor_id': 'edge-1', 'evidence_ref': 'independent-auth-journal-reference'})
        rows = build_windows([sessions.event()], identity_enrichment=[binding])
        self.assertEqual(rows[0]['correlation']['basis'], 'verified_authenticated_session')
        self.assertEqual(rows[0]['correlation']['entity_scope'], 'session')
        self.assertTrue(rows[0]['events'][0]['source_context']['identity_verified'])
        other = copy.deepcopy(binding);other['server_session_id'] = 'another-server-session'
        self.assertNotEqual(rows[0]['family_id'], build_windows([sessions.event()], identity_enrichment=[other])[0]['family_id'])
        anonymous = sessions.session_binding(source_context=dict(assessment.source_context))
        self.assertFalse(build_windows([sessions.event()], identity_enrichment=[anonymous])[0]['events'][0]['source_context']['identity_verified'])

    def test_authenticated_session_requires_real_producer_auth_proof_not_headers(self):
        valid = sessions.session_binding(entity_kind='authenticated_session', principal_id='qa_a',
            source_context={'identity_verified': True}, authentication_proof={
                'method': 'ldap_session', 'sensor_id': 'edge-1', 'evidence_ref': 'actual-ldap-auth-reference'})
        for change in ({'authority': 'iam'}, {'principal_id': 'https://client/claim'}, {'authentication_proof': {}},
                       {'source_context': {}}, {'authentication_proof': {'method': 'http_header', 'sensor_id': 'edge-1', 'evidence_ref': 'claim'}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                build_windows([sessions.event()], identity_enrichment=[{**valid, **change}])
        raw = sessions.event(principal_id='qa_a', source_context={'identity_verified': True}, forwarded_for='qa_a')
        self.assertFalse(build_windows([raw])[0]['events'][0]['source_context']['identity_verified'])


if __name__ == '__main__':
    unittest.main()
