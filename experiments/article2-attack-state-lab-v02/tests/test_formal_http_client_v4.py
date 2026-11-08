"""Formal HTTP namespace plus actual frozen payload bodies, no network or hosts."""
import ast
import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB / 'deployment/corporate-services-v4'), str(Path(__file__).resolve().parent)]
import formal_http_client_v4 as adapter
import test_formal_actor_provisioning_v4 as material_fixture


class Headers:
    def __init__(self, values): self.values = values
    def keys(self): return self.values.keys()
    def getlist(self, name): return [self.values[name]] if name in self.values else []


class Session:
    """Only structurally valid untrusted claims, never a source capability."""
    def __init__(self, enrollment, calls):
        self.e = enrollment; self.calls = calls; self.sid = str(uuid.uuid4()); self.auth = None
    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs.get('json')))
        if method == 'POST':
            correct = kwargs['json'] == {'username': self.e['own_principal'], 'password': 'software-only-secret'}
            status = 200 if correct else 401
            if correct:
                self.sid = str(uuid.uuid4()); self.auth = 'api-v2:' + self.e['server_producer_id'] + ':' + str(uuid.uuid4())
        else:
            status = 200 if url.endswith('/api/session') or self.auth is not None else 401
        wire = adapter.importlib.import_module('normal_load_client_v4').correlation
        claim = dict(version='3', producer_id=self.e['server_producer_id'], sensor_id='internal-api-v2:' + self.e['server_producer_id'],
            request_id=str(uuid.uuid4()), server_session_id=self.sid, authentication_ref=self.auth,
            journal_sequence=len(self.calls), record_sha256='a' * 64,
            producer_enrollment_canonical_sha256=self.e['producer_enrollment_canonical_sha256'])
        values = {name: '-' if claim[field] is None else str(claim[field]) for name, field in wire.HEADER_FIELDS.items()}
        response = SimpleNamespace(status_code=status, raw=SimpleNamespace(headers=Headers(values)),
            iter_content=lambda _: iter([b'{}']), close=lambda: None)
        for callback in kwargs['hooks']['response']: callback(response)
        return response
    def close(self): pass


class FormalHTTPClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        material_fixture.FormalActorProvisioningTests.setUpClass()
        cls.materials = material_fixture.FormalActorProvisioningTests()

    def context(self, part='train', *, values=None, actor_id=None, role='primary'):
        cohort, request, bindings = values or (copy.deepcopy(self.materials.plan), self.materials.request(part), self.materials.part_bindings(part))
        if actor_id is None:
            actor_id = next(a['actor_id'] for component in cohort['components'] if component['partition'] == part
                            for a in component['actors'] if a['allocation_role'] == 'HTTP_' + role)
        return adapter.client_from_actual_part(cohort, request, bindings,
            expected_request_canonical_sha256=adapter.sha(adapter.canonical(request)),
            expected_bindings_canonical_sha256=adapter.sha(adapter.canonical(bindings)), actor_id=actor_id)

    def inputs(self, context, role='primary', **kwargs):
        return context.make_inputs(role, run_id=str(uuid.uuid4()), server_producer_id='866c3036-a19e-4902-9144-e5bd0dcf6bb8',
            producer_enrollment_canonical_sha256='b' * 64, ca_sha256='c' * 64, fixture_manifest_sha256='d' * 64, **kwargs)

    def test_four_formal_parts_use_exact_provisioner_credentials_and_root_input_paths(self):
        for part in adapter.PARTS:
            c = self.context(part); contract = c.contract()
            self.assertEqual(c.credentials_file, '/home/lab02/.config/lab02-corporate-formal-v4/' +
                contract['plan_id'] + '/' + part + '/' + contract['actor_id'] + '/credentials.json')
            for role in ('background', 'primary'):
                c = self.context(part, role=role)
                item = self.inputs(c, role); e, r = item['enrollment'], item['reservation']
                self.assertEqual(e['credentials_file'], c.credentials_file)
                self.assertEqual(r['client_enrollment_path'], c.enrollment_path(role, r['run_id']))
                self.assertFalse(item['credential_or_key_copies_created'])
                self.assertIn('formal_namespace_adapter', e['source_sha256'])
                self.assertEqual(e['source_sha256']['formal_holder_contract'], c.contract_sha256)

    def test_complete_part_pins_DEV_native_and_cross_component_grafts_refused(self):
        cohort = copy.deepcopy(self.materials.plan); request = self.materials.request(); bindings = self.materials.part_bindings('train')
        native = next(a['actor_id'] for a in request['actors'] if a['channel'] == 'native')
        dev = next(a['actor_id'] for component in cohort['components'] if component['partition'] == 'development' for a in component['actors'])
        for actor_id in (native, dev, '../credentials.json'):
            with self.subTest(actor_id=actor_id), self.assertRaises(ValueError):
                self.context(values=(cohort, request, bindings), actor_id=actor_id)
        left = next(a for a in request['actors'] if a['channel'] == 'HTTP')
        right = next(a for a in request['actors'] if a['channel'] == 'HTTP' and a['approved_role'] == left['approved_role'] and a['component_id'] != left['component_id'])
        left['component_id'], right['component_id'] = right['component_id'], left['component_id']
        with self.assertRaisesRegex(ValueError, 'actor_ownership_differs'):
            self.context(values=(cohort, request, bindings))
        with self.assertRaisesRegex(ValueError, 'complete_actual_actor_roster'):
            self.context(values=(cohort, self.materials.request(), bindings[:-1]))

    def test_DEV_and_cross_part_paths_account_resource_and_namespace_overrides_refused(self):
        c = self.context(); item = self.inputs(c); e, r = item['enrollment'], item['reservation']
        other = self.context('calibration')
        for change in (dict(credentials_file='/home/lab02/.config/lab02-corporate-cohort-v3/' + c.contract()['actor_id'] + '/credentials.json'),
                       dict(credentials_file=other.credentials_file), dict(credentials_file=c.credentials_file + '/../credentials.json'),
                       dict(own_principal='another_user'), dict(own_object_id=e['own_object_id'] + 1), dict(actor_id=other.contract()['actor_id'])):
            bad = dict(e, **change); reservation = dict(r, client_enrollment_raw_sha256=adapter.sha(adapter.canonical(bad) + b'\n'))
            with self.subTest(change=change), self.assertRaises(ValueError): c.validate('primary', bad, reservation)
        for path in ('/etc/lab02-joint-v4e/old.json', r['client_enrollment_path'] + '/../other.json'):
            with self.assertRaisesRegex(ValueError, 'root_enrollment_namespace'): c.validate('primary', e, dict(r, client_enrollment_path=path))
        for key, value in (('partition', 'development'), ('partition', '../train'), ('actor_id', '../actor'), ('plan_id', '../plan')):
            changed = dict(c.contract(), **{key: value}); raw = adapter.canonical(changed)
            with self.assertRaises(ValueError): replace(c, contract_raw=raw, contract_sha256=adapter.sha(raw)).contract()

    def test_original_timing_and_catalog_constraints_are_not_relaxed(self):
        c = self.context()
        with self.assertRaisesRegex(ValueError, 'does_not_fit_owned'): self.inputs(c, gap_seconds=8, action_plan='catalog_3fail')
        ordinary = self.inputs(c, gap_seconds=8, action_plan='ordinary_3fail')
        self.assertEqual(ordinary['reservation']['wall_seconds'], 58)
        background = self.context(role='background')
        for rate in (True, 21):
            with self.assertRaises(ValueError): self.inputs(background, 'background', requests_per_second=rate)
        item = self.inputs(background, 'background'); r = item['reservation']
        self.assertEqual((r['steady_seconds'], r['gate_seconds'], r['wall_seconds'], r['outer_kill_grace_seconds'], r['physical_owned_bound_seconds']), (45, 10, 58, 2, 60))

    def _run(self, role):
        c = self.context(role=role); item = self.inputs(c, role); e, r = item['enrollment'], item['reservation']
        paths = []; calls = []; original = adapter._module
        def isolated(*args, **kwargs):
            module = original(*args, **kwargs)
            if args[0] == 'normal_load_client_v4':
                def read_private(path, **guards):
                    self.assertEqual((path, guards), (c.credentials_file, {'owner': 1000, 'maximum': 8192, 'private': True}))
                    paths.append(path)
                    return json.dumps({'username': e['own_principal'], 'password': 'software-only-secret'}).encode()
                module._protected = read_private
            return module
        with tempfile.TemporaryDirectory(prefix='formal-http-software-', dir=LAB) as directory, patch.object(adapter, '_module', side_effect=isolated):
            options = dict(offline_identity={'pid': 123, 'start_ticks': 456}, session_factory=lambda: Session(e, calls))
            if role == 'primary': options.update(gate=lambda *_: None, sleep=lambda _: None)
            else: options.update(root_gate=lambda *_: None, fixture_duration=.02)
            result = c.run(role, e, r, Path(directory), **options)
            artifacts = {p.name: p.read_bytes() for p in Path(directory).iterdir()}
        self.assertTrue(result['status'].startswith('completed'), result)
        self.assertEqual(paths, [c.credentials_file]); self.assertTrue(calls)
        self.assertNotIn(b'software-only-secret', b'\n'.join(artifacts.values()))
        return c, e, result, artifacts, calls

    def test_actual_frozen_primary_run_reads_only_formal_path_and_retains_real_ledger(self):
        c, e, result, artifacts, calls = self._run('primary')
        self.assertEqual(result['complete_attempts'], 4)
        self.assertEqual(len(artifacts['attempts-progression-v4.jsonl'].splitlines()), 8)
        self.assertEqual([url.split(e['target'])[1] for _, url, _ in calls], ['/api/session', '/api/login', '/api/items', '/api/items/' + str(e['own_object_id'])])
        metadata = json.loads(artifacts['producer-progression-v4.json'])
        self.assertEqual(metadata['source_sha256']['formal_holder_contract'], c.contract_sha256)
        self.assertFalse(result['source_or_GT_attested'])

    def test_actual_frozen_background_run_uses_formal_password_reader_and_five_browser_warmup(self):
        c, e, result, artifacts, calls = self._run('background')
        self.assertEqual(len(calls), 20)
        self.assertEqual(len(artifacts['requests-v4.jsonl'].splitlines()), 20)
        self.assertEqual(json.loads(artifacts['completed-01.json'])['actual_sessions_opened'], 5)
        self.assertEqual(json.loads(artifacts['producer-v4.json'])['source_sha256']['formal_holder_contract'], c.contract_sha256)

    def test_program_is_explicit_pinned_formal_child_and_never_changes_frozen_modules(self):
        originals = {name: adapter.importlib.import_module(name) for name in adapter.PINS}
        before = {name: (Path(m.__file__).read_bytes(), dict(vars(m))) for name, m in originals.items()}
        for role in ('background', 'primary'):
            c = self.context(role=role)
            item = self.inputs(c, role); program = c.build_program(role, item['enrollment'], item['reservation'])
            ast.parse(program)
            self.assertIn(c.credentials_file, program)
            self.assertNotIn('lab02-corporate-cohort-v3/', program)
            self.assertNotIn('holder_prepare', program)
            self.assertIn('run_prepared', program)
            self.assertLessEqual(max(map(len, program.splitlines())), 3400)
            self.assertLessEqual(len(program), 45000)
        for name, module in originals.items():
            self.assertEqual(Path(module.__file__).read_bytes(), before[name][0])
            self.assertEqual(vars(module), before[name][1])
            self.assertEqual(adapter.sha(before[name][0]), adapter.PINS[name])
        with self.assertRaisesRegex(ValueError, 'Linux_UID1000'):
            with patch.object(adapter.os, 'name', 'nt'):
                c.run_prepared('primary', {}, {})

    def test_reserved_background_and_primary_cannot_silently_share_one_actor(self):
        primary, background = self.context(role='primary'), self.context(role='background')
        self.assertNotEqual(primary.contract()['actor_id'], background.contract()['actor_id'])
        for client, role in ((primary, 'background'), (background, 'primary')):
            with self.assertRaisesRegex(ValueError, 'role_must_match_reserved_actor'):
                self.inputs(client, role)

    def test_root_request_and_complete_material_inventory_pins_are_mandatory(self):
        request = self.materials.request(); bindings = self.materials.part_bindings('train')
        options = dict(expected_request_canonical_sha256=adapter.sha(adapter.canonical(request)),
            expected_bindings_canonical_sha256=adapter.sha(adapter.canonical(bindings)),
            actor_id=next(a['actor_id'] for a in request['actors'] if a['channel'] == 'HTTP'))
        for key in ('expected_request_canonical_sha256', 'expected_bindings_canonical_sha256'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                adapter.client_from_actual_part(self.materials.plan, request, bindings, **dict(options, **{key: '0' * 64}))


if __name__ == '__main__': unittest.main()
