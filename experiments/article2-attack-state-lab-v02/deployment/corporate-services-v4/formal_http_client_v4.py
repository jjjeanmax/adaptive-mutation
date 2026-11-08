"""Formal HTTP holder-path adapter; no provisioning, connection or CLI on import.

Whole-part request/material authentication stays with the root caller. Isolated
copies retain the frozen HTTP operations, ledgers, joins and 58/60s contract;
only formal credential scope and dependency references change. A future owner
must supply the existing external TERM58/KILL2 guard and verify owned exit.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import types
import uuid

HERE = Path(__file__).resolve().parent
ROOT = PurePosixPath('/home/lab02/.config/lab02-corporate-formal-v4')
PARTS = ('train', 'calibration', 'policy', 'test')
FORMAL_SHA = 'd9fc192e08675f1bf1fb6e765bd415803d6cc87d75d45c3ab0fe1c7355322d0f'
PINS = {
    'normal_load_client_v4': '4f5d081a1cc23fe1b679e5610b0e48a6a51b58e1dc5fc4d78d37f813fc7144bd',
    'development_background_v4': 'b725ba0af4c8fbfe788fd6f065d9b7aaecded3454b4d0bcf004268f2dca4edb1',
    'development_background_v4e': '4233688a757c907f22eb79ecc560a8e012253b2f0d781885093a1b67c44134da',
    'development_http_progression_v4e': 'aaea0d9fdbaa1c7a48cbea1245e0717ce579c2fde0f0f9ed5c9e1c7ecba01926',
}
FIELDS = {'schema_version', 'kind', 'plan_id', 'partition', 'actor_id', 'component_id', 'allocation_role',
          'own_principal', 'own_object_id', 'public_material_receipt_raw_sha256',
          'request_canonical_sha256', 'bindings_canonical_sha256', 'holder'}


def need(value, reason):
    if not value:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _identifier(value):
    need(type(value) is str and str(uuid.UUID(value)) == value and uuid.UUID(value).int > 0,
         'canonical_formal_UUID_required')


def _module(name, changes=(), **bindings):
    """Pinned, reversible literal changes in a NEW namespace, never DEV globals."""
    original = importlib.import_module(name)
    path = HERE / (name + '.py')
    need(Path(original.__file__).resolve() == path and sha(path.read_bytes()) == PINS[name],
         'frozen_formal_HTTP_payload_changed')
    source = path.read_text(encoding='utf-8')
    for old, new, count in changes:
        need(source.count(old) == count, 'closed_formal_HTTP_literal_boundary_changed')
        source = source.replace(old, new)
    inverse = source
    for old, new, count in reversed(changes):
        need(inverse.count(new) == count, 'closed_formal_HTTP_inverse_boundary_changed')
        inverse = inverse.replace(new, old)
    need(inverse == path.read_text(encoding='utf-8'), 'formal_HTTP_change_not_reversible')
    module = types.ModuleType('isolated_formal_' + name)
    module.__dict__.update(__file__=str(path), **bindings)
    exec(compile(source, '<explicit-formal-namespace:' + name + '>', 'exec'), module.__dict__)
    return module


@dataclass(frozen=True)
class FormalHTTPClientV4:
    contract_raw: bytes
    contract_sha256: str

    def contract(self):
        need(type(self.contract_raw) is bytes and len(self.contract_raw) <= 4096 and
             sha(self.contract_raw) == self.contract_sha256, 'pinned_formal_HTTP_contract_required')
        value = json.loads(self.contract_raw)
        need(type(value) is dict and set(value) == FIELDS and canonical(value) == self.contract_raw and
             type(value['schema_version']) is int and value['schema_version'] == 1 and
             value['kind'] == 'formal_HTTP_holder_contract_v4' and value['partition'] in PARTS and
             value['allocation_role'] in ('HTTP_primary', 'HTTP_background') and
             value['holder'] == 'USERS', 'closed_formal_HTTP_contract_DEV_forbidden')
        for key in ('plan_id', 'actor_id', 'component_id'):
            _identifier(value[key])
        for key in ('public_material_receipt_raw_sha256', 'request_canonical_sha256', 'bindings_canonical_sha256'):
            need(type(value[key]) is str and re.fullmatch('[a-f0-9]{64}', value[key]), 'formal_public_pin_required')
        need(type(value['own_principal']) is str and re.fullmatch('[a-z][a-z0-9_]{0,31}', value['own_principal']) and
             type(value['own_object_id']) is int and 1 <= value['own_object_id'] <= 999999999,
             'exact_formal_own_account_and_resource_required')
        return value

    @property
    def credentials_file(self):
        c = self.contract()
        return (ROOT / c['plan_id'] / c['partition'] / c['actor_id'] / 'credentials.json').as_posix()

    def enrollment_path(self, role, run_id):
        need(role in ('background', 'primary'), 'closed_formal_HTTP_role_required')
        _identifier(run_id); c = self.contract()
        need(c['allocation_role'] == 'HTTP_' + role, 'formal_HTTP_role_must_match_reserved_actor_allocation')
        return '/etc/lab02-formal-http-v4/' + '/'.join((c['plan_id'], c['partition'], c['actor_id'], role, run_id, 'client-enrollment.json'))

    def _binding(self, enrollment, *, primary=False):
        c = self.contract()
        need(enrollment['credentials_file'] == self.credentials_file and
             enrollment['own_principal'] == c['own_principal'] and enrollment['own_object_id'] == c['own_object_id'],
             'formal_HTTP_account_resource_or_credential_namespace_graft')
        if primary:
            need(enrollment['actor_id'] == c['actor_id'] and enrollment['component_id'] == c['component_id'],
                 'formal_HTTP_actor_or_component_graft')

    def payloads(self):
        """No I/O except reading pinned public source; no global module patching."""
        self.contract()
        dev = '/home/lab02/.config/lab02-corporate-cohort-v3'
        normal = _module('normal_load_client_v4', ((dev, ROOT.as_posix(), 2),))
        # The original scheduler factory returns a fresh scheduler each time.
        # Bind directly; do not change sys.modules or any DEV scheduler globals.
        def scheduler_namespace():
            scheduler = normal.load_scheduler()
            scheduler.bind_client(normal)
            return vars(scheduler)
        normal.scheduler_namespace = scheduler_namespace
        legacy = _module('development_background_v4',
            (('import normal_load_client_v4 as client', 'client = FORMAL_NORMAL', 1),), FORMAL_NORMAL=normal)
        background = _module('development_background_v4e',
            (('import development_background_v4 as legacy', 'legacy = FORMAL_LEGACY', 1),), FORMAL_LEGACY=legacy)
        primary = _module('development_http_progression_v4e', (
            ('import normal_load_client_v4 as helper', 'helper = FORMAL_NORMAL', 1),
            (dev, ROOT.as_posix(), 1)), FORMAL_NORMAL=normal)
        adapter_pin = sha(Path(__file__).read_bytes())
        for module in (normal, legacy, background, primary):
            original_pins = module.source_pins
            module.source_pins = lambda original=original_pins: dict(original(),
                formal_namespace_adapter=adapter_pin, formal_holder_contract=self.contract_sha256)
        original_normal, original_primary = normal.validate_enrollment, primary.validate_enrollment
        def normal_enrollment(value):
            self._binding(value)
            return original_normal(value)
        def primary_enrollment(value):
            self._binding(value, primary=True)
            return original_primary(value)
        normal.validate_enrollment, primary.validate_enrollment = normal_enrollment, primary_enrollment
        return types.SimpleNamespace(normal=normal, legacy=legacy, background=background, primary=primary)

    def make_inputs(self, role, *, run_id, server_producer_id, producer_enrollment_canonical_sha256,
            ca_sha256, fixture_manifest_sha256, requests_per_second=1, gap_seconds=2, action_plan='ordinary_0fail'):
        need(role in ('background', 'primary'), 'closed_formal_HTTP_role_required')
        c = self.contract(); payload = self.payloads(); _identifier(run_id)
        enrollment_path = self.enrollment_path(role, run_id)
        e = dict(schema_version=4, server_producer_id=server_producer_id,
            producer_enrollment_canonical_sha256=producer_enrollment_canonical_sha256,
            own_principal=c['own_principal'], own_object_id=c['own_object_id'], credentials_file=self.credentials_file,
            target=payload.normal.TARGET, ca_file=payload.normal.CA.as_posix(), ca_sha256=ca_sha256,
            fixture_manifest_sha256=fixture_manifest_sha256)
        common = dict(schema_version=4, run_id=run_id, client_enrollment_path=enrollment_path, wall_seconds=58, gate_seconds=10)
        if role == 'background':
            e.update(kind='root_pinned_normal_client_correlation_v4', source_sha256=payload.normal.source_pins(), absent_object_id=999999999)
            r = dict(common, kind=payload.background.KIND, source_sha256=payload.background.source_pins(),
                requests_per_second=requests_per_second, blocks=1, steady_seconds=45,
                outer_kill_grace_seconds=2, physical_owned_bound_seconds=60)
        else:
            e.update(kind=payload.primary.ENROLLMENT, source_sha256=payload.primary.source_pins(), actor_id=c['actor_id'], component_id=c['component_id'])
            r = dict(common, kind=payload.primary.RESERVATION, source_sha256=payload.primary.source_pins(),
                gap_seconds=gap_seconds, action_plan=action_plan)
        r['client_enrollment_raw_sha256'] = sha(canonical(e) + b'\n')
        self.validate(role, e, r)
        return {'enrollment': e, 'reservation': r, 'formal_contract_raw_sha256': self.contract_sha256,
                'credential_or_key_copies_created': False}

    def validate(self, role, enrollment, reservation):
        need(role in ('background', 'primary'), 'closed_formal_HTTP_role_required')
        need(reservation['client_enrollment_path'] == self.enrollment_path(role, reservation['run_id']),
             'exact_formal_root_enrollment_namespace_required')
        payload = self.payloads()
        if role == 'background':
            payload.normal.validate_enrollment(enrollment); payload.background.validate(reservation, enrollment)
        else:
            payload.primary.validate_reservation(reservation, enrollment)
        need(reservation['client_enrollment_raw_sha256'] == sha(canonical(enrollment) + b'\n'), 'exact_formal_HTTP_enrollment_bytes_required')
        return payload

    def run(self, role, enrollment, reservation, directory, **kwargs):
        payload = self.validate(role, enrollment, reservation)
        if role == 'background':
            return payload.background.run(reservation, enrollment, directory, **kwargs)
        return payload.primary.run(enrollment, reservation, directory, **kwargs)

    def run_prepared(self, role, enrollment, reservation):
        """Future owned child only; external root TERM58/KILL2 is still required."""
        need(os.name == 'posix' and os.geteuid() == 1000, 'formal_HTTP_child_requires_Linux_UID1000')
        payload = self.validate(role, enrollment, reservation)
        for path in (Path(__file__), *(HERE / (name + '.py') for name in PINS)):
            payload.normal._protected(path.resolve(), owner=0, maximum=1048576)
        raw = payload.normal._protected(reservation['client_enrollment_path'], owner=0, maximum=16384)
        need(raw == canonical(enrollment) + b'\n', 'root_formal_HTTP_enrollment_changed')
        need(sha(payload.normal._protected(enrollment['ca_file'], owner=0, maximum=65536)) == enrollment['ca_sha256'], 'formal_HTTP_public_CA_changed')
        c = self.contract(); root = Path('/home/lab02/.local/state')
        for part in ('lab02-formal-http-v4', c['plan_id'], c['partition'], c['actor_id'], role):
            for parent in (root, *root.parents):
                s = parent.lstat(); need(parent.is_dir() and not parent.is_symlink() and s.st_uid in (0, 1000) and not s.st_mode & 0o022, 'protected_formal_HTTP_output_ancestors_required')
            root = root / part; root.mkdir(mode=0o700, exist_ok=True)
            s = root.lstat(); need(not root.is_symlink() and root.is_dir() and s.st_uid == 1000 and s.st_mode & 0o777 == 0o700, 'private_formal_HTTP_output_required')
        directory = root / reservation['run_id']; directory.mkdir(mode=0o700)
        name = 'reservation-background-v4e.json' if role == 'background' else 'reservation-progression-v4.json'
        payload.normal._create(directory / name, canonical(reservation) + b'\n')
        payload.normal._create(directory / 'client-enrollment.json', raw)
        return self.run(role, enrollment, reservation, directory)

    def build_program(self, role, enrollment, reservation, *, code_directory='/opt/lab02/formal-http-v4'):
        self.validate(role, enrollment, reservation)
        need(code_directory == '/opt/lab02/formal-http-v4', 'exact_future_formal_public_stage_required')
        program = ('import hashlib,pathlib,sys\nsys.dont_write_bytecode=True\nsys.path.insert(0,' + repr(code_directory) + ')\n'
            'import formal_http_client_v4 as f\n'
            'if hashlib.sha256(pathlib.Path(f.__file__).read_bytes()).hexdigest()!=' + repr(sha(Path(__file__).read_bytes())) + ':raise ValueError("formal_HTTP_adapter_pin_changed")\n'
            'c=f.FormalHTTPClientV4(' + repr(self.contract_raw) + ',' + repr(self.contract_sha256) + ')\n'
            'out=c.run_prepared(' + repr(role) + ',' + repr(enrollment) + ',' + repr(reservation) + ')\n'
            'raise SystemExit(0 if out["status"].startswith("completed") else 21)\n')
        need(len(program.encode('ascii')) <= 45000 and max(map(len, program.splitlines())) <= 3400,
             'formal_HTTP_program_exceeds_existing_console_frame_budget')
        compile(program, '<root-pinned-formal-HTTP-client>', 'exec')
        return program


def client_from_actual_part(cohort, request, bindings, *, expected_request_canonical_sha256,
                           expected_bindings_canonical_sha256, actor_id):
    """Pure full-part metadata checks; authenticate original receipts externally."""
    directory = HERE.parent / 'corporate-cohort-v4'
    if str(directory) not in sys.path: sys.path.insert(0, str(directory))
    import formal_actor_provisioning_v4 as formal
    need(Path(formal.__file__).resolve() == directory / 'formal_actor_provisioning_v4.py' and
         sha(Path(formal.__file__).read_bytes()) == FORMAL_SHA and formal.BASE.as_posix() == ROOT.as_posix(), 'frozen_formal_material_backend_required')
    need(sha(canonical(request)) == expected_request_canonical_sha256, 'root_pinned_complete_formal_request_required')
    formal.validate_actual_part_bindings(cohort, request, bindings, expected_bindings_canonical_sha256=expected_bindings_canonical_sha256)
    actor = next((a for a in request['actors'] if a['actor_id'] == actor_id), None)
    need(actor is not None and actor['channel'] == 'HTTP', 'reserved_formal_HTTP_actor_required')
    binding = next(b for b in bindings if b['actor_id'] == actor_id)
    reserved = next(a for c in cohort['components'] for a in c['actors'] if a['actor_id'] == actor_id)
    contract = dict(schema_version=1, kind='formal_HTTP_holder_contract_v4', plan_id=request['plan_id'],
        partition=request['partition'], actor_id=actor_id, component_id=actor['component_id'], allocation_role=reserved['allocation_role'],
        own_principal=binding['actual_principal'], own_object_id=binding['own_object_id'],
        public_material_receipt_raw_sha256=binding['public_receipt_raw_sha256'], holder=binding['holder'],
        request_canonical_sha256=expected_request_canonical_sha256, bindings_canonical_sha256=expected_bindings_canonical_sha256)
    raw = canonical(contract); result = FormalHTTPClientV4(raw, sha(raw)); result.contract(); return result
