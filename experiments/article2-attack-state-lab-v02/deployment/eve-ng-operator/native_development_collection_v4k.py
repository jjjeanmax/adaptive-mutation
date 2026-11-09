"""Prospective K: frozen J opportunities with explicit diagnostic D transport.

Import performs no source, SSH or actor operation; actual qualification is separate.
The new acquisition TCB is declared, never aliased to the old C worker. A
closed-unsuccessful D observation resolves custody only; source admission still
requires the original zero-exit, zero-suffix, zero-stderr genuine V3 factories.
The original normal-close raw suffix/stderr retention is unchanged.
"""
from __future__ import annotations
import ast
from dataclasses import dataclass
import json
from pathlib import Path
import sys

PUBLIC = Path(__file__).resolve().parent
sys.path.insert(0, str(PUBLIC))
import native_development_collection_v4j as parent
import native_persistent_root_transport_v4d as diagnostic

PARENT_J_SHA = 'b9dbf7b67dd109d1d9470ccc3394da61e85170cffe9ffcad21a99fc83123b241'
DIAGNOSTIC_TRANSPORT_SHA = '9fc29aa89f8740179cf826be19aca29a7ed733863634afb238062e5edc42ca63'
DIAGNOSTIC_WORKER_SHA = '32383cd3ba8a9389b07fd5578d11b14971dc984d17d94d4b0406b73f5a64567f'
require, sha, canonical, _json = parent.require, parent.sha, parent.canonical, parent._json
ASSETS = parent.ASSETS
layout, previous, retention = parent.layout, parent.previous, parent.retention
ThreadPoolExecutor = parent.ThreadPoolExecutor
COMPLETE = 'complete_native_V4k_D_transport_bounded_irregular_workers_exited_pending_independent_verification'
PARTIAL = 'partial_native_V4k_D_transport_end_horizon_missing_workers_exited_not_full_admitted'
PROFILE_KIND = 'native_bootstrap_active_transport_profile_v4k'


def _checked_sources():
    require(Path(parent.__file__).resolve() == PUBLIC/'native_development_collection_v4j.py'
            and sha(Path(parent.__file__).read_bytes()) == PARENT_J_SHA, 'K_frozen_J_parent_required')
    require(Path(diagnostic.__file__).resolve() == PUBLIC/'native_persistent_root_transport_v4d.py'
            and sha(Path(diagnostic.__file__).read_bytes()) == DIAGNOSTIC_TRANSPORT_SHA
            and diagnostic.WORKER_SHA256 == DIAGNOSTIC_WORKER_SHA
            and diagnostic.SOURCE_PINS == parent.previous.transport.SOURCE_PINS,
            'K_explicit_D_TCB_and_unchanged_seven_source_pins_required')
    return Path(parent.__file__).read_text(encoding='utf-8')


def _providers():
    _checked_sources()
    return parent._providers()


def _quality(opportunities, attempts):
    value = parent._quality(opportunities, attempts)
    return dict(value, kind='actual_V4k_opportunity_quality_NOT_state_or_absence')


@dataclass(frozen=True)
class NativeCollectionPolicyV4k(parent.NativeCollectionPolicyV4j):
    kind: str = 'prospective_native_bounded_irregular_D_transport_collection_v4k'
    transport_module_sha256: str = DIAGNOSTIC_TRANSPORT_SHA
    parent_J_collector_sha256: str = PARENT_J_SHA
    diagnostic_worker_sha256: str = DIAGNOSTIC_WORKER_SHA
    failure_semantics: str = 'whitelisted_constant_and_actual_exit_closed_unsuccessful_NEVER_source_admission'


NativeCollectionConfigV4k = parent.NativeCollectionConfigV4j
NativeCollectionOutcomeV4k = parent.NativeCollectionOutcomeV4j


def _closed_unsuccessful_worker(worker):
    """Recognize exact D custody only; never a full-admission success predicate."""
    if type(worker) is not diagnostic.PersistentNativeRootV4d or not worker.closed:
        return False
    path = worker.directory/'worker-failed-exit-observation.json'
    try:
        value = json.loads(path.read_bytes())
        code = value.get('actual_SSH_exit_code')
        require(value.get('kind') == 'actual_persistent_root_SSH_worker_exit_v4d'
            and value.get('worker') == worker.worker and worker.worker is not None
            and worker.worker.get('worker_source_sha256') == DIAGNOSTIC_WORKER_SHA
            and worker.worker.get('asset_id') == worker.asset and worker.worker.get('boot_id') == worker.boot
            and value.get('actual_SSH_exit_verified') is True
            and type(code) is int and code >= 0
            and type(value.get('observed_SSH_exit_status')) is int
            and value['observed_SSH_exit_status'] == code
            and value.get('state') == 'closed_unsuccessful'
            and value.get('source_success_or_admission') is False
            and value.get('failed_control_or_query') is True
            and type(value.get('queries')) is int and value['queries'] == worker.sequence
            and type(value.get('stdout_suffix_bytes')) is int and value['stdout_suffix_bytes'] >= 0
            and type(value.get('stderr_bytes')) is int and value['stderr_bytes'] >= 0,
            'K_exact_D_negative_close_custody_required')
        original = json.loads((worker.directory/'worker-exit.json').read_bytes())
        if value.get('original_normal_close_receipt_retained') is True:
            require(original.get('kind') == 'actual_persistent_root_SSH_worker_exit_v4c'
                and all(original.get(k) == value[k] for k in ('worker','actual_SSH_exit_code','queries','stdout_suffix_bytes','stderr_bytes'))
                and value.get('second_status_observation_performed') is False,
                'K_original_normal_close_receipt_must_match_observation')
        else:
            require(original == value, 'K_exact_original_D_exit_receipt_required')
        return True
    except (OSError, ValueError, TypeError, KeyError):
        return False


def _adapt_collector(source):
    changes = [
        ('collect_native_development_v4j(', 'collect_native_development_v4k(', 1),
        ('NativeCollectionPolicyV4j.from_bytes(', 'NativeCollectionPolicyV4k.from_bytes(', 1),
        ('NativeCollectionOutcomeV4j(', 'NativeCollectionOutcomeV4k(', 1),
        ('previous.transport.PersistentNativeRootV4c(', 'diagnostic.PersistentNativeRootV4d(', 1),
        ("'kind':'native_bootstrap_active_transport_profile_v4i'", "'kind':'native_bootstrap_active_transport_profile_v4k'", 1),
        ("'transport_module_sha256':previous.TRANSPORT_SHA,'worker_source_sha256':previous.transport.WORKER_SHA256,",
         "'transport_module_sha256':DIAGNOSTIC_TRANSPORT_SHA,'worker_source_sha256':DIAGNOSTIC_WORKER_SHA,'parent_J_collector_sha256':PARENT_J_SHA,", 1),
        ("'kind':'native_bootstrap_active_V4j_outcome'", "'kind':'native_bootstrap_active_V4k_outcome'", 1),
        ("'quality_projection_status':'engineering_only_pending_J_prefix_quality_projection_qualification'",
         "'quality_projection_status':'engineering_only_pending_K_prefix_quality_projection_qualification'", 1),
    ]
    before = '''            if not worker.closed:
                try:worker.close()
                except BaseException:unresolved.append(asset)
            if worker.failed or not worker.closed:unresolved.append(asset)'''
    after = '''            close_error = None
            if not worker.closed:
                try:worker.close()
                except BaseException as error:close_error = error
            negative_closed = _closed_unsuccessful_worker(worker)
            if negative_closed:
                status='HOLD'
                if failure is None:failure={'reason':'K_closed_unsuccessful_native_source_NEVER_admitted'}
                _json(directory/('worker-'+asset+'-negative-closure.json'),{'kind':'K_custody_only_NOT_source_success',
                    'worker':worker.worker,'actual_SSH_exit_verified':True,'source_admitted':False,
                    'observation_sha256':sha((worker.directory/'worker-failed-exit-observation.json').read_bytes())})
            elif close_error is not None or worker.failed or not worker.closed:unresolved.append(asset)'''
    changes.append((before, after, 1))
    return parent._changed(source, changes)


def _adapt_verifier(source):
    changes = [
        ('verify_native_development_collection_v4j(', 'verify_native_development_collection_v4k(', 1),
        ('NativeCollectionPolicyV4j.from_bytes(', 'NativeCollectionPolicyV4k.from_bytes(', 1),
        ("transport['transport_module_sha256']==previous.TRANSPORT_SHA and transport['worker_source_sha256']==previous.transport.WORKER_SHA256 and",
         "transport['kind']==PROFILE_KIND and transport['parent_J_collector_sha256']==PARENT_J_SHA and transport['transport_module_sha256']==DIAGNOSTIC_TRANSPORT_SHA and transport['worker_source_sha256']==DIAGNOSTIC_WORKER_SHA and", 1),
        ("    _verified_worker_exits(directory,transport['actual_workers'])",
         "    require(set(transport['actual_workers'])==set(ASSETS) and all(w.get('worker_source_sha256')==DIAGNOSTIC_WORKER_SHA and w.get('asset_id')==a for a,w in transport['actual_workers'].items()),'K_actual_new_D_worker_identity_required')\n    _verified_worker_exits(directory,transport['actual_workers'])", 1),
    ]
    return parent._changed(source, changes)


def _build():
    source = _checked_sources()
    node = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == '_build')
    text = ast.get_source_segment(source, node)
    text = parent._changed(text, [
        ("    exec(compile(collect,'<J_closed_I_collector_scheduling_delta>','exec'),namespace)",
         "    collect = _adapt_collector(collect)\n    exec(compile(collect,'<K_explicit_D_transport_same_J_schedule>','exec'),namespace)", 1),
        ("    exec(compile(verify,'<J_same_hard_factories_actual_opportunity_map>','exec'),namespace)",
         "    verify = _adapt_verifier(verify)\n    exec(compile(verify,'<K_explicit_D_transport_same_genuine_V3_factories>','exec'),namespace)", 1),
    ])
    # A fresh isolated scope; no previous transport/hash/module global is changed.
    scope = dict(parent.__dict__)
    scope.update({k:v for k,v in globals().items() if k not in ('parent','_build')})
    scope['parent'] = parent.parent  # J's frozen I parent, not a substituted provider.
    exec(compile(text, '<isolated_frozen_J_builder_with_declared_K_boundaries>', 'exec'), scope)
    return scope['_build']()


def collect_native_development_v4k(*args, **kwargs):
    return _build()['collect_native_development_v4k'](*args, **kwargs)


def verify_native_development_collection_v4k(directory, **kwargs):
    """Same five expected_* pins; returns genuine unchanged VerifiedNativeV3Series."""
    return _build()['verify_native_development_collection_v4k'](directory, **kwargs)


_ENGINE = _build()
