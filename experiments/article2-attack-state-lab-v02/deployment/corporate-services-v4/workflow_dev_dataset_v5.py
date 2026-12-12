"""Checked SOFTWARE W-development rows; actual native-V3 admission stays OFF.

The native input below is a separate, versioned native-V3 prefix simulation.
It neither relabels G/K quality nor invents actual consumer receipt times.
SOFTWARE numerical fixtures are explicitly distinct from genuine source proof.
No constructor fits a model, opens TEST, supplies intent or manufactures six p.
"""
from __future__ import annotations

import copy
import hashlib
import importlib
import json
import math
from pathlib import Path
import re
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
NATIVE = HERE.parent / 'native-state-sensor-v3'
MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
KIND = 'SOFTWARE_workflow_DEV_dataset_v5'
NATIVE_SOURCE_CONTRACT = 'native-V3-positive-prefix/SOFTWARE-W5-DEV-v1'
TARGET_CONTRACT = 'current-workflow-lifecycle-v5/SOFTWARE-interval-v2'
NATIVE_FEATURE_SCHEMA = 'W5-native-finite-positive-prefix-count-and-age-v1'
NATIVE_FEATURE_NAMES = (
    'observed_fact_count', 'observed_inventory_count', 'observed_collection_count',
    'latest_fact_age_upper_s', 'latest_inventory_age_upper_s', 'latest_collection_age_upper_s')
SOFTWARE_NUMERICAL_FEATURE_SCHEMA = 'SOFTWARE_numeric_head_features_v5'
FD_SCHEMA_ID = 'W5-owned-linux-fd-counts-v1'
FD_SCHEMA = {
    'feature_names': ('directory_fd_count', 'file_fd_count'),
    'source_contract_version': 'owned-linux-pid-fd-observer-v1',
    'target_contract_version': 'independent-controller-task-interval-v1',
    'source_families': ('owned_linux_fd',),
    'dataset_origins': ('measured_owned_linux_process_descriptors',),
    'software_only': False,
    'semantics': 'Two counts from the last eligible observer sample of an enrolled process.'
}
IDENTITY_KEYS = ('source_family', 'initiating_entity_id', 'parent_server_session_id',
    'session_epoch_id', 'target_scope_id', 'experiment_run_id', 'reference_clock_id')
SPLITS = frozenset(('TRAIN', 'CALIBRATION', 'POLICY', 'TEST'))
_TOKEN = object()
_HEX = re.compile(r'[0-9a-f]{64}\Z')
_EVIDENCE_SHA = '68aa3176787eac78cd5cdc9c19da00e6c8a8aefee96a9dc4456ce59f34488286'
_LABELS_SHA = 'b94bb46bde25da003ed5ce1e02d40437a9b0100acd9c4dbfa1a6d72e8a486d4c'
_FORBIDDEN = ('role', 'permit', 'intent', 'oracle', 'label', 'ground_truth',
    'context', 'allowlist', 'ticket', 'scope_match', 'window_valid', 'principal',
    'entity', 'session', 'case', 'seed', 'component', 'split', 'workflow_instance',
    'source_eligible', 'source_gap', 'quality', 'm_gt')


class DatasetContractError(ValueError):
    pass


def need(value, reason):
    if not value:
        raise DatasetContractError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
        ensure_ascii=True, allow_nan=False).encode('utf-8')


def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _text(value):
    return type(value) is str and 0 < len(value) <= 512 and value.strip() == value


def _epoch(value):
    need(type(value) in (int, float) and math.isfinite(value) and value >= 0,
         'finite_nonnegative_original_reference_epoch_required')
    return float(value)


def _identity(value):
    need(type(value) is dict and set(value) == set(IDENTITY_KEYS),
         'exact_entity_parent_SID_epoch_scope_run_clock_identity_required')
    need(all(v is None or _text(v) for v in value.values()), 'text_or_explicit_unresolved_identity_required')
    return copy.deepcopy(value)


def _feature_names(names):
    need(type(names) in (tuple, list), 'explicit_ordered_feature_name_list_required')
    names = tuple(names)
    need(names and len(names) == len(set(names)) and all(_text(n) for n in names),
         'ordered_unique_declared_feature_names_required')
    for name in names:
        low = name.lower()
        need(low not in ('y', 'gt', 'mgt') and not any(s in low for s in _FORBIDDEN)
             and not re.search(r'(^|_)q[0-5]($|_)', low) and not low.endswith('_id'),
             'role_GT_identity_security_context_or_eligibility_cannot_be_numeric_features')
    return names


def feature_schema_record(feature_schema_id):
    """Two closed SOFTWARE schemas; no caller registration/alias approval."""
    if feature_schema_id == NATIVE_FEATURE_SCHEMA:
        names, source, target = NATIVE_FEATURE_NAMES, NATIVE_SOURCE_CONTRACT, TARGET_CONTRACT
        semantics = {
            'observed_fact_count':'Count own genuine native-V3 activity admissions in the finite positive prefix known before t; not commands or W.',
            'observed_inventory_count':'Count own successful canonical discovery_action facts known before t; not workflow GT.',
            'observed_collection_count':'Count own successful canonical collection_action facts known before t; not delivery/intent.',
            'latest_fact_age_upper_s':'t minus lower occurrence bound of latest own known activity; None without such a fact.',
            'latest_inventory_age_upper_s':'Same age for latest own known successful discovery_action.',
            'latest_collection_age_upper_s':'Same age for latest own known successful collection_action.'}
    elif feature_schema_id == SOFTWARE_NUMERICAL_FEATURE_SCHEMA:
        names = ('event_count', 'dispersion')
        source, target = 'SOFTWARE_native_source_contract_v5', 'SOFTWARE_current_workflow_target_contract_v5'
        semantics = {name:'Explicit artificial numerical equation-test scalar; no source, workflow, clock or GT admission claimed.' for name in names}
    else:
        raise DatasetContractError('unregistered_feature_schema_requires_explicit_code_review_not_feature_alias')
    value = {'feature_schema_id':feature_schema_id, 'feature_names':list(names),
        'source_contract_version':source, 'target_contract_version':target,
        'feature_semantics':semantics, 'software_only':True, 'actual_admission_enabled':False,
        'target_exclusions':['Y', 'm_GT', 'private_role', 'intent', 'oracle', 'security_context',
            'source_eligibility', 'source_gaps', 'raw_identity', 'workflow_schedule', 'future_information']}
    value['schema_sha256'] = sha(value)
    return json.loads(canonical(value))


def _checked_rows(rows, names, codes):
    fields = {'tick_id', 'reference_epoch', 'identity', 'component_id', 'dependency_group_id',
        'source_family', 'split', 'X', 'availability', 'Y', 'm_GT', 'source_eligible',
        'source_gaps', 'security_context'}
    rows = copy.deepcopy(list(rows))
    need(rows and len(rows) <= 100000, 'bounded_nonempty_original_tick_inventory_required')
    seen, component_splits, group_splits, last = set(), {}, {}, {}
    for row in rows:
        need(type(row) is dict and set(row) == fields, 'closed_workflow_dataset_row_required')
        need(_text(row['tick_id']) and row['tick_id'] not in seen, 'unique_original_tick_id_required')
        seen.add(row['tick_id']); row['reference_epoch'] = _epoch(row['reference_epoch'])
        ident = _identity(row['identity']); row['identity'] = ident
        need(_text(row['source_family']) and ident['source_family'] in (None, row['source_family']),
             'source_family_identity_mismatch')
        need(row['split'] in SPLITS, 'explicit_TRAIN_CALIBRATION_POLICY_TEST_split_required')
        for field, inventory in (('component_id', component_splits), ('dependency_group_id', group_splits)):
            token = row[field]
            need(_text(token), 'explicit_actual_component_and_dependency_group_required')
            need(inventory.setdefault(token, row['split']) == row['split'], 'dependency_component_split_overlap')
        key = (row['component_id'], canonical(ident))
        need(key not in last or row['reference_epoch'] > last[key], 'original_identity_tick_clock_must_advance')
        last[key] = row['reference_epoch']
        need(type(row['X']) is dict and type(row['availability']) is dict
             and set(row['X']) == set(row['availability']) == set(names), 'exact_declared_X_and_availability_required')
        for name in names:
            value, available = row['X'][name], row['availability'][name]
            need(type(available) is bool and available == (value is not None), 'X_missingness_and_availability_must_agree')
            need(value is None or type(value) in (int, float) and math.isfinite(value), 'finite_feature_or_explicit_missing_required')
        need(type(row['Y']) is dict and type(row['m_GT']) is dict
             and set(row['Y']) == set(row['m_GT']) == set(codes), 'every_declared_code_Y_and_GT_mask_required')
        for code in codes:
            value, known = row['Y'][code], row['m_GT'][code]
            need(type(known) is bool and known == (value is not None)
                 and (value is None or type(value) is int and value in (0, 1)), 'binary_Y_or_unknown_mGT_required')
        need(type(row['source_eligible']) is bool and type(row['source_gaps']) is list
             and all(_text(s) for s in row['source_gaps']), 'source_eligibility_and_separate_gap_reasons_required')
        need(type(row['security_context']) is dict, 'separate_security_context_mapping_required')
        # Store metadata only; it is never appended to X.
        canonical(row['security_context'])
        if any(v is None for v in ident.values()):
            need(not row['source_eligible'] and not any(row['m_GT'].values())
                 and not any(row['availability'].values()), 'unresolved_identity_cannot_supply_features_or_known_GT')
    return rows


class WorkflowDevDatasetV5:
    """Immutable canonical rows; record() returns a detached JSON copy."""
    __slots__ = ('_raw', '_pin', '_authority')

    def __init__(self, value, *, _authority=None):
        need(_authority is _TOKEN, 'checked_dataset_factory_required')
        raw = canonical(value)
        need(len(raw) <= 64*1024*1024, 'bounded_workflow_DEV_dataset_required')
        object.__setattr__(self, '_raw', raw)
        object.__setattr__(self, '_pin', hashlib.sha256(raw).hexdigest())
        object.__setattr__(self, '_authority', _TOKEN)

    def __setattr__(self, name, value):
        raise AttributeError('workflow DEV dataset is immutable')

    def record(self):
        need(self._authority is _TOKEN and hashlib.sha256(self._raw).hexdigest() == self._pin,
             'workflow_dataset_authority_or_bytes_changed')
        return json.loads(self._raw)

    @property
    def sha256(self):
        self.record(); return self._pin

    @property
    def software_fixture(self):
        return self.record()['software_fixture']


def build_owned_linux_fd_dataset(root, split, *, with_truth=False):
    """Admit only the measured FD observer's registered on-disk input format."""
    from workflow_fd_v1.admission import read_partition

    rows, provenance = read_partition(root, split, with_truth=with_truth)
    names = FD_SCHEMA['feature_names']
    return WorkflowDevDatasetV5({
        'schema_version': 5, 'kind': 'measured_linux_fd_workflow_dataset',
        'software_fixture': False, 'origin': FD_SCHEMA['dataset_origins'][0],
        'feature_schema_id': FD_SCHEMA_ID, 'feature_names': list(names),
        'source_contract_version': FD_SCHEMA['source_contract_version'],
        'target_contract_version': FD_SCHEMA['target_contract_version'],
        'codes': ['A', 'B'], 'rows': _checked_rows(rows, names, ('A', 'B')),
        'provenance': provenance, 'implementation_sha256': MODULE_SHA
    }, _authority=_TOKEN)


def build_software_numerical_fixture(*, rows, feature_names, codes, feature_schema_id,
        source_contract_version, target_contract_version, provenance):
    """Explicit numerical SOFTWARE rows, NOT native source or actual GT proof.

    Useful for isolated model-equation tests without repeatedly signing PKI.
    Semantic review of declared fixture features remains an external input;
    the denylist is defensive, not a proof that arbitrary renamed numbers are safe.
    """
    need(type(codes) in (tuple, list), 'explicit_workflow_code_list_required')
    names, codes = _feature_names(feature_names), tuple(codes)
    need(codes and len(codes) == len(set(codes)) and all(_text(c) for c in codes), 'unique_declared_workflow_codes_required')
    need(all(_text(s) for s in (feature_schema_id, source_contract_version, target_contract_version)), 'explicit_versioned_source_target_feature_contracts_required')
    schema = feature_schema_record(feature_schema_id)
    need(list(names) == schema['feature_names'] and source_contract_version == schema['source_contract_version']
         and target_contract_version == schema['target_contract_version'], 'registered_feature_schema_source_target_or_order_mismatch')
    need(type(provenance) is dict, 'explicit_SOFTWARE_provenance_required')
    checked = _checked_rows(rows, names, codes)
    return WorkflowDevDatasetV5({'schema_version':5, 'kind':KIND, 'software_fixture':True,
        'origin':'SOFTWARE_numerical_rows_NOT_source_admission', 'feature_schema_id':feature_schema_id,
        'feature_names':list(names), 'codes':list(codes), 'source_contract_version':source_contract_version,
        'target_contract_version':target_contract_version, 'rows':checked, 'provenance':copy.deepcopy(provenance),
        'feature_schema_sha256':schema['schema_sha256'],
        'implementation_sha256':MODULE_SHA, 'actual_consumer_availability_qualified':False,
        'actual_GT_admitted':False, 'formal_training_authorized':False,
        'GT_or_context_numeric_features':False}, _authority=_TOKEN)


def combine_software_datasets(datasets):
    datasets = list(datasets)
    need(datasets and all(type(d) is WorkflowDevDatasetV5 and d.software_fixture for d in datasets), 'canonical_SOFTWARE_datasets_required')
    records = [d.record() for d in datasets]; first = records[0]
    keys = ('feature_schema_id', 'feature_names', 'codes', 'source_contract_version', 'target_contract_version')
    need(all(all(r[k] == first[k] for k in keys) for r in records), 'same_source_target_feature_contracts_required')
    rows = [row for record in records for row in record['rows']]
    intervals = {}
    for record in records:
        for component, bounds in record['provenance'].get('component_reference_intervals', {}).items():
            need(component not in intervals or intervals[component] == bounds, 'conflicting_component_reference_interval')
            intervals[component] = copy.deepcopy(bounds)
    value = build_software_numerical_fixture(rows=rows, **{k:first[k] for k in keys},
        provenance={'kind':'SOFTWARE_dataset_union_no_dropped_or_renamed_ticks',
            'input_dataset_sha256':[d.sha256 for d in datasets], 'component_reference_intervals':intervals})
    return value


def _native_provider(provider):
    """Use an ALREADY loaded reviewed verifier, never run/import a raw worker."""
    need(type(provider) is ModuleType and getattr(provider, '__file__', None)
         and Path(provider.__file__).resolve() == (NATIVE/'evidence_v3.py').resolve(),
         'explicit_original_native_V3_provider_required_not_G_K_or_JSON')
    need(hashlib.sha256((NATIVE/'evidence_v3.py').read_bytes()).hexdigest() == _EVIDENCE_SHA
         and getattr(provider, '_MODULE_SHA', None) == _EVIDENCE_SHA,
         'original_native_V3_evidence_implementation_pin_changed')
    return provider


def _lifecycle_provider():
    path = HERE/'workflow_lifecycle_labels_v5.py'
    need(hashlib.sha256(path.read_bytes()).hexdigest() == _LABELS_SHA, 'original_SOFTWARE_lifecycle_builder_pin_changed')
    if 'workflow_lifecycle_labels_v5' in sys.modules:
        candidate = sys.modules['workflow_lifecycle_labels_v5']
        need(Path(candidate.__file__).resolve() == path.resolve(), 'canonical_lifecycle_module_required')
    value = importlib.import_module('workflow_lifecycle_labels_v5')
    need(Path(value.__file__).resolve() == path.resolve(), 'canonical_lifecycle_module_required')
    return value


def native_v3_identity(native_provider, admission):
    """Observable source identity only; no parent/child rewrite or actor claim."""
    provider = _native_provider(native_provider)
    need(type(admission) is provider.AdmittedNativeDelegatedEventV3,
         'genuine_original_native_V3_admission_required')
    row = admission.authorized_record()
    return {'source_family':'native_v3', 'initiating_entity_id':row['public_entity_id'],
        'parent_server_session_id':row['server_session_id'],
        'session_epoch_id':sha({'source_epoch':row['source_epoch'], 'server_session_id':row['server_session_id']}),
        'target_scope_id':row['target_scope_id'], 'experiment_run_id':row['run_id'],
        'reference_clock_id':row['reference_clock_id']}


def _native_features(own, tick):
    activity = [row for row in own if row['record_type'] == 'activity']
    inventory = [row for row in activity if row['payload']['native_fact']['operation'] == 'discovery_action'
                 and row['payload']['native_fact']['result'] == 'success']
    collection = [row for row in activity if row['payload']['native_fact']['operation'] == 'collection_action'
                  and row['payload']['native_fact']['result'] == 'success']
    result = dict.fromkeys(NATIVE_FEATURE_NAMES)
    if not own:
        return result
    result.update(observed_fact_count=float(len(activity)), observed_inventory_count=float(len(inventory)),
                  observed_collection_count=float(len(collection)))
    for name, values in (('latest_fact_age_upper_s', activity), ('latest_inventory_age_upper_s', inventory),
                         ('latest_collection_age_upper_s', collection)):
        if values:
            latest = max(values, key=lambda row:row['occurred_epoch'])
            result[name] = tick-latest['occurred_interval_lower_epoch']
            need(result[name] >= 0, 'future_native_fact_cannot_enter_original_tick_features')
    return result


def build_software_native_v3_dataset(*, native_provider, enrollment, prefixes,
        lifecycle_journal, component_id, dependency_group_id, split,
        source_quality_by_tick=None, security_context_by_tick=None):
    """SOFTWARE retrospective prefix simulation over GENUINE V3 capabilities.

    ``prefixes`` contains closed dictionaries with ``batch`` (an original
    VerifiedNativeV3Series) and ``software_consumer_available_epoch``.  That
    explicit simulated handoff is >= the WHOLE batch complete epoch.  Events
    cannot enter an earlier tick merely because their proof_complete is early.
    No actual consumer availability, actual GT, QPC/wall bridge or online
    admission is certified by this SOFTWARE constructor.

    The independent lifecycle journal is checked by the unchanged SOFTWARE GT
    builder.  Quality is separate explicitly named SOFTWARE per-tick input:
    {kind:'SOFTWARE_source_quality_fixture_v1', software_known_at_epoch,
     eligible:bool, gap_reasons:list[str]}. Missing/future quality refuses the
    row. Positive historical X and gap reasons coexist; neither labels W=0.
    """
    provider = _native_provider(native_provider)
    need(type(enrollment) is provider.NativeV3Enrollment, 'genuine_original_native_V3_enrollment_required')
    enrolled = enrollment.authorized_record()
    config = enrolled['profile']['native_delegated_admission_v3']
    need(config['reference_clock_id'].startswith('SOFTWARE-'), 'explicit_SOFTWARE_reference_domain_required')
    gt = _lifecycle_provider().build_software_interval_labels(copy.deepcopy(lifecycle_journal))
    need(gt['reference_clock_id'] == config['reference_clock_id'], 'GT_source_reference_clock_join_unconfigured_or_mismatched')
    need(_text(component_id) and _text(dependency_group_id) and split in SPLITS,
         'component_group_and_split_registration_required')
    prefixes = list(prefixes)
    need(prefixes and len(prefixes) <= 4096, 'bounded_original_native_prefix_inventory_required')
    observer = provider.NativeV3AsOfAdmission(enrollment)
    known, prefix_refs, last = [], [], None
    for prefix in prefixes:
        need(type(prefix) is dict and set(prefix) == {'batch', 'software_consumer_available_epoch'},
             'closed_SOFTWARE_native_prefix_and_handoff_required')
        batch = prefix['batch']
        need(type(batch) is provider.VerifiedNativeV3Series, 'genuine_original_V3_batch_not_JSON_G_or_K_required')
        available = _epoch(prefix['software_consumer_available_epoch'])
        need(last is None or available > last, 'simulated_consumer_prefix_clock_must_advance')
        record = batch.authorized_record()
        need(available >= record['complete_epoch'], 'whole_native_prefix_not_available_at_simulated_handoff')
        admitted = observer.ingest(batch, admitted_at_epoch=available)
        for admission in admitted:
            value = admission.authorized_record()
            identity = native_v3_identity(provider, admission)
            known.append((available, identity, value))
        prefix_refs.append({'batch_canonical_sha256':sha(record), 'input_inventory_sha256':record['input_inventory_sha256'],
            'software_consumer_available_epoch':available})
        last = available
    qualities, contexts = source_quality_by_tick or {}, security_context_by_tick or {}
    need(type(qualities) is dict and type(contexts) is dict, 'separate_per_tick_quality_and_context_required')
    ticks = {row['tick_id'] for row in gt['labels']}
    need(set(qualities) <= ticks and set(contexts) <= ticks, 'quality_or_context_for_unregistered_tick')
    rows = []
    for label in gt['labels']:
        tid, tick, ident = label['tick_id'], label['scheduled_decision_epoch'], label['identity']
        # A late proof or an identity supplied by GT cannot backdate source input.
        own = [record for available, identity, record in known if available < tick and identity == ident]
        X = _native_features(own, tick)
        quality = qualities.get(tid)
        eligible, gaps = False, ['SOFTWARE_source_quality_unconfigured']
        if quality is not None:
            need(type(quality) is dict and set(quality) == {'kind', 'software_known_at_epoch', 'eligible', 'gap_reasons'}
                 and quality['kind'] == 'SOFTWARE_source_quality_fixture_v1'
                 and type(quality['eligible']) is bool and type(quality['gap_reasons']) is list
                 and all(_text(s) for s in quality['gap_reasons']), 'explicit_SOFTWARE_source_quality_fixture_required')
            quality_known = _epoch(quality['software_known_at_epoch'])
            if quality_known < tick:
                eligible, gaps = quality['eligible'], copy.deepcopy(quality['gap_reasons'])
            else:
                gaps = ['source_quality_not_known_strictly_before_original_tick']
        if not own:
            eligible = False
            gaps.append('matching_source_identity_or_positive_prefix_not_yet_known')
        unresolved = any(value is None for value in ident.values())
        if unresolved:
            eligible = False
            gaps.append('entity_SID_epoch_scope_unresolved')
            X = dict.fromkeys(NATIVE_FEATURE_NAMES)
        codes = lifecycle_journal['activity_codes']
        Y = {code:label['by_activity_code'][code]['value'] for code in codes}
        rows.append({'tick_id':tid, 'reference_epoch':tick, 'identity':ident, 'component_id':component_id,
            'dependency_group_id':dependency_group_id, 'source_family':'native_v3', 'split':split,
            'X':X, 'availability':{name:value is not None for name,value in X.items()},
            'Y':Y, 'm_GT':{code:value is not None for code,value in Y.items()},
            'source_eligible':eligible, 'source_gaps':list(dict.fromkeys(gaps)),
            'security_context':copy.deepcopy(contexts.get(tid, {}))})
    checked = build_software_numerical_fixture(rows=rows, feature_names=NATIVE_FEATURE_NAMES,
        codes=lifecycle_journal['activity_codes'], feature_schema_id=NATIVE_FEATURE_SCHEMA,
        source_contract_version=NATIVE_SOURCE_CONTRACT, target_contract_version=TARGET_CONTRACT,
        provenance={'kind':'SOFTWARE_genuine_native_V3_plus_independent_fixture_GT',
            'native_evidence_sha256':_EVIDENCE_SHA, 'lifecycle_builder_sha256':_LABELS_SHA,
            'enrollment_canonical_sha256':sha(enrolled), 'original_prefixes':prefix_refs,
            'lifecycle_journal_canonical_sha256':gt['journal_canonical_sha256'],
            'registered_tick_count':gt['denominator_registered_ticks'],
            'component_reference_intervals':{component_id:[
                lifecycle_journal['roster']['registered_horizon']['lower_epoch'],
                lifecycle_journal['roster']['registered_horizon']['upper_epoch']]},
            'reference_clock_id':gt['reference_clock_id'],
            'GT_reasons_by_tick':{r['tick_id']:{c:v['reason'] for c,v in r['by_activity_code'].items()} for r in gt['labels']}}).record()
    checked.update(origin='SOFTWARE_original_native_V3_factories_retrospective_prefix_simulation',
        inference_mode='SOFTWARE_RETROSPECTIVE_PREFIX_REPLAY_NOT_ACTUAL_ONLINE_DELIVERY',
        source_quality_authority='explicit_SOFTWARE_fixture_NOT_actual_G_K_quality',
        original_registered_ticks_retained=True, W_full_dictionary_approved=False)
    return WorkflowDevDatasetV5(checked, _authority=_TOKEN)


def build_actual_native_v3_dataset(*args, **kwargs):
    raise DatasetContractError('ACTUAL_W5_NATIVE_V3_CONSUMER_AVAILABILITY_GT_CLOCK_JOIN_UNCONFIGURED')
