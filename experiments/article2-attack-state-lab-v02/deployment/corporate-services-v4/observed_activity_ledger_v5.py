"""Role-invariant historical positive facts, not current workflow state.

Only genuine API-G/native-K quality capabilities and their original enrollments
can enter.  This first boundary conservatively makes the entire verified batch
known at a newly sampled receiver time.  It never reconstructs earlier prefix
availability from timestamps alone.  No source, oracle, model or actor runs here.
"""
from __future__ import annotations
import ctypes
import hashlib
import importlib
import json
import math
import os
from pathlib import Path
import re
import sys
import time

LAB = Path(__file__).resolve().parents[2]
OPERATOR = LAB/'deployment/eve-ng-operator'
for path in (OPERATOR, LAB/'deployment/corporate-services-v4'):
    if str(path) not in sys.path: sys.path.insert(0, str(path))
PINS = {
    'api_source_opportunity_quality_v4g': 'cb7b5b3a69a3395241aae917685c96184a9f8e81d3e56cde78467670cc1e0018',
    'source_opportunity_quality_v4k': '0552b3611260229b8f4ae9d561cd3f0e744a1d2492bfe79b2a871f33e8018411',
    'api_development_collection_v4g': 'b14889349a1a280e981d08ad137ab6c37bca888aee924176c3f4315ca2f7f512',
}
API_PROVIDER_SHA = 'b4447a91f178ab44e083778a9c8f29081efce5d02900508fde926fa0e98b8a72'
NATIVE_PROVIDER_SHA = '68aa3176787eac78cd5cdc9c19da00e6c8a8aefee96a9dc4456ce59f34488286'
REFERENCE_CLOCK_ID = 'Windows-GetSystemTimePreciseAsFileTime-DEV-V4'
MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_TOKEN = object()
IDENTITY_FIELDS = ('source_family', 'public_entity_id', 'server_session_id',
    'target_scope_id', 'session_source_epoch', 'run_id', 'reference_clock_id', 'run_origin_epoch')

def need(value, reason):
    if not value: raise ValueError(reason)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def sha(value): return hashlib.sha256(value).hexdigest()

def epoch(value):
    need(type(value) in (int, float) and math.isfinite(value) and value >= 0,
         'finite_nonnegative_reference_epoch_required')
    return float(value)

def _checked_module(name):
    module = importlib.import_module(name)
    path = OPERATOR/(name+'.py')
    need(Path(module.__file__).resolve() == path.resolve() and sha(path.read_bytes()) == PINS[name],
         'exact_public_source_dependency_required:'+name)
    return module

def _authorities():
    api_quality = _checked_module('api_source_opportunity_quality_v4g')
    native_quality = _checked_module('source_opportunity_quality_v4k')
    api = _checked_module('api_development_collection_v4g')._parent().api_provider()
    native = native_quality.prefix_parent.replay._native()
    for module, pin in ((api, API_PROVIDER_SHA), (native, NATIVE_PROVIDER_SHA)):
        need(sha(Path(module.__file__).read_bytes()) == pin, 'unchanged_genuine_V3_provider_required')
    return api_quality, native_quality, api, native

class _WindowsReceiverClock:
    """Same explicitly configured reference domain; no remote clock is invented."""
    __slots__ = ('reference_clock_id',)
    def __init__(self, reference_clock_id):
        need(os.name == 'nt' and reference_clock_id == REFERENCE_CLOCK_ID,
             'actual_Windows_precise_reference_domain_required')
        self.reference_clock_id = reference_clock_id
    def sample(self):
        class FileTime(ctypes.Structure):
            _fields_ = [('low', ctypes.c_uint32), ('high', ctypes.c_uint32)]
        value = FileTime()
        function = ctypes.windll.kernel32.GetSystemTimePreciseAsFileTime
        function.argtypes = [ctypes.POINTER(FileTime)]
        function(ctypes.byref(value))
        return ((value.high << 32) | value.low)/10_000_000 - 11_644_473_600

class _SoftwareFixtureClock:
    __slots__ = ('reference_clock_id', '_samples', 'software_fixture')
    def __init__(self, reference_clock_id, samples):
        self.reference_clock_id = reference_clock_id
        self._samples = iter(samples)
        self.software_fixture = True
    def sample(self): return next(self._samples)

def software_fixture_receiver_clock(reference_clock_id, *, samples):
    """Explicit SOFTWARE only: its receipt cannot claim an actual source run."""
    return _SoftwareFixtureClock(reference_clock_id, samples)

def _identity(record, family):
    return {'source_family': family, 'public_entity_id': record['public_entity_id'],
        'server_session_id': record['server_session_id'], 'target_scope_id': record['target_scope_id'],
        'session_source_epoch': record['source_epoch'],
        **{key: record[key] for key in ('run_id', 'reference_clock_id', 'run_origin_epoch')}}

def _api_mechanism(record):
    fact = record['payload']['api_fact']
    method, route, status = fact['method'], fact['route'], fact['status']
    result = {'activity_code': None, 'attempted': True, 'completed': False,
        'completion_semantics': None, 'effect_confirmed': False,
        'effect_semantics': None, 'response_delivery_proved': False,
        'unresolved_reason': None, 'computed_application_status': status,
        'server_session_identity_semantics': 'server_after_operation_SID_at_recording_not_request_start'}
    if method == 'GET' and route == '/api/session':
        result.update(activity_code='session_context_request', completed=status == 200,
            completion_semantics='application_computed_session_context' if status == 200 else None)
    elif method == 'POST' and route == '/api/login':
        auth = fact.get('authentication')
        result.update(activity_code='authentication_interaction',
            attempted=True, completed=auth is not None,
            authentication_route_request_attempted=True,
            LDAP_bind_attempt_proved=auth is not None,
            completion_semantics='verified_LDAP_bind_result' if auth is not None else None,
            authentication_result=None if auth is None else auth['result'],
            unresolved_reason='authentication_route_without_verified_LDAP_subfact' if auth is None else None)
    elif method == 'GET' and route == '/api/items':
        result.update(activity_code='object_or_service_inventory', completed=status == 200,
            completion_semantics='application_computed_owner_filtered_catalog_possibly_empty' if status == 200 else None)
    elif method == 'GET' and re.fullmatch(r'/api/items/[1-9][0-9]{0,8}', route):
        result.update(unresolved_reason='application_object_lookup_not_mapped_to_native_read_or_global_absence')
    else:
        result.update(unresolved_reason='method_route_has_no_reviewed_activity_mapping')
    return result

def _same_entity(left, right):
    return all(left[key] == right[key] for key in
        ('public_entity_id', 'server_session_id', 'target_scope_id', 'source_epoch'))

def _child_chain(record, records):
    """Use genuine context-only chain; never revive an expired history window."""
    own = [item for item in records if _same_entity(record, item)]
    opens = [item for item in own if item['record_type'] == 'activity'
        and item['payload']['native_fact']['operation'] == 'remote_session_open'
        and item['payload']['native_fact']['result'] == 'success']
    contexts = [item for item in own if item['record_type'] == 'lineage_update'
        and item['origin_attribution']['status'] == 'verified_parent_child_TLS_chain'
        and item['payload']['context_only'] is True]
    matches = []
    for opened in opens:
        fact = opened['payload']['native_fact']
        for context in contexts:
            proof = context['payload']['native_source_proof']
            if (proof.get('actual_child_connection_id') == fact.get('connection_id')
                    and context['origin_attribution'].get('actual_transport_server_session_id') == record['server_session_id']):
                matches.append((opened, context))
    need(len(matches) <= 1, 'ambiguous_genuine_child_chain_is_not_activity_support')
    if not matches: return None
    opened, context = matches[0]
    if record['record_type'] == 'activity':
        fact = record['payload']['native_fact']
        start = opened['payload']['native_fact']
        if not (fact.get('process_ref') == start.get('process_ref') and
                record['occurred_epoch'] >= opened['occurred_epoch'] and
                record['payload']['native_source_proof'].get('actual_worker_sequence', -1) >=
                opened['payload']['native_source_proof']['actual_worker_sequence']):
            return None
    return opened, context

def _native_mechanism(record, records):
    if record['record_type'] == 'lineage_update': return None, ()
    fact = record['payload']['native_fact']; operation = fact['operation']
    success = fact['result'] == 'success'
    result = {'activity_code': None, 'attempted': True, 'completed': success,
        'completion_semantics': 'kernel_and_producer_verified_bounded_operation' if success else None,
        'effect_confirmed': False, 'effect_semantics': None,
        'remote_delivery_proved': False, 'unresolved_reason': None,
        'source_operation': operation, 'source_result': fact['result']}
    support = ()
    if operation in ('remote_authentication', 'session_open'):
        result.update(activity_code='authentication_interaction' if operation == 'remote_authentication'
            else 'session_context_request', effect_confirmed=success,
            effect_semantics='source_TLS_session_operation' if success else None)
    elif operation in ('remote_session_open', 'discovery_action', 'collection_action'):
        chain = _child_chain(record, records)
        is_child = fact['asset_id'] == 'INTERNAL'
        if is_child and chain is None:
            result.update(unresolved_reason='own_child_open_and_genuine_parent_child_context_required')
        else:
            if chain is not None: support = tuple(chain)
            result.update(activity_code={'remote_session_open':'linked_remote_session_activity',
                'discovery_action':'object_or_service_inventory', 'collection_action':'local_object_read'}[operation],
                effect_confirmed=success, effect_semantics={
                    'remote_session_open':'observed_linked_TLS_child_session_open_not_compromise',
                    'discovery_action':'bounded_source_inventory_effect_not_recon_intent',
                    'collection_action':'bounded_local_fixture_read_not_exfiltration'}[operation] if success else None)
    else:
        result.update(unresolved_reason='positive_native_operation_without_reviewed_activity_mapping')
    return result, support

def _map_record(record, family, records, available):
    mechanism, support = (_api_mechanism(record), ()) if family == 'api' else _native_mechanism(record, records)
    if mechanism is None: return None
    supporting = (record, *support)
    stable = {'source_family': family, 'event_id': record['event_id'],
        'mechanism': mechanism, 'support_event_ids': sorted({r['event_id'] for r in supporting})}
    return {'kind':'observed_historical_activity_fact_v5', 'fact_id':sha(canonical(stable)),
        'identity':_identity(record, family), 'source_event_id':record['event_id'],
        'occurred_interval': {'lower_epoch':record['occurred_interval_lower_epoch'],
            'upper_epoch':record['occurred_interval_upper_epoch']},
        'occurred_point_epoch':record['occurred_epoch'], 'raw_receipt_epoch':record['raw_receipt_epoch'],
        'own_proof_complete_epoch':record['proof_complete_epoch'],
        'support_proof_complete_epoch':max(r['proof_complete_epoch'] for r in supporting),
        'receiver_available_upper_epoch':available, 'mechanism':mechanism,
        'support_event_ids':stable['support_event_ids'],
        'historical_fact_not_current_activity':True, 'physical_agent_or_intent_proved':False,
        'public_role_or_private_GT_used':False}

class VerifiedObservedHistoricalLedgerV5:
    __slots__ = ('_raw', '_quality', '_authority')
    def __init__(self, record, quality, *, _authority=None):
        need(_authority is _TOKEN, 'genuine_fullbatch_receiver_factory_required')
        object.__setattr__(self, '_raw', canonical(record)); object.__setattr__(self, '_quality', quality)
        object.__setattr__(self, '_authority', _TOKEN)
    def __setattr__(self, key, value): raise AttributeError('historical ledger is immutable')
    def record(self):
        need(self._authority is _TOKEN and sha(Path(__file__).read_bytes()) == MODULE_SHA,
             'ledger_implementation_or_authority_changed')
        self._quality.record()
        return json.loads(self._raw)
    def identities(self): return self.record()['observed_identities']
    def query(self, identity, *, as_of_epoch, reference_clock_id):
        value = self.record(); t = epoch(as_of_epoch)
        need(reference_clock_id == value['run']['reference_clock_id'], 'query_reference_clock_domain_differs')
        need(type(identity) is dict and set(identity) == set(IDENTITY_FIELDS)
            and canonical(identity) in [canonical(i) for i in value['observed_identities']],
            'exact_observed_entity_SID_scope_and_source_epoch_required')
        known = value['receiver_receipt']['available_upper_epoch'] < t
        facts = [f for f in value['facts'] if f['identity'] == identity] if known else []
        quality = self._quality.assess(identity, t) if known else {
            'applies':True, 'eligible':False,
            'reason':'fullbatch_quality_not_yet_received_by_this_ledger',
            'decision_epoch':t, 'missing_is_q0':False}
        return {'kind':'observed_historical_ledger_query_v5', 'identity':identity, 'as_of_epoch':t,
            'positive_historical_facts':facts, 'fullbatch_received_strictly_before_query':known,
            'source_quality':quality, 'historical_source_breaks':[
                b for b in self._quality.record()['memory_break_events'] if known and b['known_at_epoch'] < t],
            'historical_source_breaks_scope':'collection_wide_source_opportunities_not_entity_workflow_transitions',
            'state_of_observation':{'positive_fact_known':bool(facts),
                'historical_collection_gap_recorded':known and bool(value['source_quality_had_breaks']),
                'fullbatch_not_yet_known':not known,
                'source_quality_eligible_at_requested_tick':known and quality['eligible']},
            'quality_scope':'finite_original_collection_not_current_continuity',
            'absence_implies_q0':False, 'current_workflow_state':None,
            'activity_probability':None, 'activity_predictive_set':None,
            'attacker_state_Gamma':None, 'intent':'unconfigured', 'old_six_state_consumer_action':'HOLD',
            'fit_GT_or_accuracy':False}

def receive_full_collection(quality, *, enrollment, receiver_clock=None):
    """Validate genuine capability, then receive now; no old-tick proof synthesis."""
    api_quality, native_quality, api, native = _authorities()
    if type(quality) is api_quality.VerifiedAPISourceOpportunityQualityV4g:
        family, provider, observer = 'api', api, api.APIAsOfAdmissionV3
        need(type(enrollment) is api.APIAdmissionEnrollmentV3, 'matching_genuine_API_enrollment_required')
    elif type(quality) is native_quality.VerifiedSourceOpportunityQualityV4k:
        family, provider, observer = 'native_delegated', native, native.NativeV3AsOfAdmission
        need(type(enrollment) is native.NativeV3Enrollment, 'matching_genuine_native_enrollment_required')
    else:
        raise ValueError('exact_genuine_API_G_or_native_K_quality_capability_required_not_JSON_or_J')
    q = quality.record(); batch = quality.batch(); original = batch.authorized_record()
    clock_id = q['run']['reference_clock_id']
    if receiver_clock is None: receiver_clock = _WindowsReceiverClock(clock_id)
    need(type(receiver_clock) in (_WindowsReceiverClock, _SoftwareFixtureClock)
        and receiver_clock.reference_clock_id == clock_id, 'closed_receiver_clock_in_original_reference_domain_required')
    before, before_qpc = epoch(receiver_clock.sample()), time.perf_counter_ns()
    prefixes = q['actual_prefixes'] if family == 'api' else q['actual_pairs']
    terminal = max(epoch(p['available_epoch']) for p in prefixes)
    need(before >= max(epoch(original['complete_epoch']), terminal),
         'actual_receiver_precedes_fullbatch_proof_or_terminal_durable_handoff_NO_future_bump')
    admitted = observer(enrollment).ingest(batch, admitted_at_epoch=before)
    records = [item.authorized_record() for item in admitted]
    run = q['run']
    need(all(all(r[k] == run[k] for k in run) for r in records), 'genuine_batch_clock_or_run_differs')
    # Build once before the upper receipt sample.  Availability is never refreshed
    # when the immutable historical ledger is queried again.
    facts = [f for r in records if (f := _map_record(r, family, records, None)) is not None]
    after, after_qpc = epoch(receiver_clock.sample()), time.perf_counter_ns()
    need(after >= before and after_qpc >= before_qpc, 'receiver_clock_regression')
    if type(receiver_clock) is _WindowsReceiverClock:
        need(abs((after-before)-(after_qpc-before_qpc)/1e9) <= .05,
             'receiver_reference_clock_step_during_local_admission')
    for fact in facts: fact['receiver_available_upper_epoch'] = after
    identities = {_identity(r, family)['public_entity_id']+'|'+sha(canonical(_identity(r, family))):
        _identity(r, family) for r in records}
    result = {'kind':'verified_observed_historical_activity_ledger_v5', 'module_sha256':MODULE_SHA,
        'source_family':family, 'run':run, 'original_profile_sha256':original['profile_sha256'],
        'source_quality_canonical_sha256':sha(canonical(q)),
        'original_batch_canonical_sha256':sha(canonical(original)),
        'receiver_receipt':{'reference_clock_id':clock_id, 'before_epoch':before,
            'available_upper_epoch':after, 'qpc_duration_ns':after_qpc-before_qpc,
            'clock_binding':'same_configured_local_reference_domain_not_new_independent_clock_capsule',
            'software_fixture':type(receiver_clock) is _SoftwareFixtureClock},
        'terminal_original_durable_handoff_epoch':terminal,
        'source_quality_had_breaks':bool(q['memory_break_events']),
        'observed_identities':sorted(identities.values(), key=canonical), 'facts':facts,
        'context_only_event_ids':[r['event_id'] for r in records if r['record_type'] == 'lineage_update'],
        'availability_policy':'fullbatch_known_at_actual_receiver_only_no_perprefix_historical_projection',
        'historical_facts_not_current_activity_or_workflow_state':True,
        'physical_agent_or_intent_proved':False, 'policy_or_private_role_used_as_activity_label':False,
        'live_delivery_or_latency_qualified':False, 'formal_capture_authorized':False,
        'model_fit_GT_or_accuracy_measured':False}
    return VerifiedObservedHistoricalLedgerV5(result, quality, _authority=_TOKEN)
