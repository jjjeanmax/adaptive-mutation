"""Bounded irregular native acquisition over the frozen genuine I factories.

J changes scheduling/accounting, not the reader, transport, positive evidence,
first-receipt/clock custody, client, resource bounds or statistical support.
Late positive results retain actual times. Expired nominal opportunities are
missing, never catch-up queries or q0. A missing final opportunity is PARTIAL,
not an invented source horizon. Import is offline and performs no host action.
"""
from __future__ import annotations
import ast
import copy
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path

import native_development_collection_v4i as parent

PARENT_I_SHA = '205967271e4026be4111446225c51765050128a66a4d646eb7131a3bba2d021e'
HERE = Path(__file__).resolve().parent
require, canonical, sha, _json = parent.require, parent.canonical, parent.sha, parent._json
ASSETS = parent.ASSETS
layout, previous, retention = parent.layout, parent.previous, parent.retention
ThreadPoolExecutor = parent.ThreadPoolExecutor
COMPLETE = 'complete_native_V4j_bounded_irregular_workers_exited_pending_independent_verification'
PARTIAL = 'partial_native_V4j_end_horizon_missing_workers_exited_not_full_admitted'


def _parent_source():
    path = Path(parent.__file__).resolve()
    require(path == HERE/'native_development_collection_v4i.py' and sha(path.read_bytes()) == PARENT_I_SHA,
            'frozen_I_parent_changed_J_requires_new_review')
    return path.read_text(encoding='utf-8')


def _function(name):
    source = _parent_source()
    node = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == name)
    return ast.get_source_segment(source, node)


def _changed(source, changes):
    """Closed reversible transformations; original I remains byte-identical."""
    result = source
    for old, new, count in changes:
        require(result.count(old) == count, 'J_exact_parent_boundary_missing:'+old[:80])
        result = result.replace(old, new)
    inverse = result
    for old, new, _ in reversed(changes):
        inverse = inverse.replace(new, old)
    require(inverse == source, 'J_undeclared_parent_source_change')
    ast.parse(result)
    return result


@dataclass(frozen=True)
class NativeCollectionPolicyV4j(parent.NativeCollectionPolicyV4i):
    kind: str = 'prospective_native_bounded_irregular_collection_v4j'
    parent_I_collector_sha256: str = PARENT_I_SHA
    query_count_semantics: str = 'capacity_ceiling_actual_dense_count_recorded_separately'
    schedule_semantics: str = 'nominal2s_opportunities_skip_expired_no_retry_no_catchup'
    late_success_semantics: str = 'retain_original_positive_proof_with_actual_receipt_availability'
    terminal_skip_semantics: str = 'PARTIAL_not_actual_final_source_horizon'
    nominal_dispatch_semantics: str = 'timely_atomic_pair_submission_not_actual_worker_start'
    late_worker_start_semantics: str = 'retain_actual_start_quality_flag_no_single_asset_cancellation'
    quality_availability_semantics: str = 'frozen_pair_ledger_snapshot_available_after_actual_FIFO_durability'


NativeCollectionConfigV4j = parent.NativeCollectionConfigV4i
NativeCollectionOutcomeV4j = parent.NativeCollectionOutcomeV4i


class OpportunityLedgerV4j:
    """One paired opportunity grid, distinct from dense actual query IDs."""
    def __init__(self, anchor=None):
        self.anchor = anchor
        self.records = []

    def start(self, anchor):
        require(self.anchor is None and type(anchor) in (int, float) and math.isfinite(anchor), 'J_one_actual_anchor_required')
        self.anchor = anchor

    def claim(self, slot, now, actual_query_index):
        require(type(slot) is int and slot == len(self.records) and 0 <= slot < 21
                and self.anchor is not None and type(now) in (int, float) and math.isfinite(now),
                'J_monotone_original_opportunity_required')
        due = self.anchor+2*slot
        require(now >= due, 'J_opportunity_cannot_dispatch_before_nominal_due')
        row = {'planned_slot_index': slot, 'due_monotonic_seconds': due,
               'decision_monotonic_seconds': now, 'actual_query_index': None}
        if now > due+.25:
            row.update(status='skipped_expired_opportunity', reason='previous_query_or_retention_handoff_occupied_slot')
            self.records.append(row)
            return False
        require(type(actual_query_index) is int and actual_query_index == 1+sum(r['status']=='dispatched' for r in self.records),
                'J_dense_actual_query_index_must_not_equal_planned_slot_by_assumption')
        row.update(status='dispatched', reason=None, actual_query_index=actual_query_index)
        self.records.append(row)
        return True

    def finish(self):
        while len(self.records) < 21:
            slot = len(self.records)
            self.records.append({'planned_slot_index': slot,
                'due_monotonic_seconds': None if self.anchor is None else self.anchor+2*slot,
                'decision_monotonic_seconds': None, 'actual_query_index': None,
                'status': 'not_attempted_after_HARD_HOLD', 'reason': 'acquisition_did_not_reach_opportunity'})
        return list(self.records)


def _providers():
    _parent_source()
    return parent._providers()


def _verified_worker_exits(directory, expected_workers, expected_queries=None):
    if expected_queries is None:
        expected_queries = json.loads((Path(directory)/'attempt-accounting.json').read_bytes())['actual_query_count_per_asset']
    require(type(expected_queries) is int and 3 <= expected_queries <= 22, 'J_actual_bounded_query_count_required')
    # The original worker identity, actual SSH exit, stdout/stderr and query
    # count proofs are retained. Only the prospective exact count is variable.
    source = _changed(_function('_verified_worker_exits'), [
        ('def _verified_worker_exits(directory,expected_workers):', 'def check(directory,expected_workers):', 1),
        ("value['queries']==22", "value['queries']==EXPECTED_J_ACTUAL_QUERIES", 1)])
    scope = dict(parent.__dict__, EXPECTED_J_ACTUAL_QUERIES=expected_queries)
    exec(compile(source, '<J_same_actual_worker_exit_proof>', 'exec'), scope)
    return scope['check'](directory, expected_workers)


def _source_budget(origin, schedule, attempts, policy, drain_finished_reference_epoch):
    require(type(drain_finished_reference_epoch) in (int, float) and math.isfinite(drain_finished_reference_epoch),
            'J_actual_writer_drain_time_required')
    captured = [a for a in attempts if a.get('status') == 'captured']
    require(captured and all(a['full_pair_finished_reference_epoch'] <= drain_finished_reference_epoch for a in captured),
            'J_drain_cannot_precede_actual_pair_durability')
    margin = policy.source_epoch_max_seconds-(drain_finished_reference_epoch-origin)
    require(margin >= policy.minimum_source_tail_margin_seconds,
            'J_unchanged_source_epoch_or_tail_margin_exceeded')
    final = [a for a in captured if a['phase']=='active' and a['active_index']==20]
    complete = len(final)==2 and {a['asset_id'] for a in final}==set(ASSETS)
    tail = drain_finished_reference_epoch-schedule['actual_last_scheduled_capture_epoch']
    if complete:
        require(0 <= tail <= policy.reserved_final_poll_and_clock_seconds,
                'J_actual_final_poll_clock_or_metadata_consumed_source_margin')
    else:
        require(tail <= policy.reserved_final_poll_and_clock_seconds, 'J_partial_drain_exceeded_source_tail')
    return {'kind':'actual_completed_V4j_source_budget', 'source_origin_epoch':origin,
        'metadata_writer_drain_finished_reference_epoch':drain_finished_reference_epoch,
        'actual_source_margin_seconds':margin, 'full_metadata_drain_tail_seconds':tail,
        'final_planned_opportunity_actually_captured':complete,
        'nominal_final_due_is_not_source_evidence':True,
        'end_horizon_status':'observed_final_opportunity' if complete else 'missing_final_opportunity_PARTIAL',
        'last_actual_source_pair_received_reference_epoch':max(a['source_pair_received_reference_epoch'] for a in captured),
        'last_actual_source_query_and_clock_completion_epoch':max(a['finished_reference_epoch'] for a in captured),
        'actual_positive_proof_times_not_rewritten':True,
        'source_budget_excludes_later_client_drain_worker_close_and_offline_verification':True}


def _verify_opportunities(schedule, attempts, account):
    records = account['opportunities']
    count = account['actual_query_count_per_asset']
    require(type(count) is int and 3 <= count <= 22 and len(records)==21,
            'J_complete_opportunity_accounting_and_actual_count_required')
    require(type(schedule['monotonic_anchor_seconds'])in(int,float) and math.isfinite(schedule['monotonic_anchor_seconds']),
            'J_finite_actual_monotonic_anchor_required')
    dense = 1
    previous_decision = schedule['monotonic_anchor_seconds']
    for slot, row in enumerate(records):
        require(set(row)=={'planned_slot_index','due_monotonic_seconds','decision_monotonic_seconds','actual_query_index','status','reason'}
                and type(row['planned_slot_index']) is int and row['planned_slot_index']==slot
                and row['due_monotonic_seconds']==schedule['monotonic_anchor_seconds']+2*slot,
                'J_original_planned_slot_grid_required')
        now = row['decision_monotonic_seconds'];due = row['due_monotonic_seconds']
        require(type(now) in (int,float) and math.isfinite(now) and now>=previous_decision, 'J_actual_monotone_opportunity_decision_time_required')
        previous_decision=now
        if row['status']=='skipped_expired_opportunity':
            require(row['actual_query_index'] is None and now>due+.25
                    and row['reason']=='previous_query_or_retention_handoff_occupied_slot', 'J_skip_cannot_invent_query_or_benign_observation')
        else:
            require(row['status']=='dispatched' and type(row['actual_query_index'])is int and row['actual_query_index']==dense and row['reason'] is None
                    and due<=now<=due+.25, 'J_no_late_catchup_or_retry_query_allowed')
            pair=[a for a in attempts if a['query_index']==dense]
            require(len(pair)==2 and {a['asset_id'] for a in pair}==set(ASSETS)
                    and all(a['active_index']==slot and a['phase']=='active' and a['status']=='captured'
                        and a['operator_submission_monotonic_seconds']==now
                        and now<=a['dispatch_monotonic_seconds']
                        and a['late_worker_start']is(a['dispatch_monotonic_seconds']>due+.25) for a in pair),
                    'J_actual_dense_query_and_original_slot_binding_required')
            prior=[a for a in attempts if a['query_index']==dense-1]
            require(len(prior)==2 and now>=max(a['source_pair_received_monotonic_seconds']for a in prior)
                and min(a['dispatch_monotonic_seconds']for a in pair)>=
                    max(a['source_query_clock_finished_monotonic_seconds']for a in prior),
                'J_next_pair_cannot_overlap_either_previous_asset_query_or_clock')
            deadline = schedule['monotonic_anchor_seconds']+(2*(slot+1)+.25 if slot<20 else 40+3.5)
            late=max(a['source_pair_received_monotonic_seconds'] for a in pair)>deadline
            require(all(a['late_successful_pair'] is late and a['planned_next_handoff_deadline_monotonic_seconds']==deadline for a in pair),
                    'J_late_success_quality_flag_must_match_actual_first_receipts')
            dense+=1
    require(dense==count and records[0]['status']=='dispatched', 'J_bootstrap_first_active_and_dense_count_required')
    expected={(a,'bootstrap',None,0) for a in ASSETS}|{
        (a,'active',r['planned_slot_index'],r['actual_query_index']) for r in records if r['status']=='dispatched' for a in ASSETS}
    require(len(attempts)==2*count and {(a['asset_id'],a['phase'],a['active_index'],a['query_index']) for a in attempts}==expected
            and all(a['status']=='captured' for a in attempts), 'J_actual_pairs_only_no_synthetic_missing_observations')
    return count


def _quality(opportunities, attempts):
    return {'kind':'actual_V4j_opportunity_quality_NOT_state_or_absence',
        'opportunity_accounting_complete':len(opportunities)==21 and all(r['status']in('dispatched','skipped_expired_opportunity') for r in opportunities),
        'all_nominal_active_slots_observed':len(opportunities)==21 and all(r['status']=='dispatched' for r in opportunities),
        'nominal_active_opportunities':21,
        'dispatched_active_opportunities':sum(r['status']=='dispatched' for r in opportunities),
        'skipped_active_opportunities':sum(r['status']=='skipped_expired_opportunity' for r in opportunities),
        'not_attempted_after_HARD_HOLD':sum(r['status']=='not_attempted_after_HARD_HOLD' for r in opportunities),
        'late_successful_actual_pairs':len({a['query_index'] for a in attempts if a.get('late_successful_pair') is True}),
        'late_worker_start_actual_asset_queries':sum(a.get('late_worker_start') is True for a in attempts),
        'missing_is_not_q0':True,'missing_slots_are_not_interpolated':True,
        'later_prefix_proof_available_only_at_its_actual_receipts':True,
        'independent_component_or_state_support_minima_changed':False}


def _build():
    namespace = dict(parent.__dict__)
    namespace.update(globals())
    # Same D client READY/barrier/horizon checks, explicitly named J.
    release_source = _parent_source()
    cls=next(n for n in ast.parse(release_source).body if isinstance(n,ast.ClassDef) and n.name=='_OwnedClient')
    release=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='release')
    text=ast.get_source_segment(release_source,release)
    text=_changed(text,[("'actual_V4i_pre_release_control_budget'","'actual_V4j_pre_release_control_budget'",1),
                        ("explicit_collection_version='V4i'","explicit_collection_version='V4j'",1)])
    exec(compile(text,'<same_client_phase_guards_J_name>','exec'),namespace)
    class Owned(parent._OwnedClient): pass
    Owned.release=namespace['release'];namespace['_OwnedClient']=Owned

    collect = _function('collect_native_development_v4i')
    changes = [
        ('collect_native_development_v4i(', 'collect_native_development_v4j(',1),
        ('NativeCollectionPolicyV4i.from_bytes(', 'NativeCollectionPolicyV4j.from_bytes(',1),
        ('NativeCollectionOutcomeV4i(', 'NativeCollectionOutcomeV4j(',1),
        ('    first_active_dispatch={a:threading.Event()for a in ASSETS}',
         '    first_active_dispatch={a:threading.Event()for a in ASSETS}\n    opportunities=OpportunityLedgerV4j();actual_queries=0',1),
        ('    def dispatch(query_index,phase,active_index=None):\n        jobs=[]',
         '    def dispatch(query_index,phase,active_index=None):\n        nonlocal actual_queries\n        require(query_index==actual_queries and actual_queries<22,"J_dense_actual_query_capacity_required")\n        actual_queries+=1\n        jobs=[]',1),
    ]
    before = """        if query==0:deadline=source_origin_monotonic+policy.maximum_origin_to_active_anchor_seconds
        else:deadline=schedule['monotonic_anchor_seconds']+(offsets[query]if query<21 else offsets[-1]+policy.reserved_final_poll_and_clock_seconds)
        if 0<query<21:deadline+=policy.maximum_start_jitter_seconds
        if 0<query<21:
            require(received_mono<=deadline,'I_fixed_active_cadence_overrun_no_catchup')
        elif query==21:
            require(received_mono<=deadline,'I_actual_final_poll_or_clock_consumed_reserved_source_margin')"""
    after = """        if query==0:deadline=source_origin_monotonic+policy.maximum_origin_to_active_anchor_seconds
        else:
            slot=results[0][0]['active_index']
            handoff=schedule['monotonic_anchor_seconds']+(2*(slot+1)+.25 if slot<20 else 40+3.5)
            for item,_ in results:
                item['late_successful_pair']=received_mono>handoff
                item['planned_next_handoff_deadline_monotonic_seconds']=handoff
            deadline=schedule['monotonic_anchor_seconds']+40+policy.reserved_final_poll_and_clock_seconds
            require(received_mono<=deadline,'J_actual_source_completion_exceeded_unchanged_final_deadline')"""
    changes.append((before,after,1))
    changes += [
        ("'source_pair_received_reference_epoch':received,'source_pair_received_monotonic_seconds':received_mono},\n            deadline_monotonic=deadline)",
         "'source_pair_received_reference_epoch':received,'source_pair_received_monotonic_seconds':received_mono,'opportunities_snapshot':copy.deepcopy(opportunities.records)},\n            deadline_monotonic=deadline)",1),
        ("'before_retention_receipt_write_reference_epoch':wall_ns()/1e9})",
         "'before_retention_receipt_write_reference_epoch':wall_ns()/1e9,'opportunities_snapshot':pair['opportunities_snapshot'],'opportunities_snapshot_sha256':sha(canonical(pair['opportunities_snapshot']))})",1),
    ]
    changes.append(("                require(0<=jitter<=policy.maximum_start_jitter_seconds,'I_fixed_active_cadence_overrun_no_catchup')",
        "                claim=opportunities.records[active_index]\n                require(claim['status']=='dispatched'and claim['actual_query_index']==query_index and 0<=claim['decision_monotonic_seconds']-claim['due_monotonic_seconds']<=policy.maximum_start_jitter_seconds and dispatch_time>=claim['decision_monotonic_seconds'] and jitter>=0,'J_actual_worker_start_must_bind_one_timely_committed_pair')\n                item['operator_submission_monotonic_seconds']=claim['decision_monotonic_seconds']\n                item['late_worker_start']=jitter>policy.maximum_start_jitter_seconds",1))
    changes += [
        ("        source_jobs=dispatch(1,'active',0)",
         "        opportunities.start(anchor);require(opportunities.claim(0,perf_counter(),1),'J_first_active_opportunity_required')\n        source_jobs=dispatch(1,'active',0)",1),
        ("all(event.wait(policy.maximum_start_jitter_seconds)for event in first_active_dispatch.values())and\n            perf_counter()-anchor<=policy.maximum_start_jitter_seconds",
         "all(event.wait(policy.client_launch_budget_seconds)for event in first_active_dispatch.values())and\n            perf_counter()-anchor<=policy.client_launch_budget_seconds",1),
        ("            require(perf_counter()-due<=policy.maximum_start_jitter_seconds,'I_fixed_active_cadence_overrun_no_catchup')\n            source_jobs=dispatch(active_index+1,'active',active_index)",
         "            if not opportunities.claim(active_index,perf_counter(),actual_queries):continue\n            require(writer.snapshot()['failure']is None,'J_metadata_failure_is_HARD_HOLD')\n            source_jobs=dispatch(actual_queries,'active',active_index)",1),
        ("writer_state['completed_queries']==list(range(22))", "writer_state['completed_queries']==list(range(actual_queries))",1),
        ("_verified_worker_exits(directory,transport_profile['actual_workers'])", "_verified_worker_exits(directory,transport_profile['actual_workers'],actual_queries)",1),
        ('        status=COMPLETE', "        status=COMPLETE if _source_budget(source_origin,schedule,attempts,policy,drain_finished)['final_planned_opportunity_actually_captured'] else PARTIAL",1),
        ('        for query_index in range(22):', '        for query_index in range(actual_queries):',1),
        ("        _json(directory/'attempt-accounting.json',{'attempts':attempts,'bootstrap_queries_per_asset':1,'active_poll_count':21,",
         "        opportunity_rows=opportunities.finish()\n        _json(directory/'source-quality.json',_quality(opportunity_rows,attempts))\n        _json(directory/'attempt-accounting.json',{'attempts':attempts,'opportunities':opportunity_rows,'actual_query_count_per_asset':actual_queries,'bootstrap_queries_per_asset':1,'active_poll_count':21,",1),
        ("'estimator_accuracy_or_GT_measured':False,'historical_attempts_modified':False}",
         "'estimator_accuracy_or_GT_measured':False,'historical_attempts_modified':False,'source_opportunity_accounting_complete':_quality(opportunity_rows,attempts)['opportunity_accounting_complete'],'all_nominal_active_slots_observed':_quality(opportunity_rows,attempts)['all_nominal_active_slots_observed'],'formal_capture_authorized':False,'quality_projection_status':'engineering_only_pending_J_prefix_quality_projection_qualification'}",1),
    ]
    collect = _changed(collect,changes)
    # Version names do not change a source operation, proof schema or timestamp.
    collect = collect.replace('V4i','V4j').replace('native-I-owned','native-J-owned')
    # The unchanged capsule adapter is a proof implementation, not a version
    # label; it must retain its original class and byte pin.
    require(collect.count('clock_adapter.CapsuleFIFOClockV4j(')==1,'J_original_capsule_factory_boundary_required')
    collect=collect.replace('clock_adapter.CapsuleFIFOClockV4j(','clock_adapter.CapsuleFIFOClockV4i(')
    exec(compile(collect,'<J_closed_I_collector_scheduling_delta>','exec'),namespace)

    # Retain all original custody/clock/FIFO chronology checks with actual N.
    for name in ('_verify_pair_retention','_verify_retention_writer'):
        text=_function(name)
        count=text.count('range(22)');text=_changed(text,[('range(22)','range(J_ACTUAL_QUERIES)',count)])
        if name=='_verify_retention_writer':
            old="""        deadline=(origin['monotonic_seconds']+14 if query==0 else schedule['monotonic_anchor_seconds']+
            (2*query+.25 if query<21 else 40+3.5))"""
            new="""        deadline=(origin['monotonic_seconds']+14 if query==0 else schedule['monotonic_anchor_seconds']+40+3.5)"""
            text=_changed(text,[(old,new,1)])
        else:
            text += """
    ledger=json.loads((directory/'attempt-accounting.json').read_bytes())['opportunities']
    for query in range(J_ACTUAL_QUERIES):
        pair=[v for v in attempts if v['query_index']==query]
        expected_snapshot=[]if query==0 else ledger[:pair[0]['active_index']+1]
        value=json.loads((directory/f'pair-{query:03d}-retention.json').read_bytes())
        require(value['opportunities_snapshot']==expected_snapshot and value['opportunities_snapshot_sha256']==sha(canonical(expected_snapshot)),
            'J_prefix_quality_must_freeze_only_known_opportunities_before_its_actual_FIFO_callback')
"""
        exec(compile(text,'<J_actual_dense_pairs_same_custody_'+name+'>','exec'),namespace)

    verify=_function('verify_native_development_collection_v4i')
    before="""    require(len(attempts)==44 and account['clock_capsules']=={a:23 for a in ASSETS}and account['release_control_resolved']is True,
        'full_I_bootstrap_active_accounting_required')
    expected={(a,'bootstrap',None,0)for a in ASSETS}|{(a,'active',i,i+1)for a in ASSETS for i in range(21)}
    require({(a['asset_id'],a['phase'],a['active_index'],a['query_index'])for a in attempts}==expected and
        all(a['status']=='captured'for a in attempts),'all_real_I_queries_required')"""
    after="""    require(account['release_control_resolved']is True,'J_actual_START_resolution_required')
    schedule=json.loads((directory/'active-schedule.json').read_bytes())
    actual_queries=_verify_opportunities(schedule,attempts,account)
    require(account['clock_capsules']=={a:actual_queries+1 for a in ASSETS},'J_only_actual_clock_capsules_required')
    globals()['J_ACTUAL_QUERIES']=actual_queries"""
    changes=[('verify_native_development_collection_v4i(', 'verify_native_development_collection_v4j(',1),
             ('NativeCollectionPolicyV4i.from_bytes(', 'NativeCollectionPolicyV4j.from_bytes(',1),(before,after,1),
             ('range(23)', 'range(actual_queries+1)',1),
             ('layout.validate_locations(directory,locations,files)', 'layout.validate_locations(directory,locations,files,queries_per_asset=actual_queries)',1),
             ("    _source_budget(origin,schedule,attempts,policy,account['retention_drain_finished_reference_epoch'])",
              "    require(_source_budget(origin,schedule,attempts,policy,account['retention_drain_finished_reference_epoch'])['final_planned_opportunity_actually_captured'],'J_PARTIAL_end_horizon_is_not_full_admitted')\n    require(json.loads((directory/'source-quality.json').read_bytes())==_quality(account['opportunities'],attempts),'J_quality_must_equal_original_opportunity_and_receipt_accounting')",1)]
    verify=_changed(verify,changes)
    # Submission is the nominal schedule decision; actual worker-start jitter
    # is checked separately against the sealed claim ledger above.
    old="""            require(0<=jitter<=.25 and jitter==row['active_dispatch_jitter_seconds'],'fixed_I_active_cadence_required')"""
    new="""            require(0<=jitter and jitter==row['active_dispatch_jitter_seconds'],'J_actual_worker_start_time_must_not_be_backdated')"""
    verify=_changed(verify,[(old,new,1)])
    # Verification's per-call globals must not leak a count across concurrent
    # acquisitions. The public wrapper below creates an isolated namespace.
    exec(compile(verify,'<J_same_hard_factories_actual_opportunity_map>','exec'),namespace)
    return namespace


_ENGINE = _build()


def collect_native_development_v4j(*args, **kwargs):
    return _build()['collect_native_development_v4j'](*args, **kwargs)


def verify_native_development_collection_v4j(directory, **kwargs):
    """Admit only J's bounded observed-final series, never a PARTIAL horizon."""
    namespace=_build()
    # Rebind the two dynamically counted helper functions to this call's scope.
    return namespace['verify_native_development_collection_v4j'](directory,**kwargs)
