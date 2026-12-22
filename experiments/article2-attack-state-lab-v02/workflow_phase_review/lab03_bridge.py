"""Replay the scoped compatibility result through Lab03's passive diagnostic exchange."""
import sys
from pathlib import Path

from workflow_queue_lineage.method import TARGET_DEPTH
from .evaluate import binding, names, require, roster_index
from .relation import ONTOLOGY, PHASE_REQUIREMENTS, PHASES, VERSION, binding_key, natural
from .task_receiver import decision_digest
from .task_stream import WORK_VERSION
from .task_support import support_blocks
from .task_secondary import SECONDARY_INPUTS, SECONDARY_REASON
from .task_assignment import EXECUTION, execution_issuer, issuer
from .task_mandate import mandate_issuer, verify_scope
from .task_replay import QUEUE, read_observation, validate_sources


# Lab03 is a sibling experiment whose modules import one another by top-level names.
LAB03 = Path(__file__).resolve().parents[2] / 'article3-mutation-selection-lab-v03'
sys.path.insert(0, str(LAB03))
try:
    import integration_v3 as consumer
finally:
    sys.path.remove(str(LAB03))


def read_execution(key, sources, proof):
    """Parse a separate service-channel receipt on the enrolled local clock."""
    require(isinstance(proof, dict) and set(proof) == {'evidence_id', 'source_id', 'body', 'available_ns'}
            and proof['source_id'] == execution_issuer(sources), 'missing or foreign execution receipt')
    event = read_observation(key, sources, True, proof['evidence_id'], proof['source_id'],
                             proof['body'], proof['available_ns'], measured_work=True)
    require(event.kind == EXECUTION, 'expected execution receipt')
    return event


def _verified_work(key, sources, row, proofs, code, prior):
    """Reproduce a strict incident work observation without requiring a routine grant."""
    if not isinstance(proofs, (tuple, list)) or len(proofs) != 1:
        return False
    proof = proofs[0]
    if not isinstance(proof, dict) or set(proof) != {'evidence_id', 'source_id', 'body', 'available_ns'}:
        return False
    try:
        event = read_observation(key, sources, True, proof['evidence_id'], proof['source_id'],
                                 proof['body'], proof['available_ns'], measured_work=True)
        if event.kind != QUEUE or not event.census.complete or len(event.census.items) != 1:
            return False
        token, observed, initial, _ = event.census.items[0]
        claim = row['operation_binding']
        return (token == claim['operation_id'] and observed == code and initial == TARGET_DEPTH
                and row['work_evidence_ids'] == [event.evidence_id]
                and max(prior, claim['asof_ns']) <= event.start_ns == row['snapshot_ns']
                and event.available_ns < row['tick_ns'] < row['valid_until_ns'] <= event.end_ns)
    except (ValueError, KeyError, TypeError):
        return False


def diagnose_task(row, *, enrollment=None, receipt=None, now_ns=None, execution=None, scope_proofs=None):
    """Inspect a trusted paired stream decision, never grant permission to act.

    The live /2 profile fixes the ontology. Γ is not a calibrated mass set.
    No controller time, identity, resource inventory or probability is imputed.
    For serial tasks execution must come from the trusted service channel,
    independently of the observer decision and the receiver's digest.
    A scoped q0 also requires local copies of the grant, lookup and queue.
    In per-tick mode q3 and q5 require just the queue in scope_proofs.
    """
    table = consumer.hypotheses_v3
    require(row.get('type') == 'decision' and row.get('observer_profile') == WORK_VERSION
            and row.get('ontology', ONTOLOGY) == table.ONTOLOGY_VERSION == ONTOLOGY
            and table.STATES == PHASES, 'unsupported task ontology or profile')
    key = binding(row, task_bound=True)
    phases, context = row.get('phases'), row.get('context_only_phases')
    require(names(phases) and phases and names(context) and set(phases) <= set(context) <= set(PHASES),
            'invalid paired phase sets')
    tick, issue, expiry = (row.get(k) for k in ('tick_ns', 'issued_ns', 'valid_until_ns'))
    require(natural(tick) and natural(issue) and tick <= issue, 'invalid decision clocks')
    refs = row.get('evidence_ids')
    require(names(refs), 'invalid evidence references')
    blocks = support_blocks(row)
    if ('secondary_mode' in row or 'secondary_code' in row or row.get('reason') == SECONDARY_REASON
            or (enrollment and any(SECONDARY_INPUTS.intersection(source.get('kinds', ()))
                                   for source in enrollment.get('sources', {}).values()))):
        # A passive certificate can be scored offline but may never become
        # a current state in ConsumerGuard, even for an ordinary task.
        blocks.append('passive_secondary_only')
    if enrollment and issuer(enrollment.get('sources', {})) and 'operation_binding' not in row:
        blocks.append('absent_operation_binding')
    serial = enrollment and execution_issuer(enrollment.get('sources', {}))
    if serial:
        validate_sources(enrollment['sources'], measured_work=True)
        ref = row.get('execution_evidence_id')
        claim = row.get('operation_binding')
        work, context_refs = row.get('work_evidence_ids', []), row.get('context_only_evidence_ids')
        baseline = row.get('unbound', {})
        if (not ref or ref not in refs or not names(context_refs) or ref not in context_refs
                or not isinstance(claim, dict) or ref == claim.get('evidence_id')
                or not names(work) or ref in work or not isinstance(baseline, dict)
                or not names(baseline.get('evidence_ids', [])) or ref in baseline.get('evidence_ids', [])):
            blocks.append('absent_execution_evidence')
        elif not blocks:
            proof = read_execution(key, enrollment['sources'], execution) if execution is not None else None
            if (proof is None or proof.evidence_id != ref or proof.work_token != claim['operation_id']
                    or proof.execution_version != claim['operation_version']
                    or not claim['asof_ns'] <= proof.start_ns <= proof.available_ns < tick
                    or not natural(expiry) or expiry > proof.end_ns):
                blocks.append('unverified_execution')
    mandate = enrollment and mandate_issuer(enrollment.get('sources', {}))
    if not mandate and any(k in row for k in ('mandate_status', 'mandate_evidence_ids', 'mandate_code')):
        blocks.append('missing_mandate_registration')
    elif mandate and not blocks:
        # A missed decision must not extend either the grant or the queue observation.
        prior = None
        if enrollment['sources'][mandate].get('renew_each_tick'):
            start, interval, _, _ = roster_index([enrollment], task_bound=True)[key]
            prior = -1 if tick == start + interval else tick - interval
        code = PHASE_REQUIREMENTS.get(phases[0], (None, None))[1]
        if phases == ['q0']:
            baseline_ids = row.get('unbound', {}).get('evidence_ids', [])
            if (not serial or not scope_proofs or not set(row.get('mandate_evidence_ids', [])).isdisjoint(baseline_ids)
                    or not verify_scope(key, enrollment['sources'], row, scope_proofs, previous_tick=prior)):
                blocks.append('unverified_mandate')
        elif code and prior is not None and not _verified_work(key, enrollment['sources'], row, scope_proofs, code, prior):
            blocks.append('unverified_work_renewal')
    out = dict(version='lab02.task-phase-lab03-diagnostic/1', ontology=ONTOLOGY,
               observer_profile=WORK_VERSION, template_version=table.TEMPLATE_VERSION,
               binding=list(key[:5]), task_id=key[5], tick_ns=tick, issued_ns=issue,
               valid_until_ns=expiry, received_ns=None, inspected_ns=now_ns,
               phases=list(phases), context_only_phases=list(context), evidence_ids=list(refs),
               phase_reason=row.get('reason'), task_applicability=row.get('task_applicability'),
               distribution=None, candidate_states=None, lab03_admissible=False, lab03_set_usable=False,
               blocking=blocks, diagnostic_states=None, automatic_defender_action_authorized=False,
               actions_executed=[])
    if enrollment is None or receipt is None or now_ns is None:
        blocks.append('missing_consumer_observation')
        return out
    require(key == binding(enrollment, task_bound=True) == binding(receipt, task_bound=True)
            and receipt.get('receiver_clock_domain') == key[4], 'foreign task or receiver clock')
    origin, period, count, end = roster_index([enrollment], task_bound=True)[key]
    require(origin < tick <= origin + period * count and (tick-origin) % period == 0,
            'decision outside registered grid')
    arrived = receipt.get('received_ns')
    require(natural(receipt.get('tick_ns')) and receipt['tick_ns'] == tick
            and receipt.get('observed_phase_sets') == dict(context=context, combined=phases)
            and natural(arrived) and natural(now_ns) and issue <= arrived <= now_ns, 'unmatched receipt')
    if 'decision_sha256' in receipt:
        require(receipt['decision_sha256'] == decision_digest(row), 'receipt decision digest differs')
    elif serial:
        blocks.append('missing_decision_digest')
    out['received_ns'] = arrived
    # Older rosters without an explicit end use a one-nanosecond annotation
    # convention. It is not a measured deadline at the controller.
    if (not natural(expiry) or now_ns >= min(expiry, tick + period)
            or ('end_ns' in enrollment and now_ns >= end)):
        blocks.append('expired_or_unverified_lifetime')
    if not blocks:
        out['diagnostic_states'] = sorted(table.normalize_states(phases))
    return out


def diagnose_lab03(phase_result):
    """Keep the original phase set as diagnostic metadata. No state calibration exists."""
    if 'observer_profile' in phase_result:
        return diagnose_task(phase_result)
    if phase_result.get('version') != VERSION or phase_result.get('ontology') != ONTOLOGY:
        raise ValueError('unsupported scoped phase result')
    phases = phase_result.get('phases')
    if (not isinstance(phases, list) or not phases or any(p not in PHASES for p in phases)
            or len(set(phases)) != len(phases)):
        raise ValueError('invalid phase set')
    tick = phase_result.get('tick_ns')
    if not natural(tick):
        raise ValueError('invalid phase tick')
    entity, sid, epoch, scope, domain = binding_key(phase_result['binding'])
    identity = {'public_entity_id': entity, 'server_session_id': sid, 'target_scope_id': scope,
                'source_family': 'scoped-queue-phase', 'session_source_epoch': epoch}
    row = {'identity': identity, 'entity_key': entity, 'session_key': consumer.lab02_support_session_id(identity),
           'distribution': None, 'accepted': False, 'state': None, 'automatic_defender_action_authorized': False}
    tick_s = tick / 1e9
    envelope = {
        'entity_and_target_scope': {**identity, 'source_epoch': epoch},
        'prediction_binding': {k: row[k] for k in ('entity_key', 'session_key', 'distribution')},
        'source_method_and_model_digest': None,
        'calibration_and_policy_digest': {'calibration': None, 'policy': None},
        'ontology_version': ONTOLOGY, 'reference_clock_domain': domain,
        'source_boot_and_producer_epochs': {'source_epoch': epoch},
        'source_evidence_ids': list(phase_result['evidence_ids']), 'state_distribution': None,
        'state_acceptance_and_refusal_reasons': {'accepted': False, 'reasons': ['no_phase_distribution']},
        'source_support_mask': None, 'state_support': None, 'OOD_status': {'ood': None},
        'original_timing': {'original_logical_input_cutoff': [tick_s, tick_s]},
        'observable_effects_and_configuration_versions': None, 'inference_mode': 'retrospective_replay',
    }
    # No matched Lab03 resource inventory, endpoint versions or consumer receipt times
    # were observed in this source. Both consumer clock calls below are logical replay times.
    exchange = consumer.diagnostic_exchange(
        row, envelope, {'events': [], 'config': {}, 'end_s': tick_s},
        received_s=tick_s, observation_cutoff_s=tick_s, controller_clock_domain=domain,
        profile=consumer.profile(), registry=consumer.native_bridge_v3.registry('no-resource-mapping/1', {}, []),
        clock=lambda: tick_s)
    record = exchange['record']
    return {
        'version': 'lab02.scoped-phase-lab03-diagnostic/1', 'exchange_mode': exchange['exchange_mode'],
        'lab03_contract': exchange['contract'], 'lab03_gate_version': record['gate_version'],
        'binding': list(phase_result['binding']), 'tick_ns': tick, 'phases': list(phases),
        'phase_reason': phase_result['reason'], 'distribution': record['distribution'],
        'candidate_states': record['candidate_states'], 'lab03_admissible': record['gate']['admissible'],
        'lab03_set_usable': record['set_usable'], 'hard_refusals': record['gate']['hard_refusals'],
        'blocking': record['gate']['blocking'], 'lab03_profile_status': exchange['profile_status'],
        'policy_actions': {p: d['selected_action'] for p, d in exchange['decisions'].items()},
        'automatic_defender_action_authorized': exchange['automatic_defender_action_authorized'],
        'actions_executed': exchange['actions_executed'],
    }
