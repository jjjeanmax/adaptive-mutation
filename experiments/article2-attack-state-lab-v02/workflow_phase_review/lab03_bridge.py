"""Replay the scoped compatibility result through Lab03's passive diagnostic exchange."""
import sys
from pathlib import Path

from .evaluate import binding, names, require, roster_index
from .relation import ACTIVE, ONTOLOGY, PHASE_REQUIREMENTS, PHASES, VERSION, binding_key, natural
from .task_stream import WORK_VERSION


# Lab03 is a sibling experiment whose modules import one another by top-level names.
LAB03 = Path(__file__).resolve().parents[2] / 'article3-mutation-selection-lab-v03'
sys.path.insert(0, str(LAB03))
try:
    import integration_v3 as consumer
finally:
    sys.path.remove(str(LAB03))


def diagnose_task(row, *, enrollment=None, receipt=None, now_ns=None):
    """Inspect a trusted paired stream decision, never grant permission to act.

    The live /2 profile fixes the ontology. Γ is not a calibrated mass set.
    No controller time, identity, resource inventory or probability is imputed.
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
    blocks = []
    out = dict(version='lab02.task-phase-lab03-diagnostic/1', ontology=ONTOLOGY,
               observer_profile=WORK_VERSION, template_version=table.TEMPLATE_VERSION,
               binding=list(key[:5]), task_id=key[5], tick_ns=tick, issued_ns=issue,
               valid_until_ns=expiry, received_ns=None, inspected_ns=now_ns,
               phases=list(phases), context_only_phases=list(context), evidence_ids=list(refs),
               phase_reason=row.get('reason'), task_applicability=row.get('task_applicability'),
               distribution=None, candidate_states=None, lab03_admissible=False, lab03_set_usable=False,
               blocking=blocks, diagnostic_states=None, automatic_defender_action_authorized=False,
               actions_executed=[])
    if row.get('task_applicability') != 'unverified' or 'input_error' in row:
        blocks.append('closed_or_invalid_input')
    if len(phases) != 1:
        blocks.append('ambiguous_phase')
    else:
        phase = phases[0]
        reason = 'independently_authorized_exclusive_task' if phase == 'q0' else 'closed_task_mechanisms'
        if not refs or row.get('reason') != reason:
            blocks.append('unsupported_singleton')
        code = PHASE_REQUIREMENTS.get(phase, (None, None))[1]
        if code:
            snapshot, ids = row.get('snapshot_ns'), row.get('work_evidence_ids')
            work = row.get('work_at_snapshot')
            if not (row.get('work_evidence_used') is True and len(context) > 1
                    and row.get('queue_status') == 'complete_census' and natural(snapshot) and snapshot < tick
                    and isinstance(work, dict) and work.get(code) == ACTIVE and names(ids) and ids
                    and set(ids) <= set(refs)):
                blocks.append('unsupported_work')
    if enrollment is None or receipt is None or now_ns is None:
        blocks.append('missing_consumer_observation')
        return out
    require(key == binding(enrollment, task_bound=True) == binding(receipt, task_bound=True)
            and receipt.get('receiver_clock_domain') == key[4], 'foreign task or receiver clock')
    origin, period, count, _ = roster_index([enrollment], task_bound=True)[key]
    require(origin < tick <= origin + period * count and (tick-origin) % period == 0,
            'decision outside registered grid')
    arrived = receipt.get('received_ns')
    require(natural(receipt.get('tick_ns')) and receipt['tick_ns'] == tick
            and receipt.get('observed_phase_sets') == dict(context=context, combined=phases)
            and natural(arrived) and natural(now_ns) and issue <= arrived <= now_ns, 'unmatched receipt')
    out['received_ns'] = arrived
    if not natural(expiry) or now_ns >= min(expiry, tick + period):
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
