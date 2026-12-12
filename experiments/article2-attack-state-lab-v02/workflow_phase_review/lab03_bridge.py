"""Replay the scoped compatibility result through Lab03's passive diagnostic exchange."""
import sys
from pathlib import Path

from .relation import ONTOLOGY, PHASES, VERSION, binding_key, natural


# Lab03 is a sibling experiment whose modules import one another by top-level names.
LAB03 = Path(__file__).resolve().parents[2] / 'article3-mutation-selection-lab-v03'
sys.path.insert(0, str(LAB03))
try:
    import integration_v3 as consumer
finally:
    sys.path.remove(str(LAB03))


def diagnose_lab03(phase_result):
    """Keep the original phase set as diagnostic metadata. No state calibration exists."""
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
