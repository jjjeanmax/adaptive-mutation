"""Shared support checks for task decisions at the receiver and in offline scoring."""
from .evaluate import names, natural
from .relation import ABSENT, ACTIVE, CODES, ONTOLOGY, PHASE_REQUIREMENTS, PHASES
from .task_stream import WORK_VERSION
from .task_assignment import verified
from .task_service import FILE_CODES, RESOURCE, SERVICE
from .task_secondary import SECONDARY_INPUTS, SECONDARY_REASON
from . import task_lineage as lineage


def support_blocks(row):
    """Return blockers for a live /2 combined decision, before checking receipt time.

    The context arm of a /2 singleton that needs no operation has the same
    singleton and context references. Work-bound phases require the combined arm.
    """
    if (row.get('type') != 'decision' or row.get('observer_profile') != WORK_VERSION
            or row.get('ontology', ONTOLOGY) != ONTOLOGY):
        return ['unsupported_task_profile']
    blocks = []
    if row.get('task_applicability') != 'unverified' or 'input_error' in row:
        blocks.append('closed_or_invalid_input')
    phases, context = row.get('phases'), row.get('context_only_phases')
    if not names(phases) or len(phases) != 1:
        return [*blocks, 'ambiguous_phase']
    phase = phases[0]
    refs, context_ids = row.get('evidence_ids'), row.get('context_only_evidence_ids')
    reason = 'independently_authorized_exclusive_task' if phase == 'q0' else 'closed_task_mechanisms'
    paired = row.get('reason') == 'paired_service_records'
    secondary = row.get('secondary_mode') is True
    fields = {k for k in row if isinstance(k, str) and k.startswith('secondary_')}
    support = row.get('service_evidence')
    linked = any(isinstance(k,str) and k.startswith('lineage_') for k in row)
    if linked:
        if not lineage.supported(row):
            return [*blocks, 'unsupported_lineage']
    elif type(support)==dict and lineage.CHANNELS.intersection(support):
        return [*blocks, 'unsupported_lineage']
    if secondary:
        # One registry for all six states. Only the two file states have
        # a secondary code. A second mode must not broaden legacy evidence.
        file_use = phase in ('q3', 'q5') or (linked and phase=='q0' and 'secondary_code' in row)
        expected_fields = {'secondary_mode', 'secondary_code'} if file_use else {'secondary_mode'}
        if (fields != expected_fields or (file_use and row.get('secondary_code') != 'B')
                or any(k.startswith(('mandate_', 'usage')) for k in row if isinstance(k, str))):
            return [*blocks, 'unsupported_secondary_mode']
        if phase != 'q0':
            reason = SECONDARY_REASON if file_use else 'paired_service_records'
            paired = True
        elif linked:
            paired,reason = True,'corroborated_order'
        elif any(k in row for k in ('service_evidence', 'service_cut_ns', 'service_queue_id')):
            return [*blocks, 'unsupported_secondary_mode']
    elif fields or (isinstance(support, dict) and SECONDARY_INPUTS.intersection(support)):
        return [*blocks, 'unsupported_secondary_mode']
    elif paired:
        reason = 'paired_service_records'
    if (not names(context) or not set(phases) <= set(context) <= set(PHASES)
            or not names(refs) or not names(context_ids) or not context_ids
            or not set(context_ids) <= set(refs) or row.get('reason') != reason):
        return [*blocks, 'unsupported_singleton']
    if (secondary or 'operation_binding' in row or 'unbound' in row) and not verified(row):
        blocks.append('invalid_operation_binding')
    if secondary and phase == 'q0':
        execution = row.get('execution_evidence_id')
        if not (verified(row) and execution in context_ids and len(context_ids) >= 3
                and execution != row['operation_binding']['evidence_id']
                and natural(row.get('valid_until_ns')) and row['tick_ns'] < row['valid_until_ns']):
            blocks.append('unsupported_secondary_context')
    if paired:
        cut = row.get('service_cut_ns')
        work_ids = row.get('work_evidence_ids')
        execution = row.get('execution_evidence_id')
        joint = 'service_queue_id' in row
        if secondary and not joint:
            return [*blocks, 'unsupported_service_queue']
        if joint:
            queue = row['service_queue_id']
            work = row.get('work_at_snapshot')
            code = row.get('secondary_code') if secondary else FILE_CODES.get(phase)
            expected = {k: ACTIVE if k == code else ABSENT for k in CODES}
            if not (names([queue]) and row.get('queue_status')=='complete_census' and work==expected
                    and natural(row.get('snapshot_ns')) and row['snapshot_ns']==cut):
                return [*blocks, 'unsupported_service_queue']
        inputs = SERVICE | {RESOURCE} if joint else SERVICE
        if secondary:
            inputs = inputs | SECONDARY_INPUTS
        if linked:
            inputs = inputs | {lineage.AUDIT}
        routine = linked and phase=='q0'
        if not ((routine or phase in (PHASES[1:] if joint else ('q1', 'q2', 'q4')))
                and context == (['q0'] if routine else list(PHASES[1:]))
                and verified(row) and execution in context_ids and len(context_ids) >= 3
                and execution != row['operation_binding']['evidence_id']
                and natural(cut) and row['operation_binding']['asof_ns'] <= cut < row['tick_ns']
                and natural(row.get('valid_until_ns')) and row['tick_ns'] < row['valid_until_ns']
                and row.get('service_status') == 'matched' and row.get('work_evidence_used') is (not routine)
                and type(support) is dict and support.keys() == inputs and names(list(support.values()))
                and names(work_ids) and sorted([*support.values(), *([queue] if joint else [])]) == sorted(work_ids)
                and set(work_ids).isdisjoint(context_ids) and set(work_ids) | set(context_ids) == set(refs)
                and not any(k.startswith('mandate_') for k in row if isinstance(k,str))):
            blocks.append('unsupported_service_records')
        return blocks
    code = PHASE_REQUIREMENTS.get(phase, (None, None))[1]
    if any(field in row for field in ('mandate_status', 'mandate_evidence_ids', 'mandate_code')):
        ids = row.get('mandate_evidence_ids')
        claim = row.get('operation_binding')
        code = row.get('mandate_code')
        if (phase != 'q0' or context != list(PHASES) or row.get('mandate_status') != 'within_mandate'
                or code not in ('A', 'B') or not names(ids) or len(ids) not in (2, 3) or not set(ids) <= set(context_ids)
                or not isinstance(claim, dict) or claim.get('evidence_id') in ids
                or row.get('execution_evidence_id') in ids or row.get('execution_evidence_id') not in context_ids):
            return [*blocks, 'unsupported_mandate']
    if code:
        snapshot, ids = row.get('snapshot_ns'), row.get('work_evidence_ids')
        work = row.get('work_at_snapshot')
        if not (row.get('work_evidence_used') is True and len(context) > 1
                and row.get('queue_status') == 'complete_census' and natural(snapshot)
                and natural(row.get('tick_ns')) and snapshot < row['tick_ns']
                and isinstance(work, dict) and work.get(code) == ACTIVE and names(ids) and ids
                and set(ids) <= set(refs) and set(ids).isdisjoint(context_ids)):
            blocks.append('unsupported_work')
    elif context != phases or row.get('work_evidence_used') is not False:
        blocks.append('unsupported_singleton')
    return blocks
