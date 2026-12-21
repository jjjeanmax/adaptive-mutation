"""Shared support checks for task decisions at the receiver and in offline scoring."""
from .evaluate import names, natural
from .relation import ACTIVE, ONTOLOGY, PHASE_REQUIREMENTS, PHASES
from .task_stream import WORK_VERSION
from .task_assignment import verified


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
    if (not names(context) or not set(phases) <= set(context) <= set(PHASES)
            or not names(refs) or not names(context_ids) or not context_ids
            or not set(context_ids) <= set(refs) or row.get('reason') != reason):
        return [*blocks, 'unsupported_singleton']
    if ('operation_binding' in row or 'unbound' in row) and not verified(row):
        blocks.append('invalid_operation_binding')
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
