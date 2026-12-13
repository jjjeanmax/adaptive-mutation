"""Replay service completion receipts at the 24 archived Windows consumer use times.

The observer sees only the enrolled task, its use time and a visible finish message.
The service and caller intervals are opened after both decision series are frozen.
The endpoint is task closure. No incident phase is labelled in these sessions.
"""
import json
from hashlib import sha256
from statistics import median

from workflow_phase_delivery_trial.score import check
from workflow_phase_delivery_trial.snapshot_age_audit import pinned_record
from workflow_phase_delivery_trial.study import CONTENTS, HERE, MS, PLAN
from .relation import PHASES
from .task_replay import TaskPhaseObserver


ORIGINAL_SHA256 = '322be51154b5b9b99fb4362865167096b89638fb74b79802a8423f21b43d6220'
COMPLETION = 'task_completion_recorded'


def estimate(pred):
    producer, receiver = pred['producer'], pred['receiver']
    key, token = receiver['binding'], receiver['token']
    check(key == producer['binding'] and len(key) == 5 and token == producer['target']
          and key[3] == 'booked/' + token and key[4] == 'same-host-Windows-QPC', 'task enrollment')
    check(receiver['delivery']['token'] == token and receiver['delivery']['row']['binding'] == key
          and producer['row']['binding'] == key, 'producer/receiver identity mismatch')
    clocks = pred['clocks']
    check(set(clocks) == {'caller','service','receiver'} and
          len({s['role_pid'] for s in clocks.values()}) == 3 and
          all('QueryPerformanceCounter' in s['implementation'] for s in clocks.values()), 'clock provenance')

    use_ns = receiver['use']['at']
    source = key[0]  # Enrolled service; the recorded channel sent the terminal event.
    registry = {source: {'kinds': [COMPLETION], 'max_age_ns': PLAN['max_age_ms'] * MS}}
    visible = TaskPhaseObserver((*key, token), registry)
    silent_loss = TaskPhaseObserver((*key, token), registry)
    finish = None
    for received_ns, event in receiver['lifecycle']:
        kind, binding, task, seq, asof, _ = event
        check(binding == key and task == token and asof <= received_ns, 'foreign or mistimed lifecycle')
        if kind == 'finish' and received_ns < use_ns:
            check(finish is None and seq == 3, 'invalid terminal sequence')
            finish = (asof, received_ns)
            visible.receive(f'{token}/{seq}', source, {
                'source_id': source, 'kind': COMPLETION, 'binding': key,
                'task_id': token, 'asof_ns': asof}, received_ns)
    responses = {}
    for arm, observer in [('delivered', visible), ('finish_hidden', silent_loss)]:
        row = observer.decide(use_ns)
        check(row['binding'] == key and row['task_id'] == token and row['tick_ns'] == use_ns,
              'wrong result owner')
        state = row['task_applicability']
        check(state in ('closed', 'unverified') and
              (row['reason'] == COMPLETION) == (state == 'closed') and row['phases'] == list(PHASES),
              'unexpected completion-only output')
        responses[arm] = state
    return token, use_ns, responses, finish


def audit(folder=HERE):
    original = (folder / 'result.json').read_bytes()
    check(sha256(original).hexdigest() == ORIGINAL_SHA256, 'archived series differs')
    pins = json.loads(original)['sha256']
    decisions = []
    for idx in range(PLAN['sessions']):
        name = f'pred-{idx:02}.json'
        pred = pinned_record(folder, name, pins)
        check(pred['index'] == idx, 'misnumbered prediction')
        decisions.append(estimate(pred))

    check(len({row[0] for row in decisions}) == len(decisions), 'duplicate task token')
    counts = {arm: {k: 0 for k in ('ended_tasks', 'closed_on_ended', 'unverified_on_ended',
                                    'active_tasks', 'closed_on_active', 'unverified_on_active')}
              for arm in ('delivered', 'finish_hidden')}
    lag_ns = []
    agreement = 0
    for idx, (token, use_ns, answers, finish) in enumerate(decisions):
        ref = pinned_record(folder, f'ref-{idx:02}.json', pins)
        service, caller = ref['service'], ref['caller']
        check(ref['index'] == idx and ref['pred_sha256'] == pins[f'pred-{idx:02}.json'] and
              ref['prediction_fixed_utc_ns'] <= ref['ref_opened_utc_ns'], 'reference provenance')
        check(token == caller['token'] == service['token'] and
              service['contents'] == caller['contents'] == [x.hex() for x in CONTENTS], 'readback')
        check(caller['entered'] <= caller['after_send'] <= service['begin'] < service['end'] <= caller['returned']
              and service['begin'] <= use_ns, 'invalid use or reference bounds')
        ended = use_ns >= service['end']
        agreement += int(ended == (use_ns >= caller['returned']))
        if finish:
            source_ns, received_ns = finish
            check(source_ns == service['end'], 'terminal source time differs from physical finish')
            lag_ns.append(received_ns - source_ns)
        actual = 'ended' if ended else 'active'
        for arm, state in answers.items():
            counts[arm][actual + '_tasks'] += 1
            counts[arm][state + '_on_' + actual] += 1
    return {'scope': 'retrospective task closure at archived use, local three-part file reads',
            'sessions': len(decisions), 'source_result_sha256': ORIGINAL_SHA256,
            'service_and_caller_agree_at_use': agreement, 'by_arm': counts,
            'visible_finish_receipts_before_use': len(lag_ns),
            'service_finish_to_recorded_receipt_ns': (
                {'min': min(lag_ns), 'median': median(lag_ns), 'max': max(lag_ns)} if lag_ns else None)}


if __name__ == '__main__':
    print(json.dumps(audit(), indent=2, allow_nan=False))
