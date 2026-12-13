"""Replay the scoped service task table from the sealed Windows file-service study.

Only the original producer-side snapshot and its receipt are admitted. The frozen
service traverses the whole task dictionary for this one handler before the first
read. No purpose or incident assertion is derived from the recorded operation.
"""
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
from statistics import median

from .relation import ACTIVE, PHASES, UNKNOWN
from .task_replay import NATIVE, TaskPhaseObserver


SOURCE = Path(__file__).resolve().parents[1] / 'workflow_phase_delivery_trial'
RESULT_PIN = '322be51154b5b9b99fb4362865167096b89638fb74b79802a8423f21b43d6220'
COLLECTOR_PIN = '3c3c128f7defd8d18736f25c39e5258beae5b5e19216c687ab034a8711c9f9e9'
PLAN_PIN = '6e763235652e37ae239c0db9aed2fd9f04d5efd25f211ea81cc0894a5b1bd9b2'


def pinned(path, digest):
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != digest:
        raise ValueError(f'archive digest differs for {path.name}')
    return raw


def check(ok, message):
    if not ok:
        raise ValueError(message)


def predict(producer, age_ns):
    key, token = producer['binding'], producer['target']
    check(key[3] == 'booked/' + token and key[4] == 'same-host-Windows-QPC', 'foreign task or clock')
    snapshot, arrived = producer['snapshot'], producer['available']
    tick = producer['row']['tick_ns']  # Take only the original time grid from the historical prediction.
    check(snapshot <= arrived < tick, 'source unavailable at tick')
    items = []
    for operation, owner, depth, receipt in producer['items']:
        check(operation == 'B' and owner == token and type(depth) is int and depth > 0 and
              receipt[:4] == [*key[1:3], operation, owner], 'unrelated service task item')
        items.append({'operation_id':owner,'operation_type':operation})
    sources = {'service': {'kinds':[NATIVE], 'operation_code_map':{'B':'B'}, 'max_age_ns':age_ns}}
    observer = TaskPhaseObserver((*key, token), sources, measured_work=True)
    ref = 'service-census-' + token
    observer.receive(ref, 'service', {'binding':key, 'task_id':token, 'source_id':'service',
                                     'kind':NATIVE, 'asof_ns':snapshot, 'complete':True, 'items':items}, arrived)
    at_receipt = observer.decide(arrived)
    decision = observer.decide(tick)
    check(not at_receipt['evidence_ids'] and at_receipt['snapshot_ns'] is None and
          at_receipt['work_at_snapshot']['B'] == UNKNOWN, 'used same-tick receipt')
    check(decision['issued_ns'] is None and decision['phases'] == list(PHASES) and
          decision['context_only_phases'] == decision['phases'], 'unexpected phase or historical issue time')
    return token, tick, (decision['work_at_snapshot']['B'] == ACTIVE), tick - snapshot, tick - arrived


def examine():
    # The registered source explicitly traverses the complete in-scope queued.items().
    pinned(SOURCE / 'study.py', COLLECTOR_PIN)
    plan = json.loads(pinned(SOURCE / 'protocol.json', PLAN_PIN))
    pins = json.loads(pinned(SOURCE / 'result.json', RESULT_PIN))['sha256']
    primary = SOURCE / 'measured'
    forecasts = []
    for i in range(plan['sessions']):
        name = f'pred-{i:02}.json'
        row = json.loads(pinned(primary / name, pins[name]))
        check(row['index'] == i, 'session numbering mismatch')
        forecasts.append(predict(row['producer'], plan['max_age_ms'] * 1000000))
    check(len(set(op for op, *_ in forecasts)) == len(forecasts), 'duplicate task instance')

    # Open adjudication only after forecasting the entire set of historical tasks.
    paired = Counter()
    for i, (op, tick, active, _, _) in enumerate(forecasts):
        name = f'ref-{i:02}.json'
        ref = json.loads(pinned(primary / name, pins[name]))
        service, client = ref['service'], ref['caller']
        check(ref['index'] == i and ref['pred_sha256'] == pins[f'pred-{i:02}.json'] and
              op == client['token'] == service['token'] and service['contents'] == client['contents'] and
              len(service['reads']) == len(client['contents']) and len(service['reads']) > 0,
              'invalid held-out task or readback')
        check(all(service['begin'] <= lo <= hi <= service['end'] for lo,hi in service['reads']) and
              client['entered'] <= client['after_send'] <= service['begin'] < service['end'] <= client['returned'],
              'invalid independent time brackets')
        actual = service['begin'] <= tick < service['end']
        paired['client_and_service_agree'] += actual == (client['after_send'] <= tick < client['returned'])
        paired['actual_active'] += actual
        paired['observed_active'] += active
        paired['observed_active_and_true'] += active and actual
        paired['observed_active_but_ended'] += active and not actual
        paired['unresolved'] += not active
    return {'sessions':len(forecasts), 'archive_sha256':RESULT_PIN, 'operation':'file read',
            'bracket':'entire service task including intervals between individual read system calls',
            'counts_at_original_tick':dict(paired), 'unresolved_work_at_receipt_cutoff':len(forecasts),
            'six_phase_sets':len(forecasts),
            'independent_incident_phase_intervals':0, 'retrospective_issued_ns':None,
            'median_snapshot_age_ns':median(d for _,_,_,d,_ in forecasts),
            'median_receipt_age_ns':median(d for _,_,_,_,d in forecasts)}


if __name__ == '__main__':
    print(json.dumps(examine(), indent=2))
