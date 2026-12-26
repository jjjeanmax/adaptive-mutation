"""Retrospective withdrawals on measured QPC data. No actions or reference inputs."""
from collections import Counter
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))

from phase_task_completion import ALL, CompletionObserver, Task
from workflow_phase_guard.score import verify
from workflow_phase_link_trial.score import receipts

LINK, GUARD = 'workflow_phase_link_trial', 'workflow_phase_guard'
PINS = {
    LINK: '1768514193183fad90583b59fd1d5652f9f40cfa7a3130dbe5a189b15d2c9e96',
    GUARD: '5cb9809d113ac4b7468f72ac356dd1ff3378fb02aad6e20937ddfaaa9fe915ed',
}
CASES = {'observed': 0, 'missing': 0, 'foreign': 0, '100us': 100000, '1ms': 1000000}


def check(condition):
    if not condition:
        raise ValueError('inconsistent recorded data')


def digest(data):
    return sha256(data).hexdigest()


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


class Row(NamedTuple):
    tick: int
    issued: int
    received: int
    mask: int


def mask(phases):
    check(len(set(phases)) == len(phases) and all(q in ('q0','q1','q2','q3','q4','q5') for q in phases))
    return sum(1 << int(q[1]) for q in phases)


def extract(name, p):
    """Fixed upstream predictions. Never pass the truth archive to this reader."""
    if name == LINK:
        grid, rows = receipts(p)
        check(len(grid) == 64 and len(rows) == 4 * len(grid))
        domain = p['clock_domain']
        keys = [e['child'] for e in p['events'] if e['kind'] == 'enroll']
        check(len(set(keys)) == len(keys) == 4)
        for token in keys:
            task = Task('file-service',p['sid'],p['epoch'],p['scope'],domain,token)
            check(p['scope'] == 'bookings/' + p['parent_task'])
            e, = [e for e in p['events'] if e['kind']=='finish' and e['child']==token]
            check((e['sid'], e['parent_task']) == (p['sid'],p['parent_task']))
            end = (e['source_ns'],e['available_ns'])
            signals = [v for v in p['deliveries'] if v['arm']=='context_and_queue' and v['child']==token]
            active = [Row(v['tick_ns'],v['issued_ns'],v['received_ns'],mask(v['phases']))
                      for v in signals if set(v['reasons']) == {'operation_purpose_ambiguous'}]
            closed = [v['received_ns'] for v in signals if set(v['reasons']) == {'task_completed'}]
            yield 'link', task, active, end, min(closed)
    else:
        check(len(verify(p)) == 300)
        meta = p['metadata']
        task = Task(*meta['binding'], meta['token'])
        check(task.scope == 'booked/' + task.operation)
        end, = [(data[1],at) for at,(event,data) in p['events']
                if event == 'finish' and data[0]==task.operation]
        for arm in ('registered','sensor_gap'):
            signals = [(at,issued,v) for at,a,mode,issued,v in p['deliveries']
                       if a == arm and mode == 'full']
            active = [Row(v['tick_ns'],issued,at,mask(v['phases'])) for at,issued,v in signals
                      if v['reason']=='verified_task_operation' and len(v['phases'])==1]
            closed = [at for at,_,v in signals if v['reason']=='task_completed']
            yield arm, task, active, end, min(closed)


def run(task, rows, end, scenario):
    """The extra finish lane can be disabled or faulted without modifying old estimates."""
    observer = CompletionObserver(task, margin_ns=CASES[scenario])
    events = [(at,stage,i) for i,row in enumerate(rows)
              for stage,at in enumerate((row.issued,row.received))]
    out = [[None,None] for _ in rows]
    if scenario != 'missing':
        events.append((end[1],2,-1))  # equal-time checks precede receipt
    notice = None
    for at,stage,i in sorted(events):
        if stage == 2:
            resource = task if scenario != 'foreign' else task._replace(version='other-version')
            notice = observer.finish(resource,end[0],at)
        else:
            result = observer.review(task,rows[i].mask,at)
            check(result.original == rows[i].mask and result.status in ('completed','unknown'))
            veto = result.status == 'completed'
            check(result.remaining == (ALL if veto else rows[i].mask))
            out[i][stage] = veto
    return (notice.available_ns if notice else None), out


def predict():
    hashes, predictions = {}, {}
    for name in PINS:
        folder = LAB / name
        reg = digest((folder/'registration.json').read_bytes())
        hashes[name] = {}
        for i in range(24):
            path = folder / 'measured' / f'pred-{i:02}.json.gz'
            blob = path.read_bytes()
            hashes[name][path.name] = digest(blob)
            raw = gzip.decompress(blob)
            p = json.loads(raw)
            check(p['registration_sha256'] == reg)
            clocks = p['clock_attestations'] if name == LINK else p['clocks']
            check(len(clocks)==4 and len({c['role'] for c in clocks})==4)
            items = []
            for arm,task,rows,end,closed in extract(name,p):
                check(all(task.clock == 'QPC/' + c['boot_domain_sha256'] for c in clocks))
                check(all(r.tick <= r.issued <= r.received and 0 < r.mask < ALL for r in rows))
                items.append((arm,task,rows,end,closed,{s:run(task,rows,end,s) for s in CASES}))
            predictions[name,i] = digest(raw),items
    return hashes, predictions


def intervals(name, ref, task):
    token = task.operation
    if name == LINK:
        check(task.session == ref['sid'] and task.scope == 'bookings/' + ref['parent_task'])
        j, = [j for j,z in enumerate(ref['stages']) if z['child']==token]
        caller = ref['stages'][j]
        worker, = [w for w in ref['worker_reads'] if w['child']==token]
        check(worker['parts']==caller['parts'])
        limit = ref['stages'][j+1]['switched_ns'] if j<3 else ref['closed_ns']
        horizon = 'next_stage' if j<3 else 'parent_exit'
        return (worker['begin_ns'],worker['end_ns']), (caller['sent_ns'],caller['returned_ns']), (horizon, limit)
    caller,worker = ref['caller'],ref['service'][token]
    check(caller['task']==token and caller['parts']==worker['parts'])
    return (worker['begin'],worker['end']), (caller['enter'],caller['returned']), None


def count(table, arm, rows, end, closed, results, times):
    worker,client,horizon = times
    check(client[0]<=worker[0]<worker[1]<=client[1] and worker[1]==end[0]<=end[1]<=closed)
    group = table.setdefault(arm, {})
    info = group.setdefault('notice',Counter())
    info['operations'] += 1
    info['before_client_return'] += end[1] < client[1]
    if horizon:
        name,limit = horizon
        info[name] += 1
        info[name+'_notice_before'] += end[1]<limit
        info[name+'_archived_close_before'] += closed<limit
    for side,(begin,stop) in [('worker',worker),('client',client)]:
        check(all(begin <= r.tick for r in rows))
        summary = group.setdefault(side, {})
        for scenario,(notice,vetoes) in results.items():
            c = summary.setdefault(scenario, Counter())
            c['operations'] += 1
            c['notices'] += notice is not None
            c['rows'] += len(rows)
            c['tick_stale'] += sum(r.tick >= stop for r in rows)
            for row,(at_issue,at_receipt) in zip(rows,vetoes,strict=True):
                check(not at_issue or at_receipt)
                for key,at,veto in [('issued',row.issued,at_issue),
                                   ('received',row.received,at_issue),
                                   ('rechecked',row.received,at_receipt)]:
                    # Half-open lifetime. Margin scenarios alter evidence availability,
                    # not the reference used to score each archived output.
                    stale = at >= stop
                    c[key+'_stale'] += stale
                    c[key+'_still_stale'] += stale and not veto
                    c[key+'_valid_withdrawn'] += not stale and veto


def report():
    hashes, predictions = predict()
    seal = digest(packed([predictions[k] for k in sorted(predictions)]))
    table = {}
    for (name,i),(raw_sha, items) in predictions.items():
        folder = LAB / name / 'measured'
        def read(prefix):
            path = folder / f'{prefix}-{i:02}.json'
            data = path.read_bytes()
            hashes[name][path.name] = digest(data)
            return json.loads(data)
        start,ref = read('start'),read('ref')
        check(start['index']==i and start['utc_ns']<=ref['fixed_utc_ns']<=ref['opened_utc_ns'])
        check(ref['pred_sha256']==raw_sha)
        for arm,task,rows,end,closed,results in items:
            count(table,arm,rows,end,closed,results,intervals(name,ref,task))
    check({n:digest(packed(hashes[n])) for n in PINS} == PINS)
    return dict(archives=PINS, forecasts=seal, margin_per_reading_ns=CASES,
                observations=table, actual_new_delivery_ns=None, corporate_validation=None)


if __name__ == '__main__':
    data = packed(report()) + b'\n'
    path = HERE / 'finish196.json'
    if sys.argv[1:] == ['--write']:
        with path.open('xb') as stream:
            stream.write(data)
    else:
        check(len(sys.argv)==1 and path.read_bytes()==data)
    print('finish196',digest(data))
