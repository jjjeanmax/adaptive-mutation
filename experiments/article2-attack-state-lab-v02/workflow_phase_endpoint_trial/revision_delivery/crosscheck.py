"""Recount the receiver experiment from frozen messages and independently joined receipts."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median


PERIOD_NS = 5_000_000
LIMIT_NS = 40_000_000
TICKS = 80
PHASES = {f'q{i}' for i in range(6)}
KINDS = ('directory', 'file')
CONDITIONS = ('late_route', 'shared_endpoint', 'damaged_work')
TARGET = {'service_record': {'directory': 'q0', 'file': 'q0'},
          'exercise_record': {'directory': 'q3', 'file': 'q5'}}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique_index(records, key):
    index = {r[key]: r for r in records}
    require(len(records) == len(index), f'duplicate {key}')
    return index


def recount(task, job, phase, frozen_ns):
    start, end = job['start_ns'], job['end_ns']
    first_send = min(x['before_ns'] for x in task['sent'] if x['event']['source_id'] == 'egress')
    completion, = [x for x in task['sent'] if x['event']['source_id'] == 'lifecycle']
    require(completion['event']['body']['asof_ns'] == end, 'completion belongs to a different instant')
    ticks = unique_index(task['rows'], 'tick_ns')
    schedule = [task['origin_ns'] + i * PERIOD_NS for i in range(1, TICKS + 1)]
    require(list(ticks) == [t for t in schedule if t in ticks], 'receipt sequence differs from tick schedule')
    baseline = ticks[task['baseline_tick']]
    work_sent, = [x['sent_ns'] for x in task['sent'] if x['event']['source_id'] == 'queue']
    require(baseline['tick_ns'] == min(t for t in ticks if t > work_sent)
            and baseline['received_ns'] <= first_send, 'baseline is not the first pre-context observation')

    hit, miss, ontime_miss, closures, after_end_single = [], [], [], [], []
    for t, row in ticks.items():
        receipt, issued, phases = row['received_ns'], row['issued_ns'], row['phases']
        require(t <= issued <= receipt <= frozen_ns, 'receipt is out of causal order')
        require(phases and len(phases) == len(set(phases)) and set(phases) <= PHASES, 'invalid phase set')
        if row['task_applicability'] == 'closed':
            require(t > completion['before_ns'] >= end and set(phases) == PHASES,
                    'closure predates supporting notification or claims an active phase')
            closures.append(receipt)
        else:
            require(not closures, 'task reopened after terminal receipt')
        if len(phases) != 1:
            continue
        if receipt >= end:
            after_end_single.append({'tick_from_end_ns':t - end, 'issue_from_end_ns':issued - end,
                                     'receipt_from_end_ns':receipt - end, 'phase':phases[0]})
        if t < start or receipt >= end:
            continue
        if phases[0] == phase:
            hit.append(receipt)
        else:
            miss.append(receipt)
            if receipt - start <= LIMIT_NS:
                ontime_miss.append(receipt)
    if closures:
        require(all(r['receipt_from_end_ns'] < min(closures) - end for r in after_end_single),
                'singleton still conveyed after terminal receipt')
    first_hit = min(hit, default=None)
    ontime = first_hit is not None and first_hit <= start + LIMIT_NS
    counts = dict(tasks=1, scheduled_ticks=TICKS, received_ticks=len(ticks), missing_ticks=TICKS-len(ticks),
                  baseline_ambiguous=int(len(baseline['phases']) > 1),
                  baseline_timely_correct=int(baseline['phases'] == [phase] and start <= baseline['tick_ns']
                      and baseline['received_ns'] < end and baseline['received_ns'] - start <= LIMIT_NS),
                  timely_correct=int(ontime), timely_wrong=int(bool(ontime_miss)),
                  any_wrong_during_work=int(bool(miss)), no_singleton_during_work=int(not hit and not miss),
                  closed_after_end=int(bool(closures)),
                  first_timely_after_enrichment=int(ontime and first_hit >= first_send))
    return (counts, first_hit - first_send if ontime else None, after_end_single,
            min(closures) - end if closures else None)


def examine(folder):
    raw = (folder / 'predictions.jsonl').read_bytes()
    truth_bytes = (folder / 'reference.json').read_bytes()
    digest, truth_digest = sha256(raw).hexdigest(), sha256(truth_bytes).hexdigest()
    freeze = json.loads((folder / 'freeze.json').read_bytes())
    reference = json.loads(truth_bytes)
    require(digest == freeze['predictions_sha256'] == reference['predictions_sha256']
            and freeze['frozen_ns'] < reference['opened_ns'], 'archive seal or reference opening mismatch')
    sessions = unique_index([json.loads(line) for line in raw.splitlines()], 'sequence')
    truth = unique_index(reference['sessions'], 'sequence')
    require(set(sessions) == set(truth) == set(range(18)) and
            len({s['binding'][1] for s in sessions.values()}) == len(sessions), 'missing or repeated session')
    grid = Counter((s['kind'], s['condition']) for s in sessions.values())
    require(grid == {(k,c): 3 for k in KINDS for c in CONDITIONS}, 'incomplete design')
    payload_hash = sha256(b'public-research-page\n' * 3).hexdigest()
    counts, lags, by_phase = defaultdict(Counter), defaultdict(list), defaultdict(Counter)
    close_delay, stale, stale_messages = defaultdict(list), Counter(), []
    seen = set()
    for seq, session in sessions.items():
        kind, cond, ref = session['kind'], session['condition'], truth[seq]
        intervals = unique_index(ref['execution'], 'operation_id')
        receivers = ref['receivers']
        require(set(receivers) == set(TARGET) and len(intervals) == 2 and
                set(intervals) == set(session['tasks']) == {x['operation_id'] for x in receivers.values()},
                'receiver and worker keys differ')
        require(max(j['start_ns'] for j in intervals.values()) < min(j['end_ns'] for j in intervals.values()),
                'workers never overlapped')
        for role, ledger in receivers.items():
            op = ledger['operation_id']
            require(op not in seen and ledger['digest'] == payload_hash and ledger['pages'] == 3 and
                    ledger['received_ns'] < freeze['frozen_ns'], 'reused task or bad destination receipt')
            seen.add(op)
            task = session['tasks'][op]
            for envelope in task['sent']:
                event = envelope['event']
                require(event['body']['task_id'] == op and event['body']['binding'] == session['binding']
                        and event['source_id'] == event['body']['source_id']
                        and event['body']['asof_ns'] <= envelope['before_ns'] <= envelope['sent_ns'],
                        'misattributed or mistimed operational evidence')
            phase = TARGET[role][kind]
            values, lag, stale_rows, close_ns = recount(task, intervals[op], phase, freeze['frozen_ns'])
            counts[cond].update(values)
            by_phase[cond, phase].update({k: values[k] for k in ('tasks','timely_correct','timely_wrong')})
            stale[cond] += bool(stale_rows)
            for record in stale_rows:
                stale_messages.append({'sequence':seq, 'condition':cond, 'operation_id':op, **record,
                                       'terminal_receipt_from_end_ns':close_ns})
            if lag is not None:
                lags[cond].append(lag)
            if close_ns is not None:
                close_delay[cond].append(close_ns)
    result = json.loads((folder / 'result.json').read_bytes())
    require((result['predictions_sha256'],result['reference_sha256']) == (digest,truth_digest),
            'published hash mismatch')
    require((result['sessions'],result['tasks'],result['period_ns'],result['deadline_ns'],result['clock'])
            == (len(sessions),len(seen),PERIOD_NS,LIMIT_NS,freeze['clock']), 'published population mismatch')
    require(dict(counts) == result['conditions'], 'published metrics differ from independent counts')
    lag_stats = {c: ({'count':len(lags[c]), 'min':min(lags[c]), 'median':median(lags[c]), 'max':max(lags[c])}
                     if lags[c] else {'count':0}) for c in CONDITIONS}
    require(lag_stats == result['first_timely_from_start_of_context_send_ns'], 'published delay mismatch')
    return {'predictions_sha256':digest, 'reference_sha256':truth_digest, 'verified_sessions':len(sessions),
            'verified_tasks':len(seen), 'conditions':counts,
            'by_phase':{c:{p:by_phase[c,p] for p in ('q0','q3','q5')} for c in CONDITIONS},
            'tasks_with_singleton_received_after_end':stale, 'singletons_received_after_end':stale_messages,
            'end_to_first_terminal_receipt_ns':{c:{'n':len(v), 'min':min(v), 'median':median(v), 'max':max(v)}
                for c,v in close_delay.items()}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true', help='also verify the stored independent recount')
    args = parser.parse_args()
    report = examine(args.folder)
    if args.verify:
        require(report == json.loads((args.folder / 'crosscheck_result.json').read_bytes()),
                'stored independent recount differs')
    print(json.dumps(report, indent=2, allow_nan=False))
