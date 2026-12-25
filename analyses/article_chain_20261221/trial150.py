"""Read the pinned stage 1 trial without importing any stand components."""
import hashlib
import json
from collections import Counter
from math import isqrt
from pathlib import Path
import sys
import zipfile


PLAN = 'baae928bcb3b0c0d67758942cfdab3c0e65ae1ab102fe62b67201990c13d1739'
LIST = '9e45c6ef20f4dbabb955f23d27564acf32749b1b9e042a3e26722e64676b07a2'
SECOND = 1_000_000_000


def need(ok):
    if not ok:
        raise ValueError('inconsistent stage 1 evidence')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def one(items):
    item, = items
    return item


def load_zip(archive, manifest):
    info = json.loads(Path(manifest).read_bytes())
    entries = info['entries']
    lines = ''.join(v['sha256'] + '  ' + k + '\n' for k, v in sorted(entries.items()))
    need(sha(lines.encode()) == info['list_sha256'] == LIST)
    with zipfile.ZipFile(archive) as z:
        need(len(z.namelist()) == len(set(z.namelist())) == info['files'] == 1874)
        need(set(z.namelist()) == set(entries))
        need(sum(x.file_size for x in z.infolist()) == info['bytes'] == 113183143)
        data = {}
        for path, entry in entries.items():
            raw = z.read(path)
            need(len(raw) == entry['bytes'] and sha(raw) == entry['sha256'])
            data[path] = raw
    return data


def event(records, kind, block):
    return one(r for r in records if r['event'] == kind and r['block'] == block)


def forecast(srv, fc, received, decision, target):
    block = decision['block']
    need(fc['forecast_id'] == received['forecast_id'] and received['seq'] < decision['seq'])
    need(fc['forecast_id'] in decision['inputs'] and received['reply_status'] == 'ok')
    c = event(srv, 'count', block)
    answer = event(srv, 'count_answer', block)
    need(c['count_id'] == answer['count_id'] == fc['count_id'] and answer['reply_written'])
    need(c['seq'] == answer['count_seq'] == fc['count_seq'])
    need(c['window_ns'] == SECOND and fc['horizon_ms'] == 1000)
    t = c['request_perf_ns']
    begin = answer['replied_perf_ns']
    end = begin + SECOND
    need(begin >= t)
    accepts = [r['read_perf_ns'] for r in srv if r['event'] == 'accept']
    need(any(x >= end for x in accepts) or any(
        r['event'] == 'close' and r['perf_ns'] >= end and r['owed'] == 0 for r in srv))
    n = sum(t - SECOND <= x < t for x in accepts)
    actual = sum(begin <= x < end for x in accepts)
    need(n == fc['point_accepts'] == c['accepts'] == fc['accepts'])
    h = max(2, 1 + isqrt(4*n - 1) if n else 0)
    lo, hi = max(0, n - h), n + h
    need([lo, hi] == [fc['interval_low_accepts'], fc['interval_high_accepts']])
    need(fc['capacity_accepts'] == 100 and fc['threshold_permille'] == 500)
    need(10*n == received['value_permille'] == fc['value_permille'])
    need(fc['side'] == ('high' if n >= 50 else 'low'))
    return dict(n=n, actual=actual, error=n-actual, lo=lo, hi=hi,
                covered=lo <= actual <= hi, side=fc['side'] == target,
                separated=hi < 50 if target == 'low' else lo >= 50,
                actual_side=(actual >= 50) == (target == 'high'))


def tasks(rec, coord, decision):
    block = decision['block']
    obs = event(rec, 'observe', block)
    start = event(rec, 'clock_start', block)
    need(obs['observe_id'] in decision['inputs'])
    need(obs['line_clock'] == dict(start_seq=start['seq'], until_ns=obs['perf_ns']-start['perf_ns']))
    by_key = {}
    prefixes = []
    for task in obs['tasks']:
        r = one(d for d in coord if d['event'] == 'declare' and d['block'] == block
                and all(task[k] == d[k] for k in ('session', 'task', 'operation')))
        key = r['key']
        by_key[key] = r['side']
        before = [e for e in rec if e.get('task') == task['task'] and e.get('block') == block
                  and e['seq'] < obs['seq']]
        lines = [dict(seq=e['seq'], bytes=e['line_bytes'],
                      occurred_ns=e['end_perf_ns'] - start['perf_ns'],
                      received_ns=e['perf_ns'] - start['perf_ns'])
                 for e in before if e['event'] == 'line' and e['bound'] and e['lf']]
        registered = one(row for row in decision['package']['tasks'] if row['key'] == key)
        need(task['lines_complete'] and registered['lines_complete'])
        need(lines == task['lines'] == registered['lines'])
        parts = [e['part'] for e in before if e['event'] == 'part']
        need(parts in ([1, 2], [1, 2, 3]))
        expected = 'active' if r['side'] == 'additional' and 3 not in parts else 'quiet'
        need(decision['diagnostic_reference'][key] == expected)
        prefixes.append((r['side'], expected, lines))
    need(sorted(by_key.values()) == ['additional', 'regular'])
    actions = {}
    for shadow in decision['shadow']:
        by_side = {by_key[a['key']]: a['action'] for a in shadow['actions']}
        need(len(shadow['actions']) == len(by_side) == 2)
        actions[shadow['mode']] = [by_side[k] for k in ('regular', 'additional')]
    need(sorted(actions) == ['D', 'K', 'P'])
    need(decision['assigned'] == one(r['actions'] for r in decision['shadow']
                                     if r['mode'] == decision['pilot_mode']))
    return actions, prefixes, obs['line_clock']['until_ns']


def read(data):
    need(sha(data['plan.json']) == PLAN)
    plan = json.loads(data['plan.json'])
    runs = json.loads(data['runs.json'])
    need(runs['run_kind'] == 'trial' and runs['stage'] == 1 and runs['estimator'] is None)
    need(runs['plan_sha256'] == PLAN and len(runs['runs']) == 48)
    seen = set()
    for run in runs['runs']:
        need(run['completed'] and run['error'] is None and len(run['blocks']) == 3)
        need(all(c['returncode'] == 0 for c in run['children']))
        folder = run['run'] + '/'

        def journal(path):
            name = one(k for k in data if k.startswith(folder + path) and k.endswith('.jsonl'))
            records = [json.loads(line) for line in data[name].splitlines()]
            need([e['seq'] for e in records] == list(range(1, len(records)+1)))
            return records

        coord = journal('journals/coordinator')
        srv = journal('journals/service-')
        rec = journal('journals/recipient-')
        ctrl = journal('loop/controller-')
        fore = journal('loop/forecaster-')
        need([r['event'] for r in journal('loop/executor-')] == ['start', 'close'])
        for b in run['blocks']:
            key = b['control']
            need(key not in seen)
            seen.add(key)
            spec = one(p for p in plan['blocks'] if p['control'] == key)
            path = f"blocks/block-{b['order']:03d}.json"
            raw = data[folder + path]
            need(sha(raw) == run['block_files'][path])
            row = json.loads(raw)
            block = row['block']
            need(key == row['control'] == row['row']['control'])
            need(row['row']['integrity_accepted'] and row['row']['status'] == 'confirmed')
            need(not row['applied'] and not row['recount_error'])
            declared = event(coord, 'declare_block', block)
            need(all(declared[k] == spec[k] for k in
                     ('control', 'policy', 'cell', 'b_state', 'rate', 'position', 'triple')))
            need(declared['pilot_mode'] == spec['mode'] == b['mode'])
            need(run['triple'] == spec['triple'] and b['order'] == spec['position'])
            d = event(ctrl, 'decision', block)
            refused = event(ctrl, 'not_executed', block)
            result = run['decisions'][key]
            need(not result['executed'] and not d['execute'] and result['status'] == 'ok')
            need(d['decision_id'] == refused['decision_id'] == result['decision_id'])
            need(d['pilot_mode'] == b['mode'] and refused['reason'] == 'trial')
            fc = forecast(srv, event(fore, 'load_forecast', block),
                          event(ctrl, 'forecast_received', block), d, spec['rate'])
            actions, prefixes, until = tasks(rec, coord, d)
            yield dict(control=key, cell=spec['cell'], actions=actions, until=until,
                       inputs=prefixes, forecast=fc, confirmed=row['row']['confirmed_once_in_block'])
    need(len(seen) == len(plan['blocks']) == 144)


def summary(rows):
    counts = {}
    for key in ['c1', 'c2', 'c3', 'c4', 'all']:
        group = [r for r in rows if key in ('all', r['cell'])]
        f = [r['forecast'] for r in group]
        n = len(f)
        need(n == (144 if key == 'all' else 36))
        out = dict(n=n, confirmed=sum(r['confirmed'] for r in group))
        for field in ('side', 'actual_side', 'separated', 'covered'):
            out[field] = sum(v[field] for v in f)
        for field in ('n', 'actual', 'lo', 'hi', 'error'):
            values = [v[field] for v in f]
            out[field+'_range'] = [min(values), max(values)]
        out['signed_sum'] = sum(v['error'] for v in f)
        out['absolute_sum'] = sum(abs(v['error']) for v in f)
        out['shadow_switches_A_B'] = {
            k: [sum(r['actions'][k][i] == 'switch_variant' for r in group) for i in range(2)]
            for k in 'KPD'}
        out['shadow_disagreements'] = {a+b: sum(r['actions'][a] != r['actions'][b] for r in group)
                                       for a, b in ('KP', 'KD', 'PD')}
        out['reference'] = dict(Counter(side + '/' + label
                                        for r in group for side, label, _ in r['inputs']))
        out['prefixes'] = dict(Counter(
            side + '/' + label + '/' + ','.join(str(e['bytes']) for e in events
                                                if e['received_ns'] < 800_000_000)
            for r in group for side, label, events in r['inputs']))
        out['different_tasks'] = {a+b: sum(x != y for r in group
                                          for x, y in zip(r['actions'][a], r['actions'][b]))
                                  for a, b in ('KP', 'KD', 'PD')}
        out['count_only_correct'] = sum(
            ('active' if sum(e['received_ns'] < 800_000_000 for e in events) == 5 else 'quiet') == label
            for r in group for _, label, events in r['inputs'])
        counts[key] = out
    return dict(plan=PLAN, list_sha256=LIST, trial_only=True, executed=0, estimator=None, cells=counts)


if __name__ == '__main__':
    print(json.dumps(summary(list(read(load_zip(*sys.argv[1:])))), indent=2, sort_keys=True))
