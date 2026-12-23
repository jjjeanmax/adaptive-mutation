"""Bounds from archived four-step observations. No prediction of a fifth step."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIMIT = 3_000_000_000
POLICIES = ('static', 'phase', 'observable', 'ledger_phase', 'ledger_direct')


def require(ok):
    if not ok:
        raise ValueError('inconsistent observation, time or binding')


def key(item):
    ident = item['identity']
    return ident['session'], ident['task'], ident['operation']


def rows(folder, name):
    with (folder / (name + '.jsonl')).open(encoding='utf-8') as stream:
        for line in stream:
            yield json.loads(line)


def put(mapping, k, row):
    require(k not in mapping)
    mapping[k] = row


def joint_bounds(regular, extra):
    """1 if delivered and 0 if known absent by deadline. None means unobserved."""
    if regular == 0 or extra == 1:
        return 0, 0
    return (1, 1) if regular == 1 and extra == 0 else (0, 1)


def recount(series):
    folder = HERE.parent / 'closed_loop' / series / 'observed'
    index = json.loads((folder / 'index.json').read_bytes())
    for name in ('truth', 'recorder', 'calls', 'service'):
        path = folder / (name + '.jsonl')
        require(sha256(path.read_bytes()).hexdigest() == index[path.name])

    starts, receipts, service, trace = {}, {}, {}, {}
    for item in rows(folder, 'service'):
        if item['kind'] == 'step':
            row = item['answer']['row']
            put(service, (key(item), row['slot']), row)
    for item in rows(folder, 'recorder'):
        if item.get('kind') == 'receipt':
            put(receipts, (key(item), item['answer']['slot']), item)
    for item in rows(folder, 'calls'):
        reply = item['reply']
        k = key(reply)
        if reply['kind'] == 'next':
            put(starts, k, item['sent'])
        if reply['kind'] != 'receipt':
            continue
        slot = reply['answer']['slot']
        require(reply == receipts[k, slot] and item['inputs']['observed'] == service[k, slot])
        require(item['sent'] <= item['arrived'])
        put(trace, (k, slot), item['arrived'])
    require(len(starts) == 1600 and len(trace) == 6400 and
            trace.keys() == receipts.keys() == service.keys())
    pairs = defaultdict(dict)
    seen = set()
    ages, censored, gaps = [], [], []
    missing = Counter()
    for item in rows(folder, 'truth'):
        if set(item) == {'seed'}:
            continue
        k = key(item)
        require(k not in seen and type(item['extra']) is bool)
        seen.add(k)
        ticks = [(k, i) for i in range(1, 5)]
        arrivals = [trace[t] for t in ticks]
        require(starts[k] <= arrivals[0] and arrivals == sorted(arrivals))
        gaps.extend(b-a for a, b in zip(arrivals, arrivals[1:]))
        age = arrivals[-1] - starts[k]
        require(age < LIMIT)
        ages.append(age)
        results = [receipts[t]['answer'] for t in ticks]
        counts = [r['count'] for r in results]
        require(all(r['complete'] is (r['count'] == 3) for r in results))
        delivered = 1 if counts[-1] == 3 else None
        if delivered is None:
            require(counts == [0, 0, 1, 2] and
                    [service[t]['task']['status'] for t in ticks] == [410, 'renewed', 200, 200])
            missing[item['reference']] += 1
            censored.append(age)
        group = item['policy'], item['block'], item['case'], item['link']
        put(pairs[group], item['extra'], delivered)
    require(seen == starts.keys() and len(pairs) == 800)
    result = {}
    blocks = None
    for p in POLICIES:
        groups = {k[1:]: v for k, v in pairs.items() if k[0] == p}
        require(len(groups) == 160 and (blocks is None or blocks == groups.keys()))
        blocks = groups.keys()
        bounds = [joint_bounds(g[False], g[True]) for g in groups.values()]
        result[p] = dict(pairs=len(bounds),
                         regular_unknown=sum(g[False] is None for g in groups.values()),
                         extra_unknown=sum(g[True] is None for g in groups.values()),
                         lower=sum(x for x, _ in bounds), upper=sum(y for _, y in bounds))
    a, b = result['ledger_phase'], result['phase']
    return dict(policies=result, ledger_minus_phase=[a['lower']-b['upper'], a['upper']-b['lower']],
                last_receipt_max_ns=max(ages), max_observed_step_gap_ns=max(gaps),
                unfinished_ns=[min(censored), max(censored)],
                missing_by_role=dict(sorted(missing.items())), unknown=len(censored))


def compute():
    return {s:recount(s) for s in ('ledger48', 'disagreement48', 'approval49')}


if __name__ == '__main__':
    report = compute()
    require(report == json.loads((HERE / 'horizon55.json').read_bytes()))
    print(json.dumps(report, sort_keys=True))
