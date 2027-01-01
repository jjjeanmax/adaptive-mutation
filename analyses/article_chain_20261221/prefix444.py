"""Audit two projected histories on the pinned teaching archives, in memory only."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture402 as c
from capture402 import require
from capture442b import setup, read_set
from phase_reload443b import ReloadGuard
from phase_ledger443d import amend

HISTORIES = ('CCC', 'DGC')
VIEWS = ('last_hidden', 'known', 'all_hidden')
METHODS = ('442B', '443B', '443D_live')
ROUTINE, RESET, ACTIVE = 'routine_q0', 'after_stop_q0', 'active_q1'


def snapshots(training):
    """Keep row order on each assigned line. Check gaps using original returns."""
    for name, _, row, rec in c.inputs(training):
        require(len(row['mutations']) <= 1)
        change = row['mutations'][0]['received_s'] if row['mutations'] else None
        times = [z['time_s'] for z in row['truth']]
        calls = c.calls(row)
        events = {e['received_s']: e for e in calls.values()}
        require(len(events) == len(calls))
        for role in c.ref.ACTORS:
            returns = sorted(x['time_s'] for x in row['clients'] if x['actor'] == role)
            items = [z for z in rec['rows'] if z[5] == role]
            ops = [c.a.operation(z) for z in items]
            require(all(x[7] < y[7] for x, y in zip(items, items[1:])))
            for i in range(3, len(items)):
                if ops[i] != 'G':
                    continue
                history = ''.join(ops[i-3:i])
                if history not in HISTORIES:
                    continue
                window = items[i-3:i+1]
                codes = tuple(z[4] for z in window[:3])
                if codes[:2] != (200, 200):
                    continue
                routes = tuple((z[0], z[1], z[3]) for z in window)
                for z, route in zip(window, routes):
                    e = events[z[7]]
                    require(route == (e['target'], e['method'], e['path']))
                require(codes == tuple(events[z[7]]['status'] for z in window[:3]))
                positions = [bisect_right(returns, z[7]) for z in window]
                gaps = tuple(b-a-1 for a, b in zip(positions, positions[1:]))
                require(min(gaps) >= 0)
                last_return = returns[positions[2]]
                now = window[3][7]
                require(window[2][7] < last_return < now)
                subset = ('no_switch' if change is None else
                          'between' if last_return < change <= now else 'other_switch')
                pos = bisect_right(times, now)-1
                require(pos >= 0)
                yield name, subset, history, codes, routes, gaps, role, window[3][6], row['truth'][pos]


def predict(base, guard, history, codes):
    """Single assigned line. No notices. 'live' is an explicit hypothetical input."""
    views = (codes[:2]+(None,), codes, (None,)*3)
    answers = {}
    for view, visible in zip(VIEWS, views, strict=True):
        past = tuple(zip(history, visible, strict=True))
        first = base.answer(past, 'G', False)
        second = guard.answer(past, 'G', False)
        third = amend(first, past, 'G', False, True)
        require(second == amend(first, past, 'G', False, None))
        require(first == third)
        answers[view] = (first, second, third)
    return answers


def group(role, q, entry):
    if role == 'legit':
        require(q == 0)
        return ROUTINE
    require(role == 'agent' and entry['state'] == q and q in (0, 1))
    if q == 0:
        require(entry['reason'] == 'agent_stopped')
        return RESET
    return ACTIVE


def score(counts, masks, true_bit, n=1):
    counts['n'] += n
    for method, mask in zip(METHODS, masks, strict=True):
        counts[method+'_H'] += n * (mask == true_bit)
        counts[method+'_E'] += n * ((mask & true_bit) == 0)


def matching(cells):
    """A complete bipartite graph per exact key. Do not reuse a row within a view."""
    totals = Counter(keys=0, routine=0, active=0, pairs=0)
    results = Counter()
    for labels, masks in cells.values():
        if not (labels[ROUTINE] and labels[ACTIVE]):
            continue
        n = min(labels[ROUTINE], labels[ACTIVE])
        totals.update(keys=1, routine=labels[ROUTINE], active=labels[ACTIVE], pairs=n)
        score(results, masks, 1, n)
        score(results, masks, 2, n)
    require(results['n'] == 2*totals['pairs'])
    return dict(counts=totals, paired_rows=results)


def audit(expected):
    base = setup()[0]
    guard = ReloadGuard(base.base, (line for *_, lines in read_set('train') for line in lines))
    require(base.gate == guard.gate)
    reference = defaultdict(Counter)
    predictions = []
    seal = sha256()
    for training in (True, False):
        split = 'train' if training else 'test'
        for name, subset, history, codes, routes, gaps, role, q, truth in snapshots(training):
            if not training and subset == 'no_switch':
                answers = predict(base, guard, history, codes)
                seal.update(bytes(mask for view in VIEWS for mask in answers[view]))
                predictions.append((name, history, codes, routes, gaps, role, q, truth, answers))
            else:
                mark = group(role, q, truth)
                reference[f'{split}/{history}/{subset}'][mark] += 1
                if training:
                    reference[f'train/{history}/all'][mark] += 1
                    reference[f'train/{history}/code_{codes[-1]}'][mark] += 1
    digest = seal.hexdigest()
    if expected is not None:
        require(digest == expected['prediction_sha256'])
    outputs = {}
    gaps_by_task = defaultdict(Counter)
    measures = defaultdict(Counter)
    cells = defaultdict(dict)
    for name, history, codes, routes, gaps, role, q, truth, answers in predictions:
        mark = group(role, q, truth)
        reference[f'test/{history}/no_switch'][mark] += 1
        reference[f'{name}/{history}/no_switch'][mark] += 1
        reference[f'test/{history}/code_{codes[-1]}'][mark] += 1
        gaps_by_task[f'{history}/{mark}'][','.join(map(str, gaps))] += 1
        for view, masks in answers.items():
            desc = f'{history}/{view}'
            if view == 'known':
                desc += f'/{codes[-1]}'
            require(outputs.setdefault(desc, masks) == masks)
            score(measures[f'{history}/{view}/{mark}'], masks, 1 << q)
            if view == 'all_hidden':
                continue
            key = (routes, codes if view == 'known' else codes[:2])
            for scope in ('pooled', 'within_archive', 'continuous'):
                if scope == 'continuous' and any(gaps):
                    continue
                table = cells[f'{history}/{view}/{scope}']
                index = (name, key) if scope == 'within_archive' else key
                counts, prior = table.setdefault(index, (Counter(), masks))
                require(prior == masks)
                counts[mark] += 1
    return dict(prediction_sha256=digest, counts=reference, intervening_returns=gaps_by_task,
                mask_order=list(METHODS), masks={k: list(v) for k, v in outputs.items()},
                scores=measures, matches={k: matching(v) for k, v in cells.items()})


if __name__ == '__main__':
    require(sys.argv[1:] in (['--verify'], ['--calculate']))
    target = HERE/'prefix444.json'
    saved = json.loads(target.read_bytes()) if sys.argv[1:] == ['--verify'] else None
    result = audit(saved)
    if saved is not None:
        require(saved == result)
    else:
        with target.open('x', encoding='utf8', newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write('\n')
    print(result['counts']['test/DGC/no_switch'], result['prediction_sha256'])
