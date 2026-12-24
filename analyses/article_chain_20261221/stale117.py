"""Passive request/receipt/application comparison on the two recorded schedules of 115."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from decimal import localcontext
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from join115 import frozen
from score115 import b, clocks, read, require, s, stats


STEP = 50_000_000
DUE = 250_000_000
GRID = tuple(i*STEP+STEP//2 for i in range(4, 480))
RULES = ('confirm', 'current')
STATES = ('correct', 'wrong', 'uncertain', 'absent')
PERIODS = ('stable', 'to_receipt', 'after_receipt', 'both')


def dense(calls, rows):
    """Build the last received answer from each clock without access to labels."""
    times = clocks(rows)['total']
    require(len(times) == len(calls) == 477, 'grid')
    answers = {'confirm': [], 'current': []}
    for i, (cut, at, _, off, q) in enumerate(calls):
        require(cut == (i+4)*STEP and off in (0, 1, 2) and i+off < len(times)
                and at == times[i+off] and q in range(7), 'arrival')
        x, observed = rows[i][2], rows[i][-1]
        require(x in range(7) and observed in (0, 1) and (observed or x == 6),
                'unobserved current code')
        answers['confirm'].append((cut, at, q))
        answers['current'].append((cut, times[i], x))
    return {k: list(visible(v, GRID)) for k, v in answers.items()}


def visible(answers, grid):
    """One view on each grid instant. An unknown code also supersedes older calls."""
    require(all(t <= at and q in range(7) for t, at, q in answers), 'invalid answer')
    ordered = sorted(answers, key=lambda a: (a[1], a[0]))
    require(all(x < y for x, y in zip(grid, grid[1:])), 'grid order')
    active = None
    j = 0
    for use in grid:
        while j < len(ordered) and ordered[j][1] <= use:
            if active is None or active[0] < ordered[j][0]:
                active = ordered[j]
            j += 1
        yield active if active is not None and use < active[0]+DUE else None


def classify(ref, use, answer):
    """Left-limit at the request, right-continuous at receipt and application."""
    if answer is None:
        return 'absent', 'absent', None
    ts, qs = ref
    cut, at, q = answer
    require(cut <= at <= use < cut+DUE, 'timing')
    i = bisect_left(ts, cut)-1
    j = bisect_right(ts, at)-1
    k = bisect_right(ts, use)-1
    require(0 <= i <= j <= k, 'unlabelled answer')
    group = PERIODS[int(i != j)+2*int(j != k)]
    if q == 6:
        return 'uncertain', group, None
    if qs[k] == q:
        return 'correct', group, None
    return 'wrong', group, ('right' if qs[i] == q else 'wrong') + '/' + (
        'right' if qs[j] == q else 'wrong')


def bucket():
    return dict(n=0, periods=defaultdict(Counter), error_from=Counter(),
                states=Counter(dict.fromkeys(STATES, 0)), wrong_code=Counter(),
                stable_250=Counter(), stable_250_wrong=Counter())


def account(cell, outcome, answer, long_stable):
    state, period, origin = outcome
    cell['n'] += 1
    cell['states'][state] += 1
    cell['periods'][period][state] += 1
    if long_stable:
        require(period in ('stable', 'absent'), 'stale in stable subset')
        cell['stable_250'][state] += 1
    if state == 'wrong':
        cell['error_from'][origin] += 1
        cell['wrong_code'][str(answer[2])] += 1
        if long_stable:
            cell['stable_250_wrong'][str(answer[2])] += 1


def check(cell):
    n = cell['n']
    require(n == sum(cell['states'].values())
            and all(sum(d[k] for d in cell['periods'].values()) == v
                    for k, v in cell['states'].items()), 'unassigned observations')
    wrong = cell['states']['wrong']
    require(wrong == cell['error_from'].total() == cell['wrong_code'].total()
            and cell['stable_250_wrong'].total() == cell['stable_250']['wrong'],
            'unassigned errors')
    changed = cell['periods'].get('to_receipt', Counter())['wrong']
    changed_after = cell['periods'].get('after_receipt', Counter())['wrong']
    both = cell['periods'].get('both', Counter())['wrong']
    source = cell['error_from']
    cell['errors'] = dict(
        stable=cell['periods'].get('stable', Counter())['wrong'],
        transition_since_request=changed+changed_after+both,
        transition_after_receipt=changed_after+both,
        correct_at_request=source['right/right']+source['right/wrong'],
        correct_at_receipt=source['right/right']+source['wrong/right'],
        already_wrong_at_both=source['wrong/wrong'])
    require(cell['errors']['stable']+cell['errors']['transition_since_request'] == wrong,
            'transition counts')
    cell['missing_correct'] = n-cell['states']['correct']
    cell['stable_missing_correct'] = sum(v for k, v in cell['periods'].get('stable', {}).items()
                                         if k != 'correct')


def paired():
    return dict(all=Counter(), both_stable=Counter(), stable_250=Counter())


def summarize(grid):
    require(len(grid) == 72 and sum(c.total() for c in grid.values()) == 216*len(GRID),
            'coverage')
    failed = []
    for (profile, q, lane), c in sorted(grid.items()):
        n = c.total()
        require(n > 0, 'empty cell')
        if 5*c['correct'] < 4*n or 20*c['wrong'] > n:
            failed.append([profile, q, lane, n, c['correct'], c['wrong']])
    return dict(passed=18-len({tuple(it[:2]) for it in failed}), failed=failed,
                cells=[[p, q, lane, c] for (p, q, lane), c in sorted(grid.items())])


def audit(folder, mode):
    trace = read(mode+'115_trace')
    known = read(mode+'116_result')
    pin = b.sha(b.HERE/(mode+'115_trace.json'))
    require(known['trace'] == pin == read(mode+'115_result')['trace'], 'schedule identity')
    baseline = known['clocks']['recorded']['confirm']['grid']
    out = {m: dict(total=bucket(), phases=[bucket() for _ in range(6)]) for m in RULES}
    grid = {m: defaultdict(Counter) for m in RULES}
    pairs = dict(total=paired(), phases=[paired() for _ in range(6)])
    streams = set()
    for (r, _, _, _, calls, _), saved in zip(frozen(folder, mode, trace), trace['runs'], strict=True):
        require(r['run_id'] not in streams, 'reused stream')
        streams.add(r['run_id'])
        answers = dense(calls, s.p.decode(saved[3]))
        ref = stats.reference(r)
        ts, qs = ref
        for i, use in enumerate(GRID):
            k = bisect_right(ts, use)-1
            q = qs[k]
            # The outcome and subset labels below are never inputs to dense().
            long_stable = ts[k] <= use-DUE
            states = {}
            for m in RULES:
                answer = answers[m][i]
                outcome = classify(ref, use, answer)
                states[m] = outcome
                grid[m][r['profile'], q, i%4][outcome[0]] += 1
                for cell in (out[m]['total'], out[m]['phases'][q]):
                    account(cell, outcome, answer, long_stable)
            left, right = (states[m] for m in RULES)
            name = left[0]+'/'+right[0]
            for joint in (pairs['total'], pairs['phases'][q]):
                joint['all'][name] += 1
                if left[1] == right[1] == 'stable':
                    joint['both_stable'][name] += 1
                if long_stable:
                    joint['stable_250'][name] += 1
    require(len(streams) == 216 and len(GRID) == 476, 'population')
    for m in RULES:
        for cell in (out[m]['total'], *out[m]['phases']):
            check(cell)
        out[m]['grid'] = summarize(grid[m])
    require(out['confirm']['grid']['cells'] == baseline['cells']
            and out['confirm']['grid']['failed'] == baseline['failed']
            and out['confirm']['grid']['passed'] == baseline['passed'], '116 discrepancy')
    for i, joint in enumerate([*pairs['phases'], pairs['total']]):
        for n, m in enumerate(RULES):
            cell = out[m]['phases'][i] if i < 6 else out[m]['total']
            for slot, field in (('all', 'states'), ('stable_250', 'stable_250')):
                for key in STATES:
                    require(sum(count for pair, count in joint[slot].items()
                                if pair.split('/')[n] == key) == cell[field][key], 'paired margins')
    return dict(trace=pin, streams=len(streams), instants=len(streams)*len(GRID),
                comparison=pairs, **out)


if __name__ == '__main__':
    folder, *flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 60
        result = {mode: audit(Path(folder), mode) for mode in ('single', 'bursts')}
    stats.write('stale117_result', result, flags)
