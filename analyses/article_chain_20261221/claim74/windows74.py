"""Independent, read-only recount of the primary jobs and overlap of both lanes."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
from pathlib import Path
import gzip
import json


HERE = Path(__file__).resolve().parent
LIMIT = 250_000_000
CASES = ('clean', 'one', 'both', 'lost', 'borrow', 'stale', 'wrong', 'common')


def check(condition, message):
    if not condition:
        raise ValueError(message)


def archive():
    raw = {p.stem: gzip.decompress(p.read_bytes()) for p in (HERE / 'full').glob('*.gz')}
    hashes = {name: sha256(value).hexdigest() for name, value in raw.items()}
    check(hashes == json.loads((HERE / 'hashes.json').read_bytes())['full'], 'archive hashes')
    check(hashes['observed.jsonl'] == json.loads(raw['finish.json'])['observed'], 'observation seal')
    plan = json.loads(raw['plan.json'])
    grid = product(range(1, 6), ('sql', 'python'), (1, 32), ('open', 'fixed', 'amended'),
                   (0, 1), (0, 1), CASES)
    check(sorted(map(tuple, plan['plan'])) == sorted(grid), 'factor grid')
    rows = {name[:-6]: list(map(json.loads, data.splitlines()))
            for name, data in raw.items() if name.endswith('.jsonl')}
    return plan, rows


def reference(work, ids, owner, size):
    """Use the nonempty output table and destination counter, not the order."""
    ((kind, entries),) = [(i, seq) for i, seq in enumerate(work['rows'], 1) if seq]
    check(len(entries) == size and sorted(work['units']) == [0, 0, 1], 'output counters')
    recipient = ids[work['units'].index(1)]
    return kind, recipient, 'q0' if recipient == owner else f'q{kind}'


def recount():
    plan, rows = archive()
    owners = {tuple(o['attempt']): o['chain'][0] for o in rows['owner']}
    check(len(owners) == len(rows['owner']) == 3840, 'owner keys')
    work = {}
    overlap = defaultdict(Counter)
    for pair in rows['receiver']:
        tag = pair['tag']
        left, right = pair['work']
        for job in (left, right):
            key = (tag, tuple(job['attempt']))
            check(key not in work and key[1] in owners, 'receiver key')
            work[key] = job, pair['ids']
        ends = min(left['committing'], right['committing'])
        overlap[tag].update({
            'pairs': 1,
            'start_finish': max(left['start'], right['start']) < min(left['finish'], right['finish']),
            'read_commit': max(left['read'], right['read']) < ends,
            'result_commit': max(left['actual']['at'], right['actual']['at']) < ends,
        })
    check(len(work) == 7680, 'work cardinality')

    times = defaultdict(list)
    counts = defaultdict(Counter)
    extra = Counter()
    seen = set()
    for n, (cfg, roll, event) in enumerate(zip(plan['plan'], plan['rolls'], rows['observed'], strict=True)):
        kind, _, size, access, _, changed, case = cfg
        lane = roll[0]
        frame = event['frame']
        key = tuple(frame['keys'][lane])
        check(event['index'] == n and key not in seen and lane in (0, 1), 'primary key')
        seen.add(key)
        m, ids = work['measured', key]
        c, plain_ids = work['plain', key]
        truth = reference(m, ids, owners[key], size)
        check(truth == reference(c, plain_ids, owners[key], size), 'control output')
        label = truth[2]
        check(truth[:2] == (kind, frame['destination'][lane]) and (label != 'q0') == changed, 'plan')
        update = event['measured']['updates'][lane]
        answer = update['answers']['bounded']['phases']
        received = update['received']
        check(m['opened'] <= m['start'] <= m['read'] <= m['actual']['at'] < update['receipt']
              <= update['issued'] <= received <= m['committing'] <= m['finish'], 'clock order')
        elapsed = received - m['opened']
        lag = received - m['actual']['at']
        span = c['committing'] - c['actual']['at']
        live = elapsed <= LIMIT and received < min(m['committing'], frame['stamp'] + LIMIT)
        timely = live and lag < span
        for name, value in [('elapsed', elapsed), ('lag', lag), ('span', span)]:
            times[name].append(value)

        # A check of the design, independent of the matching implementation.
        # These predictions are specific to fresh inputs and an informative copy.
        correct = answer == [label]
        excluded = label not in answer
        extra['copy_before_start'] += m['prepared']['at'] < m['start']
        extra['copy_received'] += update['copy'] == m['prepared']
        extra['live'] += live
        extra['correct_cells'] += access != 'open' and case in ('clean', 'one', 'lost', 'borrow')
        extra['excluded_cells'] += access != 'open' and case == 'common'
        extra['routine_as_other'] += excluded and label == 'q0'
        extra['other_as_routine'] += excluded and answer == ['q0']
        if access == 'open':
            check(len(answer) > 1, 'open choice narrowed')
        if m['prepared'] == update['copy'] and live:
            other = 'q0' if changed else f'q{kind}'
            expected = sorted((label, other))
            if access != 'open':
                if case in ('clean', 'one', 'lost', 'borrow'):
                    expected = [label]
                elif case == 'common':
                    expected = [other]
            check(answer == expected, f'phase set at index {n}')
        summary = dict(n=1, correct=correct, strict_correct=correct and timely,
                       live_correct=correct and live, excluded=excluded,
                       ambiguous=len(answer) > 1, late=not timely)
        for group in ('all', label, str(size), access, case, 'plain' if roll[-1] else 'measured'):
            counts[group].update(summary)

    # Compare only after reconstruction. No computed answer or time from the
    # project auditor is used for classification, grouping or deadline checks.
    p95 = {k: sorted(seq)[(95 * len(seq) - 1) // 100] for k, seq in times.items()}
    saved = json.loads((HERE / 'full.json').read_bytes())
    check(p95 == saved['duration_ns'] and dict(counts['all']) == saved['all'], 'published totals')
    for group in ('phase', 'length', 'access', 'case', 'order'):
        for name, summary in saved[group].items():
            check(dict(counts[name]) == summary, f'group {name}')
    passed = [q for q in sorted(counts) if q.startswith('q')
              and 5 * counts[q]['strict_correct'] >= 4 * counts[q]['n']
              and 20 * counts[q]['excluded'] <= counts[q]['n']]
    check(passed == saved['pass_both'], 'phase criteria')
    return dict(primary=counts, extra=extra, p95_ns=p95, overlap=overlap, pass_both=passed)


if __name__ == '__main__':
    print(json.dumps(recount(), sort_keys=True, indent=2))
