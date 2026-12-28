"""Pair selection sensitivity on frozen 262 joint masks. No new forecasts."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from pairs183 import strata
import score262 as frozen
from score262 import MODES, a, check, live


DEST = Path(__file__).with_suffix('.json')


def bounds(left, right):
    """All maximum-cardinality one-to-one matchings in a complete stratum.

    Pad the shorter side with failures. In a bijection of size max(m,n),
    the smallest intersection of correct sets is obtained by placing them
    at opposite ends, the largest by nesting. Drop the padded pairs.
    """
    m, n = len(left), len(right)
    if not m or not n:
        raise ValueError('stratum needs both sides')
    if any(type(x) is not bool for seq in (left, right) for x in seq):
        raise TypeError('expected Boolean outcomes')
    u, v = sum(left), sum(right)
    low, high = max(0, u + v - max(m, n)), min(u, v)
    head = sum(x and y for x, y in zip(left, right))
    tail = sum(x and y for x, y in zip(reversed(left), reversed(right)))
    check(low <= head <= high and low <= tail <= high)
    return dict(strata=1, pairs=min(m, n), left=m, right=n,
                left_correct=u, right_correct=v, minimum=low, maximum=high,
                head=head, tail=tail, combinations=m*n, combinations_correct=u*v)


def outcomes(masks, expected, start, end, received):
    """An interval of positive length is a necessary condition, not delivery."""
    check(start <= end <= received and len(masks) == len(MODES))
    clean = masks[0] == expected
    stable = clean and all(v == expected for v in masks[1:])
    return dict(clean=clean, stable=stable, before_return=clean and start < received,
                window=clean and start < end, stable_window=stable and start < end)


def order(refs, left, right, head):
    pairs = zip(left, right) if head else zip(reversed(left), reversed(right))
    parts = Counter(earlier_q0=0, earlier_other=0, simultaneous=0)
    for i, j in pairs:
        first, second = refs[i][0], refs[j][0]
        parts['earlier_q0' if first < second else
              'earlier_other' if second < first else 'simultaneous'] += 1
    return parts


def transfers(rec, refs):
    """Post-hoc corroboration of peer receipt, never a forecast input."""
    helper = live.p
    messages = {key: source == 'flow' and bool(ok)
                for key, source, ok in helper.support.support(rec['events'])}
    calls = [e for e in rec['events'] if helper.direct(e)]
    check(len(calls) == len(refs))
    result = []
    for e, row in zip(calls, refs, strict=True):
        check(row[8] == tuple(e[k] for k in ('target','path','method','status','bytes')))
        result.append(messages[helper.support.identity(e)])
    return result


def score(root):
    check(a.c.digest(live.DEST) == frozen.LOCK)
    data = json.loads(live.DEST.read_bytes())
    check(data['arms'] == list(live.ARMS) and len(MODES) == len(set(MODES)) == 49
          and MODES[0] == 'clean')
    index = live.ARMS.index('joint')
    values = data['records']
    totals = defaultdict(lambda: defaultdict(Counter))
    checks = Counter()
    runs = queries = 0
    for i, rec in enumerate(a.ARCH.m.source(root)):
        refs = frozen.reference(rec)
        runs += 1
        queries += len(refs)
        rows = [live.unpack(values.pop(f'{i}/{mode}')) for mode in MODES]
        check(all(len(seq) == len(refs) for seq in rows))
        flags = [outcomes([x[j][index] for x in rows], 1 << r[3], r[0], r[1], r[9])
                 for j, r in enumerate(refs)]
        peer = transfers(rec, refs)
        for (q, _, _), (left, right) in strata(refs, 'inside').items():
            if not left or not right:
                continue
            keys = ['all', f'q{q}']
            if q == 4:
                kinds = {peer[k] for k in left + right}
                check(len(kinds) == 1)
                keys.append('q4_peer' if True in kinds else 'q4_no_peer')
            for mode, seq in zip(MODES, rows, strict=True):
                checks[mode, q] += sum(seq[x][index] == 1 and seq[y][index] == 1 << q
                                       for x, y in zip(left, right))
            local = {}
            for property_name in flags[left[0]]:
                local[property_name] = bounds([flags[k][property_name] for k in left],
                                              [flags[k][property_name] for k in right])
            local['order_head'] = order(refs, left, right, True)
            local['order_tail'] = order(refs, left, right, False)
            for key in keys:
                for name, result in local.items():
                    totals[key][name].update(result)
    check(not values and runs == 12 and queries == 6088)
    old = frozen.read()['calls']
    for mode in MODES:
        for q in range(1, 6):
            part = old[mode + '/joint'][f'pair_q{q}']
            check(part['correct'] == checks[mode, q])
            check(part['n'] == totals[f'q{q}']['clean']['pairs'])
    check(totals['all']['clean']['pairs'] == 524)
    for key, cells in totals.items():
        for label in ('head', 'tail'):
            check(sum(cells['order_' + label].values()) == cells['clean']['pairs'])
        if key.startswith('q4_'):
            continue
        for name, item in cells.items():
            if key == 'all':
                check(item == sum((totals[f'q{q}'][name] for q in range(1, 6)), Counter()))
            if key == 'q4':
                check(item == totals['q4_peer'][name] + totals['q4_no_peer'][name])
    return dict(seal=frozen.LOCK, arm='joint', modes=len(MODES), runs=runs,
                queries=queries, delivery=None, use=None, corporate=None, results=totals)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = score(args.root)
    if args.write:
        DEST.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf8')
    check(result == json.loads(DEST.read_bytes()))
    print('264 OK. Each tuple: pairs, minimum, maximum, head, tail.')
    for name in ('all','q1','q2','q3','q4','q5','q4_peer','q4_no_peer'):
        print(name, {k: tuple(values[x] for x in ('pairs','minimum','maximum','head','tail'))
                     for k, values in result['results'][name].items() if 'order' not in k})
