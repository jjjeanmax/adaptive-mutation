"""Audit PLAN396 aggregates. No primary rows, model imports or timing replay."""
from itertools import product
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
WORK = ('fast', 'busy')
ROLES = ('q0', 'q3', 'q5')
ARMS = ('frequency', 'majority', 'raw', 'last', 'full', 'loss', 'missing', 'shifted', 'safe')
ORDER = ('ordered', 'wrong_order', 'unknown_order')
FIELDS = ('n', 'correct', 'excluded', 'uncertain', 'own', 'strict', 'delivery',
          'processing', *ORDER, 'timely_order')
N = 12 * 3 * 2


def need(condition, detail):
    if not condition:
        raise ValueError(f'396: {detail}')


def unique(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), 'duplicate JSON key')
    return result


def read(name):
    return json.loads((HERE / (name + '.json')).read_text('utf8'), object_pairs_hook=unique)


def bound(triples):
    """Optimistic ceiling for one deterministic mask per matched triple.

    Every singleton hits one role and excludes the other two. Replacing a
    non-singleton with the whole set cannot cost a hit or add an exclusion.
    Allow even different predictions on separate but otherwise equal triples.
    """
    budget = triples // 20
    choices = (x for x in product(range(budget + 1), repeat=3)
               if sum(x) <= triples and all(sum(x) - v <= budget for v in x))
    best = max(choices, key=lambda x: (sum(x), min(x), x))
    need(sum(best) == 3 * budget // 2, 'exclusion bound')
    return dict(triples=triples, per_role_budget=budget, max_hits=sum(best),
                positions=3 * triples, witness=dict(zip(ROLES, best)))


def check_row(key, r):
    need(set(r) == set(FIELDS), (key, 'fields'))
    need(r['n'] == N and all(type(v) is int and 0 <= v <= N for v in r.values()),
         (key, 'ranges'))
    need(r['correct'] + r['excluded'] + r['uncertain'] == N, (key, 'phase balance'))
    need(sum(r[k] for k in ORDER) == N, (key, 'order balance'))
    need(r['strict'] <= r['own'] <= r['processing'] <= r['correct'], (key, 'deadlines'))
    for overall, in_time in [('correct', 'strict'), ('ordered', 'timely_order')]:
        # All arms for a job arrived together, irrespective of the hidden outcome.
        need(max(0, r[overall] + r['delivery'] - N) <= r[in_time]
             <= min(r[overall], r['delivery']), (key, in_time))


def check_triples(prefix, arm, rows):
    zero, three, five = rows
    counts = tuple(zero[k] for k in ORDER)
    need(all(tuple(row[k] for k in ORDER) == counts for row in rows), (prefix, 'shared input'))
    if arm == 'safe':
        need(all(r['uncertain'] == N for r in rows), (prefix, 'safe phases'))
        return
    demand, offer, unknown = zero['correct'], zero['excluded'], zero['uncertain']
    ordered, wrong, unclear = counts
    need(unknown == unclear, (prefix, 'ambiguous direction'))
    need(all(r['correct'] == 0 and r['excluded'] == demand and r['uncertain'] == offer + unknown
             for r in (three, five)), (prefix, 'direction to phase'))
    # Reconstruct the two known output columns of the order confusion table.
    # Each true initiator occurs exactly 36 times. Unknowns fill unused slots.
    possible = False
    for dd in range(demand + 1):
        oo = ordered - dd
        od, do = demand - dd, offer - oo
        if min(oo, od, do) >= 0 and do + od == wrong and max(dd + do, oo + od) <= N // 2:
            possible = True
            break
    need(possible, (prefix, 'initiator balance'))
    if arm in ('frequency', 'missing'):
        need(unknown == N, (prefix, 'mandatory abstention'))
    if arm == 'majority':
        need(counts == (24, 24, 24) and demand == offer == 24, (prefix, 'history grid'))


def verify(doc, seal):
    need(isinstance(seal, dict) and seal and
         json.dumps(doc['seal'], sort_keys=True) == json.dumps(seal, sort_keys=True),
         'seal396.json mismatch')
    g = doc['groups']
    need(set(g) == {f'work/{w}/{q}/{a}' for w, q, a in product(WORK, ROLES, ARMS)},
         'incomplete or unexpected groups')
    for key, row in g.items():
        check_row(key, row)
    for w, arm in product(WORK, ARMS):
        check_triples((w, arm), arm, [g[f'work/{w}/{q}/{arm}'] for q in ROLES])
    for w, q in product(WORK, ROLES):
        group = {a: g[f'work/{w}/{q}/{a}'] for a in ARMS}
        need(len({r['delivery'] for r in group.values()}) == 1, (w, q, 'shared delivery'))
        full = group['full']
        need(all(full[k] == group['safe'][k] for k in (*ORDER, 'timely_order')),
             (w, q, 'safe order'))
        for arm in ('last', 'loss'):
            partial = group[arm]
            # Intersecting both valid calibration sets can resolve uncertainty
            # but cannot reverse an already determined order.
            for k in ('ordered', 'wrong_order', 'correct', 'excluded'):
                need(partial[k] <= full[k], (w, q, arm, k))
            for k in ('strict', 'own', 'processing', 'timely_order'):
                total = 'ordered' if k == 'timely_order' else 'correct'
                need(0 <= full[k] - partial[k] <= full[total] - partial[total],
                     (w, q, arm, k))
    # Totals are repeated measurements on the same prefixes, not independent trials.
    totals = {a: {k: sum(g[f'work/{w}/{q}/{a}'][k] for w, q in product(WORK, ROLES))
                  for k in FIELDS} for a in ARMS}
    for a, row in totals.items():
        need(row['n'] == 432 and row['excluded'] >= 2 * row['correct'], (a, 'totals'))
    return dict(groups=len(g), totals=totals, ceiling_by_work=bound(N), ceiling_pooled=bound(2*N))


if __name__ == '__main__':
    print(json.dumps(verify(read('results396'), read('seal396')), separators=(',', ':')))
