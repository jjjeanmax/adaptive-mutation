"""Retrospective controls for the two EVE receiver archives (no incident labels)."""
import argparse
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path

if __package__:
    from . import verify_handle_outcomes as h, verify_watch_outcomes as w
else:
    import verify_handle_outcomes as h
    import verify_watch_outcomes as w


require = h.require
HERE = Path(__file__).resolve().parent
COORDS = ('session', 'task', 'version', 'index', 'slot')


def limit(rows, history):
    """Exact finite-table optimum with 5% exclusion budgets for EACH conditional code.

    With this observation key only q0 and the service code k are possible.
    A larger set cannot improve on returning both. Each service spends its own
    error budget and a shared q0 budget, hence one integer knapsack dimension.
    """
    totals = Counter()
    cells = defaultdict(Counter)
    for ticket, k, previous, current, _ in rows:
        key = (k, ticket, previous if history else None)
        y = 0 if current else k
        cells[key][y] += 1
        totals[y] += 1
    cap = [totals[k]//20 for k in range(6)]
    best = {0: 0}
    for k in range(1, 6):
        group = [(v[0], v[k]) for key, v in cells.items() if key[0] == k]
        choices = {}
        for answer in product((0, k, None), repeat=len(group)):
            misses0 = misses_k = hits = 0
            for (routine, other), prediction in zip(group, answer):
                if prediction == 0:
                    hits += routine
                    misses_k += other
                elif prediction == k:
                    hits += other
                    misses0 += routine
            if misses_k <= cap[k] and misses0 <= cap[0]:
                choices[misses0] = max(choices.get(misses0, 0), hits)
        new = {}
        for spent, hits in best.items():
            for cost, gain in choices.items():
                if spent + cost <= cap[0]:
                    new[spent+cost] = max(new.get(spent+cost, 0), hits+gain)
        best = new
    return dict(cells=len(cells), ambiguous=sum(len(c) > 1 for c in cells.values()),
                required=sum((4*totals[k]+4)//5 for k in range(6)),
                unrestricted=sum(max(c.values()) for c in cells.values()),
                with_exclusion_caps=max(best.values()), caps=cap,
                counts=[dict(code=k, declared_local=t, previous_local=p, local=c[0], review=c[k])
                        for (k, t, p), c in sorted(cells.items())])


def compare(rows):
    # A and B have no decoded meaning. Select their orientation to reproduce
    # declared routes on the first half, without using outcomes or the role key.
    fit, test = rows[:512], rows[512:]
    def opaque(local):
        return 'B' if local else 'A'

    scores = {a: sum(t == (opaque(cur) == a) for t, _, _, cur, _ in fit) for a in ('A', 'B')}
    require(scores['A'] != scores['B'], 'orientation tie')
    chosen = max(scores, key=scores.get)
    decoded = {a: sum((opaque(c) == a) == c for _, _, _, c, _ in test) for a in ('A', 'B')}
    policy = {}
    for name, rule in [('all', lambda t, c: True), ('order', lambda t, c: t),
                       ('current', lambda t, c: c), ('both', lambda t, c: t and c)]:
        counts = Counter(('local' if final else 'review', rule(t, c))
                         for t, _, _, c, final in rows)
        policy[name] = {key: dict(allow=counts[key, True], hold=counts[key, False])
                        for key in ('local', 'review')}
    return dict(operations=len(rows),
                fit_against_order=dict(fit_scores=scores, selected=chosen,
                                       test_correct=decoded[chosen], test_size=len(test),
                                       test_order_agrees=sum(t == c for t, _, _, c, _ in test)),
                order_and_service=limit(rows, False),
                paired_at_end=policy)


def extract(calls, predictions, key, frozen):
    """Simple comparator. Use only service, issue and directory replies strictly before each tick."""
    stream = iter(calls)
    next_call = next(stream, None)
    ledger, directory, service = {}, {}, {}
    points = {}
    last = -1
    for p in predictions:
        tick = p['tick_ns']
        require(last < tick <= p['issued_ns'] <= p['received_ns'] <= frozen, 'bad prediction timing')
        last = tick
        while next_call is not None and next_call['arrived_ns'] < tick:
            c, next_call = next_call, next(stream, None)
            peer, r = c['peer'], c['reply']
            if peer not in ('ledger', 'handle_audit', 'service'):
                continue
            coords = tuple(r[k] for k in COORDS)
            if peer == 'ledger':
                if r['op'] == 'issue':
                    ledger[coords] = r['ticket'] is not None
                continue
            binding = (*coords, r['operation'])
            if peer == 'handle_audit':
                require(r['directory'] in h.ROUTES, 'foreign directory')
                directory[binding] = r['directory'] == 'local'
            else:
                mode, = r['request']['fields']
                if mode == 'content':
                    mode = 'lookup' if r['use']['matches'] is not None else 'storage'
                service[binding, r['part']] = h.PHASE[mode]
        coords = tuple(p[k] for k in COORDS)
        binding = (*coords, p['operation'])
        part = p['part']
        cell = (4*p['index']+p['slot'], part)
        require(cell not in points and part in (1, 2), 'repeated or invalid point')
        k = service[binding, part]
        current = directory[binding]
        points[cell] = (ledger[coords], k, current, p['results'][key]['phases'])
    require(len(points) == 2048, 'incomplete decisions')
    return points


def series(module, name):
    root, pin = module.ROOT, module.INDEX
    jobs, frozen, rows = h.load(root, pin)
    seal = json.loads((root/'frozen.json').read_bytes())
    require(seal['pins']['predictions'] == json.loads((root/'index.json').read_bytes())['predictions.jsonl'],
            'unsealed estimates')
    points = extract(rows('calls'), rows('predictions'), name, frozen)
    records = module.reconcile(jobs, frozen, rows)[0]
    require(len(records) == 1024, 'wrong number of outcomes')
    cuts = {}
    for part in (1, 2):
        data = []
        direct = inverted = agree = hits = 0
        for i, record in enumerate(records):
            route, mode, initial, *rest = record
            target = (rest[0] if part == 2 and module is w else initial) == 'local'
            ticket, k, current, predicted = points[i, part]
            require(k == h.PHASE[mode] and ticket == (route == 'local'), 'bad coordinates')
            reference = 0 if target else k
            lookup = 0 if current else k
            direct += lookup == reference
            inverted += (k if current else 0) == reference
            agree += predicted == ['q'+str(lookup)]
            hits += predicted == ['q'+str(reference)]
            require(current == target, 'observed and committed locations differ')
            data.append((ticket, k, points[i, 1][2], current, rest[-1] == 'local'))
        result = compare(data)
        result.update(direct=direct, reversed=inverted, estimator_correct=hits, same_as_estimator=agree)
        if part == 2:
            result['order_service_previous'] = limit(data, True)
        cuts[str(part)] = result
    return dict(index=pin, cuts=cuts)


def report():
    return dict(handle=series(h, 'observed'), watch=series(w, 'dual'),
                scope='Post hoc. Only synthetic directory roles. No intervention or incident labels. '
                      'The estimator is scored as recorded. Comparator execution time was not measured.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        saved = json.loads((HERE/'receiver_rules.json').read_bytes(), object_pairs_hook=h.unique)
        require(h.same(result, saved), 'receiver controls differ')
        print('OK 2048 operations, 4096 decisions and four simulated policies at each cut')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
