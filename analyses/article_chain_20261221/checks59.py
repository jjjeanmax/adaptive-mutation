"""Exploration on the already opened series 59. No prediction timestamps inferred."""
from collections import Counter, defaultdict
from copy import deepcopy
import gzip
import json
from pathlib import Path
from statistics import median
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'local59'))
import audit59 as trial
from workflow_phase_review.task_quota import bound, pending


def read(name):
    with gzip.open(HERE / name / 'full' / 'observed.jsonl.gz') as stream:
        return [json.loads(line) for line in stream]


def estimate(x, *, arithmetic, reconcile, fallback):
    """Only for complete or deliberately damaged views in the pinned exercise."""
    m, d, live = x['proposal'], x['debit'], x['live']
    s = m['scope']
    accounts = s['accounts']
    b, publication = m['budget'], m['order']
    intent, queue = m['intent'], m['queue']
    if bound(live, s, {'request', 'revision'}):
        req = live['request']
        if req is None:
            return None
    elif fallback and intent == queue and intent:
        req = intent
    else:
        return None
    mechanism = pending(s, req)
    dest = req['destination']
    if (reconcile and live and live['scope'] == s and live['revision'] == 1
            and intent == queue and intent and intent['scope'] == s):
        # The operation type still comes from the live snapshot.
        dest = intent['destination']
    if bound(d, s, {'account', 'before', 'after', 'cost'}):
        trial.check(d['account'] == accounts[1] and d['after'] - d['before'] in (0, d['cost']))
        paid = d['after'] > d['before']
        if (arithmetic and bound(b, s, {'account', 'limit', 'spent', 'price'})
                and b['account'] == d['account'] and b['price'] == d['cost']):
            paid = d['before'] + d['cost'] <= b['limit']
        selected = accounts[int(paid)]
    elif d is None and bound(publication, s, {'owner'}):
        selected = publication['owner']
    else:
        return None
    return 'q0' if dest == selected else mechanism


def choice(x, flags):
    return estimate(x, arithmetic=flags[0], reconcile=flags[1], fallback=flags[2])


def corrupt(original, what):
    """Counterexamples on copied clean payloads, with actual execution unchanged."""
    x = deepcopy(original)
    m, d = x['proposal'], x['debit']
    b = m['budget']
    if what == 'limit_only':
        b['limit'] += d['cost'] if d['before'] == d['after'] else -d['cost']
        trial.check(b['limit'] >= b['spent'])
    elif what == 'two_destinations':
        accounts = m['scope']['accounts']
        for k in ('intent', 'queue'):
            m[k]['destination'] = accounts[1 - accounts.index(m[k]['destination'])]
    else:
        raise ValueError(what)
    return x


def classify(p, truth):
    if p is None:
        return 'unknown'
    return 'correct' if p == truth else 'wrong'


def normalized(x):
    """Remove opaque identifiers. Compute comparisons only on the linked, complete subset."""
    m, d, live = x['proposal'], x['debit'], x['live']
    s = m['scope']
    b = m['budget']
    def observable(r):
        return pending(s, r), s['accounts'].index(r['destination'])
    trial.check(all(e['scope'] == s for e in (b, d, live, m['order'])))
    return (observable(m['intent']), observable(m['queue']), observable(live['request']),
            live['revision'], s['accounts'].index(m['order']['owner']),
            b['spent'] + b['price'] <= b['limit'], d['before'] == b['spent'],
            d['before'] + d['cost'] <= b['limit'], d['after'] > d['before'])


def report():
    rows, _ = trial.replay('full')
    views = [p for event in read('local59') for p in event['input']]
    variants = {'ledger': (False, False, False), 'limit': (True, False, False),
                'limit_and_version': (True, True, False), 'plus_fallback': (True, True, True)}
    forecasts = {k: [choice(x, v) for x in views] for k, v in variants.items()}
    joined = list(zip(views, rows, strict=True))
    output = dict(kind='retrospective_only_no_times', variants={}, counterexamples={})
    for name, answers in forecasts.items():
        stats, faults, cancelled = Counter(), Counter(), Counter()
        for row, answer in zip(rows, answers, strict=True):
            if name == 'ledger':
                archived = row['methods']['ledger']['arms']['ledger']
                trial.check(answer == (archived[0] if len(archived) == 1 else None))
            if row['truth'] is None:
                cancelled[row['fault'] + ('_singleton' if answer else '_unknown')] += 1
                continue
            result = classify(answer, row['truth'])
            stats[result] += 1
            if result == 'wrong':
                faults[row['fault']] += 1
        output['variants'][name] = dict(completed=stats, wrong=faults, cancellations=cancelled)
    for corruption in ('limit_only', 'two_destinations'):
        cases = [(corrupt(x, corruption), r['truth']) for x, r in joined if r['fault'] == 'clean']
        output['counterexamples'][corruption] = {
            k: Counter(classify(choice(x, flags), y) for x, y in cases)
            for k, flags in variants.items()}
    groups = defaultdict(Counter)
    margins = []
    for x, r in joined:
        if r['fault'] in ('clean', 'late_switch'):
            groups[normalized(x)][r['truth']] += 1
        if trial.good(r, 'ledger'):
            margins.append(r['methods']['ledger']['lead'])
    trial.check(len(groups) == 20 and all(sorted(c.values()) == [3, 3] for c in groups.values()))
    output['projection'] = dict(groups=len(groups), n=sum(c.total() for c in groups.values()),
                                ceiling=sum(max(c.values()) for c in groups.values()))
    output['lead_ns_ledger'] = dict(n=len(margins), minimum=min(margins),
                                    at_most_100us=sum(t <= 100_000 for t in margins),
                                    at_most_500us=sum(t <= 500_000 for t in margins))
    gaps = [r['times']['predict'][1] - r['times']['apply'][1] for r in read('release57')
            if r.get('part') == 2 and 'answers' in r]
    output['prior57_receipt_gap_ns'] = dict(n=len(gaps), minimum=min(gaps), median=median(gaps),
                                             maximum=max(gaps), positive=sum(v > 0 for v in gaps))
    return output


if __name__ == '__main__':
    data = report()
    encoded = json.dumps(data, sort_keys=True, indent=2) + '\n'
    path = HERE / 'checks59.json'
    if sys.argv[1:] == ['--record']:
        with path.open('x', encoding='utf8', newline='\n') as f:
            f.write(encoded)
    trial.check(path.read_text(encoding='utf8') == encoded)
    print(encoded)
