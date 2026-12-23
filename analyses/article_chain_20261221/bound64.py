"""Retrospective finite-sample upper bounds. No fitting and no external labels."""
from collections import Counter, defaultdict
from pathlib import Path
import gzip
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / 'columns64'))
import audit64
from audit63 import semantic


def examine(rows):
    folder = audit64.HERE / 'full'

    def read(name):
        return gzip.decompress((folder / (name + '.gz')).read_bytes())

    head = json.loads(read('plan.json'))
    groups = defaultdict(Counter)
    pre = defaultdict(Counter)
    for n, line in enumerate(read('observed.jsonl').splitlines()):
        i = head['lanes'][n]
        event = json.loads(line)
        one = event['input'][i]
        update = event['updates'][i]
        result = rows[2*n + i]
        audit64.check(result['chosen'] and result['delivered'] == bool(update))
        # Deliberately allow every delivered update even if too late for use.
        # Missing != first record with two columns. Neither timing nor labels
        # nor random identifiers are used as signal. Only the matching attempt.
        fields = tuple(update['message']['columns']) if update else None
        audit64.check(all(e['attempt'] == one['attempt'] for e in one['events']))
        key = semantic(one)
        truth = result['truth']
        pre[key][truth] += 1
        groups[key, fields][truth] += 1
    return pre, groups


def metrics(groups):
    counts = Counter()
    histogram = Counter()
    correct = 0
    distinct = Counter()
    for c in groups.values():
        counts.update(c)
        correct += max(c.values())
        histogram[tuple(c[q] for q in audit64.ALL)] += 1
        if len(c) == 1:
            distinct.update(c)
    audit64.check(counts == Counter(q0=600, q1=240, q2=240, q3=240, q4=240, q5=240))
    pairs = []
    for a, b in [('q1', 'q3'), ('q4', 'q5')]:
        # When a rule emits exactly a, every b in that cell is excluded.
        # Equal cell counts imply successes(a) <= exclusions(b) and conversely.
        audit64.check(all(c[a] == c[b] for c in groups.values()))
        pairs.append(dict(pair=[a,b], overlapping=sum(c[a] > 0 for c in groups.values()),
                          max_with_peer_exclusions_at_5pct=counts[b] // 20,
                          required_for_80pct=(4*counts[a]+4)//5))
    return dict(cells=len(groups), max_correct=correct, required=1440,
                all_pure={k:distinct[k] for k in audit64.ALL}, pairs=pairs,
                distribution=[list(k) + [n] for k,n in sorted(histogram.items())])


if __name__ == '__main__':
    first, after = examine(audit64.replay('full'))
    for name, part, expected in [('initial', first, (45, 720)), ('with_fields', after, (180, 870))]:
        record = metrics(part)
        audit64.check((record['cells'], record['max_correct']) == expected)
        print(name, json.dumps(record, sort_keys=True))
