"""Passive two-event analysis of HCRL Aion metadata, per PLAN241E.md.

Run with Python 3.11+ and the local folder from EXTERNAL241.md.
No downloads. The result contains counts and exact ratios only.
"""
import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime
from fractions import Fraction
import hashlib
import json
from pathlib import Path

from audit_external241 import OLD, NEW, GROUP, SHA, labels


PLAN = '2a33ea9e65dcff9d384ecdcc48e371c3c286b0749e4608f2fa0dedd2cb5c4633'
CUT = datetime(2010, 5, 23)
OUT = Path(__file__).with_suffix('.json')
CLASSES = ('Human', 'Bot')


def read_events(folder):
    with (folder / GROUP).open('r', encoding='ascii', newline='') as f:
        reader = csv.reader(f)
        if next(reader) != ['Act_time', 'Log_ID', 'Actor', 'A_Acc']:
            raise ValueError('Wrong event fields')
        for ts, action, actor, account in reader:
            if not all([ts, actor, account]) or not action.isdigit():
                raise ValueError('Incomplete event key')
            yield account.encode(), datetime.fromisoformat(ts), actor.encode(), int(action)


def examples(events):
    # No class information. Include every row in the ordering, even unmatched ones.
    grouped = defaultdict(list)
    for account, stamp, actor, code in events:
        grouped[account].append((stamp, actor, code))
    result = {'train': {}, 'test': {}}
    totals = Counter(accounts=len(grouped), rows=sum(map(len, grouped.values())))
    exclusions = {p: Counter() for p in result}
    for account, rows in grouped.items():
        rows.sort(key=lambda r: r[0])
        part = 'test' if rows[0][0] >= CUT else 'train'
        if len(rows) >= 2 and rows[0][0] < CUT <= rows[1][0]:
            totals['crossing'] += 1
            continue
        c = exclusions[part]
        c['eligible_period'] += 1
        if len(rows) == 1:
            c['one_event'] += 1
        elif rows[0][0] == rows[1][0]:
            c['first_tied'] += 1
        elif len(rows) > 2 and rows[1][0] == rows[2][0]:
            c['second_tied'] += 1
        else:
            c['ordered'] += 1
            result[part][account] = rows[0][1], rows[1][1], (rows[0][2], rows[1][2])
    if result['test'].keys() & result['train'].keys():
        raise ValueError('Overlapping account IDs')
    if sum(c['eligible_period'] for c in exclusions.values()) + totals['crossing'] != totals['accounts']:
        raise ValueError('Lost account')
    for c in exclusions.values():
        if sum(c[k] for k in ('one_event', 'first_tied', 'second_tied', 'ordered')) != c['eligible_period']:
            raise ValueError('Unbalanced event selection')
    return result, dict(totals=totals, periods=exclusions)


def attach(parts, old, new, consistent):
    if old.keys() != new.keys():
        raise ValueError('Different key coverage')
    tags = defaultdict(set)
    for key in old:
        tags[key[1]].update([old[key], new[key]])
    actors = {k[0] for k in old}
    data = {}
    coverage = {}
    for part, rows in parts.items():
        c = Counter(ordered=len(rows))
        data[part] = []
        for account, (first, second, x) in rows.items():
            key = second, account
            if key not in old:
                c['other_account' if second in actors else 'absent_actor'] += 1
                continue
            if consistent and len(tags[account]) != 1:
                c['discordant'] += 1
                continue
            y = old[key]
            c[CLASSES[y]] += 1
            c['included_missing_first_label'] += (first, account) not in old
            # Only two integer event codes and a label survive this step.
            data[part].append((x, y))
        if sum(c[k] for k in ('other_account', 'absent_actor', 'discordant', *CLASSES)) != c['ordered']:
            raise ValueError('Unbalanced label selection')
        coverage[part] = c
    return data, coverage


def fit(rows):
    sizes = Counter()
    freq = [defaultdict(Counter) for _ in range(2)]
    for (prev, cur), y in rows:
        sizes[y] += 1
        freq[0][cur][y] += 1
        freq[1][prev, cur][y] += 1
    if not sizes[0] or not sizes[1]:
        raise ValueError('One class missing from training')
    return sizes, [dict(t) for t in freq]


def predict(model, x):
    sizes, freq = model
    out = []
    pred = int(sizes[1] > sizes[0])
    for key, counts in zip((x[1], x), freq):
        pair = counts.get(key, Counter())
        delta = pair[1] * sizes[0] - pair[0] * sizes[1]
        if delta:
            pred = int(delta > 0)
        out.append((pred, 'direct' if delta else ('tie' if pair else 'unseen')))
    return tuple(out)


def ceiling(buckets):
    return dict(groups=len(buckets), shared=sum(bool(v[0] and v[1]) for v in buckets.values()),
                max_right=sum(max(v.values()) for v in buckets.values()),
                minimum_errors=sum(min(v[0], v[1]) for v in buckets.values()))


def ratio(a, b):
    return str(Fraction(a, b)) if b else None


def evaluate(rows, model):
    table = defaultdict(Counter)
    by_code = defaultdict(Counter)
    scores = {name: Counter(n=0, baseline=0, history=0, gained=0, lost=0) for name in CLASSES}
    backoff = {'current': Counter(), 'history': Counter()}
    for x, y in rows:
        table[x][y] += 1
        by_code[x[1]][y] += 1
        (a, how_a), (b, how_b) = predict(model, x)
        backoff['current'][how_a] += 1
        backoff['history'][how_b] += 1
        c = scores[CLASSES[y]]
        c['n'] += 1
        c['baseline'] += a == y
        c['history'] += b == y
        c['gained'] += a != y and b == y
        c['lost'] += a == y and b != y
    rates = {}
    for method in ('baseline', 'history'):
        h, b = scores.values()
        rates[method] = ratio(h[method] * b['n'] + b[method] * h['n'], 2 * h['n'] * b['n'])
    if rates['baseline']:
        rates['change'] = str(Fraction(rates['history']) - Fraction(rates['baseline']))
    pairs = paired(table, model)
    return dict(test_size=len(rows), correct=scores, balanced_accuracy=rates, source=backoff,
                ceiling_current=ceiling(by_code), ceiling_history=ceiling(table), paired=pairs,
                exploratory_different=paired(table, model, distinct_pairs)['different'])


def matched_codes(table):
    # First maximize exact-history pairs. Then pair residuals lexicographically.
    rest = defaultdict(lambda: [[], []])
    for (prev, cur), counts in sorted(table.items()):
        n = min(counts[0], counts[1])
        for _ in range(n):
            yield (prev, cur), (prev, cur)
        for y in (0, 1):
            rest[cur][y].extend([prev] * (counts[y] - n))
    for cur, (humans, bots) in rest.items():
        for h, b in zip(humans, bots):
            yield (h, cur), (b, cur)


def distinct_pairs(table):
    """Post-hoc sensitivity check. Match different histories first, by max flow."""
    by_code = defaultdict(dict)
    for (prev, cur), counts in table.items():
        by_code[cur][prev] = counts
    for cur, choices in sorted(by_code.items()):
        source, sink = (-1,), (2,)
        cap = defaultdict(Counter)
        flow = defaultdict(Counter)
        for key, counts in sorted(choices.items()):
            cap[source][0, key] = counts[0]
            cap[1, key][sink] = counts[1]
            for other, right in sorted(choices.items()):
                if key != other:
                    cap[0, key][1, other] = min(counts[0], right[1])
                    cap[1, other][0, key] = 0
        while True:
            parent = {source: None}
            queue = [source]
            for a in queue:
                if a == sink:
                    break
                for b in sorted(cap[a]):
                    if b not in parent and cap[a][b] > flow[a][b]:
                        parent[b] = a
                        queue.append(b)
            if sink not in parent:
                break
            chain = []
            node = sink
            while node != source:
                chain.append((parent[node], node))
                node = parent[node]
            step = min(cap[a][b] - flow[a][b] for a, b in chain)
            for a, b in chain:
                flow[a][b] += step
                flow[b][a] -= step
        n = 0
        for first in sorted(choices):
            for second in sorted(choices):
                used = flow[0, first][1, second]
                for _ in range(used):
                    yield (first, cur), (second, cur)
                n += used
        sizes = [sum(row[y] for row in choices.values()) for y in (0, 1)]
        limit = min(*sizes, sum(sizes) - max(sum(row.values()) for row in choices.values()))
        if n != limit:
            raise ValueError('Different-history pairing is not maximal')


def paired(table, model, pairs_fn=matched_codes):
    groups = {'same': [], 'different': []}
    for h, b in pairs_fn(table):
        groups['same' if h == b else 'different'].append((h, b))
    result = {}
    groups['total'] = groups['same'] + groups['different']
    for group, records in groups.items():
        hist = defaultdict(Counter)
        cur = defaultdict(Counter)
        scores = [Counter(zero=0, one=0, two=0) for _ in range(2)]
        for h, b in records:
            ph, pb = predict(model, h), predict(model, b)
            for i, score in enumerate(scores):
                right = int(ph[i][0] == 0) + int(pb[i][0] == 1)
                score[('zero', 'one', 'two')[right]] += 1
            for y, x in enumerate((h, b)):
                hist[x][y] += 1
                cur[x[1]][y] += 1
        result[group] = dict(pairs=len(records), baseline=scores[0], history=scores[1],
                             ceiling_current=ceiling(cur), ceiling_history=ceiling(hist))
    return result


def audit(folder):
    digest = hashlib.sha256(Path(__file__).with_name('PLAN241E.md').read_bytes().replace(b'\r\n', b'\n'))
    if digest.hexdigest() != PLAN:
        raise ValueError('Different protocol')
    selected = {k: SHA[k] for k in (GROUP, OLD, NEW)}
    for name, value in selected.items():
        with (folder / name).open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != value:
                raise ValueError(f'Wrong digest for {name}')
    parts, counts = examples(read_events(folder))
    old, new = labels(folder, OLD), labels(folder, NEW)
    out = dict(plan_sha256_lf=PLAN, inputs=selected, cohort=counts)
    for name in ['consistent', 'before']:
        data, coverage = attach(parts, old, new, name == 'consistent')
        result = evaluate(data['test'], fit(data['train']))
        out[name] = dict(coverage=coverage, **result)
    return out


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--write', action='store_true', help='Create results once')
    args = parser.parse_args()
    payload = (json.dumps(audit(args.folder), indent=2, sort_keys=True) + '\n').encode()
    if args.write:
        with OUT.open('xb') as f:
            f.write(payload)
    elif OUT.read_bytes().replace(b'\r\n', b'\n') != payload:
        raise ValueError('Stored audit differs')
    print(hashlib.sha256(payload).hexdigest())
