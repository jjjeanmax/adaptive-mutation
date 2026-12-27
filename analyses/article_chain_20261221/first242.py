"""Passive HCRL metadata comparison, PLAN242E. No downloads or raw IDs in output."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

from history241e import CLASSES, CUT, GROUP, NEW, OLD, SHA, fit, labels, predict, read_events

HERE = Path(__file__).resolve().parent
PLAN = '8cc0c402752712572cebcd5c100b42f13dec6f88ea7e05526d654d94898b73b6'
OUT = HERE / 'first242.json'
METHODS = ('code', 'earlier', 'prior_day')


def check(ok):
    if not ok:
        raise ValueError('inconsistent passive comparison')


def rank(account, actor):
    return sha256(b'first242\0' + account + b'\0' + actor).digest()


def select(events):
    # Determine the earliest time independently of input order or later class labels.
    first, earliest = {}, {}
    before = set()
    rows = 0
    for account, t, actor, code in events:
        rows += 1
        earliest[account] = min(earliest.get(account, t), t)
        key = actor, account
        if key not in first or t < first[key][0]:
            first[key] = (t, {code})
        elif t == first[key][0]:
            first[key][1].add(code)
        if t < CUT:
            before.add(actor)
    parts = {k: defaultdict(list) for k in ('train', 'test')}
    checks = Counter(rows=rows, accounts=len(earliest), identities=len(first))
    for (actor, account), (t, codes) in first.items():
        start = earliest[account]
        if t >= CUT and start < CUT:
            checks['old_account_later_actor'] += 1
            continue
        if t >= CUT and actor in before:
            checks['old_actor'] += 1
            continue
        if len(codes) != 1:
            checks['ambiguous'] += 1
            continue
        part = 'test' if t >= CUT else 'train'
        code, = codes
        # If start < t, the earliest record must belong to a different actor.
        parts[part][account].append((rank(account, actor), (actor, account), t.date(),
                                     code, start < t, start.date() < t.date()))
        checks[part] += 1
    check(not (parts['train'].keys() & parts['test'].keys()))
    check(sum(checks[k] for k in ('train', 'test', 'old_account_later_actor',
                                  'old_actor', 'ambiguous')) == len(first))
    return parts, checks


def inputs(groups, one):
    return sorted(row for group in groups.values() for row in ([min(group)] if one else group))


def eligible(old, new):
    check(old.keys() == new.keys())
    tags = defaultdict(set)
    for k in old:
        tags[k[1]].update([old[k], new[k]])
    return {account for account, values in tags.items() if len(values) == 1}


def label(row, old, agreed):
    key = row[1]
    if key not in old or (agreed is not None and key[1] not in agreed):
        return None
    return old[key]


def train(rows, old, agreed):
    examples = [(r, label(r, old, agreed)) for r in rows]
    valid = [(r, y) for r, y in examples if y is not None]
    models = [fit([((int(r[field]), r[3]), y) for r, y in valid]) for field in (4, 5)]
    counts = Counter(CLASSES[y] for _, y in valid)
    counts.update(selected=len(rows), retained=len(valid), accounts=len({r[1][1] for r, _ in valid}))
    return models, counts


def forecast(models, row):
    outcomes = [predict(model, (int(row[i]), row[3])) for i, model in zip((4, 5), models, strict=True)]
    check(outcomes[0][0] == outcomes[1][0])
    return tuple(entry[0] for entry in (outcomes[0][0], outcomes[0][1], outcomes[1][1]))


def paired(rows):
    groups = defaultdict(lambda: [[], []])
    for row, y, answers in rows:
        groups[row[2], row[3]][y].append((row[0], row[4], row[5], answers))
    counts = Counter(pairs=0, earlier_differs=0, prior_day_differs=0)
    results = {name: Counter(both=0, neither=0, same=0) for name in METHODS}
    for humans, bots in groups.values():
        for h, b in zip(sorted(humans), sorted(bots)):
            counts.update(pairs=1, earlier_differs=int(h[1] != b[1]),
                          prior_day_differs=int(h[2] != b[2]))
            for name, a, z in zip(METHODS, h[3], b[3], strict=True):
                results[name]['same' if a == z else 'both' if not a else 'neither'] += 1
    for c in results.values():
        check(sum(c.values()) == counts['pairs'])
    return dict(counts=counts, methods=results)


def score(rows, selected):
    totals = Counter(selected=selected, retained=len(rows), accounts=len({r[1][1] for r, _, _ in rows}))
    methods = {}
    for y, name in enumerate(CLASSES):
        subset = [r for r, actual, _ in rows if actual == y]
        totals[name] = len(subset)
        totals[name+'_earlier'] = sum(r[4] for r in subset)
        totals[name+'_prior_day'] = sum(r[5] for r in subset)
    for i, name in enumerate(METHODS):
        groups = defaultdict(Counter)
        cells = {key: Counter(right=0, wrong=0, gained=0, lost=0) for key in CLASSES}
        for row, y, answers in rows:
            key = row[3] if i == 0 else (row[3], row[3+i])
            groups[key][y] += 1
            hit = answers[i] == y
            cells[CLASSES[y]].update(right=int(hit), wrong=int(not hit),
                gained=int(hit and answers[0] != y), lost=int(not hit and answers[0] == y))
        methods[name] = dict(by_class=cells, maximum=sum(max(v.values()) for v in groups.values()),
                             conflicts=sum(len(v) == 2 for v in groups.values()))
    return dict(totals=totals, methods=methods, matched=paired(rows))


def comparison(parts, old, new, one):
    initial = inputs(parts['train'], one)
    pending = inputs(parts['test'], one)
    # Restrict label availability to the training identities and their accounts.
    accounts = parts['train'].keys()
    source = [{k: y for k, y in tab.items() if k[1] in accounts} for tab in (old, new)]
    frozen = {}
    for name in ('consistent', 'before'):
        allowed = eligible(*source) if name == 'consistent' else None
        models, counts = train(initial, source[0], allowed)
        decisions = [forecast(models, row) for row in pending]
        # Fixed test ordering by the predefined hashes. Hash responses before grading.
        seal = sha256(bytes(b for result in decisions for b in result)).hexdigest()
        frozen[name] = (counts, decisions, seal)
    cases = {}
    for name, (counts, decisions, seal) in frozen.items():
        allowed = eligible(old, new) if name == 'consistent' else None
        rows = [(row, label(row, old, allowed), answers)
                for row, answers in zip(pending, decisions, strict=True)]
        scored = score([(r, y, a) for r, y, a in rows if y is not None], len(rows))
        cases[name] = dict(train=counts, forecasts=seal, test=scored)
    return cases


def improves(cases, name):
    for record in cases.values():
        test = record['test']
        cells = test['methods'][name]['by_class']
        delta = [v['gained']-v['lost'] for v in cells.values()]
        pairs = test['matched']['methods']
        if min(delta) < 0 or sum(delta) <= 0 or pairs[name]['both'] <= pairs['code']['both']:
            return False
    return True


def audit(folder):
    check(sha256((HERE/'PLAN242E.md').read_bytes().replace(b'\r\n', b'\n')).hexdigest() == PLAN)
    for name in (GROUP, OLD, NEW):
        check(sha256((folder/name).read_bytes()).hexdigest() == SHA[name])
    parts, checks = select(read_events(folder))
    old, new = labels(folder, OLD), labels(folder, NEW)
    one = comparison(parts, old, new, True)
    every = comparison(parts, old, new, False)
    return dict(plan=PLAN, checks=checks, one=one, all_actors=every,
                stable={k: improves(one, k) for k in METHODS[1:]},
                phase=None, original_use=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    body = (json.dumps(audit(Path(sys.argv[1])), sort_keys=True, separators=(',', ':'))+'\n').encode()
    if len(sys.argv) == 3:
        with OUT.open('xb') as f:
            f.write(body)
    check(OUT.read_bytes() == body)
    print(sha256(body).hexdigest())
