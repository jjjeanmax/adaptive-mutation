"""Cross-cycle validation on stored predictions, separate from the classifier."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture279b as capture
from capture279b import a, old, prev, checked, HERE, check, verify_or_write, FIELDS
from score279 import measure, scoring, assess

LOCK = '7a976a40bf7605d9133eeb50c47419c1d7af8f356b10d49b9718a1dfda30c1dc'
DEST = HERE/'score279b.json'


def labels(jobs):
    for i, job in enumerate(jobs):
        cycle = 0
        for verb, _, kind, status, scored in job['events']:
            if kind == old.OPEN and status == 200:
                cycle += 1
            check(scored is (verb == 'GET'))
            if scored:
                check(cycle and status == 200)
                yield i, cycle, job['family']


def ordinary(frozen, original):
    runs = json.loads(old.SOURCE.read_bytes())['runs']
    refs = list(labels(runs))
    check(len(refs) == 675 and sum(c == 2 for _, c, _ in refs) == 225)
    cases, totals, passed, matches = {}, defaultdict(Counter), Counter(), Counter()
    cohorts = json.loads(prev.previous.DEST.read_bytes())['normal']
    for k, entry in frozen.items():
        control = prev.unpack(original.pop(k), cohorts.pop(k))
        data = capture.unpack(entry, len(FIELDS))
        counts = defaultdict(Counter)
        for (_, cycle, _), v, z in zip(refs, data, control, strict=True):
            if cycle == 1:
                check(v[:4] == (z[0], *z[2:]) and v[1:4] == v[4:])
            if cycle == 2:
                matches.update(n=1, same=int(z[3] == v[5]), active=int(bool(v[6])),
                               same_base=int(z[0] == v[0]))
            for name, mask in (('reset_base', z[0]), ('reset', z[3]), ('baseline', v[0]),
                               ('single', v[2]), ('support', v[4]), ('repeated', v[5])):
                for group in ('all', str(cycle)):
                    measure(counts[group+'/'+name], mask, v[0], 0)
        for label, c in counts.items():
            totals[label].update(c)
            passed[label] += scoring.gate([c])
        cases[k] = counts
    check(not original and not cohorts and totals['all/reset']['correct'] == 8460)
    return dict(cases=cases, counts=totals, passed=passed, second=matches)


def sensors(entry):
    jobs = json.loads(capture.SENSORS.read_bytes())['runs']
    counts, decisions = defaultdict(Counter), defaultdict(lambda: defaultdict(list))
    for (i, cycle, family), v in zip(labels(jobs), capture.unpack(entry, len(FIELDS)), strict=True):
        for j in (0, 2, 4, 5):
            arm = FIELDS[j]
            decisions[arm][i].append(v[j])
            for group in ('all', family, 'first' if cycle == 1 else 'later'):
                measure(counts[group+'/'+arm], v[j], v[0], 0)
    check(counts['all/baseline']['n'] == 8880 and len(jobs) == 320)
    complete = {}
    for arm, runs in decisions.items():
        check(len(runs) == len(jobs))
        complete[arm] = dict(correct=sum(set(r) == {1} for r in runs.values()),
                             affected=sum(any(not mask & 1 for mask in r) for r in runs.values()))
    return dict(counts=counts, jobs=complete,
                passed={k:scoring.gate([v]) for k,v in counts.items()})


def archive(root, frozen, previous):
    counts, enabled, gates = defaultdict(Counter), Counter(), Counter()
    scoring.order.provenance(root)
    controls = json.loads(prev.previous.DEST.read_bytes())['records']
    for i, record in enumerate(a.ARCH.m.source(root)):
        refs, tags = scoring.reference(record), scoring.order.ordering(record)
        pairs, first = scoring.groups(refs)
        truth = {v:scoring.phases(refs, tags, v) for v in scoring.VIEWS}
        cache = {}
        for mode in capture.base.MODES:
            key = f'{i}/{mode}'
            before = prev.unpack(previous.pop(key), controls.pop(key))
            rows = capture.unpack(frozen.pop(key), 4)
            for x, y in zip(rows, before, strict=True):
                check(x[0] == y[0])
                enabled['active'] += int(bool(x[-1]))
                enabled['changed_from_single'] += int(x[2] != y[3])
            base, support, reduced, _ = zip(*rows, strict=True)
            for arm, masks in [('support', support), ('repeated', reduced)]:
                for view, ys in truth.items():
                    memo = view, masks, base
                    if memo not in cache:
                        cache[memo] = assess(ys, masks, base, first, pairs)
                    cells, ok = cache[memo]
                    title = view+'/'+arm
                    if ok is not None:
                        gates[title] += int(ok)
                    for tag, cell in cells.items():
                        counts[title+'/'+tag].update(cell)
    check(not frozen and not controls and not previous)
    check(counts['primary/repeated/all']['n'] == 298312)
    return dict(counts=counts, enabled=enabled, gates=gates)


def score(root):
    check(a.c.digest(capture.DEST) == LOCK)
    frozen = json.loads(capture.DEST.read_bytes())
    original = checked.open_checked()
    check(frozen['pins'] == capture.pins() and frozen['fields'] == list(FIELDS))
    check(frozen['corporate'] is frozen['delivery'] is None)
    return dict(seal=LOCK, scorer=a.c.digest(Path(__file__)),
                normal=ordinary(frozen['normal'], original['normal']),
                sensors=sensors(frozen['sensors']),
                archive=archive(root, frozen['records'], original['records']),
                corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1])), len(sys.argv) == 3))
