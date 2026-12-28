"""Evaluate the frozen classifier inputs separately from observation."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture279 as capture
import reconcile279 as checked
from capture279 import a, check, HERE, verify_or_write, ARMS
import score267b as scoring

LOCK = '09118c18b7b26ad046943a78ef3d394e2a9bfe7c638c9545e1f83814b1625fd4'
DEST = HERE/'score279.json'


def measure(c, mask, original, label):
    bit = 1 << label
    c.update(n=1, correct=int(mask == bit), excluded=int(not mask & bit),
             ambiguous=int(mask.bit_count() > 1), changed=int(mask != original),
             lost=int(mask != original == bit), gained=int(original != mask == bit),
             new_exclusions=int(not mask & bit and bool(original & bit)),
             repaired=int(not original & bit and bool(mask & bit)))


def normal(cells, controls):
    counts, by_case, alternate = defaultdict(Counter), {}, Counter()
    by_evidence = defaultdict(Counter)
    tested = Counter()
    for key, raw in cells.items():
        rows = capture.unpack(raw, controls.pop(key))
        check(len(rows) == 675)
        per = defaultdict(Counter)
        for row in rows:
            for arm, mask in zip(ARMS, row[:-1], strict=True):
                measure(per[arm], mask, row[0], 0)
                measure(by_evidence[f'{row[-1]}/{arm}'], mask, row[0], 0)
            if row[-1] >= 2:
                # Duplicate the prefix with a different unobservable purpose.
                # This is a thought experiment, not a second measured label.
                alternate.update(n=1, grouped_q0=int(row[3] == 1),
                                 removed_q3=int(not row[3] & 8),
                                 new_q3_exclusions=int(bool(row[0] & 8) and not row[3] & 8))
        for arm in ARMS:
            tested[arm] += scoring.gate([per[arm]])
            counts[arm].update(per[arm])
        by_case[key] = per
    check(len(cells) == 20 and not controls)
    check(counts['baseline']['correct'] == 5220 and counts['baseline']['excluded'] == 4248)
    return dict(cases=by_case, counts=counts, passed=tested, evidence=by_evidence,
                hypothetical=alternate)


def assess(labels, masks, baseline, first, pairs):
    cells = defaultdict(Counter)
    for j, (q, mask, former) in enumerate(zip(labels, masks, baseline, strict=True)):
        measure(cells[f'q{q}'], mask, former, q)
        if j in first:
            measure(cells['first'], mask, former, q)
    phases = [cells[f'q{q}'] for q in range(6)]
    for row in phases:
        cells['all'].update(row)
    for q, x, y, _ in pairs:
        check(labels[x] == 0 and labels[y] == q)
        was = baseline[x] == 1 and baseline[y] == 1 << q
        now = masks[x] == 1 and masks[y] == 1 << q
        for key in ('pairs', 'q03') if q == 3 else ('pairs',):
            cells[key].update(n=1, correct=int(now), gained=int(now and not was),
                              lost=int(was and not now))
    return cells, scoring.gate(phases)


def archive(root, rows, controls):
    scoring.order.provenance(root)
    summary = defaultdict(Counter)
    tested = defaultdict(Counter)
    totals = defaultdict(lambda: defaultdict(Counter))
    counts = defaultdict(Counter)
    changed = defaultdict(set)
    flags = defaultdict(Counter)
    primary = json.loads((HERE/'score277b.json').read_bytes())
    check(primary['seal'] == capture.REFERENCE)
    for i, rec in enumerate(a.ARCH.m.source(root)):
        refs, tags = scoring.reference(rec), scoring.order.ordering(rec)
        pairs, first = scoring.groups(refs)
        truth = {view:scoring.phases(refs, tags, view) for view in scoring.VIEWS}
        cache = {}
        for mode in capture.base.MODES:
            key = f'{i}/{mode}'
            data = capture.unpack(rows.pop(key), controls.pop(key))
            check(len(data) == len(refs))
            base = tuple(row[0] for row in data)
            for pos, row in enumerate(data):
                if row[-1]:
                    flags[f'q{truth["primary"][pos]}'][str(row[-1])] += 1
                for arm, mask in zip(ARMS, row[:-1], strict=True):
                    if mask != row[0]:
                        changed[arm].add((i,pos))
            for arm, masks in zip(ARMS, zip(*[r[:-1] for r in data], strict=True), strict=True):
                for view, labels in truth.items():
                    tag = view + '/' + arm
                    memo = (view, masks, base)
                    if memo not in cache:
                        cache[memo] = assess(labels, masks, base, first, pairs)
                    cells, ok = cache[memo]
                    if ok is not None:
                        tested[tag]['full'] += 1
                        tested[tag]['passed'] += int(ok)
                        counts[mode][tag] += int(ok)
                    for k, counter in cells.items():
                        summary[f'{tag}/{k}'].update(counter)
                        if view == 'primary':
                            totals[mode][f'{arm}/{k}'].update(counter)
    check(i == 11 and not rows and not controls)
    for mode, cells in totals.items():
        for arm in ARMS:
            for k, n in [('first',93), ('q03',3), ('all',6088), ('pairs',524)]:
                check(cells[arm+'/'+k]['n'] == n)
            for k in ('all','first','pairs','q03', *(f'q{q}' for q in range(6))):
                historic = primary['modes'][mode][k+'/baseline']
                check(all(cells['baseline/'+k][s] == historic[s] for s in ('n','correct')))
    for tag in tested:
        check(tested[tag]['full'] == 196)
        tested[tag]['modes'] = sum(c[tag] == 4 for c in counts.values())
    return dict(counts=summary, gates=tested, active=flags,
                changed_positions={arm:len(changed[arm]) for arm in ARMS}, primary=totals)


def score(root):
    check(a.c.digest(checked.DEST) == LOCK)
    frozen = checked.open_checked()
    controls = json.loads(capture.previous.DEST.read_bytes())
    check(frozen['pins'] == capture.pins() and frozen['fields'] == list(capture.FIELDS))
    check(frozen['corporate'] is frozen['delivery'] is None)
    return dict(seal=LOCK, scorer=a.c.digest(Path(__file__)),
                normal=normal(frozen['normal'], controls['normal']),
                archive=archive(root, frozen['records'], controls['records']),
                corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1])), len(sys.argv) == 3))
