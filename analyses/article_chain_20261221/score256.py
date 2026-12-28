"""Evaluate only previously sealed predictions. Keep unknown lines as entire blocks."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import capture256 as c
from capture256 import a, check, HERE, MODES, ARMS, verify_or_write
import score246 as s
from score246 import bounds, change, b

LOCK = '3dc915a9321441c3f0965479981ad3e9e6778bc9304d9ebce27d371a10b0590a'
DEST = HERE/'score256.json'
CONTROL = (0, 0, 2, 2, 4, 4, 0, 0, 0)
NAMES = (*ARMS, 'previous246')


def audit_one(ref, rows, clocks, cells, totals, summary):
    labels, pairs, first, (known, coupled, info) = ref
    check(info['n'] == len(rows) and len(rows) == len(clocks or rows))
    cols = list(zip(*rows, strict=True))
    check(len(cols) == len(NAMES))
    out = {}
    for k, (name, col) in enumerate(zip(NAMES, cols, strict=True)):
        base = cols[CONTROL[k]]
        limits = bounds.extrema(known, coupled, col)
        bounds.integrate(totals[name], limits)
        full = all(r[4][0] > 0 for r in limits)
        passed = [bounds.robust(r) for r in limits]
        summary[name].update(change(known, coupled, base, col))
        summary[name].update(complete=int(full), passed=int(full and all(passed)),
                             unknown_owner=len(rows)-len(labels), n=len(rows),
                             changed=sum(v != u for v, u in zip(col, base, strict=True)))
        out[name] = [[r[4][0], bounds.margins(r[0])[0], bounds.margins(r[2])[1]]
                     for r in limits]
        target = cells[name]
        for j, q in labels:
            mask = col[j]
            sections = ['all', f'q{q}']
            if j in first:
                sections += ['first', f'first_q{q}']
            for slot in sections:
                b.tally(target[slot], mask, q, base[j])
                if clocks:
                    positive = clocks[j][1] > clocks[j][0]
                    target[slot].update(positive=int(positive),
                                        potential=int(positive and mask == 1 << q))
        for q, left, right in pairs:
            correct = col[left] == 1 and col[right] == 1 << q
            previous = base[left] == 1 and base[right] == 1 << q
            for slot in ('pairs', f'pair_q{q}'):
                target[slot].update(n=1, correct=int(correct), loss=int(previous and not correct),
                                    gain=int(not previous and correct))
                if clocks:
                    possible = all(clocks[j][1] > clocks[j][0] for j in (left, right))
                    target[slot].update(positive=int(possible), potential=int(correct and possible))
    return out


def score(folder, root):
    check(a.c.digest(c.DEST) == LOCK)
    record = json.loads(c.DEST.read_bytes())
    check(record['arms'] == list(ARMS) and record['modes'] == list(MODES)
          and record['pins'] == c.pins() and record['delivery'] is None
          and record['corporate'] is None)
    comparison = s.sealed()['records']
    runs = defaultdict(list)
    measures = {}
    old = json.loads((HERE/'score246.json').read_bytes())['results']
    for part in ('r08b', *a.PARTS):
        source = a.ARCH.m.source(root) if part == 'r08b' else a.source(folder, part)
        cells = {mode:defaultdict(lambda:defaultdict(Counter)) for mode in MODES}
        totals = {mode:defaultdict(lambda:bounds.extrema([], [], [])) for mode in MODES}
        summary = {mode:defaultdict(Counter) for mode in MODES}
        for i, rec in enumerate(source):
            ref = s.evaluation(rec, part)
            clocks = s.reference(rec) if part == 'r08b' else None
            for mode in MODES:
                tag = f'{part}/{i}/{mode}'
                mixed = c.unpack(record['records'].pop(tag))
                baseline = s.cap.unpack(comparison.pop(tag))
                rows = [r + (t[0],) for r, t in zip(mixed, baseline, strict=True)]
                check(all(x[0] == x[7] for x in rows))
                runs[part+'/'+mode].append(audit_one(ref, rows, clocks, cells[mode],
                                                      totals[mode], summary[mode]))
        for mode in MODES:
            tag = part+'/'+mode
            for name in NAMES:
                measures[tag+'/'+name] = dict(totals=summary[mode][name],
                                              cells=cells[mode][name],
                                              limits=bounds.summarize(totals[mode][name]))
                t = summary[mode][name]
                check(t['n'] == (6088 if part == 'r08b' else a.N[part]))
                check(t['n']-t['unknown_owner'] == cells[mode][name]['all']['n'])
            x = measures[tag+'/previous246']
            check(x['limits'] == old[tag+'/base']['limits'])
            check(x['totals']['passed'] == old[tag+'/base']['totals']['passed'])
            check(x['cells']['pairs']['correct'] == old[tag+'/base']['cells']['pairs']['correct'])
        print(part, flush=True)
    check(not record['records'] and not comparison)
    return dict(seal=LOCK, previous=s.LOCK, script=a.c.digest(Path(__file__)),
                measures=measures, run_margins=runs, corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv) == 3 or sys.argv[3:] == ['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1]), Path(sys.argv[2])), len(sys.argv)==4))
