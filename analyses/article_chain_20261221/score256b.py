"""Paired scoring of the frozen selective proposals, including worst-case blocks."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import predict256b as pred
from predict256b import ARMS, HERE, check, a, c, s, verify_or_write
from score256 import bounds, change, b

LOCK = '738116467d41614ef6dc14a0cf171b8c09f6a347f645260e4bcbebe09c3a056d'
DEST = HERE/'score256b.json'


def audit(ref, rows, clocks, cells, totals, summary):
    labels, pairs, first, (known, coupled, info) = ref
    check(info['n'] == len(rows) and (clocks is None or len(clocks) == len(rows)))
    base, *others = zip(*rows, strict=True)
    results = {}
    for name, col in zip(ARMS, (base, *others), strict=True):
        limits = bounds.extrema(known, coupled, col)
        bounds.integrate(totals[name], limits)
        full = all(r[4][0] > 0 for r in limits)
        results[name] = [[r[4][0], bounds.margins(r[0])[0], bounds.margins(r[2])[1]]
                         for r in limits]
        summary[name].update(change(known, coupled, base, col))
        summary[name].update(complete=int(full), passed=int(full and all(map(bounds.robust, limits))),
                             n=len(rows), unknown_owner=len(rows)-len(labels),
                             changed=sum(v != u for v, u in zip(col, base, strict=True)))
        for j, q in labels:
            slots = ('all', f'q{q}')
            if j in first:
                slots += ('first', f'first_q{q}')
            for slot in slots:
                cell = cells[name][slot]
                b.tally(cell, col[j], q, base[j])
                if clocks:
                    positive = clocks[j][1] > clocks[j][0]
                    cell.update(positive=int(positive), potential=int(positive and col[j] == 1 << q))
        for q, left, right in pairs:
            correct = col[left] == 1 and col[right] == 1 << q
            previous = base[left] == 1 and base[right] == 1 << q
            for slot in ('pairs', f'pair_q{q}'):
                cell = cells[name][slot]
                cell.update(n=1, correct=int(correct), loss=int(previous and not correct),
                            gain=int(not previous and correct))
                if clocks:
                    possible = all(clocks[j][1] > clocks[j][0] for j in (left, right))
                    cell.update(positive=int(possible), potential=int(correct and possible))
    return results


def evaluate(folder, root):
    check(a.c.digest(pred.DEST) == LOCK and pred.capture() == json.loads(pred.DEST.read_bytes()))
    data = dict(pred.project())
    check(a.c.digest(pred.src.DEST) == '0a84b6db35ff2aec889bcf89e621c3f2f7688abdc69140496ab2f513bae434f2')
    previous = json.loads(pred.src.DEST.read_bytes())['measures']
    runs = defaultdict(list)
    measures = {}
    for part in ('r08b', *a.PARTS):
        source = a.ARCH.m.source(root) if part == 'r08b' else a.source(folder, part)
        cells = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
        totals = defaultdict(lambda:defaultdict(lambda:bounds.extrema([], [], [])))
        summary = defaultdict(lambda:defaultdict(Counter))
        for i, rec in enumerate(source):
            ref = s.evaluation(rec, part)
            clocks = s.reference(rec) if part == 'r08b' else None
            for mode in c.MODES:
                for kind in (('previous246', 'hidden') if part == 'r08b' else ('previous246',)):
                    tag = f'{part}/{mode}/{kind}'
                    rows = data.pop(f'{part}/{i}/{mode}/{kind}')
                    runs[tag].append(audit(ref, rows, clocks, cells[tag], totals[tag], summary[tag]))
        for tag in summary:
            for name in ARMS:
                entry = dict(totals=summary[tag][name], cells=cells[tag][name],
                             limits=bounds.summarize(totals[tag][name]))
                measures[tag+'/'+name] = entry
                old = previous[tag.replace('/hidden', '/base81')]
                if name == 'control':
                    check(entry['limits'] == old['limits'])
                    for slot, x in entry['cells'].items():
                        for k in ('n', 'correct', 'excluded', 'potential', 'positive'):
                            check(x.get(k) == old['cells'][slot].get(k))
                if name in ('control', 'widen'):
                    check(entry['totals']['max_extra'] == 0)
                if name in ('control', 'narrow'):
                    check(entry['cells']['all']['loss'] == 0)
                check(entry['totals']['max_extra'] >= entry['cells']['all']['new_errors'])
                check(entry['totals']['n'] == old['totals']['n'])
        print(part, flush=True)
    check(not data)
    return dict(seal=LOCK, script=a.c.digest(Path(__file__)), measures=measures,
                run_margins=runs, delivery=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv) == 3 or sys.argv[3:] == ['--write'])
    print(verify_or_write(DEST, evaluate(Path(sys.argv[1]), Path(sys.argv[2])), len(sys.argv)==4))
