"""Join the frozen request forecasts with archive annotations only after capture."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

from capture178 import HERE, NAMES, c, check, digest, save, verify
from score176 import account, chronology, external, matching, paired, reference

PIN = '1bec43913888d057eaa5482e1e8d839e57ac199fd9a5bb1356fc02831d28272c'
VARIANTS = ('repeat', 'range', 'active', 'refined')


def forecasts():
    check(digest(HERE/'sealed178.json') == PIN)
    return verify(c.read('sealed178'))


def assess(cells):
    by_phase = [cells[f'q{i}'] for i in range(6)]
    total = cells['all']
    return dict(
        improved=total['gain'] > total['loss'] and all(z['gain'] >= z['loss'] for z in by_phase),
        safe=not (total['introduced'] or total['new_false_quiet']),
        counts=[(z['total'] > 0 and z['right']*5 >= 4*z['total']
                 and z['excluded']*20 <= z['total']) for z in by_phase],
    )


def compare_controls(tasks, mode):
    traces = {part: [task[mode][1:] for task in seq] for part, seq in tasks.items()}
    totals = external(traces, NAMES)
    for part, data in traces.items():
        new = Counter()
        for packet in data:
            cols = dict(zip(NAMES, c.recover(packet, len(NAMES)), strict=True))
            for variant in VARIANTS:
                new[variant] += sum(1 for x, y in zip(cols['repeat'], cols[variant], strict=True)
                                    if x & 1 and not y & 1)
        for variant in VARIANTS:
            totals[part][variant]['introduced'] = new[variant]
    return totals


def score(folder, root):
    doc = forecasts()
    chronology.provenance(root)
    scores, pairs, edges = (defaultdict(lambda: defaultdict(Counter)) for _ in range(3))
    changes, runs = defaultdict(Counter), defaultdict(dict)
    unbound = Counter()
    for part in ('r08b', 'test', 'r06'):
        data = c.model.b.m.source(root) if part == 'r08b' else c.model.partition(folder, part)
        for i, rec in enumerate(data):
            name = part + '/' + str(i)
            no, entries = doc['entries'].pop(name)
            unbound[part] += no
            if part == 'r08b':
                refs = reference(rec)
                labels = [r[3] for r in refs]
                matched = list(matching(refs, False))
            else:
                _, labels, unknown = c.model.b.conditional(rec)
                check(no == unknown)
            for mode in c.MODES:
                count, *trace = entries[mode]
                hidden = c.r.losses(len(labels), mode, i)
                check(count == sum(hidden))
                cols = dict(zip(NAMES, c.recover(trace, len(NAMES)), strict=True))
                for variant in VARIANTS:
                    key = f'{part}/{mode}/{variant}'
                    values = cols[variant]
                    per = defaultdict(Counter)
                    if part == 'r08b':
                        paired(pairs[key], matched, labels, values)
                    for j, (q, v, old) in enumerate(zip(labels, values, cols['repeat'], strict=True)):
                        account(scores[key], v, q, old)
                        account(per, v, q, old)
                        if part == 'r08b' and refs[j][5]:
                            account(edges[key], v, q, old)
                        if v != old and v.bit_count() == old.bit_count() == 1:
                            per['all']['conflict'] += 1
                        if v != old and not old & v:
                            per['all']['disjoint'] += 1
                    row = per['all']
                    runs[key][str(i)] = row
                    changes[key].update(n=1, conflicts=row['conflict'], disjoint=row['disjoint'])
                    for field in ('introduced', 'gain', 'loss', 'new_false_quiet'):
                        changes[key][field] += int(row[field] > 0)
    check(not doc['entries'])
    controls = {mode: compare_controls(doc['external'], mode) for mode in c.MODES}
    validation = {}
    for variant in ('active', 'refined'):
        candidate = {k: assess(v) for k, v in scores.items()
                     if k.endswith('/' + variant) and '/clean/' not in k}
        check(len(candidate) == 6)
        no_harm = all(not v[variant]['introduced'] and v[variant]['quiet'] >= v['repeat']['quiet']
                      for groups in controls.values() for v in groups.values())
        validation[variant] = dict(by_condition=candidate, controls=no_harm,
            eligible_for_timing=no_harm and all(z['improved'] and z['safe'] for z in candidate.values()))
    return dict(seal=PIN, scores=scores, runs=runs, changes=changes, pairs=pairs, edges=edges,
                checks=validation, unbound=unbound, controls=controls, receipt_times=None,
                corporate_validation=None)


if __name__ == '__main__':
    save('score178', score(*map(Path, sys.argv[1:3])), sys.argv[3:])
