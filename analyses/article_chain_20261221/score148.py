"""Score only after checking the prediction commitment. No identifiers exported."""
from collections import Counter, defaultdict
from pathlib import Path
import argparse
import json

import context148 as ctx
from context148 import pc, base, check, TP, FP, BP

FILE = ctx.HERE / 'score148.json'


def pairs(subset, keys, models):
    """Count all TP x BP comparisons at the same organization and signature."""
    groups = defaultdict(lambda: [Counter(), Counter()])
    names = tuple(models)
    for k, y in subset.items():
        rates = tuple(models[name][k][:2] for name in names)
        groups[k[0], keys[k]][y][rates] += 1
    counts = [Counter(dict(higher=0, equal=0, lower=0, both_half=0, both_strict=0))
              for _ in names]
    total = 0
    for benign, threats in groups.values():
        for t, nt in threats.items():
            for b, nb in benign.items():
                weight = nt * nb
                total += weight
                for c, (a, n), (d, m) in zip(counts, t, b, strict=True):
                    sign = a * m - d * n
                    c['higher' if sign > 0 else 'lower' if sign < 0 else 'equal'] += weight
                    c['both_half'] += weight * int(2 * a >= n and 2 * d < m)
                    c['both_strict'] += weight * int(20 * a >= 19 * n and 20 * d <= m)
    return dict(total=total, models=dict(zip(names, counts, strict=True)))


def decisions(answers, subset, ref):
    stats = {'tp': [0, 0, 0], 'bp': [0, 0, 0]}
    extra = Counter(dict(new_tp=0, new_bp=0, lost_correct=0, changed=0))
    for k, y in subset.items():
        truth = 1 << y
        new, old = answers[k], ref[k]
        stats['tp' if y else 'bp'][0 if new == truth else 2 if new == pc.BOTH else 1] += 1
        extra['changed'] += int(new != old)
        extra['lost_correct'] += int(old == truth and new != truth)
        extra['new_tp' if y else 'new_bp'] += int(bool(old & truth) and not new & truth)
    return dict(decisions=stats, **extra)


def profiles(grades, keys, codes):
    def group(level):
        view = keys if level is None else {k: (keys[k], level(codes[k])) for k in grades}
        return base.groups_report(base.group_counts(grades, view))
    return dict(base=group(None), present=group(lambda cs: int(cs[0] > 0)),
                repeat=group(lambda cs: int(cs[0] > 1)),
                **{name: group(lambda cs: cs[i]) for i, name in enumerate(ctx.CONTEXT)})


def compare(metrics, reference):
    return dict(probability=metrics['brier'] < reference['brier'],
                calibration=metrics['ece'] < reference['ece'],
                **{name: metrics['decisions'][name][1] <= reference['decisions'][name][1]
                   for name in ('tp', 'bp')})


def evaluate(keys, codes, models, guards, labels):
    check(keys.keys() == codes.keys() == labels.keys(), 'mismatched cases')
    previous = json.loads(base.FILE.read_bytes())['scores']['base']
    report = {}
    for side in ('fit', 'control', 'test', 'all'):
        chosen = [k for k in keys if side == 'all' or base.sample(k[0]) == side]
        subset = {k: int(labels[k] == TP) for k in chosen if labels[k] != FP}
        part = dict(cases=len(chosen), orgs=len({k[0] for k in chosen}),
                    grades=Counter(labels[k] for k in chosen), groups=profiles(subset, keys, codes),
                    levels={name: [Counter(codes[k][i] for k in chosen if labels[k] == grade)
                                   for grade in (BP, TP, FP)]
                            for i, name in enumerate(ctx.CONTEXT)})
        report[side] = part
        if side in ('fit', 'all'):
            continue
        part['pairs'] = pairs(subset, keys, models)
        metrics = {name: base.metrics(subset, predictions, models['base'])
                   for name, predictions in models.items()}
        check(metrics['base'] == previous[side], 'different signature reference')
        part['metrics'] = metrics
        part['comparisons'] = {name: compare(metrics['context'], metrics[name])
                               for name in ('base', 'present')}
        part['pass'] = all(all(x.values()) for x in part['comparisons'].values())
        part['loss'] = {}
        ref = guards['context']
        check(decisions(ref, subset, ref)['decisions'] == metrics['context']['decisions'],
              'inconsistent baseline masks')
        for i, name in enumerate(ctx.CONTEXT[1:], 1):
            blind = decisions({k: pc.verdict(*models[name][k][:2]) for k in subset}, subset, ref)
            aware = decisions(guards[name], subset, ref)
            check(blind['decisions'] == metrics[name]['decisions'], 'different decision counts')
            check(not aware['new_tp'] and not aware['new_bp'], 'guard added errors')
            part['loss'][name] = dict(changed_input=sum(codes[k][0] != codes[k][i] for k in subset),
                                      unannounced=blind, announced=aware)
    check(report['all']['groups']['base']['pairs'] == 3671, 'pair accounting')
    report['pass'] = report['control']['pass'] and report['test']['pass']
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report = evaluate(*ctx.run(args.csv))
    encoded = json.dumps(report, sort_keys=True, indent=2) + '\n'
    if args.write:
        with FILE.open('x', encoding='utf-8', newline='\n') as f:
            f.write(encoded)
    check(FILE.read_text(encoding='utf-8') == encoded, 'different score')
    print('Verified. Pass:', report['pass'])
