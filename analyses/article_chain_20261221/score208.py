"""Verify the frozen observations and only then attach independent case grades."""
from collections import defaultdict, Counter
import csv
from fractions import Fraction
import json
from math import fsum
from pathlib import Path
import sys
import capture208 as freeze
from capture208 import BP, TP, FP, BOTH, VIEWS, SHAPES, strict, check, HERE

LABELS = {BP: 'BP', TP: 'TP', FP: 'FP'}
MASK = {1: 'BP', 2: 'TP', 3: 'uncertain'}
SCORE = HERE / 'score208.json'


def grades(path, keys, expected):
    check(freeze.pin(path) == expected, 'different target input')
    labels = {}
    with path.open('r', encoding='utf-8-sig', newline='') as f:
        rows = csv.reader(f, strict=True)
        head = next(rows)
        org, case, grade = (head.index(k) for k in ('OrgId','IncidentId','IncidentGrade'))
        for row in rows:
            key = int(row[org]), int(row[case])
            if key not in keys:
                continue
            label = LABELS.get(row[grade], 'unknown')
            if labels.setdefault(key, label) != label:
                labels[key] = 'unknown'
    check(freeze.pin(path) == expected and labels.keys() == keys.keys(), 'grade coverage')
    return labels


def binary(report):
    """Report both denominator-based goals independently for each true class."""
    result = {}
    for y, wrong in [('TP','BP'), ('BP','TP')]:
        n = sum(report[y].values())
        result[y] = dict(n=n, correct=report[y][y], excluded=report[y][wrong],
                         ambiguous=report[y]['uncertain'],
                         enough=bool(n and 5*report[y][y] >= 4*n),
                         safe=bool(n and 20*report[y][wrong] <= n))
    return result


def probabilities(cells, reference):
    """Weighted by cases. Decisions and decile boundaries use exact fractions."""
    bins = [Counter() for _ in range(10)]
    per_org = defaultdict(Counter)
    count, right, terms = 0, 0, []
    for (org, p, q), pair in cells.items():
        t, b = pair['TP'], pair['BP']
        if not t+b:
            continue
        count += t+b
        right += t if 2*p.numerator >= p.denominator else b
        bins[min(9, 10*p.numerator//p.denominator)][p] += t+b
        per_org[org][p,q,1] += t
        per_org[org][p,q,0] += b
    if not count:
        return None
    samples = [0]*10
    for (_, p, _), pair in cells.items():
        samples[min(9, 10*p.numerator//p.denominator)] += pair['TP']
    table = []
    offset = []
    for hist, hits in zip(bins, samples, strict=True):
        n = sum(hist.values())
        mass = fsum(float(p)*k for p,k in hist.items())
        offset.append(abs(hits-mass))
        table.append(dict(n=n, positives=hits, mean=round(mass/n,12) if n else None))
    macro, comparison = [], Counter()
    for block in per_org.values():
        loss = fsum(float(p-y)**2*k for (p,_,y),k in block.items() if k)
        terms.append(loss)
        macro.append(loss/sum(block.values()))
        if reference:
            delta = sum(((p-y)**2-(q-y)**2)*k for (p,q,y),k in block.items() if k)
            comparison['better' if delta < 0 else 'worse' if delta > 0 else 'same'] += 1
    return dict(n=count, organizations=len(macro), forced_correct=right,
                brier=round(fsum(terms)/count,12),
                macro_brier=round(fsum(macro)/len(macro),12),
                ece=round(fsum(offset)/count,12), deciles=table,
                by_org_vs_pooled=comparison)


def improve(new, old):
    if any(not new[y]['n'] or not old[y]['n'] for y in ('TP','BP')):
        return False
    return (all(new[y]['correct'] >= old[y]['correct'] and
                new[y]['excluded'] <= old[y]['excluded'] for y in ('TP','BP'))
            and any(new[y]['correct'] > old[y]['correct'] for y in ('TP','BP')))


def vote_report(cells, forecasts, base):
    counts, decisions, risks = Counter(), defaultdict(lambda: defaultdict(Counter)), {}
    metrics = defaultdict(lambda: defaultdict(Counter))
    changes = defaultdict(Counter)
    matched = []
    for (org,sig), labels in cells.items():
        full, reduced = forecasts[sig]
        if min(labels['TP'], labels['BP']):
            matched.append((org,min(labels['TP'],labels['BP'])))
        counts.update(labels)
        for group, (sites, pooled, equal, masks) in zip(VIEWS,(full,reduced),strict=True):
            for variant, p in [('pooled',pooled), ('balanced',equal)]:
                metrics[group+'/'+variant][org,p,pooled].update(labels)
            for k, mask in zip(SHAPES, masks, strict=True):
                for label,num in labels.items():
                    decisions[group+'/'+k][label][MASK[mask]] += num
                    band = '/known/' if sites else '/unseen/'
                    decisions[group+band+k][label][MASK[mask]] += num
            for label,num in labels.items():
                site_mask = masks[1] if sites>=2 else BOTH
                decisions[group+'/balanced_min2'][label][MASK[site_mask]] += num
        metrics['global'][org,base,full[1]].update(labels)
        for label,num in labels.items():
            decisions['global'][label][MASK[strict(base)]] += num
            for k, m, n in zip((*SHAPES,'balanced_min2'),
                               (*full[3],full[3][1] if full[0]>=2 else BOTH),
                               (*reduced[3],reduced[3][1] if reduced[0]>=2 else BOTH),
                               strict=True):
                decisions['union/'+k][label][MASK[m|n]] += num
                if m != n:
                    changes[k][label] += num
    for name, grid in metrics.items():
        risks[name] = probabilities(grid, not name.endswith('/pooled'))
    results = {name: binary(row) for name,row in decisions.items()}
    gains = {}
    for view in VIEWS:
        basekey = view+'/pooled'
        candidate = view+'/balanced'
        if candidate not in risks or not risks[candidate]:
            continue
        gains[view] = dict(
            improved=improve(results[candidate], results[basekey]) and all(
                risks[candidate][k] < risks[basekey][k] for k in ('brier','macro_brier','ece')),
            deletion_vs_support=improve(results[view+'/robust'], results[view+'/supported']),
            deletion_vs_equal_min2=improve(results[view+'/robust'],results[view+'/balanced_min2']))
    return dict(coverage=counts, verdicts=decisions, strict=results, risks=risks,
                changed_when_lost=changes, comparison=gains,
                matched_pairs=sum(n for _,n in matched), matched_groups=len(matched),
                matched_organizations=len({o for o,_ in matched}))


def audit(source, target):
    doc, rows, forecasts, prior = freeze.freeze(source, target)
    freeze.save(freeze.SEALED, doc, create=False)
    labels = grades(target, rows, doc['train_sha256'])
    cells = defaultdict(Counter)
    for k, (_, sig) in rows.items():
        cells[k[0],sig][labels[k]] += 1
    value = vote_report(cells, forecasts, prior)
    check(sum(value['coverage'].values()) == len(rows), 'incomplete scores')
    return dict(predictions=doc['forecasts_sha256'], summary=value, autonomous_tasks=None,
                phase_intervals=None, online_delivery=None, defensive_effect=None)


if __name__ == '__main__':
    check(sys.argv[3:] in ([], ['--score']), 'usage: Test Train [--score]')
    freeze.save(SCORE, audit(Path(sys.argv[1]), Path(sys.argv[2])), create=bool(sys.argv[3:]))
