#!/usr/bin/env python3
"""Independent reconstruction of article4.v0.4.pdf tables 3--7.

No input here is a measured service outcome. All forecasts are stipulated inputs.
Only Python standard-library exact integer / Fraction arithmetic is used.
"""
from __future__ import annotations

import csv
import hashlib
import itertools
import json
from collections import Counter, defaultdict
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent.parent / 'upload' / 'article4.v0.4.pdf'
SOURCE_SHA256 = '507be1ec9d4861675ea1230837eb09a79e8244b0a2b4a041c6fd336cd0221964'
ACTIONS = ('aE', 'aS')
ORDER = {'aE': 0, 'aS': 1}
SCALES = (1, 20, 10, 4)
LIMIT_LEVELS = ((0, 1), (110, 130), (65, 75), (4, 8))
FAMILIES = {
    'E_more': (('E', 'E', 'ES', 'S'), ('E', 'ES')),
    'S_more': (('S', 'S', 'ES', 'E'), ('S', 'ES')),
    'equal': (('E', 'S'), ('E', 'S')),
    'unaffected': (('X', 'X'), ('X',)),
}
PROFILES = {
    'E_lower': {'a0': (0, 95, 50, 0), 'aE': (0, 110, 62, 4), 'aS': (1, 125, 70, 8)},
    'S_lower': {'a0': (0, 95, 50, 0), 'aE': (1, 125, 70, 8), 'aS': (0, 110, 62, 4)},
    'equal_forecasts': {'a0': (0, 95, 50, 0), 'aE': (0, 110, 65, 4), 'aS': (0, 110, 65, 4)},
    'equal_C': {'a0': (0, 95, 50, 0), 'aE': (0, 110, 65, 4), 'aS': (0, 105, 65, 4)},
    'overloaded': {'a0': (2, 140, 80, 0), 'aE': (2, 150, 80, 10), 'aS': (3, 145, 85, 11)},
}
ORIGINAL_STATUSES = ('all_current', 'E_stale', 'both_stale', 'baseline_missing', 'no_basis')
EXPANDED_STATUSES = ORIGINAL_STATUSES + ('S_stale',)


@dataclass(frozen=True)
class Input:
    family: str
    profile: str
    status: str
    limits: tuple[int, int, int, int]


def coverage(paths: tuple[tuple[str, ...], ...], action: str) -> Fraction:
    """Every list entry is one distinct equal-weight continuation, even if labels repeat."""
    symbol = action[-1]
    return min(Fraction(sum(symbol in p for p in hyp), len(hyp)) for hyp in paths)


def deterioration(forecasts: dict, action: str, scales=SCALES) -> Fraction:
    return max(Fraction(max(0, forecasts[action][j] - forecasts['a0'][j]), scales[j])
               for j in range(4))


def valid(action: str, status: str) -> bool:
    if action == 'a0':
        return status != 'baseline_missing'
    return status != 'both_stale' and status != action[-1] + '_stale'


def exceeds(values: tuple, limits: tuple) -> bool:
    return any(x > b for x, b in zip(values, limits))


def baseline_status(x: Input, forecasts=None) -> str:
    if not valid('a0', x.status):
        return 'unknown'
    forecasts = forecasts or PROFILES[x.profile]
    return 'violation' if exceeds(forecasts['a0'], x.limits) else 'within_forecast_limits'


def eligible(x: Input, numeric_checks=True, forecasts=None) -> tuple[str, ...]:
    forecasts = forecasts or PROFILES[x.profile]
    return tuple(a for a in ACTIONS if valid(a, x.status)
                 and (not numeric_checks or not exceeds(forecasts[a], x.limits)))


def dominate(a: str, b: str, G: dict, forecasts: dict) -> bool:
    weak = G[a] >= G[b] and all(x <= y for x, y in zip(forecasts[a], forecasts[b]))
    strict = G[a] > G[b] or any(x < y for x, y in zip(forecasts[a], forecasts[b]))
    return weak and strict


def select(x: Input, numeric_checks=True, forecasts=None, paths=None, scales=SCALES,
           action_order=ORDER, pareto=True) -> dict:
    forecasts = forecasts or PROFILES[x.profile]
    paths = paths or FAMILIES[x.family]
    G = {a: coverage(paths, a) for a in ACTIONS}
    C = {a: deterioration(forecasts, a, scales) if valid('a0', x.status) else None
         for a in ACTIONS}
    base = baseline_status(x, forecasts)
    F = eligible(x, numeric_checks, forecasts)
    positive = tuple(a for a in F if G[a] > 0)
    front = tuple(a for a in positive if not pareto or not any(
        b != a and dominate(b, a, G, forecasts) for b in positive))
    if x.status == 'no_basis':
        action, reason = 'a0', 'no_basis'
    elif not valid('a0', x.status):
        action, reason = 'a0', 'baseline_missing'
    elif not F:
        action, reason = 'a0', 'no_feasible'
    elif not positive:
        action, reason = 'a0', 'no_positive_coverage'
    else:
        action = min(front, key=lambda a: (-G[a], C[a], action_order[a]))
        reason = 'selected'
    return dict(action=action, reason=reason, baseline=base, feasible=list(F),
                positive=list(positive), front=list(front), G={a: str(G[a]) for a in ACTIONS},
                C={a: str(C[a]) if C[a] is not None else None for a in ACTIONS},
                active_violation=action != 'a0' and exceeds(forecasts[action], x.limits))


def reference(x: Input, numeric_checks=True, forecasts=None, paths=None, scales=SCALES,
              action_order=ORDER) -> str:
    """Separate pairwise reference; no selector / coverage / dominance calls.

    Coverage ratios are integer numerator/denominator pairs. Comparisons use
    cross-products; this routine intentionally does not sort a combined key.
    """
    U = forecasts or PROFILES[x.profile]
    H = paths or FAMILIES[x.family]
    if x.status in ('no_basis', 'baseline_missing'):
        return 'a0'
    candidates = []
    ratios = {}
    costs = {}
    for a in ACTIONS:
        if x.status == 'both_stale' or x.status == a[-1] + '_stale':
            continue
        if numeric_checks and any(U[a][j] > x.limits[j] for j in range(4)):
            continue
        ratio = (1, 1)
        for hypothesis in H:
            numerator = 0
            for requirements in hypothesis:
                if a[-1] in requirements:
                    numerator += 1
            denominator = len(hypothesis)
            if numerator * ratio[1] < ratio[0] * denominator:
                ratio = numerator, denominator
        if ratio[0] == 0:
            continue
        ratios[a] = ratio
        cost = (0, 1)
        for j in range(4):
            term = max(0, U[a][j] - U['a0'][j]), scales[j]
            if term[0] * cost[1] > cost[0] * term[1]:
                cost = term
        costs[a] = cost
        candidates.append(a)
    if not candidates:
        return 'a0'
    survivors = []
    for a in candidates:
        beaten = False
        for b in candidates:
            if a == b:
                continue
            greater_equal = ratios[b][0] * ratios[a][1] >= ratios[a][0] * ratios[b][1]
            greater = ratios[b][0] * ratios[a][1] > ratios[a][0] * ratios[b][1]
            weak_all = all(U[b][j] <= U[a][j] for j in range(4))
            strict_any = any(U[b][j] < U[a][j] for j in range(4))
            if greater_equal and weak_all and (greater or strict_any):
                beaten = True
                break
        if not beaten:
            survivors.append(a)
    for a in survivors:
        beaten = False
        for b in survivors:
            if b == a:
                continue
            rdiff = ratios[b][0] * ratios[a][1] - ratios[a][0] * ratios[b][1]
            cdiff = costs[b][0] * costs[a][1] - costs[a][0] * costs[b][1]
            if rdiff > 0 or (rdiff == 0 and cdiff < 0) or (
                rdiff == 0 and cdiff == 0 and action_order[b] < action_order[a]
            ):
                beaten = True
                break
        if not beaten:
            return a
    raise AssertionError('No winner in finite nonempty candidate set')


def grid(statuses):
    for f, p, s, b in itertools.product(FAMILIES, PROFILES, statuses,
                                       itertools.product(*LIMIT_LEVELS)):
        yield Input(f, p, s, b)


def summarize(rows):
    n = len(rows)
    action_counts = {label: dict(Counter(r[label]['action'] for r in rows))
                     for label in ('full', 'without_numeric')}
    reasons = {label: dict(Counter(r[label]['reason'] for r in rows))
               for label in ('full', 'without_numeric')}
    result = dict(n=n, action_counts=action_counts, reasons=reasons,
                  reference_matches=sum(r['full']['action'] == r['reference'] for r in rows),
                  numeric_off_reference_matches=sum(r['without_numeric']['action'] ==
                                                     r['without_numeric_reference'] for r in rows))
    result['active_violations'] = {label: sum(r[label]['active_violation'] for r in rows)
                                   for label in ('full', 'without_numeric')}
    result['hold_baseline'] = {label: dict(Counter(r[label]['baseline'] for r in rows
                                                  if r[label]['action'] == 'a0'))
                               for label in ('full', 'without_numeric')}
    result['paired_matrix'] = {a: {b: sum(r['full']['action'] == a and r['without_numeric']['action'] == b
                                        for r in rows) for b in ('a0', *ACTIONS)}
                                for a in ('a0', *ACTIONS)}
    result['same_action'] = sum(r['full']['action'] == r['without_numeric']['action'] for r in rows)
    result['active_to_hold'] = sum(r['full']['action'] == 'a0' and r['without_numeric']['action'] != 'a0'
                                    for r in rows)
    result['active_to_different_active'] = sum(r['full']['action'] != 'a0' and
                                               r['without_numeric']['action'] != 'a0' and
                                               r['full']['action'] != r['without_numeric']['action']
                                               for r in rows)
    result['profiles'] = {}
    for p in PROFILES:
        subset = [r for r in rows if r['input']['profile'] == p]
        result['profiles'][p] = dict(n=len(subset),
            full_active=sum(r['full']['action'] != 'a0' for r in subset),
            numeric_off_active=sum(r['without_numeric']['action'] != 'a0' for r in subset),
            numeric_off_violations=sum(r['without_numeric']['active_violation'] for r in subset))
    result['families'] = {f: dict(n=sum(r['input']['family'] == f for r in rows),
        full_active=sum(r['input']['family'] == f and r['full']['action'] != 'a0' for r in rows))
        for f in FAMILIES}
    return result


def evaluate(statuses):
    result=[]
    for i, x in enumerate(grid(statuses), 1):
        full=select(x)
        ablation=select(x, numeric_checks=False)
        ref=reference(x)
        ref_off=reference(x,numeric_checks=False)
        if full['action'] != ref or ablation['action'] != ref_off:
            raise AssertionError(f'Algorithm/reference disagree: {x}')
        result.append(dict(case_id=i,input=dict(family=x.family,profile=x.profile,status=x.status,
                                                limits=list(x.limits)),
                           full=full,without_numeric=ablation,reference=ref,
                           without_numeric_reference=ref_off))
    return result


def write_rows(path, rows):
    fields=['case_id','family','profile','status','b_errors','b_latency_ms','b_cpu_pct','b_recovery_s',
            'G_aE','G_aS','C_aE','C_aS','full_action','full_reason','full_baseline',
            'full_feasible','full_front','full_violation','numeric_off_action','numeric_off_reason',
            'numeric_off_baseline','numeric_off_violation','reference','numeric_off_reference']
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fields)
        w.writeheader()
        for r in rows:
            i=r['input']; a=r['full']; c=r['without_numeric']
            row=dict(case_id=r['case_id'],family=i['family'],profile=i['profile'],status=i['status'],
                G_aE=a['G']['aE'],G_aS=a['G']['aS'],C_aE=a['C']['aE'],C_aS=a['C']['aS'],
                full_action=a['action'],full_reason=a['reason'],full_baseline=a['baseline'],
                full_feasible=';'.join(a['feasible']),full_front=';'.join(a['front']),
                full_violation=int(a['active_violation']),numeric_off_action=c['action'],
                numeric_off_reason=c['reason'],numeric_off_baseline=c['baseline'],
                numeric_off_violation=int(c['active_violation']),reference=r['reference'],
                numeric_off_reference=r['without_numeric_reference'])
            row.update(dict(zip(('b_errors','b_latency_ms','b_cpu_pct','b_recovery_s'),i['limits'])))
            w.writerow(row)


def main():
    rows=evaluate(ORIGINAL_STATUSES)
    summary=summarize(rows)
    if SOURCE.exists():
        actual = hashlib.sha256(SOURCE.read_bytes()).hexdigest()
        if actual != SOURCE_SHA256:
            raise AssertionError('The source PDF differs from the reconstructed version')
    summary['source_pdf_sha256']=SOURCE_SHA256
    summary['provenance']='Reconstruction from PDF tables and textual rules; not original author code or measured service data.'
    (HERE/'summary_original.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n')
    write_rows(HERE/'decisions_original_1600.csv', rows)
    (HERE/'inputs.json').write_text(json.dumps(dict(families=FAMILIES,profiles=PROFILES,
        original_statuses=ORIGINAL_STATUSES,expanded_statuses=EXPANDED_STATUSES,
        scales=SCALES,limit_levels=LIMIT_LEVELS,action_order=ORDER),ensure_ascii=False,indent=2)+'\n')
    print(json.dumps(summary,ensure_ascii=False,indent=2))


if __name__ == '__main__':
    main()
