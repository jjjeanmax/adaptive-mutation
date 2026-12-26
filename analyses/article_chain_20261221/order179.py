"""Sensitivity of the fixed r08b scores to the order of tied registrations.

Labels are joined only to saved forecasts. All case keys and private rows stay
in memory. Aggregate repeated mask positions are not independent replications.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import offsetscore178 as s
import reference_order146 as order
from offsetscore178 import HERE, check, digest, save

PINS = {
    'reference_order146.py': '38773aae148254726f91f665133f8f35ad9798bb8aa54dd39525c9127349f98e',
    'score138.py': '6f3048b7bb4d909a1ee19277005e8173aaf19e7a79cfd7c15705ed8e59e1ef5f',
    'reference_order146.json': 'e7e9b91988fdd5d07dc62fca18b7ad3971dfb892bb3ce411fcff9bfdd1f16551',
    'offsetscore178.py': '38eea794823647e70c37cd2ac06c1a2fe1643ec46a08ac85c7a6668c30ab6f19',
    'offsetscore178.json': '421544a1bfe3277c9cad888faea7d41ff1a324a3724ae0db7e13f65bb7787148',
    'offset178.json': s.PIN,
    'auditoffset178.json': '82956f6bd457cadcc3d1f768aaac72eda93a0b067bd6559391ce8e78f1ad2a9d',
}
VIEWS = ('primary', 'ordered')
ARMS = ('repeat', 'fill')
# Two partitions. "first" and "later" refer to the current episode of the
# changing worker. "other" contains routine readers and pre-start requests.
STRATA = ('all', 'edge', 'apart', 'first', 'later', 'other')
FIELDS = ('n', 'right', 'excluded', 'unknown', 'missed', 'hidden', 'false_quiet',
          'carry', 'introduced', 'gain')
SHIFTS = tuple(f'{w}/{j}' for w in (1,5) for j in range(10*w))


def classify(run, refs, tags, ordered):
    """Keep interval membership within an episode, including the closing q0."""
    truth = [(order.clock(t['time_s']), t['state']) for t in run['truth']]
    episodes = [(order.clock(e['started_s']), order.clock(e['ended_s'])) for e in run['episodes']]
    end = order.clock(run['observation_end_s'])
    counts = Counter()
    seen, groups = set(), []
    for row, tag in zip(refs, tags, strict=True):
        at, _, actor, phase, previous, edge, _, j, _, returned = row
        check(tag in ('before', 'after', 'apart'))
        check((tag != 'apart') == (actor == 'agent' and edge))
        if actor == 'legit':
            check(phase == previous == 0)
            groups.append((0, 'other', None))
            continue
        if ordered and tag == 'before':
            phase, j = previous, j-1
        check(j >= 0 and truth[j][1] == phase)
        start = truth[j][0]
        if not j or not any(a <= start <= at <= returned <= b for a,b in episodes):
            check(phase == 0)
            groups.append((phase, 'other', None))
            continue
        group = 'later' if j in seen else 'first'
        seen.add(j)
        groups.append((phase, group, truth[j-1][1]))
    for j, (at, q) in enumerate(truth):
        if j and at < end:
            counts[f'q{q}'] += 1
            counts[f'q{q}_empty'] += int(j not in seen)
    return groups, counts


def add(cell, phase, prior, mask, original, hidden):
    target = 1 << phase
    excluded = not mask & target
    cell[0] += 1
    cell[1] += mask == target
    cell[2] += excluded
    cell[3] += mask != target and not excluded
    cell[4] += mask != target
    cell[5] += hidden
    cell[6] += phase > 0 and mask == 1
    cell[7] += prior is not None and prior != phase and mask == 1 << prior
    cell[8] += mask != original and excluded
    cell[9] += mask != original and mask == target


def new_table():
    return {k: [[0]*len(FIELDS) for _ in range(6)] for k in STRATA}


def fixed_pairs(cells, matches, classes, values):
    for q, left, right in matches:
        # Keep the original matches. Never re-use the new right state to
        # construct a more convenient matched sample.
        check(classes[left][0] == 0)
        expected = 1 << classes[right][0]
        cells[f'q{q}'].update(n=1, right=int(values[left] == 1 and values[right] == expected),
                               excluded=int(not values[left] & 1 or not values[right] & expected),
                               reassigned=int(expected != 1 << q),
                               right_worker=int(values[right] == expected))


def verify_primary(tables, matches, source):
    for shift in SHIFTS:
        for arm in ARMS:
            key = f'{shift}/{arm}'
            primary = tables[f'{key}/primary']['all']
            for q, row in enumerate(primary):
                old = source['scores'][key][f'q{q}']
                lookup = dict(zip(FIELDS, row, strict=True))
                check(lookup['n'] == old['total'])
                check(all(lookup[k] == old[k] for k in
                          ('right', 'excluded', 'unknown', 'false_quiet', 'introduced', 'gain')))
            pairs = matches[f'{key}/primary']
            check(sum(r['n'] for r in pairs.values()) == 328)
            check(set(pairs) == set(source['pairs'][key])-{'all'})
            for q, row in pairs.items():
                check(all(row[k] == v for k,v in source['pairs'][key][q].items()))


def audit(root):
    check(all(digest(HERE/name) == pin for name,pin in PINS.items()))
    order.provenance(root)
    entries = s.positions()
    original = s.c.read('offsetscore178')
    earlier = s.c.read('auditoffset178')
    check(earlier['seal'] == original['seal'] == s.PIN)
    counts, ties = Counter(), Counter()
    pairs = defaultdict(lambda: defaultdict(Counter))
    empty = defaultdict(Counter)
    tables = defaultdict(new_table)
    error_ids = defaultdict(set)
    error_counts = defaultdict(Counter)
    switches = defaultdict(Counter)
    reversal_cases = defaultdict(set)
    reversal_counts = Counter()
    for i,run in enumerate(s.c.model.b.m.source(root)):
        refs = s.reference(run)
        tags = order.ordering(run, stats=counts)
        matches = list(s.matching(refs, False))
        classes = {}
        for view in VIEWS:
            classes[view], totals = classify(run, refs, tags, view == 'ordered')
            empty[view].update(totals)
        for q, left, right in matches:
            x = refs[right]
            ties[f'q{q}_count'] += 1
            if q == 2:
                check(tags[right] == 'before' and x[3:5] == (2,1))
                ties['q2_before'] += 1
                ties['q2_positive_margin'] += int(x[0] < x[1])
                ties['q2_left_edge'] += int(refs[left][5])
        for shift in SHIFTS:
            w,j = map(int,shift.split('/'))
            lost = s.offset.prior.hidden(len(refs), w, j)
            _,_,repeat,_,active,_,fill = s.c.recover(entries.pop(f'{i}/{shift}'), 7)
            check(tuple(map(s.fill, repeat, active)) == fill and len(fill) == len(refs))
            for arm, values in zip(ARMS, (repeat, fill), strict=True):
                key = f'{shift}/{arm}'
                for view in VIEWS:
                    cell = tables[f'{key}/{view}']
                    fixed_pairs(pairs[f'{key}/{view}'], matches, classes[view], values)
                    for k, (phase, group, previous) in enumerate(classes[view]):
                        bucket = 'edge' if refs[k][5] else 'apart'
                        for field in ('all', bucket, group):
                            add(cell[field][phase], phase, previous, values[k], repeat[k], k in lost)
                for k, mask in enumerate(values):
                    phase, other = (classes[v][k][0] for v in VIEWS)
                    if phase != other:
                        check(tags[k] == 'before')
                        before, after = 1 << phase, 1 << other
                        key2 = f'{w}/{arm}'
                        switches[key2].update(
                            n=1, removed=int(not mask & before and bool(mask & after)),
                            added=int(bool(mask & before) and not mask & after),
                            both=int(not mask & before and not mask & after),
                            newly_correct=int(mask == after), formerly_correct=int(mask == before))
                        if mask & before and not mask & after:
                            reason = f'{arm}/q{other}_to_q{phase}'
                            reversal_cases[reason].add((i,k))
                            reversal_counts[reason] += 1
                    if values[k] == repeat[k]:
                        continue
                    check(repeat[k] == 63 and mask.bit_count() == 1 and mask != 1)
                    if phase == other and mask == 1 << phase:
                        continue
                    # Preserve both directions of error changes on identical cases.
                    for view, q in (('primary', phase), ('ordered', other)):
                        if mask == 1 << q:
                            continue
                        category = f'{view}/q{q}_to_q{mask.bit_length()-1}'
                        error_ids[category].add((i,k))
                        error_counts[category].update(
                            n=1, single=int(w==1), bursts=int(w==5),
                            before=int(tags[k]=='before'), after=int(tags[k]=='after'),
                            edge=int(refs[k][5]), routine=int(refs[k][2]=='legit'),
                            positive_margin=int(refs[k][0]<refs[k][1]), hidden=int(k in lost))
    check(not entries and i==11 and counts == s.c.read('reference_order146')['counts'])
    distinct = set().union(*(ids for k,ids in error_ids.items() if k.startswith('primary/')))
    check(len(distinct) == earlier['distinct'] and len({i for i,k in distinct}) == earlier['runs'])
    check(earlier['occurrences'] == sum(row['n'] for k,row in error_counts.items()
                                        if k.startswith('primary/')))
    for name, ids in error_ids.items():
        error_counts[name].update(distinct=len(ids), runs=len({i for i,k in ids}))
    verify_primary(tables, pairs, original)
    return dict(pins=PINS, labels=VIEWS, shifts=SHIFTS, fields=FIELDS,
                intervals=empty, counts=counts, matched=ties, pairs=pairs, scores=tables,
                extra_exclusions=error_counts, label_changes=switches,
                newly_excluded={k:dict(distinct=len(ids), n=reversal_counts[k])
                                 for k,ids in reversal_cases.items()},
                receipt_times=None, corporate_validation=None)


if __name__ == '__main__':
    save('order179', audit(Path(sys.argv[1])), sys.argv[2:])
