"""Cross-check 485B and 369 offline, using only summaries and Git objects.

No replay imports. The paired margins and subdivisions imply necessary
conditions, not unique individual predictions or proof of stream ordering.
The comparison covers test positions only; none of these are clock counts.
"""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_memory457 import FOLDER, git
from verify462 import source, numbers, require
from verify470 import size, digest, reference

PROGRAM = '3335bedc932e79e1848d474015619d55d8525928'
REV = 'b254c48a59b0cf73aa0e04c427707ddffc617159'
FP = 'f13ab7dcb78fb86ba57381f077692abad3a713027a3699242d108494ce9a4a84'
SEALED = 'ee28b8a1a48e594e088f6cd0518ec977eb072e2b'
SCORED = 'bd78b10601e95e604ef70f2a43abc082e48805a4'
PREVIOUS = 'd4258892dd8d7cbfa2cd06b703c0c50731ca067057d1b12231c9ef7b98e61395'
PLANS = ('full', '4/32', 'no_status')
METHODS = ('phase', 'direct', 'event', 'simple')
RULES = ('replicated',) + tuple(v+'_'+m for v in ('coarse', 'fine') for m in METHODS)
# Blocks, nonempty lines, test requests, unassigned, missing requests, starts after a gap.
DESIGN = {'r04': (24, 44, 9425, 56, 1173, 290), 'r05': (36, 66, 24355, 314, 3057, 763)}
NHE = 'n missing h e'
MOVES = 'gain loss fixed harm changed'
FIELDS = NHE+' '+MOVES
BLOCK = 'n passed six pass_six gained lost gained_six lost_six'
Q = tuple('q'+str(q) for q in range(6))
EXTRA = ('PLAN369.md', 'results369.json', 'seal369.json', 'calibration369.py',
         'equality367.py', 'waiter367.py', 'calibrate364.py', 'erased363.py',
         'seal364b.json', 'capture467.py', 'capture464b.py', 'capture461c.py',
         '@phase_request_exclusions.py', '@phase_request_factored.py',
         '@phase_request_dual_suffix.py', '@phase_notice484.py', '@phase_overlap484c.py',
         '@phase_product485.py', '@tests/test_phase_product485.py', '@phase_scope467.py',
         '@phase_recency480c.py', '@phase_request_graph402.py')


def history():
    for a, b in ((SEALED, SCORED), (SCORED, PROGRAM)):
        git('merge-base', '--is-ancestor', a, b)
    for name in ('seal369.json', 'calibration369.py', 'calibrate364.py', 'PLAN369.md'):
        require(git('show', SEALED+':'+FOLDER+name) == git('show', PROGRAM+':'+FOLDER+name), name)
    old = reference('369', PREVIOUS)
    require(json.loads(git('show', SCORED+':'+FOLDER+'results369.json')) == old, '369 original')
    require(json.loads(git('show', SEALED+':'+FOLDER+'seal369.json')) == old['seal'], '369 seal')
    return old


def design(d, old):
    require(set(d) == set(old) == {'archives', 'seal', 'totals', 'blocks'}, 'tables')
    seal = d['seal']
    require(seal['program'] == PROGRAM and seal['blocks'] == 60 and
            seal['plans'] == list(PLANS) and seal['rules'] == list(RULES), 'design')
    require(seal['legacy'] == old['seal'] and old['seal']['keys'] == [16, 15], 'legacy')
    require(re.fullmatch('[a-f0-9]{64}', seal['observations']), 'observations')
    train = seal['training']
    require(set(train) == {'coarse', 'fine'}, 'views')
    notices = digest([((404, False), 1), ((404, True), 1), ((409, False), 2)])
    for mode, states in [('coarse', 1758), ('fine', 1710)]:
        row = train[mode]
        require(numbers(row, 'states transitions') == (states, states*9) and
                row['notices'] == notices and re.fullmatch('[0-9a-f]{64}', row['training']), mode)
    require(train['coarse']['training'] != train['fine']['training'], 'training projection')
    expected = {s+'/'+k: v for s, (b, _, n, u, _, _) in DESIGN.items()
                for k, v in [('blocks', b), ('positions', n), ('unbound', u)]}
    require(d['archives'] == old['archives'] == expected, 'test partitions')
    groups = {f'{s}/{p}/{r}' for s in DESIGN for p in PLANS for r in RULES}
    require(set(d['blocks']) == groups and len(groups) == 54, 'sessions')
    keys = {k.replace('/replicated/', '/'+r+'/') for k in old['totals']
            if '/replicated/' in k for r in RULES}
    require(set(d['totals']) == keys and len(keys) == 990, 'strata')


def compatible(base, x, key):
    """Minimum mask changes implied by a three-way H/E/undecided table."""
    require(min(numbers(x, FIELDS)) >= 0 and min(numbers(base, NHE)) >= 0, key)
    n, m, h0, e0 = numbers(base, NHE)
    h, e = numbers(x, 'h e')
    g, l, f, a, changed = numbers(x, MOVES)
    seen = n-m
    require(numbers(x, 'n missing') == (n, m) and h+e <= seen and h0+e0 <= seen, key)
    require(l <= h0 and f <= e0 and (h, e) == (h0-l+g, e0-f+a), key)
    # At most f new hits can be former exclusions, and at most l new
    # exclusions can be former hits. The rest were previously undecided.
    u = max(0, g-f)+max(0, a-l)
    require(u <= seen-h0-e0 and l+f+u <= changed <= seen-h0+l, key)


def counts(d, old, src, plan, rule):
    name = f'{src}/{plan}/{rule}'
    base = f'{src}/{plan}/replicated'
    data, prior = {}, {}
    labels = ['all', 'start', 'ongoing', 'transition', 'incident', 'routine', *Q]
    labels += ['transition_'+q for q in Q[1:]]
    if src == 'r05':
        labels.extend(('preparation', 'transition_q0'))
    if plan == '4/32':
        labels.append('after_gap')
    for tag in labels:
        key = name+'/'+tag
        row = d['totals'][key]
        size(row, FIELDS, key)
        z = old['totals'][base+'/'+tag]
        ref = dict(n=z['n'], missing=z['missing'], h=z['correct'], e=z['excluded'])
        compatible(ref, row, key)
        if rule == 'replicated':
            require(not any(numbers(row, MOVES)), key)
        if tag in ('start', 'after_gap'):
            other = key.replace('_event/', '_phase/').replace('_simple/', '_direct/')
            require(row == d['totals'][other], (key, 'no preceding code'))
        if plan == 'no_status' and rule.endswith(('_phase', '_direct')):
            require(numbers(row, NHE) == numbers(d['totals'][key.replace('/no_status/', '/full/')],
                                                  NHE), (key, 'status blind'))
        data[tag], prior[tag] = Counter(row), Counter(ref)

    def partition(label, names):
        merged = sum((data[k] for k in names if k in data), Counter())
        require(merged == data[label], (name, label, names))

    partition('all', Q)
    partition('all', ('start', 'transition', 'ongoing'))
    partition('all', ('routine', 'preparation', 'incident'))
    partition('q0', ('routine', 'preparation'))
    partition('incident', Q[1:])
    partition('transition', ['transition_'+q for q in Q])
    for q in Q:
        t = 'transition_'+q
        if t not in data:
            continue
        parent = q if q != 'q0' else 'preparation'
        # Counter subtraction with '-' would silently discard negative rows.
        x, y = data[parent].copy(), prior[parent].copy()
        x.subtract(data[t])
        y.subtract(prior[t])
        compatible(y, x, (name, parent, 'nontransition'))
    b, lines, n, _, hidden, gaps = DESIGN[src]
    gap = plan == '4/32'
    require(numbers(data['all'], 'n missing') == (n, hidden if gap else 0), name)
    # The source restarts its record ordinal for one vs two enrolled lines.
    # This reconstructs the losses at index zero without individual traces.
    missing = sum(width for width, count in ((1, 2*b-lines), (2, lines-b))
                  for i in range(count) if sha256(f'363/{src}/{i}'.encode()).digest()[0] % 32 < 4)
    require(numbers(data['start'], 'n missing') == (lines, missing if gap else 0), name)
    if gap:
        require(numbers(data['after_gap'], 'n missing') == (gaps, 0), name)
        x, y = data['all'].copy(), prior['all'].copy()
        for part in ('start', 'after_gap'):
            x.subtract(data[part])
            y.subtract(prior[part])
        compatible(y, x, (name, 'outside starts and gaps'))
    return data


def blocks(d, old, src, plan, rule, rows):
    key = f'{src}/{plan}/{rule}'
    row = d['blocks'][key]
    size(row, BLOCK, key)
    n, passed, six, ps, gained, lost, gs, ls = numbers(row, BLOCK)
    base = old['blocks'][f'{src}/{plan}/replicated']
    require((n, six) == numbers(base, 'n six') == (DESIGN[src][0], DESIGN[src][0]//6), key)
    if rule == 'replicated':
        require(not (gained or lost or gs or ls), key)
    for count, before, after, g, l in [
            (six, base['pass_six'], ps, gs, ls),
            (n-six, base['passed']-base['pass_six'], passed-ps, gained-gs, lost-ls)]:
        require(0 <= g <= count-before and 0 <= l <= before and after == before+g-l, key)
    all_rows = rows['all']
    require(gained <= all_rows['gain']+all_rows['fixed']
            and lost <= all_rows['loss']+all_rows['harm'], key)
    if passed == n:
        for q in Q:
            t, h, e = numbers(rows[q], 'n h e')
            require(5*h >= 4*t and 20*e <= t, (key, 'all sessions pass', q))


def validate(d, old):
    design(d, old)
    for s in DESIGN:
        for plan in PLANS:
            for rule in RULES:
                blocks(d, old, s, plan, rule, counts(d, old, s, plan, rule))


def challenge(d, old):
    edits = [[(path, 1)] for path in [
        ('archives', 'r04/unbound'), ('archives', 'r05/positions'), ('seal', 'blocks'),
        ('seal', 'legacy', 'keys', 1), ('seal', 'training', 'coarse', 'states'),
        ('seal', 'training', 'fine', 'transitions'),
        ('blocks', 'r05/full/replicated', 'gained'),
        ('blocks', 'r04/4/32/coarse_direct', 'pass_six'),
        ('blocks', 'r05/4/32/coarse_phase', 'lost_six'),
        ('blocks', 'r04/no_status/fine_event', 'passed')]]
    for i, sub in enumerate(('all', 'start', 'transition_q0', 'routine', 'preparation',
                             'incident', 'ongoing', 'transition', 'q4', 'after_gap')):
        for j, field in enumerate(FIELDS.split()[i % 3::3]):
            plan = '4/32' if sub == 'after_gap' else PLANS[j % 3]
            key = f'r05/{plan}/{RULES[(i+j) % len(RULES)]}/{sub}'
            edits.append([(('totals', key, field), 1)])
    edits += [[(('totals', 'r05/4/32/fine_event/after_gap', 'changed'), 1)],
              [(('blocks', 'r04/4/32/coarse_direct', 'lost_six'), 1),
               (('blocks', 'r04/4/32/coarse_direct', 'gained_six'), 1)],
              [(('totals', 'r04/full/replicated/all'), None)],
              [(('blocks', 'r05/no_status/fine_simple'), None)]]
    for edit in edits:
        bad = deepcopy(d)
        for path, increment in edit:
            x = bad
            for k in path[:-1]:
                x = x[k]
            if increment is None:
                del x[path[-1]]
            else:
                x[path[-1]] += increment
        try:
            validate(bad, old)
        except ValueError:
            continue
        raise ValueError(('accepted alteration', edit))
    return len(edits)


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    doc = source('485b', REV, extra=EXTRA)
    old = history()
    validate(doc, old)
    count = challenge(doc, old)
    require(digest(doc) == FP, '485B aggregate')
    print('485B 990 strata, 54 block summaries,', count, 'alterations rejected.')
    print('plan method H E missing gain loss fixed harm passed pass_six')
    for plan in PLANS:
        for r in RULES:
            keys = [f'{s}/{plan}/{r}' for s in DESIGN]
            t = sum((Counter(doc['totals'][k+'/all']) for k in keys), Counter())
            b = sum((Counter(doc['blocks'][k]) for k in keys), Counter())
            print(plan, r, *numbers(t, 'h e missing gain loss fixed harm'),
                  *numbers(b, 'passed pass_six'))


if __name__ == '__main__':
    main()
