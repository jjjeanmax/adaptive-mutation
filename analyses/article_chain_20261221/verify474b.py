"""Offline check of the 474b factorial design, receipts and synthetic roles.

The local posting and the assigned role are distinct targets. Only aggregate
timing constraints can be verified without the original per-arm clocks.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, size

REV = '247013db163a80b131b4f01ab8e4b5b0e583337b'
MODES = ['linked', 'independent', 'inventory', 'swap']
CACHES = ['private', 'shared']
CHANNELS = ['full', 'missing', 'late']
RULES = ['cause', 'direct', 'joint']
BLOCKS = 32
N = 4 * BLOCKS  # Four ordered combinations of two binary choices per pair.
LIMIT = 250_000_000


def expected(mode, view, rule):
    """Closed-form counts (n, h, e) per label and per pair, before timing."""
    seen = view == 'full' or (rule == 'cause' and view == 'missing')
    hits = N if seen else 0
    phase = [(N, hits, 0)] * 2
    credit = [(N, hits, 0)] * 2
    pair = N, hits, 0
    if mode == 'swap':
        # Consumer selection reverses AFTER observation. Only credit changes.
        credit = [(N, 0, hits)] * 2
    elif mode == 'inventory':
        phase = [(N, 0, hits), (N, hits, 0)]
        credit = [None, (2*N, 2*hits, 0)]
        pair = N, 0, hits
    elif mode == 'independent':
        # Equal inputs for both roles. On disagreement joint withholds the
        # role but continues to predict the recipient from the second probe.
        answered = hits//2 if rule == 'joint' else hits
        phase = [(N, answered//2, answered//2)] * 2
        pair = N, 0, answered
        if rule == 'cause':
            credit = [(N, hits//2, hits//2)] * 2
    return phase, credit, pair


def timed(row, counts, key):
    size(row, 'n h e own h250 early strict cost_ns', key)
    require(numbers(row, 'n h e') == counts, key)
    n, h, own, fast, early, strict, cost = numbers(row, 'n h own h250 early strict cost_ns')
    require(early <= n and max(own, fast) <= h, key)
    require(max(0, early+h-n) <= strict <= min(early, own, fast), key)
    # Each missed deadline consumes at least LIMIT ns in the cell total.
    require(max(h-fast, int(cost >= n*LIMIT)) <= n-early and
            (h-fast)*LIMIT <= cost, key)
    if h == n and fast == n:
        require(cost < n*LIMIT, key)


def validate(doc):
    require(set(doc) == {'phase', 'credit', 'pairs', 'seal'}, 'sections')
    info = doc['seal']
    require((info['blocks'], info['modes'], info['caches'], info['channels'], info['rules'])
            == (BLOCKS, MODES, CACHES, CHANNELS, RULES), 'design')
    keys = {name: set() for name in ('phase', 'credit', 'pairs')}
    totals = {(name, rule): Counter() for name, rule in product(keys, RULES)}
    for mode, cache, view, rule in product(MODES, CACHES, CHANNELS, RULES):
        group = '/'.join((mode, cache, view, rule))
        phase, credit, pair = expected(mode, view, rule)
        cells = {}
        for section, counts in [('phase', phase), ('credit', credit)]:
            parts = {}
            for label, target in enumerate(counts):
                if target is None:
                    continue
                key = group + '/' + str(label)
                keys[section].add(key)
                require(key in doc[section], key)
                row = doc[section][key]
                timed(row, target, key)
                parts[label] = row
                totals[section, rule].update(row)
            cells[section] = parts
        # Identical requests are simply re-grouped by the two targets.
        p, c = cells['phase'], cells['credit']
        for field in ('n', 'early', 'cost_ns'):
            require(sum(r[field] for r in p.values()) ==
                    sum(r[field] for r in c.values()), (group, field))
        if mode == 'linked':
            require(p == c, group)
        if mode == 'swap':
            for q in (0, 1):
                require(numbers(p[q], 'n early cost_ns h') ==
                        numbers(c[1-q], 'n early cost_ns e'), group)
        keys['pairs'].add(group)
        require(group in doc['pairs'], group)
        both = doc['pairs'][group]
        size(both, 'n h e strict', group)
        require(numbers(both, 'n h e') == pair, group)
        s, t = p[0]['strict'], p[1]['strict']
        require(max(0, s+t-N) <= both['strict'] <= min(s, t, pair[1]), group)
        totals['pairs', rule].update(both)
    for section in keys:
        require(keys[section] == set(doc[section]), section)
    # Original timing counts are empirical, not a consequence of the design.
    for rule, own_q, own_c, elapsed in zip(RULES, (2222, 1065, 969),
                                          (1862, 1046, 1061),
                                          (43992300, 27950100, 28254600), strict=True):
        for name, own in [('phase', own_q), ('credit', own_c)]:
            row = totals[name, rule]
            require(numbers(row, 'n own h250 early strict cost_ns') ==
                    (6144, own, row['h'], 0, 0, elapsed), (name, rule))
        require(numbers(totals['pairs', rule], 'n strict') == (3072, 0), rule)
    return totals


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    extra = ('capture473.py', 'capture471.py', 'capture470.py', 'capture467.py',
             'capture466d.py')
    doc = source('474b', REV, 'joint', extra=extra)
    totals = validate(doc)
    edits = [('credit', 'swap/private/full/direct/0', 'e', -1),
             ('phase', 'swap/private/full/direct/0', 'h', -1),
             ('credit', 'inventory/shared/full/joint/1', 'n', -1),
             ('phase', 'independent/shared/full/joint/1', 'e', 1),
             ('pairs', 'independent/shared/full/joint', 'h', 1),
             ('pairs', 'linked/private/full/direct', 'strict', 1),
             ('phase', 'independent/private/full/cause/0', 'h250', -1),
             ('credit', 'linked/shared/missing/cause/1', 'cost_ns', 1),
             ('phase', 'inventory/shared/late/direct/0', 'h', 1),
             ('phase', 'linked/shared/missing/joint/0', 'e', 1),
             ('phase', 'linked/private/full/cause/0', 'early', 1),
             ('credit', 'independent/shared/full/direct/0', 'own', 1)]
    for section, key, field, delta in edits:
        other = deepcopy(doc)
        other[section][key][field] += delta
        try:
            validate(other)
        except ValueError:
            continue
        raise ValueError(('accepted alteration', section, key, field))
    require(digest(doc) == 'd6bed6a3c8895c541c082e4fbe7e5290514cda689c6a3edd218e9d8416438140',
            '474b aggregate fingerprint')
    print('474b verified.', len(edits), 'alterations rejected. Synthetic roles only.')
    for rule in RULES:
        print(rule, 'h/e/n for role, posting and role pair:',
              *(numbers(totals[name, rule], 'h e n') for name in ('phase','credit','pairs')))
    print('No strict successes. Aggregate timing only. No raw clock or receipt replay.')


if __name__ == '__main__':
    main()
