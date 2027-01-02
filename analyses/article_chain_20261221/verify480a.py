"""Offline check of the logical seal and published 480A margins.

The generated design suffices to reconstruct the logical fingerprint. Individual
clock samples were not published. Timing order and joint outcomes are checked
only where the aggregate margins constrain them. No testbed or archive imports.
"""
from collections import Counter
from copy import deepcopy
from functools import lru_cache
from itertools import product
import os
from pathlib import Path
from random import Random
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, size

REV = 'd1c9c73db3245863fa9ae40a11f814dcb390a2a4'
FP = 'b2440c285ce56df6bbbd574b5c05e9715ffedee1fa9cba73a4fd4da2810daf97'
MODES = 'clean duplicate retry dark outside'.split()
STARTS = ['near', 'later']
POLICIES = 'idle tree direct counter'.split()
RULES = ['uncertain', 'reset']
ROLES = ['q0', 'q5']
N = 16
COMMON = 'n read retired over after_write edge_before edge_after edge_equal committed timely'


@lru_cache(maxsize=1)
def logical_seal():
    # Independent of the threads, clock, and phase_tree480 implementation.
    rng, pins = Random('480a/False'), []
    for block in range(N):
        order = list(product(MODES, STARTS))
        rng.shuffle(order)
        for mode, start in order:
            x = rng.randrange(1, 2**20)
            roles = rng.sample([0, 1], 2)
            # Lost final notification prevents all acknowledgments except idle.
            removed = ['idle'] if mode == 'dark' else sorted(POLICIES)
            writes = [2*x+1, 3*x+7, x+100, [[r, x] for r in roles], removed]
            pins.append(digest([block, mode, start, x, roles, writes]))
    return len(pins), digest(pins)


def retirement(row, mode, observer, key):
    require(numbers(row, 'n retained foreign') == (N, N, N), key)
    if mode == 'dark' and observer != 'idle':
        size(row, 'n retained foreign missing', key)
        require(row['missing'] == N, key)
        return
    outcomes = 'early unclear ok late'.split()
    active = [f for f in outcomes if row.get(f, 0)]
    size(row, 'n retained foreign sent_early transport_ns duplicate_rejected '
              'prior during after ' + ' '.join(active), key)
    require(sum(row[f] for f in active) == N == row['duplicate_rejected']
            == sum(numbers(row, 'prior during after')), key)
    premature = (observer == 'idle' or mode == 'outside' or
                 (mode == 'duplicate' and observer == 'counter'))
    require(row['sent_early'] == N * premature, key)
    early, unclear, late = numbers(row, 'early unclear late')
    require(early + unclear <= row['sent_early'], key)
    # These are observed regressions for this run, not guarantees on new clocks.
    require(early == row['sent_early'] and not (unclear or late), (key, 'timing'))


def phase(doc, tag, tree):
    seen = tree['duplicate_rejected']
    for method in RULES:
        key = tag + '/' + method
        pair = doc['pairs'][key]
        size(pair, 'n h e joint same restored', key)
        require(numbers(pair, 'n same h joint e restored') ==
                (N, N, 0, 0, N * (method == 'reset'), tree['ok']), key)
        rows = [doc['phase'][key + '/' + q] for q in ROLES]
        for idx, row in enumerate(rows):
            label = key + '/' + ROLES[idx]
            size(row, COMMON + ' h e own joint', label)
            alt = doc['phase'][tag + '/uncertain/' + ROLES[idx]]
            require(numbers(row, COMMON) == numbers(alt, COMMON), (label, 'shared reads'))
            require(row['n'] == row['read'] == N == row['committed'], label)
            require(tree['prior'] <= row['retired'] <= tree['prior'] + tree['during'], label)
            require(row['timely'] == tree['ok'] and row['over'] + row['after_write'] <= N, label)
            before, after, equal = numbers(row, 'edge_before edge_after edge_equal')
            require(before + after + equal == seen and before <= N - row['retired']
                    and tree['prior'] <= after, label)
            # Arrived before lower commit bound + edge at/after upper bound
            # implies edge strictly after arrival. Apply the converse ordering
            # to edges strictly before the lower bound and timely removals.
            require(after >= row['after_write'] + tree['early'] - N, label)
            require(before >= row['over'] + tree['ok'] - N, label)
            hits = (row['retired'] if idx == 0 else N-row['retired']) if method == 'reset' else 0
            require(row['h'] == hits and row['e'] == N * (method == 'reset') - hits, label)
            require(row['own'] <= hits and max(0, hits + tree['ok'] - N)
                    <= row['joint'] <= min(hits, tree['ok']), label)
        require(rows[0]['retired'] == rows[1]['retired'], key)
        require(sum(x['joint'] for x in rows) == tree['ok'] * (method == 'reset'), key)


def validate(doc):
    require(set(doc) == {'seal', 'retire', 'phase', 'pairs'}, 'sections')
    s = doc['seal']
    require((s['blocks'], s['observations']) == logical_seal() and
            (s['modes'], s['starts'], s['policies'], s['rules'], s['n']) ==
            (MODES, STARTS, POLICIES, RULES, N), 'logical design')
    tags = {f'{m}/{t}' for m, t in product(MODES, STARTS)}
    pairs = {f'{k}/{r}' for k, r in product(tags, RULES)}
    require(set(doc['retire']) == {f'{k}/{p}' for k, p in product(tags, POLICIES)}
            and set(doc['pairs']) == pairs and
            set(doc['phase']) == {f'{k}/{q}' for k, q in product(pairs, ROLES)}, 'cell keys')
    totals = {name: Counter() for name in POLICIES + ROLES}
    for tag in sorted(tags):
        mode, start = tag.split('/')
        table = {}
        for p in POLICIES:
            key = tag + '/' + p
            row = doc['retire'][key]
            retirement(row, mode, p, key)
            table[p] = Counter(row)
            totals[p].update(row)
        # A single FIFO removes old registrations. A duplicated ack reaches
        # counter before the second leaf, otherwise it follows direct.
        if mode != 'dark':
            order = ['idle', 'counter', 'tree', 'direct'] if mode == 'duplicate' else POLICIES
            for a, b in zip(order, order[1:]):
                require(table[a]['prior'] >= table[b]['prior'] and
                        table[a]['after'] <= table[b]['after'], (tag, 'notice order'))
        tree = table['tree']
        require(tree['prior'] == N * (start == 'later' and mode != 'dark') and
                tree['after'] == N * (start == 'near' and mode != 'dark'), (tag, 'snapshot'))
        phase(doc, tag, tree)
        for q in ROLES:
            row = doc['phase'][tag + '/reset/' + q]
            require(row['over'] == N * (start == 'near') and
                    row['after_write'] == N * (start == 'later'), (tag, q, 'commit order'))
            totals[q].update(row)
    expected = {'idle': (0,160,0), 'tree': (96,32,32), 'direct': (96,32,32),
                'counter': (64,64,32)}
    for p, values in expected.items():
        require(numbers(totals[p], 'ok early missing') == values, p)
    for q, values in [('q0', (64,96,64,48)), ('q5', (96,64,96,48))]:
        require(numbers(totals[q], 'h e own joint') == values, q)
    return totals


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    d = source('480a', REV, extra=('channel368.py', 'waiter367.py',
               '@phase_tree480.py', '@tests/test_phase_tree480.py'))
    totals = validate(d)
    # Exercise logical checks separately from the whole-document hash.
    edits = [
        ('retire', 'dark/near/direct', 'missing'), ('retire', 'duplicate/later/counter', 'early'),
        ('retire', 'retry/later/tree', 'foreign'), ('retire', 'clean/near/tree', 'retained'),
        ('retire', 'clean/near/direct', 'duplicate_rejected'), ('retire', 'outside/near/tree', 'sent_early'),
        ('retire', 'dark/later/idle', 'prior'), ('phase', 'dark/near/reset/q0', 'retired'),
        ('phase', 'outside/near/reset/q5', 'timely'), ('phase', 'retry/near/reset/q5', 'own'),
        ('phase', 'clean/later/reset/q0', 'joint'), ('phase', 'clean/later/reset/q5', 'e'),
        ('phase', 'retry/near/uncertain/q0', 'h'), ('phase', 'clean/near/uncertain/q5', 'edge_before'),
        ('phase', 'outside/later/reset/q0', 'after_write'), ('phase', 'dark/later/uncertain/q5', 'committed'),
        ('pairs', 'duplicate/near/reset', 'h'), ('pairs', 'dark/near/uncertain', 'joint'),
        ('pairs', 'outside/later/reset', 'restored')]
    for section, key, field in edits:
        bad = deepcopy(d)
        bad[section][key][field] ^= 1
        try:
            validate(bad)
        except ValueError:
            continue
        raise ValueError(('accepted alteration', section, key, field))
    require(digest(d) == FP, '480a aggregate')
    print('480a: logical fingerprint matches 160 pairs;', len(edits), 'alterations rejected.')
    for p in POLICIES:
        print(p, 'n ok early missing', *numbers(totals[p], 'n ok early missing'))
    for q in ROLES:
        print('reset', q, 'n H E own joint', *numbers(totals[q], 'n h e own joint'))
    print('Both roles correct: 0/160. No evidence that closing a prior task identifies q0.')


if __name__ == '__main__':
    main()
