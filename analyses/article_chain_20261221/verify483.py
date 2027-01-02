"""Reconcile 483 with pinned 482A/B margins using only local summaries.

No model or capture code is imported. Counts constrain the paired outcomes
but cannot prove which operations were linked, when a bit was available,
or whether a program used a previous result.
"""
from copy import deepcopy
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import size, digest, reference
from verify482a import DESIGN, EXTRA, FP as PREVIOUS
from verify482b import FP as MAIL, view

REV = '98ba6173e266715e8487af291564e4d8b226bdcd'
PROGRAM = '6db4b99525bae76678029af8ab1bb8cbf33e9ba8'
FP = '6ab1c53fc6fb2fac82b47967bb061f5dfdb4f675ce525405b8a630127c912372'
RULES = ('last', 'code', 'older', 'full', 'bit', 'phase', 'counts')
COMPARE = ('bit-code', 'bit-older', 'bit-full', 'phase-bit', 'counts-bit')
MOVE = 'gain loss fixed harm'
# O followed by C, per phase. These counts are from 483, not an earlier
# independently labelled sample. The 482B counts below are separate checks.
OC = {'r04': (752, 1, 22), 'r05': (1921, 4, 98), 'r06': (7580, 9, 293)}


def populations(archive, mail):
    """Derive the exact keys and (denominator, empty) for each view."""
    for src in DESIGN:
        for section, old in [('all', 'by'), ('entry', 'entry')]:
            for q in range(6):
                row = archive[old][f'{src}/base/q{q}']
                yield src, section, q, *numbers(row, 'n empty')
        for q, n in zip((0, 1, 3), OC[src], strict=True):
            yield src, 'oc', q, n, 0
    for section, old in [('pair', 'full'), ('same', 'same'), ('different', 'different')]:
        for q in ((1, 3) if old == 'different' else range(1, 6)):
            yield 'r06', section, q, mail['paired'][f'{old}/base/q{q}']['n'], 0


def feasible(n, before, after, moves, key):
    """Can a single 3 by 3 table of H, E, unresolved realize all margins?"""
    h, e = before
    g, l, f, a = moves
    require(min(n, h, e, n-h-e, g, l, f, a, h-l, e-f) >= 0, key)
    require(after == (h-l+g, e-f+a), key)
    # Of g new hits and a new exclusions, at most min(f,g) and min(l,a)
    # came from E and H respectively. The rest need enough unresolved rows.
    require(g+a-min(f, g)-min(l, a) <= n-h-e, key)


def subtract(x, y):
    return tuple(i-j for i, j in zip(x, y, strict=True))


def margins(d, src, section, q, n, empty):
    group = f'{src}/{section}'
    seen = n-empty
    fields = 'n' + (' empty' if empty else '') + (' h e' if seen else '')
    outcomes, moves = {}, {}
    for m in RULES:
        key = f'{group}/{m}/q{q}'
        row = d['rows'][key]
        size(row, fields, key)
        require(numbers(row, 'n empty') == (n, empty), key)
        outcomes[m] = numbers(row, 'h e')
        require(sum(outcomes[m]) <= seen, key)
    if seen:
        for comparison in COMPARE:
            key = f'{group}/{comparison}/q{q}'
            row = d['changes'][key]
            size(row, 'n '+MOVE, key)
            require(row['n'] == seen, key)
            after, before = comparison.split('-')
            moves[comparison] = numbers(row, MOVE)
            feasible(seen, outcomes[before], outcomes[after], moves[comparison], key)
        # Observed agreement on H and E alone does not prove equal masks.
        require(not any(moves['counts-bit']), (group, q, 'counts-bit'))
    return seen, outcomes, moves


def subset(whole, part, key):
    """Remove a measured subset. Its complement must itself be feasible."""
    n, outcomes, moves = whole
    m, sub, delta = part
    rest = {k: subtract(outcomes[k], sub[k]) for k in RULES}
    for comparison in COMPARE:
        after, before = comparison.split('-')
        change = subtract(moves[comparison], delta.get(comparison, (0,)*4))
        feasible(n-m, rest[before], rest[after], change, (key, comparison))


def paired(entry, pair, q):
    # Among the first observed positions only some have a routine partner.
    # A hit needs two hits. An exclusion on either side suffices.
    n, active, changes = entry
    m, both, delta = pair
    require(m <= n, q)
    for k in RULES:
        h, e = active[k]
        x, y = both[k]
        require(x <= h and e <= y+n-m, ('pair', q, k))
    for k in COMPARE:
        ref = k.split('-')[1]
        h, e = active[ref]
        x, y = both[ref]
        # Intersections of hits and of exclusions across the two methods.
        require(x-delta[k][1] <= h-changes[k][1] and
                e-changes[k][2] <= y-delta[k][2]+n-m, ('paired overlap', q, k))


def collision(d, group, q, part):
    n, answers, _ = part
    key = f'{group}/q{q}'
    row = d['details'][key]
    size(row, 'n equal missing same_bit same_input', key)
    older, bit, same = numbers(row, 'equal same_bit same_input')
    require(row['n'] == n and max(older, bit) <= n and not row['missing'], key)
    require(same == (older if group == 'same' else 0) and same <= bit, key)
    # When sender inputs coincide, every deterministic receiver must
    # miss at least one of the two distinct roles.
    equal = dict(last=n, code=n if group == 'same' else 0, older=older,
                 full=same, bit=bit, phase=bit, counts=bit)
    for rule in RULES:
        require(answers[rule][0] <= n-equal[rule], (key, rule, 'equal inputs'))
    if q == 3:
        require(older == bit == 0 and answers['code'] == (0, n), key)
        for rule in ('older', 'full', 'bit', 'phase', 'counts'):
            require(answers[rule] == (n, 0), (key, rule))


def validate(d, archive, mail, seal):
    require(set(d) == {'seal', 'packets', 'details', 'changes', 'rows'}, 'tables')
    require(d['seal'] == seal and seal['program'] == PROGRAM and seal['blocks'] == 324
            and seal['rules'] == list(RULES), 'seal')
    training = seal['training']
    require(set(training) == set('CDGHJLORX'), 'training symbols')
    for symbol, (width, score, ones) in training.items():
        require(0 <= ones < width <= 18 and score > 0, symbol)
    require(sum(v[1] for v in training.values()) == 37541, 'training objective')
    specs = list(populations(archive, mail))
    expected = {f'{src}/{s}/{m}/q{q}' for src, s, q, _, _ in specs for m in RULES}
    changes = {f'{src}/{s}/{m}/q{q}' for src, s, q, n, empty in specs
               if n > empty for m in COMPARE}
    details = {f'{s}/q{q}' for _, s, q, _, _ in specs if s in ('same', 'different')}
    require(set(d['rows']) == expected and len(expected) == 399, 'rows')
    require(set(d['changes']) == changes and len(changes) == 270, 'changes')
    require(set(d['details']) == details and len(details) == 7, 'details')
    require(set(d['packets']) == set(DESIGN), 'packets')
    parts = {spec[:3]: margins(d, *spec) for spec in specs}
    for src, (_, n, first, gap, transitions, empty) in DESIGN.items():
        packets, old = d['packets'][src], archive['links'][src]
        size(packets, 'n first gap unknown sent', src)
        require(numbers(packets, 'n first gap') == numbers(old, 'n first gap')
                == (n, first, gap), src)
        require(packets['sent']+packets['unknown'] == old['verified'] == n-first-gap, src)
        require(packets['unknown'] == {'r04': 8, 'r05': 29, 'r06': 87}[src], src)
        whole = view(d['rows'], src+'/all/bit')
        entry = view(d['rows'], src+'/entry/bit')
        require(whole['n'] == n and numbers(entry, 'n empty') == (transitions, empty), src)
        for q in range(6):
            all_q = parts[src, 'all', q]
            for s in ('entry', 'oc'):
                if (src, s, q) in parts:
                    subset(all_q, parts[src, s, q], (src, s, q))
            if src == 'r06' and q:
                paired(parts[src, 'entry', q], parts[src, 'pair', q], q)
    for k in details:
        group, label = k.split('/')
        q = int(label[1])
        collision(d, group, q, parts['r06', group, q])
    for section, n in [('pair', 1802), ('same', 540), ('different', 268)]:
        require(view(d['rows'], 'r06/'+section+'/last')['n'] == n, section)
    for section, hits, errors, delta in [
            ('all', 167319, 1330, (339, 264, 336, 261)),
            ('entry', 1127, 765, (23, 172, 23, 171)),
            ('pair', 1017, 769, (23, 174, 23, 172)),
            ('same', 291, 249, (1, 57, 0, 57)),
            ('different', 268, 0, (0, 0, 0, 0))]:
        prefix = 'r06/'+section+'/'
        require(numbers(view(d['rows'], prefix+'bit'), 'h e') == (hits, errors), prefix)
        require(numbers(view(d['changes'], prefix+'bit-older'), MOVE) == delta, prefix)


def challenge(d, archive, mail):
    single = [
        ('seal', 'blocks'), ('seal', 'training', 'O', 1),
        ('packets', 'r04', 'gap'), ('packets', 'r05', 'sent'),
        ('packets', 'r06', 'first'), ('packets', 'r06', 'n'),
        ('rows', 'r04/all/last/q1', 'n'), ('rows', 'r05/all/phase/q0', 'h'),
        ('rows', 'r06/all/code/q3', 'e'), ('rows', 'r06/entry/bit/q4', 'empty'),
        ('rows', 'r04/entry/full/q0', 'empty'), ('rows', 'r06/entry/older/q3', 'h'),
        ('rows', 'r05/oc/counts/q3', 'n'), ('rows', 'r04/oc/full/q1', 'e'),
        ('rows', 'r06/pair/phase/q4', 'h'), ('rows', 'r06/same/code/q5', 'h'),
        ('rows', 'r06/different/last/q3', 'n'), ('changes', 'r06/all/phase-bit/q1', 'harm'),
        ('changes', 'r04/entry/bit-code/q2', 'gain'), ('changes', 'r05/oc/bit-full/q0', 'loss'),
        ('changes', 'r06/pair/bit-older/q1', 'fixed'), ('changes', 'r06/same/counts-bit/q1', 'n'),
        ('details', 'same/q1', 'equal'), ('details', 'same/q4', 'same_input'),
        ('details', 'same/q3', 'same_bit'), ('details', 'different/q3', 'missing'),
        ('details', 'different/q1', 'n')]
    edits = [[(key, 1)] for key in single]
    edits.extend([
        # Preserve the number of verified positions while inventing an unknown input.
        [(('packets', 'r04', 'sent'), -1), (('packets', 'r04', 'unknown'), 1)],
        # Both signed differences stay constant. Too few unresolved outcomes exist.
        [(('changes', 'r06/all/phase-bit/q1', k), 20) for k in ('gain', 'loss')],
        # Invent cancellations only inside a subset of a larger cohort.
        [(('changes', 'r06/entry/phase-bit/q1', k), 1) for k in MOVE.split()],
        # Remove or introduce complete rows, including a zero-observation comparison.
        [(('rows', 'r05/all/full/q2'), None)],
        [(('details', 'same/q1'), None)],
        [(('changes', 'r06/entry/bit-full/q0'), {})],
        [(('packets', 'r06', 'extra'), {})],
    ])
    for edit in edits:
        bad = deepcopy(d)
        for path, increment in edit:
            row = bad
            for k in path[:-1]:
                row = row[k]
            if increment is None:
                del row[path[-1]]
            elif isinstance(increment, dict):
                row[path[-1]] = increment
            else:
                row[path[-1]] += increment
        try:
            validate(bad, archive, mail, d['seal'])
        except ValueError:
            continue
        raise ValueError(('accepted alteration', edit))
    return len(edits)


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    d = source('483', REV, 'prefix', extra=(*EXTRA, 'capture482a.py', 'capture467.py',
                                            'capture480c.py', 'capture480b.py'))
    archive = reference('482a', PREVIOUS)
    mail = reference('482b', MAIL)
    validate(d, archive, mail, d['seal'])
    n = challenge(d, archive, mail)
    require(digest(d) == FP, '483 aggregate')
    print('483 399 outcome rows, 270 paired contrasts, 7 collision groups,',
          n, 'alterations rejected.')
    print('R06 method, H/E for all, entry, pairs, same, different, O-C')
    for rule in RULES:
        print(rule, *(numbers(view(d['rows'], f'r06/{s}/{rule}'), 'h e')
                      for s in ('all', 'entry', 'pair', 'same', 'different', 'oc')))


if __name__ == '__main__':
    main()
