"""Passive numerical controls for PLAN299. No archive labels, sockets or services."""
from collections import Counter
from itertools import product
import json

import controls298b as b
from controls298b import cap, check, d, Note
from phase_request_handler_history import DESCRIBE, UNMAPPED


KINDS = dict(C=d.CATALOG, O=cap.OPEN, H=d.FORWARD, J=d.FORWARD,
             D=DESCRIBE, X=UNMAPPED, R=d.READ_REMOTE)
SIZES = dict(O=47, H=50, J=47, D=36, X=20, C=73, R=1212)
BEFORE = ('', 'D', 'C', 'X')
TAIL = 'CHJR'
VIEWS = ('kind', 'merged', 'split')
VARIANTS = ('evidence', 'guard', 'refined', 'modal')
FIELDS = ('n', 'correct', 'excluded', 'q4', 'changed', 'lost', 'new_exclusions',
          'gained', 'new_q4', 'ambiguous', 'full_set')
PAIR_FIELDS = ('n', 'different', 'only_H_q4', 'only_J_q4', 'only_H_correct',
               'only_J_correct', 'only_H_excludes_zero', 'only_J_excludes_zero',
               'different_both_supported', 'different_only_H_supported',
               'different_only_J_supported', 'different_neither_supported')


def historical_subtypes(mode, kinds, order):
    """The second FORWARD of the opening prefix is J. Every suffix FORWARD is H."""
    start = 0 if mode == 'exact' else 4
    result = {} if not start else {'2': 'H', '3': 'J'}
    positions = [pos for pos, lane in enumerate(order, start) if lane == 'B']
    for pos, kind in zip(positions, kinds, strict=True):
        if kind == d.FORWARD:
            result[str(pos)] = 'H'
    return result


def single(sequence, step):
    """One local logical line. X is an observed 404, not missing telemetry."""
    key = 'x'
    receipts = notes = ()
    for i, symbol in enumerate(sequence):
        at = (1 + i) * step
        token = str(i)
        verb = 'POST' if symbol in 'OHJ' else 'GET'
        yield at, d.Call(token, key, verb, 0, KINDS[symbol]), receipts, None, None, notes
        auth = symbol == 'O'
        after = 'linked' + key if auth else key
        status = 404 if symbol == 'X' else 200
        result = d.Result(token, after, status, symbol in 'JR')
        yield result, True if auth else None, SIZES[symbol], auth
        receipts = (d.Seen(token, after, at + 1),)
        notes = (Note(token, key, after, at + 1, at + 1, status == 200),)
        key = after


def scenarios():
    """Enumerate both sets. The stored 298B masks refer only to the five suffix calls."""
    saved = json.loads(b.DEST.read_bytes())
    check(tuple(saved['modes']) == b.MODES and len(saved['rows']) == 450)
    for (order, kinds, step), prior in zip(b.cases(), saved['rows'], strict=True):
        check([order, *kinds, step] == prior[:4])
        for column, mode in enumerate(b.MODES, 4):
            stream = tuple(b.observations(mode, order, kinds, step))
            expected = tuple(row[0] for row in prior[column])
            yield mode, order, stream, historical_subtypes(mode, kinds, order), expected
    for extra, first, last, step in product(BEFORE, TAIL, TAIL, d.STEPS):
        sequence = 'O' + extra + 'HJ' + first + last
        subtypes = {str(i): s for i, s in enumerate(sequence) if s in 'HJ'}
        yield 'extended', (extra, first, last, step), tuple(single(sequence, step)), subtypes, ()


def compare_base():
    """Offline wiring check, also usable before capture299 is available."""
    setup = cap.base.f.model()
    totals = Counter()
    for mode, _, stream, kinds, expected in scenarios():
        masks = tuple(b.issued(iter(stream), setup))
        check(len(masks) * 2 == len(stream))
        check({item[1].token for item in stream[::2] if item[1].kind == d.FORWARD} == set(kinds))
        if expected:
            check(masks[-5:] == expected)
        totals[mode] += 1
    return dict(totals)


def add(table, group, columns):
    rows = table.setdefault(group, [])
    for i, measures in enumerate(columns):
        if i == len(rows):
            rows.append([0] * len(measures))
        for j, number in enumerate(measures):
            rows[i][j] += int(number)


def record(out, tags, prediction):
    masks, lengths, keys = prediction
    check(len(masks) == len(out['arms']) and len(lengths) == len(keys) == 3)
    check(all(type(x) is int and 0 < x <= 63 for x in masks))
    base = masks[0]
    rows = [(1, x == 1, not x & 1, x == 16, x != base, base == 1 and x != 1,
             base & 1 and not x & 1, x == 1 and base != 1, x == 16 and base != 16,
             x.bit_count() > 1, x == 63) for x in masks]
    cover = [(1, n == len(key) // 2, n < 0, 0 <= n < len(key) // 2)
             for n, key in zip(lengths, keys, strict=True)]
    merged = masks[5:9]
    split = masks[9:13]
    comparison = [(1, a != z, a == 1 and z != 1, z == 1 and a != 1,
                   a & 1 and not z & 1, z & 1 and not a & 1,
                   a != 16 and z == 16, z != 16 and a == 16)
                  for a, z in zip(merged, split, strict=True)]
    for tag in tags:
        add(out['counts'], tag, rows)
        add(out['support'], tag, cover)
        add(out['merged_to_split'], tag, comparison)


def matched(out, tags, h, j):
    hm, hl, hk = h
    jm, jl, jk = j
    # Current result is not yet available. The merged stream must be identical.
    check(hm[0] == jm[0] and hm[5:9] == jm[5:9] and hk[1] == jk[1] and hl[1] == jl[1])
    check(hk[2][:-1] == jk[2][:-1] and hk[2][-1] == 'H' and jk[2][-1] == 'J')
    full_h = hl[2] == len(hk[2]) // 2
    full_j = jl[2] == len(jk[2]) // 2
    coverage = (full_h and full_j, full_h and not full_j, full_j and not full_h,
                not full_h and not full_j)
    cols = [(1, a != z, a == 16 and z != 16, z == 16 and a != 16,
             a == 1 and z != 1, z == 1 and a != 1, not a & 1 and z & 1,
             not z & 1 and a & 1, *(a != z and active for active in coverage))
            for a, z in zip(hm, jm, strict=True)]
    for tag in tags:
        add(out['H_vs_J'], tag, cols)
        add(out['split_pair_support'], tag, [coverage])
        for symbol, row in (('H', h), ('J', j)):
            record(out, [f'pair/{tag}/{symbol}'], row)


def compute(model):
    """Fixed order of each compact matrix is defined by its fields and names."""
    from capture299 import NAMES, predict

    check(tuple(NAMES) == ('base', *(f'{v}_{x}' for v in VIEWS for x in VARIANTS)))
    out = dict(arms=list(NAMES), fields=FIELDS, counts={}, views=VIEWS,
               support_fields=('n', 'full', 'none', 'shorter'), support={},
               variants=VARIANTS, merged_to_split={},
               difference_fields=('n', 'changed', 'lost', 'gained', 'new_exclusions',
                                  'restored', 'new_q4', 'removed_q4'),
               pair_fields=PAIR_FIELDS, H_vs_J={}, split_pair_support={},
               split_pair_fields=('both', 'only_H', 'only_J', 'neither'))
    setup = cap.base.f.model()
    observed = {}
    for mode, metadata, stream, subtypes, expected in scenarios():
        rows = list(predict(iter(stream), b.issued(iter(stream), setup), subtypes, model))
        check(len(rows) * 2 == len(stream))
        if mode != 'extended':
            order = metadata
            check(tuple(row[0][0] for row in rows[-5:]) == expected)
            nb = 0
            for i, (lane, row) in enumerate(zip(order, rows[-5:], strict=True)):
                tags = ['all']
                if i == order.rindex('A'):
                    tags.append('last_A')
                if lane == 'B':
                    nb += 1
                    tags.extend(('B', f'B{nb}'))
                    if stream[2 * (len(rows)-5+i)][1].token in subtypes:
                        tags.append('H')
                record(out, [f'{mode}/{tag}' for tag in tags], row)
            continue
        extra, first, last, step = metadata
        pre = extra or 'none'
        for pos, symbol, row in ((1, first, rows[-2]), (2, last, rows[-1])):
            tags = ('B', f'B{pos}', f'prefix/{pre}', f'operation/{symbol}')
            record(out, [f'extended/{tag}' for tag in tags], row)
        observed[metadata] = rows[-2:]

    check(len(observed) == 320)
    # First action is repeated for four possible futures. Count its matched
    # contrast once per prefix and step, and reject any dependence on the future.
    for extra, step in product(BEFORE, d.STEPS):
        initial = {}
        for first in TAIL:
            paths = {last: observed[extra, first, last, step] for last in TAIL}
            initial[first] = paths['C'][0]
            check(all(pair[0] == initial[first] for pair in paths.values()))
            matched(out, ['B2', 'B2_after_' + first], paths['H'][1], paths['J'][1])
        matched(out, ['B1'], initial['H'], initial['J'])
    for mode in b.MODES:
        check(out['counts'][mode + '/all'][0][0] == 2250)
        check(out['counts'][mode + '/B'][0][0] == 900)
    check(out['counts']['opened/B'][0][2] == 488 and out['counts']['extended/B'][0][0] == 640)
    check(out['H_vs_J']['B1'][0][0] == 20 and out['H_vs_J']['B2'][0][0] == 80)
    return out
