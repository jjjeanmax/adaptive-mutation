"""Join the frozen two-way predictions to conditional references for 153."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import capture153 as t
import score152b as b
from score152r import count, labels
from prepare135 import read
from capture153 import a, check, digest, save, HERE, p
from phase_request_conditioned import Options

PIN = 'ce1e321fc0313ee796bd46e841b337abc7fdfa1f82c431bc8051d0a2745c6476'
TAGS = ('union', 'key', 'swapped', 'missing10', 'wrong10')


def choose(row, owner, j):
    """Apply one early hint to this answer alone. No state persists across calls."""
    check(len(row) in (2, 3) and all(type(m) is int and 1 <= m <= 63 for m in row[:2]))
    check(owner is None or type(owner) is int and owner in (0, 1))
    pair = Options(*row[:2])
    union = pair.choose()
    if owner is None:
        # A first appearance in a server batch may be a new chain.
        chosen = swap = 63 if len(row) == 3 else union
    else:
        chosen, swap = pair[owner], pair[owner ^ 1]
    fault = (j+1) % 10 == 0
    return dict(union=union, key=chosen, swapped=swap,
                missing10=union if fault and owner is not None else chosen,
                wrong10=swap if fault else chosen)


def compare(c, target, old, new):
    b.change(c, target, old, new)
    for k in ('expanded', 'narrowed', 'same', 'conflicting'):
        c[k] += 0
    if old == new:
        c['same'] += 1
    elif (old | new) == old:
        c['narrowed'] += 1
    elif (old | new) == new:
        c['expanded'] += 1
    else:
        c['conflicting'] += 1


def pair_count(c, q, first, second):
    c.update(n=1, right=int(first == 1 and second == 1 << q),
             excluded=int(not first & 1 or not second & (1 << q)),
             ambiguous=int(first.bit_count() > 1 or second.bit_count() > 1))


def unpack(cases, case, n, length):
    seal = cases.pop(case)
    out = p.unpack(seal['masks'])
    check(len(out) == n and a.sealed(out) == seal and all(len(r) == length for r in out))
    return out


def r04_records(root, prior, cases):
    for i, record in enumerate(a.archive(root)):
        rows, refs = a.direct(record), list(labels(record))
        links = a.oracle_links(record)
        matches = list(b.pairs(record, rows, refs))
        for mode in a.MODES:
            options = unpack(cases, f'r04/{mode}/{i}', len(rows), 2)
            others = {tag:a.masks(prior, tag, mode, i) for tag in a.VARIANTS}
            data = []
            for j, (row, (_, idx, _), ref) in enumerate(zip(options, rows, refs, strict=True)):
                owner = int(links[idx]) if links[idx] is not None else None
                check((ref is None) == (owner is None))
                outputs = choose(row, owner, j)
                q = ref[0] if ref is not None else None
                if q is not None:
                    outputs.update({k:v[j] for k,v in others.items()})
                data.append((outputs, q, ()))
            yield 'r04', i, mode, data, matches


def r08_records(root, cases):
    import score138
    p.provenance(root)
    for i, record in enumerate(p.m.source(root)):
        refs = score138.reference(record)
        matches = list(score138.matching(refs, False))
        aliases, owners = {}, []
        for _, _, actor, *_ in refs:
            owners.append(aliases.setdefault(actor,len(aliases)))
        group = 'two' if len(aliases) == 2 else 'one'
        for mode in a.MODES:
            options = unpack(cases, f'r08b/{mode}/{i}', len(refs), 3)
            data = []
            for j, (row, ref, expected) in enumerate(zip(options, refs, owners, strict=True)):
                at, _, _, q, _, edge, _, _, _, end = ref
                owner = row[2]
                check(owner is None or owner == expected)
                outputs = choose(row, owner, j)
                parts = ['edge' if edge else 'outside', 'gap' if end > at else 'tied',
                         'known' if owner is not None else 'unseen']
                data.append((outputs, q, parts))
            yield group, i, mode, data, matches

def evaluate(root, r04):
    from itertools import chain
    check(digest(HERE/'sealed153.json') == PIN and digest(HERE/'sealed152r.json') == b.previous.PIN)
    check(digest(HERE/'score152b.json') == '726ecc532a2ebfd1a0906fdd8009736e6562f17cd24c07e7887dc185e21ca585')
    tape, prior, base = map(read, ['sealed153', 'sealed152r', 'score152b'])
    check(tape['pins'] == t.pins() and tape['prior'] == t.BASE and prior['pins'] == a.pins())
    cases = tape['cases']
    groups, runs, changes, matched, extra = (defaultdict(Counter) for _ in range(5))
    for group, i, mode, data, pairs in chain(r04_records(r04, prior, cases), r08_records(root, cases)):
        head = f'{group}/{mode}/'
        for j, (outputs, q, tags) in enumerate(data):
            if q is None:
                check(len(set(outputs.values())) == 1)
                extra[mode].update(n=1, single=int(outputs['key'].bit_count()==1))
                continue
            for key, mask in outputs.items():
                check(type(mask) is int and 1 <= mask <= 63)
                count(runs[head+f'{key}/{i}'], mask, q)
                for k in ('all',f'q{q}',*tags):
                    count(groups[head+key+'/'+k], mask, q)
            for k in ('all',f'q{q}'):
                compare(changes[head+k],q,outputs['union'],outputs['key'])
                if j % 10 == 9:
                    compare(changes[head+'tenth/'+k],q,outputs['key'],outputs['wrong10'])
        seen = set()
        for q, left, right in pairs:
            check(left != right and left not in seen and right not in seen)
            seen.update([left,right])
            first, second = data[left], data[right]
            check(first[1] == 0 and second[1] == q and q > 0)
            for tag in first[0]:
                for k in ('all',f'q{q}'):
                    pair_count(matched[head+tag+'/'+k],q,first[0][tag],second[0][tag])
    check(not cases)
    criteria = {}
    for mode in a.MODES:
        check(extra[mode]['n'] == 168)
        for tag in ('all',*(f'q{k}' for k in range(6))):
            c = groups[f'r04/{mode}/union/{tag}']
            check(all(base['groups'][f'{mode}/{tag}'][k] == v for k,v in c.items()))
        for group, n in [('r04',27689), ('two',4648), ('one',1440)]:
            k = f'{group}/{mode}/'
            c = groups[k+'key/all']
            check(c['n'] == n)
            check(c['right'] == groups[k+'union/all']['right']+changes[k+'all']['gained']-changes[k+'all']['lost'])
            if group == 'one':
                continue
            check(matched[k+'key/all']['n'] == (832 if group=='r04' else 328))
            good = []
            for q in range(6):
                cell = groups[k+f'key/q{q}']
                if cell['n'] and 5*cell['right'] >= 4*cell['n'] and 20*cell['excluded'] <= cell['n']:
                    good.append(q)
            control = 'mixed' if group == 'r04' else 'union'
            more = matched[k+'key/all']['right'] > matched[k+control+'/all']['right']
            criteria[group+'/'+mode] = dict(quality_only=good, pair_gain=more,
                                            hypothesis=more and len(good)==6)
    return dict(pins=[PIN,b.previous.PIN], groups=groups, runs=runs, changes=changes, pairs=matched,
                criteria=criteria, unlabelled=extra, receiver_time=None, corporate_validation=None)


if __name__ == '__main__':
    save('score153', evaluate(Path(sys.argv[1]), Path(sys.argv[2])), sys.argv[3:])
