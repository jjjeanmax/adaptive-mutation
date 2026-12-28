"""Compare sealed phase responses, distinguishing unique requests from repetitions."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture288 as c
from capture288 import HERE, a, b, check, verify_or_write
import score267b as labels
from verify287 import ceiling, SCORE

LOCK = '5412b779fe8c974869b6bcfec6d06525dbce715f7d751c4550050fc5d7afb3bc'
DEST = HERE/'scores288.json'
ARMS = ('original', *c.POLICIES)


def load():
    check(a.c.digest(c.DEST) == LOCK)
    doc = json.loads(c.DEST.read_bytes())
    check(doc['pins'] == c.pins() and doc['delivery'] is doc['corporate'] is None)
    check(a.c.digest(HERE/'scores287.json') == SCORE)
    return doc


def tally(cell, now, old, target, window=False):
    cell['n'] += 1
    cell['changed'] += now != old
    cell['correct'] += now == target
    cell['ambiguous'] += now.bit_count() > 1
    cell['excluded'] += not now & target
    cell['new_exclusions'] += bool(old & target) and not now & target
    cell['gained'] += now == target != old
    cell['lost'] += old == target != now
    cell['positive'] += window and now == target


def controls(entries, prior):
    out = defaultdict(Counter)
    for name,e in entries.items():
        masks = c.unpack(e)
        group,pattern = name.split('/')[1:3]
        for arm,values in zip(ARMS, masks, strict=True):
            part = Counter()
            for old,now in zip(masks[0],values,strict=True):
                tally(part,now,old,1)
                part['q1'] += now == 2
            if arm == 'original':
                row = prior['controls']['cases'][name][arm]
                check(all(part[k]==row[k] for k in ('n','excluded','correct','q1')))
            out[group+'/'+arm].update(part)
            out[group+'/'+pattern+'/'+arm].update(part)
    return out


def evaluate(raw, states, refs, first, pairs, i, unique):
    before, masks = raw
    cells = defaultdict(Counter)
    part = [cells[f'q{q}'] for q in range(6)]
    for j,(old,now,q,row) in enumerate(zip(before,masks,states,refs,strict=True)):
        yes = row[0] < row[1]
        bit = 1 << q
        tally(part[q],now,old,bit,yes)
        if j in first:
            tally(cells['first'],now,old,bit,yes)
        if now == old or unique is None:
            continue
        key = (i,j)
        unique['changed'].add(key)
        if now == bit:
            unique['gained'].add(key)
            unique[f'q{q}'].add(key)
            if yes:
                unique['window'].add(key)
        if old == bit:
            unique['lost'].add(key)
        if old & bit and not now & bit:
            unique['new_exclusions'].add(key)
    for p in part:
        cells['all'].update(p)
    for q,x,y,_ in pairs:
        check(states[x] == 0 and states[y] == q)
        for group in ('pairs','q03') if q == 3 else ('pairs',):
            cells[group]['n'] += 1
            cells[group]['correct'] += masks[x] == 1 and masks[y] == 1 << q
    return cells,part


def score(root):
    doc = load()
    earlier = json.loads(c.old.DEST.read_bytes())['records']
    old = json.loads((HERE/'scores287.json').read_bytes())
    labels.order.provenance(root)
    counts = defaultdict(lambda: defaultdict(Counter))
    distinct = defaultdict(lambda:defaultdict(set))
    gates = defaultdict(dict)
    delivery = defaultdict(Counter)
    controls_seen = controls(doc['controls'],old)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = labels.reference(rec)
        pairs,first = labels.groups(refs)
        tags = labels.order.ordering(rec)
        states = {v:labels.phases(refs,tags,v) for v in labels.VIEWS}
        for mode in b.MODES:
            key = f'{i}/{mode}'
            masks = c.unpack(doc['records'].pop(key))
            check(masks[0] == c.old.unpack(earlier.pop(key))[0])
            group = mode.split('/')[0] if '/' in mode else mode
            groups = (group,'all_192') if '/' in mode else (group,)
            for arm,values in zip(ARMS,masks,strict=True):
                if arm != 'original':
                    for family in groups:
                        delivery[arm+'/'+family].update(doc['counts'][key][arm])
                for view in labels.VIEWS:
                    name = view+'/'+arm
                    agg = distinct[name] if '/' in mode else None
                    cells,part = evaluate((masks[0],values), states[view],refs,first,pairs,i,agg)
                    passed = labels.gate(part)
                    check((passed is not None) == (i in c.f.trial.FULL))
                    if passed is not None:
                        rows = [[x['n'],x['correct'],x['excluded']] for x in part]
                        gates[name][key] = rows
                        if arm == 'original':
                            check(rows == old['runs'][name+'/'+key])
                        cells['gate']['passed'] += passed
                    for family in groups:
                        dest = counts[name+'/'+family]
                        for label,cell in cells.items():
                            dest[label].update(cell)
    check(not earlier and not doc['records'])
    for name,values in counts.items():
        view,arm,group = name.split('/')
        if arm == 'original':
            expected = old['archive'][view][arm]['groups'][group]
            for label in ('all','first','pairs','q03',*(f'q{q}' for q in range(6))):
                for key in ('n','correct','excluded','ambiguous'):
                    check(expected[label].get(key,0) == values[label][key])
        full = gates[view+'/'+arm]
        selected = [k for k in b.MODES if (group == 'all_192' and '/' in k)
                    or k.split('/')[0] == group]
        values['gate']['all_four'] = sum(all(5*y>=4*n and 20*z<=n
            for i in c.f.trial.FULL for n,y,z in full[f'{i}/{mode}']) for mode in selected)
    bounds = {name:ceiling(rows,[k for k in b.MODES if '/' in k]) for name,rows in gates.items()}
    for name,result in bounds.items():
        check(result['ceiling_by_allowed_mask'][0] == counts[name+'/all_192']['gate']['all_four'])
    unique = {k:{label:len(items) for label,items in row.items()} for k,row in distinct.items()}
    return dict(counts=counts, distinct=unique, bounds=bounds, delivery_counts=delivery,
                controls=controls_seen, runs=gates, overhead=doc['overhead'],
                corporate=None, delivery=None, forecasts=LOCK, scorer=a.c.digest(Path(__file__)),
                reference=a.c.digest(Path(labels.__file__)), previous=SCORE)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1])), len(sys.argv)>2))
