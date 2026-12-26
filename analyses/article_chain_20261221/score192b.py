"""Audit the two pre-specified persistence criteria. No clock or corporate claims."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys

import predict192b as held
from predict192b import model, m, frozen, pack, digest, HERE, read, save, check
from score192 import counts, gates, reference, matching, add_pairs
import reference_order146 as order

SEAL = '9407d76c9c6f66eff2a774d40d887f8194a4cc2536c413f5d9bdb5b57f978116'


def verdicts(cells, pairs, name):
    failures = []
    for part in model.PARTS:
        for mode in m.MODES:
            key = part+'/'+mode
            rows = cells[key+'/'+name]
            if mode=='clean' and not rows['all']['gain']:
                failures.append(key+'/no_gain')
            if rows['all']['introduced']:
                failures.append(key+'/new_exclusions')
            if any(x and not y for x,y in zip(gates(cells[key+'/base']),gates(rows))):
                failures.append(key+'/lost_gate')
            if part=='r08b':
                delta = (pairs[key+'/'+name+'/interior']['all']['correct']
                         -pairs[key+'/base/interior']['all']['correct'])
                if delta < int(mode=='clean'):
                    failures.append(key+'/no_pair_increment')
    return failures


def evaluate(folder,root):
    check(digest(HERE/'held192.json')==SEAL)
    doc = read('held192')
    check(doc['pins']==held.pins() and tuple(doc['names'])==held.Answers._fields)
    old = model.parent(root)
    fit = held.trained()
    prior = read('result192')
    order.provenance(root)
    primary, pairs, ordered = (defaultdict(lambda:defaultdict(Counter)) for _ in range(3))
    by_run, unbound = defaultdict(list),Counter()
    for part in model.PARTS:
        for i,rec in enumerate(model.series(folder,root,part)):
            raw,split,gaps = held.inputs(rec,part)
            unbound[part] += gaps
            outputs = {}
            for mode in m.MODES:
                key = f'{part}/{mode}/{i}'
                hidden = tuple(m.losses(len(raw),mode,i))
                base = frozen.c.recover(old.pop(key),3)[2]
                answers = held.replay(raw,split,hidden,base,fit)
                check([len(answers),gaps,sha256(pack(answers)).hexdigest()]
                      ==doc['records'].pop(key))
                outputs[mode] = list(zip(*answers))
            if part=='r08b':
                refs = reference(rec)
                labels = [r[3] for r in refs]
                matched = list(matching(refs,False))
                interior = [(q,l,r) for q,l,r in matched if not refs[l][5] and not refs[r][5]]
                other = [r[4] if tag=='before' else r[3] for r,tag in
                         zip(refs,order.ordering(rec),strict=True)]
            else:
                aligned,labels,no = frozen.c.model.w.p.assigned(rec)
                check(no==gaps and raw==aligned)
            for mode,cols in outputs.items():
                for name,pred in zip(doc['names'],cols,strict=True):
                    key = f'{part}/{mode}/{name}'
                    gain = excluded = false = 0
                    for j,(v,b,q) in enumerate(zip(pred,cols[0],labels,strict=True)):
                        delta = counts(v,b,q)
                        primary[key][f'q{q}'].update(delta)
                        gain += delta['gain']
                        excluded += delta['introduced']
                        false += delta['new_false_quiet']
                        if part=='r08b':
                            t = other[j]
                            ordered[key][f'q{t}'].update(counts(v,b,t))
                    by_run[key].append((gain,excluded,false))
                    if part=='r08b':
                        add_pairs(pairs[key+'/all'],matched,labels,pred)
                        add_pairs(pairs[key+'/interior'],interior,labels,pred)
        print(part,i+1,flush=True)
    check(not doc['records'] and not old)
    for tables in (primary,ordered):
        for key,cell in tables.items():
            cell['all'] = Counter()
            for q in range(6):
                cell['all'].update(cell[f'q{q}'])
    for k,v in primary.items():
        if k.endswith('/base') or (k.startswith('r08b/') and k.endswith('/code')):
            check(v==prior['by_phase'][k])
    return dict(seal=SEAL,by_phase=primary, ordered=ordered, pairs=pairs, unbound=unbound,
                by_run=by_run,fields=('gain','introduced','new_false_quiet'),
                failed={name:verdicts(primary,pairs,name) for name in doc['names'][1:]},
                latency=None,corporate=None)


if __name__=='__main__':
    save('result192b',evaluate(*map(Path,sys.argv[1:3])),sys.argv[3:])
