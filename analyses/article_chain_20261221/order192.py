"""Post-hoc sensitivity of fixed forecasts. No samples dropped from primary."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import reference_order146 as order
import order179
import score192 as calc
from score192 import (NAMES, SEAL, frozen, model, m, reference, read,
                      save, check, HERE, digest, counts, confirm)


def evaluate(root):
    check(digest(HERE/'sealed192.json')==SEAL)
    for filename in ('reference_order146.py', 'score138.py', 'reference_order146.json'):
        check(digest(HERE/filename)==order179.PINS[filename])
    doc = read('sealed192')
    check(doc['pins']==model.pins())
    prior = read('result192')
    check(prior['seal']==SEAL)
    table, cut = model.load_model()
    saved = model.parent(root)
    order.provenance(root)
    stats, changed = Counter(), defaultdict(Counter)
    cells = defaultdict(lambda:defaultdict(Counter))
    by_run, primary = defaultdict(list), defaultdict(Counter)
    for i,rec in enumerate(m.source(root)):
        raw = m.incoming(rec)
        outputs = {}
        for mode in m.MODES:
            key = f'r08b/{mode}/{i}'
            outputs[mode] = confirm(saved[key],doc['records'][key],raw,'r08b',i,mode,table,cut)
        ref = reference(rec)
        tags = order.ordering(rec,stats=stats)
        strata,_ = order179.classify(rec,ref,tags,True)
        for mode,cols in outputs.items():
            for name,pred in zip(NAMES,cols,strict=True):
                key = mode+'/'+name
                checks, per_run = Counter(), Counter()
                for r,tag,(q,position,_),v,b in zip(ref,tags,strata,pred,cols[0],strict=True):
                    initial, edge = r[3], r[5]
                    row = counts(v,b,q)
                    checks.update(counts(v,b,initial))
                    per_run.update(row)
                    for group in ('all','q'+str(q),position,'at_change' if edge else 'interior'):
                        cells[key][group].update(row)
                    if edge:
                        cells[key]['tie_'+tag].update(row)
                    if v!=b:
                        if v==1<<initial:
                            old = 'gain'
                        elif b & (1<<initial):
                            old = 'introduced'
                        else:
                            old = 'already_excluded'
                        if v==1<<q:
                            current = 'gain'
                        elif b & (1<<q):
                            current = 'introduced'
                        else:
                            current = 'already_excluded'
                        changed[key][old+'_'+current] += 1
                primary[key].update(checks)
                by_run[key].append((per_run['correct'],per_run['excluded'],per_run['introduced']))
    for key, checks in primary.items():
        check(checks==prior['by_phase']['r08b/'+key]['all'])
    check(i==11 and stats['changes']==108 and stats['outside']==8)
    return dict(seal=SEAL, order_stats=stats, ordered=cells, changed=changed,
                by_run=by_run, fields=('correct','excluded','introduced'))


if __name__=='__main__':
    save('order192',evaluate(Path(sys.argv[1])),sys.argv[2:])
