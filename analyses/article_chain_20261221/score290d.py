"""Paired scoring against both earlier masks, including lost correct responses."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture290d as k
import score290 as prev
from score290 import HERE, a, b, c, check, labels, s, passed, verify_or_write
from phase_routine_language import protect


LOCK = '4d90f004ab5a39d4d2ef9f9edd249c6e0863885f5f65da855f31da5a49a5a9f1'
PARENT = 'a45981a39f825c7d981ee641b7f9f228a514656c77580b9f53b96a3b3bc089f9'
DEST = HERE/'scores290d.json'
ARMS = ('veto','union')


def ordinary(frozen, flags):
    out = defaultdict(Counter)
    for name,pairs in frozen.items():
        case,_,_,_,shape = name.split('/')
        for (x,y),flag in zip(pairs,flags.pop(name),strict=True):
            for arm,now in zip(ARMS,protect(x,y,flag),strict=True):
                cell = out[f'{case}/{shape}/{arm}']
                s.tally(cell,now,x,1)
                cell['possible'] += flag
                cell['restored_vs_290'] += bool(now&1) and not y&1
                cell['lost_vs_290'] += y==1 and now!=1
    check(not flags)
    return out


def statistics(root):
    check(a.c.digest(k.DEST)==LOCK and a.c.digest(prev.DEST)==PARENT)
    frozen = json.loads(k.DEST.read_bytes())
    parent = json.loads(prev.DEST.read_bytes())
    check(frozen['pins']==k.pins())
    doc,polls,ties,base,evidence = prev.load()
    controls = ordinary(evidence['controls'],frozen['controls'])
    counts = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(lambda:defaultdict(set))
    gates = defaultdict(dict)
    labels.order.provenance(root)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = labels.reference(rec)
        pairs,first = labels.groups(refs)
        tags = labels.order.ordering(rec)
        states = {v:labels.phases(refs,tags,v) for v in labels.VIEWS}
        for mode in b.MODES:
            key = f'{i}/{mode}'
            old,(*_,joint) = prev.alternatives(key,doc,polls,ties,evidence)
            flags = k.m.unpack(frozen['flags'].pop(key))
            results = list(zip(*(protect(x,y,bool(f)) for x,y,f in
                                zip(old,joint,flags,strict=True)),strict=True))
            for view in labels.VIEWS:
                for arm,result in zip(ARMS,results,strict=True):
                    name = f'{view}/{arm}'
                    distinct = changes[name] if '/' in mode else None
                    cells,part = s.evaluate((old,result),states[view],refs,first,pairs,i,distinct)
                    for j,(y,z) in enumerate(zip(joint,result,strict=True)):
                        if y!=z:
                            bit = 1 << states[view][j]
                            cells['all']['lost_vs_290'] += y==bit
                            cells['all']['restored_vs_290'] += bool(z&bit) and not y&bit
                    if i in c.f.trial.FULL:
                        gates[name][key] = [[x['n'],x['correct'],x['excluded']] for x in part]
                    group = 'all_192' if '/' in mode else mode
                    for label,row in cells.items():
                        counts[f'{name}/{group}'][label].update(row)
    check(not doc['records'] and not polls['flags'] and not ties['flags']
          and not evidence['flags'] and not frozen['flags'])
    for name,results in counts.items():
        view,arm,group = name.split('/')
        byrun = gates[view+'/'+arm]
        modes = [x for x in b.MODES if '/' in x] if group=='all_192' else [group]
        for mode in modes:
            old = passed(base['runs'][view],mode)
            new = passed(byrun,mode)
            results['gate']['all_four'] += new
            results['gate']['gained'] += new and not old
            results['gate']['lost'] += old and not new
        for label in ('all','first',*(f'q{q}' for q in range(6))):
            row = results[label]
            old = base['counts'][view+'/'+group][label]
            check(row['n']==old['n'] and row['correct']==old['correct']+row['gained']-row['lost'])
        row = results['all']
        prevrow = parent['counts'][view+'/joint/'+group]['all']
        check(row['correct']==prevrow['correct']-row['lost_vs_290']
              and row['excluded']==prevrow['excluded']-row['restored_vs_290'])
    bounds = {name:s.ceiling(rows,[x for x in b.MODES if '/' in x]) for name,rows in gates.items()}
    distinct = {n:{label:len(items) for label,items in row.items()} for n,row in changes.items()}
    paths = (Path(__file__),Path(prev.__file__),prev.DEST,k.DEST)
    return dict(counts=counts, distinct=distinct, runs=gates, bounds=bounds, ordinary=controls,
                pins={p.name:a.c.digest(p) for p in paths}, corporate=None,delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, statistics(Path(sys.argv[1])), len(sys.argv)>2))
