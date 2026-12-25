"""Evaluate strictly prior client histories on conditional r04 references."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import sys

import capture152b as trial
import score152r as previous
from capture152b import a, check, digest, save, HERE, p
from prepare135 import read

PIN = 'c0d392bbb7a8f58924089ccd91f7c9299870a1395583388fb47d5e6f97c805b8'
BASE = '226b6ab7f53af50b2f1d32d8efcd468daeb99f13d0d4de66af92303c21e97791'


def pairs(record, rows, labels):
    """Match disjoint identical successful GETs within one active interval."""
    times = [r['time_s'] for r in record['truth']]
    cells = defaultdict(lambda:([],[]))
    for j,((t,_,e),entry) in enumerate(zip(rows,labels,strict=True)):
        if not entry or e['method']!='GET' or e['status']!=200:
            continue
        index = bisect_right(times,t)-1
        q = record['truth'][index]['state']
        if not q:
            continue
        side = int(entry[0]>0)
        check(entry[0] in (0,q))
        key = (index,q,e['target'],e['path'],e['bytes'])
        cells[key][side].append(j)
    for (_,q,*rest),slots in cells.items():
        for left,right in zip(*slots):
            yield q,left,right


def change(c,phase,base,new):
    target = 1<<phase
    c.update(changed=int(base!=new),lost=int(base==target and new!=target),
             gained=int(base!=target and new==target),rescued=int(not base&target and bool(new&target)),
             new_exclusions=int(bool(base&target) and not new&target))


def score(root):
    check(digest(HERE/'sealed152b.json')==PIN and digest(HERE/'score152r.json')==BASE)
    check(digest(HERE/'sealed152r.json')==previous.PIN)
    current,old,prior = map(read,('sealed152b','sealed152r','score152r'))
    check(current['pins']==trial.pins() and old['pins']==a.pins())
    groups,matched,prefix,runs = (defaultdict(Counter) for _ in range(4))
    records = a.archive(root)
    for i,r in enumerate(records):
        rows = a.direct(r)
        refs = list(previous.labels(r))
        comparisons = list(pairs(r,rows,refs))
        truth = a.oracle_links(r)
        for mode in a.MODES:
            seal,stats = current['cases'].pop(f'{mode}/{i}')
            out = p.unpack(seal['masks'])
            check(a.sealed(out)==seal and len(out)==sum(stats.values()))
            prefix[mode].update(stats)
            results = {k:a.masks(old,k,mode,i) for k in a.VARIANTS}
            results['prefix'] = [x[0] for x in out]
            for (m,owners,n),ref,(_,idx,_),base in zip(out,refs,rows,results['mixed'],strict=True):
                check(0<=n<=256 and 1<=m<=63 and owners in (0,1,2,3))
                c = prefix[mode]
                c['max_states'] = max(n,c['max_states'])
                c['owner_known'] += int(owners in (1,2))
                c['n'] += 1
                if ref is None:
                    c.update(unlabelled=1,unlabelled_single=int(m.bit_count()==1))
                    continue
                q,t = ref
                if owners:
                    check(owners & (1<<int(truth[idx])))
                previous.count(runs[f'{mode}/{i}'],m,q)
                for k in ('all',f'q{q}'):
                    g = groups[f'{mode}/{k}']
                    previous.count(g,m,q)
                    change(g,q,base,m)
            for q,left,right in comparisons:
                for key,masks in results.items():
                    l,rgt = masks[left],masks[right]
                    for k in ('all',f'q{q}'):
                        matched[f'{mode}/{key}/{k}'].update(n=1,right=int(l==1 and rgt==1<<q),
                                      excluded=int(not l&1 or not rgt&(1<<q)))
    check(not current['cases'])
    criteria = {}
    for mode,c in prefix.items():
        check(c['n']==27857 and c['unlabelled']==168)
        no_loss,lower = True,True
        for tag in ('all',*(f'q{k}' for k in range(6))):
            g,b = groups[f'{mode}/{tag}'],prior['groups'][f'{mode}/mixed/{tag}']
            check(g['n']==b['n'] and g['right']==b['right']+g['gained']-g['lost'])
            check(g['excluded']==b['excluded']+g['new_exclusions']-g['rescued'])
            no_loss &= g['right']>=b['right']
            if tag in ('q2','q3','q4','q5'):
                lower &= g['excluded']<b['excluded']
        criteria[mode] = dict(no_phase_loss=no_loss,lower_exclusions_q2_q5=lower)
    return dict(pins=[PIN,BASE],groups=groups,runs=runs,pairs=matched,prefix=prefix,
                criteria=criteria,receiver_time=None)


if __name__=='__main__':
    save('score152b',score(Path(sys.argv[1])),sys.argv[2:])
