"""Identify the phase repeated at application, on the two replayed archives."""
from bisect import bisect_left,bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import oldscore122 as old
import score122 as q
from oldscore122 import o, visible, DUE, require, z

RULES=('ten','fresh','refresh')


def add(ref,items,grid,cells):
    ts,qs=ref
    for use,view in zip(grid,visible(items,grid),strict=True):
        j=bisect_right(ts,use)-1
        table=cells[qs[j]]
        table['n']+=1
        if not view:
            table['absent']+=1
            continue
        t,at,label=view
        if label==qs[j] or label==6:
            table['correct' if label==qs[j] else 'uncertain']+=1
            continue
        cut=bisect_left(ts,t)-1
        received=bisect_right(ts,at)-1
        table['wrong']+=1
        table['as_'+str(label)]+=1
        table['previous']+=int(j>0 and label==qs[j-1])
        table['early']+=int(use-ts[j]<DUE)
        if j==cut:
            table['same_interval']+=1
        elif received==j:
            table['changed_by_receipt']+=1
        else:
            table['changed_after_receipt']+=1
        table['right_at_cut']+=int(qs[cut]==label)


def prior(root,mode):
    name=mode+'122_earlier'
    saved=z.read(name)
    known=z.read(mode+'122_older_result')
    require(known['trace']==o.sha(o.HERE/(name+'.json')) and saved['mode']==mode,'r04 clock')
    records=o.earlier.read(root)
    for record,stream,row in zip(records,o.streams(records,mode),saved['runs'],strict=True):
        data,_=old.reconstruct(row,stream)
        yield record,{k:[(t,a,line[o.RULES.index(k)]) for t,a,line in data] for k in RULES}


def recent(root,mode):
    data,_=q.restore(root,mode)
    for record,answers,_ in q.repeated(data,0):
        yield record,{k:[(t,a,label) for t,a,_,_,label in answers[k]] for k in RULES}


def analyze(root,mode,archive):
    earlier=archive=='r04'
    grid=old.GRID if earlier else q.GRID
    results=z.read(mode+('122_older_result' if earlier else '122_result'))['results']
    cells={name:[Counter() for i in range(6)] for name in RULES}
    for record,calls in (prior if earlier else recent)(root,mode):
        ref=z.stats.reference(record)
        for k,items in calls.items():
            add(ref,items,grid,cells[k])
    for k,rows in cells.items():
        check=results[k]['application' if earlier else 'grid']['phase']
        for c,ref in zip(rows,check,strict=True):
            require(all(c[x]==ref.get(x,0) for x in ('correct','wrong','uncertain','absent'))
                    and c['n']==sum(ref.values()) and
                    c['wrong']==sum(c['as_'+str(i)] for i in range(6))
                    ==c['same_interval']+c['changed_by_receipt']+c['changed_after_receipt'],
                    'accounting')
    return cells


if __name__=='__main__':
    root,mode,*flags=sys.argv[1:]
    require(mode in o.m.MODES,'mode')
    with localcontext() as ctx:
        ctx.prec=60
        result={a:analyze(Path(root),mode,a) for a in ('r04','r06')}
    z.stats.write(mode+'122_errors',result,flags)
    print(mode,result['r04']['fresh'][5],result['r06']['fresh'][5])
