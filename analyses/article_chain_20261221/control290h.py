"""Ordinary programs with a different order. Reuse the frozen acquisition and masks."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
from unittest.mock import patch
import capture290 as k
import score290d as score
from phase_routine_language import RoutineLanguage, protect


DEST = k.HERE/'scores290h.json'
LOCK = '8a30ed5f5dc6ffb706d22ce207aec15c22b61fa0aa354557a222119da05a5854'
CHANGES = {'monitor': ('drop','swap'), 'retry': ('before','after')}


def modified(kind,n,step,variant):
    calls = list(k.routine(kind,n,step))
    if variant == 'drop':
        del calls[0]
    elif variant == 'swap':
        calls[1],calls[2] = calls[2],calls[1]
    elif variant in ('before','after'):
        p = 0 if variant == 'before' else n+1
        line = calls[p][1].before
        extra = k.Call('extra',line,'GET',1,k.DESCRIBE)
        calls.insert(p,(0,extra,k.Result('extra',line,200,False)))
    else:
        k.check(variant=='original')
    return [((j+1)*step*1_000_000,q,r) for j,(_,q,r) in enumerate(calls)]


def replay(kind,n,step,loss,variant,setup):
    calls = modified(kind,n,step,variant)
    model = RoutineLanguage()
    flags,keys = [],[]
    for t,q,r in calls:
        compatible = model.begin(t,q)
        if q.method=='GET':
            flags.append(compatible)
            keys.append(q.token if q.kind==k.CATALOG else None)
        model.close(r)
    # Replace the input provider in this process only. Leave the estimator intact.
    with patch.object(k,'routine',return_value=iter(calls)):
        values = k.control(kind,n,step,loss,'distinct',setup)
    items = {}
    for pair,f,token in zip(values,flags,keys,strict=True):
        if token is not None:
            k.check(token not in items)
            items[token] = (*pair,*protect(*pair,f),f)
    return values,items


def run():
    k.check(k.a.c.digest(score.DEST)==LOCK and k.a.c.digest(k.DEST)==score.k.LOCK)
    k.check(json.loads(score.k.DEST.read_bytes())['pins']==score.k.pins())
    frozen = json.loads(k.DEST.read_bytes())
    k.check(frozen['pins']==k.pins())
    setup = k.m.f.model()
    cells = defaultdict(Counter)
    nlines = 0
    for name,pairs in sorted(frozen['controls'].items()):
        kind,n,step,loss,shape = name.split('/')
        if shape!='distinct':
            continue
        nlines += 1
        args = kind,int(n),int(step),loss
        original,items = replay(*args,'original',setup)
        k.check(original==pairs)
        for variant in ('original',*CHANGES[kind]):
            new = items if variant=='original' else replay(*args,variant,setup)[1]
            k.check(list(new)==list(items))
            for token,(x,y,a,b,f) in new.items():
                for label,result in zip(('289','290','veto','union'),(x,y,a,b),strict=True):
                    for mode in ('all',loss):
                        row = cells['/'.join((kind,variant,label,mode))]
                        score.s.tally(row,result,x,1)
                        row['possible'] += f
                        row['uncovered_290'] += bool(x&1) and not y&1 and not f
                        row['formerly_compatible'] += items[token][-1]
                        row['uncertain_with_truth'] += bool(result&1) and result!=1
                        row['uncertain_without_truth'] += not result&1 and result.bit_count()>1
                        k.check(row['correct']+row['uncertain_with_truth']+row['excluded']==row['n'])
                        k.check(row['uncertain_without_truth']+row['uncertain_with_truth']==row['ambiguous'])
    k.check(nlines==160)
    return dict(cells=cells, lines=nlines, corporate=None, delivery=None,
                pins={p.name:k.a.c.digest(p) for p in (Path(__file__),k.HERE/'PLAN290H.md',
                                                     score.DEST,k.DEST,score.k.DEST)})


if __name__ == '__main__':
    k.check(sys.argv[1:] in ([],['--write']))
    print(k.verify_or_write(DEST,run(),len(sys.argv)==2))
