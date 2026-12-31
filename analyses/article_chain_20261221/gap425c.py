"""Observed breaks in R04–R06. Retrospective linkage only, no timing claim."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from short424c import train, records, c, digest, require
from capture405c import ranks
from phase_partial_history425 import PartialHistory
from phase_short_recovery425 import Recovery

ARMS = ('compressed','wait','partial')


def independent(union, history, op):
    mask = 0
    for (prior,now),m in union.table.items():
        if op==now and len(prior)==len(history) and all(
                v is None or v==x for v,x in zip(history,prior,strict=True)):
            mask |= m
    return mask or 63


def forecast():
    models,_,signature = train()
    require(signature==json.loads((HERE/'seal424c.json').read_bytes())['tables'])
    point,union = models['3/mode'],models['3/union']
    partial = PartialHistory(point,union)
    idx = ranks()
    seen = {}
    output = []
    for name,key,lines in records():
        shift=sha256(('403/'+key).encode()).digest()[0]
        results=[]
        for line,labels in zip(lines,idx.pop((name,key)),strict=True):
            arms = [(point.cursor(),Recovery(point),partial.cursor()) for _ in range(2)]
            positions = [{},{}]
            emitted = []
            for i,((route,op,status),(rank,gap,known)) in enumerate(zip(line,labels,strict=True)):
                values = []
                for k,((old,wait,model),past) in enumerate(zip(arms,positions,strict=True)):
                    masks = old.issue(i,op),wait.issue(rank,op),model.issue(rank,op)
                    history = tuple(past.get(x) for x in range(max(0,rank-3),rank))
                    affected = None in history
                    if affected:
                        label = (history,op)
                        if label not in seen:
                            seen[label] = independent(union,history,op)
                        require(masks[1:]==(63,seen[label]))
                    else:
                        require(masks[0]==masks[1]==masks[2]==point.table.get((history,op),63))
                    code = None if k and (i+shift)%32<4 else status
                    old.finish(code)
                    wait.finish(code)
                    model.finish(code)
                    past[rank] = (op,code)
                    values.append(masks)
                emitted.append((route,gap,known,affected,*values))
            results.append(emitted)
        output.append((name,key,results))
    require(not idx and len(output)==276)
    return output,signature


def score(rows):
    counts=defaultdict(Counter)
    changes=defaultdict(Counter)
    for (name,key,lines),(a,b,truth) in zip(rows,records(True),strict=True):
        require((name,key)==(a,b))
        waiting = defaultdict(deque)
        for side,(line,labels) in enumerate(zip(lines,truth,strict=True)):
            for i,((route,gap,known,affected,*values),q) in enumerate(zip(line,labels,strict=True)):
                targets = ['all',name,f'q{q}']
                if not side:
                    targets += ['routine']
                if i and labels[i-1]!=q:
                    targets += ['switch',f'to_q{q}']
                if gap:
                    targets.append('break')
                if known:
                    targets.append('online')
                if affected:
                    targets += ['affected','affected_'+name,'affected_q'+str(q)]
                    if not side:
                        targets += ['affected_routine']
                if not side:
                    waiting[route].append(values)
                twin = waiting[route].popleft() if side and waiting[route] else None
                for k,mode in enumerate(('full','loss')):
                    hit = 1<<q
                    for j,arm in enumerate(ARMS):
                        m = values[k][j]
                        ref = values[k][0]
                        y,x = m==hit,not m & hit
                        old,exc = ref==hit,not ref & hit
                        for kind in targets+(['pairs'] if twin and q else []):
                            both = kind=='pairs'
                            yes = y and (not both or twin[k][j]==1)
                            prior = old and (not both or twin[k][0]==1)
                            error = x or (both and not twin[k][j]&1)
                            excluded = exc or (both and not twin[k][0]&1)
                            tag = f'{mode}/{arm}/{kind}'
                            counts[tag].update(n=1,correct=int(yes),excluded=int(error),
                                gained=int(yes and not prior),lost=int(prior and not yes),
                                repaired=int(excluded and not error),new=int(error and not excluded))
                    if affected:
                        m = values[k][2]
                        status='correct' if m==hit else 'wrong' if not m&hit else 'ambiguous'
                        changes[mode+'/'+str(m.bit_count())].update({status:1})
    prior=json.loads((HERE/'results424c.json').read_bytes())['groups']
    for mode in ('full','loss'):
        for tag in ('all','routine','switch','r04','r05','r06'):
            v=counts[mode+'/compressed/'+tag]
            require(all(v[k]==n for k,n in prior[mode]['3/mode'][tag].items()))
        require(counts[mode+'/wait/break']['n']==2124)
        require(counts[mode+'/partial/pairs']['n']==40411)
    return dict(counts=counts,widths=changes)


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--reproduce']))
    rows,sig=forecast()
    ids=[digest(s) for s in rows]
    if sys.argv[1]=='--collect':
        seal=c.commit(ids,dict(tables=sig),'seal425c.json')
    else:
        seal=json.loads((HERE/'seal425c.json').read_bytes())
        require(seal==dict(program=seal['program'],tables=sig,observations=digest(ids),blocks=len(ids)))
    data=score(rows)
    require(ids==[digest(s) for s in rows])
    c.verify_or_write('results425c.json',dict(seal=seal,**data))
    print(data['counts']['full/partial/affected'])
