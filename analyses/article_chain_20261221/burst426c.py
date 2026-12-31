"""Retrospective bursts on ordered archived lanes. No claim of live linkage or timing."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from short424c import train, records, c, digest, require
from phase_partial_history425 import PartialHistory
from phase_compatible_completion426 import Compatible, Guarded

ARMS=('partial','restore','support','typed')
REF=(0,0,0,2)


def brute(union,h,op):
    bits=0
    for (past,now),m in union.table.items():
        if now!=op or len(past)!=len(h) or any(t[1] is None for t in past):
            continue
        if all(x is None or x==y or x==(y[0],None) for x,y in zip(h,past,strict=True)):
            bits |= m
    return bits or 63


def forecast(width,hide,models,gate=None):
    point,union=models['3/mode'],models['3/union']
    partial = PartialHistory(point,union)
    exact = Compatible(point,union)
    rows=[]
    cache={}
    for name,key,lines in records():
        shift=sha256(('403/'+key).encode()).digest()[0]
        record=[]
        for line in lines:
            p,r=partial.cursor(),partial.cursor()
            s,t=exact.cursor(),exact.cursor()
            guarded=Guarded(exact,gate) if gate is not None else None
            seq=[]
            last=None
            missed=-4
            for i,(route,op,code) in enumerate(line):
                if (i+shift)%32<width:
                    missed=i
                    last=op
                    masks=(None,)*(4+int(gate is not None))
                else:
                    if last is not None:
                        r.issue(i-1,last)
                        r.finish(None)
                    masks=(p.issue(i,op),r.issue(i,op),s.issue(i,op),
                           t.issue(i,op,prior=last))
                    if gate is not None:
                        choice=guarded.issue(i,op,prior=last)
                        base,alt=masks[2:4]
                        require(choice==(alt if (base,alt,op) in gate.keys else base))
                        masks=(*masks,choice)
                    for z,model in enumerate((s,t),2):
                        if any(row is None or row[1] is None for row in model.history):
                            k=model.history,op
                            if k not in cache:
                                cache[k]=brute(union,*k)
                            require(cache[k]==masks[z])
                    if i-missed>3:
                        require(masks[0]==masks[1] and masks[2]==masks[3])
                    status=None if hide and (i+shift+13)%32<4 else code
                    for a in (p,r,s,t):
                        a.finish(status)
                    if guarded is not None:
                        guarded.finish(status)
                    last=None
                seq.append((route,i-missed,masks))
            record.append(seq)
        rows.append((name,key,record))
    require(len(rows)==276)
    return rows,len(cache)


def assess(rows, arms=ARMS, refs=REF):
    out=defaultdict(Counter)
    for (name,key,lines),(a,b,truth) in zip(rows,records(True),strict=True):
        require((name,key)==(a,b))
        waiting=defaultdict(deque)
        for side,(line,labels) in enumerate(zip(lines,truth,strict=True)):
            for i,((route,distance,masks),q) in enumerate(zip(line,labels,strict=True)):
                if not side:
                    waiting[route].append(masks)
                twin=waiting[route].popleft() if side and q and waiting[route] else None
                tags=['all']
                if not side:
                    tags.append('routine')
                if i and q!=labels[i-1]:
                    tags.append('switch')
                if distance in (1,2,3):
                    tags.extend(('after','step'+str(distance),name,'q'+str(q)))
                    if i and q!=labels[i-1]:
                        tags.append('after_switch')
                bit=1<<q
                hits=tuple(m==bit for m in masks)
                bad=tuple(m is not None and not (m & bit) for m in masks)
                for tag in tags+(['pairs'] if twin else []):
                    pair=tag=='pairs'
                    for j,arm in enumerate(arms):
                        ref=refs[j]
                        ok=hits[j] and (not pair or twin[j]==1)
                        had=hits[ref] and (not pair or twin[ref]==1)
                        exc=bad[j] or (pair and twin[j] is not None and not twin[j]&1)
                        prev=bad[ref] or (pair and twin[ref] is not None and not twin[ref]&1)
                        v=out[tag+'/'+arm]
                        v['n']+=1
                        v['exact']+=ok
                        v['excluded']+=exc
                        v['missing']+=masks[j] is None or (pair and twin[j] is None)
                        v['gained']+=ok and not had
                        v['lost']+=had and not ok
                        v['new_excl']+=exc and not prev
                        v['repaired']+=prev and not exc
    for k,v in out.items():
        tag,arm=k.split('/')
        p=out[tag+'/'+arms[refs[arms.index(arm)]]]
        require(p['n']==v['n'] and p['missing']==v['missing'])
        require(p['exact']+v['gained']-v['lost']==v['exact'])
        require(p['excluded']+v['new_excl']-v['repaired']==v['excluded'])
    require(out['all/typed']['n']==202466)
    return dict(out)


def run():
    models,_,pin=train()
    require(pin==json.loads((HERE/'seal424c.json').read_bytes())['tables'])
    doc={'tables':pin,'cases':{}}
    for width in (1,4):
        for hide in (False,True):
            rows,n=forecast(width,hide,models)
            signature=digest(rows)
            out=assess(rows)
            name=f'{width}-{int(hide)}'
            doc['cases'][name]=dict(distinct=n,forecasts=signature,counts=out)
            print(name, n, out['after/typed'],flush=True)
            del rows
    path=HERE/'burst426c.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    else:
        require(not sys.argv[1:] and doc==json.loads(path.read_bytes()))


if __name__=='__main__':
    run()
