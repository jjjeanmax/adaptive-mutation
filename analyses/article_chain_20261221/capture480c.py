"""Audit frequency baselines and an intervention only on lost context.

No clock or status is presented to an estimator. Class labels and position
of a phase boundary remain on the scoring side. Prior pairing is not a
run-time facility. The entire question set is built as a diagnostic only.
"""
from bisect import bisect_right, bisect_left
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture480b import train, sources, seal_digest, commit, load, require
from capture479c import streams, reference, LANES, ARMS
from phase_recency480c import Ranked

RULES=('defer','direct','direct9','ranked','replace','union')
WIDTH=len(RULES)


def inputs():
    for src,lines,raw in streams(False):
        if src in ('r06','r08b'):
            yield src,[tuple(op for op,_ in line) for line in lines],raw


def predict(memory,tables,line,extra):
    cursors=[base.start('defer') for base,_ in tables]
    s=memory.initial()
    out=bytearray()
    alt={}
    import copy
    def answer(stream,op):
        a,b=[r.begin(op) for r in stream]
        return bytes((a,b,*memory.estimate(s,op,a)))
    for i in range(len(line)+1):
        for op in sorted(extra.get(i,())):
            alt[f'{i}/{op}']=answer([copy.copy(c) for c in cursors],op).hex()
        if i<len(line):
            op=line[i]
            out.extend(answer(cursors,op))
            s=memory.step(s,op)
            for c in cursors:
                c.finish(None)
    return out.hex(),alt


def join(lines,raw):
    stages,items=raw
    starts=[t for t,q in stages]
    first={}
    for i,(t,q) in enumerate(items[1]):
        j=bisect_right(starts,t)-1
        require(j>=0 and stages[j][1]==q)
        first.setdefault(j,i)
    times=[t for t,q in items[0]]
    prior=defaultdict(list)
    for i,(op,(_,q)) in enumerate(zip(lines[0],items[0],strict=True)):
        require(q==0)
        prior[op].append((times[i],i))
    requests=defaultdict(set)
    pairs=[]
    for j,(t,q) in enumerate(stages[1:],1):
        i=first.get(j)
        if i is None or items[1][i][0]>=t+.25:
            pairs.append((q,None,None,None))
            continue
        require(q!=0)
        cmd=lines[1][i]
        when=items[1][i][0]
        u=bisect_left(prior[cmd],(when,-1))
        if u:
            pairs.append((q,i,'prior',prior[cmd][u-1][1]))
        else:
            p=bisect_left(times,when)
            requests[p].add(cmd)
            pairs.append((q,i,'new',f'{p}/{cmd}'))
    return pairs,requests


def capture(smoke):
    rows=sources()
    memory=Ranked([[line for key,line in rows if key[0]==src] for src in ('r04','r05')])
    tables=train()
    docs,pins=[],[]
    for name,lines,raw in inputs():
        req=join(lines,raw)[1] if name=='r06' else {}
        estimate=[predict(memory,tables,line,{} if j else req) for j,line in enumerate(lines)]
        pins.append(seal_digest((name,lines,estimate)))
        docs.append(zlib.compress(json.dumps(estimate,sort_keys=True).encode()))
        if smoke and len(pins)==3:
            break
    require(len(pins)==(3 if smoke else 228))
    return docs,pins,dict(rules=list(RULES),tables=[len(m.table)
                 for m in [memory.recent,memory.merged,*memory.folds]])


def update(y,goal,masks):
    base=masks[0]
    for v,m in zip(y,masks,strict=True):
        require(0<m<64)
        hit=(m==goal)
        err=not (goal&m)
        v['n']+=1
        v['h']+=hit
        v['e']+=err
        v['fixed']+=not err and not (base&goal)
        v['harm']+=err and bool(base&goal)
        v['gain']+=hit and base!=goal
        v['loss']+=not hit and base==goal


def score(docs,pins):
    by,entry,sessions,matched,parts=(defaultdict(Counter) for _ in range(5))
    def slots(table,source,q):
        return [table[f'{source}/{r}/q{q}'] for r in RULES]
    unique=set()
    seen=Counter()
    for b,(doc,pin,(src,lines,raw)) in enumerate(zip(docs,pins,inputs())):
        seen[src]+=1
        pred=json.loads(zlib.decompress(doc))
        require(seal_digest((src,lines,pred))==pin)
        data=[bytes.fromhex(v[0]) for v in pred]
        require(len(lines)==len(data)==2 and not pred[1][1])
        def pick(lane,i):
            return data[lane][i*WIDTH:i*WIDTH+WIDTH]
        if src=='r08b':
            require(len(list(reference(raw)))==sum(map(len,lines)))
            labels={src+'_'+name:[[x[pos] for x in raw['q'] if x[3]==lane]
                                 for lane in LANES] for name,pos in ARMS.items()}
        else:
            labels={src:[[q for t,q in line] for line in raw[1]]}
            for q,i,kind,idx in join(lines,raw)[0]:
                block=slots(entry,src,q)
                if i is None:
                    for s in block:
                        s['n']+=1
                        s['empty']+=1
                    continue
                actual=pick(1,i)
                update(block,1<<q,actual)
                if kind=='prior':
                    unique.add((b,idx))
                    other=pick(0,idx)
                else:
                    other=bytes.fromhex(pred[0][1][idx])
                    update(slots(parts,'counter',1),2,other)
                update(slots(parts,kind,0),1,other)
                update(slots(parts,kind,q),1<<q,actual)
                for s,x,y in zip(slots(matched,kind,q),actual,other,strict=True):
                    s['n']+=1
                    s['h']+=x==(1<<q) and y==1
                    s['e']+=not (x&(1<<q)) or not (y&1)
        for label,facts in labels.items():
            tmp=[[Counter() for r in RULES] for q in range(6)]
            for j,line in enumerate(facts):
                require(len(line)*WIDTH==len(data[j]))
                for i,q in enumerate(line):
                    update(tmp[q],1<<q,pick(j,i))
            for col,r in enumerate(RULES):
                t=Counter()
                for q in range(6):
                    by[f'{label}/{r}/q{q}'].update(tmp[q][col])
                    t.update(tmp[q][col])
                sessions[f'{label}/{r}'].update(n=1,new_errors=int(t['harm']>0),
                    worse=int(t['harm']>t['fixed']),lost=int(t['loss']>t['gain']))
    return dict(by=by,entry=entry,sessions=sessions,matched=matched,
                parts=parts,unique=len(unique),seen=seen)


def audit(d):
    require(d['seen']=={'r06':216,'r08b':12})
    require(0<d['unique']<=1802)
    require(len(d['by'])==108 and len(d['entry'])==36 and len(d['matched'])==36)
    old=load('results480b.json')
    for r in RULES:
        for name,n in (('r06',168686),('r08b_order',6088),('r08b_time',6088)):
            require(sum(d['by'][f'{name}/{r}/q{q}']['n'] for q in range(6))==n)
        require(sum(d['entry'][f'r06/{r}/q{q}']['n'] for q in range(6))==2594)
        one=d['parts'][f'new/{r}/q0']
        two=d['parts'][f'counter/{r}/q1']
        require(one['n']==two['n']==106 and one['h']+two['h']<=106)
        for kind,n in (('prior',1802),('new',106)):
            require(d['parts'][f'{kind}/{r}/q0']['n']==n)
            for q in (range(1,6) if kind=='prior' else [1]):
                pair=d['matched'][f'{kind}/{r}/q{q}']
                require(0<=pair['h']<=pair['n']-pair['e']<=pair['n'])
                if r in ('defer','direct'):
                    f='phase' if r=='defer' else 'direct'
                    other=old['pairs'][f'{kind}/stride/cells/{f}/none/q{q}']
                    require(all(pair[k]==other[k] for k in ('n','h','e')))
    for part in ('by','parts','entry'):
        for k,r in d[part].items():
            src,f,q=k.split('/')
            ref=d[part][f'{src}/defer/{q}']
            require(r['n']==ref['n'] and 0<=r['h']+r['e']<=r['n']-r.get('empty',0))
            require(r['h']==ref['h']+r['gain']-r['loss'] and r['e']==ref['e']+r['harm']-r['fixed'])
            if f=='union':
                require(r['harm']==r['gain']==0)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results480c.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    name='seal480c.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load(name))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    docs,pins,meta=capture(smoke)
    seal={}
    if not smoke:
        seal=commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(pins)==228 and seal['observations']==seal_digest(pins))
        require(all(meta[k]==v for k,v in meta.items()))
    doc=dict(seal=seal,**score(docs,pins))
    if smoke:
        print('Technical check',doc['seen'])
        return
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print('480c all logical outcomes match.')


if __name__=='__main__':
    main()
