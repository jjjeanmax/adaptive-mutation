"""Passive replay, prior completion boundary optional. Aggregate exports only."""
from bisect import bisect_right, bisect_left
from collections import defaultdict, Counter
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture471 import (cases, sources, series, require, commit, seal_digest, load,
                        Machine, build, CHANNELS)
from phase_route473 import Route

RULES = Route.MODES


def simulate(models,inputs):
    result=[]
    for channel in CHANNELS:
        observers=[Route(models[int(rule=='direct')],rule) for rule in RULES]
        masks=[]
        for j,(op,dest,new,k) in enumerate(inputs):
            masks.append(tuple(a.begin(op,dest,new=new) for a in observers))
            prior=None if channel=='none' or channel=='fifth' and j%5==0 else k
            for a in observers:
                a.finish(prior)
        result.append(masks)
    return result


def stream(row, items, lines):
    # A modelled channel to the dispatcher. Do not mix in episode label,
    # started_s, right_censored, scenario, future time or future code.
    ends=sorted(e['ended_s'] for e in row.get('episodes',[]))
    for lane,((tokens,times),line) in enumerate(zip(items,lines,strict=True)):
        previous=0
        inputs=[]
        for (op,k,_),(t,_),x in zip(tokens,times,line,strict=True):
            count=bisect_left(ends,t) if lane else 0
            require(count>=previous)
            dest=x[0]
            require((op=='G')==(dest=='registry'))
            inputs.append((op,None if op=='G' else dest,count>previous,k))
            previous=count
        yield inputs


def capture(smoke):
    lines=[line for _,line in sources()]
    models=[Machine(build(lines,direct=v)[0]) for v in (False,True)]
    records,pins=[],[]
    for key,row,lines in series(smoke):
        stages,items=cases(row,lines)
        feeds=list(stream(row,items,lines))
        predictions=[simulate(models,line) for line in feeds]
        rec=(key[0],key[1],stages,items,feeds,predictions)
        records.append(rec)
        pins.append(seal_digest(rec))
    return records,pins,dict(rules=list(RULES),channels=list(CHANNELS),
                             states=[len(model.all) for model in models])


def score(records,pins):
    rows,entry,origins=defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    info=Counter()
    for rec,pin in zip(records,pins,strict=True):
        require(seal_digest(rec)==pin)
        name,split,stages,items,feeds,predictions=rec
        ts=[s[0] for s in stages]
        info[name+'/sessions']+=1
        for lane,((inputs,truth),feed,masks) in enumerate(zip(items,feeds,predictions,strict=True)):
            first={}
            previous=None
            for op,dest,new,k in feed:
                info[name+'/boundary']+=int(new)
                if new:
                    previous=None
                if dest is not None:
                    info[name+'/changed']+=int(previous is not None and previous!=dest)
                    previous=dest
            if lane==1:
                for i,(t,q) in enumerate(truth):
                    j=bisect_right(ts,t)-1
                    require(stages[j][1]==q)
                    first.setdefault(j,i)
            for channel,streams in zip(CHANNELS,masks,strict=True):
                for a,rule in enumerate(RULES):
                    prefix=name+'/'+channel+'/'+rule+'/'
                    for i,(t,q) in enumerate(truth):
                        x=rows[prefix+str(q)]
                        m=streams[i][a]
                        target=1<<q
                        h,e=int(m==target),int(not m&target)
                        x['n']+=1
                        x['h']+=h
                        x['e']+=e
                        x['routine']+=int(lane==0)
                        x['routine_e']+=int(lane==0 and e)
                        x['routine_h']+=int(lane==0 and h)
                        if m!=streams[i][0]:
                            x['diff']+=1
                            x['added']+=int(e and streams[i][0]&target!=0)
                            x['removed']+=int(not e and streams[i][0]&target==0)
                    if lane!=1:
                        continue
                    for j,(s,q) in enumerate(stages[1:],1):
                        z=first.get(j)
                        values=Counter(n=1)
                        if z is not None:
                            m=streams[z][a]
                            early=truth[z][0]<s+0.250
                            values.update(seen=1,first250=int(early),h=int(m==1<<q),
                                          h250=int(early and m==1<<q),e=int(not m&(1<<q)))
                        entry[prefix+str(q)].update(values)
                        if q==1:
                            origins[prefix+str(stages[j-1][1])].update(values)
    return dict(by=rows,entry=entry,origin=origins,info=info)


def audit(d,smoke=False):
    for group in ('by','entry','origin'):
        for k,r in d[group].items():
            require(0<=r.get('h',0)+r.get('e',0)<=r.get('seen',r['n'])<=r['n'])
    if not smoke:
        ref=load('results471.json')
        for a in CHANNELS:
            for b in RULES:
                for tab,n in (('by',231656),('entry',3599),('origin',1210)):
                    require(sum(x['n'] for k,x in d[tab].items() if k.split('/')[1:3]==[a,b])==n)
                    if b=='base':
                        for k,r in d[tab].items():
                            if k.split('/')[1:3]==[a,b]:
                                require(all(r[t]==ref[tab][k][t] for t in r if not t.startswith('routine')))

def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results473.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal473.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal473.json').exists())
    records,pins,meta = capture(smoke)
    seal = {}
    if not smoke:
        seal = commit(pins, meta, 'seal473.json') if create else load('seal473.json')
        require(seal['blocks']==len(pins)==324 and seal['observations']==seal_digest(pins))
        require(all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records,pins))
    audit(doc,smoke)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print('All logical estimates match.')


if __name__ == '__main__':
    main()
