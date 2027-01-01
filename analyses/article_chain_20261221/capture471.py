"""Evaluate observable phase estimates on all actual scenario transitions.

This file never applies a control. The classifier receives only the frozen
sequence of symbols, prior outcomes when available and prior service notices.
Truth is retained only for reconciliation after committing the predictions.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture470 import sources,series,c,Machine,build,require,commit,load,seal_digest,refine
from phase_return471 import Return,Support

RULES = ('base','switch','pooled','operation','union','code')
CHANNELS = ('none','fifth','full')


def cases(row,lines):
    require(len(row['mutations'])<=1)
    switch = next(iter(row['mutations']),None)
    events = {e['received_s']:e for e in c.calls(row).values()}
    stages = [(x['time_s'],x['state']) for x in row['truth']
              if x['time_s']<row['observation_end_s']]
    def cast(x):
        e = events[x[7]]
        require(c.operation(e)==c.a.operation(x) and e['status']==x[4])
        notice = bool(switch and e['target']==switch['from'] and switch['received_s']<x[7])
        return (refine(c.operation(e),e['path']),x[4],notice)
    return stages, [([cast(x) for x in line],[(x[7],x[6]) for x in line]) for line in lines]


def simulate(model,support,inputs):
    result=[]
    for channel in CHANNELS:
        observers=[Return(model,support,r) for r in RULES]
        masks=[]
        for j,(op,k,notice) in enumerate(inputs):
            masks.append([x.begin(op) for x in observers])
            code=None if channel=='none' or channel=='fifth' and j%5==0 else k
            for x in observers:
                x.finish(code,notice=notice)
        result.append(masks)
    return result


def setup():
    lines=[line for _,line in sources()]
    return Machine(build(lines)[0]),Support(lines)


def capture(smoke):
    model,support=setup()
    records,pins=[],[]
    for key,row,lines in series(smoke):
        stages,items=cases(row,lines)
        predictions=[simulate(model,support,inputs) for inputs,_ in items]
        rec=(key[0],key[1],stages,items,predictions)
        records.append(rec)
        pins.append(seal_digest(rec))
    return records,pins,dict(rules=list(RULES),channels=list(CHANNELS),
                             restart=sorted(support.restart),states=len(model.all))


def score(records,pins):
    rows,entry,origins=defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    for rec,pin in zip(records,pins,strict=True):
        require(seal_digest(rec)==pin)
        name,split,stages,items,predictions=rec
        ts=[s[0] for s in stages]
        for lane,((inputs,truth),masks) in enumerate(zip(items,predictions,strict=True)):
            first={}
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
                        if m!=streams[i][0]:
                            x['diff']+=1
                            x['added']+=int(e and streams[i][0]&target!=0)
                            x['removed']+=int(not e and streams[i][0]&target==0)
                        if i and truth[i-1][1]!=q:
                            x['t']+=1
                            x['th']+=h
                            x['te']+=e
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
    return dict(by=rows,entry=entry,origin=origins)


def audit(d,smoke=False):
    for group in ('by','entry','origin'):
        for k,r in d[group].items():
            require(0<=r.get('h',0)+r.get('e',0)<=r.get('seen',r['n'])<=r['n'])
    if not smoke:
        for a in CHANNELS:
            for b in RULES:
                for tab,n in (('by',231656),('entry',3599),('origin',1210)):
                    require(sum(x['n'] for k,x in d[tab].items() if k.split('/')[1:3]==[a,b])==n)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results471.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal471.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal471.json').exists())
    records,pins,meta = capture(smoke)
    seal = {}
    if not smoke:
        seal = commit(pins, meta, 'seal471.json') if create else load('seal471.json')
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
