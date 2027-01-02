"""One reply per isolated decision, no previous replies retained. Offline only."""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture470 import series
from capture471 import cases
from capture481a import sources,early,load,commit,seal_digest,require
from capture479c import models
from phase_bit482 import History,OneBit,METHODS,QUESTIONS

SOURCES=('r04','r05','r06')
RULES=['base','plain']+[p+'_'+r for p in QUESTIONS for r in METHODS]+['missing_consensus']
N=len(RULES)


def trained():
    lines=[line for k,line in sources()]
    return OneBit(lines,models()[1])


def material(smoke):
    for key,row,lines in series(smoke):
        src=key[0]
        stages,items=cases(row,lines)
        facts=[]
        public=[]
        for actor,seq,(events,labels) in zip(('legit','agent'),lines,items,strict=True):
            require(all(x[5]==actor for x in seq))
            clients=[e for e in row['clients'] if e['actor']==actor]
            times=[x['time_s'] for x in clients]
            require(times==sorted(times))
            bits=[]
            for i,((op,code,_),(t,q)) in enumerate(zip(events,labels,strict=True)):
                prior=None
                if i:
                    j=bisect_right(times,labels[i-1][0])
                    end=bisect_left(times,t)
                    require(j<end and clients[j]['status']==events[i-1][1])
                    if j+1==end:
                        prior=clients[j]['status']
                bits.append((op,prior))
            public.append(bits)
            facts.append(labels)
        yield src,public,(stages,facts),row['observation_end_s']


def trace(model,line):
    h=History()
    out=bytearray()
    for op,prior in line:
        masks=[model.predict(h,op,m,None,None) for m in METHODS[:2]]
        signals=[]
        for policy in QUESTIONS:
            key=model.question(h,op,policy)
            reply=None if key is None or prior is None else prior==key
            signals.append(0 if key is None else 1 if prior is None else 2+reply)
            masks.extend(model.predict(h,op,m,key,reply) for m in METHODS)
        masks.append(model.predict(h,op,'consensus',None,None))
        out.extend(masks+signals)
        h=model.append(h,op)
    return out.hex()


def capture(smoke):
    model=trained()
    records=[]
    pins=[]
    for src,public,facts,stop in material(smoke):
        pred=[trace(model,line) for line in public]
        pins.append(seal_digest((src,public,pred)))
        records.append((src,public,facts,zlib.compress(json.dumps(pred).encode(),1)))
    require(len(pins)==(3 if smoke else 324))
    return records,pins


def score(records,pins):
    by,entry,sessions,signal,comparisons,links=(defaultdict(Counter) for _ in range(6))
    width=N+len(QUESTIONS)
    for (src,public,raw,packed),pin in zip(records,pins,strict=True):
        pred=json.loads(zlib.decompress(packed))
        require(seal_digest((src,public,pred))==pin)
        data=[bytes.fromhex(x) for x in pred]
        per=[Counter() for r in RULES]

        def record(part,role,i,q):
            table=by if part=='all' else entry
            if i is None:
                for r in RULES:
                    table[f'{src}/{r}/q{q}'].update(n=1,empty=1)
                return
            off=i*width
            masks=data[role][off:off+N]
            g=1<<q
            for j,(r,a) in enumerate(zip(RULES,masks,strict=True)):
                b=masks[int(j==1 or r.endswith('_direct'))]
                require(1<=a<64)
                row=dict(n=1,h=int(a==g),e=int(not a&g),
                         gain=int(a==g and b!=g),loss=int(b==g and a!=g),
                         fixed=int(bool(g&a) and not g&b),harm=int(bool(g&b) and not g&a))
                table[f'{src}/{r}/q{q}'].update(row)
                if part=='all':
                    per[j].update(row)
            for k,policy in enumerate(QUESTIONS):
                sig=data[role][off+N+k]
                signal[f'{src}/{part}/{policy}/q{q}'].update(n=1,asked=int(bool(sig)),
                         absent=int(sig==1),received=int(sig>=2),yes=int(sig==3))
                a,b,c=masks[2+k*3:5+k*3]
                if sig<2:
                    require((a,b,c)==(masks[0],masks[1],masks[-1]))
                comparisons[f'{src}/{part}/{policy}/q{q}'].update(
                    n=1,gain=int(a==g and b!=g),loss=int(b==g and a!=g),
                    fixed=int(bool(a&g) and not b&g),harm=int(bool(b&g) and not a&g))

        for r,(seq,labels) in enumerate(zip(public,raw[1],strict=True)):
            require(len(seq)==len(labels) and len(data[r])==width*len(seq))
            for i,(_,q) in enumerate(labels):
                links[src].update(n=1,first=int(i==0),verified=int(seq[i][1] is not None),
                                  gap=int(i>0 and seq[i][1] is None))
                record('all',r,i,q)
        for q,i in early(raw):
            record('entry',1,i,q)
        for r,x in zip(RULES,per,strict=True):
            sessions[f'{src}/{r}'].update(n=1,worse=int(x['harm']>x['fixed']),
                 improved=int(x['harm']<x['fixed']),new=int(x['harm']>0))
    return dict(by=by,entry=entry,sessions=sessions,signal=signal,
                comparisons=comparisons,links=links)


def audit(d):
    old=load('results481a.json')
    for section in ('by','entry'):
        for k,r in d[section].items():
            src,rule,q=k.split('/')
            base='plain' if rule.endswith('_direct') or rule=='plain' else 'base'
            b=Counter(d[section][f'{src}/{base}/{q}'])
            y=Counter(r)
            require(b['n']==y['n'] and y['h']+y['e']<=y['n']-y['empty'])
            require(b['h']+y['gain']-y['loss']==y['h'])
            require(b['e']+y['harm']-y['fixed']==y['e'])
            if rule==base:
                prev='direct9' if base=='plain' else 'defer'
                x=Counter(old[section][f'{src}/{prev}/{q}'])
                require(all(y[f]==x[f] for f in ('n','h','e','empty')))
    require(d['seal']['rules']==RULES and d['seal']['blocks']==324)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results482a.json'
    name='seal482a.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    if mode=='--audit':
        audit(load(result.name))
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    records,pins=capture(smoke)
    if smoke:
        score(records,pins)
        print('Technical check',len(pins))
        return
    seal=commit(pins,dict(rules=RULES),name) if create else load(name)
    require(seal['observations']==seal_digest(pins))
    doc=dict(seal=seal,**score(records,pins))
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print('482a observations and summary confirmed')


if __name__=='__main__':
    main()
