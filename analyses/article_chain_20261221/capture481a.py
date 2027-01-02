"""Cross-source switch. No controller, all previous response codes masked."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture480c import (sources,streams,reference,ARMS,LANES,join,update,
                         commit,require,seal_digest,load)
from phase_cross481a import Switch, Prefix, RULES

N=len(RULES)
SOURCES=('r04','r05','r06')
COHORTS=SOURCES+('r08b_order','r08b_time')


def fit():
    rows=sources()
    folds=[[line for k,line in rows if k[0]==s] for s in SOURCES[:2]]
    require([sum(map(len,lines)) for lines in folds]==[13502,24434])
    return Switch(folds)


def trace(model,line,requests):
    out,extra=bytearray(),{}
    prefix=Prefix()
    for i in range(len(line)+1):
        for op in sorted(requests.get(i,())):
            extra[f'{i}/{op}']=bytes(model.step(prefix,op)[0]).hex()
        if i<len(line):
            masks,prefix=model.step(prefix,line[i])
            out.extend(masks)
    return out.hex(),extra


def data(smoke):
    for src,lines,raw in streams(smoke):
        yield src,[[x for x,_ in line] for line in lines],raw


def keys(stats):
    def name(k):
        return '/'.join(map(str,k))
    return {name(k):dict(v) for k,v in sorted(stats.items())}


def capture(smoke):
    model=fit()
    meta=dict(rules=list(RULES),joint=sorted(model.joint),net=sorted(model.net),
              stats=[keys(s) for s in model.stats])
    docs,pins=[],[]
    for src,lines,raw in data(smoke):
        request=join(lines,raw)[1] if src=='r06' else {}
        pred=[trace(model,line,{} if j else request) for j,line in enumerate(lines)]
        pins.append(seal_digest((src,lines,pred)))
        docs.append(zlib.compress(json.dumps(pred).encode()))
    require(len(pins)==(3 if smoke else 336))
    return docs,pins,dict(rules=list(RULES),training=seal_digest(meta)),meta


def early(raw):
    stages,items=raw
    starts=[t for t,q in stages]
    first={}
    for i,(t,q) in enumerate(items[1]):
        j=bisect_right(starts,t)-1
        require(j>=0 and stages[j][1]==q)
        first.setdefault(j,i)
    for j,(t,q) in enumerate(stages[1:],1):
        i=first.get(j)
        yield q,(i if i is not None and items[1][i][0]<t+.25 else None)


def score(docs,pins,smoke):
    by,entry,sessions,matched,parts,conflict=(defaultdict(Counter) for _ in range(6))
    def slots(table,source,q):
        return [table[f'{source}/{r}/q{q}'] for r in RULES]
    seen=Counter()
    for doc,pin,(src,lines,raw) in zip(docs,pins,data(smoke),strict=True):
        seen[src]+=1
        pred=json.loads(zlib.decompress(doc))
        require(seal_digest((src,lines,pred))==pin)
        seq=[bytes.fromhex(v[0]) for v in pred]
        require(len(lines)==len(seq)==2 and not pred[1][1])
        def pick(j,i):
            return seq[j][i*N:i*N+N]
        if src=='r08b':
            require(len(list(reference(raw)))==sum(map(len,lines)))
            labels={src+'_'+name:[[x[pos] for x in raw['q'] if x[3]==lane]
                                 for lane in LANES] for name,pos in ARMS.items()}
        else:
            labels={src:[[q for t,q in line] for line in raw[1]]}
            for q,i in early(raw):
                block=slots(entry,src,q)
                if i is None:
                    for s in block:
                        s['n']+=1
                        s['empty']+=1
                else:
                    update(block,1<<q,pick(1,i))
        if src=='r06':
            for q,i,kind,idx in join(lines,raw)[0]:
                if i is None:
                    continue
                actual=pick(1,i)
                if kind=='prior':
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
                require(len(line)*N==len(seq[j]))
                for i,q in enumerate(line):
                    masks=pick(j,i)
                    a,b,u,v,w=masks
                    require(w==a|b and u in (a,b) and v in (a,b))
                    update(tmp[q],1<<q,masks)
                    if a!=b:
                        op=lines[j][i]
                        c=conflict[f'{label}/{op}/{a}/{b}']
                        c.update(n=1,left=int(a==1<<q),right=int(b==1<<q),
                                 joint=int(u==b),net=int(v==b))
            for col,r in enumerate(RULES):
                t=Counter()
                for q in range(6):
                    by[f'{label}/{r}/q{q}'].update(tmp[q][col])
                    t.update(tmp[q][col])
                sessions[f'{label}/{r}'].update(n=1,new_errors=int(t['harm']>0),
                    worse=int(t['harm']>t['fixed']),lost=int(t['loss']>t['gain']))
    return dict(by=by,entry=entry,sessions=sessions,matched=matched,
                parts=parts,seen=seen,conflict=conflict)


def audit(d):
    require(d['seen']==dict(r04=36,r05=72,r06=216,r08b=12))
    require(d['seal']['training']==seal_digest(d['training']))
    old=load('results480c.json')
    for section in ('by','entry','sessions','matched','parts'):
        for k,r in old[section].items():
            # Only these two rules are unchanged. In 480c union meant
            # defer | fallback, here it means defer | direct9.
            if k.split('/')[1] in ('defer','direct9'):
                require(d[section][k]==r)
    for section in ('by','parts','entry'):
        for key,x in d[section].items():
            src,r,q=key.split('/')
            x=Counter(x)
            y=Counter(d[section][f'{src}/defer/{q}'])
            require(r in RULES and x['n']==y['n'] and x['h']+x['e']<=x['n']-x.get('empty',0))
            require(x['e']==y['e']+x['harm']-x['fixed'])
            require(x['h']==y['h']+x['gain']-x['loss'])
            if r=='union':
                require(x['gain']==x['harm']==0)
    require(sum(v['n'] for k,v in d['by'].items()
                if k.split('/')[0] in SOURCES and k.split('/')[1]=='defer')==231656)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify'],['--resume']))
    result=HERE/'results481a.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    name='seal481a.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load(name))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    if mode=='--resume':
        require(not result.exists() and (HERE/name).is_file())
    docs,pins,meta,training=capture(smoke)
    seal={}
    if not smoke:
        seal=commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(pins) and seal['observations']==seal_digest(pins))
        require(all(meta[k]==seal[k] for k in meta))
    doc=dict(seal=seal,training=json.loads(json.dumps(training)),**score(docs,pins,smoke))
    if smoke:
        print('Technical check',doc['seen'])
        return
    audit(doc)
    if create or mode=='--resume':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print('481a all logical outcomes match.')


if __name__=='__main__':
    main()
