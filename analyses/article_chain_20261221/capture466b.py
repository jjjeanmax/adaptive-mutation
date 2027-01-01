"""Evaluate sequential evidence for a new fragment versus an uninterrupted line."""
from collections import Counter,defaultdict
from pathlib import Path
from random import Random
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture466 import source_rows,fragments,SOURCES,commit,load,seal_digest,require,sessions
from capture465 import archive,c,label
from phase_lag465c import Reader
from phase_renewal466b import Renewal

MODES=('full','three')
RULES=('intact','cut','flat','mix','set')


def examples(rows,smoke):
    # Reuse the exact pre-service sequences, checking 466 for functional equality.
    for (src,n,m),work,shifts,_,truth in sessions(rows,smoke):
        if m not in MODES:
            continue
        for g,commands in enumerate(work):
            stages=truth[g][0]
            for i in range(2):
                seq=[(op,k,s) for (a,op,k),s in zip(commands,stages,strict=True) if i==a]
                yield ('known',src,n,g,i),m,shifts[g][i],seq
    for src in SOURCES:
        b=fragments([line for k,line in rows if k[0]==src])
        for n in range(1 if smoke else 64):
            rng=Random(f'466b/take/{src}/{n}/{smoke}')
            source,other=rng.sample(b[0],2)
            line=[]
            def include(q,trace):
                size=rng.randint(1,min(8,len(trace)))
                j=rng.randrange(len(trace)-size+1)
                line.extend((op,code,q) for op,code in trace[j:j+size])
            include(0,source)
            # Unseen continuations. The exit and extent vary independently.
            order=[1,2,3,4,5]
            if n%2==1:
                cut=rng.randrange(1,5)
                order=order[:cut]+[1,2,3,4,5]
            for q in order:
                include(q,rng.choice(b[q]))
            include(6,other)
            ordinary=rng.choice(b[0])
            require(len(ordinary)>=len(line))
            j=rng.randrange(len(ordinary)-len(line)+1)
            side=[(op,code,7) for op,code in ordinary[j:j+len(line)]]
            for i,seq in enumerate(rng.sample([line,side],2)):
                shift=rng.randrange(30)
                for m in MODES:
                    yield ('new',src,n,i),m,shift,seq
    if not smoke:
        for path in c.a.PINS:
            p=c.a.BASE/path
            require(p.drive.upper() in ('C:','F:') and c.safe(p).is_file())
        for key,row in archive(False,True):
            for m in MODES:
                # Match 465c shifts using its recorded seed and generator below.
                yield ('archive',*key),m,0,row


def lines(rows,smoke):
    rng=Random('465c/shift/False')
    for _ in range(384):
        rng.randrange(30)
    for key,m,shift,row in examples(rows,smoke):
        if key[0]=='archive' and m=='three':
            shift=rng.randrange(30)
        yield key,m,shift,row


def hidden(i,m,offset):
    return m=='three' and (i+offset)%30>=27


def fit(rows):
    return [Renewal(rows,r) for r in RULES[:-1]]


def run(models,seq,m,offset):
    readers=[Reader(model) for model in models]
    gap=0
    out=[]
    for i,(op,k) in enumerate(seq):
        if hidden(i,m,offset):
            gap+=1
            out.append(None)
            continue
        reports=[v.begin(op,missing=gap) for v in readers]
        masks=[r[0] for r in reports]+[reports[-1][1]]
        out.append((masks,[v[2] for v in reports]))
        for v in readers:
            v.finish(k)
        gap=0
    return out


def capture(smoke):
    rows=source_rows()
    fits={src:fit([r for k,r in rows if k[0]!=src]) for src in SOURCES}
    if not smoke:
        fits['archive']=fit([r for k,r in rows])
    pins=[]
    records=[]
    for key,m,shift,row in lines(rows,smoke):
        models=fits['archive' if key[0]=='archive' else key[1]]
        predictions=run(models,[(o,k) for o,k,_ in row],m,shift)
        pins.append(seal_digest((key,m,shift,row,predictions)))
        records.append(zlib.compress(json.dumps(predictions,separators=(',',':')).encode(),1))
    return rows,records,pins


def score(rows,records,pins,smoke):
    by=defaultdict(Counter)
    paired=defaultdict(Counter)
    for (key,m,shift,row),raw,pin in zip(lines(rows,smoke),records,pins,strict=True):
        group=key[0]
        pred=json.loads(zlib.decompress(raw))
        require(seal_digest((key,m,shift,row,pred))==pin)
        last=None
        h=Counter()
        for i,((op,code,s),result) in enumerate(zip(row,pred,strict=True)):
            first=last!=s
            last=s
            q,lab=label(group,s)
            missing=hidden(i,m,shift)
            require(missing==(result is None))
            if missing:
                masks=[63]*len(RULES)
            else:
                masks,probs=result
            for j,(r,a) in enumerate(zip(RULES,masks,strict=True)):
                hit=a==1<<q
                bad=not bool(a&1<<q)
                require(1<=a<=63)
                tag=f'{group}/{m}/{r}/{lab}'
                z=by[tag]
                z.update(n=1,h=int(hit),e=int(bad),missing=int(missing),w=int(first),
                         first=int(first and hit),excluded=int(first and bad),
                         twin_e=int(not a&1),diff=int(a!=masks[0]))
                if r!='set' and not missing:
                    p=probs[j]
                    require(len(p)==6 and all(0<=v<=1 for v in p) and abs(sum(p)-1)<1e-8)
                    # Micro-units per available position. Integer totals across cells.
                    confident=max(p)>=.95
                    z.update(brier_1e6=round(1e6*sum((v-int(q==t))**2 for t,v in enumerate(p))),
                             certain=int(confident),mistakes=int(confident and bad))
                h[r]+=int(hit)
                h[r+'e']+=int(bad)
        for r in RULES:
            a=h[r]-h['intact']
            b=h[r+'e']-h['intacte']
            paired[f'{group}/{m}/{r}'].update(n=1,gain=int(a>0),lost=int(a<0),
                           extra=int(b>0),fixed=int(b<0),dh=a,de=b)
    return dict(by=by,paired=paired)


def audit(doc,smoke):
    known=load('results466.json')['by']
    old=load('results465.json')['by']
    lag=load('results465c.json')['by']
    for k,v in doc['by'].items():
        g,m,r,q=k.split('/')
        require(v['h']+v['e']+v['missing']<=v['n'] and v['first']+v['excluded']<=v['w'])
        if r=='set':
            a=doc['by'][k.replace('/set/','/mix/')]
            require(v['h']<=a['h'] and v['e']<=a['e'])
        if r!='intact' or smoke:
            continue
        if g=='known':
            ref=known[f'{m}/phase/{q}']
        elif g=='archive':
            ref=old[f'archive/full/balance/{q}'] if m=='full' else lag[f'archive/three/phase/{q}']
        else:
            continue
        for name in ('n','h','e','w','first','excluded','twin_e'):
            require(v[name]==ref[name])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results466b.json'
    mode=sys.argv[1]
    create=mode=='--collect'
    smoke=mode=='--smoke'
    if mode=='--audit':
        doc=load(result.name)
        require(doc['seal']==load('seal466b.json'))
        audit(doc,False)
        return
    if create:
        require(not result.exists() and not (HERE/'seal466b.json').exists())
    rows,records,pins=capture(smoke)
    seal={}
    if not smoke:
        meta=dict(rules=list(RULES),modes=list(MODES))
        seal=commit(pins,meta,'seal466b.json') if create else load('seal466b.json')
        require(seal['blocks']==len(pins)==2320 and seal['observations']==seal_digest(pins))
    doc=dict(seal=seal,**score(rows,records,pins,smoke))
    audit(doc,smoke)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print(doc['by']['new/full/mix/q1'])


if __name__=='__main__':
    main()
