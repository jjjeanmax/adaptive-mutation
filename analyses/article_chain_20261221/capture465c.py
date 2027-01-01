"""Direct lag kernels on pinned extracts with deterministic outages. No write of raw data."""
from collections import Counter,defaultdict
from pathlib import Path
from random import Random
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture465 import (c,source_rows,load,commit,seal_digest,require,samples,
                        missing,label,SOURCES,Prior,learn)
from phase_lag465c import LagModel,Reader

MODES=('thin','burst','ten','three')
RULES=('power','retain','direct','phase','wrong')


def absent(mode,i,offset,shift):
    if mode=='ten':
        return (i+shift)%10==9
    if mode=='three':
        return (i+shift)%30>=27
    return missing(mode,i,offset)


def lines(rows,smoke):
    rng=Random('465c/shift/'+str(smoke))
    for k,off,data in samples(rows,smoke):
        yield k,off,rng.randrange(30),data


def build(training):
    return LagModel(training),learn(training)[-1]


def run(fit,line,off,shift,m):
    model,votes=fit
    base,direct,phase,wrong=(Reader(model,v) for v in ('power','direct','phase','phase'))
    ref=Prior(votes)
    skipped=0
    out=[]
    for i,(op,code) in enumerate(line):
        if absent(m,i,off,shift):
            skipped+=1
            out.append((63,)*len(RULES))
            continue
        x=base.begin(op,missing=skipped)[0]
        y=ref.begin(op)
        u=direct.begin(op,missing=skipped)[0]
        v=phase.begin(op,missing=skipped)[0]
        w=wrong.begin(op,missing=skipped+int(skipped>0))[0]
        out.append((x,y,u,v,w))
        for reader in (base,ref,direct,phase,wrong):
            reader.finish(code)
        skipped=0
    return out


def capture(smoke):
    for file in c.a.PINS:
        p=c.a.BASE/file
        require(p.drive.upper() in ('C:','F:') and c.safe(p).is_file())
    rows=source_rows()
    fits={s:build([r for k,r in rows if k[0]!=s]) for s in SOURCES}
    if not smoke:
        fits['archive']=build([r for k,r in rows])
    pins,records=[],[]
    for key,off,shift,example in lines(rows,smoke):
        group,src=key[:2]
        model=fits['archive' if group=='archive' else src]
        line=[(o,k) for o,k,_ in example]
        pred={m:run(model,line,off,shift,m) for m in MODES}
        pins.append(seal_digest((key,off,shift,line,pred)))
        records.append(zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1))
    return rows,records,pins


def score(rows,records,pins,smoke):
    by=defaultdict(Counter)
    paired=defaultdict(Counter)
    for (key,off,shift,example),raw,pin in zip(lines(rows,smoke),records,pins,strict=True):
        group,src=key[:2]
        line=[(u,k) for u,k,s in example]
        pred=json.loads(zlib.decompress(raw))
        require(pin==seal_digest((key,off,shift,line,pred)))
        for m in MODES:
            prev=None
            missed=False
            summary=Counter()
            for i,((_,_,s),masks) in enumerate(zip(example,pred[m],strict=True)):
                q,lab=label(group,s)
                first=s!=prev
                hidden=absent(m,i,off,shift)
                after=missed and not hidden
                prev=s
                missed=hidden
                for r,a in zip(RULES,masks,strict=True):
                    hit=a==1<<q
                    bad=not bool(a&1<<q)
                    require(1<=a<=63 and (not hidden or a==63))
                    row=by[f'{group}/{m}/{r}/{lab}']
                    row['n']+=1
                    row['h']+=hit
                    row['e']+=bad
                    row['hidden']+=hidden
                    row['twin_e']+=not a&1
                    if first:
                        row['w']+=1
                        row['first']+=hit
                        row['excluded']+=bad
                        row['hidden_first']+=hidden
                    if after:
                        row['after']+=1
                        row['after_h']+=hit
                        row['after_e']+=bad
                        if first:
                            row['follows']+=1
                            row['restored']+=hit
                            row['wrong']+=bad
                    if r in ('direct','phase','power'):
                        summary[r]+=int(hit)
                        summary[r+'e']+=int(bad)
            for r in ('direct','power'):
                a=summary['phase']-summary[r]
                b=summary['phasee']-summary[r+'e']
                paired[f'{group}/{m}/{r}'].update(n=1,gain=int(a>0),lost=int(a<0),
                           extra=int(b>0),fixed=int(b<0),dh=a,de=b)
    return dict(by=by,paired=paired)


def audit(doc,smoke):
    prev=load('results465.json')['by']
    for k,r in doc['by'].items():
        g,m,name,lab=k.split('/')
        require(r['h']+r['e']+r['hidden']<=r['n'])
        require(r['first']+r['excluded']+r['hidden_first']<=r['w'])
        if lab in ('start','side','q0'):
            require(r['e']==r['twin_e'])
        else:
            require(r['h']<=r['twin_e'])
        if m in ('thin','burst') and name in ('power','retain') and not smoke:
            require(prev[k.replace('power','counted')]==r)


def main():
    require(sys.argv[1:] in (['--verify'],['--collect'],['--audit'],['--smoke']))
    mode=sys.argv[1]
    result=HERE/'results465c.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load('seal465c.json'))
        audit(saved,False)
        return
    create=mode=='--collect'
    smoke=mode=='--smoke'
    if create:
        require(not result.exists() and not (HERE/'seal465c.json').exists())
    rows,records,pins=capture(smoke)
    seal={}
    if not smoke:
        meta=dict(rules=list(RULES),modes=list(MODES))
        seal=commit(pins,meta,'seal465c.json') if create else load('seal465c.json')
        require(seal['blocks']==len(records)==1032 and seal['observations']==seal_digest(pins))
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
    print(doc['by']['archive/burst/phase/q3'])


if __name__=='__main__':
    main()
