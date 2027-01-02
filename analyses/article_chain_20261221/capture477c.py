"""Chronological external check, no individual identifiers in retained files."""
from collections import Counter, defaultdict
from datetime import date
from itertools import groupby
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture476 import commit,require,seal_digest,load
from external477b import original,export,WAIT
from phase_group477c import Changes,Snapshot,RULES

CUT=date(2012,5,3)
SCALE=10**9
SETS=('new','overlap')


def dataset():
    def source():
        for x,y in zip(original(),export(),strict=True):
            require(x==y)
            yield x
    seen=set()
    for case,group in groupby(source(),key=lambda x:x[0]):
        require(case not in seen and case)
        seen.add(case)
        rows=list(group)
        require(all(a[1]<b[1] for a,b in zip(rows,rows[1:])))
        part=('train' if rows[-1][1].date()<CUT else
              'new' if rows[0][1].date()>=CUT else 'overlap')
        yield part,rows
    require(len(seen)==7554)


def fit(cases):
    model=Changes()
    for part,rows in cases:
        if part!='train':
            continue
        x=Snapshot()
        interval=[]
        for _,_,_,stage,person,team in rows:
            if stage=='In Progress':
                if interval:
                    label=team!=x.anchor[0]
                    for obs in interval:
                        model.add(obs,label)
                interval=[]
            obs=x.accept(stage,team,person,stage in WAIT)
            if obs is not None:
                interval.append(obs)
    model.freeze()
    return model


def simulate(model,part,rows):
    x=Snapshot()
    out=[]
    for _,time,_,stage,person,team in rows:
        require(team not in ('','-'))
        if part=='overlap' and time.date()<CUT:
            continue
        obs=x.accept(stage,team,person,stage in WAIT)
        if obs is not None:
            out.append((stage=='In Progress',obs,model.predict(obs)))
    return out


def capture(smoke):
    cases=list(dataset())
    model=fit(cases)
    counts=Counter(p for p,_ in cases)
    require(counts==dict(train=890,new=2925,overlap=3739))
    records,pins=[],[]
    for p,rows in cases:
        if (p=='train')!=smoke:
            continue
        rec=(p,simulate(model,p,rows))
        records.append((rec,rows))
        pins.append(seal_digest(rec))
        if smoke and len(records)==25:
            break
    return records,pins,sum(model.rows[()].values())


def loss(z,y):
    # Round each row at 1e-9 before aggregation.
    a,b=z
    require(0<=a<=b and b>0)
    return int(2*a>=b)!=y, ((a-y*b)**2*SCALE+b*b//2)//(b*b)


def score(records,pins):
    main,groups,calibration=defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    info=defaultdict(Counter)
    for ((part,out),rows),pin in zip(records,pins,strict=True):
        require(seal_digest((part,out))==pin)
        delta=defaultdict(Counter)
        info[part]['cases']+=1
        obs=[x for x in rows if part!='overlap' or x[1].date()>=CUT]
        starts=[i for i,x in enumerate(obs) if x[3]=='In Progress']
        if len(starts)>1:
            info[part]['paired']+=1
        info[part]['pairs']+=max(0,len(starts)-1)
        if not starts:
            require(not out)
            continue
        require(len(obs)-starts[0]==len(out))
        for i,j in zip(starts,starts[1:]):
            truth=int(obs[i][5]!=obs[j][5])
            interval=out[i-starts[0]:j-starts[0]]
            require(interval[0][0] and not any(x[0] for x in interval[1:]))
            wait='wait' if any(t[3] in WAIT for t in obs[i+1:j]) else 'direct'
            for position,k in (('first',0),('last',-1)):
                _,features,pred=interval[k]
                require(obs[i if k==0 else j-1][1]<obs[j][1])
                ref_error,ref_loss=loss(pred[1],truth)
                for rule,z in zip(RULES,pred,strict=True):
                    a,b=z
                    error,brier=loss(z,truth)
                    single=20*a<=b or 20*a>=19*b
                    for scope in ('all',wait):
                        tag=f'{part}/{position}/{scope}/{rule}'
                        main[f'{tag}/{truth}'].update(n=1,err=int(error),brier=brier,
                            h=int(single and not error),e=int(single and error),
                            gain=int(ref_error and not error),lost=int(error and not ref_error))
                        delta[tag].update(error=int(error)-int(ref_error),brier=brier-ref_loss)
                        if scope=='all':
                            bin_id=min(4,(5*a)//b)
                            calibration[f'{tag}/{bin_id}'].update(n=1,y=truth,
                                p=(a*SCALE+b//2)//b,brier=brier)
        for tag,d in delta.items():
            r=groups[tag]
            r['n']+=1
            for field in ('error','brier'):
                r[field+('_better' if d[field]<0 else '_worse' if d[field]>0 else '_tie')]+=1
    return dict(by=main,cases=groups,bins=calibration,info=info)


def audit(doc,smoke):
    for k,r in doc['by'].items():
        part,pos,scope,rule,y=k.split('/')
        ref=doc['by'][f'{part}/{pos}/{scope}/current/{y}']
        require(r['n']==ref['n'] and 0<=r['e']<=r['err']<=r['n']-r['h'])
        require(r['err']==ref['err']-r['gain']+r['lost'])
        require(0<=r['brier']<=SCALE*r['n'])
        if scope=='all':
            for field,v in r.items():
                require(v==sum(doc['by'].get(k.replace('/all/',f'/{s}/'),{}).get(field,0)
                               for s in ('wait','direct')))
    if not smoke:
        for p,n in zip(SETS,(2925,3739)):
            require(doc['info'][p]['cases']==n)
            for pos in ('first','last'):
                for rule in RULES:
                    tag=f'{p}/{pos}/all/{rule}/'
                    pair=doc['info'][p]['pairs']
                    require(sum(doc['by'][tag+y]['n'] for y in '01')==pair)
                    require(sum(v['n'] for k,v in doc['bins'].items() if k.startswith(tag))==pair)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results477c.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    name='seal477c.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load(name))
        audit(saved,False)
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    rows,pins,n=capture(smoke)
    seal={}
    if not smoke:
        meta=dict(rules=list(RULES),cut=CUT.isoformat(),train=n)
        seal=commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(rows)==6664 and seal['observations']==seal_digest(pins))
        require(all(seal[k]==v for k,v in meta.items()))
    doc=dict(seal=seal,**score(rows,pins))
    audit(doc,smoke)
    if smoke:
        print('Technical training cases passed',len(rows))
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print('477c predicted team changes before next activity. All records reproduced.')


if __name__=='__main__':
    main()
