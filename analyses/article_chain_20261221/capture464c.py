"""Cross-fit two-line filtering with displaced overlap and pre-matching losses."""
from collections import Counter,defaultdict
from itertools import groupby,product
from pathlib import Path
from random import Random
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture464b import (source_rows,fragments,Counts,Parallel,REPLICATES,SOURCES,
                         commit,learn,load,require,seal_digest,stepper)
from phase_forward464c import Forward,Transitions

MODES = ('full','drop')
ORDERS = ('serial','even','odd')
MODELS = ('simple','kinds','symbol','forward')
METHODS = ('chain','votes',*MODELS,'set95')


def templates(rows,smoke):
    for src in SOURCES:
        b = fragments([line for key,line in rows if key[0]==src])
        for rep in range(1 if smoke else REPLICATES):
            rng = Random(f'464b/{src}/{rep}')
            before,after,other = rng.sample(b[0],3)
            chosen = [rng.choice(bucket) for bucket in b[1:]]
            # The arrival order sequence is shared across all lengths.
            order = [(rng.randrange(2),rng.randrange(2)) for _ in range(56)]
            target = (rep+SOURCES.index(src))%2
            for sizes in product((2,8),repeat=5):
                chunks = [before[:3],*(h[-n:] for h,n in zip(chosen,sizes,strict=True)),after[:6]]
                labels = [q for q,part in zip((0,1,2,3,4,5,0),chunks,strict=True) for x in part]
                lane = [x for part in chunks for x in part]
                lines = [other[:len(lane)],other[:len(lane)]]
                lines[target] = lane
                for schedule in ORDERS:
                    events = []
                    for i,(a,b1) in enumerate(order[:len(lane)]):
                        def registration(j):
                            return (None,*lines[j][i])
                        def callback(j):
                            return (j,None,lines[j][i][1])
                        if schedule!='serial' and i%2==int(schedule=='odd'):
                            events.extend((registration(a),registration(1-a),callback(b1),callback(1-b1)))
                        else:
                            events.extend((registration(a),callback(a),registration(1-a),callback(1-a)))
                    yield (src,rep,sizes,schedule),events,target,labels
                if smoke and sizes==(2,2,2,8,2):
                    break


def project(events,fit,offsets,mode):
    step,counts,models=fit
    old=Parallel(step,counts)
    filters=[Forward(model) for model in models]
    pred=[[],[]]
    for lane,op,code in events:
        if mode=='drop' and lane is not None and (len(pred[lane])+offsets[lane])%5==4:
            code=None
        base=old.feed(lane,op,code)
        got=[f.feed(lane,op,code) for f in filters]
        if lane is not None:
            masks=[base[1],base[-1],*(r[0] for r in got),got[-1][1]]
            weights=[[round(p*1e8) for p in r[2]] for r in got]
            pred[lane].append((masks,weights))
    old.finish()
    for f in filters:
        f.finish()
    return pred,old.overflow,[f.peak for f in filters]


def capture(smoke):
    rows=source_rows()
    fits={}
    for src in SOURCES:
        lines=[line for key,line in rows if key[0]!=src]
        models=[Transitions(lines,phase=phase,codes=codes)
                for codes,phase in product((False,True),repeat=2)]
        fits[src]=stepper(learn(lines)[-1]),Counts(lines),models
    records,pins=[],[]
    for key,events,_,_ in templates(rows,smoke):
        rng=Random('464c/'+str(key[:-1]))
        offsets=(rng.randrange(5),rng.randrange(5))
        pred={m:project(events,fits[key[0]],offsets,m) for m in MODES}
        pins.append(seal_digest((key,events,pred)))
        records.append((key,zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1)))
    require(len(pins)==(18 if smoke else 576))
    return records,pins,rows


def score(records,pins,rows,smoke):
    by=defaultdict(Counter)
    cal=defaultdict(Counter)
    size=defaultdict(Counter)
    for (saved,raw),pin,(key,events,target,labels) in zip(records,pins,templates(rows,smoke),strict=True):
        src,rep,lengths,order=key
        outs=json.loads(zlib.decompress(raw))
        require(key==saved and seal_digest((key,events,outs))==pin)
        for mode,(lanes,overflow,peak) in outs.items():
            run=f'{order}/{mode}'
            block=size[run]
            block.update(n=1,overflow=int(overflow))
            for name,n in zip(MODELS,peak,strict=True):
                block[name]=max(block[name],n)
            for i,lane in enumerate(lanes):
                require(len(lane)==len(labels))
                truth=labels if i==target else [0]*len(labels)
                for (_,weights),q in zip(lane,truth,strict=True):
                    for name,v in zip(MODELS,weights,strict=True):
                        tot=sum(v)
                        require(abs(tot-10**8)<=3)
                        err=round(1e6*sum((x/tot-(j==q))**2 for j,x in enumerate(v)))
                        high=100*max(v)>=95*tot
                        cal[f'{run}/{name}'].update(n=1,brier=err,high=int(high),
                                            wrong=int(high and v.index(max(v))!=q))
                for q,it in groupby(range(len(truth)),key=lambda t:truth[t]):
                    pos=list(it)
                    label='side' if i!=target else 'start' if q==0 and pos[0]==0 else 'q'+str(q)
                    bit=1<<q
                    groups=['all',src]
                    if label in ('q4','q5'):
                        groups.append('C'+str(lengths[2]))
                    for j,name in enumerate(METHODS):
                        masks=[lane[k][0][j] for k in pos]
                        h=sum(v==bit for v in masks)
                        e=sum(not v&bit for v in masks)
                        counts=dict(w=1,n=len(pos),first=int(masks[0]==bit),excluded=int(not masks[0]&bit),
                                    h=h,e=e,clean=int(h>0 and not e),any_e=int(e>0),
                                    twin_e=sum(not v&1 for v in masks),twin_h=sum(v==1 for v in masks))
                        for group in groups:
                            by[f'{group}/{run}/{name}/{label}'].update(counts)
    return dict(by=by,cal=cal,size=size)


def audit(doc,smoke=False):
    base=load('results464b.json')
    n=6 if smoke else 192
    for s,m in product(ORDERS,MODES):
        require(doc['size'][f'{s}/{m}']['n']==n)
        for name in METHODS:
            total=0
            for label in ('start','side',*(f'q{i}' for i in range(6))):
                k=f'{s}/{m}/{name}/{label}'
                t=doc['by']['all/'+k]
                total+=t['n']
                require(t['w']==n and t['h']+t['e']<=t['n'] and t['clean']+t['any_e']<=n)
                for groups in [SOURCES]+([('C2','C8')] if label in ('q4','q5') and not smoke else []):
                    require(all(v==sum(doc['by'][g+'/'+k][b] for g in groups) for b,v in t.items()))
                if not smoke and m=='full' and s!='odd' and name in ('chain','votes') and label.startswith('q'):
                    old=base['archive'][('serial' if s=='serial' else 'overlap')+f'/full/{name}/{label}']
                    require(all(old[b]==v for b,v in t.items()))
            if name in MODELS:
                require(doc['cal'][f'{s}/{m}/{name}']['n']==total)


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode = sys.argv[1]
    result = HERE/'results464c.json'
    if mode=='--audit':
        doc = load(result.name)
        require(doc['seal']==load('seal464c.json'))
        audit(doc)
        print('checked saved counts')
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal464c.json').exists())
    smoke = mode=='--smoke'
    records,pins,training = capture(smoke)
    if smoke:
        audit(score(records,pins,training,True),True)
        print('training shapes checked',len(records))
        return
    meta = dict(rules=list(METHODS),modes=list(MODES),replicates=REPLICATES)
    seal = commit(pins,meta,'seal464c.json') if mode=='--collect' else load('seal464c.json')
    require(seal['blocks']==len(records) and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records,pins,training,False))
    audit(doc)
    if mode=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print([doc['by'][f'all/odd/drop/{name}/q5']['clean'] for name in METHODS])


if __name__=='__main__':
    main()
