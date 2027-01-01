"""Known-line replay. No raw lines leave memory. No current status at issue."""
from collections import Counter,defaultdict
from pathlib import Path
from random import Random
import json
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture464f import source_rows,examples,fragments,SOURCES,commit,load,require,seal_digest
from capture461c import archive,c
from phase_censor465 import Reader,Filter
from phase_retained462b import learn
from phase_projection462 import Prior
from phase_balance464d import Segment
from phase_preflight464e import Emissions,Observer

ARMS=('balance','retain','latent','counted','bridge','both')
MODES=('full','drop','thin','burst')


def build(training):
    return (Filter(training),Filter(training,bridge=True),Filter(training,latent=True),
            learn(training)[-1],Emissions(Segment(training),training))


def samples(rows,smoke):
    # The replay sees only a serial history per slot. Never feed source,
    # lane number, role, duration, current label or stage boundary as a feature.
    for (src,i,g,m),events,offsets,_,labels in examples(rows,smoke):
        if g=='fresh' and m=='full':
            for j in (0,1):
                line=[(u,k,s) for (a,u,k),s in zip(events,labels,strict=True) if a==j]
                yield ('old',src,i,j),offsets[j],line
    for src in SOURCES:
        b=fragments([line for key,line in rows if key[0]==src])
        for i in range(1 if smoke else 48):
            rng=Random(f'465/{src}/{i}/{smoke}')
            first,end,side=rng.sample(b[0],3)
            def window(a,n):
                j=rng.randrange(len(a)-n+1)
                return a[j:j+n]
            parts=[window(first,rng.randint(2,7))]
            for q in range(1,6):
                parts.append(window(rng.choice(b[q]),rng.randint(1,8)))
            parts.append(window(end,rng.randint(2,7)))
            active=[(u,k,s) for s,part in enumerate(parts) for u,k in part]
            routine=[(u,k,7) for u,k in window(side,len(active))]
            for j,line in enumerate(rng.sample([active,routine],2)):
                yield ('new',src,i,j),rng.randrange(5),line
    if not smoke:
        for key,row in archive(False,True):
            yield ('archive',*key),0,row


def missing(mode,i,offset):
    return ((mode=='thin' and (i+offset)%5==4) or
            (mode=='burst' and (i+offset)%20>=16))


def run(model,line,mode,offset,check):
    plain,bridge,latent,retained,exact=model
    base=Reader(plain)
    gap=Reader(plain)
    blind=Reader(latent)
    cross=Reader(bridge)
    extra=Reader(bridge)
    ref=Prior(retained)
    orig=Observer(exact) if check else None
    skip=0
    predictions=[]
    for i,(op,code) in enumerate(line):
        if missing(mode,i,offset):
            skip+=1
            predictions.append([63]*len(ARMS))
            continue
        masks=[base.begin(op)[0],ref.begin(op),blind.begin(op)[0],
               gap.begin(op,missing=skip)[0],cross.begin(op)[0],extra.begin(op,missing=skip)[0]]
        if orig:
            require(orig.begin(op)[0]==masks[0])
        predictions.append(masks)
        observed=None if mode=='drop' and (i+offset)%5==4 else code
        for f in (base,ref,blind,gap,cross,extra):
            f.finish(observed)
        if orig:
            orig.finish(observed)
        skip=0
    return predictions


def capture(smoke):
    for file in c.a.PINS:
        p=c.a.BASE/file
        require(p.drive.upper() in ('C:','F:') and c.safe(p).is_file())
    rows=source_rows()
    fits={s:build([r for k,r in rows if k[0]!=s]) for s in SOURCES}
    if not smoke:
        fits['archive']=build([r for k,r in rows])
    pins,records=[],[]
    for key,offset,example in samples(rows,smoke):
        group,src=key[:2]
        model=fits['archive' if group=='archive' else src]
        line=[(o,k) for o,k,_ in example]
        pred={m:run(model,line,m,offset,group!='archive') for m in MODES}
        pins.append(seal_digest((key,offset,line,pred)))
        records.append(pred)
    return rows,records,pins


def label(group,s):
    if group!='archive' and s==7:
        return 0,'side'
    if group!='archive' and s==0:
        return 0,'start'
    return s%6,'q'+str(s%6)


def evaluate(rows,records,pins,smoke):
    by=defaultdict(Counter)
    lines=defaultdict(Counter)
    for (key,offset,example),pred,pin in zip(samples(rows,smoke),records,pins,strict=True):
        group,src=key[:2]
        line=[(u,k) for u,k,s in example]
        require(pin==seal_digest((key,offset,line,pred)))
        for m in MODES:
            prev=None
            missed=False
            flags=[False]*len(ARMS)
            has_normal=False
            for i,((_,_,s),masks) in enumerate(zip(example,pred[m],strict=True)):
                q,lab=label(group,s)
                first=s!=prev
                has_normal|=q==0
                absent=missing(m,i,offset)
                after=missed and not absent
                prev=s
                missed=absent
                for j,(r,a) in enumerate(zip(ARMS,masks,strict=True)):
                    hit=a==1<<q
                    bad=not bool(a&1<<q)
                    require(1<=a<=63 and (not absent or a==63))
                    flags[j]|=q==0 and bad
                    row=by[f'{group}/{m}/{r}/{lab}']
                    row['n']+=1
                    row['h']+=hit
                    row['e']+=bad
                    row['hidden']+=absent
                    row['twin_e']+=not a&1
                    if first:
                        row['w']+=1
                        row['first']+=hit
                        row['excluded']+=bad
                        row['hidden_first']+=absent
                    if after:
                        row['after']+=1
                        row['after_h']+=hit
                        row['after_e']+=bad
                        if first:
                            row['follows']+=1
                            row['restored']+=hit
                            row['wrong']+=bad
            for r,flag in zip(ARMS,flags,strict=True):
                lines[f'{group}/{m}/{r}'].update(n=1,active=bool(line),normal=has_normal,errors=flag)
    return dict(by=by,lines=lines)


def collisions(rows,records,smoke):
    # At full recovery retain the same dropout markers, so the information
    # sets are nested. The comparison does not accidentally change offsets.
    bins=defaultdict(Counter)
    firsts=defaultdict(Counter)
    for (key,offset,example),pred in zip(samples(rows,smoke),records,strict=True):
        group,src=key[:2]
        if group=='archive':
            continue
        for m in ('full','drop'):
            prev=None
            past=()
            for i,(op,k,s) in enumerate(example):
                q,lab=label(group,s)
                views={'one':past[-1:],'two':past[-2:],'prefix':past,
                       'kinds':tuple(u for u,c in past)}
                if m=='drop':
                    views['restore']=tuple((u,code,c is None) for (u,c),(_,code,_) in zip(past,example))
                for view,h in views.items():
                    tag=f'{group}/{m}/{view}'
                    key_id=(src,h,op)
                    bins[tag,key_id][q]+=1
                    if prev!=s:
                        firsts[tag,key_id][lab,q,pred[m][i][0]]+=1
                past+=((op,None if m=='drop' and (i+offset)%5==4 else k),)
                prev=s
    totals=defaultdict(Counter)
    first=defaultdict(Counter)
    for (tag,k),counts in bins.items():
        ambiguous=len(counts)>1
        n=counts.total()
        totals[tag].update(n=n,keys=1,mixed=int(ambiguous),unclear=n*ambiguous,
                           unavoidable=n-max(counts.values()))
        for (lab,q,mask),w in firsts[tag,k].items():
            same=mask==1<<q
            bad=not mask&1<<q
            first[tag+'/'+lab].update(n=w,overlap=w*ambiguous,h=w*same,e=w*bad,
                                     mixed_h=w*same*ambiguous,mixed_e=w*bad*ambiguous)
    return dict(cells=totals,firsts=first)


def audit(doc,smoke=False):
    for k,r in doc['by'].items():
        g,m,name,lab=k.split('/')
        require(r['h']+r['e']+r['hidden']<=r['n'])
        require(r.get('first',0)+r.get('excluded',0)+r.get('hidden_first',0)<=r.get('w',0))
        require(r.get('restored',0)+r.get('wrong',0)<=r.get('follows',0)<=r.get('w',0))
        if lab in ('start','side','q0'):
            require(r['e']==r['twin_e'])
        else:
            require(r['h']<=r['twin_e'])
        if m in ('full','drop') and name in ('counted','both'):
            require(r==doc['by']['/'.join([g,m,{'counted':'balance','both':'bridge'}[name],lab])])
    for g in ('old','new'):
        for m in ('full','drop'):
            for j in ('unavoidable','unclear'):
                a,b,c,d=(doc['cells'][g+'/'+m+'/'+view][j] for view in ('one','two','prefix','kinds'))
                require(a>=b>=c and d>=c)
                if m=='drop':
                    require(doc['cells'][g+'/drop/restore'][j]<=c)
        if smoke:
            continue
        for m in ('full','drop'):
            for q in ['start','side']+[f'q{i}' for i in range(6)]:
                ref=doc['by'][f'{g}/{m}/balance/{q}']
                require(ref['w']==96)
                if g=='old':
                    saved=load('results464f.json')['by'][f'all/fresh/{m}/balance/{q}']
                    require(all(saved[v]==ref[v] for v in ('n','h','e','first','excluded')))
    if not smoke:
        for m in MODES:
            for name in ARMS:
                require(doc['lines'][f'archive/{m}/{name}']['n']==648)
                require(sum(doc['by'][f'archive/{m}/{name}/q{i}']['n'] for i in range(6))==231656)
        for m,h,e in [('full',230881,278),('drop',230896,307)]:
            tot=sum((Counter(doc['by'][f'archive/{m}/retain/q{i}']) for i in range(6)),Counter())
            require((tot['h'],tot['e'])==(h,e))


def main():
    require(sys.argv[1:] in (['--verify'],['--collect'],['--audit'],['--smoke']))
    mode=sys.argv[1]
    result=HERE/'results465.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load('seal465.json'))
        audit(saved)
        return
    create=mode=='--collect'
    smoke=mode=='--smoke'
    if create:
        require(not result.exists() and not (HERE/'seal465.json').exists())
    rows,records,pins=capture(smoke)
    seal={}
    if not smoke:
        meta=dict(rules=list(ARMS),modes=list(MODES))
        seal=commit(pins,meta,'seal465.json') if create else load('seal465.json')
        require(seal['blocks']==len(records)==1032 and seal['observations']==seal_digest(pins))
    doc=dict(seal=seal,**evaluate(rows,records,pins,smoke),**collisions(rows,records,smoke))
    audit(doc,smoke)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print(doc['by']['new/full/bridge/q5'])


if __name__=='__main__':
    main()
