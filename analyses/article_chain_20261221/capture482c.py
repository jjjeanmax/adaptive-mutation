"""Two decisions with equal evidence. No simulation of actual delivery time."""
from collections import Counter,defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture482a import trained,material,require,seal_digest,commit,load,sources,early
from capture470 import series
from capture481a import join
from phase_hierarchy482c import TwoLevel,History,RULES

MODES=('none','value')
REF={'phase':'base','direct':'plain'}
LIMIT=1_000_000_000


def predict(m,line):
    h=History()
    results=[]
    for op,k in line:
        key=m.model.question(h,op,'value')
        bit=None if key is None or k is None else k==key
        answers=[]
        for a,b in ((None,None),(key,bit)):
            masks,p=m.predict(h,op,a,b)
            answers.append([list(masks),round(p*LIMIT)])
        results.append(answers)
        h=m.model.append(h,op)
    return results


def capture(smoke):
    lines=[line for k,line in sources()]
    p=sum(q==0 for l in lines for o,k,q in l)/sum(map(len,lines))
    model=TwoLevel(trained(),lines)
    records,pins=[],[]
    for src,public,raw,stop in material(smoke):
        pred=[predict(model,line) for line in public]
        pins.append(seal_digest((src,public,pred)))
        records.append((src,public,raw,zlib.compress(json.dumps(pred).encode(),1)))
    require(len(pins)==(3 if smoke else 324))
    return records,pins,round(p*LIMIT)


def groups(smoke):
    keys={}
    for key,row,lines in series(smoke):
        group=key[0],row['family']
        yield keys.setdefault(group,len(keys)),row['mode'],key[0],[(x['time_s'],x['state'])
              for x in row['truth'] if x['time_s']<row['observation_end_s']]


def score(records,pins,p0,smoke):
    by,entry,pairs,bins,blocks,against=(defaultdict(Counter) for _ in range(6))
    families=defaultdict(Counter)
    for (src,public,raw,packed),pin,info in zip(records,pins,groups(smoke),strict=True):
        family,mode,name,stages=info
        require(stages==raw[0] and name==src)
        families[family][mode]+=1
        pred=json.loads(zlib.decompress(packed))
        require(seal_digest((src,public,pred))==pin)
        scratch=defaultdict(Counter)

        def count(view,q,position,other=None):
            table={'by':by,'entry':entry,'paired':pairs}[view]
            for i,ch in enumerate(MODES):
                if position is None:
                    for m in RULES:
                        table[f'{src}/{ch}/{m}/q{q}'].update(n=1,empty=1)
                    continue
                masks,prob=position[i]
                if view!='paired':
                    target=LIMIT*int(q==0)
                    decile=min(9,prob*10//LIMIT)
                    bins[f'{src}/{ch}/{view}/{decile}'].update(
                         n=1,normal=int(q==0),forecast=prob,
                         error=(prob-target)**2,constant=(p0-target)**2)
                rows={}
                for j,(m,v) in enumerate(zip(RULES,masks,strict=True)):
                    u=other[i][0][j] if other is not None else 1
                    h=int(v==1<<q and u==1)
                    e=int(not (v&(1<<q) and u&1))
                    table[f'{src}/{ch}/{m}/q{q}'].update(n=1,h=h,e=e)
                    rows[m]=h,e
                for m,r in (('two','direct'),('two','counts'),('counts','direct'),('veto','direct')):
                    u,v=rows[m]
                    a,b=rows[r]
                    spec=f'{src}/{ch}/{view}/{m}-{r}'
                    against[f'{spec}/q{q}'].update(n=1,gain=int(u>a),loss=int(u<a),
                                                 fixed=int(v<b),harm=int(v>b))
                    scratch[spec].update(n=1,h=u-a,e=v-b)
        for out,seq in zip(pred,raw[1],strict=True):
            for pos,(_,q) in zip(out,seq,strict=True):
                count('by',q,pos)
        for q,i in early(raw):
            count('entry',q,None if i is None else pred[1][i])
        if src=='r06':
            lines=[''.join(o for o,k in seq) for seq in public]
            for q,i,kind,j in join(lines,raw)[0]:
                if kind=='prior':
                    count('paired',q,pred[1][i],pred[0][j])
        for spec,x in scratch.items():
            blocks[spec,family].update(x)
    if not smoke:
        require(len(families)==162 and all(x==dict(mutated=1,static=1) for x in families.values()))
    grouped=defaultdict(Counter)
    for (spec,f),x in blocks.items():
        v=grouped[spec]
        v.update(families=1,better=int(x['h']>0),worse=int(x['h']<0),
                 more_errors=int(x['e']>0),fewer_errors=int(x['e']<0),
                 h=x['h'],e=x['e'],n=x['n'])
        v['peak_gain']=max(v['peak_gain'],x['h'])
        v['peak_loss']=max(v['peak_loss'],-x['h'])
    return dict(by=by,entry=entry,paired=pairs,bins=bins,blocks=grouped,against=against)


def audit(d):
    ref=load('results482a.json')
    old=load('results482b.json')
    require(d['seal']['rules']==list(RULES) and d['seal']['blocks']==324)
    for view in ('entry','by','paired'):
        for k,r in d[view].items():
            src,ch,m,q=k.split('/')
            require(r.get('h',0)+r.get('e',0)+r.get('empty',0)<=r['n'])
            if m in REF:
                a=REF[m] if ch=='none' else 'value_'+m
                b=old['paired'][f'full/{a}/{q}'] if view=='paired' else ref[view][f'{src}/{a}/{q}']
                require(all(b.get(f,0)==r.get(f,0) for f in ('n','h','e','empty')))
    for k,row in d['against'].items():
        src,ch,v,cmp,q=k.split('/')
        a,b=[Counter(d[v][f'{src}/{ch}/{m}/{q}']) for m in cmp.split('-')]
        require(a['h']-b['h']==row['gain']-row['loss'] and
                a['e']-b['e']==row['harm']-row['fixed'] and
                a['n']-a['empty']==row['n']==b['n']-b['empty'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results482c.json'
    name='seal482c.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    if mode=='--audit':
        audit(load(result.name))
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    records,pins,p0=capture(smoke)
    if smoke:
        score(records,pins,p0,smoke)
        print('Technical check',len(pins))
        return
    seal=commit(pins,dict(rules=list(RULES),p0=p0),name) if create else load(name)
    require(seal['observations']==seal_digest(pins) and seal['p0']==p0)
    doc=dict(seal=seal,**score(records,pins,p0,smoke))
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print('482c predictions, paired outcomes, family and probability totals matched')


if __name__=='__main__':
    main()
