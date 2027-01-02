"""Paired replay of the exact 479c observations. No fresh cohort."""
from collections import Counter, defaultdict
from bisect import bisect_right
from pathlib import Path
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture479c as pilot
from capture479c import (models,require,commit,seal_digest,load,sources,Gap,Probe,
                        streams,lost,MODES,reference,ARMS,LANES)
from phase_consensus479d import Consensus

RULES=pilot.RULES


def replay(model,old,line,m):
    ref=old.start('carry')
    defer=old.start('defer')
    states=[Consensus(old,model,r) for r in RULES[2:]]
    prior=None
    seen=0
    buf,original=bytearray(),bytearray()
    for i,(op,code) in enumerate(line):
        exact=ref.begin(op)
        base=defer.begin(op)
        for out in (buf,original):
            out.extend((exact,0,base,0))
        for cursor in states:
            key=cursor.question(op)
            reply=None
            requested=0
            if key is not None:
                require(prior is not None and lost(m,i-1))
                requested=1
                if cursor.probe.mode=='sparse':
                    seen+=1
                if cursor.probe.mode=='sparse' and seen%5==0:
                    requested=2
                else:
                    reply=(prior==key)
            mask=cursor.begin(op,reply)
            prev,supported=cursor.last
            require(prev==base and supported&exact==exact)
            require(mask==base or mask==exact and supported==mask)
            original.extend((supported,requested))
            buf.extend((mask,requested,int(cursor.unresolved())))
        prior=code
        public=None if lost(m,i) else code
        ref.finish(code)
        defer.finish(public)
        for cursor in states:
            cursor.finish(public)
    return buf.hex(),original.hex()


def capture(smoke):
    tables=models()
    old=Gap(tables[0],tables[1],[line for _,line in sources()])
    model=Probe(tables[1])
    rows,pins,before=[],[],[]
    for name,lines,_ in streams(smoke):
        pred,original={},{}
        for m in MODES:
            pairs=[replay(model,old,line,m) for line in lines]
            pred[m]=[a for a,_ in pairs]
            original[m]=[b for _,b in pairs]
        before.append(seal_digest((name,lines,original)))
        pins.append(seal_digest((name,lines,pred)))
        rows.append(zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1))
    require(len(rows)==(3 if smoke else 336))
    require(smoke or seal_digest(before)==load('seal479c.json')['observations'])
    return rows,pins


def score(rows,pins,smoke):
    by,entry,sessions,details = (defaultdict(Counter) for _ in range(4))
    width=4+3*(len(RULES)-2)
    for blob,pin,(src,lines,raw) in zip(rows,pins,streams(smoke),strict=True):
        pred=json.loads(zlib.decompress(blob))
        require(pin==seal_digest((src,lines,pred)))
        if src=='r08b':
            require(len(list(reference(raw)))==sum(map(len,lines)))
            labels={src+'_'+name:[[x[pos] for x in raw['q'] if x[3]==lane]
                                 for lane in LANES] for name,pos in ARMS.items()}
        else:
            stages,items=raw
            labels={src:[[q for _,q in times] for times in items]}
            starts=[t for t,q in stages]
            first={}
            for j,(t,q) in enumerate(items[1]):
                b=bisect_right(starts,t)-1
                require(b>=0 and stages[b][1]==q)
                first.setdefault(b,j)
        for name,facts in labels.items():
            for mode in MODES:
                group=[f'{name}/{mode}/{rule}' for rule in RULES[2:]]
                dest=[[by[f'{g}/q{q}'] for g in group] for q in range(6)]
                errors=[0]*len(group)
                fixed=[0]*len(group)
                harmed=[0]*len(group)
                for idx,(data,truth) in enumerate(zip(pred[mode],facts,strict=True)):
                    buf=bytes.fromhex(data)
                    require(len(buf)==len(truth)*width)
                    for j,q in enumerate(truth):
                        goal=1<<q
                        old=j*width
                        base=buf[old+2]
                        require(base.bit_count()==1)
                        for r,y in enumerate(dest[q]):
                            k=old+4+3*r
                            mask=buf[k]
                            require(mask.bit_count()==1)
                            y['n']+=1
                            y['h']+=mask==goal
                            y['e']+=mask!=goal
                            y['unresolved']+=buf[k+2]
                            y['ask']+=buf[k+1]!=0
                            y['lost']+=buf[k+1]==2
                            errors[r]+=mask!=goal
                            if base!=mask:
                                y['changed']+=1
                                y['fixed']+=mask==goal
                                y['harm']+=base==goal
                                fixed[r]+=mask==goal
                                harmed[r]+=base==goal
                                if RULES[2+r]=='ask':
                                    details[f'{name}/{mode}/q{q}'][f'{base}>{mask}']+=1
                    if idx==1 and src!='r08b':
                        for j,(start,q) in enumerate(stages[1:],1):
                            pos=first.get(j)
                            for r,g in enumerate(group):
                                y=entry[f'{g}/q{q}']
                                y['n']+=1
                                if pos is None or items[1][pos][0]>=start+.250:
                                    continue
                                goal=1<<q
                                mask=buf[pos*width+4+3*r]
                                base=buf[pos*width+2]
                                y['before']+=1
                                y['h250']+=mask==goal
                                y['e250']+=mask!=goal
                                y['fixed']+=base!=goal and mask==goal
                                y['harm']+=base==goal and mask!=goal
                for r,g in enumerate(group):
                    sessions[g].update(n=1,errors=int(errors[r]>0),fixed=int(fixed[r]>0),
                                       harm=int(harmed[r]>0),worse=int(fixed[r]<harmed[r]))
    return dict(by={k:y for k,y in by.items() if y},entry=entry,sessions=sessions,details=details)


def audit(doc,smoke=False):
    if smoke:
        return
    old=load('results479c.json')
    for key,v in doc['by'].items():
        s,m,r,q=key.split('/')
        ref=old['by'][f'{s}/{m}/defer/{q}']
        query=old['by'][key]
        require(v['h']+v['e']==v['n']==ref['n'])
        require(v['ask']==query['ask'] and v['lost']==query['lost'])
        require(v['h']-ref['h']==v.get('fixed',0)-v.get('harm',0))
        require(v.get('fixed',0)==query.get('gain',0))
        require(v.get('harm',0)<=query.get('harm',0))
    for key,v in doc['entry'].items():
        s,m,r,q=key.split('/')
        ref=old['entry'][f'{s}/{m}/defer/{q}']
        require(v['n']==ref['n'] and v.get('before',0)==ref.get('before',0))
        require(v.get('h250',0)-ref.get('h250',0)==v.get('fixed',0)-v.get('harm',0))


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results479d.json'
    mode = sys.argv[1]
    create, smoke = mode=='--collect', mode=='--smoke'
    name = 'seal479d.json'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load(name))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    rows,pins = capture(smoke)
    seal = {}
    if not smoke:
        meta = dict(rules=list(RULES),modes=list(MODES))
        seal = commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(pins)==336)
        require(seal['observations']==seal_digest(pins))
        require(all(seal[k]==meta[k] for k in ('rules','modes')))
    doc = dict(seal=seal,**score(rows,pins,smoke))
    audit(doc,smoke)
    if smoke:
        print('Technical check',len(pins))
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved = load(result.name)
    audit(saved)
    require(saved['seal']==seal)
    require(saved==doc)
    print('479d rechecked all 336 sessions.')


if __name__=='__main__':
    main()
