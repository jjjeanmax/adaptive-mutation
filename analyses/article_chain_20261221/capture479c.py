"""On-demand recovery of one property of a *past* observation. Offline only."""
from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import islice
from pathlib import Path
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture476 import models, require, commit, seal_digest, load, sources
from capture476d import Gap, cases, series, read_archive, reference, ARMS, LANES, passive
from phase_probe479c import Probe

RULES=('full','defer','union','success','conflict','ask','sparse')
MODES=('fifth','burst','none')


def streams(smoke):
    for key,row,lines in series(smoke):
        stages,items=cases(row,lines)
        yield key[0],[[(op,k) for op,k,_ in line] for line,_ in items],(stages,[ts for _,ts in items])
    if not smoke:
        for record in read_archive():
            s=passive(record)
            yield 'r08b',[[(op,k) for a,op,k in s if a==lane] for lane in LANES],record


def lost(m,i):
    return m=='none' or (m=='burst' and i%20<4) or (m=='fifth' and i%5==0)


def replay(model,old,line,m):
    ref=old.start('carry')
    defer=old.start('defer')
    states=[model.start(r) for r in RULES[2:]]
    prior=None
    seen=0
    buf=bytearray()
    for i,(op,code) in enumerate(line):
        exact=ref.begin(op)
        buf.extend((exact,0,defer.begin(op),0))
        for cursor in states:
            key=cursor.question(op)
            reply=None
            requested=0
            if key is not None:
                require(prior is not None and lost(m,i-1))
                requested=1
                if cursor.mode=='sparse':
                    seen+=1
                if cursor.mode=='sparse' and seen%5==0:
                    requested=2
                else:
                    reply=(prior==key)
            mask=cursor.begin(op,reply)
            require(exact & mask == exact)
            buf.extend((mask,requested))
        prior=code
        public=None if lost(m,i) else code
        ref.finish(code)
        defer.finish(public)
        for cursor in states:
            cursor.finish(public)
    return buf.hex()


def capture(smoke):
    tables=models()
    old=Gap(tables[0],tables[1],[line for _,line in sources()])
    model=Probe(tables[1])
    rows,pins=[],[]
    for name,lines,_ in streams(smoke):
        pred={m:[replay(model,old,line,m) for line in lines] for m in MODES}
        pins.append(seal_digest((name,lines,pred)))
        rows.append(zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1))
    require(len(rows)==(3 if smoke else 336))
    return rows,pins


def score(rows,pins,smoke):
    stats,entry,session=(defaultdict(Counter) for _ in range(3))
    width=2*len(RULES)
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
                group=[f'{name}/{mode}/{rule}' for rule in RULES]
                dest=[[stats[f'{g}/q{q}'] for g in group] for q in range(6)]
                errors=[0]*len(group)
                for idx,(data,truth) in enumerate(zip(pred[mode],facts,strict=True)):
                    buf=bytes.fromhex(data)
                    require(len(buf)==len(truth)*width)
                    for j,q in enumerate(truth):
                        goal=1<<q
                        old=j*width
                        exact=buf[old]
                        base=buf[old+2]
                        change=j>0 and truth[j-1]!=q
                        for r,y in enumerate(dest[q]):
                            k=old+2*r
                            mask=buf[k]
                            ask=buf[k+1]
                            h=mask==goal
                            e=not mask&goal
                            y['n']+=1
                            y['h']+=h
                            y['e']+=e
                            y['same']+=mask==exact
                            y['ask']+=ask!=0
                            y['lost']+=ask==2
                            errors[r]+=e
                            if change:
                                y['changes']+=1
                                y['ch']+=h
                                y['ce']+=e
                            if base!=mask:
                                y['gain']+=h
                                y['drop']+=base==goal
                                y['harm']+=e and bool(base&goal)
                                y['fixed']+=not base&goal and not e
                    if idx==1 and src!='r08b':
                        for j,(start,q) in enumerate(stages[1:],1):
                            pos=first.get(j)
                            for r,g in enumerate(group):
                                y=entry[f'{g}/q{q}']
                                y['n']+=1
                                if pos is None:
                                    continue
                                mask=buf[pos*width+2*r]
                                y['seen']+=1
                                y['h']+=mask==1<<q
                                y['e']+=not mask&1<<q
                                if items[1][pos][0]<start+.250:
                                    y['before']+=1
                                    y['h250']+=mask==1<<q
                                    y['e250']+=not mask&1<<q
                for r,g in enumerate(group):
                    session[g].update(n=1,errors=int(errors[r]>0))
    return dict(by={k:y for k,y in stats.items() if y},entry=entry,sessions=session)


def audit(doc,smoke=False):
    for name,row in doc['by'].items():
        src,m,r,q=name.split('/')
        ref=doc['by'][f'{src}/{m}/full/{q}']
        base=doc['by'][f'{src}/{m}/defer/{q}']
        require(row['n']==base['n'] and row['h']+row['e']<=row['n'])
        require(row['h']-base['h']==row.get('gain',0)-row.get('drop',0))
        require(row['e']-base['e']==row.get('harm',0)-row.get('fixed',0))
        if r!='defer':
            require(row['h']<=ref['h'] and row['e']<=ref['e'])
    if smoke:
        return
    prev=load('results476d.json')
    for name,row in doc['by'].items():
        src,m,r,q=name.split('/')
        old='full/carry' if r=='full' else ('drop0' if m=='fifth' else m)+'/defer'
        if r=='full' or r=='defer' and m!='burst':
            x=prev['by'][f'{src}/{old}/{q}']
            require(all(x[k]==row[k] for k in ('n','h','e')))
    for m in MODES:
        for r in RULES:
            def total(key):
                return sum(y['n'] for k,y in doc[key].items()
                           if k.split('/')[1:3]==[m,r] and not k.startswith('r08'))
            require((total('by'),total('entry'),total('sessions'))==(231656,3599,324))


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results479c.json'
    mode = sys.argv[1]
    create, smoke = mode=='--collect', mode=='--smoke'
    name = 'seal479c.json'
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
    print('479c rechecked all 336 sessions.')


if __name__=='__main__':
    main()
