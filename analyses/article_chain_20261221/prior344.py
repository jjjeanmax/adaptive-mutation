"""One prior result before the opening, with no phase labels in the input."""
from collections import Counter, defaultdict
from pathlib import Path
import itertools
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import start344 as s
from start344 import g,r,m,H,check,ROOT

OUT=ROOT/'prior344.z'
SCORE=HERE/'scores344a.json'
KEYS=('missing','denied','granted')
NAMES=('blind','channel','service','cautious','strict','lost','lost_safe')


def pins():
    seal=json.loads((HERE/'seal344s.json').read_bytes())['sha256']
    check(H(s.OUT.read_bytes())==seal)
    return s.pins()|{'previous':seal, 'program':H(Path(__file__).read_bytes()),
                     'plan':H((HERE/'PLAN344A.md').read_bytes())}


def lines(row):
    last='missing'
    active=None
    for j,(op,status) in enumerate(row):
        if op=='C' and active is not None:
            yield j,active,active,False
        active=None
        if op=='O':
            if status==200:
                active=last
            last='granted' if status==200 else 'denied' if status is not None else 'missing'


def events(rec,i):
    seq=g.inputs(rec,i,'clean')
    tasks={}
    used=set()
    broken=set()
    for j,((at,q,*_),op) in enumerate(seq):
        if q.before not in tasks:
            if broken:
                break
            check(q.before not in used and len(tasks)<2)
            tasks[q.before]=('missing',None,None)
            used.add(q.before)
        last,site,opened=tasks[q.before]
        if op=='C' and opened is not None:
            prev,local,stamp=opened
            check(stamp<=at)
            yield j,prev,local,stamp==at
        grants,rep=next(seq)
        if q.before in broken:
            continue
        if op!='O':
            check(grants is None and rep[0].token==q.token and rep[0].after==q.before)
            tasks[q.before]=(last,site,None)
            continue
        proof=r.ingress.reconcile(q,grants)
        if proof is None:
            broken.add(q.before)
            tasks[q.before]=('missing',None,None)
            continue
        if not proof[1]:
            tasks[q.before]=('denied',q.service,None)
            continue
        new=proof[0].after
        check(new not in used)
        used.add(new)
        del tasks[q.before]
        entry=(last,last if site==q.service else 'missing',at)
        tasks[new]=('granted',q.service,entry)


def estimate(pair):
    a,b=pair
    totals=[x+y for x,y in zip(a,b,strict=True)]
    return (m._mask(totals)|m._leaders(a)|m._leaders(b)) if sum(totals)>=m.SUPPORT else m.ALL


def train():
    counts={k:[[0]*6 for _ in range(2)] for k in ('blind',)+KEYS}
    for i,row in enumerate(g.c.c.training()):
        for j,k,_,_ in lines((op,status) for op,status,_ in row):
            q=row[j][2]
            for z in ('blind',k):
                counts[z][int(i>=144)][q]+=1
    return counts,{k:estimate(v) for k,v in counts.items()}


def predict(table,feed):
    blind=table['blind']
    out=[]
    for j,k,local,tie in feed:
        safe=table[local] if local!='missing' else m.ALL
        out.append((j,k,local,tie,[blind,table[k],table[local],safe,
                                     m.ALL if tie else safe,blind,m.ALL]))
    return out


def capture():
    pin=pins()
    check(not OUT.exists())
    counts,table=train()
    rows=[]
    for name,row in s.old():
        rows.append((name,predict(table,lines((op,st) for op,st,_ in row))))
    for i,rec in enumerate(r.cap.a.ARCH.m.source(r.ROOT)):
        rows.append(('r08',predict(table,events(rec,i))))
    check(pins()==pin and len(rows)==564)
    with OUT.open('xb') as f:
        f.write(zlib.compress(json.dumps(dict(pins=pin,rows=rows,training=counts,table=table),
                                        sort_keys=True,separators=(',',':')).encode(),9))
    print(H(OUT.read_bytes()),len(rows))


def reference():
    from score294 import metadata
    for name,row in s.old():
        yield name,dict(primary=[x[2] for x in row])
    for _,_,_,labels in metadata(r.ROOT):
        yield 'r08',labels


def bound(hist):
    q0=sum(v[0] for v in hist.values())
    q3=sum(v[3] for v in hist.values())
    check(min(q0,q3)>0)
    oracle=sum(max(v[0],v[3]) for v in hist.values())
    passing=0
    best=0
    best_map=[]
    for codes in itertools.product((1,8,9),repeat=3):
        assigned=dict(zip(KEYS,codes,strict=True))
        hits=[]
        for q,n in [(0,q0),(3,q3)]:
            if 20*sum(v[q] for k,v in hist.items() if not (assigned[k]&(1<<q)))>n:
                break
            hits.append(sum(v[q] for k,v in hist.items() if assigned[k]==1<<q)/n)
        if len(hits)==2:
            passing+=min(hits)>=0.8
            if min(hits)>best or not best_map:
                best=min(hits)
                best_map=list(codes)
    return dict(n03=q0+q3,oracle=oracle,passing=passing,best_min=best,map=best_map)


def score(pin):
    check(H(OUT.read_bytes())==pin)
    doc=json.loads(zlib.decompress(OUT.read_bytes()))
    check(doc['pins']==pins())
    counts=defaultdict(Counter)
    tables=defaultdict(lambda:defaultdict(Counter))
    for (name,rows),(label,refs) in zip(doc['rows'],reference(),strict=True):
        check(label==name)
        for j,k,local,tie,mask in rows:
            for view,phases in refs.items():
                stem=name+'/'+view
                q=phases[j]
                for title,feature in [('channel',k),('service',local)]:
                    tables[stem+'/'+title][feature][q]+=1
                for title,ans in zip(NAMES,mask,strict=True):
                    c=counts[stem+'/'+title+'/q'+str(q)]
                    s.add(c,ans,q)
                    c['tie']+=tie
    limits={key:bound(hist) for key,hist in tables.items()}
    previous=json.loads((HERE/'scores344s.json').read_bytes())
    for key,hist in tables.items():
        name,view,_=key.split('/')
        x=previous['bounds'][name+'/'+view+'/all']
        for q in range(6):
            check(sum(v[q] for v in hist.values())==x.get('OC_q'+str(q),0))
    return dict(pin=pin,training=doc['training'],table=doc['table'],limits=limits,
                features=tables,counts=counts)


if __name__=='__main__':
    args=sys.argv[1:]
    if args==['--capture']:
        capture()
    else:
        check(len(args)>=2 and args[0]=='--score' and args[2:] in ([],['--write']))
        raw=(json.dumps(score(args[1]),sort_keys=True,indent=2)+'\n').encode()
        if args[2:]:
            with SCORE.open('xb') as f:
                f.write(raw)
        check(SCORE.read_bytes()==raw)
        print(H(raw))
