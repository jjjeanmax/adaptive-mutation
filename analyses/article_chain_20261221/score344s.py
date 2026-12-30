"""Only after a distinct freeze. Reference joins and indistinguishability counts."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import start344 as s
from start344 import g,r,ARMS,H,HERE,check,OUT

DEST=HERE/'scores344s.json'


def add(t,ans,q):
    check(1<=ans<=63 and 0<=q<6)
    t.update(n=1,exact=int(ans==1<<q),excluded=int(not ans & (1<<q)),
             multiple=int(ans.bit_count()>1))


def cases():
    from score294 import metadata
    for name,row in s.old():
        yield name,row,{'primary':[q for _,_,q in row]}
    for i,(rec,(_,_,_,labels)) in enumerate(zip(r.cap.a.ARCH.m.source(r.ROOT),
                                                metadata(r.ROOT),strict=True)):
        for row in s.archive(rec,i,'clean'):
            yield 'r08',row,{k:[v[j] for _,_,j in row] for k,v in labels.items()}


def windows(row):
    seen=False
    for j,(op,st,_) in enumerate(row):
        if op!='O':
            continue
        if st==200:
            length=0
            for u,status,_ in row[j+1:j+1+s.m.DEPTH]:
                if u=='O':
                    break
                length+=1
                if status!=200:
                    break
            yield j,length,'later' if seen else 'first'
        seen=True


def score(pin):
    check(H(OUT.read_bytes())==pin)
    doc=json.loads(zlib.decompress(OUT.read_bytes()))
    check(doc['pins']==s.pins())
    prior=json.loads(zlib.decompress(g.OUT.read_bytes()))
    model,table,stats=s.train()
    counts=defaultdict(Counter)
    for sample,text in zip(doc['routine'],prior['routine'],strict=True):
        for ans,a in zip(sample,bytes.fromhex(text)[1::4],strict=True):
            check(ans[0]==a and (ans[2]&a)==a)
            for x,arm in zip(ans,ARMS,strict=True):
                add(counts['routine/'+arm],x,0)
    distinct=defaultdict(lambda:defaultdict(Counter))
    starts=Counter()
    opportunities=Counter()
    for (name,row,labels),(key,first,parts) in zip(cases(),doc['results'],strict=True):
        check(name==key and (row[0][0] if row else '')==first)
        starts[(name+'/'+first) if first else (name+'/empty')]+=1
        for (j,n,group),(offset,masks) in zip(windows(row),parts,strict=True):
            check(j==offset and len(masks)==n)
            opportunities[name+'/'+group]+=1
            prefix='O'
            for k,answers in enumerate(masks,j+1):
                prefix+=row[k][0]
                check(answers[2]&answers[0]==answers[0])
                for view,truth in labels.items():
                    q=truth[k]
                    for typ in (group,'all'):
                        key='/'.join((name,view,typ))
                        distinct[key][prefix][q]+=1
                        for t,arm in zip(answers,ARMS,strict=True):
                            num=counts[key+'/'+arm+'/q'+str(q)]
                            add(num,t,q)
                            num['added_exclusions']+=int(bool(answers[0]&(1<<q)) and not t&(1<<q))
                            add(counts[key+'/'+arm],t,q)
    bounds=defaultdict(Counter)
    for key,by in distinct.items():
        for prefix,item in by.items():
            n=sum(item.values())
            bounds[key].update(n=n,unique_strings=1,conflict=int(len(item)>1),
                               mixed_examples=n*int(len(item)>1),oracle=max(item.values()),
                               both03=int(0 in item and 3 in item),
                               min_errors03=min(item[0],item[3]))
            if prefix=='OC':
                for q,v in item.items():
                    bounds[key]['OC_q'+str(q)]+=v
    check(counts['routine/original']['excluded']==200 and s.pins()==doc['pins'])
    return dict(pin=pin,counts=counts,fragments=opportunities,starts=starts,
                r08_all_starts=doc['starts'],bounds=bounds,
                training={'/'.join(k):v for k,v in stats.items()})


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    raw=(json.dumps(score(sys.argv[1]),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[2:]:
        with DEST.open('xb') as f:
            f.write(raw)
    check(DEST.read_bytes()==raw)
    print(H(raw))
