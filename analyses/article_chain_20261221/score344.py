"""Only after a distinct freeze. All double-label joins share the same bytes."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture344 as g
from capture344 import H,check,OUT,HERE,v,r,c,ARMS

DEST=HERE/'scores344.json'
HISTORY=('full','loss4','lost')


def passes(row):
    return 5*row['exact']>=4*row['n'] and 20*row['excluded']<=row['n']


def add(t,mask,phase,known,union):
    check(1<=mask<=63 and 0<=phase<6)
    bit=1<<phase
    t['n']+=1
    t['exact']+=mask==bit
    t['excluded']+=not(mask&bit)
    t['unknown']+=mask.bit_count()>1
    t['new_full']+=bool(known&bit) and not(mask&bit)
    t['new_union']+=bool(union&bit) and not(mask&bit)
    t['gained']+=mask==bit and union!=bit
    t['lost']+=mask!=bit and union==bit


def old(data,reference):
    counts=defaultdict(Counter)
    tests=defaultdict(Counter)
    twins=defaultdict(Counter)
    archive=[row for row in reference['rows'] if row[0] in ('old','pair')]
    check(len(archive)==660)
    for (a,b,packets),(family,name,group),prior in zip(data, g.batches(), archive,strict=True):
        check((a,b)==(family,name)==tuple(prior[:2]))
        joint=defaultdict(Counter)
        matched=[]
        for text,(case,_),frozen in zip(packets,group,prior[2],strict=True):
            raw=bytes.fromhex(text)
            check(raw[::6]==bytes.fromhex(frozen)[1::5])
            if family=='pair':
                check(len(raw)==6)
                matched.append((case[-1][2],raw))
                continue
            check(len(raw)==6*len(case))
            for j,(_,_,q) in enumerate(case):
                x=raw[6*j:6*j+6]
                for k,mask in enumerate(x):
                    check(not(k%2==0 and x[0]&mask!=x[0]))
                    add(joint[k,q],mask,q,x[0],x[k//2*2])
        if family=='pair':
            (q,l),(other,h)=sorted(matched)
            check((q,other)==(0,3))
            for k,(x,y) in enumerate(zip(l,h,strict=True)):
                key=b+'/'+HISTORY[k//2]+'/'+ARMS[k%2]
                twins[key].update(n=1,same=x==y,both=x==1 and y==8,
                                   drop0=not x&1,drop3=not y&8)
            continue
        for k in range(6):
            key=b+'/'+HISTORY[k//2]+'/'+ARMS[k%2]
            rows={q:s for (idx,q),s in joint.items() if idx==k}
            ok=all(passes(s) for s in rows.values())
            tests[key].update(n=1,present=ok,full=len(rows)==6,passed=len(rows)==6 and ok)
            for q,row in rows.items():
                counts[key+'/'+str(q)].update(row)
                counts[key].update(row)
    return dict(counts=counts,gates=tests,twins=twins)


def archive(data,reference,ctrl):
    from score294 import metadata
    refs=list(metadata(r.ROOT))
    check(len(data)==len(refs)==12 and ctrl['names'][1]=='complete')
    counts=defaultdict(Counter)
    tests=defaultdict(Counter)
    pairs=defaultdict(Counter)
    for j,mode in enumerate(r.cap.MODES):
        ok=Counter()
        for i,(record,(items,edges,_,labels)) in enumerate(zip(data,refs,strict=True)):
            prior=bytes.fromhex(reference['r08'][i][1])[::8]
            check(len(prior)==len(items) and len(record)==49)
            raw=bytes.fromhex(record[j])
            check(len(raw)==4*len(items) and (j!=0 or raw[::4]==prior))
            check(all((x&y)==x for x,y in zip(prior,raw[::4],strict=True)))
            base=v.c.unpack(ctrl['records'][str(i)+'/'+mode])[1::5]
            for arm,col in [(k,raw[idx::4]) for idx,k in enumerate(ARMS)]+[('326c',base)]:
                for view in ('primary','ordered'):
                    key=view+'/'+arm
                    six=[Counter() for q in range(6)]
                    for p,(x,q) in enumerate(zip(col,labels[view],strict=True)):
                        add(six[q],x,q,prior[p],raw[4*p])
                        six[q]['positive_exact']+=x==1<<q and items[p][0]<items[p][1]
                    for q,row in enumerate(six):
                        if not row:
                            continue
                        counts[key+'/'+str(q)].update(row)
                        counts[key].update(row)
                        if j==0:
                            counts[key+'/full_input'].update(row)
                    if i in r.cap.FULL:
                        check(all(six))
                        ok[key]+=all(map(passes,six))
                        for q,row in enumerate(six):
                            tests[key]['failed_q'+str(q)]+=not passes(row)
                    for q,x,y,_ in edges:
                        check(labels[view][x]==0 and labels[view][y]==q)
                        exact=col[x]==1 and col[y]==1<<q
                        positive=all(items[s][0]<items[s][1] for s in (x,y))
                        for label in (key,key+'/'+str(q)):
                            pairs[label].update(n=1,exact=exact,positive=positive,
                                positive_exact=positive and exact,clean=j==0,clean_exact=j==0 and exact)
        for k,n in ok.items():
            tests[k].update(records=n,modes=n==4,clean=n if j==0 else 0)
    for name in tests:
        check(counts[name]['n']==298312 and pairs[name]['n']==49*524
            and pairs[name+'/3']['n']==147 and tests[name]['clean']<=4)
    check(counts['primary/326c']['exact']==281906 and pairs['primary/326c/3']['exact']==46)
    return dict(counts=counts,gates=tests,pairs=pairs)


def score(pin):
    check(H(OUT.read_bytes())==pin)
    doc=json.loads(zlib.decompress(OUT.read_bytes()))
    check(g.pins()==doc['pins'])
    reference=json.loads(zlib.decompress(c.DEST.read_bytes()))
    check(reference['pins']==c.pins())
    prior=json.loads(v.DEST.read_bytes())
    controls=defaultdict(Counter)
    for text,prev in zip(doc['routine'],prior['controls']['opened'],strict=True):
        row=bytes.fromhex(text)
        check(len(row)==20)
        for j in range(5):
            for k,x in enumerate((*row[4*j:4*j+4],prev[j][1])):
                add(controls[(ARMS+('326c',))[k]],x,0,row[4*j],row[4*j])
    check(controls['326c']['n']==2250 and controls['326c']['excluded']==1)
    results=dict(pin=pin,old=old(doc['older'],reference),routine=controls,
                 r08=archive(doc['records'],reference,prior))
    check(H(OUT.read_bytes())==pin)
    return results


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    raw=(json.dumps(score(sys.argv[1]),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[2:]:
        with DEST.open('xb') as f:
            f.write(raw)
    check(DEST.read_bytes()==raw)
    print(H(raw))
