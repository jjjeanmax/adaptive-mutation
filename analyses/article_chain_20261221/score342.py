"""Only after a distinct seal. Count full records and matched pairs separately."""
from collections import defaultdict, Counter
from pathlib import Path
import json
import sys
import zlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture342 as m
from capture342 import HERE,check,H,DEST,d,ARMS


def score(pin):
    f=DEST.read_bytes()
    check(H(f)==pin and len(pin)==64)
    data=json.loads(zlib.decompress(f))
    check(data['pins']==m.pins())
    start=defaultdict(Counter)
    totals=defaultdict(Counter)
    passrate=defaultdict(Counter)
    pair=defaultdict(Counter)
    for (family,name,obs),(source,cell,group) in zip(data['rows'],m.batches(),strict=True):
        check((family,name)==(source,cell))
        root=family+'/'+name
        groups=[root]
        if '/nine/' in root:
            groups.append(family+'/nine')
        out=defaultdict(Counter)
        match=[]
        for text,(case,_) in zip(obs,group,strict=True):
            values=bytes.fromhex(text)
            if family=='pair':
                case=case[-1:]
            check(len(values)==len(case)*5 and all(1<=x<=63 for x in values))
            for j,(_,_,q) in enumerate(case):
                masks=values[5*j:5*j+5]
                if family=='pair':
                    match.append((q,masks))
                    continue
                bit=1<<q
                for arm,v in zip(ARMS,masks):
                    if j==0:
                        start[root+'/'+arm+'/'+str(q)].update(n=1,exact=int(v==bit),
                            excluded=int(not v&bit),uncertain=int(v.bit_count()>1))
                    g=out[arm,q]
                    g['n']+=1
                    g['exact']+=v==bit
                    g['excluded']+=not v&bit
                    g['uncertain']+=v.bit_count()>1
        if family=='pair':
            (q,a),(p,b)=sorted(match)
            check((q,p)==(0,3))
            for arm,x,y in zip(ARMS,a,b):
                pair[root+'/'+arm].update(n=1,same=int(x==y),both=int(x==1 and y==8),
                    excluded_normal=int(not x&1),excluded_training=int(not y&8),
                    correct_normal=int(x==1),correct_training=int(y==8))
            continue
        for arm in ARMS:
            rows={q:g for (k,q),g in out.items() if k==arm}
            passed={q:5*g['exact']>=4*g['n'] and 20*g['excluded']<=g['n'] for q,g in rows.items()}
            for label in groups:
                k=label+'/'+arm
                for q,g in rows.items():
                    totals[k+'/'+str(q)].update(g)
                passrate[k].update(records=1,present=int(all(passed.values())),
                    full=int(len(rows)==6),passed=int(len(rows)==6 and all(passed.values())),
                    routine=int(passed.get(0,False)),normal_present=int(0 in rows))
    check(len(data['rows'])==3060 and H(DEST.read_bytes())==pin)
    return dict(sha256=pin,keys=data['keys'],totals=totals,tests=passrate,pairs=pair,start=start)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(d.old.cap.t.verify_or_write(HERE/'scores342.json',score(sys.argv[1]),len(sys.argv)==3))
