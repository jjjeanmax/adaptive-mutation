"""Compare predictions only after sealing. Recheck all pool answers against 342."""
from collections import defaultdict, Counter
from pathlib import Path
import json
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import conflict342 as g
from conflict342 import c,r,H,check,DEST,HERE,ARMS


def inc(a,v,q):
    check(1<=v<=63 and type(q) is int and 0<=q<6)
    a.update(n=1,exact=int(v==1<<q),excluded=int(not v&(1<<q)),
             uncertain=int(v.bit_count()>1))


def score(pin):
    check(H(DEST.read_bytes())==pin)
    data=json.loads(zlib.decompress(DEST.read_bytes()))
    check(data['pins']==g.pins())
    check(H(c.DEST.read_bytes())==json.loads((HERE/'seal342.json').read_bytes())['sha256'])
    old=json.loads(zlib.decompress(c.DEST.read_bytes()))['rows']
    tests=defaultdict(Counter)
    totals=defaultdict(Counter)
    pairs=defaultdict(Counter)
    def finish(root,group):
        for arm in ARMS:
            key=root+'/'+arm
            phase={q:v for (a,q),v in group.items() if arm==a}
            ok=True
            for q,row in phase.items():
                totals[key+'/'+str(q)].update(row)
                good=5*row['exact']>=4*row['n'] and 20*row['excluded']<=row['n']
                if not good:
                    tests[key]['failed_q'+str(q)]+=1
                ok=ok and good
            tests[key].update(records=1,present=int(ok),full=int(len(phase)==6),
                              passed=int(ok and len(phase)==6))
    for j,((family,name,obs),(source,cell,group)) in enumerate(zip(data['rows'],g.batches(),strict=True)):
        check((family,name)==(source,cell))
        root=family+'/'+name
        if j<len(old):
            check([family,name]==old[j][:2] and all(bytes.fromhex(t)[::5]==bytes.fromhex(u)[1::5]
                  for t,u in zip(obs,old[j][2],strict=True)))
        results=defaultdict(Counter)
        match=[]
        for i,(text,(case,_)) in enumerate(zip(obs,group,strict=True)):
            values=bytes.fromhex(text)
            if family.endswith('pair'):
                check(len(values)==5)
                match.append((case[-1][2],values))
                continue
            check(len(values)==5*len(case))
            for n,(_,_,q) in enumerate(case):
                for a,v in zip(ARMS,values[5*n:5*n+5],strict=True):
                    inc(results[a,q],v,q)
                    if family=='old' and q==0:
                        inc(totals[root+'/'+a+'/line'+str(i)],v,q)
        if family.endswith('pair'):
            (q,a),(p,b)=sorted(match)
            check((q,p)==(0,3))
            for arm,x,y in zip(ARMS,a,b,strict=True):
                pairs[root+'/'+arm].update(n=1,same=int(x==y),both=int(x==1 and y==8),
                     excluded_normal=int(not x&1),excluded_training=int(not y&8))
        else:
            finish(root,results)
            if '/nine/' in root:
                finish(family+'/nine',results)
    from score294 import metadata
    check(r.digest(r.RAW)=='e5b771e6ff3bc66a671a2322428d7a287a60804cfa00de2d0321e0fbc029ace8')
    base=json.loads(zlib.decompress(r.RAW.read_bytes()))['records']
    for rec,prev,(_,_,_,views) in zip(data['r08'],base,metadata(r.ROOT),strict=True):
        check(rec[0]==prev)
        for label in ('ordered','primary'):
            for mode,name in enumerate(('registered','strict')):
                stats=defaultdict(Counter)
                for arm,string in zip(ARMS,rec,strict=True):
                    for y,q in zip(bytes.fromhex(string)[mode::8],views[label],strict=True):
                        inc(stats[arm,q],y,q)
                finish('r08/'+name+'/'+label,stats)
    check(len(old)==3060 and len(data['rows'])==3668 and H(DEST.read_bytes())==pin)
    return dict(sha256=pin,tests=tests,totals=totals,pairs=pairs)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(c.d.old.cap.t.verify_or_write(HERE/'conflict342.json',score(sys.argv[1]),len(sys.argv)==3))
