"""Independent arithmetic and time replay (no estimator import)."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
from pathlib import Path
from random import Random
from statistics import median
import json
import sys

HERE=Path(__file__).parent
OUT=HERE/'scores292u.json'


def check(ok):
    if not ok:
        raise ValueError('bad audit')


def sha(path):
    return sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()


def design():
    rng=Random(292)
    groups=list(product(('direct','relay','lost','neighbor'),(256,65536),(0,1),range(16)))
    rng.shuffle(groups)
    return [[*row,rng.randrange(2),rng.randrange(2),rng.randrange(2)] for row in groups]


def one(mode,n,index,task,part,dest,rows):
    check(len(rows)==3)
    for t,r in enumerate(rows):
        check(len(r)==(12 if t==1 else 6))
        s,b,u,e,value,truth=r[:6]
        check(0<=s<=b<=u<=e and value==n*(n+1)*(2*n+1)//6+part-1 and truth==dest)
    s,b,u,e,value,truth,peer,asked,seen,y,issued,sample=rows[1]
    check(peer==(-1 if mode=='relay' else dest) and s<=asked<=seen<=issued)
    check(rows[0][3]<=s and max(e,issued)<=rows[2][0])
    if mode in ('lost','relay'):
        check(sample is None)
    if sample:
        ix,who,seq,chunk,stamp=sample
        check(seq==part and chunk==204+part-1 and s>=0 and 0<=stamp<=seen)
        if mode=='direct':
            check((ix,who,stamp)==(index,task,u))
        else:
            check(mode=='neighbor' and who==task^1 and ix==index+(1 if not task%2 else -1))
    else:
        check(mode in ('lost','relay') or seen-s>=250_000_000)
    verified=bool(sample) and sample[:3]==[index,task,part] and 0<sample[4]<seen
    check(y==(dest if verified else -1))
    correct=y==truth
    timely=correct and u<issued<e and issued-s<=250_000_000
    cap=min(v[3]-v[0] for v in rows[::2])
    return dict(n=1, correct=int(correct), wrong=int(y>=0 and not correct),
                abstained=int(y<0), timely=int(timely),strict=int(timely and issued-s<cap),
                equal_finish=int(issued==e),prior_to_use=int(issued<=u),
                late=int(correct and issued>=e),os_correct=int(peer==truth),
                os_wrong=int(peer!=-1 and peer!=truth),os_early=int(asked<=u),
                os_after_use=int(u<asked<e and peer==truth)),(issued-s,cap,e-s,issued-u)


def audit(data,pins):
    stages=design()
    check(data['pins']==pins)
    check(pins['design']==sha256(json.dumps(stages).encode()).hexdigest())
    check(data['negative']==dict(creator=True,reader=False))
    count=defaultdict(Counter)
    times=defaultdict(list)
    for c,((mode,n,swap,k,lane,o1,o2),grp) in enumerate(zip(stages,data['groups'],strict=True)):
        check(len(grp)==3 and all(len(turn)==2 and all(len(a)==2 for a in turn) for turn in grp))
        for t in range(3):
            check(max(row[3] for row in grp[t][0])<=min(row[0] for row in grp[t][1]))
        for z in range(2):
            for h in range(2):
                run=[turn[z][h] for turn in grp]
                expected=lane^h^(swap*z)
                ix=1+c*12+4+z*2+h
                stats,dt=one(mode,n,ix,2*c+h,z+1,expected,run)
                if z:
                    old=grp[1][0][h][9]
                    stats.update(second=1,stale=int(old>=0 and old!=expected),
                                 reused_correct=int(old==expected))
                sample=run[1][-1]
                if sample and mode=='neighbor':
                    check(sample[-1]==grp[1][z][h^1][2])
                key=f'{mode}/{n}/{swap}'
                count[key].update(stats)
                times[key].append(dt)
            pair=grp[1][z]
            count[key].update(pairs=1,overlap=int(max(r[1] for r in pair)<min(r[3] for r in pair)),
                both=int(all(r[9]==r[5] and r[2]<r[10]<r[3] and r[10]-r[0]<=250_000_000 for r in pair)))
    check(len(count)==16 and all(t['n']==64 and t['pairs']==32 and t['second']==32 for t in count.values()))
    totals={}
    for mode,n in product(('direct','relay','lost','neighbor'),(256,65536)):
        short=mode+'/'+str(n)
        a,b=[short+'/'+str(x) for x in range(2)]
        t=Counter(count[a])
        t.update(count[b])
        totals[short]=dict(t)
        totals[short]['medians_ns']=dict(zip(('to_issue','min_controls','time_to_finish','use_to_issue'),
                     map(median,zip(*(times[a]+times[b]),strict=True)),strict=True))
    return dict(totals=totals,counts=dict(count),
                direct_pass=all(5*t['timely']>=4*t['n'] for k,t in totals.items() if k.startswith('direct/')),
                error_pass=all(20*t['wrong']<=t['n'] for t in count.values()))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    pins=json.loads((HERE/'pins292u.json').read_bytes())
    check(all(sha(HERE/k)==v for k,v in pins['code'].items()))
    raw=HERE/'timing292u.json'
    result=dict(source=sha(raw),**audit(json.loads(raw.read_bytes()),pins))
    text=json.dumps(result,sort_keys=True,indent=2)+'\n'
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf8',newline='\n') as f:
            f.write(text)
    check(OUT.read_text('utf8')==text)
    print(sha(OUT),result['direct_pass'],result['error_pass'])
