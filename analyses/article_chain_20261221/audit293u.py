"""Independent paired replay without importing the collector or phase models."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
from statistics import median
import sys

HERE=Path(__file__).parent
OUT=HERE/'scores293u.json'
MODES=('direct','relay','lost','neighbor','stale')


def check(ok):
    if not ok:
        raise ValueError('inconsistent record')


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()


def design():
    rng=Random(293)
    blocks=[]
    for block in (0,1):
        conditions=list(product(MODES,(256,65536),range(2),range(8)))
        rng.shuffle(conditions)
        blocks.append([[mode,n,swap,k%2,rng.randrange(2),rng.randrange(2),rng.randrange(2)]
                       for mode,n,swap,k in conditions])
    return blocks


def one(rows,other,dest,task,index,n,part,mode):
    for i,r in enumerate(rows):
        check(len(r)==(12 if i==1 else 6))
        s,b,u,e,value,truth=r[:6]
        check(0<=s<=b<=u<=e and value==n*(n+1)*(2*n+1)//6+part-1 and truth==dest)
    s,b,u,e,value,truth,peer,asked,seen,y,issued,sample=rows[1]
    check(peer==(-1 if mode=='relay' else dest) and s<=asked<=seen<=issued)
    check(rows[0][3]<=s and max(e,issued)<=rows[2][0])
    if mode in ('lost','relay'):
        check(sample is None)
    if sample:
        ix,who,seq,chunk,stamp=sample
        check(seq==part and chunk==204+part-1 and 0<=stamp<=seen)
        if mode=='direct':
            check((ix,who,stamp)==(index,task,u))
        elif mode=='stale':
            check((ix,who,stamp)==(index-4,task,rows[0][2]))
        else:
            check(mode=='neighbor' and who==task^1 and ix==index+(1 if not task%2 else -1))
            check(stamp==other[2])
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
                late=int(correct and issued>=e),os_late=int(asked>=e),
                after_os=int(asked<e<=seen),after_seen=int(seen<e<=issued),
                beyond=int(issued-s>250_000_000)),(asked-s,issued-s,cap,e-s,issued-u,e-b)


def compare(original,registered):
    result=Counter()
    for metric in ('timely','strict','correct'):
        a,b=original[metric],registered[metric]
        tag='both' if a and b else 'gain' if b else 'loss' if a else 'neither'
        result[metric+'_'+tag]+=1
    return result


def audit(data,pins):
    stages=design()
    check(data['pins']==pins)
    check(pins['design']==sha256(json.dumps(stages).encode()).hexdigest())
    counts=defaultdict(Counter)
    paired=defaultdict(Counter)
    times=defaultdict(list)
    by_order=defaultdict(Counter)
    by_start=defaultdict(Counter)
    by_block=defaultdict(Counter)
    costs=[]
    modes=('os','registered')
    for block,(plan,trial) in enumerate(zip(stages,data['blocks'],strict=True)):
        check(list(map(len,trial['cost']))==[2,1])
        costs.extend(v for bundle in trial['cost'] for v in bundle)
        last=0
        for c,((mode,n,swap,start,lane,o1,o2),grp) in enumerate(zip(plan,trial['rows'],strict=True)):
            check(len(grp)==2)
            for arm in (start,1-start):
                check(len(grp[arm])==3)
                for turn in grp[arm]:
                    check(len(turn)==2)
                    for stage in turn:
                        check(len(stage)==2 and min(r[0] for r in stage)>=last)
                        last=max(max(r[3],r[10] if len(r)==12 else r[3]) for r in stage)
            tag=f'{mode}/{n}/{swap}'
            for z in range(2):
                valid=[True,True]
                for h in range(2):
                    obs=[]
                    for arm in (0,1):
                        key=tag+'/'+modes[arm]
                        run=[turn[z][h] for turn in grp[arm]]
                        expected=lane^h^(swap*z)
                        ix=5+c*24+arm*12+z*2+h
                        stats,dt=one(run,grp[arm][1][z][h^1],expected,2*c+h,ix,n,z+1,mode)
                        obs.append(stats)
                        valid[arm]&=bool(stats['timely'])
                        if z:
                            earlier=grp[arm][1][0][h][9]
                            stats.update(second=1,stale=int(earlier>=0 and earlier!=expected),
                                         reused_correct=int(earlier==expected))
                        counts[key].update(stats)
                        times[key].append(dt)
                    delta=compare(*obs)
                    paired[tag].update(delta)
                    if mode=='direct':
                        by_start[f'{n}/{start}'].update(delta)
                        by_order[f'{n}/{h^(o2 if z else o1)}'].update(delta)
                        by_block[f'{n}/{block}'].update(delta)
                for arm in (0,1):
                    pair=grp[arm][1][z]
                    counts[tag+'/'+modes[arm]].update(pairs=1,both=int(valid[arm]),
                       overlap=int(max(r[1] for r in pair)<min(r[3] for r in pair)))
    check(len(counts)==40 and all(v['n']==64 and v['pairs']==32 and v['second']==32 for v in counts.values()))
    totals={}
    comparison={}
    for mode,n in product(MODES,(256,65536)):
        short=mode+'/'+str(n)
        comparison[short]=dict(sum((paired[short+'/'+str(i)] for i in (0,1)),Counter()))
        for arm in modes:
            a,b=[short+'/'+str(x)+'/'+arm for x in range(2)]
            t=Counter(counts[a])
            t.update(counts[b])
            key=short+'/'+arm
            totals[key]=dict(t)
            totals[key]['medians_ns']=dict(zip(('to_id','to_issue','min_controls','time_to_finish',
                         'use_to_issue','duration'),map(median,zip(*(times[a]+times[b]),strict=True)),strict=True))
    for key,v in comparison.items():
        for metric in ('timely','strict','correct'):
            base=totals[key+'/os'][metric]
            candidate=totals[key+'/registered'][metric]
            check(base+v.get(metric+'_gain',0)-v.get(metric+'_loss',0)==candidate)
    def cnt(n,arm):
        return totals[f'direct/{n}/{arm}']['timely']
    tests=dict(short_gain=cnt(256,'registered')>cnt(256,'os'),
               long_retained=cnt(65536,'registered')>=cnt(65536,'os'),
               minimum=all(5*cnt(n,'registered')>=4*128 for n in (256,65536)),
               errors=all(20*t['wrong']<=t['n'] for t in counts.values()))
    return dict(totals=totals,counts=dict(counts),paired=dict(paired),comparison=comparison,
                by_order=dict(by_order),by_start=dict(by_start),by_block=dict(by_block),
                cost_ns=costs,tests=tests,passed=all(tests.values()))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    pins=json.loads((HERE/'pins293u.json').read_bytes())
    check(all(digest(HERE/k)==v for k,v in pins['code'].items()))
    raw=HERE/'timing293u.json'
    result=dict(source=digest(raw),**audit(json.loads(raw.read_bytes()),pins))
    text=json.dumps(result,sort_keys=True,indent=2)+'\n'
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf8',newline='\n') as f:
            f.write(text)
    check(OUT.read_text('utf8')==text)
    print(digest(OUT),result['tests'])
