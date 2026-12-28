"""Reconstruct the numerical order solely from the outputs before checking the plan."""
from collections import Counter,defaultdict
from hashlib import sha256
from pathlib import Path
from statistics import median
import json
from random import Random
import sys

HERE=Path(__file__).parent
OUTPUT=HERE/'scores294u.json'
KINDS=['direct','lost','stale','equal']


def check(ok):
    if not ok:
        raise ValueError('invalid trial')


def design():
    rng=Random(294)
    trials=[]
    for mode in KINDS:
        for n in (256,65536):
            for k in range(32):
                first=rng.randrange(2)
                seed=rng.randrange(1,30)
                for order in [first,first^1]:
                    trials.append([mode,n,k,k&1,(k>>1)&1,seed,order])
    rng.shuffle(trials)
    return trials


def truth(s,n,equal,summary):
    # Rebuild the two expected spectra independently, using sums of squares.
    def integral(a):
        return a*(a+1)*(2*a+1)//6
    refs=[]
    values=[]
    for i in [0,1]:
        low=s+2+i
        sign=1 if equal or (i==(1-s%2)) else 2
        head=(s+sign)**2*8
        values.append(head+(n//8-1)*(integral(low+7)-integral(low-1)))
        refs.append(s*s+head)
    candidates=[i for i in (0,1) if summary==[s*s+values[i],values[1-i],s*s+sum(values)]]
    check(len(candidates)==1)
    return candidates[0],refs


def channel(ix,observed,delivered,reference,expected):
    j,ref,read,seen,guess,emitted=observed
    k,accepted,arrival=delivered
    check(ix==j==k and ref==reference and read==expected)
    options=[] if read is None or read[0]!=ix else [d for d in (0,1) if ref[d]==read[1]]
    check(guess==accepted==(options[0] if len(options)==1 else -1))
    check(seen<=emitted<=arrival)
    return guess,seen,emitted,arrival


def valid_trace(trace,start):
    events=[tuple(t) for t in trace]
    ix=[start,start+1]
    check(len(events)==10)
    for lane in [[1,2,3],[4],[5]]:
        check([t for t in events if t[1] in lane]==[(j,m) for j in ix for m in lane])
    for j in ix:
        check(events.index((j,2))<events.index((j,4))<events.index((j,5)))
    return {entry:pos for pos,entry in enumerate(events)}


def deadlines(begin,applied,finished,issued,arrived,control,posted):
    emitted=applied<issued<finished and issued-begin<=250_000_000
    landed=emitted and issued<=arrived<finished and arrived-begin<=250_000_000
    strict=landed and posted and arrived-begin<control
    return emitted,landed,landed and posted,strict


def row(record,config,index):
    mode,n,k,plan,prior,s,chosen=config
    jobs,observed,delivered,trace,source=record
    first=1 if mode=='equal' or s%2 else 2
    second=1 if mode=='equal' else 3-first
    expected=b''.join(bytes([s+v]*8)+bytes([s+2+d+j for j in range(8)])*(n//8-1)
                      for d,v in enumerate((first,second)))
    check(source==sha256(expected).hexdigest())
    check(len(jobs)==3 and all(len(t)==2 for t in [*jobs,observed,delivered]))
    start=index*2+1
    pos=valid_trace(trace,start)
    last=-1
    for run,tasks in enumerate(jobs):
        for j,t in enumerate(tasks):
            check(len(t)==(6 if run==1 else 5) and t[0]>=last and t[0]<=t[-4])
            last=t[-4]
    labels=[]
    for j in (0,1):
        output=jobs[1][j][-3:]
        check(output==jobs[0][j][-3:]==jobs[2][j][-3:])
        target,ref=truth(s,n,mode=='equal',output)
        labels.append(target)
    check(jobs[1][0][-1]==jobs[1][1][-1])
    check(labels==[prior,chosen])
    times=[]
    cnt=[]
    for j in (0,1):
        ix=start+j
        begin,applied,stop=jobs[1][j][:3]
        check(begin<=applied<=stop)
        sample=[ix,ref[labels[j]]]
        if j and mode=='lost':
            sample=None
        if j and mode=='stale':
            sample=[ix-1,ref[labels[0]]]
        guess,seen,issued,arrival=channel(ix,observed[j],delivered[j],ref,sample)
        check(applied<=seen)
        before_end=pos[ix,5]<pos[ix,3]
        cap=min(jobs[a][j][1]-jobs[a][j][0] for a in (0,2))
        issued_ok,arrived,confirmed,strict=deadlines(begin,applied,stop,issued,arrival,cap,before_end)
        correct=guess==labels[j]
        change=labels[0]!=labels[1]
        next_start=jobs[1][1][0]
        later=bool(j==0 and change and correct and arrival>=next_start)
        early_late=later and issued<stop
        tied=bool(j==0 and begin//1000000==next_start//1000000)
        tied_delivery=tied and arrival//1000000==next_start//1000000
        order_next=(j==0 and pos[ix,5]>pos[ix+1,1])
        cnt.append(dict(operations=1,correct=int(correct),wrong=int(guess>=0 and not correct),
                   uncertain=int(guess==-1),plan=int(plan==labels[j]),
                   previous=int(j and labels[0]==labels[j]),changed=int(j and change),
                   issue=int(correct and issued_ok),delivery=int(correct and arrived),
                   confirmed=int(correct and confirmed),strict=int(correct and strict),
                   transport_loss=int(correct and issued_ok and not arrived),
                   queue_disagree=int((arrival<stop)!=before_end),
                   tie=int(tied),tie_switch=int(tied and change),
                   tie_received=int(tied_delivery and change),
                   tie_confirmed_late=int(tied_delivery and later and order_next),
                   tie_confirmed_early=int(tied_delivery and change and not order_next and arrival<next_start),old_reaches_switch=int(later),
                   issued_after_switch=int(later and issued>=next_start),
                   after_first_end=int(later and stop<=issued<next_start),
                   switched_in_flight=int(early_late),switch_before_queue=int(order_next and change),
                   tied_old_reaches=int(tied_delivery and later),
                   arrival_after_limit=int(arrival-begin>250000000),
                   previous_unchecked=int(j and observed[0][4]==labels[j])))
        times.append([issued-begin,arrival-issued,arrival-begin,stop-begin,cap])
    signature=[s,n,source,plan,prior,ref,jobs[1][1][-1]]
    return cnt,times,signature,labels[1]


def audit(raw):
    config=design()
    check(raw['pins']['design']==sha256(json.dumps(config).encode()).hexdigest())
    aggregates=defaultdict(Counter)
    pairs=defaultdict(list)
    times=defaultdict(list)
    for i,(trial,rec) in enumerate(zip(config,raw['rows'],strict=True)):
        mode,n,k,plan,prior,s,order=trial
        metrics,dt,sig,y=row(rec,trial,i)
        key=f'{mode}/{n}'
        for j,data in enumerate(metrics):
            tag=key+('/current' if j else '/preceding')
            aggregates[tag].update(data)
            times[tag].append(dt[j])
        aggregates[key+('/switch' if prior!=order else '/same')].update(metrics[1])
        pairs[key,k].append((sig,y,metrics[1]))
    matched=defaultdict(Counter)
    for (key,k),pair in pairs.items():
        check(len(pair)==2)
        (a,one,x),(b,two,y)=pair
        check(a==b and one!=two and x['plan']+y['plan']==x['previous']+y['previous']==1)
        matched[key].update(pairs=1,**{f'both_{m}':int(x[m] and y[m]) for m in
                                    ['correct','confirmed','strict','plan','previous']})
    check(len(pairs)==256)
    checks={}
    for mode in KINDS:
        for n in [256,65536]:
            key=f'{mode}/{n}'
            v=aggregates[key+'/current']
            check(v['operations']==64 and v['changed']==32 and v['plan']==32 and v['previous']==32)
            checks[key]=dict(error=v['wrong']*20<=64)
            if mode=='direct':
                checks[key].update(timely=5*v['confirmed']>=4*64,strict=5*v['strict']>=4*64,
                                   useful=v['confirmed']>32)
            else:
                checks[key].update(uncertain=v['uncertain']==64)
    stats={k:dict(zip(['issued','transport','arrival','duration','minimum_control'],
                      map(median,zip(*v,strict=True)),strict=True)) for k,v in times.items()}
    return dict(aggregates=aggregates,matched=matched,medians_ns=stats,criteria=checks)


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    pins=json.loads((HERE/'pins294u.json').read_bytes())
    data=HERE/'timing294u.json'
    raw=json.loads(data.read_bytes())
    check(pins==raw['pins'] and all(digest(HERE/k)==v for k,v in pins['code'].items()))
    result=dict(source=digest(data),**audit(raw))
    text=json.dumps(result,sort_keys=True,indent=2)+'\n'
    if sys.argv[1:]:
        with OUTPUT.open('x',encoding='utf8',newline='\n') as f:
            f.write(text)
    check(OUTPUT.read_text('utf8')==text)
    print(digest(OUTPUT),result['criteria'])
