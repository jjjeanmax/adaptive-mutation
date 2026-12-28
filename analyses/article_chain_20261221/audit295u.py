"""Reconstruct the numerical endpoint, registration, and paired deadlines offline."""
from collections import Counter,defaultdict
from hashlib import sha256
from pathlib import Path
from statistics import median
import json
from random import Random
import sys
import audit294u as previous
from audit294u import check,digest

HERE=Path(__file__).parent
OUTPUT=HERE/'scores295u.json'
ARM=['relay','notice','poll']


def plan():
    rng=Random(295)
    groups=defaultdict(list)
    result=[]
    for cfg in previous.design():
        values=groups[tuple(cfg[:2])]
        if not values:
            values.extend([[i,j,3-i-j] for i in range(3) for j in range(3) if j!=i])
            rng.shuffle(values)
        result.append([cfg,values.pop()])
    return result


def compare(x,y):
    if x:
        return 'both' if y else 'loss'
    return 'gain' if y else 'neither'


def resolve(ix,v,estimate):
    first,last=v
    check(first in (0,ix) and last in (0,first))
    return estimate if first and last else -1


def deadline(start,issued,arrived,finish,evidence,registered,common):
    valid=(evidence<issued<arrived<finish and arrived-start<=250_000_000 and registered)
    return int(valid),int(valid and arrived-start<common)


def replay(row,trial,i,count,arm,threshold):
    jobs,obs,out,trace,checksum,states=row
    index=i+arm*count
    ix=2*index+1
    # Reconstruct the unrestricted decision with the 294U audit. The read and
    # delivery times are the measured ones. Validate withdrawals separately.
    check((arm==0 and states is None) or (arm>0 and len(states)==2))
    unlimited=[[entry[0],value[4],entry[2]] for entry,value in zip(out,obs,strict=True)]
    nominal,dt,sig,y=previous.row([jobs,obs,unlimited,trace,checksum],trial,index)
    order=previous.valid_trace(trace,ix)
    data=[]
    for j in [0,1]:
        k=ix+j
        begin,applied,end=jobs[1][j][:3]
        _,_,_,seen,guess,issued=obs[j]
        ident,chosen,received=out[j]
        check(ident==k)
        if arm:
            initial,last=states[j]
            check(chosen==resolve(k,states[j],guess))
            if not initial:
                check(seen>=end)
            if not last:
                check(received>=end)
        else:
            check(chosen==guess)
        true=trial[6] if j else trial[4]
        ref=nominal[j]
        check(int(true==guess)==ref['correct'])
        ok=chosen==true
        registered=order[k,5]<order[k,3]
        timely,strict=deadline(begin,issued,received,end,applied,registered,threshold[j])
        check(not timely or ref['confirmed'])
        d=Counter(n=1,calculated=ref['correct'],wrong=int(chosen!=-1 and not ok),
                  abstained=int(chosen==-1),withdrawn=int(guess!=-1 and chosen==-1),
                  retained=int(chosen>=0),initial_closed=int(bool(arm and not states[j][0])),
                  closed_later=int(bool(arm and states[j][0] and not states[j][1])),
                  before_issue=int(guess!=-1 and seen>=end),issued=ref['issue'],
                  clock_tie=int(received==issued),late_admission=int(chosen!=-1 and received>=end),
                  registration_miss=int(ok and received<end and not registered),
                  before_finish=int(ok and received<end),confirmed=int(ok and timely),
                  strict=int(ok and strict),two_controls=int(ok and ref['strict'] and timely),
                  beyond=ref['arrival_after_limit'],handover=ref['old_reaches_switch'],
                  retained_after_change=int(bool(ref['old_reaches_switch'] and chosen!=-1)),
                  operating_after_change=int(bool(ref['old_reaches_switch'] and chosen!=-1
                                               and received<jobs[1][1][2])))
        check(d['confirmed']<=d['retained'] and d['two_controls']>=d['strict'])
        base=(jobs[0][j][1]-jobs[0][j][0]+jobs[2][j][1]-jobs[2][j][0])/2
        times=dict(elapsed=end-begin,controls=base,worker_delta=end-begin-base,
                   minimum=threshold[j],applied=applied-begin,seen=seen-begin,
                   issued=issued-begin,arrival=received-begin,transfer=received-issued)
        data.append((d,times))
    return data,sig,y


def audit(data):
    design=plan()
    check(data['pins']['design']==sha256(json.dumps(design).encode()).hexdigest())
    check(data['elapsed']>0 and len(data['receiver_cpu'])==4)
    check(all(t>=0 and c>0 for t,c in data['receiver_cpu']))
    totals=defaultdict(Counter)
    paired=defaultdict(Counter)
    times=defaultdict(lambda:defaultdict(list))
    twins=defaultdict(list)
    costs=defaultdict(list)
    last=-1
    for i,((cfg,execution),rows) in enumerate(zip(design,data['rows'],strict=True)):
        check(len(rows)==3)
        for arm in execution:
            jobs,obs,out=rows[arm][:3]
            check(jobs[0][0][0]>=last)
            last=max(jobs[2][1][1],out[1][2])
            check(last<=data['elapsed'])
        cap=[min(r[0][run][j][1]-r[0][run][j][0] for r in rows for run in (0,2)) for j in (0,1)]
        tested=[replay(row,cfg,i,len(design),a,cap) for a,row in enumerate(rows)]
        check(tested[0][1:]==tested[1][1:]==tested[2][1:])
        mode,n,k,plan_,old,s,new=cfg
        key=f'{mode}/{n}'
        for a,(metrics,sig,y) in enumerate(tested):
            name=ARM[a]
            twins[key,name,k].append((sig,y,metrics[1][0]))
            for j,(obs,dt) in enumerate(metrics):
                tag=f'{key}/{name}/'+('current' if j else 'prior')
                totals[tag].update(obs)
                for field,value in dt.items():
                    times[tag][field].append(value)
                if j:
                    subgroup='same' if old==new else 'change'
                    totals[f'{key}/{name}/{subgroup}'].update(obs)
                    if mode=='direct':
                        position=execution.index(a)
                        totals[f'{key}/{name}/position{position}'].update(obs)
        for a,b in [(0,1),(0,2),(1,2)]:
            tag=f'{key}/{ARM[a]}-{ARM[b]}'
            x,xt=tested[a][0][1]
            y,yt=tested[b][0][1]
            for metric in ('confirmed','strict'):
                paired[tag][metric+'_'+compare(x[metric],y[metric])]+=1
            costs[tag].append(yt['elapsed']-xt['elapsed'])
    joint=defaultdict(Counter)
    for (key,name,k),items in twins.items():
        check(len(items)==2)
        (a,one,x),(b,two,y)=items
        check(a==b and one!=two)
        joint[f'{key}/{name}'].update(n=1,both=int(x['confirmed'] and y['confirmed']),
                                      strict=int(x['strict'] and y['strict']))
    checks={}
    for mode in previous.KINDS:
        for n in (256,65536):
            k=f'{mode}/{n}'
            ref=totals[k+'/relay/current']
            for name in ARM:
                tag=k+'/'+name
                u=totals[tag+'/current']
                check(u['n']==64 and joint[tag]['n']==32)
                check(u['retained']+u['abstained']==64 and u['strict']<=u['confirmed'])
                checks[tag]=dict(error=20*u['wrong']<=64)
                if mode=='direct':
                    checks[tag].update(on_time=5*u['confirmed']>=4*64,
                                       strict=5*u['strict']>=4*64)
                    if name!='relay':
                        checks[tag].update(compared=(u['confirmed']>ref['confirmed'] if n==256 else
                                                    u['confirmed']>=ref['confirmed']))
                else:
                    checks[tag].update(uncertainty=u['abstained']==64)
    stats={k:{field:median(v) for field,v in dt.items()} for k,dt in times.items()}
    return dict(results=totals,paired=paired,joint=joint,medians_ns=stats,criteria=checks,
                worker_pair_ns={k:median(v) for k,v in costs.items()},
                wall_ns=data['elapsed'],cpu_ns_and_cycles=data['receiver_cpu'])


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    pins=json.loads((HERE/'pins295u.json').read_bytes())
    raw=HERE/'timing295u.json'
    data=json.loads(raw.read_bytes())
    check(pins==data['pins'] and all(digest(HERE/k)==v for k,v in pins['code'].items()))
    result=dict(source=digest(raw),**audit(data))
    text=json.dumps(result,sort_keys=True,indent=2)+'\n'
    if sys.argv[1:]:
        with OUTPUT.open('x',encoding='utf8',newline='\n') as f:
            f.write(text)
    check(OUTPUT.read_text('utf8')==text)
    print(digest(OUTPUT))
    print({k:v for k,v in result['criteria'].items() if not all(v.values())})
