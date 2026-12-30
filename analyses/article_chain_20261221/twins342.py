"""Counterfactual timing check, local construction only. No estimator fitting."""
from collections import Counter,defaultdict
from copy import deepcopy
from pathlib import Path
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture342 as c
from capture342 import check,H,HERE


def visible(line):
    # Grant even knowledge of all reply outcomes at their request times.
    public=deepcopy(line)
    for executor in public['executors']:
        for job in executor['works']:
            del job['purpose']
        for op in executor['requests']:
            del op['stage']
    return public


def twin(plan,script,row,sealed):
    # The generator's commitment, balanced block order and future labels are
    # not input. Hold both streams, clocks, services and task notices fixed.
    a,b,_=sealed['work']
    move=row['cell']['move']
    before=max(a['stages'])
    q,=b['stages']
    slot=b['slot']
    other=(1 if move else 3) if q==0 else 0
    check((before,q,True) in plan.TYPES[move] and (before,other,True) in plan.TYPES[move])
    change=deepcopy(sealed)
    change['work'][1].update(stages=[other],purpose=plan.PURPOSES[int(other!=0)])
    change['purpose'][slot]=plan.PURPOSES[int(other!=0)]
    orig=script.timeline(row,sealed)
    swap=script.timeline(row,change)
    old=orig['executors'][slot]
    new=swap['executors'][slot]
    cut,=[i for i,t in enumerate(old['requests']) if t['after_gap']]
    resume=old['requests'][cut]['at_ms']
    start=old['works'][1]['open_ms']
    msg,=[m for m in orig['messages'] if m['slot']==slot and m['turn']==1]
    check(msg['kind']=='work_start' and msg['at_ms']==start<resume)
    check(all(t['stage']==q for t in old['requests'][cut:]) and
          all(t['stage']==other for t in new['requests'][cut:]))
    left,right=visible(orig),visible(swap)
    x=left['executors'][slot].pop('requests')
    y=right['executors'][slot].pop('requests')
    check(left==right and x[:cut]==y[:cut])
    first=[]
    for j,(u,v) in enumerate(zip(x,y,strict=True)):
        check(u['at_ms']==v['at_ms'])
        if u!=v:
            first.append(j)
    index=first[0] if first else len(x)
    check(index>=cut+5)
    delta=round(1000*(x[index]['at_ms']-resume)) if first else None
    age=round(1000*(resume-start))
    return q,other,index-cut,delta,age


def audit():
    plan,script=c.d.modules()
    totals=defaultdict(Counter)
    lengths=defaultdict(list)
    for h in range(2):
        a,b=plan.build(H(('lab02-342-restart-'+str(h)).encode()))
        for row,private in zip(a['rows'],b['rows'],strict=True):
            if row['reserve'] or row['part']!=2 or not private['work'][1]['new_after_pause']:
                continue
            q,p,common,delay,lead=twin(plan,script,row,private)
            for name in ('all','q'+str(max(q,p)),str(row['cell']['pause_s'])):
                t=totals[name]
                t.update(n=1,actual_normal=int(q==0),same_five=int(common>=5),
                    never=int(delay is None),by_resume_250=int(delay is not None and delay<=250000),
                    by_open_250=int(delay is not None and delay+lead<=250000))
                if delay is not None:
                    lengths[name].append((common,delay,lead,delay+lead))
    check(totals['all']['n']==384)
    for name,lst in lengths.items():
        for key,vals in zip(('same_count','from_resume_us','lead_us','from_open_us'),
                            zip(*lst,strict=True),strict=True):
            totals[name][key+'_min']=min(vals)
            totals[name][key+'_max']=max(vals)
    return dict(pins=c.d.PINS,totals=totals)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(c.d.old.cap.t.verify_or_write(HERE/'twins342.json',audit(),len(sys.argv)==2))
