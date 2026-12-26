"""Audit useful work, paired deadlines, fresh evidence, and false exclusions."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import live201 as m
from live201 import HERE, check, c, digest, save
from phase_request_history import LIMIT
from phase_request_once import Work, valid

SEAL = '2c4a82790b324498550b4df24528ee840d531760a8d497100d446d3c2566b42f'


def validate(trace):
    check(len(trace)==8 and all(type(x) is int and x>=0 for x in trace))
    check(list(trace)==sorted(trace))


def row_score(w,n,first,control,run):
    check(valid(w))
    # Closed-form sum plus count. Independent of SQLite's aggregation.
    expected = n*(1+100*w.resource+10000*w.service)+n*(n-1)//2
    trace,count,result,entered,issued,retired,drained,closed,prev,new,reason,used = run
    check(n==count==control[1] and expected==result==control[2])
    validate(trace)
    validate(control[0])
    start,sql,fetched,ready,got,accounted,use,end = trace
    a,_,_,_,_,_,b,_ = control[0]
    check((control[0][-1]<=start if first==0 else closed<=a))
    check(start<=entered<=issued<=drained<=closed and end<=retired<=drained)
    check(1<=new<=63 and 1<=prev<=63 and (prev==63 or new==prev))
    sampled = reason=='sampled'
    if sampled:
        check(used==new and start<issued<ready<=got<start+LIMIT)
    else:
        check(reason in ('missing','outside') and used==63)
    fact = sampled and accounted<use and accounted<start+LIMIT
    strict = fact and accounted-start<b-a
    return dict(n=1,previous_false=int(not prev&1),false=int(not new&1),
                correct=int(new==1),ambiguous=int(new.bit_count()>1),
                q1=int(new==2),new_false=int(bool(prev&1) and not new&1),
                sampled=int(sampled),before_use=int(fact),strict=int(strict),
                strict_false=int(strict and not new&1),strict_correct=int(strict and new==1),
                issued_before_end=int(issued<end),issued_before_fetch=int(issued<fetched),
                issued_before_sql=int(issued<sql),issued_before_control=int(issued-start<b-a),
                completed=int(issued<start+LIMIT),too_late=int(issued>=end),
                missing=int(reason=='missing'),outside=int(reason=='outside'),
                after_close_rejected=1)


def report():
    check(digest(HERE/'live201.json')==SEAL)
    doc = c.read('live201')
    check(doc['pins']==m.pins())
    counts = defaultdict(Counter)
    lengths = defaultdict(lambda:defaultdict(list))
    seen = set()
    for i,((route,split,hidden,n,rep),sequence) in enumerate(zip(
            m.design(),doc['records'],strict=True)):
        check(len(sequence)==4)
        moments = []
        first_error = False
        for j,(key,first,control,run) in enumerate(sequence):
            w = Work(*key)
            check(w==Work('s'+str(i),'job'+str(i),1+int(split and j>=2),str(4*i+j),
                          m.ROUTES[route][j],j))
            check(w not in seen and first==(rep+j)%2)
            seen.add(w)
            v = row_score(w,n,first,control,run)
            first_error |= bool(v['false'])
            moments.append(run[0][0])
            tags = ['all',f'position/{j}',f'size/{n}',f'order/{first}']
            if j==3:
                tags.extend(['last',f'last/route/{route}',f'last/split/{split}',
                             f'last/hidden/{hidden}',f'last/size/{n}',
                             f'last/combination/{route}/{split}/{hidden}'])
            for k in tags:
                counts[k].update(v)
                for name,t in (('control',control[0][6]-control[0][0]),
                               ('use',run[0][6]-run[0][0]),('issue',run[4]-run[0][0])):
                    lengths[k][name].append(t)
        gaps = [b-a for a,b in zip(moments,moments[1:])]
        counts['tasks'].update(n=1,any_exclusion=int(first_error),
                       conforms=int(0<gaps[0]<=LIMIT<gaps[1] and 0<gaps[2]<=LIMIT))
    check(len(seen)==512)
    times = {k:{name:sorted(t)[(len(t)-1)//2] for name,t in vals.items()}
             for k,vals in lengths.items()}
    return dict(seal=SEAL,counts=counts,lower_median_ns=times,positive_incidents=None,
                enterprise=None,protective_outcomes=None)


if __name__ == '__main__':
    save('score201',report(),sys.argv[1:])
