"""Post-collection decomposition of the previously defined change cases."""
from collections import Counter
import json
from audit294u import HERE, audit, check, design, digest

if __name__=='__main__':
    source=HERE/'timing294u.json'
    data=json.loads(source.read_bytes())
    summary=json.loads((HERE/'scores294u.json').read_bytes())
    check(summary==dict(source=digest(source),**audit(data)))
    counts=Counter()
    for i,(trial,row) in enumerate(zip(design(),data['rows'],strict=True)):
        if trial[:2]!=['direct',256] or trial[4]==trial[6]:
            continue
        jobs,observed,delivered,trace,_=row
        a,b=jobs[1]
        decision,received=observed[0][5],delivered[0][2]
        q1,q2=2*i+1,2*i+2
        emit=trace.index([q1,4])
        end=trace.index([q1,3])
        start_new=trace.index([q2,1])
        accept=trace.index([q1,5])
        end_new=trace.index([q2,3])
        if received>=b[0]:
            counts['after_change']+=1
            if decision<a[2]:
                counts['computed_in_previous']+=1
                counts['registered_in_previous']+=int(emit<end and start_new<accept)
                counts['registered_before_change']+=int(emit<start_new<accept)
            if received<b[2]:
                counts['inside_next']+=1
                counts['inside_next_and_queue']+=int(start_new<accept<end_new)
            else:
                counts['past_next']+=1
                counts['past_next_and_queue']+=int(end_new<accept)
        else:
            counts['before_change']+=1
    ref=summary['aggregates']['direct/256/preceding']
    check(counts['after_change']==ref['old_reaches_switch'])
    check(counts['computed_in_previous']==ref['switched_in_flight'])
    print(dict(counts))
