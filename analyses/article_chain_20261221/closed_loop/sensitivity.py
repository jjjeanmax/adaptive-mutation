"""Descriptive audit only. No deadline or outcome definition is changed."""
from collections import defaultdict, Counter
import json
import sys

import verify as v
import audit_contrast as a


def audit(data, select):
    rows = list(v.reconcile(data, select))
    calls = data['calls']
    starts = [c['sent'] for c in calls if c['reply']['kind']=='next']
    ends = [c['arrived'] for c in calls if c['reply']['kind']=='receipt' and c['reply']['answer']['slot']==4]
    timing = Counter()
    costs = defaultdict(Counter)
    paired = defaultdict(dict)
    for start,end,ref,r,p in zip(starts,ends,data['truth'][1:],rows,data['forecasts'],strict=True):
        arm,extra,i = ref['policy'],ref['extra'],ref['block']
        v.check(start<p['issued']<=p['received']<=end)
        for k,at in [('issued',p['issued']),('received',p['received']),('end',end)]:
            timing[k] = max(timing[k], at-start)
        # Exact agreement with a clock starting before the work order, not at prepare.
        # Only valid when even the fourth acknowledgement was in time.
        v.check(end-start<=3000*v.MS)
        paired[i,extra][arm] = r['applied']
        good = v.joint(r['y'],r['s']) if extra else None
        costs[arm].update(episodes=1,work_requests=4,work_errors=r['errors'],
                          changes=int(r['applied']!='a0'),extra_joint=int(good==1),
                          extra_joint_zero_errors=int(good==1 and r['errors']==0),
                          unknown=int(r['y'] is None))
    v.check(len(paired)==20)
    return dict(policies=costs,maximum_from_order_ns=timing,
                same_action_as_reference=sum(x['PI_phase']==x['oracle'] for x in paired.values()))


def report():
    return dict(first=audit(v.read(),v.select),crossed=audit(a.load(),a.c.select))


if __name__=='__main__':
    result = report()
    path = v.c.HERE/'sensitivity.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        v.check(json.loads(path.read_bytes())==result)
    print('Verified service error sensitivity and timing from the first request for both pilots.')
