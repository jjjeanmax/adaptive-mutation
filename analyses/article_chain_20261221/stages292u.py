"""Additional descriptive timing partition, after the original audit."""
from collections import Counter
import json
from audit292u import HERE, design, check, sha

result=json.loads((HERE/'scores292u.json').read_bytes())
path=HERE/'timing292u.json'
check(sha(path)==result['source'])
data=json.loads(path.read_bytes())
for n in (256,65536):
    events=Counter()
    for group,trial in zip(design(),data['groups'],strict=True):
        if group[0]!='direct' or group[1]!=n:
            continue
        for pair in trial[1]:
            for r in pair:
                start,begin,used,end,total,truth,peer,asked,seen,y,issued,sample=r
                check(truth==y==peer and sample[4]==used and used<seen<=issued)
                check(issued-start<250_000_000)
                events.update(all=1,os_before_or_on_use=int(asked<=used),
                    os_during=int(used<asked<end),
                    os_late=int(asked>=end),
                    after_os=int(asked<end<=seen),
                    after_observation=int(seen<end<=issued),on_time=int(issued<end))
    check(sum(events[k] for k in ('os_late','after_os','after_observation','on_time'))==events['all'])
    check(events['on_time']==result['totals']['direct/'+str(n)]['timely'])
    print(n,dict(events))
