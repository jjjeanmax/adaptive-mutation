"""Paired counterfactuals for timestamps on the same recorded requests."""
from collections import Counter,defaultdict
from pathlib import Path
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import clock315 as clock
from capture315 import fit,x,p,models,check
from score314b import add


def compare(doc,trained):
    groups=defaultdict(list)
    for r in doc['rows']:
        groups[str(r['idle'])+'/'+str(r['late'])].append(r)
    results={}
    for key,rows in groups.items():
        durations=defaultdict(list)
        counts=Counter()
        errors=defaultdict(Counter)
        differences=defaultdict(Counter)
        for r in rows:
            a,b=r['left'],r['right']
            initial=a['registered']-a['duration']
            reconstructed=b['registered']-b['duration']
            observed=a['registered']
            late=b['wait']
            slow=b['wall']-b['duration']-a['wall']
            counts.update(n=1,coarse_unordered=slow<=0,same_stamp=a['wall']==b['wall'])
            for k,v in dict(current_error=reconstructed-b['start'],
                    first_error=initial-a['start'],coarse_gap=slow,
                    coarse_error=slow-(b['start']-observed),
                    direct_gap=b['start']-observed,
                    early_gap=b['before']-observed,
                    adjusted_gap=reconstructed-late-observed,
                    archive_gap=reconstructed-observed).items():
                durations[k].append(v)
            cases=dict(archive=(initial,reconstructed),current=(initial,b['start']),
                       before=(initial,b['before']),direct=(a['start'],b['before']),
                       adjusted=(initial,reconstructed-late))
            for i,(name,model) in enumerate(zip(fit.ARMS,trained,strict=True)):
                readings={}
                vectors={}
                for label,(s,t) in cases.items():
                    check(s<observed<t)
                    lane=fit.GapHistory(quantum_ns=fit.QUANTA[i//2])
                    lane.enter(s,0)
                    lane.returned(observed,s,200)
                    vectors[label]=lane.enter(t,0)
                    code=model.predict(vectors[label],True)[0]
                    readings[label]=code
                    add(errors[name+'/'+label],code,0)
                for label in ('current','before','direct','adjusted'):
                    changes=differences[name+'/'+label]
                    changes.update(n=1,changed=readings['archive']!=readings[label],
                                   input_changed=vectors['archive']!=vectors[label])
                    changes[str(readings['archive'])+'/'+str(readings[label])]+=1
        def summary(v):
            a=sorted(v)
            return [a[(len(a)*q-1)//100] for q in (1,50,95,100)]
        results[key]=dict(counts=counts,errors=errors,changes=differences,
                          ns={k:summary(v) for k,v in durations.items()})
    return results


if __name__=='__main__':
    data=json.loads(clock.TARGET.read_bytes())
    clock.verify(data)
    files=['clockscore315.py','clock315.py','clock315.json','trained315.json','capture315.py']
    x.save(p.HERE/'clockscore315.json',dict(groups=compare(data,models()),
           pins={f:x.sha(p.HERE/f) for f in files}))
