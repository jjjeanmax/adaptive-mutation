"""Post hoc explanation of the first decisions, never used for fit."""
from pathlib import Path
from collections import Counter
import json
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score316c as scoring
from phase_response_context import symbol, DUE, AFTER
from live316c import check, fit


def run():
    doc=json.loads((HERE/'records316c.json').read_bytes())
    model=fit.load()
    features=Counter()
    outcomes=Counter()
    for r in doc['rows']:
        events,_=scoring.replay(r,model,False)
        events=[e for e in events if e[2]]
        lookup={}
        for job in r['episodes']:
            hist=[]
            for c in job['calls']:
                lookup[c['admit']]=(tuple(hist[-16:]),c['verb'],None,None)
                hist.append(symbol(c['verb'],c['status']))
                if 'alarm' in c:
                    lookup[c['alarm']]=(tuple(hist[-16:]),AFTER,c['receipt'],c['status'])
        refs=r['ref']
        for k,(t,q) in enumerate(refs):
            if k==0 or t>=r['stop']:
                continue
            end=min(r['stop'],refs[k+1][0] if k+1<len(refs) else r['stop'])
            first=next((e for e in events if t<e[0]<end),None)
            if first is None:
                outcomes[q,'absent']+=1
                continue
            at,kind,role,ready,pair,receipt=first
            hist,mode,stamp,status=lookup[at]
            check(list(model.predict(hist,mode))==pair[1])
            if q==1:
                features[hist,mode]+=1
            if ready>=min(end,t+DUE):
                outcomes[q,'late']+=1
            elif kind=='post':
                check(stamp==receipt and stamp<t and status==200)
                outcomes[q,'earlier_reply',pair[1][0]]+=1
            else:
                outcomes[q,'entry',pair[1][0]]+=1
    key=((symbol(0,200),),0)
    check(len(features)==1 and features[key]==48)
    controls={}
    for file in ('routine315','routine315b','routine316'):
        count=0
        for row in json.loads((HERE/(file+'.json')).read_bytes())['rows']:
            calls=row['calls']
            prior=tuple(symbol(c['method'],c['status']) for c in calls[:-1])
            count+=int((prior[-16:],calls[-1]['method'])==key)
        controls[file]=count
    print('q1',features,'q0',controls)
    print(sorted(outcomes.items()))


if __name__=='__main__':
    run()
