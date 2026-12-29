"""Known routine controls. Observe a common prefix under three telemetry policies."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import check312b
import capture313 as c
from capture313 import x,p,check
import routine313
from score313 import ARMS


def legacy(name):
    for r,_,targets in check312b.local_calls(json.loads((p.HERE/name).read_bytes()),name=='records312.json'):
        for i in (0,1):
            calls = [dict(start=s,slot=a,method=m,finish=f,status=k,extra=False)
                     for s,a,m,f,k,l in r['calls'] if a==i]
            if (calls[-1]['start'],i) in targets:
                yield name,'complete',calls


def current(doc):
    for row in doc['rows']:
        for obs in ('complete','unknown','dropped'):
            yield row['group'],obs,row['calls']


def read(calls,obs,trained,base):
    state = p.state()
    lane = x.Dispatch()
    for e in calls[:-1]:
        t,f,m,k = (e[n] for n in ('start','finish','method','status'))
        if e['extra'] and obs=='dropped':
            continue
        seen = not (e['extra'] and obs=='unknown')
        if seen:
            lane.observe(f,t,m,k)
            p.step(state,(t,0,0,m,1,0))
        p.step(state,(f,1,0,t,k,int(seen)))
    t = calls[-1]['start']
    check(calls[-1]['method']==0 and not calls[-1]['extra'])
    orig = base.predict(lane.vector(t,0),True)
    result = c.REGISTER.unpack(c.answer(state,trained,(t,0,0,0,1,0),True))
    values = [orig]+list(zip(result[:4],result[4:8]))
    values.append((6,0) if result[1]==1 and result[9]<2 else values[2])
    return values


def run():
    doc = json.loads((p.HERE/'routine313.json').read_bytes())
    routine313.verify(doc)
    names = ('records312.json','routine308.json','routine308b.json')
    data = list(current(doc))
    for name in names:
        data.extend(legacy(name))
    model = c.load()
    old = c.numeric308.load()[1]
    result = defaultdict(lambda:defaultdict(Counter))
    for source,obs,calls in data:
        guesses = read(calls,obs,model,old)
        keys = [source] if source in names else [obs, obs+'/'+source, obs+'/'+source.split('_')[1]]
        for k in keys:
            for arm,(code,conf) in zip(ARMS,guesses,strict=True):
                b = result[k][arm]
                b.update(n=1,ok=code==0,wrong=code not in (0,6),unknown=code==6,q1=code==1)
                if code!=6:
                    b.update(confidence_1e4=conf,sq_1e8=(conf-int(code==0)*10000)**2)
    for k,n,bad in zip(names,(512,96,96),(512,96,64)):
        check(result[k]['base']['n']==n and result[k]['base']['wrong']==bad)
    for k in (*names,'complete','unknown','dropped'):
        print(k,[(a,b['ok'],b['wrong']) for a,b in result[k].items()])
    sig = {n:x.sha(p.HERE/n) for n in (*names,'routine313.json','controls313.py',
            'trained313.json','trained308.json','check312b.py','pins313.json')}
    x.save(p.HERE/'controls313.json',dict(pins=sig,groups=result))


if __name__=='__main__':
    run()
