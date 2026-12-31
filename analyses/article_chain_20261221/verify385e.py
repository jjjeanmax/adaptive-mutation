"""Independent check of initial opportunities and evidence from intact keys."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture385e import both, digest, check, series, trials, store
from score385d import load, MS


def main():
    seal=load('seal385e')
    counts=defaultdict(Counter)
    first_keys=Counter()
    routines=Counter()
    run,_=both()
    for r,pin in zip(series('316c'),seal['series'],strict=True):
        check(digest(list(trials(r,run)))==pin)
        interval='320' if r['block']%2 else '80'
        changes=[(t,q) for t,q in r['ref'] if t<r['stop']]
        calls=[]
        for job in r['episodes']:
            seq=tuple((c['verb'],c['status']) for c in job['calls'])
            for i,c in enumerate(job['calls']):
                # No reference to the current or any later return in the replay.
                key=seq[:i]+((c['verb'],None),)
                calls.append((c['send'],key))
        for (start,q),end in zip(changes[1:],[t for t,q in changes[2:]]+[r['stop']]):
            table=counts[interval]
            table['n'+str(q)]+=1
            choices=[(t,k) for t,k in calls if start<t<min(end,start+250*MS)]
            if choices:
                _,key=min(choices)
                mask=run(key)[-1][0]
                table['available'+str(q)]+=1
                table['right'+str(q)]+=int(mask==1<<q)
                table['excluded'+str(q)]+=int(not (mask&1<<q))
                first_keys[q,key]+=1
    from capture385c import read, controls
    for name in ('routine313','routine313b','routine313c','routine314','routine316'):
        for r in (controls(name) if name=='routine316' else read(name)):
            seq=tuple((c['method'],c['status']) for c in r['calls'][:-1])
            routines[seq+((0,None),)]+=1
    overlap={}
    plan=load('results385e')['clean']['cover']
    for q in range(6):
        n,h,e,c=[sum(group[k+str(q)] for group in counts.values())
                 for k in ('n','right','excluded','available')]
        check([n,h,e]==plan['first'+str(q)][:3])
        keys={k for p,k in first_keys if p==q and k in routines}
        if q==1:
            check(keys=={((0,200),(0,None))})
            check(run(next(iter(keys)))[-1][0]==3)
        overlap[str(q)]=[len(keys),sum(first_keys[q,k] for k in keys),sum(routines[k] for k in keys)]
        print(q,[(v['right'+str(q)],v['available'+str(q)],v['n'+str(q)]) for v in counts.values()],
              'same as routine',overlap[str(q)])
    check(sum(v for g in counts.values() for k,v in g.items() if k.startswith('available'))==72)
    new=load('results385e')
    for k in range(32):
        row=new['burst']['cover']
        for field in ('first','all'):
            parts=[row[('first' if field=='first' else 'q')+str(q)][k] for q in range(6)]
            check([sum(xs) for xs in zip(*parts)]==row[field][k])
    store('check385e.json',dict(by_interval={s:dict(t) for s,t in counts.items()},
          overlap=overlap,columns=['common_keys','episode_first','routine_last']))


if __name__=='__main__':
    main()
