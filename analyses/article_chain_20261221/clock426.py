"""Cross-check event timestamps against independently logged operator actions.
Use --live for a fresh read of public metadata only. Never fetch page bodies.
"""
import json
from collections import Counter
from pathlib import Path
import sys
from datetime import timedelta, datetime

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from external426 import START, query, require, iso, HOUR, DAY

# Minute precision. Operator records, not estimates of affected user downtime.
MILESTONES = (('disable_started',15,29),('read_only',15,32),
              ('status',15,36),('writes',17,5))
CUTS = [3600*h+60*m for _,h,m in MILESTONES]
FILE = HERE/'clock426.json'


def measure():
    events=query(START,'delete')
    prior=Counter()
    first=None
    records=[]
    for t,page,_ in events:
        if HOUR<=t<HOUR+3600:
            previous=sum(prior[s] for s in range(t-60,t))
            hit=previous>31
            if hit and first is None:
                first=t
            records.append((t,page,hit))
        prior[t]+=1
    require(first is not None, 'no crossing')
    returns=query(START,'restore')
    out=dict(first=iso(START+timedelta(seconds=first)), before=sum(t<first for t,_,_ in records))
    span=Counter()
    outcomes=Counter()
    for t,page,hit in records:
        targets=[s for s,p,_ in returns if page and page==p and t<s<=t+DAY]
        if targets:
            r=min(targets)
            span['before_readonly' if r<CUTS[1] else 'read_minute' if r<CUTS[1]+60
                 else 'before_writes' if r<CUTS[3] else 'write_minute' if r<CUTS[3]+60
                 else 'later']+=1
        else:
            span['unmatched']+=1
        key='before_disable' if t<CUTS[0] else 'disable_minute' if t<CUTS[0]+60 else (
            'before_readonly' if t<CUTS[1] else 'read_minute' if t<CUTS[1]+60 else 'after_read_minute')
        outcomes[key]+=1
    out.update(restore=dict(span), event=dict(outcomes),
               flagged=sum(int(hit) for t,page,hit in records),
               clocks={k:dict(minute=iso(START+timedelta(seconds=b)),
                              before=sum(t<b for t,p,h in records),
                              within=sum(b<=t<b+60 for t,p,h in records),
                              min_lead=b-first-1,max_lead=b+60-first)
                       for (k,_,_),b in zip(MILESTONES,CUTS,strict=True)})
    return out


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--live']),'usage')
    d=measure() if sys.argv[1:] else json.loads(FILE.read_bytes())
    print(json.dumps(d,sort_keys=True))
    ref=json.loads((HERE/'external426.json').read_bytes())
    ext=ref['days']['2026-03-05']
    require(ref['minute_clocks']['earlier_days']==dict(limit=31,first_utc=d['first'],
             strictly_before=d['before']),'first alert')
    first=int((datetime.fromisoformat(d['first'])-START).total_seconds())
    e=d['event']
    for (tag,_,_),cut in zip(MILESTONES,CUTS,strict=True):
        clock=d['clocks'][tag]
        require(clock['minute']==iso(START+timedelta(seconds=cut)) and
                clock['min_lead']==cut-first-1 and clock['max_lead']==cut+60-first,'times')
    require(d['clocks']['disable_started']['before']==e['before_disable'] and
            d['clocks']['disable_started']['within']==e['disable_minute'] and
            d['clocks']['read_only']['before']==sum(e[k] for k in
                ('before_disable','disable_minute','before_readonly')) and
            d['clocks']['read_only']['within']==e['read_minute'],'alignment')
    info=next(x for x in ext.values() if isinstance(x,dict) and x.get('deleted')==2248)
    base=info['rules']['60s_lag0']
    require(sum(d['event'].values())==sum(d['restore'].values())==info['deleted'],'counts')
    require(d['restore'].get('unmatched',0)+info['restored_in_24h']==info['deleted'],'restore')
    require(d['flagged']==base['flagged'] and d['before']==base['deleted_strictly_before_first_flag'],'limit')
    if sys.argv[1:]:
        data=json.dumps(d,ensure_ascii=False,indent=2,sort_keys=True)+'\n'
        if FILE.exists():
            require(json.loads(FILE.read_bytes())==d,'replay changed')
        else:
            with FILE.open('x',encoding='utf8',newline='\n') as f:
                f.write(data)
