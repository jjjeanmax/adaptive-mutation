"""Paired seven-policy measurement on new delivery schedules and retrospective replays."""
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score112 as v
from score112 import stats, read, require, study, s, clocks, changes, marks, selector
from entry112 import prefix
from choose113 import selector as recent
from verify113 import archived, b
from observed113 import feed, MODES as PREVIOUS, first, fresh
from phase_recent_read import MODES
import paired112 as paired

NEW = ('single113','bursts113')
RULES = b.RULES


def rows_for(root, mode):
    if mode in NEW:
        for record,events,_,rows,pins in archived(root,mode[:-3]):
            yield record,events,rows,pins
    else:
        require(mode in PREVIOUS,'unknown mode')
        yield from feed(root,mode)


def replay(mode,events,rows,pins):
    log,times,_=s.timed(rows)
    flags=marks(events,len(log))
    fn=selector(flags)
    if mode in NEW:
        require(set(pins)==set(RULES),'missing or unplanned rules')
    if 'confirm' not in pins:
        require(mode in v.OLD[:2],'missing control')
        s.old.replay(log,times,'repeated',pins['repeated'],selector=fn)
    calls={m:s.old.replay(log,times,m,pins.get(m),selector=fn) for m in ('agree','confirm')}
    reference=[(i+c[3],c[4]) for i,c in enumerate(calls['confirm'])]
    calls['entry']=s.old.replay(log,times,'entry',pins.get('entry'),selector=prefix(log,flags,reference,'entry'))
    choose=recent(log,flags,reference)
    for m in MODES:
        calls[m]=s.old.replay(log,times,m,pins.get(m),selector=choose)
    return calls


def matched(staged):
    roster=[r for r,_,_,_ in staged.values()]
    pairs={name:paired.pairs(roster,first=name=='first') for name in paired.SIZES}
    require({k:len(val) for k,val in pairs.items()}==paired.SIZES,'pair counts')
    streams={uid:val[:3] for uid,val in staged.items()}
    return paired.inspect(streams,pairs,RULES)[0]


def gate(data,base,added_alarms):
    gained=set(data['hits'])-set(base['hits'])
    lost=set(base['hits'])-set(data['hits'])
    delta=data['phase'][0]['wrong']-base['phase'][0]['wrong']
    groups=sum(data['passed'])-sum(base['passed'])
    return dict(gained=sorted(gained),lost=sorted(lost),extra_alarms=added_alarms,
                delta_q0_wrong=delta,delta_groups=groups,
                passed=bool(gained and not lost and not added_alarms and delta<=0 and groups>=0))


def transitions(group, staged, method):
    out=Counter()
    for uid,(_,_,(times,labels),results,_) in group.items():
        events=staged[uid][1]
        calls=results[method]
        for j in range(1,len(labels)):
            left=times[j]
            if left>=s.STOP or (labels[j-1],labels[j])!=(4,5):
                continue
            right=min(times[j+1],s.STOP) if j+1<len(times) else s.STOP
            i=first(calls,left,right)
            if i is None:
                continue
            cut=calls[i][0]+calls[i][3]*50_000_000
            counts=fresh(events,left,right,cut)
            out.update(counts)
            if first(results['confirm'],left,right) is None:
                out.update({'gain_'+k:x for k,x in counts.items()})
    return out


def compute(root,mode):
    staged={}
    for rec,events,rows,pins in rows_for(root,mode):
        calls=replay(mode,events,rows,pins)
        uid=rec['run_id']
        require(uid not in staged,'duplicate')
        staged[uid]=rec,events,calls,clocks(rows)['parsed']
    require(len(staged)==216,'roster')
    group={uid:(r['profile'],r['scenario']==0,stats.reference(r),calls,parsed)
           for uid,(r,_,calls,parsed) in staged.items()}
    order=read('transfer111_result')['order_sha256']
    alarms={m:{uid for uid,(_,normal,_,calls,_) in group.items()
               if normal and any(c[4] not in (0,6) for c in calls[m])} for m in RULES}
    results={}
    for m in RULES:
        views=study.VIEWS if mode in NEW else ('total',)
        details={view:v.measure_group(group,m,view,order) for view in views}
        z=details['total']
        require(z['alerts']['alarm']==len(alarms[m]),'routine alarms')
        if m not in ('agree','confirm'):
            z['edits']=changes(group.values(),m)
        if mode not in NEW:
            z.pop('cells')
            z.pop('delays_ns')
        results[m]=details
    for m in RULES:
        z=results[m]['total']
        z['gate']=gate(z,results['confirm']['total'],len(alarms[m]-alarms['confirm']))
        z['evidence']=transitions(group,staged,m)
        require(z['evidence']['n']==len(z['hits']) and
                z['evidence']['gain_n']==len(z['gate']['gained']),'onset count')
    if mode in PREVIOUS:
        if mode=='start112':
            old=read('start_score112_result')['results']
        else:
            old=dict(confirm=read('score112_result')[mode]['results']['confirm'],
                     entry=read('entry112_result')[mode]['entry'])
        for m in ('entry','confirm'):
            for k in ('alerts','totals','hits','passed','failed','short'):
                require(old[m]['total'][k]==results[m]['total'][k],'old outcome')
    return dict(pairs=matched(staged),results=results,trace=v.sha(v.HERE/(mode+'_trace.json')))


def evaluate(arg):
    with localcontext() as ctx:
        ctx.prec=60
        row=compute(*arg)
    print(arg[1],[(sum(x['total']['passed']),len(x['total']['hits']),x['total']['phase'][0]['wrong'],
                   x['total']['alerts']['alarm']) for x in row['results'].values()],flush=True)
    return row


if __name__=='__main__':
    from concurrent.futures import ProcessPoolExecutor
    folder,scope,workers,*options=sys.argv[1:]
    require(scope in ('old','new'),'scope')
    modes=PREVIOUS if scope=='old' else NEW
    with ProcessPoolExecutor(max_workers=int(workers)) as pool:
        out=dict(zip(modes,pool.map(evaluate,[(Path(folder),m) for m in modes]),strict=True))
    stats.write(scope+'113_result',out,options)
