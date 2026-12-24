"""Paired transition detection and premature q0 risk on the fully checked schedule."""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import Decimal, localcontext
from pathlib import Path
import sys
from verify120 import m, checked, require, stats
from score119 import study, grid, summarize, transitions
from stale117 import visible, GRID
import unsafe120 as risk


def flags(ref,items,times):
    """Recover the one effective response even if packets are superseded."""
    _,held=risk.schedule(items,times,times)
    return {i for i,(l,r,_) in enumerate(risk.periods(ref))
            if any(start<r and end>l for start,end,_ in held)}


def at_use(items,truth):
    seen=visible([(t,a,q) for t,a,_,_,q in items],GRID)
    return {(i,q) for i,(q,y) in enumerate(zip(truth,seen,strict=True)) if q and y and y[2]==0}


def paired(actual,previous):
    return dict(n=len(actual),added=len(actual-previous),lost=len(previous-actual),
                shared=len(actual&previous))


def hit(lag):
    return lag is not None and lag<=risk.DUE


def evaluate(group,names,pad,exposure=None):
    records=[]
    cells={name:defaultdict(Counter) for name in names}
    by_phase={name:[Counter() for q in range(6)] for name in names}
    profiles={name:defaultdict(Counter) for name in names}
    changes={name:Counter() for name in names}
    alarms={name:set() for name in names}
    for record,answers,raw in group:
        ref=stats.reference(record)
        ts,qs=ref
        normal=record['scenario']==0
        profile=record['profile']
        calls={name:[(t,end+pad,prev,off,q) for t,end,prev,off,q in answers[name]]
               for name in names}
        records.append((profile,normal,ref,calls,None))
        old=transitions(ref,calls['renew'])
        truth=[qs[bisect_right(ts,t)-1] for t in GRID]
        old_false=at_use(calls['renew'],truth)
        times=[t+pad for t in risk.clocks(raw)['total']]
        before=flags(ref,calls['renew'],times)
        for name,items in calls.items():
            grid(ref,items,profile,cells[name])
            if normal and any(q not in (0,6) for _,_,_,_,q in items):
                alarms[name].add(record['run_id'])
            after=flags(ref,items,times)
            false=at_use(items,truth)
            changes[name].update({'interval_'+k:n for k,n in paired(after,before).items()})
            changes[name].update({'grid_'+k:n for k,n in paired(false,old_false).items()})
            changes[name].update('new_q'+str(q) for _,q in false-old_false)
            changes[name].update('removed_q'+str(q) for _,q in old_false-false)
            for key,lag in transitions(ref,items).items():
                j,q=key
                if qs[j-1]!=3:
                    continue
                now,prior=hit(lag),hit(old[key])
                change=dict(n=1,hit=int(now),added=int(now and not prior),
                            lost=int(prior and not now),late=int(not now and lag is not None),
                            missing=int(lag is None))
                by_phase[name][q].update(change)
                if q==0:
                    profiles[name][profile].update(change)
    out={}
    for name in names:
        z=study.score(records,name,'total')
        z.pop('changes')
        z.update(from_three=by_phase[name],profiles=profiles[name],exposure_change=changes[name],
                 extra_alarms=len(alarms[name]-alarms['agree']))
        g=z['grid']=summarize(cells[name])
        g['total']=sum(cells[name].values(),Counter())
        g['phase']=[sum((c for (_,j,_),c in cells[name].items() if j==q),Counter()) for q in range(6)]
        require(z['alerts']['alarm']==len(alarms[name]) and by_phase[name][0]['n']==102
                and g['total'].total()==102816 and z['totals']['n']==103032,'coverage')
        if exposure is not None:
            measured=exposure[name]['all']
            require(measured['intervals_visible']==changes[name]['interval_n']
                    and measured['grid_q0']<=g['phase'][3]['wrong'],'exposure')
        out[name]=z
    return out


def gate(results,exposure):
    obj=results['cadence']
    base=results['renew']
    hits=obj['from_three'][0]['hit']
    checks=dict(on_time=hits>=82 and hits>base['from_three'][0]['hit'],
                no_new_interval=obj['exposure_change']['interval_added']==0,
                duration=Decimal(exposure['cadence']['all']['q0_ns'])<=Decimal(exposure['renew']['all']['q0_ns']),
                more_correct=obj['grid']['total']['correct']>base['grid']['total']['correct'],
                no_more_errors=obj['grid']['total']['wrong']<=base['grid']['total']['wrong'],
                absolute=sum(obj['passed'])==obj['grid']['passed']==18)
    return dict(conditions=checks,passed=all(checks.values()))


def score(folder,mode):
    group,meta=checked(folder,mode)
    exposure=risk.aggregate(group,m.RULES)
    main=evaluate(group,m.RULES,0,exposure['total'])
    later=evaluate(group,('agree','renew','cadence'),5_000_000)
    return dict(mode=mode,trace=m.sha(m.HERE/(mode+'120_trace.json')),meta=meta,
                results=main,delay5=later,exposure=exposure,gate=gate(main,exposure['total']))


if __name__=='__main__':
    folder,mode,*options=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        output=score(Path(folder),mode)
    stats.write(mode+'120_result',output,options)
    print(mode,output['gate'],output['results']['cadence']['from_three'][0])
