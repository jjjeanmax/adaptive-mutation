"""Audit all seven causal selectors before joining any phase labels."""
from bisect import bisect_left, bisect_right
from collections import defaultdict, Counter
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import random
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure119 as m
from verify119 import rebuild, validate
from score117 import stats, s, study, require, read, summarize, transitions, reference
from stale117 import visible, GRID


def decide(log, rows, i, name):
    if name in ('agree','confirm'):
        return reference(log,i,name)
    require(name in m.RULES, 'unknown rule')
    _,_,q,interval,_,_,ready,top,p=rows[i]
    if q!=6 or not ready or name=='current' or p<=500_000:
        return i,q
    previous=rows[i-1][2] if i else 6
    support={'majority':True, 'prior_only':interval==6 and previous==top,
             'interval_only':interval==top,
             'renew':(previous if interval==6 else interval)==top}
    return i,top if support[name] else 6


def verify_calls(rows,pins):
    validate(rows)
    require(set(pins)==set(m.RULES),'missing method')
    log,times,_=s.timed([r[:6] for r in rows])
    return {name:s.old.replay(log,times,name,pins[name],
                  selector=lambda log,i,k:decide(log,rows,i,k)) for name in m.RULES}


def checked(folder,mode):
    trace=read(mode+'119_trace')
    require(mode in m.CONDITIONS and trace['mode']==mode and
            trace['files']=={k:m.sha(m.HERE/k) for k in m.FILES},'plan or code drift')
    offset=m.CONDITIONS.index(mode)
    loss=random.Random(1192026+offset)
    delay=random.Random(1193026+offset)
    group=[]
    timers=[]
    digest=sha256()
    for rec,saved in zip(m.runs(folder,'r06'),trace['runs'],strict=True):
        _,_,seal=rebuild(rec,saved,mode,loss,delay)
        digest.update(seal)
        rows=s.p.decode(saved[3])
        calls=verify_calls(rows,saved[4])
        group.append((rec,calls,rows))
        timers.extend(r[1] for r in rows)
    require(len(group)==216==len(set(r['run_id'] for r,_,_ in group)),'coverage')
    timers.sort()
    n=len(timers)
    return group,dict(input_hash=digest.hexdigest(),calls=n,decisions=n*len(m.RULES),
                      cycle_ns=dict(central=timers[n//2-1:n//2+1],p95=timers[(95*n-1)//100],
                                    maximum=max(timers),over_step=sum(t>m.STEP for t in timers)))


def calibration(ref,rows,calls,bins):
    """Reliability of the proposed top score, independently of the final code."""
    ts,qs=ref
    for i,(_,_,q,y,_,_,observed,top,p) in enumerate(rows):
        if not observed:
            continue
        t=calls['current'][i][0]
        truth=qs[bisect_left(ts,t)-1]
        hit=int(top==truth)
        name=('raw' if q!=6 else 'interval' if calls['interval_only'][i][4]!=6
              else 'prior' if calls['prior_only'][i][4]!=6 else 'unresolved')
        for category in ('all',name):
            bins[category,min(p//100000,9)].update(n=1,score_sum=p,correct=hit,
                                       squared_error_sum=(p-1_000_000*hit)**2)


def grid(ref,answers,profile,cells):
    ts,qs=ref
    public=visible([(t,a,q) for t,a,_,_,q in answers],GRID)
    out=[]
    for i,(use,item) in enumerate(zip(GRID,public,strict=True)):
        q=qs[bisect_right(ts,use)-1]
        kind=('absent' if item is None else 'correct' if item[2]==q
              else 'uncertain' if item[2]==6 else 'wrong')
        cells[profile,q,i%4][kind]+=1
        out.append(kind)
    return out


def changes(old,new):
    result=Counter()
    for a,b in zip(old,new,strict=True):
        if a!=b:
            result[a+'/'+b]+=1
    return result


def compare(value,alarms):
    z=value['renew']
    targets=('current','confirm')
    def passed(r):
        return 18-len({tuple(item[:2]) for item in r['failed']})
    tests=dict(more_grid_hits=all(z['grid']['total']['correct']>value[k]['grid']['total']['correct']
                                   for k in targets),
               less_grid_error=z['grid']['total']['wrong']<value['confirm']['grid']['total']['wrong'],
               groups=all(passed(z)>=passed(value[k]) for k in ('agree','confirm')),
               no_new_alarms=not (alarms['renew']-alarms['agree']),
               absolute=passed(z)==z['grid']['passed']==18)
    return dict(passed=all(tests.values()),criteria=tests,
                new_alarms=len(alarms['renew']-alarms['agree']))


def evaluate(group,pad):
    cells={name:defaultdict(Counter) for name in m.RULES}
    alarms={name:set() for name in m.RULES}
    shifts={name:Counter() for name in m.RULES}
    trend={name:Counter() for name in m.RULES}
    phases={name:[Counter() for _ in range(6)] for name in m.RULES}
    changes_by_stream=[]
    histories=[]
    for rec,answers,_ in group:
        ref=stats.reference(rec)
        normal=rec['scenario']==0
        profile=rec['profile']
        calls={name:[(t,end+pad,prev,off,q) for t,end,prev,off,q in items]
               for name,items in answers.items()}
        histories.append((profile,normal,ref,calls,None))
        old=transitions(ref,calls['confirm'])
        view={name:grid(ref,items,profile,cells[name]) for name,items in calls.items()}
        base=view['confirm']
        changes_by_stream.append([profile,int(normal),*[[
            view[k].count('correct'),view[k].count('wrong'),view[k].count('uncertain'),
            view[k].count('absent')] for k in m.RULES]])
        for name,items in calls.items():
            if normal and any(q not in (0,6) for _,_,_,_,q in items):
                alarms[name].add(rec['run_id'])
            shifts[name].update(changes(base,view[name]))
            for k in ('correct','wrong'):
                diff=view[name].count(k)-base.count(k)
                trend[name][k+('_increased' if diff>0 else '_same' if diff==0 else '_decreased')]+=1
            for key,lag in transitions(ref,items).items():
                before=old[key]
                prior=before is not None and before<=s.DUE
                hit=lag is not None and lag<=s.DUE
                phases[name][key[1]].update(n=1,hit=int(hit),added=int(hit and not prior),
                             lost=int(prior and not hit),late=int(lag is not None and not hit),
                             missing=int(lag is None))
    result={}
    for name in m.RULES:
        item=study.score(histories,name,'total')
        item.pop('changes')
        item.update(changes_vs_confirm=shifts[name],streams_vs_confirm=trend[name],
                    transitions=phases[name])
        item['grid']=summarize(cells[name])
        item['grid']['total']=sum(cells[name].values(),Counter())
        item['grid']['phase']=[sum((c for (_,j,_),c in cells[name].items() if j==q),Counter())
                               for q in range(6)]
        require(item['alerts']['alarm']==len(alarms[name]) and
                sum(c['n'] for c in phases[name])==2594,'alarm or interval mismatch')
        result[name]=item
    return dict(results=result,checks=compare(result,alarms),stream_order=list(m.RULES),
                streams=changes_by_stream)


def score(folder,mode):
    group,counts=checked(folder,mode)
    bins=defaultdict(Counter)
    for rec,calls,rows in group:
        calibration(stats.reference(rec),rows,calls,bins)
    calibration_rows=[[group_id,j,c] for (group_id,j),c in sorted(bins.items())]
    return dict(mode=mode,counts=counts,calibration=calibration_rows,
                trace=m.sha(m.HERE/(mode+'119_trace.json')),
                measured=evaluate(group,0),delay5=evaluate(group,5_000_000))


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        output=score(Path(folder),mode)
        stats.write(mode+'119_result',output,flags)
        print(mode,output['measured']['checks'],output['delay5']['checks'],flush=True)
