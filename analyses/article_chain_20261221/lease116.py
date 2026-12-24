"""Paired passive receiver replay. Decisions precede access to reference intervals."""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import Decimal, localcontext
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from score115 import certified, b, s, stats, read, require, clocks
from held108 import Early, Evidence, Support, Corroboration, Recheck, TASK
from phase_lease import LeaseReceiver, RULES
from phase_linked_return import Linked, LinkedReceiver
from phase_recheck import RecheckReceiver
from phase_monitor import STEP, ALL, DUE

NAMES = ('confirm','linked','cut50','cut100',*RULES)
KINDS = ('absent','uncertain','correct','wrong')
GRID = [(i+4)*STEP+STEP//2 for i in range(476)]


def packets(rows, events, aux, calls):
    """Regenerate the two wire messages from delivered prefixes and sealed classifier scores."""
    early, hist = Early('both'), Evidence('sustained')
    access, corroborate = Support('access'), Corroboration('repeated')
    check, link = Recheck('confirm'), Linked()
    seen = {k:set() for k in ('confirm','linked')}
    for i, (row, (_,batch), extra) in enumerate(zip(rows,b.slices(events,b.GRID),aux,strict=True)):
        _,_,x,y,p4,p5,observed = row
        tick = i+4
        flags = dict(final=i==len(rows)-1,available=True)
        a = early.update(TASK,tick,x,y,p4,**flags)
        h = hist.apply(TASK,tick,x,y,p5,a,**flags)
        c = access.apply(TASK,tick,x,y,p5,h,**flags)
        d = corroborate.apply(TASK,tick,x,y,p5,c,**flags)
        main = check.apply(TASK,tick,x,y,p5,d,**flags)
        http = [dict(e,occurred_ns=round(e['occurred_s']*1e9)) for e in batch if e['source']=='http']
        quick = link.apply(TASK,tick,x,y,main,http,extra['regular'],observed=bool(observed),up=True,**flags)
        for k,outputs in (('confirm',main),('linked',quick)):
            for cut,q,_ in outputs:
                item = calls[k][cut-4]
                require(cut not in seen[k] and (item[3],item[4])==(tick-cut,q),'wire mismatch')
                seen[k].add(cut)
        h = dict(session=TASK[0],task=TASK[1],tick=tick,final=flags['final'],
                 source='observed' if observed else 'empty_window')
        direct = any(t==tick for t,_,_ in main)
        preview = None if direct else next((q for t,q,_ in quick if t==tick),None)
        yield (dict(h,mode='confirm',responses=[list(v) for v in main]),
               dict(h,mode='linked',responses=[list(v) for v in quick]),preview)
    require(all(len(z)==len(rows) for z in seen.values()),'missing responses')


def timeline(messages, rx):
    """Never infer an expiry from when the next packet will arrive."""
    old, fast = RecheckReceiver(), LinkedReceiver()
    rules = {k:LeaseReceiver(k) for k in RULES}
    history = {m:[] for m in NAMES}
    accelerated = set()
    for (main,quick,hint), t in zip(messages,rx,strict=True):
        if hint is not None:
            accelerated.add(main['tick']*STEP)
        packet = dict(main,mode='lease',preview=hint,returns_available=True)
        base = old.receive(main,t)
        linked = fast.receive(quick,t)
        views = dict(confirm=base,linked=linked,cut50=linked,cut100=linked)
        views.update({k:obj.receive(packet,t) for k,obj in rules.items()})
        if t>=s.STOP:
            continue
        for mode,v in views.items():
            expires = v.expires_ns
            if mode in ('cut50','cut100') and v.request_ns in accelerated:
                expires = v.request_ns + (STEP if mode=='cut50' else 2*STEP)
            q = v.possible[0] if v.possible!=ALL else 6
            token = (expires, q, v.reason=='preview', v.request_ns)
            if not history[mode] or history[mode][-1][1:]!=token:
                history[mode].append((t,*token))
    require(all(not obj.pending for obj in rules.values()),'open preview')
    return history, len(accelerated)


def at(events):
    times=[x[0] for x in events]
    require(times==sorted(times),'time reversal')
    def find(t,q):
        j=bisect_right(times,t)-1
        if j<0 or events[j][1] is None or t>=events[j][1]:
            return 'absent', None
        _,_,value,pre,_=events[j]
        if value==6:
            return 'uncertain',None
        return ('correct' if q==value else 'wrong'),(value if pre else None)
    return find


def cells():
    return [Counter() for q in range(6)]


def bounds(ref,history):
    ts,qs=ref
    require(len(ts)==len(qs) and ts[0]>=0 and ts[0]<GRID[0] and
            ts==sorted(set(ts)) and all(q in range(6) for q in qs),'reference')
    cuts={t for t in ts if t<s.STOP}
    cuts.add(s.STOP)
    for rows in history.values():
        for t,expiry,*_ in rows:
            cuts.update(k for k in (t,expiry) if k is not None and ts[0]<k<s.STOP)
    return sorted(cuts)


def evaluate(ref,history,profile,totals):
    ts,qs=ref
    cuts=bounds(ref,history)
    views={k:at(v) for k,v in history.items()}
    joined={k:cells() for k in views}
    for a,z in zip(cuts,cuts[1:]):
        q=qs[bisect_right(ts,a)-1]
        baseline=views['confirm'](a,q)[0]
        for mode,lookup in views.items():
            value,preview=lookup(a,q)
            joined[mode][q][baseline+'/'+value]+=z-a
            if preview is not None:
                totals[mode]['preview'][q]['q'+str(preview)]+=z-a
    for i,t in enumerate(GRID):
        q=qs[bisect_right(ts,t)-1]
        for mode,lookup in views.items():
            value=lookup(t,q)[0]
            totals[mode]['grid'][profile,q,i%4][value]+=1
    for mode,table in joined.items():
        dest=totals[mode]
        delta=Counter()
        for q,col in enumerate(table):
            dest['joint'][q].update(col)
            for pair,d in col.items():
                a,z=pair.split('/')
                delta[a]-=d
                delta[z]+=d
        require(sum(c.total() for c in table)==s.STOP-ts[0],'time balance')
        for k in ('correct','wrong'):
            sign='same' if not delta[k] else 'more' if delta[k]>0 else 'less'
            dest['streams'][k+'_'+sign]+=1

def strings(values):
    return {k:format(v,'f') for k,v in values.items()}


def summarize(data):
    def one(joint):
        values=Counter({k:0 for k in KINDS})
        for pair,d in joint.items():
            values[pair.split('/')[1]]+=d
        return dict(ns=strings(values),joint_ns=strings(joint))
    table=data['joint']
    grid=data['grid']
    require(len(grid)==72 and sum(c.total() for c in grid.values())==216*len(GRID),'grid')
    failed=[]
    for (profile,q,lane),c in sorted(grid.items()):
        n=c.total()
        require(n>0,'empty cell')
        if 5*c['correct']<4*n or 20*c['wrong']>n:
            failed.append([profile,q,lane,n,c['correct'],c['wrong']])
    return dict(total=one(sum(table,Counter())),phase=[one(x) for x in table],
                preview_ns=[strings(x) for x in data['preview']],streams=data['streams'],
                grid=dict(total=sum(grid.values(),Counter()),
                          phases=[sum((c for (_,j,_),c in grid.items() if q==j),Counter())
                                  for q in range(6)],
                          passed=18-len({tuple(it[:2]) for it in failed}),failed=failed,
                          cells=[[p,q,lane,c] for (p,q,lane),c in sorted(grid.items())]))


def gate(data):
    def value(m,k,q=None):
        d=data[m]
        return Decimal((d['total'] if q is None else d['phase'][q])['ns'][k])
    checks=dict(less_wrong_than_linked=value('fill50','wrong')<value('linked','wrong'),
                retain_correct=value('fill50','correct')>=value('confirm','correct'),
                no_extra_unresolved=sum(value('fill50',k)-value('confirm',k)
                                        for k in ('uncertain','absent'))<=0)
    for q in (0,4):
        checks[f'no_extra_q{q}_wrong']=value('fill50','wrong',q)<=value('confirm','wrong',q)
    return dict(checks,passed=all(checks.values()))


def audit(folder,mode):
    known=read(mode+'115_result')
    pin=b.sha(b.HERE/(mode+'115_trace.json'))
    require(known['trace']==pin,'trace')
    controls=read('common115_result')[mode]['comparison']['confirm']
    totals={clock:{k:dict(joint=cells(),preview=cells(),grid=defaultdict(Counter),streams=Counter())
                   for k in NAMES} for clock in ('recorded','extra5')}
    n=accelerated=0
    trace=read(mode+'115_trace')['runs']
    for group,stream,saved in zip(certified(folder,mode),b.streams(folder,mode),trace,strict=True):
        r,calls,rx,*_=group
        require(r['run_id']==stream[0]['run_id']==saved[0],'input order')
        raw=s.p.decode(saved[3])
        messages=list(packets(raw,stream[1],stream[3],calls))
        cost=clocks([[a,d+5_000_000,*rest] for a,d,*rest in raw])['total']
        recorded,hints=timeline(messages,rx)
        extra,check=timeline(messages,cost)
        require(hints==check,'indication depends on receiver clock')
        accelerated+=hints
        n+=1
        ref=stats.reference(r)
        evaluate(ref,recorded,r['profile'],totals['recorded'])
        evaluate(ref,extra,r['profile'],totals['extra5'])
        if n%72==0:
            print(mode,n,flush=True)
    require(n==216,'population')
    for col,saved in zip(totals['recorded']['linked']['joint'],controls['phases'],strict=True):
        require(col=={k:Decimal(v) for k,v in saved['joint_ns'].items()},'baseline duration mismatch')
    results={clock:{m:summarize(z) for m,z in group.items()} for clock,group in totals.items()}
    return dict(trace=pin,streams=n,accelerated=accelerated,clocks=results,
                primary={clock:gate(group) for clock,group in results.items()})


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        stats.write(mode+'116_result',audit(Path(folder),mode),flags)
