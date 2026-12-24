"""Post hoc boundary check on previously measured clocks. No refitting or retiming."""
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score112 as v
from score112 import ALL, stats, read, require, study, s, clocks, changes
from choose112 import marks, selector
from phase_read_start import MODES, EntryDecision
from phase_pulse import ReadHistory,token


def prefix(log, flags, reference, mode):
    """Derive the two start-only variants, independently of the online state."""
    full = selector(flags)
    rule = 'prompt' if mode=='front' else 'pulse'
    def select(log, i, name):
        require(mode==name,'different variant')
        j,q = reference[i]
        k,x = full(log,i,rule)
        if k<j and not any(5 in row[3:5] for row in log[max(0,i-10):i]):
            return k,x
        if mode=='entry' and not any(5 in row[3:5] for row in log[max(0,j-10):j]):
            return full(log,i,'dispute')
        return j,q
    return select


def causal(log,events,reference):
    steps = [[] for _ in log]
    for i,(k,q) in enumerate(reference):
        steps[k].append((i+4,q,'observed' if q!=6 else 'uncertain'))
    decisions = {m:EntryDecision(m) for m in MODES}
    history = ReadHistory()
    got = {m:{} for m in MODES}
    offset = 0
    for i,row in enumerate(log):
        tick = i+4
        batch = []
        while offset<len(events) and events[offset]['received_s']<tick/20:
            e=events[offset]
            batch.append((round(e['occurred_s']*1_000_000_000),token(e)))
            offset += 1
        flags = dict(final=i==len(log)-1,available=True)
        age = history.update('one',tick,batch,**flags)
        for m,obj in decisions.items():
            for n,q,_ in obj.apply('one',tick,row[3],row[4],row[22],steps[i],age,**flags):
                require(n-4 not in got[m],'duplicate')
                got[m][n-4] = i,q
    require(not history.entries and all(not obj.last and not obj.base.entries for obj in decisions.values()),
            'state on close')
    return got


def compare(root,mode):
    staged={}
    for rec,events,rows,calls in v.replays(root,mode):
        log,times,_ = s.timed(rows)
        reference = [(i+row[3],row[4]) for i,row in enumerate(calls['confirm'])]
        flags = marks(events,len(rows))
        checks = causal(log,events,reference)
        for m in MODES:
            calls[m]=s.old.replay(log,times,m,selector=prefix(log,flags,reference,m))
            require(checks[m]=={i:(i+r[3],r[4]) for i,r in enumerate(calls[m])},'decision mismatch')
            if rec['scenario']==0:
                require(calls[m]==calls['confirm'],'routine stream change')
        staged[rec['run_id']]=rec,calls,clocks(rows)['parsed']
    group={uid:(r['profile'],r['scenario']==0,stats.reference(r),calls,parsed)
           for uid,(r,calls,parsed) in staged.items()}
    out={}
    for m in MODES:
        views={}
        for view in ('total','delay5'):
            row=study.score(group.values(),m,view)
            for k in ('cells','changes'):
                row.pop(k)
            if view=='total':
                row['edits']=changes(group.values(),m)
            spans=v.transitions(group,m,view)
            hits=[i for i,k in enumerate(sorted(spans)) if v.timely(spans[k][1])]
            if view=='total':
                require(row['visible']['q45_hit']==len(hits),'holding mismatch')
            row['hits']=hits
            row['short']=[i for i in hits if spans[sorted(spans)[i]][0]]
            views[view]=row
        out[m]=views
    return out


def evaluate(arg):
    with localcontext() as ctx:
        ctx.prec=60
        return compare(*arg)


if __name__=='__main__':
    from concurrent.futures import ProcessPoolExecutor
    folder,workers,*flags=sys.argv[1:]
    with ProcessPoolExecutor(max_workers=int(workers)) as pool:
        out=dict(zip(ALL,pool.map(evaluate,[(Path(folder),m) for m in ALL]),strict=True))
    stats.write('entry112_result',out,flags)
