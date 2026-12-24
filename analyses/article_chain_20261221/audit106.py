"""Count affected streams and families, separating routine streams from q0 windows."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score106 as s

METHODS = ('agree', 'access', 'repeated')


def tally(rows,ts,qs,normal):
    out = Counter()
    held = s.effective([a[:4] for a in rows],s.r.HORIZON)
    if normal:
        s.require(set(qs)=={0},'invalid routine label')
    for cut,end,call,off,q in rows:
        pos = bisect_left(ts,cut)-1
        # A query on the right boundary samples the left limit. Its receipt
        # cannot be in the recording and never adds to the live count.
        s.require(pos>=0 and 0<=cut<=s.r.HORIZON and end>=cut,'time')
        stop = min(s.r.HORIZON,ts[pos+1]) if pos+1<len(ts) else s.r.HORIZON
        ref = qs[pos]
        label = s.stats.verdict(ref,end,cut,stop,q)
        out['n'] += 1
        out[label] += 1
        out['routine_alert'] += normal and q not in (0,6)
        out['false_active'] += ref==0 and q not in (0,6)
        out['q3_at_q0'] += ref==0 and q==3
        out['q0_at_q3'] += ref==3 and q==0
        out['hit_at_q3'] += ref==3 and label=='hit'
        out['q3'] += ref==3
        if end<s.r.HORIZON:
            actual = qs[bisect_right(ts,end)-1]
            out['use_n'] += 1
            out['use_wrong'] += q not in (actual,6)
            out['use_false_active'] += actual==0 and q not in (0,6)
            out['use_q3_at_q0'] += actual==0 and q==3
    for cut,end,call in held:
        actual = qs[bisect_right(ts,end)-1]
        out['held'] += 1
        out['held_alert'] += normal and call not in (0,6)
        out['held_q3_at_q0'] += actual==0 and call==3
        out['held_q0_at_q3'] += actual==3 and call==0
        out['held_hit_at_q3'] += actual==3 and call==3
        out['held_wrong'] += call not in (actual,6)
    return out


def summarize(rows,grids):
    total = Counter()
    for _,_,d in rows:
        total.update(d)
    s.require(len(rows)==216 and len({f for f,_,_ in rows})==108 and
              set(Counter(f for f,_,_ in rows).values())=={2},'family coverage')
    for k in ('n','hit','wrong','late','unknown','routine_alert','false_active',
              'use_n','use_wrong','use_false_active'):
        s.require(sum(g[k] for g in grids)==total[k],'mismatch '+k)
    return dict(total=total,streams=len(rows),families=len({f for f,_,_ in rows}),
                routine_streams=sum(int(n) for f,n,_ in rows),
                routine_families=len({f for f,n,_ in rows if n}),
                affected={k:[sum(d[k]>0 for _,_,d in rows),len({f for f,_,d in rows if d[k]})]
                          for k in sorted(total)})


def counts(root,mode,archive,refs):
    summary = s.read(mode+'106_result')
    other = mode=='paired'
    source = 'blind' if other else mode
    for name in (('chain','blind') if other else (source,)):
        s.require(summary['traces'][name]==s.sha(s.bench.HERE/(name+'106_trace.json')),'trace')
    logs = s.checked(source)[36:]
    clocks = s.checked('chain')[36:] if other else logs
    pending = []
    for record,row,clock in zip(archive,logs,clocks,strict=True):
        uid,counts,_,measured,pins = row
        s.require(uid==record['run_id']==clock[0] and counts==clock[1],'unpaired')
        log,times,_ = s.timed(measured)
        if other:
            times = s.timed(clock[3])[1]
        predicted = {m:s.old.replay(log,times,m,pins[m],selector=s.select) for m in METHODS}
        pending.append((uid,record['family'],predicted))
    s.require(len(pending)==len(refs) and {a[0] for a in pending}==set(refs),'stream coverage')
    data = defaultdict(list)
    for uid,f,predicted in pending:
        _,ts,qs,normal = refs[uid]
        for m,rows in predicted.items():
            data[m].append((f,normal,tally(rows,ts,qs,normal)))
    return {m:summarize(data[m],summary['r06'][m]['views']['raw']['grids']) for m in METHODS}


if __name__ == '__main__':
    folder,*flags = sys.argv[1:]
    root = Path(folder)
    archive = s.stats.data(root)[36:]
    refs = s.r.s.records(root,'r06')
    result = {k:counts(root,k,archive,refs) for k in (*s.bench.CONDITIONS,'paired')}
    s.stats.write('audit106_result',result,flags)
    for k,d in result.items():
        print(k,d['repeated']['affected']['routine_alert'])
