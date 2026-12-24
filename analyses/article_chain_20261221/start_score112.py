"""One fresh delivery schedule on known streams. Seal predictions before matching."""
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score112 as v
from score112 import stats, read, require, study, s, clocks, changes, marks, selector
from start_verify112 import archived, b
from entry112 import MODES, prefix
import paired112 as paired


def compute(root):
    staged={}
    for rec,events,_,rows,pins in archived(root,'start'):
        log,times,_=s.timed(rows)
        flags=marks(events,len(log))
        fn=selector(flags)
        calls={m:s.old.replay(log,times,m,pins[m],selector=fn) for m in b.RULES if m not in MODES}
        reference=[(i+c[3],c[4]) for i,c in enumerate(calls['confirm'])]
        for m in MODES:
            calls[m]=s.old.replay(log,times,m,pins[m],selector=prefix(log,flags,reference,m))
        uid=rec['run_id']
        require(uid not in staged,'duplicate')
        staged[uid]=rec,events,calls,clocks(rows)['parsed']
    require(len(staged)==216,'roster')
    group={uid:(r['profile'],r['scenario']==0,stats.reference(r),calls,parsed)
           for uid,(r,_,calls,parsed) in staged.items()}
    roster=[r for r,_,_,_ in staged.values()]
    pairs={name:paired.pairs(roster,first=name=='first') for name in paired.SIZES}
    require({k:len(val) for k,val in pairs.items()}==paired.SIZES,'pair counts')
    streams={uid:val[:3] for uid,val in staged.items()}
    counts,_=paired.inspect(streams,pairs,b.RULES)
    results={}
    order=read('transfer111_result')['order_sha256']
    for m in b.RULES:
        results[m]={view:v.measure_group(group,m,view,order) for view in study.VIEWS}
        if m in MODES:
            results[m]['total']['edits']=changes(group.values(),m)
    return dict(pairs=counts,results=results,trace=v.sha(v.HERE/'start112_trace.json'))


if __name__=='__main__':
    folder,*options=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result=compute(Path(folder))
    for m,views in result['results'].items():
        z=views['total']
        print(m,sum(z['passed']),len(z['hits']),z['phase'][0]['wrong'],z['alerts'],result['pairs']['any'][m]['both_fresh'])
    stats.write('start_score112_result',result,options)
