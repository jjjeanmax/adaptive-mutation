"""Only diagnostic. No estimated threshold here feeds prediction or calibration."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from limits86 import diagnose
from measure90 import (PIN,DENSE,MODES,METHODS,code,check,sha,HERE,read,
                       load,GapStream,streams,slices,data,SOURCES,threadpool_limits)
from cadence85 import PROFILES,timeline,LIMIT,write
from phase_replay.order_check import match


def audit(archive,mode):
    file = HERE/(mode+'90_trace.json')
    check(sha(file)==read(HERE/(mode+'90_result.json'))['trace'],'trace digest')
    log = read(file)
    vocab,heads = load(PIN)
    state = GapStream(vocab)
    grid = {m:{p:[] for p in PROFILES} for m in METHODS}
    for n,((r,_,events),(rid,obs)) in enumerate(zip(streams(archive,mode),log['runs'],strict=True)):
        if n<36:
            continue
        check(rid==r['run_id'],'match')
        row = timeline(r,DENSE,[(v[0],v[1]) for v in obs])
        scope = ('audit',str(n))
        for i,(t,batch) in enumerate(slices(events,DENSE)):
            x,status = state.cut(scope,t,batch,SOURCES)
            if i%4:
                continue
            at = row['arrivals'][i]
            timely = at<row['stops'][i] and at<=row['cuts'][i]+LIMIT
            for j,m in enumerate(METHODS):
                ans = heads[m].score(x,status)
                check(code(ans.possible)==obs[i][1+j],'classification')
                score = max(ans.probabilities,default=0.)
                leader = ans.probabilities.index(score) if ans.probabilities else 6
                grid[m][r['profile']].append((row['labels'][i],leader,score,timely))
        state.close(scope)
    out = {}
    for m,groups in grid.items():
        check(all(len(rows)==8640 for rows in groups.values()),'denominator')
        v = diagnose(groups,True)
        v['forced'] = {p:dict(wrong=sum(1 for q,j,_,ok in rows if j!=6 and q!=j),
               timely=sum(1 for q,j,_,ok in rows if q==j and ok),
               unknown=sum(1 for q,j,_,ok in rows if j==6),
               false_routine=sum(1 for q,j,_,ok in rows if q!=0 and j==0),
               candidates=[sum(q==k==j and ok for q,j,_,ok in rows) for k in range(6)])
               for p,rows in groups.items()}
        out[m] = v
    return dict(mode=mode,selection=PIN,trace=sha(file),models=out)


if __name__=='__main__':
    root,mode,*flags = sys.argv[1:]
    check(mode in MODES and flags in ([],['--write']),'mode')
    target = HERE/(mode+'90_bound.json')
    with threadpool_limits(limits=1):
        output = audit(data(Path(root)),mode)
    if flags:
        write(target,output)
    else:
        match(output,read(target))
    for k,r in output['models'].items():
        print(mode,k,r['feasible'],r.get('feasible_uniform'),[(p,v['deficits'] or
              v['best']['failed']) for p,v in r['per_profile'].items()])
