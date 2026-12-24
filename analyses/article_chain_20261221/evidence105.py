"""After scoring, locate the deficits of access. Never consulted by any estimator."""
from bisect import bisect_left, bisect_right
from collections import Counter
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from score105 import (bench, old, r, stats, read, require, select, inputs, prefixes, availability)


def examine(root, condition):
    # Include the two former q2 problems and the q1 cost on the same clocks.
    scopes = {}
    meta = read(condition+'105_result')['r06']
    for mode in ('sustained','access'):
        for profile,q,ms,prior in meta[mode]['views']['raw']['failures']:
            scopes[profile,q,ms] = prior
    for p,q,ms in list(scopes):
        if q == 2:
            scopes[p,1,ms] = None
    references = r.s.records(root,'r06')
    groups = {(p,q,ms,m,kind):Counter() for p,q,ms in scopes
              for m in ('sustained','access') for kind in ('cut','receipt')}
    seen = set()
    for i,(record,events,log,times,pins,_,_) in enumerate(inputs(root,condition)):
        if i<36:
            continue
        uid = record['run_id']
        require(uid not in seen,'duplicate task')
        seen.add(uid)
        profile,ts,qs,_ = references[uid]
        prefix = prefixes(events,bench.DENSE)
        for mode in ('sustained','access'):
            # Only the historical sustained worker ran on the earlier blocks schedule.
            stamp = None if (condition,mode)==('blocks','access') else pins[mode]
            rows = old.replay(log,times,mode,stamp,selector=select)
            for j,(cut,end,_,off,code) in enumerate(rows):
                for kind in ('cut','receipt'):
                    if kind=='receipt' and end>=r.HORIZON:
                        continue
                    k = bisect_left(ts,cut)-1 if kind=='cut' else bisect_right(ts,end)-1
                    target = qs[k]
                    key = (profile,target,(j%4)*50,mode,kind)
                    if key not in groups:
                        continue
                    stop = min(r.HORIZON,ts[k+1]) if kind=='cut' and k+1<len(ts) else r.HORIZON
                    outcome = stats.verdict(target,end,cut,stop,code)
                    available = availability(ts[k],cut,cut+off*r.STEP,prefix[j][0],prefix[j+off][0])
                    group = groups[key]
                    group['n'] += 1
                    group[outcome] += 1
                    group[outcome+'_'+available] += 1
    require(seen==set(references),'missing record')
    result = []
    for (profile,q,ms,mode,kind),d in sorted(groups.items()):
        require(d['n']==sum(d[k] for k in ('unknown','hit','wrong','late')),'balance')
        d['need'] = (4*d['n']+4)//5
        d['max_wrong'] = d['n']//20
        failed = d['hit']<d['need'] or d['wrong']>d['max_wrong']
        original = [row for p,v,g,row in meta[mode]['views']['raw']['failures']
                    if (p,v,g)==(profile,q,ms)]
        if original:
            for field in ('n','hit','wrong','late','unknown'):
                require(d[field]==original[0][('use_' if kind=='receipt' else '')+field],
                        f'{condition} {profile} {q} {ms} {mode} {kind} {field} {d} {original}')
        require(not failed or original,'unexpected failure')
        result.append(dict(profile=profile,phase=q,offset_ms=ms,method=mode,
                           clock=kind,failed=failed,counts=d))
    return result


if __name__ == '__main__':
    folder,*flags = sys.argv[1:]
    out = {m:examine(Path(folder),m) for m in ('blocks','sporadic','markov')}
    stats.write('evidence105_result',out,flags)
