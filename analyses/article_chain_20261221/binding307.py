"""Retrospective linkage check at first delivery and at each decision tick."""
from collections import Counter, defaultdict
from bisect import bisect_left
from pathlib import Path
import sys
import json

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs307 as p
from phase_lane_context import associate, SPAN
from phase_lane_links import KEEP, LIMIT, link, DELAY
from inputs307 import STEP, HERE, check, MS, DUE, v, ACTORS, UNIT, save


def refmaps(r, slots):
    labels,ends,_=v.truth(r)
    done={}
    actual={}
    for i,e in enumerate(r['events']):
        if e['source']!='http':
            continue
        stamp=round(e['received_s']*1e9)
        check(stamp not in actual)
        actual[stamp]=i if e['target']!='peer' else -1
    for i,(owner,phase) in labels.items():
        if owner is None:
            continue
        key=slots[ACTORS[owner]],round(ends[i][1]/UNIT)
        check(key not in done)
        done[key]=(i,phase if owner else 0)
    return done,actual


def assess(rows,mode):
    result=defaultdict(Counter)
    for r,(groups,slots) in zip(rows,p.streams(rows,mode),strict=True):
        done,actual=refmaps(r,slots)
        http,lanes=[],[[],[]]
        for t,h,batches in groups:
            http=[row for row in http+h if row[0]>=t-KEEP-LIMIT-SPAN]
            lanes=[[x for x in prev+batch if x[0]>=t-KEEP] for prev,batch in zip(lanes,batches,strict=True)]
            # Place the service timestamp in the old opaque object slot only for this check.
            base=link([(x[0],x[1],x[2],x[0]) for x in http if x[0]>=t-KEEP-LIMIT],lanes)
            contextual=associate(http,lanes)
            for k,lane in enumerate(lanes):
                for j,(stamp,status) in enumerate(lane):
                    if (k,stamp) not in done:
                        result['excluded']['unresolved_or_horizon_tick']+=1
                        continue
                    idx,target=done[k,stamp]
                    sections=['ticks']
                    if stamp+DELAY>=(t-STEP if t!=p.STEPS else 0):
                        sections+=['initial','q'+str(target)]
                    for name,relation in [('old',base),('nested',contextual)]:
                        if (k,j) not in relation:
                            verdict='unlinked'
                        else:
                            candidate=actual[relation[k,j][-1]]
                            verdict='correct' if candidate==idx else 'inner' if candidate<0 else 'other'
                        for group in sections:
                            out=result[name+'/'+group]
                            out['n']+=1
                            out[verdict]+=1
    for k,b in result.items():
        if k.startswith('old/'):
            check(b['n']==result['nested/'+k[4:]]['n'])
    return result


if __name__=='__main__':
    part=sys.argv[2]
    rows=p.records(Path(sys.argv[1]),part)
    out={}
    for mode in p.MODES:
        out[mode]=assess(rows,mode)
        print(part,mode,out[mode]['old/q5'],out[mode]['nested/q5'],flush=True)
    save(HERE/f'binding307_{part}.json',out)
