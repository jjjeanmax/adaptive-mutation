"""Cross-fit only a diagnostic refinement of the sealed 209 masks.

No raw record identifiers, names, paths, or actor information are output.
An exact receiver-delivery clock and task attribution are absent in r08b.
"""
from pathlib import Path
from collections import Counter, defaultdict
import sys
import horizon216 as h
import score213b as x
from horizon216 import HERE,check,digest,save


def describe(row,exact):
    b,found,_ = row
    if len(found)!=1:
        return None
    a = found[0][0]
    return (h.signature(a,b) if exact else
            (a['method'],a['status'],b['method'],a['path']==b['path']))


def library(records):
    """Key -> set of contributing families, set of phases."""
    table = defaultdict(lambda:(set(),set()))
    for family,key,phase in records:
        if key is not None:
            table[key][0].add(family)
            table[key][1].add(phase)
    return dict(table)


def select(mask, key, table, needed):
    if mask==2 or not (mask&2) or key is None:
        return mask
    families,phases = table.get(key,((),()))
    if len(families)>=needed and phases=={1}:
        return 2
    return mask


def tally(c,phase,mask,old):
    bit = 1<<phase
    c.update(n=1,exact=int(mask==bit),excluded=int(not(mask&bit)),
             uncertain=int(mask.bit_count()>1),changed=int(old!=mask),
             gained=int(old!=bit and mask==bit),lost=int(old==bit and mask!=bit))


def prepare(root):
    _,locked = x.m.load()
    result = []
    for i,rec in enumerate(h.old.archives.m.source(root)):
        # Extract descriptions before loading labels.
        keys = [(describe(row,True),describe(row,False)) for row in h.select(rec)]
        refs = h.reference(rec)
        first = h.firsts(rec,refs)
        family = rec['family']
        profile = family.split('-')[-1]
        masks = {mode:x.metrics.old.unpack({'masks':locked[f'r08b/{mode}/{i}/pair'][0]},
                                             len(refs)) for mode in x.v.MODES}
        check(len(keys)==len(refs) and profile in ('S0','S3','S5'))
        result.append((family,profile,rec['seed'],[(desc,ref[3],j in first and ref[3]==1,
                       {mode:v[j] for mode,v in masks.items()})
                       for j,(desc,ref) in enumerate(zip(keys,refs))]))
    check(len(result)==12 and sum(len(r[-1]) for r in result)==6088)
    check(len(set(z[2] for z in result))==len(set(z[0] for z in result))==6)
    return result


def compare(runs,profile,coarse):
    stats = defaultdict(lambda:defaultdict(Counter))
    counts = Counter()
    seen = 0
    idx = int(profile)
    for name in sorted(set(r[idx] for r in runs)):
        train = [r for r in runs if r[idx]!=name]
        test = [r for r in runs if r[idx]==name]
        check(not ({r[2] for r in train}&{r[2] for r in test}))
        check(not ({r[0] for r in train}&{r[0] for r in test}))
        table = library((family,desc[int(coarse)],q)
                        for family,_,_,rows in train for desc,q,_,_ in rows)
        for family,_,_,rows in test:
            for desc,q,first,masks in rows:
                seen += 1
                key = desc[int(coarse)]
                if first:
                    families,phases = table.get(key,((),()))
                    reason = ('missing' if key is None else 'new' if not families else
                              'mixed' if len(phases)>1 else 'other' if phases!={1} else
                              'one' if len(families)==1 else 'multiple')
                    counts[reason] += 1
                for mode,base in masks.items():
                    for needed in (0,1,2):
                        out = select(base,key,table,needed) if needed else base
                        c = stats[mode+'/'+str(needed)]
                        tally(c['all'],q,out,base)
                        tally(c['q'+str(q)],q,out,base)
                        if first:
                            tally(c['first'],q,out,base)
    check(seen==6088 and sum(counts.values())==28)
    for name,v in stats.items():
        check(v['first']['n']==28 and v['q0']['n']==4337)
        check(sum(v['q'+str(q)]['n'] for q in range(6))==6088)
        if name.endswith('/0'):
            check(v['first']['exact']==0 and v['all']['exact'] in (5356,5355))
    return dict(coverage=counts,counts=stats)


def bounds(runs):
    # Optimistic bound. Everything outside shared signatures is given a
    # free correct decision, including cases with no prior record.
    first,normal = Counter(),Counter()
    for _,_,_,rows in runs:
        for desc,q,start,masks in rows:
            if desc[0] is not None:
                if start:
                    first[desc[0]]+=1
                if q==0:
                    normal[desc[0]]+=1
    common = first.keys() & normal.keys()
    shared_q0 = sum(normal[k] for k in common)
    shared_first = sum(first[k] for k in common)
    budget = shared_q0//20
    # Giving q1 to an entire cell costs all q0 exclusions of that cell.
    best = [0]*(budget+1)
    for k in common:
        for i in range(budget,normal[k]-1,-1):
            best[i] = max(best[i],best[i-normal[k]]+first[k])
    return dict(common=len(common),matched_q0=shared_q0,matched_first=shared_first,
                unmatched_first=28-shared_first,budget=budget,
                when_only_description=28-shared_first+max(best),
                cells=sorted([normal[k],first[k]] for k in common))


def report(root):
    runs = prepare(root)
    return dict(archive=h.old.archives.m.PUBLIC_SHA,optimistic=bounds(runs),
                results={scope+'/'+match:compare(runs,scope=='profile',match=='coarse')
                         for scope in ('family','profile') for match in ('exact','coarse')},
                pins={p.name:digest(p) for p in (Path(__file__),HERE/'PLAN216C.md',
                       HERE/'horizon216.py',HERE/'score213b.py',HERE/'sealed211.json')},
                actual_delivery=None,task_link=None,corporate_incidents=None)


if __name__=='__main__':
    save('transfer216',report(Path(sys.argv[1])),sys.argv[2:])
