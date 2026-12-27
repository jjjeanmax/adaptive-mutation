"""Passive post-hoc check of history length. No intervention or phase estimation service."""
from bisect import bisect_left
from collections import Counter, defaultdict
from pathlib import Path
from typing import NamedTuple
import json
import sys

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent
sys.path.insert(0,str(PARENT))
import prefix218 as old
import transfer216 as cv
from prefix218 import check, digest, clock, WINDOW

VIEWS = ('strict','ordered')
INPUTS = ('full','observed','omit_B')
MODES = ('single','bursts')
TRUSTED = 'actual_server_request_session'


class Sample(NamedTuple):
    family: str
    profile: str
    seed: int
    base: tuple | None   # description, session quality, prior signals, old mask
    deep: bool | None
    mask: int
    q: int
    routine: bool
    first: tuple
    hidden: bool


def prefix(calls, hidden, flags, masks, omit_b=False):
    """Use only the already registered history. No outcome of B goes into B.

    If a successful earlier call could be an A but lacks its object, we
    cannot establish uniqueness. No earlier tied observation enters a key.
    """
    prior = defaultdict(list)
    times = defaultdict(list)
    result = []
    for b,gap,signal,mask in zip(calls,hidden,flags,masks,strict=True):
        lane, t = b['server_session_before_id'],clock(b['received_s'])
        candidates = []
        if lane and b['method']=='GET':
            candidates = [(s,key,quality) for s,key,quality in prior[lane]
                          if 0<t-s<=WINDOW and key[0]!=b['target']]
        if len(candidates)==1 and candidates[0][1][1] is not None:
            stamp,a,quality = candidates[0]
            key = a+(b['target'],None if gap or omit_b else b['path'],b['method'],
                     quality,signal,mask)
            result.append((key,bisect_left(times[lane],stamp)>=3))
        else:
            result.append((None,None))
        # Store only information eligible for a later observation.
        end = b['server_session_after_id']
        check(not times[end] or times[end][-1]<=t)
        times[end].append(t)
        if b['method']=='GET' and b['status']==200:
            obj = None if gap else b['path']
            if obj is None or obj in ('/','/info'):
                q = b['session_quality']
                check(q in ('authenticated_session','anonymous_session'))
                prior[end].append((t,(b['target'],obj,b['method'],b['status']),
                                   q=='authenticated_session'))
    return result


def examples(root):
    old.order.provenance(root)
    frozen,_,_ = old.frozen.verified()
    archive = old.h.old.archives.m
    out = defaultdict(list)
    for i,rec in enumerate(archive.source(root)):
        calls = [e for e in rec['events'] if e['source']=='http'
                 and e['target']!='peer' and e['received_s']<24]
        check(all(b['session_binding_status']==TRUSTED for b in calls))
        flags = [a|b for a,b,_ in (old.observations(rec['events'],
                 round(e['received_s']*10**9),e['server_session_before_id']) for e in calls)]
        n = len(calls)
        projections = {}
        for mode in MODES:
            lost = tuple(archive.losses(n,mode,i))
            for variant in INPUTS:
                name = 'pair' if variant=='full' else 'no_bit'
                hidden = (False,)*n if variant=='full' else lost
                masks = old.frozen.predictions(frozen[f'{mode}/{i}/{name}'],n)
                keys = prefix(calls,hidden,flags,masks,omit_b=variant=='omit_B')
                if variant=='full':
                    for obs,(k,_) in zip(old.earlier(calls),keys,strict=True):
                        check((k is None)==(len(obs)!=1))
                        if k is not None:
                            check(k[:-2]==obs[0][1]+(obs[0][2],))
                projections[mode+'/'+variant] = keys, masks, hidden

        # No client return, role, grouping variable or reference in prefix().
        refs = old.h.reference(rec)
        starts = old.two_views(rec,refs,old.order.ordering(rec))
        family = rec['family']
        for key,(features,masks,hidden) in projections.items():
            for j,((base,deep),mask,ref) in enumerate(zip(features,masks,refs,strict=True)):
                first = tuple(name for name,ids in starts.items() if j in ids)
                check(not first or ref[3]==1)
                out[key].append(Sample(family,family.split('-')[-1],rec['seed'],base,deep,
                                       mask,ref[3],ref[2]=='legit',first,hidden[j]))
    return out


def describe(s, depth, flip=False):
    if s.base is None or not depth:
        return s.base
    return s.base+(s.deep ^ flip,)


def ceil(rows, view, depth):
    """Label-aware optimum under the matched routine budget, as in 218."""
    orig = Counter()
    seen = set()
    table = {'first':Counter(), 'routine':Counter()}
    for r in rows:
        key = describe(r,depth)
        if key is None:
            continue
        if view in r.first:
            seen.add(r.base[:-3])
            table['first'][key] += 1
        if r.routine:
            orig[r.base[:-3]] += 1
            table['routine'][key] += 1
    controls = sum(orig[k] for k in seen)
    # limits() expects the issued mask in last position.
    if depth:
        table = {k:Counter({(*z[:-2],z[-1],z[-2]):v for z,v in counts.items()})
                 for k,counts in table.items()}
    out = old.limits(table,controls,True)
    out['unique_A'] = sum(table['first'].values())
    return out


def record(stats, s, new):
    bit = 1 << s.q
    cv.tally(stats,s.q,new,s.mask)
    stats.update(prior_excluded=int(not s.mask&bit),
                 new_exclusion=int(bool(s.mask&bit) and not new&bit),
                 removed_exclusion=int(bool(new&bit) and not s.mask&bit))


def evaluate(rows, scope, depth, need):
    """Evaluate every operation once, holding out each family or profile."""
    counts = defaultdict(Counter)
    predictions = []
    for held in sorted({getattr(r,scope) for r in rows}):
        train = [r for r in rows if getattr(r,scope)!=held]
        test = [r for r in rows if getattr(r,scope)==held]
        for attr in ('family','seed'):
            check(not {getattr(r,attr) for r in train} & {getattr(r,attr) for r in test})
        lib = cv.library((r.family,describe(r,depth),r.q) for r in train)
        for s in test:
            result = tuple(cv.select(s.mask,describe(s,depth,flip),lib,need)
                           if need else s.mask for flip in (False,True))
            real,flipped = result
            predictions.append((s,real,flipped))
            tags = ['all',f'q{s.q}', *s.first]
            if s.q>=2:
                tags.append('other')
            if s.routine:
                tags.append('routine')
            if s.hidden:
                tags.extend(['hidden',*('hidden_'+view for view in s.first)])
            for tag in tags:
                c = counts[tag]
                record(c,s,real)
                c['flip_changes'] += int(real!=flipped)
                c['flipped_exact'] += int(flipped==(1<<s.q))
                c['flipped_excluded'] += int(not flipped&(1<<s.q))
    check(len(predictions)==6088 and counts['routine']['n']==4319)
    check(counts['q0']['n']==4337 and all(counts[v]['n']==28 for v in VIEWS))
    for c in counts.values():
        check(c['excluded']==c['prior_excluded']+c['new_exclusion']-c['removed_exclusion'])
    return counts,predictions


def swaps(predictions, view):
    """Within each key excluding depth, exchange the two observed depths.

    All possible pairs, with replacement across pairs. Each prediction uses
    the trained table for its own holdout fold. Never used to train a rule.
    """
    matches = defaultdict(list)
    for s,observed,flipped in predictions:
        if s.routine and s.base is not None:
            matches[s.base].append((s,observed,flipped))
    counts = Counter()
    for s,x,u in predictions:
        if view not in s.first or s.base is None:
            continue
        for t,y,v in matches[s.base]:
            diff = s.deep!=t.deep
            a,b = (u,v) if diff else (x,y)
            counts.update(pairs=1, unequal=int(diff), changed=int((x,y)!=(a,b)),
                          both=int(x==2 and y==1), swapped_both=int(a==2 and b==1),
                          first_hit=int(x==2), swapped_hit=int(a==2),
                          routine_excluded=int(not y&1), swapped_excluded=int(not b&1))
    return counts


def audit(rows):
    results = {'ceilings':{}, 'evaluation':{}}
    for depth in (False,True):
        kind = 'depth' if depth else 'base'
        results['ceilings'][kind] = {view:ceil(rows,view,depth) for view in VIEWS}
        for scope in ('family','profile'):
            for need in (1,2):
                counts,forecasts = evaluate(rows,scope,depth,need)
                changes = {view:swaps(forecasts,view) for view in VIEWS}
                results['evaluation'][f'{scope}/{kind}/{need}'] = dict(
                    counts=counts,swaps=changes,gate=(
                        all(counts[view]['exact']>=23 and not changes[view]['changed']
                            for view in VIEWS)
                        and not counts['all']['new_exclusion']
                        and all(5*counts[f'q{q}']['exact']>=4*counts[f'q{q}']['n']
                                and 20*counts[f'q{q}']['excluded']<=counts[f'q{q}']['n']
                                for q in range(6))))
    results['prior'] = evaluate(rows,'family',False,0)[0]
    return results


def report(root):
    paths = (HERE/'PLAN.md', Path(__file__), *(PARENT/name for name in (
        'prefix218.py','prefix214.py','transfer216.py','sealed206.json',
        'score206.py','score138.py','reference_order146.py','handover144.py')))
    results = {k:audit(rows) for k,rows in examples(root).items()}
    return dict(pins={p.name:digest(p) for p in paths},
                archive=old.h.old.archives.m.PUBLIC_SHA,results=results,
                passed=all(results[mode+'/observed']['evaluation'][scope+'/depth/2']['gate']
                           for mode in MODES for scope in ('family','profile')),
                actual_delivery=None, verified_task_purpose=None, corporate_incidents=None)


if __name__=='__main__':
    data = report(Path(sys.argv[1]))
    path = HERE/'summary.json'
    check(sys.argv[2:] in ([],['--write']))
    if sys.argv[2:]:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,separators=(',',':'),allow_nan=False)
            f.write('\n')
    check(json.loads(path.read_bytes())==data)
    print(path.name,digest(path))
