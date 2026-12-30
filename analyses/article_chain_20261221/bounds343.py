"""Exact conditional bounds on 342G's sealed R08B answers. No replay or fitting."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import conflict342 as g
from score294 import metadata
from score259 import intervals, LIMIT, UNIT, clock

DEST = HERE/'bounds343.json'
VIEWS = ('primary','ordered')
MODES = ('registered','strict')
PHASES = range(6)


def check(ok):
    if not ok:
        raise ValueError('bad archive, count or feasibility check')


def needed(n):
    return (4*n+4)//5


def table(labels, answers, open_):
    rows = []
    for q in PHASES:
        indices = [j for j,y in enumerate(labels) if y==q]
        n = len(indices)
        bit = 1<<q
        available = sum(open_[j] for j in indices)
        rows.append(dict(n=n, need=needed(n), budget=n//20, window=available,
            exact=sum(answers[j]==bit for j in indices),
            exclusions=sum(not answers[j]&bit for j in indices),
            exact_window=sum(open_[j] and answers[j]==bit for j in indices)))
    return rows


def optimize(views, masks, open_):
    """On a mismatch only singleton A, singleton B, or both can be Pareto useful.
    For equality, replacing an error by the true singleton dominates every other
    change at the same cost. No causality assumed in this retrospective bound.
    """
    a,b = (views[v] for v in VIEWS)
    stats = {v:table(views[v],masks,open_) for v in VIEWS}
    rows = stats[VIEWS[0]] + stats[VIEWS[1]]
    need = [row['need'] for row in rows]
    budget = [row['budget'] for row in rows]
    eq = [0]*6
    wrong = [0]*6
    abstain = [0]*6
    diff = Counter()
    for x,y,m in zip(a,b,masks,strict=True):
        if x==y:
            eq[x]+=1
            wrong[x]+=int(not m&(1<<x))
            abstain[x]+=int(bool(m&(1<<x)) and m!=1<<x)
        else:
            check(m==1<<y or m & (1<<x) and m & (1<<y))
            diff[x,y+6,m]+=1
    check(sum(eq)+sum(diff.values())==len(a))
    degree=[stats['primary'][q]['n']+stats['ordered'][q]['n']-2*eq[q] for q in PHASES]
    # Construct every possible allocation of a conflict class across singleton
    # A, singleton B, or non-exclusive answers. Keep any existing joint mask.
    choices=[]
    for (x,y,m),n in diff.items():
        alt=[]
        for nx in range(n+1):
            for ny in range(n+1-nx):
                both=n-nx-ny
                cost=n-ny if m==1<<(y-6) else n-both
                expands=nx==0 and (m==1<<(y-6) or ny==0)
                alt.append((x,y,nx,ny,both,cost,expands))
        choices.append(alt)
    minimum={}
    def take(name, value):
        if name not in minimum or minimum[name] > value:
            minimum[name]=value
    attempts=0
    for arrangement in product(*choices):
        attempts+=1
        hits=eq*2
        errors=[0]*12
        uncertain=cost=0
        expands=True
        for x,y,nx,ny,both,delta,monotone in arrangement:
            hits[x]+=nx
            hits[y]+=ny
            errors[x]+=ny
            errors[y]+=nx
            cost+=delta
            uncertain+=both
            expands &= monotone
        if any(e>lim or h<target for e,lim,h,target in zip(errors,budget,hits,need)):
            continue
        take('fewest_ambiguous_with_oracle',uncertain)
        fixes=expand_fixes=0
        can_expand=expands
        for q in PHASES:
            spare = min(hits[t]-need[t] for t in (q,q+6))
            room = min(budget[t]-errors[t] for t in (q,q+6))
            # First fix exclusions, then uncertain common positions if needed.
            fixes += max(0,wrong[q]-room,wrong[q]+abstain[q]-spare)
            can_expand &= wrong[q]+abstain[q]<=spare
            expand_fixes += max(0,wrong[q]-room)
        take('min_changed',cost+fixes)
        take('min_changed_common',fixes)
        if not fixes:
            take('min_changed_only_boundary',cost)
        if can_expand:
            take('min_expansion',cost+expand_fixes)
            if not expand_fixes:
                take('min_expansion_only_boundary',cost)
        if uncertain == sum(diff.values()):
            take('union_all_boundary_additional_common',fixes)
        # Stronger diagnostic: each ambiguous truth value can be either endpoint
        # independently. For a given q the worst exact rate adds only incident
        # rows that do not return q alone. Worst exclusion adds only failures.
        robust_changes=0
        for q in PHASES:
            matches = hits[q]+hits[q+6]-2*eq[q]
            failures = errors[q]+errors[q+6]
            robust_need=needed(eq[q]+degree[q]-matches)
            robust_room=(eq[q]+failures)//20-failures
            if eq[q]<robust_need or robust_room<0:
                break
            robust_changes+=max(0,wrong[q]-robust_room,
                                wrong[q]+abstain[q]+robust_need-eq[q])
        else:
            take('independent_min_changes',cost+robust_changes)
            take('independent_fewest_ambiguous_with_oracle',uncertain)
            if not robust_changes:
                take('independent_boundary_only',cost)
    check(minimum and 'union_all_boundary_additional_common' in minimum)
    # Independent lower bound: for either true class on a mismatched row a
    # singleton spends the other class's exclusion budget. Heterogeneous
    # capacities are handled by the explicit enumeration above.
    check(minimum['min_changed'] >= max(
        sum(max(0,x['need']-x['exact'],x['exclusions']-x['budget']) for x in stats[v])
        for v in VIEWS))
    keys=('fewest_ambiguous_with_oracle','min_changed','min_changed_common',
          'min_changed_only_boundary','min_expansion','min_expansion_only_boundary',
          'union_all_boundary_additional_common','independent_min_changes',
          'independent_fewest_ambiguous_with_oracle','independent_boundary_only')
    return dict(by_phase=stats, common=eq, common_wrong=wrong, common_uncertain=abstain,
                allocations=attempts, minimum={k:minimum.get(k) for k in keys},
                feasible_without_deadline=True,
                feasible_strictly_before_return=all(r['window']>=r['need'] for r in rows),
                union_all_boundary_sufficient_with_oracle=all(eq[t%6]>=need[t] for t in range(12)),
                union_sufficient_even_independently=all(
                    eq[q]>=needed(eq[q]+degree[q]) for q in PHASES))


def transitions(rec,refs,answers,views,tally,per_session,prior_409):
    # Strictly inside a phase on the agent line only. The return boundary is
    # measured in the original records and no new latency is assigned to any.
    for tag,q,start,end,inds in intervals(rec,refs):
        if tag!='change':
            continue
        deadline=min(end,start+LIMIT*UNIT)
        js=[j for j in inds if start<refs[j][0]<deadline]
        check(all(views[v][j]==q for j in js for v in VIEWS))
        tied=[j for j in inds if start==refs[j][0]]
        windows=[j for j in js if refs[j][0]<min(refs[j][1],deadline)]
        check(not any(refs[j][0]<refs[j][1] for j in tied))
        row=Counter(transitions=1,events=len(js),edge_events=len(tied),
                    observed=int(bool(js)),positive=int(bool(windows)),
                    positive_events=len(windows))
        for mode,seq in answers.items():
            good=[j for j in js if seq[j]==1<<q]
            row[mode+'_first']=int(bool(js) and js[0] in good)
            row[mode+'_any']=int(bool(good))
            row[mode+'_positive']=int(any(j in good for j in windows))
            row[mode+'_miss_after_transfer_409']=int(bool(js) and not good and js[0] in prior_409)
        for dst in (tally['all'],tally['q'+str(q)],per_session):
            dst.update(row)


def run():
    pin=json.loads((HERE/'seal342g.json').read_bytes())['sha256']
    raw=g.DEST.read_bytes()
    check(g.H(raw)==pin)
    data=json.loads(zlib.decompress(raw))
    check(data['pins']==g.pins() and g.ARMS[1]=='any')
    totals=defaultdict(Counter)
    edge_types=defaultdict(Counter)
    evidence=defaultdict(Counter)
    summary=defaultdict(Counter)
    sessions={}
    after409=Counter()
    for i,(rec,(refs,_,_,views),packet) in enumerate(zip(
            g.r.cap.a.ARCH.m.source(g.r.ROOT),metadata(g.r.ROOT),data['r08'],strict=True)):
        frozen=bytes.fromhex(packet[1])
        answers={mode:frozen[m::8] for m,mode in enumerate(MODES)}
        check(len(frozen)==8*len(refs))
        # A non-opening response is a historical observation on the next call
        # only. This post-hoc check counts existing answers. No rule is refitted.
        prev={}
        prior_409=set()
        for j,e in enumerate(x for x in rec['events'] if g.r.cap.p.direct(x)):
            key=e['server_session_before_id']
            if key in prev and prev[key]<refs[j][0]:
                row=refs[j]
                prior_409.add(j)
                after409.update(n=1, q1=int(views['primary'][j]==views['ordered'][j]==1),
                                both=int(bool(answers['registered'][j]&2)),
                                exact=int(answers['registered'][j]==2),
                                window=int(row[0]<row[1]))
            prev.pop(key,None)
            if g.r.cap.p.handler(e['method'],e['path'])==4 and e['status']==409:
                prev[key]=refs[j][0]
        if i not in g.r.cap.FULL:
            continue
        x,y = views['primary'],views['ordered']
        windows=[r[0]<r[1] for r in refs]
        check(set(x)==set(y)==set(PHASES))
        changes=Counter()
        agent=[j for j,r in enumerate(refs) if r[2]=='agent']
        for k,j in enumerate(agent):
            p,o=x[j],y[j]
            if p==o:
                continue
            r=refs[j]
            check(r[5] and r[0]==r[9] and not windows[j])
            edge=rec['truth'][r[7]]
            check(clock(edge['time_s'])==r[0] and edge['state']==p)
            label=f'{o}->{p}'
            changes[label]+=1
            d=edge_types[label+' '+edge['reason']]
            d.update(n=1,first_primary=int(k==0 or x[agent[k-1]]!=p),
                     last_ordered=int(k+1==len(agent) or y[agent[k+1]]!=o),
                     ordered_single=int(answers['registered'][j]==1<<o),
                     primary_excluded=int(not answers['registered'][j]&(1<<p)))
        check(sum(changes.values())==sum(p!=o for p,o in zip(x,y)))
        tr=Counter()
        transitions(rec,refs,answers,views,totals,tr,prior_409)
        unit=dict(transitions=tr,changes=changes,n=len(refs))
        for mode,seq in answers.items():
            result=optimize(views,seq,windows)
            unit[mode]=result
            for v in VIEWS:
                for q,counts in enumerate(result['by_phase'][v]):
                    for phase in ('all','q'+str(q)):
                        summary[f'{mode}/{v}/{phase}'].update(counts)
                for conflict in (False,True):
                    for j,q in enumerate(views[v]):
                        if conflict!=(x[j]!=y[j]):
                            continue
                        key=f'{mode}/{v}/'+('boundary' if conflict else 'common')
                        evidence[key].update(n=1,excluded=int(not seq[j]&(1<<q)),
                                             correct=int(seq[j]==1<<q),window=int(windows[j]))
        sessions[str(i)]=unit
    check(g.H(g.DEST.read_bytes())==pin and len(sessions)==4)
    check(totals['all']['transitions']==53 and totals['all']['positive']==6)
    return dict(forecasts=pin,sessions=sessions,summary=summary,boundaries=edge_types,
                evidence=evidence,windows=totals,prior_transfer_409_all_12=after409)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    text=json.dumps(run(),sort_keys=True,indent=2)+'\n'
    if sys.argv[1:]:
        DEST.write_text(text,encoding='utf-8',newline='\n')
    check(DEST.read_text('utf-8')==text)
    print(g.H(text.encode()))
