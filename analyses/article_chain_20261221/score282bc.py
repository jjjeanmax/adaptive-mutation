"""Separate use of a value, semantic destination, phase and delivery."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture282b as b
import score282 as prev
from capture282 import a, check, f, HERE, Call, Result, verify_or_write
from phase_consumer_dependency import BOTH, FREE, NEED, Link, Snapshot, dependency, uses
from phase_resource_cause import CapacityEvidence
from phase_request_two_lines import GAP

DATA = 'e750937422771f4ced3cf37c0ddcdfe6f0b8bd55675b276f7128ebf8055c6c52'
LEDGER = '07adeca1aa3e50ff913a1f9b9df02e3145cbd9f85d5af6eac3dabbfe32d5468e'
PLAN = '3fcc5c540f6836f101bfc0057b8028e90646ea258033282e025e0c861753e9e5'
DEST = HERE/'scores282bc.json'


def decode(s):
    return Snapshot(Link(*s[0]),*s[1:])


def replay(x):
    fields,at,prediction,delivered = x
    e = decode(fields)
    check(e.link == b.LINK and e.mismatch and e.received < at <= delivered)
    check(dependency(b.LINK,at,(e,))==prediction)
    return e,prediction


def stress(x):
    fields,at,_,_ = x
    e = decode(fields)
    k = e.link
    yield 'lost',dependency(k,at,())
    yield 'partial',dependency(k,at,(e._replace(complete=False),))
    for arg in ('consumer','task','resource','future','version'):
        other = k._replace(**{arg:2 if arg=='version' else 'other'})
        yield arg,dependency(k,at,(e._replace(link=other),))
    yield 'repeated',dependency(k,at,(e,e))
    yield 'late',dependency(k,at,(e._replace(received=at+1),))
    yield 'stale',dependency(k,at,(e._replace(compared=at-GAP-1),))


def bound(counts):
    return sum(max(v.values()) for v in counts.values())


def adjudicate(initial,start,end,latest,detail):
    block,n,group,((resumed,source,value),dest,finish,control,stored) = detail
    total = n*(n+1)//2
    check(dest in ([total,None],[0,total]) and value==total)
    check(source in ('fresh','cached') and initial[-1] <= start < end <= latest[0][3])
    check(resumed<finish and latest[-1] <= finish)
    if source=='fresh':
        check(resumed>=latest[-1])
    else:
        check(resumed<=initial[0][3] or end<=resumed<=latest[0][3])
    copied = decode(control)
    check(copied.link==b.LINK and not copied.waiting and not copied.mismatch
          and copied.compared>=finish and stored[1:]==['stored',total])
    return block,n,group,1 if source=='fresh' else 2,1 if dest[0]==total else 2


def dependence():
    check(a.c.digest(b.DATA)==DATA and a.c.digest(b.LEDGER)==LEDGER)
    raw = json.loads(b.DATA.read_bytes())
    check(raw['pins']==b.pins())
    predictions = []
    faults = Counter()
    for initial,start,end,latest in raw['rows']:
        s,w = replay(initial)
        z,y = replay(latest)
        check(s.compared==z.compared and s.mismatch==z.mismatch)
        for fault,result in stress(initial):
            check(result==BOTH)
            faults[fault]+=1
        predictions.append((NEED if s.mismatch else FREE,w,y))
    ledger = json.loads(b.LEDGER.read_bytes())
    check(ledger['forecasts']==DATA and len(predictions)==192)
    buckets = defaultdict(Counter)
    changes = defaultdict(Counter)
    pairs = defaultdict(list)
    cells = defaultdict(Counter)
    for x,p,l in zip(raw['rows'],predictions,ledger['ledger'],strict=True):
        block,n,group,consumed,dest = adjudicate(*x,l)
        pairs[block,n,group].append((p[1],consumed,dest))
        changes[group]['was_waiting'] += int(x[0][0][4])
        changes[group]['wait_after_copy'] += int(l[3][3][4])
        changes[group]['uses_cache_after_read'] += int(l[3][0][1]=='cached' and l[3][0][0]>=x[2])
        cells[p[0],p[1],n][dest]+=1
        for g in ('all',group):
            for target,truth in (('consumption',consumed),('destination',dest)):
                for method,forecast in zip(('mismatch','initial','latest'),p,strict=True):
                    row = buckets[f'{g}/{target}/{method}']
                    row['n']+=1
                    row['correct']+=forecast==truth
                    row['error']+=forecast!=truth and forecast!=BOTH
                    row['unknown']+=forecast==BOTH
    check(set(pairs)=={p[:3] for p in b.schedule()})
    design = {'I':[(1,1),(2,2)],'II':[(1,1),(1,2)],'III':[(1,1),(2,1)]}
    for (_,_,g),pair in pairs.items():
        check(sorted((consumed,dest) for _,consumed,dest in pair)==design[g])
    agreements = defaultdict(Counter)
    for (_,_,g),((p1,c1,u1),(p2,c2,u2)) in pairs.items():
        agreements[g].update(dict(pairs=1,same_prediction=int(p1==p2),
                                  same_use=int(c1==c2),same_destination=int(u1==u2)))
    return dict(results=dict(buckets),pair_checks=dict(agreements),controls=faults,
                copy_without_wait=len(predictions),changes=dict(changes),ceiling=bound(cells),
                cells={str(k):dict(v) for k,v in cells.items()})


def corrected(row,setup,*,with_evidence):
    model = CapacityEvidence(*setup)
    for at,request,_,batch,result,bit,end in row['prefix']:
        q,r = Call(*request),Result(*result)
        model.estimate(at,q)
        events = tuple(map(prev.event,batch)) if with_evidence else ()
        model.close(r,bit,access_source=True,admissions=events,closed=end)
        check(not model.broken and model.original==(r,bit,True))
        check(model.limited==(events[0].event if events else None))
    claim = prev.event(row['claim'])
    out = model.estimate(row['at'],claim.call,claims=(claim,) if with_evidence else ())
    check(not model.broken)
    return out.possible


def capacity():
    check(a.c.digest(prev.c.DEST)==prev.RAW and a.c.digest(prev.c.USES)==prev.USES)
    rows = json.loads(prev.c.DEST.read_bytes())['rows']
    setup = f.model()
    observations = []
    for row in rows:
        mask = corrected(row,setup,with_evidence=True)
        check(corrected(row,setup,with_evidence=False)==prev.replay(row,setup,'original'))
        # No consumer observation was collected in 282. Both endpoints
        # are permitted under either dependency in this two-purpose control.
        meanings = uses(((NEED,BOTH),(FREE,BOTH)),BOTH)
        observations.append((mask,meanings))
    results = defaultdict(Counter)
    for row,(mask,meanings),detail in zip(rows,observations,
            json.loads(prev.c.USES.read_bytes())['ledger'],strict=True):
        _,_,cause,_,role = prev.adjudicate(row,detail)
        counter = results[cause+'/'+role]
        counter.update(dict(n=1,old_q0=int(row['forecast'][2]==1),new_q0=int(mask==1),
                            old_excluded=int(not row['forecast'][2]&1),
                            new_excluded=int(not mask&1),use_unknown=int(meanings==BOTH)))
    # The second clock does not exist for the corrected adapter.
    # These are paired diagnostics for the original live run only.
    counts = Counter()
    for row in rows:
        counts['after_read_started'] += int(row['begin']<row['claim'][4])
        for i,t in enumerate(row['controls']):
            counts[f'under_control_{i}'] += int(row['delivered']-row['claim'][3]<t)
    return dict(results=dict(results),lost_match=len(rows),delivery=None,prior_time=counts)


def score():
    plan = HERE/'PLAN282C.md'
    check(a.c.digest(plan)==PLAN)
    files = (Path(__file__),Path(prev.__file__),plan,b.DATA,b.LEDGER,
             a.LAB/'phase_resource_cause.py',prev.c.DEST,prev.c.USES)
    return dict(pins={p.name:a.c.digest(p) for p in files},dependency=dependence(),
                capacity=capacity(),phase_accuracy=None,corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,score(),len(sys.argv)==2))
