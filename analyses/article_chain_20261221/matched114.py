"""Paired identical operations. Holder only. No raw events, per-task predictions or IDs in output."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import external105 as ex


def roster(raw, roster_pin, pin, labels_pin, counts):
    data=ex._sealed(raw,roster_pin)
    ex._fields(data,'version plan_sha256 labels_sha256 rubric_sha256 pairs')
    ex.require(data['version']=='matched114/1' and data['plan_sha256']==pin
               and data['labels_sha256']==labels_pin, 'different study or reference')
    ex._hash(data['rubric_sha256'])
    ex.require(type(data['pairs']) is list, 'pair list')
    seen=set()
    bound={}
    pairs=[]
    for item in data['pairs']:
        ex._fields(item,'case routine incident')
        case=item['case']
        ex._hash(case)
        sides=[]
        for name in ('routine','incident'):
            side=item[name]
            ex._fields(side,'session task event_ns operation_sha256')
            ids=ex._key(side)
            ex.require(ids in counts and ids not in seen,'unplanned or reused task')
            seen.add(ids)
            ex._hash(side['operation_sha256'])
            event=ex._uint(side['event_ns'])
            ex.require(event<counts[ids]*ex.STEP,'operation outside horizon')
            # First planned cut strictly after the operation anchor.
            request=max(ex.FIRST, event//ex.STEP+1)
            sides.append((ids,event,request))
        ex.require(item['routine']['operation_sha256']==item['incident']['operation_sha256'],
                   'operation mismatch')
        session=sides[1][0][0]
        ex.require(bound.setdefault(session,case)==case,'incident session split across cases')
        pairs.append((case,*sides))
    return pairs,len(counts)-len(seen)


def phase_at_operation(ref, at, request):
    cut=request*ex.STEP
    q=ref.at_receipt(at,at)
    if type(q) is not int:
        return q
    # Require the same uninterrupted reference interval, including re-entry.
    row=ref.rows[ex.bisect_right(ref.ends,at)]
    if cut > row['stop_ns']-row['stop_error_ns']:
        return 'crossed'
    ex.require(ref.at_cut(cut)[0]==q,'interval binding')
    return q


def verdict(side, mode, ref, q, calls, times):
    ids,_,req=side
    key=ids,mode,req
    result=calls[key][1][1]
    arrival=times.get(key)
    if arrival is None:
        return 'missing'
    if result==ex.UNKNOWN:
        return 'uncertain'
    if result!=q:
        return 'wrong'
    cut=req*ex.STEP
    _,earliest,latest=ref.at_cut(cut)
    lo,hi=arrival
    if hi<=cut+ex.LIMIT and hi<earliest:
        return 'on_time'
    if lo<=cut+ex.LIMIT and lo<latest:
        return 'clock_boundary'
    return 'late'


def bundle():
    return dict(pairs=0,both_on_time=0,either_wrong=0,either_emitted_wrong=0,
                routine=Counter(),incident=Counter(),joint=Counter())


def account(group,left,right,emitted_wrong):
    group['pairs']+=1
    group['both_on_time']+=int(left==right=='on_time')
    group['either_wrong']+=int('wrong' in (left,right))
    group['either_emitted_wrong']+=int(emitted_wrong)
    group['routine'][left]+=1
    group['incident'][right]+=1
    group['joint'][left+'/'+right]+=1


def score(plan_bytes,pin,answers,sealed,labels,labels_pin,receipts,receipts_pin,
          pairing,roster_pin):
    plan,counts=ex.decode_plan(plan_bytes,pin)
    pairs,unused=roster(pairing,roster_pin,pin,labels_pin,counts)
    origin,meta=ex._labels(plan,labels,labels_pin,pin,counts)
    _,calls=ex._predictions(plan,counts,pin,answers,sealed)
    clock,observer,times=ex._delivery(plan,receipts,receipts_pin,pin,sealed,calls)
    modes=ex.CONTRACTS[plan['version']]
    excluded=Counter()
    included=Counter()
    results={m:dict(total=bundle(),phases=[bundle() for _ in range(6)]) for m in modes}
    groups={m:defaultdict(Counter) for m in modes}
    for case,l,r in pairs:
        left,lr=meta[l[0]]
        right,rr=meta[r[0]]
        a=phase_at_operation(lr,*l[1:])
        b=phase_at_operation(rr,*r[1:])
        if (ex._candidate(left,origin,clock,observer)!='routine' or
                ex._candidate(right,origin,clock,observer)!='autonomous_incident'):
            excluded['unverified']+=1
        elif a!=0:
            excluded['routine_'+str(a)]+=1
        elif type(b) is not int or b==0:
            excluded['incident_'+str(b)]+=1
        else:
            included[case]+=1
            for m in modes:
                u=verdict(l,m,lr,0,calls,times)
                v=verdict(r,m,rr,b,calls,times)
                emitted_wrong=any(calls[side[0],m,side[2]][1][1] not in (q,ex.UNKNOWN)
                                  for side,q in ((l,0),(r,b)))
                for target in (results[m]['total'],results[m]['phases'][b]):
                    account(target,u,v,emitted_wrong)
                groups[m][case]['both']+=int(u==v=='on_time')
                groups[m][case]['errors']+=int('wrong' in (u,v))
                groups[m][case]['emitted']+=int(emitted_wrong)
    n=sum(included.values())
    ex.require(n+sum(excluded.values())==len(pairs),'incomplete pairs')
    for m in modes:
        target=results[m]
        ex.require(target['total']['pairs']==sum(z['pairs'] for z in target['phases'])==n,
                   'phase totals')
        g=groups[m]
        target['cases_with_wrong']=sum(x['errors']>0 for x in g.values())
        target['cases_with_emitted_wrong']=sum(x['emitted']>0 for x in g.values())
        target['cases_all_timely']=sum(g[c]['both']==count for c,count in included.items())
        target['largest_case_pairs']=max(included.values(),default=0)
        target['largest_case_successes']=max((x['both'] for x in g.values()),default=0)
    return dict(version='paired_diagnostic114/1',status='descriptive_only',
                origin=origin,clock=clock,planned=len(pairs),unused_tasks=unused,excluded=excluded,
                eligible=n,cases=len(included),models=results,
                inputs=dict(plan=pin,answers=sealed,labels=labels_pin,receipts=receipts_pin,
                            matched=roster_pin))


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    names=('plan','answers','labels','receipts','matched')
    for name in names:
        cli.add_argument(name,type=Path)
        cli.add_argument(name+'_sha256')
    args=cli.parse_args()
    inputs=[]
    for name in names:
        inputs.extend((getattr(args,name).read_bytes(),getattr(args,name+'_sha256')))
    print(ex.pack(score(*inputs)).decode('ascii'))
