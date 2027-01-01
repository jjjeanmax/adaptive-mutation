"""Only after a seal. Current ownership checked by the executing service."""
from collections import defaultdict
from capture437 import METHODS, MODES, CASES, require, records, N

FIELDS = ('n','exact','excluded','ambiguous','local_exact','strict_exact',
          'history_exact','source_exact','room50_exact','ready_ceiling','source_ceiling',
          'wrong_first','obsolete_first','changed_mask','prior_to_send','tied_at_send',
          'before_send_control','before_arrival_control','before_ready_control',
          'before_history_control','before_source_control','before_begin_control',
          'immediate','timed','all_timed','all_begin_exact','room50_local',
          'lost_send_only','lost_arrival_only','lost_ready_only')
PAIRS = ('n','exact','excluded','strict','history','source','room50','ceiling','all_begin')
MS = 250_000_000


def evaluate(ctrl,out,q,case):
    mask,first,t = out
    h,s,a,r,lead,b,setup,own,prepared,p,transfer = t
    require(s-a==transfer and s+lead==own and b+setup==a and
            0<=r<=b<=a<=s<=p and r<=h<=p and lead>=0)
    require(0<mask<64)
    hit = mask==1<<q
    # Always compare relative to the paired control in the same trial.
    margins = [ctrl[j]-t[j] for j in (1,2,3,0,9,5)]
    local = lead>0 and s<=MS
    strict = local and min(margins[:3])>0
    history = strict and margins[3]>0 and h<=MS
    source = history and margins[4]>0 and p<=MS
    reserve = source and min(*margins[:5],lead)>50000
    ceiling = lead+r>0 and s-r<=MS and min(margins[:3])+r>0
    upper = ceiling and p-r<=MS and min(margins[3:5])+r>0
    require(strict<=ceiling and source<=upper)
    early_wrong = first is not None and not first & (1<<q)
    stale = first is not None and case!=0
    changed = first is not None and first!=mask
    require(not changed or stale)
    return (1,hit,not mask & (1<<q),mask.bit_count()>1,hit and local,hit and strict,
            hit and history,hit and source,hit and reserve,ceiling,upper,
            early_wrong,stale,changed,prepared is not None and prepared>0,prepared==0,
            *(x>0 for x in margins),local,strict,source,source and hit and margins[5]>0,
            lead>50000,
            *(local and x<=0 and sum(y<=0 for y in margins[:3])==1 for x in margins[:3]))


def quantiles(xs):
    t = sorted(xs)
    return [t[(len(t)*p-1)//100] for p in (5,50,95,99)]


def add(lst,v):
    for i,x in enumerate(v):
        lst[i] += x


def score(rows):
    results = {mode:{m:dict(calls=defaultdict(lambda:[0]*len(FIELDS)),
                            pairs=defaultdict(lambda:[0]*len(PAIRS))) for m in METHODS}
               for mode in MODES}
    for (name,key,group),(ref,token,truth) in zip(rows,records(True),strict=True):
        require((ref,token)==(name,key))
        for pos,case,rotate,sides in group:
            labels = [line[i] for line,i in zip(truth,pos)]
            categories = ('all',CASES[case],name,'different' if labels[0]!=labels[1] else 'same_phase',
                          CASES[case]+'/transport'+str(rotate))
            for k,mode in enumerate(MODES):
                for j,m in enumerate(METHODS):
                    target = results[mode][m]
                    both = []
                    for q,(ctrl,estimates) in zip(labels,sides):
                        v = evaluate(ctrl[k],estimates[k][j],q,case)
                        both.append(v)
                        for g in (*categories,'q'+str(q)):
                            add(target['calls'][g],v)
                    x,y = both
                    pair = (1,x[1] and y[1],x[2] or y[2],
                            *(x[n] and y[n] for n in (5,6,7,8,10,25)))
                    for g in categories:
                        add(target['pairs'][g],pair)
    timing = {}
    for k,j in [(k,j) for k in range(2) for j in range(-1,len(METHODS))]:
        key = MODES[k]+'/'+('control' if j<0 else METHODS[j])
        bucket = [ctrl[k] if j<0 else out[k][j][2] for _,_,group in rows for _,_,_,sides in group
                  for ctrl,out in sides]
        require(len(bucket)==2*N)
        timing[key] = {name:quantiles(v) for name,v in zip(
            ('history','sent','arrival','accepted','lead','begin','setup','read_from_send',
             'prepared_before_send','provided','ipc'),zip(*bucket),strict=True) if v[0] is not None}
    return dict(results=results,calls=FIELDS,pairs=PAIRS,timing_ns=timing,
                percentiles=[5,50,95,99])
