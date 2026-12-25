"""Secondary checks on the already frozen history replay, with no change to the primary score."""
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
import sys

import score138 as score
from score138 import m, read, save, digest, check, HERE
from phase_request_history import Query, Histories, Completion, predict, ALL


def counterfactual(rows, refs, table, cutoff):
    """Diagnostic: what if the query were submitted on the other live lineage?

    This models a *silent* upstream association fault only in the preview.
    No data is sent, and no state is moved between owners. The completions
    remain correctly bound. A detected mismatch is handled separately.
    """
    live = set()
    h = Histories('lineage')
    stats = defaultdict(Counter)
    refs = iter(refs)
    index = {}
    for tick, items in m.groupby(rows,lambda r:r[0]):
        ready = []
        for t,(req,before,res,method),(after,status) in items:
            r = next(refs)
            obj = index.setdefault(res,len(index))
            actual = Query(req,before,obj,method)
            ready.append(Completion(actual,after,status))
            if len(live)==2 and before in live:
                other, = live-{before}
                for label,sid in (('real',before),('counterfactual',other)):
                    x = h.snapshot(tick,actual._replace(before=sid))
                    check(x is not None)
                    mask = predict(table,cutoff,x).phases
                    stats[label]['n'] += 1
                    stats[label]['right'] += int(mask==1<<r[3])
                    stats[label]['excluded'] += int(not mask & (1<<r[3]))
                    stats[label]['unknown'] += int(mask==ALL)
        h.commit(tick,tuple(ready),complete=True)
        for e in ready:
            live.discard(e.query.before)
            live.add(e.after)
        check(h.valid and len(live)<=2)
    return stats


def verify(root):
    check(digest(HERE/(m.TRACE+'.json'))==score.PIN)
    meta = read(m.TRACE)
    model = m.weights()
    data = read('result138')
    check(data['capture']==score.PIN and data['source']==digest(Path(score.__file__)))
    metrics = defaultdict(Counter)
    total = Counter()
    alt = defaultdict(Counter)
    for i,run in enumerate(m.source(root)):
        rows, ref = m.incoming(run), score.reference(run)
        events = [e for e in run['events'] if e['source']=='http'
                  and e['target']!='peer' and e['received_s']<24]
        _,a = m.replay(rows,'clean',i,'lineage',model,meta['runs'][i]['clean/lineage'])
        for label,table in counterfactual(rows,ref,*model).items():
            alt[label].update(table)
        for j,(record,item,forecast,e) in enumerate(zip(rows,ref,a,events,strict=True)):
            at,end,actor,q,old,edge,state,k,sig,returned = item
            ready,answer = forecast
            right = answer.phases==1<<q
            total['registered_at_origin'] += int(at==0)
            total['tied_change'] += int(edge and q!=old)
            total['previous_at_change'] += int(edge and q!=old and answer.phases==1<<old)
            total['excluded_at_change'] += int(edge and q!=old and not answer.phases & (1<<q))
            cell = metrics['budget/'+str(q)]
            cost = ready-record[0]
            duration = Decimal(str(e['latency_ms'])) * 1_000_000
            check(cost>0 and duration>=0)
            cell['n'] += 1
            cell['fits'] += int(cost<duration)
            cell['fits_right'] += int(right and cost<duration)
            cell['fits_right_extra1'] += int(right and cost+1_000_000<duration)
            if not edge and not answer.phases & (1<<q):
                metrics['inside_errors/'+str(q)][str(answer.phases.bit_length()-1)] += 1
        for q,left,right in score.matching(ref,False):
            if ref[left][5] or ref[right][5]:
                continue
            cell = metrics['fixed/'+str(q)]
            cell['n'] += 1
            ok = all(a[j][1].phases==1<<ref[j][3] for j in (left,right))
            cell['both'] += int(ok)
            cell['timely'] += int(ok and all(ref[j][0]+(a[j][0]-rows[j][0])*score.UNIT <
                                               ref[j][1] for j in (left,right)))
    for k in ('n','fits','fits_right','fits_right_extra1'):
        total[k] = sum(metrics['budget/'+str(q)][k] for q in range(6))
    check(total['n']==data['population']['in_window'])
    return dict(capture=score.PIN, source=digest(Path(__file__)), overall=total,
                breakdown=metrics,swap=alt)


if __name__ == '__main__':
    data = verify(Path(sys.argv[1]))
    print(data['overall'],dict(data['swap']),dict(data['breakdown']))
    save('sensitivity138_result',data,sys.argv[2:])
