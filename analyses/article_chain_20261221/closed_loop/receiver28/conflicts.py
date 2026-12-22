"""Retrospective alternative. No claim to its own intervention or delivery time."""
from collections import Counter, defaultdict
import json

from audit import ALL, BASE, INDEX, archive, validate, check


def reconcile(message, result, original, current, anchor):
    """Check that the marker also agrees for the *original* request.

    A real change in destination can legitimately change the predicted class.
    Agreement of two erroneous paths remains an undetectable failure.
    """
    live = result['live']
    if result['reason']!='live_object' or len(live)!=1:
        return list(live)
    candidates = ['q0',message['mechanism']]
    if message['reason']!='consensus' or len(message['phases'])!=1:
        return candidates
    declared = 'q0' if original==anchor else message['mechanism']
    inferred = 'q0' if current==anchor else message['mechanism']
    if message['phases']!=[declared] or live!=[inferred]:
        return candidates
    return list(live)


def compare(folder):
    rows,owners,effects = archive(folder)
    scores = defaultdict(Counter)
    ambiguity = defaultdict(Counter)
    paired = defaultdict(Counter)
    for plan,row,ref,got in rows:
        trials = validate(plan,row,ref,got,owners,effects)
        def features(job):
            tx = job['tx']
            worker = got['receipts'][tx]
            local = worker['local']
            ledger = row['prefix']['ledger'][job['task']]
            dest = worker['actual']
            # Restricted to the four conditions where all sources are present,
            # both mechanism reports agree and neither descriptor changed.
            check(worker['same_number'] and dest==worker['initial']
                  and local==row['prefix']['work'][tx]['evidence'], 'unexpected change')
            return (local['field'],local['source'],local['arg'],
                    ledger['order']['cell']==dest,ledger['ownership']['cell']==dest,
                    worker['anchor']==dest)
        for i,(t,job) in enumerate(zip(trials,ref['jobs'],strict=True)):
            tx = job['tx']
            r = got['receipts'][tx]
            answer = row['estimates'][tx]
            proposal = reconcile(answer,r['result'],r['initial'],r['actual'],r['anchor'])
            q = t['truth']
            if t['fault'] in ('intact','copies','wrong_anchor','all_wrong'):
                other = ref['jobs'][1-i]
                same_cell = r['actual']==got['receipts'][other['tx']]['actual']
                paired[features(job),features(other),same_cell][q]+=1
            for name in ('total',q,t['fault']):
                scores[name].update(n=1,right=int(proposal==[q]),excluded=int(q not in proposal),
                                    ambiguous=int(len(proposal)!=1))
            if t['fault'] in ('copies','wrong_anchor'):
                # Projection does not include timing, identifiers or hidden assignments.
                w = row['prefix']['work'][tx]
                data = r['local']
                metadata = row['prefix']['ledger'][job['task']]
                v = tuple(metadata[key]['cell']==r['initial'] for key in ('order','ownership'))
                k = (data['field'],data['source'],data['arg'],w['target']==r['actual'],
                     *v,r['anchor']==r['actual'])
                ambiguity[k][q]+=1
    bound = dict(groups=len(ambiguity), n=sum(sum(c.values()) for c in ambiguity.values()),
                 maximum=sum(max(c.values()) for c in ambiguity.values()))
    # For each observable class with equal multiplicity of two roles, a
    # singleton can score no more correct answers than exclusions. Give the
    # method perfect credit outside these classes, including expired answers.
    n = len(rows)*2
    check(all(len(v)==2 and v['q0']==2 and set(v.values())=={2} for v in paired.values()),
          'unequal classes')
    indistinct = sum(sum(v.values()) for v in paired.values())
    ceiling = dict(groups=len(paired),indistinct=indistinct,n=n,
                   maximum_right_at_5pct=n-indistinct+n//20,
                   minimum_excluded_at_80pct=(4*n+4)//5-(n-indistinct))
    return dict(projection=bound,paired=ceiling,retrospective=dict(scores))


if __name__=='__main__':
    data = {n:compare(BASE/n) for n in INDEX}
    print(json.dumps(data,sort_keys=True,indent=2))
