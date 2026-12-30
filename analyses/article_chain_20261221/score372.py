"""Only after a seal. The reference clock and actor do not enter inference."""
from bisect import bisect_right
from collections import Counter,defaultdict

from capture372 import require, digest, hazard, early, ref

ARMS = ('direct','probability','broad')


class Block:
    def __init__(self):
        self.totals = Counter()
        self.by_q = defaultdict(Counter)
        self.arms = defaultdict(Counter)
        self.counts = defaultdict(Counter)
        self.bins = defaultdict(Counter)

    def opportunity(self,q,p,prior,mask,wide):
        y = int(q==2)
        brier,base = (p-y)**2,(prior-y)**2
        self.totals.update(visible=1,positive=y,forecast=p,brier=brier,base=base)
        self.bins[str(int(p*10))].update(n=1,y=y,p=p)
        self.by_q[str(q)].update(n=1,chosen=int(mask is not None),
                                excluded_direct=int(q!=2),
                                excluded_probability=int(mask is not None and not mask & (1<<q)),
                                excluded_broad=int(not wide & (1<<q)))
        return brier-base

    def export(self,prior):
        c = dict(self.totals)
        if c.get('visible'):
            n = c['visible']
            c.update(brier_mean=c['brier']/n,base_mean=c['base']/n,
                     predicted=c['forecast']/n,rate=c['positive']/n,
                     ece=sum(abs(d['p']-d['y']) for d in self.bins.values())/n,
                     prior_ece=abs(prior-c['positive']/n))
        return dict(totals=c,outcomes=self.by_q,methods=self.arms,
                    reason=self.counts,bins=self.bins)


def compare(blocks,record,table,row,delay,prior):
    truth = row['truth']
    starts = [e['time_s'] for e in truth]
    horizon = row['observation_end_s']
    calls = sorted(e['received_s'] for e in ref.direct(row).values())
    returns = sorted(c['time_s'] for c in row['clients'] if c['actor']=='agent')
    ends = sorted(x['ended_s'] for x in row['episodes'] if not x['right_censored'])
    require(starts==sorted(set(starts)))
    per = defaultdict(list)
    differences = []
    late = 0
    for t,k,d,p,n,mask,wide in record:
        require((p,n)==hazard(table,d) and mask==early(table,d) and wide==7)
        at = t+delay/1000
        if at>=horizon:
            late+=1
            continue
        idx = bisect_right(starts,at)-1
        require(idx>=0)
        q = truth[idx]['state'] if k else 0
        for b in blocks:
            diff = b.opportunity(q,p,prior,mask,wide)
        differences.append(diff)
        if k:
            per[idx].append((t,at,(4,mask,wide)))
    for b in blocks:
        b.totals.update(records=1,censored=late,better=int(sum(differences)<-1e-12),
                        worse=int(sum(differences)>1e-12),empty=int(not differences),
                        tie=int(bool(differences) and abs(sum(differences))<=1e-12))
    for i,e in enumerate(truth):
        t = starts[i]
        if i==0 or t>=horizon:
            continue
        end = min(horizon,starts[i+1] if i+1<len(starts) else horizon)
        limit = min(t+.25,end)
        q = e['state']
        if q==0:
            require(e['reason']=='agent_stopped')
            r = bisect_right(returns,t)
            pos = bisect_right(ends,t)
            for b in blocks:
                b.totals.update(stops=1,return_in_time=int(r<len(returns) and returns[r]<limit),
                                corresponding_end=int(pos<len(ends) and ends[pos]<limit))
        if q==1:
            for b in blocks:
                b.totals.update(q1=1,q1_with_opportunity=int(bool(per[i])),
                                q1_with_premature=int(any(v[2][1] is not None for v in per[i])))
        if q!=2:
            continue
        j = bisect_right(calls,t)
        first = calls[j] if j<len(calls) else horizon
        reason = e['reason']
        eligible = [v for v in per[i] if starts[i-1]<=v[0]]
        for b in blocks:
            b.totals.update(q2=1)
            b.counts[reason].update(n=1)
        for k,arm in enumerate(ARMS):
            decision = next(((a,z,m[k]) for a,z,m in eligible if m[k] is not None),None)
            good = before = crossed = in_time = 0
            if decision:
                a,z,answer = decision
                crossed = int(a<t)
                in_time = int(z<limit)
                good = int(answer==4 and in_time)
                before = int(good and z<first)
            for b in blocks:
                b.arms[arm].update(n=1,observed=int(decision is not None),hit=good,strict=before,
                                   generated_earlier=crossed,in_time=in_time)
                b.counts[reason].update({arm:good,arm+'_strict':before})


def score(rows,table,raw):
    yes,n = map(sum,zip(*table))
    prior = (yes+1)/(n+2)
    summary = defaultdict(Block)
    totals = Counter()
    for (key,nreturns,unknown,records),row in zip(rows,raw,strict=True):
        require(key==digest(row['run_id']) and len(row['clients'])==nreturns)
        totals.update(records=1,returns=nreturns,unknown=unknown)
        for mode,events in zip(('full','loss'),records,strict=True):
            for delay in (1,30):
                blocks=[summary[f'{mode}/{delay}/{p}'] for p in ('all',row['profile'])]
                compare(blocks,events,table,row,delay,prior)
    return dict(prior=prior,totals=totals,summary={k:b.export(prior) for k,b in summary.items()})
