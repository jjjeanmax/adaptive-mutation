"""One-dimensional empirical ceilings and post hoc missing-input stress test."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score210 as s
from phase_request_content_interval import safe_band
from score210 import c
from phase_request_content import Bands, UNKNOWN, FIELDS, terms


def ceiling(hist,label):
    totals = [sum(x[i] for x in hist.values()) for i in [0,1]]
    budget = totals[1-label]//20
    dp = [0]*(budget+1)
    for score,h in hist.items():
        if score is None:
            continue
        cost,gain = h[1-label],h[label]
        for j in range(budget,cost-1,-1):
            dp[j] = max(dp[j],dp[j-cost]+gain)
    return dict(n=totals[label],budget=budget,maximum=dp[-1])


def audit(root):
    seal,predictions = c.forecast(root)
    c.check(c.pin((c.pack(seal)+'\n').encode('ascii'))==s.FROZEN)
    bands = Bands(*seal['thresholds'])
    freq = defaultdict(lambda:defaultdict(Counter))
    counts = defaultdict(Counter)
    changes = Counter()
    for rec,row in zip(predictions,c.rows(root,'test'),strict=True):
        groups = ['all']
        if rec['match']=='matched' and not any(rec['overlap']):
            groups.append('matched')
        y,z = (c.verdicts(row,side) for side in 'ab')
        if len(groups)>1 and y is not None and z is not None and y!=z:
            diff,_ = s.contrasts(rec['views'])
            changes.update(flipped=int(diff['tools']!=diff['full']))
        ins,name,mem,src,offers = c.projection(row)
        required = terms((ins,name))[0]
        for i,(_,args) in enumerate(offers):
            truth = (y,z)[i]
            if truth is None:
                continue
            keys = terms(v for k,v in args.items() if k in FIELDS)[0]
            maximum = len(keys-required)
            full = rec['views']['full'][i][0]
            for tag in groups:
                freq[tag][full][int(truth)] += 1
            for mode in c.MODES:
                lower = rec['views'][mode][i][0]
                if lower is not None:
                    c.check(lower<=full<=maximum)
                r = safe_band(bands,lower,maximum,complete=mode=='full')
                c.check(r==UNKNOWN or r==bands.decide(full))
                for tag in groups:
                    counts[f'{tag}/{mode}/{int(truth)}'].update(
                        n=1,correct=int(r==truth),wrong=int(r==1-truth),unknown=int(r==UNKNOWN))
    return dict(maxima={group:[ceiling(h,i) for i in (0,1)] for group,h in freq.items()},
                robust=counts,changes=changes)


if __name__=='__main__':
    c.save('bounds210',audit(Path(sys.argv[1])),sys.argv[2:])
