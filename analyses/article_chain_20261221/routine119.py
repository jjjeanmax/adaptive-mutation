"""Which returns to q0 could the measured six-score maximum have caught in time?"""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import Decimal, localcontext
from pathlib import Path
import random
import sys
import score119 as st
from visible111 import _timeline

STEP=st.m.STEP
DUE=st.s.DUE
STOP=st.s.STOP


def classify(start,end,previous,candidates):
    """Candidates are (cut, arrival, actual answer, score winner, any new event)."""
    window=[e for e in candidates if start<e[0]<=e[1]<end and e[1]<=start+DUE
            and e[1]<e[0]+DUE]
    fresh=[v for v in window if v[4]]
    codes=[v[2] for v in window]
    winners=[v[3] for v in window]
    hit=0 in codes
    possible=0 in winners
    st.require(not hit or possible,'changed winner')
    kind=('hit' if hit else 'no_reply' if not codes else 'all_unknown' if set(codes)=={6}
          else 'only_previous_or_unknown' if set(codes)<={previous,6} else 'other_error')
    return Counter(n=1,short=int(end-start<=DUE),candidate=len(window),
        hit=int(hit),possible=int(possible),lost_by_threshold=int(possible and not hit),
        no_candidate=int(not window),no_new=int(not fresh),miss_no_new=int(not hit and not fresh),
        miss_fresh_no_winner=int(not hit and bool(fresh) and not possible),
        miss_fresh_winner=int(not hit and bool(fresh) and possible),
        **{'type_'+kind:1})


def aggregate(folder,mode):
    group,meta=st.checked(folder,mode)
    ref=st.read(mode+'119_result')
    trace=st.read(mode+'119_trace')
    st.require(meta==ref['counts'] and ref['trace']==st.m.sha(st.m.HERE/(mode+'119_trace.json')),
               'source')
    offset=st.m.CONDITIONS.index(mode)
    loss,delay=random.Random(1192026+offset),random.Random(1193026+offset)
    totals=Counter()
    by_previous=defaultdict(Counter)
    by_profile=defaultdict(Counter)
    by_length=defaultdict(Counter)
    for (record,calls,raw),saved in zip(group,trace['runs'],strict=True):
        (batches,_),_,_=st.rebuild(record,saved,mode,loss,delay)
        ts,qs=st.stats.reference(record)
        held=_timeline(calls['renew'])[0]
        expected=st.transitions((ts,qs),calls['renew'])
        newest=[]
        stamp=Decimal(-1)
        for batch in batches:
            for event in batch:
                stamp=max(stamp,Decimal(str(event['occurred_s']))*1_000_000_000)
            newest.append(stamp)
        at=[x[0] for x in held]
        for j,q in enumerate(qs):
            if j==0 or q or ts[j]>=STOP:
                continue
            start=ts[j]
            end=min(ts[j+1],STOP) if j+1<len(ts) else STOP
            previous=qs[j-1]
            st.require(previous in range(1,6),'not a change')
            rows=[]
            for arrival,i,code in held[bisect_right(at,start):bisect_right(at,start+DUE)]:
                cut,_,_,off,proposal=calls['renew'][i]
                st.require(off==0 and code==proposal and cut==(i+4)*STEP,'not immediate')
                rows.append((cut,arrival,code,raw[i][7],newest[i]>=start))
            outcome=classify(start,end,previous,rows)
            lag=expected[j,0]
            st.require(outcome['hit']==int(lag is not None and lag<=DUE),'transition mismatch')
            totals.update(outcome)
            by_previous[str(previous)].update(outcome)
            by_profile[record['profile']].update(outcome)
            by_length['short' if end-start<=DUE else 'long'].update(outcome)
    baseline=ref['measured']['results']['renew']['transitions'][0]
    st.require(totals['n']==baseline['n']==678 and totals['hit']==baseline['hit']
               and sum(v for k,v in totals.items() if k.startswith('type_'))==totals['n']
               and totals['hit']+totals['miss_no_new']+totals['miss_fresh_no_winner']
               +totals['miss_fresh_winner']==totals['n'],'accounting')
    return dict(trace=ref['trace'],total=totals,previous=by_previous,profile=by_profile,length=by_length)


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        output=aggregate(Path(folder),mode)
    st.stats.write(mode+'119_routine',output,flags)
    print(mode,output['total'])
