"""What reached the estimator before the erroneous decisions? Retrospective only."""
from bisect import bisect_left,bisect_right
from collections import Counter
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score100 as audit
from score100 import (records, streams, data, check_time, observed, read, require,
                      choose, START, STEP, HORIZON, MODES, HERE, sha)
from measure98 import slices,DENSE


def report(folder,mode,archive,truth):
    online = read(mode+'100_online')
    paired = read(mode+'100_paired')
    pin = sha(HERE/(mode+'98_trace.json'))
    require(online['input_sha256']==paired['input_sha256']==pin and
            online['clock_sha256']==sha(HERE/(mode+'100_trace.json')),'unmatched inputs')
    logs = read(mode+'98_trace')['runs']
    timing = observed(mode,pin)
    digest = {k:sha256() for k in ('control','follow','entry34')}
    wrong = Counter()
    cells = [Counter() for q in range(6)]
    review = []
    for pos,((uid,log),r,(info,_,batch)) in enumerate(zip(logs,timing,streams(archive,mode),strict=True)):
        if pos<36:
            continue
        require(uid==info['run_id'],'order')
        replies,_ = check_time(uid,log,r)
        p,ts,qs,routine = truth[uid]
        seen = []
        last = -1
        for t,events in slices(batch,DENSE):
            for event in events:
                last = max(last,Decimal(str(event['occurred_s']))*1_000_000_000)
            seen.append(last)
        for j,(i,q,parsed,done) in enumerate(replies):
            calls = {}
            a = 4*j
            for name,h in digest.items():
                k,answer = choose(log,a,name)
                h.update(bytes([k-a,answer]))
                calls[name] = answer
            if done>=HORIZON:
                continue
            index = bisect_right(ts,done)-1
            prev = bisect_left(ts,START*(j+1))-1
            ref = qs[index]
            error = q not in (6,ref)
            any_current = seen[i]>=ts[index]
            since = done-ts[index]
            c = cells[ref]
            c.update(n=1,wrong=error,hit=q==ref and done<=START*(j+1)+audit.stats.DUE,
                     no_current=not any_current,wrong_no_current=error and not any_current,
                     wrong_changed=error and index!=prev,wrong_previous=error and index and q==qs[index-1])
            if not (error and p=='slower_agent' and ref==5):
                continue
            wrong.update(n=1,as_4=q==4,as_0=q==0,early=since<START,
                         changed=index!=prev,no_current=not any_current,
                         before_cut=ts[index]>START+i*STEP,
                         at_request=qs[prev]==5)
            if mode=='burst':
                review.append(dict(call=q,offset=i-a,age_ns=str(since),source_after_change=any_current,
                                   true_request=qs[prev],change_after_cut=ts[index]>START+i*STEP,
                                   current_onset_agree=q==log[i][4],onset=log[i][4],
                                   prior_calls=[row[3] for row in log[max(0,a-4):a]],
                                   observations=[row[3:5] for row in log[a:i+1]]))
    hashes = {k:v.hexdigest() for k,v in digest.items()}
    require(hashes==read('why100_result')['modes'][mode]['choices_sha256'],'independent replay')
    require(wrong['n']==online['tables']['slower_agent'][5]['use_wrong'],'slower denominator')
    for q,c in enumerate(cells):
        for f in ('n','wrong','hit'):
            require(c[f]==sum(v[q]['use_'+f] for v in online['tables'].values()),'clock counts')
    return dict(by_phase=cells,slower5=wrong,examples=review,checked=hashes)


if __name__=='__main__':
    folder,*args = sys.argv[1:]
    root = Path(folder)
    source = data(root)
    truth = records(root,'r06')
    reports = {m:report(root,m,source,truth) for m in MODES}
    audit.stats.write('evidence100_result',reports,args)
    for m,r in reports.items():
        print(m,r['slower5'])
