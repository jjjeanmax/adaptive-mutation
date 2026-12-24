"""One response at a time. Reconcile decisions before opening any phase labels."""
from collections import Counter
import json
from pathlib import Path
import sys
import hashlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
from adaptive95 import FIRST, STEP, Adaptive
from agreement95 import MODES, HERE, check, read


def test(mode):
    rows = read(mode+'95_trace')
    r = read(mode+'95_result')
    check(hashlib.sha256((HERE/(mode+'95_trace.json')).read_bytes().replace(b'\r\n',b'\n')).hexdigest()
          == r['trace'])
    check(rows['mode']==mode and rows['methods']==['recurrence','joint50','onset'])
    check(len(rows['runs'])==252)
    engine = Adaptive()
    result = Counter()
    lags = []
    for pos,(uid,log) in enumerate(rows['runs']):
        check(len(log)==477)
        key = (str(pos),'aggregate')
        clock = 0
        responses = {}
        for i,row in enumerate(log):
            t = FIRST+i*STEP
            clock = max(t,clock)+row[0]
            d = engine.update(key,t,clock,row[1],row[3],final=i==476)
            if pos>=36:
                result[d.reason] += 1
            if d.reason in ('pending','between_requests'):
                continue
            check(d.request_ns not in responses)
            responses[d.request_ns] = (d.receipt_ns, d.possible[0] if len(d.possible)==1 else 6)
            if pos>=36 and d.reason!='no_followup':
                lags.append(d.receipt_ns-d.request_ns)
        # Reconstruct the analytic rule only after the stream ends.
        check(len(responses)==120)
        end = 0
        for i,row in enumerate(log):
            t = FIRST+i*STEP
            end = max(t,end)+row[0]
            if i%4:
                continue
            if row[1]<6 and row[1]==row[3]:
                expected = end,row[1]
            elif i+1<len(log):
                expected = max(t+STEP,end)+log[i+1][0],log[i+1][1]
            else:
                expected = end,6
            check(responses[t]==expected)
    result['verified_decisions'] = len(rows['runs'])*120
    result['verified_updates'] = len(rows['runs'])*477
    result['timed_r06'] = len(lags)
    result['max_ns'] = max(lags)
    result['p99_ns_nearest_rank'] = sorted(lags)[(99*len(lags)+99)//100-1]
    return result


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    out = {mode:test(mode) for mode in MODES}
    if sys.argv[1:]:
        with (HERE/'stream95.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(out,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        check(out==read('stream95'))
    print(out['loss'])
