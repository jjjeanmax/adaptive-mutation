"""Additional audit of how much observation time remained after each transition."""
from decimal import Decimal, localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import residual111 as r
from residual111 import stats, s, p, require, read, sha256, pack
from opportunity103 import ns


def window(events, left, end):
    times = sorted(ns(e['received_s']) for e in events
                   if left <= ns(e['occurred_s']) and ns(e['received_s']) < end)
    cuts = [(i+4)*s.STEP for i in range(477) if left < (i+4)*s.STEP < end]
    return dict(observed_ns=format(end-left, 'f'), shorter=end-left < s.DUE,
                scheduled=len(cuts), original_records=len(times),
                original_first_after_ns=format(times[0]-left, 'f') if times else None,
                scheduled_with_original=sum(bool(times) and t > times[0] for t in cuts))


def check(root):
    spans = {}
    for rec in p.runs(root,'r06'):
        ts, qs = stats.reference(rec)
        for i in range(1,len(qs)):
            if (qs[i-1],qs[i]) == (4,5) and ts[i] < s.STOP:
                end = ts[i+1] if i+1<len(ts) else s.STOP
                right = min(s.STOP,end)
                data = window(rec['events'],ts[i],right)
                data.update(profile=rec['profile'], truncated=end > s.STOP,
                            horizon=right == s.STOP, start_ns=format(ts[i],'f'))
                spans[rec['run_id'],str(ts[i]),str(right)] = data
    keys = sorted(spans)
    require(sha256(pack(keys)).hexdigest()==read('transfer111_result')['order_sha256'], 'order')
    missing = read('residual111_result')['missed_in_all']
    return dict(transitions=len(keys), shorter_than_due=sum(row['shorter'] for row in spans.values()),
                missed_in_all={idx:spans[keys[int(idx)]] for idx in missing})


if __name__ == '__main__':
    folder,*flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 60
        result = check(Path(folder))
    print(result)
    stats.write('boundaries111_result',result,flags)
