"""Count code availability and timing losses on the same 66 labelled transitions."""
from collections import Counter
from decimal import Decimal, localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import transfer111 as x
from transfer111 import NEW, OLD, read, require, stats, s, p, sha256, pack
from visible111 import _timeline


def probe(left, right, log, ends, calls):
    """Diagnostic only. Distinguish acquisition, release and actual visibility."""
    require(left < right and len(log) == len(ends) == len(calls), 'diagnostic scope')
    indices = [i for i,t in enumerate(ends) if calls[i][0] > left and t < right and t <= left+s.DUE]
    ready = [i for i in indices if 5 in log[i][3:5]]
    replies = [i for i in indices if calls[i][4] == 5 and calls[i][1] <= left+s.DUE
               and calls[i][1] < right]
    _, status = _timeline(calls)
    used = [i for i in replies if status[i] == 'held']
    require(not used or ready, 'unexpected early q5')
    return dict(cuts=len(indices), signal=len(ready), released=len(replies), held=len(used),
                first_signal_ns=format(Decimal(ends[ready[0]])-left,'f') if ready else None,
                peak=max((log[i][22] for i in indices),default=-1))


def disparity(ref, calls):
    """Only for the prespecified profile, offset and phase failing at +5 ms."""
    ts,qs = ref
    out = Counter()
    for i in range(1,len(calls),4):
        t,end,_,off,q = calls[i]
        a = s.bisect_left(ts,t)-1
        b = s.bisect_right(ts,end)-1
        c = s.bisect_right(ts,end+s.PAD)-1
        if qs[a] == 4:
            limit = min(s.STOP, ts[a+1]) if a+1<len(ts) else s.STOP
            base = stats.verdict(4,end,t,limit,q)
            after = stats.verdict(4,end+s.PAD,t,limit,q)
            out['requests'] += 1
            if base == 'hit' and after != 'hit':
                out['lost'] += 1
                out['crossed_phase'] += end+s.PAD >= limit and limit < s.STOP
                out['crossed_horizon'] += end+s.PAD >= s.STOP
                out['crossed_deadline'] += end+s.PAD > t+s.DUE
                out['wait_'+str(off)] += 1
        before = end < s.STOP and qs[b] == 4
        after = end+s.PAD < s.STOP and qs[c] == 4
        if before or after:
            out['common' if before and after else 'exit' if before else 'enter'] += 1
            if before != after:
                out['enter_correct' if after else 'exit_correct'] += q == 4
    return out


def compute(root):
    records = {r['run_id']:r for r in p.runs(root,'r06')}
    tasks = {}
    for uid,row in records.items():
        ts,qs = stats.reference(row)
        for i in range(1,len(ts)):
            if (qs[i-1],qs[i]) == (4,5) and ts[i] < s.STOP:
                end = min(s.STOP,ts[i+1]) if i+1<len(ts) else s.STOP
                tasks[uid, str(ts[i]), str(end)] = {}
    keys = sorted(tasks)
    old = read('transfer111_result')
    require(sha256(pack(keys)).hexdigest() == old['order_sha256'], 'transition alignment')
    checks = Counter()
    totals = {}
    for mode in OLD+NEW:
        if mode in OLD:
            stream = ((records[uid],rows,pins) for uid,_,_,rows,pins in x.former.checked(mode[:-3])[36:])
        else:
            stream = ((r,rows,pins) for r,rows,pins,_ in x.study.saved(root,mode[:-3]))
        counts = Counter()
        for row,raw,pins in stream:
            log, ends, _ = s.timed(raw)
            calls = s.old.replay(log,ends,'watch5',pins.get('watch5'),selector=x.study.select)
            if mode == 'bursts111' and row['profile'] == 'higher_legit':
                checks.update(disparity(stats.reference(row), calls))
            for key in keys:
                if key[0] != row['run_id']:
                    continue
                require(mode not in tasks[key], 'duplicate')
                observation = probe(Decimal(key[1]), Decimal(key[2]),log,ends,calls)
                tasks[key][mode] = observation
                for field in ('cuts','signal','released','held'):
                    counts[field] += observation[field] > 0
        require(counts['held'] == old['series'][mode]['watch5']['recognized'], 'receipt discrepancy')
        totals[mode] = counts
    require(all(len(t)==7 for t in tasks.values()), 'schedule coverage')
    missed = {str(i):tasks[k] for i,k in enumerate(keys) if not any(t['held'] for t in tasks[k].values())}
    return dict(missed_in_all=missed, stages=totals, q4_delay=checks)


if __name__ == '__main__':
    folder,*flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 60
        result = compute(Path(folder))
    print(result)
    stats.write('residual111_result',result,flags)
