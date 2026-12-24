"""Additional diagnostics, selected after inspecting the comparison, never used to fit it."""
from bisect import bisect_left, bisect_right
from collections import Counter
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score104 as study
from score104 import read, sha, stats, require, r, bench
from pending102 import effective


def changes(ts, qs, base, candidate, dense):
    require(len(base) == len(candidate), 'record length')
    # A reply cannot become visible after a newer one. In a single batch
    # only the answer to the newest request is held.
    visible = {cut for cut,_,_ in effective([v[:4] for v in base],r.HORIZON)} if dense else None
    d = Counter()
    for before, after in zip(base,candidate,strict=True):
        cut,end,call,off,q = before
        require((cut,end,off) == (after[0],after[1],after[3]), 'different clocks')
        new = after[4]
        if q == new:
            continue
        require(q == 6 and new == 5, 'not a new q5')
        d['changes'] += 1
        i = bisect_left(ts,cut)-1
        stop = ts[i+1] if i+1<len(ts) else r.HORIZON
        d['request_'+stats.verdict(qs[i],end,cut,stop,new)] += 1
        if end >= r.HORIZON:
            d['outside'] += 1
            continue
        actual = qs[bisect_right(ts,end)-1]
        d['receipts_q'+str(actual)] += 1
        if visible is not None and cut not in visible:
            d['superseded'] += 1
        elif end >= cut+r.DUE or after[2] == 6:
            d['expired'] += 1
        else:
            require(call == 6 and after[2] == 5,'guard')
            d['active_q'+str(actual)] += 1
    return d


def failure(ts, qs, rows):
    """Diagnostic for the failed stratum at receipt, block loss, slow profile, 150ms."""
    d = Counter()
    for cut,end,_,off,q in rows[3::4]:
        if end >= r.HORIZON:
            continue
        j = bisect_right(ts,end)-1
        if qs[j] != 2:
            continue
        d['n'] += 1
        if q in (2,6):
            continue
        d['wrong'] += 1
        d['as_q'+str(q)] += 1
        d['wait_'+str(50*off)] += 1
        if ts[j] >= cut:
            d['since_request'] += 1
        if ts[j] >= cut+off*r.STEP:
            d['since_last_cut'] += 1
        if q == qs[bisect_left(ts,cut)-1]:
            d['correct_at_request'] += 1
    return d


def audit(folder,condition):
    fresh = condition in bench.CONDITIONS
    src = condition + ('104_trace' if fresh else '102_clock')+'.json'
    ref = read(condition+'104_result')
    require(sha(bench.HERE/src) == ref['trace'], 'clock changed')
    output,_ = study.measured(condition) if fresh else study.archived(condition)
    truth = r.s.records(folder,'r06')
    use, fail = Counter(), Counter()
    require(len(output)==252 and {uid for uid,_ in output[36:]} == set(truth), 'runs')
    for uid,rows in output[36:]:
        profile,ts,qs,_ = truth[uid]
        use.update(changes(ts,qs,rows['sustained'],rows['linked'],True))
        if condition=='blocks' and profile=='slower_agent':
            fail.update(failure(ts,qs,rows['sustained']))
    if condition=='blocks':
        cells = ref['r06']['sustained']['views']['raw']['failures']
        require(len(cells)==1 and cells[0][:3]==['slower_agent',2,150] and
                (fail['n'], fail['wrong'])==(cells[0][3]['use_n'],cells[0][3]['use_wrong']),
                'failing group')
    base = ref['r06']['sustained']['views']['raw']['grids']
    newer = ref['r06']['linked']['views']['raw']['grids']
    def delta(k):
        return sum(row[k] for row in newer)-sum(row[k] for row in base)
    require(use['changes']==-delta('unknown') and use['request_hit']==delta('hit')
            and use['request_wrong']==delta('wrong') and use['request_late']==delta('late'),
            'raw count drift')
    require(use['changes']==sum(use['active_q'+str(i)] for i in range(6))
            +use['superseded']+use['outside']+use['expired'], 'held count drift')
    return dict(linked=use, q2=fail)


if __name__ == '__main__':
    folder,*flags = sys.argv[1:]
    result = {}
    for family,conditions in [('archive',r.CONDITIONS),('delivery',bench.CONDITIONS)]:
        detail = {k:audit(Path(folder),k) for k in conditions}
        total = sum((x['linked'] for x in detail.values()),Counter())
        result[family] = dict(total=total,details=detail)
        print(family,total)
    stats.write('receiver104_result',result,flags)
