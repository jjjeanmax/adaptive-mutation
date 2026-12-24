"""Exploratory cross-schedule replay on the same underlying r06 streams."""
from collections import Counter
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import score111 as study
import score107 as former
from score111 import s, p, require, HERE, read, sha, stats, pack
from duration101 import accept, SCALE

OLD = ('drop106', 'chain106', 'single107', 'bursts107')
NEW = ('barrier110', 'single111', 'bursts111')
PAIR = ('confirm', 'watch5')


def delay(calls, left, right):
    """First non-expired answer to a strictly post-change request, in decimal ns."""
    applied = accept([(at,cut,q) for cut,at,_,_,q in calls], s.STOP, Counter())
    for at, cut, code in applied:
        if at >= right*SCALE:
            break
        if code == 5 and cut > left*SCALE and at < cut+s.DUE*SCALE:
            return at//SCALE-left
    return None


def timely(d):
    return d is not None and d <= s.DUE


def index(runs):
    indexed = {}
    for uid, (profile, _, ref, calls, _) in runs.items():
        ts, qs = ref
        for i in range(1,len(qs)):
            if (qs[i-1],qs[i]) != (4,5) or ts[i] >= s.STOP:
                continue
            end = min(ts[i+1],s.STOP) if i+1 < len(ts) else s.STOP
            key = (uid, str(ts[i]), str(end))
            indexed[key] = (profile, *(delay(calls[m],ts[i],end) for m in PAIR))
    require(len(indexed) == 66, 'transition coverage')
    return indexed


def cohort(root, mode, records):
    result = {}
    if mode in OLD:
        n = mode[:-3]
        require(sha(HERE/(mode+'_trace.json')) == read(n+'107_result')['trace'], 'old trace')
        stream = ((records[uid],rows,pins) for uid,_,_,rows,pins in former.checked(n)[36:])
    else:
        n = mode[:-3]
        require(sha(HERE/(mode+'_trace.json')) == read(n+'111_result')['trace'], 'new trace')
        stream = ((record,rows,pins) for record,rows,pins,_ in study.saved(root,n))
    for row,raw,pins in stream:
        uid = row['run_id']
        require(uid not in result, 'duplicate run')
        log, stamps, _ = s.timed(raw)
        if 'confirm' not in pins:
            require(mode in OLD[:2], 'unsealed control')
            s.old.replay(log,stamps,'repeated',pins['repeated'],selector=study.select)
        replies = {m: s.old.replay(log,stamps,m,pins.get(m),selector=study.select) for m in PAIR}
        result[uid] = (row['profile'],row['scenario']==0,stats.reference(row),replies,None)
    require(set(result) == set(records), 'different streams')
    return result


def compare(root):
    records = {r['run_id']:r for r in p.runs(root,'r06')}
    all_transitions, series = {}, {}
    for mode in NEW+OLD:
        tasks = cohort(root, mode, records)
        transitions = index(tasks)
        all_transitions[mode] = transitions
        summary = {}
        for j,m in enumerate(PAIR):
            if mode in NEW:
                original = read(mode[:-3]+'111_result')['results'][m]
                views = {k:original[k] for k in ('total','delay5')}
            else:
                views = {k:study.score(tasks.values(),m,k) for k in ('total','delay5')}
                if m == 'confirm':
                    old = read(mode[:-3]+'107_result')['r06'][m]['views']
                    for view, baseline in [('total','raw'),('delay5','delay5')]:
                        grids = old[baseline]['grids']
                        require(views[view]['passed'] == old[baseline]['stable'] and
                                all(views[view]['totals'].get(k,0) == sum(g.get(k,0) for g in grids)
                                    for k in ('n','hit','wrong','use_n','use_hit','use_wrong')),
                                'old result mismatch')
            total = views['total']
            good = sum(timely(v[j+1]) for v in transitions.values())
            require(good == total['visible']['q45_hit'], 'transition mismatch')
            summary[m] = dict(passed=sum(total['passed']), failed=total['failed'],
                              delay5=sum(views['delay5']['passed']), failed5=views['delay5']['failed'],
                              totals=total['totals'], alerts=total['alerts'], recognized=good)
        series[mode] = summary
        print(mode, [(v['passed'],v['delay5'],v['recognized']) for v in summary.values()],flush=True)

    keys = sorted(all_transitions[NEW[0]])
    require(all(set(v)==set(keys) for v in all_transitions.values()), 'different transitions')
    changes = []
    bins = {m:Counter() for m in PAIR}
    for i, key in enumerate(keys):
        for j,m in enumerate(PAIR):
            hits = sum(timely(obs[key][j+1]) for obs in all_transitions.values())
            bins[m][str(hits)] += 1
        for mode, observations in all_transitions.items():
            profile, a, b = observations[key]
            if timely(a) != timely(b):
                changes.append(dict(transition=i, mode=mode, profile=profile,
                                    confirm_ns=None if a is None else format(a,'f'),
                                    watch5_ns=None if b is None else format(b,'f'),
                                    gain=timely(b)))
    return dict(order_sha256=sha256(pack(keys)).hexdigest(), series=series,
                count_by_schedules=bins, flips=changes)


if __name__ == '__main__':
    folder,*flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 60
        stats.write('transfer111_result', compare(Path(folder)), flags)
