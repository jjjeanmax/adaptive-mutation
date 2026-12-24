"""Passive prefix reconstruction first, then matched transition and timing outcomes."""
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import score111 as study
from score111 import s, stats, read, p, require, HERE, sha, clocks
from transfer111 import OLD, NEW, delay, timely
from evidence112 import inputs
from choose112 import marks, selector
from verify112 import archived, b

FRESH = ('single112','bursts112')
ALL = OLD + NEW + FRESH
RULES = b.RULES


def feed(root, mode):
    require(mode in ALL, 'unknown archive')
    if mode in FRESH:
        for record, events, _, rows, pins in archived(root, mode[:-3]):
            yield record, events, rows, pins
    else:
        yield from inputs(root, mode, None)


def replays(root, mode):
    seen = set()
    for rec, events, rows, pins in feed(root, mode):
        uid = rec['run_id']
        require(uid not in seen and len(rows) == 477, 'identity or clock')
        seen.add(uid)
        log, stamps, _ = s.timed(rows)
        choose = selector(marks(events,len(log)))
        if 'confirm' not in pins:
            require(mode in OLD[:2], 'missing control')
            s.old.replay(log,stamps,'repeated',pins['repeated'],selector=choose)
        results = {m: s.old.replay(log, stamps, m, pins.get(m), selector=choose) for m in RULES}
        yield rec,events,rows,results
    require(len(seen) == 216, 'stream count')



def changes(cohort, method):
    out = Counter()
    for _, normal, ref, methods, _ in cohort:
        for old,new in zip(methods['confirm'],methods[method],strict=True):
            if old == new:
                continue
            shorter = old[3] > new[3] == 0 and new[4] == 5
            require(shorter or old[1]==new[1] and old[4] in (0,4) and new[4]==6, 'unplanned edit')
            kind = 'early' if shorter else 'suppress'
            counts = [Counter() for _ in range(6)]
            a = s.assess(counts,ref,old,0)[-1]
            q,_,b0 = s.assess(counts,ref,new,0)
            out[kind] += 1
            out[f'{kind}_q{q}'] += 1
            out[f'{kind}_{a}_to_{b0}'] += 1
            out[kind+'_routine'] += normal
    return out


def transitions(group, method, view):
    found = {}
    for uid, (_, _, ref, calls, parsed) in group.items():
        ts, qs = ref
        for i in range(1,len(qs)):
            if (qs[i-1],qs[i]) != (4,5) or ts[i] >= s.STOP:
                continue
            end = min(ts[i+1],s.STOP) if i+1 < len(ts) else s.STOP
            key = (uid, str(ts[i]), str(end))
            d = delay(study.retime(calls[method], parsed, view),ts[i],end)
            found[key] = (end-ts[i]<s.DUE,d)
    require(len(found)==66 and sum(x[0] for x in found.values())==3, 'interval coverage')
    return found


def measure_group(group, method, view, expected_order):
    from hashlib import sha256
    result = study.score(group.values(),method,view)
    result.pop('changes')
    if view == 'total' and method in RULES[3:]:
        result['edits'] = changes(group.values(),method)
    found = transitions(group,method,view)
    require(sha256(study.pack(sorted(found))).hexdigest()==expected_order,'different transitions')
    delays = [found[k] for k in sorted(found)]
    hits = [i for i,(_,d) in enumerate(delays) if timely(d)]
    result['hits'] = hits
    result['short'] = [i for i in hits if delays[i][0]]
    if view == 'total':
        require(len(hits)==result['visible']['q45_hit'],'holding differs')
        result['delays_ns'] = [None if d is None else format(d,'f') for _,d in delays]
    else:
        result.pop('cells')
    return result


def compare(root, mode):
    original = read('transfer111_result')
    staged = {}
    for rec, _, raw, replies in replays(root,mode):
        stamps = clocks(raw)
        require(stamps['total']==s.timed(raw)[1],'queue timing')
        staged[rec['run_id']] = rec,replies,stamps['parsed']
    group = {uid:(r['profile'],r['scenario']==0,stats.reference(r),results,parsed)
             for uid,(r,results,parsed) in staged.items()}
    results = {}
    for m in RULES:
        results[m] = {view:measure_group(group,m,view,original['order_sha256']) for view in study.VIEWS}
        data = results[m]['total']
        if mode not in FRESH and m in ('confirm','watch5'):
            control = original['series'][mode][m]
            require(control['failed']==data['failed'] and control['totals']==data['totals']
                    and control['alerts']==data['alerts'] and control['recognized']==len(data['hits'])
                    and control['failed5']==results[m]['delay5']['failed'],'historical outcome changed')
    return dict(trace=sha(HERE/(mode+'_trace.json')),results=results)


def evaluate(arg):
    root,mode = arg
    with localcontext() as ctx:
        ctx.prec = 60
        row = compare(root,mode)
    print(mode, [(sum(row['results'][m]['total']['passed']),
                  len(row['results'][m]['total']['hits'])) for m in RULES],flush=True)
    return row


if __name__ == '__main__':
    from concurrent.futures import ProcessPoolExecutor
    folder,workers,*flags = sys.argv[1:]
    with ProcessPoolExecutor(max_workers=int(workers)) as pool:
        out = dict(zip(ALL,pool.map(evaluate,[(Path(folder),m) for m in ALL]),strict=True))
    stats.write('score112_result',out,flags)
