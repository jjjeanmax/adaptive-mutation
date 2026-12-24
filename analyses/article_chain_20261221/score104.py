"""Audit decision prefixes and timestamps before any label joins. Same protocols as score103."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import score103 as old
import measure104 as bench
from choose104 import RULES, select
from score103 import r, require, read, sha, stats, START, STEP

PARTS = ('r05', 'r06')


def replay(log, times, signatures=None):
    if signatures is not None:
        require(set(signatures) == set(RULES), 'missing seal')
    result = {m: old.replay(log, times, m, None if signatures is None else signatures[m],
                            selector=select) for m in RULES}
    for m in RULES[3:]:
        require(all(a[:2] == b[:2] for a,b in zip(result['both'], result[m], strict=True)),
                'schedule changed')
    return result


def unroll(rows, hashes, elapsed):
    require(len(rows) == len(bench.DENSE), 'missing tick')
    times = []
    log = []
    free = 0
    for i, (parsed,total,*scores) in enumerate(rows):
        require(type(parsed) is int and type(total) is int and 0 < parsed <= total, 'clock')
        bench.check_scores(scores)
        free = max(free, START+i*STEP)+total
        times.append(free)
        elapsed.append(total)
        log.append([0]*3+scores[:2]+[0]*16+scores[2:])
    return replay(log, times, hashes)


def measured(cond):
    src = read(cond+'104_trace')
    require(src['mode'] == cond and len(src['runs']) == 252
            and src['files'] == {k:sha(bench.HERE/k) for k in bench.FILES}, 'files changed')
    elapsed = []
    output = [(uid, unroll(rows, hashes, elapsed)) for uid,rows,hashes in src['runs']]
    elapsed.sort()
    n = len(elapsed)
    timing = dict(n=n, median_twice_ns=elapsed[n//2-1]+elapsed[n//2],
                  p99_ns=elapsed[(99*n+99)//100-1], max_ns=elapsed[-1])
    return output, timing


def archived(cond):
    logrows,pin = r.check_reference(cond)
    src = read(cond+'102_clock')
    require(src['prior'] == pin and src['condition'] == cond
            and sha(bench.HERE/(cond+'102_clock.json')) ==
            read('measured102_result')['details'][cond]['trace'], 'archived clock')
    out = []
    for (uid,log),(other,raw,signatures) in zip(logrows,src['runs'],strict=True):
        require(uid == other and len(log) == 477, 'wrong record')
        times = r.clock(raw)
        outputs = replay(log, [x[2] for x in times])
        for m in r.LIVE:
            require(outputs[m] == r.series(log,times,m,signatures[m]), 'control drift')
        out.append((uid, outputs))
    return out, None


def join(root, cond, out):
    truth = {p:r.s.records(root,p) for p in PARTS}
    records = stats.data(root)
    if cond in bench.CONDITIONS:
        events = bench.streams(records, cond)
    else:
        events = ((row,batch) for row,_,batch in stats.streams(records,cond))
    seen = set()
    for n, ((uid,outputs),(row,batch)) in enumerate(zip(out,events,strict=True)):
        part = 'r05' if n < 36 else 'r06'
        require(uid == row['run_id'] and (part,uid) not in seen, 'duplicate or swapped stream')
        seen.add((part,uid))
        profile,ts,qs,normal = truth[part][uid]
        links = stats.visible(batch,row['events'],ts) if part == 'r06' else None
        yield part,uid,profile,ts,qs,normal,outputs,links
    require(seen == {(part,uid) for part in truth for uid in truth[part]}, 'incomplete')


def result(root,cond):
    require(cond in r.CONDITIONS+bench.CONDITIONS and RULES == bench.RULES, 'mode')
    fresh = cond in bench.CONDITIONS
    src = cond+('104_trace' if fresh else '102_clock')+'.json'
    outputs,timing = measured(cond) if fresh else archived(cond)
    joined = list(join(root,cond,outputs))
    data = {part:old.score(joined,part,methods=RULES) for part in PARTS}
    if not fresh:
        ref = read(cond+'103_result')
        for part in PARTS:
            for m in RULES[:3]:
                require(ref[part][m] == data[part][m], 'reference changed')
    return dict(data, trace=sha(bench.HERE/src), timing=timing)


def summarize(archived_only):
    conditions = r.CONDITIONS if archived_only else bench.CONDITIONS
    details = {c:read(c+'104_result') for c in conditions}
    for c,v in details.items():
        name = c+('102_clock' if archived_only else '104_trace')+'.json'
        require(v['trace'] == sha(bench.HERE/name), 'stale results')
    summary = {part:old.summarize(details,part,methods=RULES,original=archived_only)
               for part in PARTS}
    for part in PARTS:
        for m in RULES:
            for kind in old.CHECKS:
                view = summary[part][m]['views'][kind]
                base = [d[part][m]['views'][kind] for d in details.values()]
                view['phase'] = [[old.pool(x['phase'][g][q] for x in base)
                                  for q in range(6)] for g in old.GRIDS]
                require(sum(view['stable'])+len({tuple(f[:3]) for f in view['failures']})
                        == len(details)*6*(3 if part=='r06' else 1), 'failure count')
    return summary


if __name__ == '__main__':
    folder,name,*flags = sys.argv[1:]
    value = summarize(name=='archive') if name in ('archive','delivery') else result(Path(folder),name)
    stats.write(name+'104_result',value,flags)
    for m,d in value['r06'].items():
        v = d['views']
        print(name,m,[sum(x['stable']) for x in v.values()],v['raw']['grids'][0]['hit'])
