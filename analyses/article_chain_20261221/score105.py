"""Passive prefix audit. Join labels after all responses and clocks have been checked."""
from bisect import bisect_left, bisect_right
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score104 as previous
from score104 import PARTS, old, r, stats, read, require, sha, START, STEP
import measure105 as bench
from choose105 import RULES, select
from opportunity103 import availability, prefixes
from pending102 import effective

GROUPS = {'archive':r.CONDITIONS, 'delivery':previous.bench.CONDITIONS, 'fresh':bench.CONDITIONS}


def source(mode):
    if mode in GROUPS['archive']:
        return mode+'102_clock'
    if mode in GROUPS['delivery']:
        return mode+'104_trace'
    require(mode in GROUPS['fresh'],'invalid source')
    return mode+'105_trace'


def inputs(root,mode):
    """Match regenerated packets to the commitments from the timed worker."""
    name = source(mode)
    trace = read(name)
    stamp = sha(bench.HERE/(name+'.json'))
    batches = stats.data(root)
    if mode in GROUPS['archive']:
        records,pin = r.check_reference(mode)
        require(trace['prior']==pin and trace['condition']==mode and
                stamp==read(mode+'104_result')['trace'],'archived input')
        for (uid,log),(other,raw,signatures),(record,_,events) in zip(
                records,trace['runs'],stats.streams(batches,mode),strict=True):
            require(uid==other==record['run_id'],'wrong stream')
            times = r.clock(raw)
            for m in r.LIVE:
                r.series(log,times,m,signatures[m])
            yield record,events,log,[x[2] for x in times],None,[],[]
        return
    fresh = mode in GROUPS['fresh']
    impl = bench if fresh else previous.bench
    require(trace['mode']==mode and trace['files']=={k:sha(bench.HERE/k) for k in impl.FILES},
            'measurement environment')
    if not fresh:
        require(stamp==read(mode+'104_result')['trace'],'old trace')
    for batch,saved in zip(impl.streams(batches,mode),trace['runs'],strict=True):
        record,events = batch[:2]
        counts = []
        if fresh:
            uid,counts,sent,rows,pins = saved
            digest = sha256()
            seen = 0
            for _,items in bench.slices(events,bench.DENSE):
                digest.update(bench.pack(items))
                seen += len(items)
            require(sent==digest.hexdigest() and counts==batch[2] and
                    counts[0]-counts[1]-counts[2]==seen,'different received batches')
        else:
            uid,rows,pins = saved
        require(uid==record['run_id'] and len(rows)==477 and set(pins)==set(impl.RULES),
                'record identity or scope')
        elapsed,log,times = [],[],[]
        free = 0
        for i,(parsed,total,*scores) in enumerate(rows):
            require(type(parsed) is int and type(total) is int and 0<parsed<=total,'timer')
            bench.check_scores(scores)
            elapsed.append(total)
            free = max(free,START+i*STEP)+total
            times.append(free)
            log.append([0]*3+scores[:2]+[0]*16+scores[2:])
        yield record,events,log,times,pins,elapsed,counts


def audit_q2(ts,qs,events,log,rows):
    """For the previously failed stratum only, after issuance."""
    result = Counter()
    grid = prefixes(events,bench.DENSE)
    for i in range(3,len(rows),4):
        cut,end,_,off,q = rows[i]
        if end>=r.HORIZON:
            continue
        j = bisect_right(ts,end)-1
        if qs[j]!=2:
            continue
        result['n'] += 1
        if q in (2,6):
            continue
        k = i+off
        result['wrong'] += 1
        result['as_q'+str(q)] += 1
        result[availability(ts[j],cut,cut+off*STEP,grid[i][0],grid[k][0])] += 1
        if q==1:
            result['onset_q'+str(log[k][4])] += 1
            if qs[bisect_left(ts,cut)-1]==q:
                result['q1_at_request'] += 1
    return result


def effects(ts,qs,base,trial,mode):
    """Isolate a point change on a fixed clock before and after newest-reply selection."""
    d = Counter()
    active = {cut for cut,_,_ in effective([row[:4] for row in base],r.HORIZON)}
    for a,b in zip(base,trial,strict=True):
        cut,end,_,off,q = a
        require((cut,end,off)==(b[0],b[1],b[3]),'clock drift')
        if q==b[4]:
            continue
        require((q,b[4])==((1,6) if mode=='expire' else (6,2)), 'unexpected edit')
        point = 1 if mode=='expire' else 2
        d['changed'] += 1
        k = bisect_left(ts,cut)-1
        stop = min(ts[k+1],r.HORIZON) if k+1<len(ts) else r.HORIZON
        d['request_'+stats.verdict(qs[k],end,cut,stop,point)] += 1
        if end>=r.HORIZON:
            d['outside'] += 1
            continue
        true = qs[bisect_right(ts,end)-1]
        d['receipt_q'+str(true)] += 1
        if cut not in active:
            d['superseded'] += 1
        elif end>=cut+r.DUE or (a if point==1 else b)[2]==6:
            d['invalid'] += 1
        else:
            d['active_q'+str(true)] += 1
    require(d['changed']==sum(d['active_q'+str(q)] for q in range(6))
            +d['superseded']+d['outside']+d['invalid'],'count drift')
    return d


def compute(root,mode):
    seen,history,timers = set(),[],[]
    counts = [0,0,0]
    for j,(record,events,log,times,pins,elapsed,inputs_count) in enumerate(inputs(root,mode)):
        tag = 'r05' if j<36 else 'r06'
        uid = record['run_id']
        require((tag,uid) not in seen and len(log)==len(times)==477,'run')
        seen.add((tag,uid))
        timers.extend(elapsed)
        for k,value in enumerate(inputs_count):
            counts[k] += value
        results = {m:old.replay(log,times,m,pins[m] if pins and m in pins else None,
                                 selector=select) for m in RULES}
        history.append((tag,record,events,log,results))
    refs = {tag:r.s.records(root,tag) for tag in PARTS}
    require(seen=={(tag,uid) for tag in PARTS for uid in refs[tag]},'missing stream')
    failure = Counter()
    edits = {m:Counter() for m in ('expire','access')}
    joined = []
    for tag,record,events,log,results in history:
        uid = record['run_id']
        profile,ts,qs,normal = refs[tag][uid]
        links = None
        if tag=='r06':
            for m,base in [('expire','sustained'),('access','expire')]:
                edits[m].update(effects(ts,qs,results[base],results[m],m))
            if mode=='blocks' and profile=='slower_agent':
                failure.update(audit_q2(ts,qs,events,log,results['sustained']))
            links = stats.visible(events,record['events'],ts)
        joined.append((tag,uid,profile,ts,qs,normal,results,links))
    value = {tag:old.score(joined,tag,methods=RULES) for tag in PARTS}
    timing = None
    if mode in GROUPS['fresh']:
        timers.sort()
        n = len(timers)
        require(n==120204,'time coverage')
        timing = dict(n=n,median_twice_ns=sum(timers[n//2-1:n//2+1]),
                      p99_ns=timers[(99*n+99)//100-1],max_ns=timers[-1],
                      received_before_loss=counts[0],dropped=counts[1],outside=counts[2])
    else:
        prior = read(mode+'104_result')
        for tag in PARTS:
            for m in RULES[:3]:
                require(value[tag][m]==prior[tag][m],'baseline drift')
    if mode=='blocks':
        require(failure['wrong']==90 and failure['n']==1687 and failure['as_q1']==80,
                'wrong stratum')
    return dict(value,timing=timing,trace=sha(bench.HERE/(source(mode)+'.json')),
                failure=failure,edits=edits)


def combine(group):
    details = {c:read(c+'105_result') for c in GROUPS[group]}
    for c,item in details.items():
        require(item['trace']==sha(bench.HERE/(source(c)+'.json')),'stale clock')
    value = {tag:old.summarize(details,tag,methods=RULES,original=group=='archive') for tag in PARTS}
    for tag in PARTS:
        for mode,method in value[tag].items():
            for kind,view in method['views'].items():
                per = [x[tag][mode]['views'][kind] for x in details.values()]
                view['phase'] = [[old.pool(x['phase'][g][q] for x in per)
                                  for q in range(6)] for g in old.GRIDS]
                require(sum(view['stable'])+len({tuple(f[:3]) for f in view['failures']})
                        == len(details)*6*(3 if tag=='r06' else 1),'group coverage')
    value['edits'] = {m:sum((Counter(x['edits'][m]) for x in details.values()),Counter())
                      for m in ('expire','access')}
    return value


if __name__ == '__main__':
    folder,name,*flags = sys.argv[1:]
    result = combine(name) if name in GROUPS else compute(Path(folder),name)
    stats.write(name+'105_result',result,flags)
    for m,d in result['r06'].items():
        v = d['views']
        print(name,m,[sum(x['stable']) for x in v.values()],v['raw']['grids'][0]['hit'])
