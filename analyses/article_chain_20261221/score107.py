"""Paired, task-local confirmations on historical and newly measured clocks."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys
import score106 as prior
from score106 import START, STEP, base, old, r, read, require, sha, stats, timed
from choose107 import RULES, select
import measure107 as bench
from audit106 import summarize,tally


def checked(mode):
    if mode in ('drop','chain'):
        return prior.checked(mode)
    trace = read(mode+'107_trace')
    require(mode in bench.CONDITIONS and trace['mode']==mode and
            trace['files']=={s:sha(bench.HERE/s) for s in bench.FILES},'file commitment')
    return trace['runs']


def inputs(root,mode):
    if mode in ('drop','chain'):
        for rec,events,log,times,pins,_,_ in prior.inputs(root,mode):
            yield rec,events,log,times,{m:pins[m] for m in RULES[:2]},[],[]
        return
    records = stats.data(root)
    for batch,row in zip(bench.streams(records,mode),checked(mode),strict=True):
        rec,events,counts = batch
        uid,saved,stamp,rows,pins = row
        require(uid==rec['run_id'] and counts==saved and set(pins)==set(RULES),'binding')
        digest = sha256()
        seen = 0
        for _,items in bench.slices(events,bench.DENSE):
            digest.update(bench.pack(items))
            seen += len(items)
        require(stamp==digest.hexdigest() and counts[0]-counts[1]-counts[2]==seen,'batch')
        log,times,elapsed = timed(rows)
        yield rec,events,log,times,pins,elapsed,counts


def edits(control,trial,ts,qs,normal):
    out = Counter()
    for a,b in zip(control,trial,strict=True):
        if a==b:
            continue
        cut,end,call,off,q = b
        require(cut==a[0] and 0<=off<=2,'different request')
        if a[4]==1:
            require(off==a[3]+1 and q in (1,6),'invalid wait')
            key = 'wait'
        else:
            require(a[4]==6 and q==5 and a[:2]==b[:2] and off==2,'invalid q5')
            key = 'trace'
        out[key] += 1
        out[key+'_normal'] += normal
        out[key+'_q'+str(q)] += 1
        n = prior.bisect_left(ts,cut)-1
        limit = min(r.HORIZON,ts[n+1]) if n+1<len(ts) else r.HORIZON
        before,after = (stats.verdict(qs[n],x[1],cut,limit,x[4]) for x in (a,b))
        out[key+'_'+before+'_to_'+after] += 1
        out[key+'_at_q'+str(qs[n])] += 1
        if end<r.HORIZON:
            actual = qs[prior.bisect_right(ts,end)-1]
            out[key+'_delivered_'+stats.verdict(actual,end,cut,r.HORIZON,q)] += 1
        else:
            out[key+'_outside'] += 1
    return out


def compute(root,mode):
    seen,timers,history = set(),[],[]
    counts = [0,0,0]
    for i,(rec,events,log,times,pins,elapsed,c) in enumerate(inputs(root,mode)):
        tag,uid = ('r05' if i<36 else 'r06'),rec['run_id']
        require((tag,uid) not in seen and len(log)==477,'stream')
        seen.add((tag,uid))
        timers.extend(elapsed)
        for k,n in enumerate(c):
            counts[k] += n
        results = {m:old.replay(log,times,m,pins.get(m),selector=select) for m in RULES}
        history.append((tag,rec,events,results))
    refs = {tag:r.s.records(root,tag) for tag in base.PARTS}
    require(seen=={(tag,uid) for tag in refs for uid in refs[tag]},'missing streams')
    changes = {m:Counter() for m in RULES[2:]}
    alerts = {m:[] for m in RULES}
    joined = []
    for tag,rec,events,results in history:
        uid = rec['run_id']
        profile,ts,qs,normal = refs[tag][uid]
        links = None
        if tag=='r06':
            for m in changes:
                changes[m].update(edits(results['repeated'],results[m],ts,qs,normal))
            links = stats.visible(events,rec['events'],ts)
            for m in RULES:
                alerts[m].append((rec['family'],normal,tally(results[m],ts,qs,normal)))
        joined.append((tag,uid,profile,ts,qs,normal,results,links))
    value = {tag:old.score(joined,tag,methods=RULES) for tag in base.PARTS}
    details = {m:summarize(alerts[m],value['r06'][m]['views']['raw']['grids']) for m in RULES}
    timing = None
    if mode in bench.CONDITIONS:
        timers.sort()
        n = len(timers)
        require(n==120204,'missing time')
        timing = dict(n=n,median_twice_ns=sum(timers[n//2-1:n//2+1]),
                      p99_ns=timers[(99*n+99)//100-1],max_ns=timers[-1],
                      received_before_loss=counts[0],dropped=counts[1],outside=counts[2])
    else:
        previous = read(mode+'106_result')
        for tag in base.PARTS:
            for m in RULES[:2]:
                require(value[tag][m]==previous[tag][m],'baseline drift')
    stamp=sha(bench.HERE/(mode+('107' if timers else '106')+'_trace.json'))
    return dict(value,timing=timing,trace=stamp,edits=changes,alerts=details)


if __name__ == '__main__':
    folder,name,*flags = sys.argv[1:]
    result = compute(Path(folder),name)
    stats.write(name+'107_result',result,flags)
    for m,d in result['r06'].items():
        v=d['views']
        print(name,m,[sum(x['stable']) for x in v.values()],v['raw']['grids'][0]['hit'])
