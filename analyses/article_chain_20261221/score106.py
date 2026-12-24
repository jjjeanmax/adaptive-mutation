"""Verify the sealed predictions before comparing distinct clocks and streams."""
from bisect import bisect_left, bisect_right
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score105 as base
from score105 import read, sha, stats, require, STEP, START, r, old, effective
from choose106 import RULES, select
import measure106 as bench


def timed(rows):
    out, elapsed, log = [], [], []
    free = 0
    for i,(parsed,total,*scores) in enumerate(rows):
        require(type(parsed) is int and type(total) is int and 0 < parsed <= total,'timers')
        bench.check_scores(scores)
        elapsed.append(total)
        free = max(free,START+i*STEP)+total
        out.append(free)
        log.append([0]*3+scores[:2]+[0]*16+scores[2:])
    require(len(log)==477,'incomplete schedule')
    return log,out,elapsed


def changes(ts,qs,normal,baseline,trial):
    # Consecutive requests can complete in one packet. Count only the newest at receipt.
    out = Counter()
    held = {x[0] for x in effective([v[:4] for v in baseline],r.HORIZON)}
    for a,b in zip(baseline,trial,strict=True):
        cut,end,call,off,q = b
        require(a[:2]==b[:2] and off==a[3],'clock differs')
        if a[4]==q:
            continue
        require(a[4]==6 and q in (3,4,5) and off==2,'not a final refinement')
        pos = bisect_left(ts,cut)-1
        limit = min(r.HORIZON,ts[pos+1]) if pos+1<len(ts) else r.HORIZON
        out['changed'] += 1
        out['request_'+stats.verdict(qs[pos],end,cut,limit,q)] += 1
        out['routine'] += int(normal)
        out['q'+str(q)+'_at_'+str(qs[pos])] += 1
        if end>=r.HORIZON:
            out['outside'] += 1
            continue
        actual = qs[bisect_right(ts,end)-1]
        out['receipt_'+stats.verdict(actual,end,cut,r.HORIZON,q)] += 1
        if cut not in held:
            out['superseded'] += 1
        elif call==6 or end>=cut+r.DUE:
            out['expired'] += 1
        else:
            out['active_'+('correct' if actual==q else 'wrong')] += 1
            out['active_q'+str(q)+'_at_'+str(actual)] += 1
    require(out['changed']==sum(out[k] for k in ('superseded','outside','expired',
                                                  'active_correct','active_wrong')),'incomplete')
    return out


def checked(mode):
    trace = read(mode+'106_trace')
    require(mode in bench.CONDITIONS and trace['mode']==mode and
            trace['files']=={s:sha(bench.HERE/s) for s in bench.FILES},'file commitment')
    return trace['runs']


def inputs(root,mode):
    if mode in ('sporadic','markov'):
        for rec,events,log,times,pins,_,_ in base.inputs(root,mode):
            yield rec,events,log,times,{m:pins[m] for m in RULES[:2]},[],[]
        return
    paired = mode=='paired'
    source = 'blind' if paired else mode
    records = stats.data(root)
    alt = checked('chain') if paired else ()
    for i,(batch,record) in enumerate(zip(bench.streams(records,source),checked(source),strict=True)):
        rec,events,counts = batch
        uid,saved,stamp,rows,pins = record
        require(uid==rec['run_id'] and counts==saved and set(pins)==set(RULES),'binding')
        digest = sha256()
        seen = 0
        for _,items in bench.slices(events,bench.DENSE):
            digest.update(bench.pack(items))
            seen += len(items)
        require(stamp==digest.hexdigest() and counts[0]-counts[1]-counts[2]==seen,'batch')
        log,times,elapsed = timed(rows)
        if paired:
            other,c,_,t,_ = alt[i]
            require(other==uid and counts==c,'unpaired input')
            times = timed(t)[1]
        yield rec,events,log,times,pins,elapsed,counts


def comparison(standard,removed,ts,qs):
    d = Counter()
    for a,b in zip(standard,removed,strict=True):
        cut = a[0]
        require(cut==b[0],'different query')
        j = bisect_left(ts,cut)-1
        stop = min(r.HORIZON,ts[j+1]) if j+1<len(ts) else r.HORIZON
        x,y = (stats.verdict(qs[j],item[1],cut,stop,item[4]) for item in (a,b))
        d[x+'_to_'+y] += 1
        d['changed_code'] += a[4]!=b[4]
        d['changed_offset'] += a[3]!=b[3]
    return d


def compute(root,mode):
    seen,timers,history = set(),[],[]
    counts = [0,0,0]
    paired = mode=='paired'
    other = checked('chain') if paired else None
    for i,(rec,events,log,times,pins,elapsed,c) in enumerate(inputs(root,mode)):
        tag,uid = ('r05' if i<36 else 'r06'),rec['run_id']
        require((tag,uid) not in seen and len(log)==477,'stream')
        seen.add((tag,uid))
        timers.extend(elapsed)
        for k,n in enumerate(c):
            counts[k] += n
        results = {m:old.replay(log,times,m,pins.get(m),selector=select) for m in RULES}
        control = {}
        if paired:
            # Remove only the two anonymous references. Keep the chain clock unchanged.
            uid2,_,digest,raw,check = other[i]
            full = bench.attach([e.copy() for e in events],[rec],1.)
            hasher = sha256()
            for _,items in bench.slices(full,bench.DENSE):
                hasher.update(bench.pack(items))
            require(uid2==uid and hasher.hexdigest()==digest,'different inputs beyond references')
            second,clock,_ = timed(raw)
            require(clock==times,'different timers')
            control = {m:old.replay(second,times,m,check[m],selector=select) for m in RULES}
        history.append((tag,rec,events,results,control))
    refs = {tag:r.s.records(root,tag) for tag in base.PARTS}
    require(seen=={(tag,uid) for tag in refs for uid in refs[tag]},'missing streams')
    edits = {m:Counter() for m in RULES[2:]}
    diff = {m:Counter() for m in RULES} if paired else None
    joined = []
    for tag,rec,events,results,control in history:
        uid = rec['run_id']
        profile,ts,qs,normal = refs[tag][uid]
        links = None
        if tag=='r06':
            for m in edits:
                edits[m].update(changes(ts,qs,normal,results['access'],results[m]))
            if paired:
                for m in RULES:
                    diff[m].update(comparison(control[m],results[m],ts,qs))
            links = stats.visible(events,rec['events'],ts)
        joined.append((tag,uid,profile,ts,qs,normal,results,links))
    value = {tag:old.score(joined,tag,methods=RULES) for tag in base.PARTS}
    timing = None
    if mode in bench.CONDITIONS:
        timers.sort()
        n = len(timers)
        require(n==120204,'missing time')
        timing = dict(n=n,median_twice_ns=sum(timers[n//2-1:n//2+1]),
                      p99_ns=timers[(99*n+99)//100-1],max_ns=timers[-1],
                      received_before_loss=counts[0],dropped=counts[1],outside=counts[2])
    if not timers:
        prior = read(mode+'105_result')
        for tag in base.PARTS:
            for m in RULES[:2]:
                require(value[tag][m]==prior[tag][m],'baseline drift')
    sources = ('chain','blind') if paired else (mode,)
    stamps = {m:sha(bench.HERE/(m+('106' if m in bench.CONDITIONS else '105')+'_trace.json'))
              for m in sources}
    return dict(value, timing=timing, traces=stamps, edits=edits, differences=diff)


if __name__ == '__main__':
    folder,name,*flags = sys.argv[1:]
    result = compute(Path(folder),name)
    stats.write(name+'106_result',result,flags)
    for m,d in result['r06'].items():
        v=d['views']
        print(name,m,[sum(x['stable']) for x in v.values()],v['raw']['grids'][0]['hit'])
