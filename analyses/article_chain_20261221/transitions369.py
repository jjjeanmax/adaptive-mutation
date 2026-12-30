"""Count original intervals in the exact 24 records reused by 368.

No extrapolation from local replay durations to archival availability.
Each call is attributed only on unique compatibility. Check the compact
rows against the source before deriving any first-call counts.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import tarfile
from hashlib import file_digest

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from waiter367 import selected, require
from anonymous365 import ref, ROOT, safe, verify_or_write


def originals(ids):
    file,pin,size = ref.ARCHIVES['r06']
    seen = set()
    with safe(ROOT/file).open('rb') as f:
        require(file_digest(f,'sha256').hexdigest()==pin)
        f.seek(0)
        with tarfile.open(fileobj=f,mode='r:gz') as arc:
            for m in arc:
                if not (m.isfile() and '/runs/' in m.name and m.name.endswith('.json')):
                    continue
                key = Path(m.name).stem
                require(key not in seen)
                seen.add(key)
                if key in ids:
                    row = json.load(arc.extractfile(m))
                    require(row['run_id']==key)
                    yield key,row
    require(len(seen)==size and set(ids)<=seen)


def audit():
    chosen = {v['id']:v for v in selected()}
    summary = defaultdict(Counter)
    changes = Counter()
    attribution = Counter()
    for key,raw in originals(chosen):
        horizon = raw['observation_end_s']
        row = chosen[key]
        truth = raw['truth']
        stamps = [v['time_s'] for v in truth]
        require(stamps==sorted(set(stamps)))
        events = ref.direct(raw)
        links = ref.compatibility(events,raw['clients'])
        calls = defaultdict(list)
        unresolved = Counter()
        held = 0
        mask = None
        for n,e in sorted(events.items(),key=lambda t:t[1]['received_s']):
            t = e['received_s']
            if t>=horizon:
                continue
            actor,at = links[n]
            i = bisect_right(stamps,t)-1
            require(i>=0)
            if actor not in ref.ACTORS:
                unresolved[i]+=1
                continue
            q = truth[i]['state'] if actor=='agent' else 0
            v = row['rows'][held]
            require((e['target'],e['method'],e['path'],e['status'],actor,q,t) ==
                    (v[0],v[1],v[3],v[4],v[5],v[6],v[7]))
            held += 1
            if actor=='agent':
                calls[i].append((t,at,e['target']))
                if mask is not None and mask!=q:
                    changes[q] += 1
                if q==0:
                    require(e['target']=='registry')
                    attribution['preparations_bound']+=1
                mask=q
            else:
                attribution['routine']+=1
        require(held==len(row['rows']) and sum(unresolved.values())==row['miss'])
        attribution.update(records=1,retained=held,unbound=sum(unresolved.values()))
        ends = [v['time_s'] for v in raw['clients'] if v['actor']=='agent']
        episodes = raw['episodes']
        for i,v in enumerate(truth):
            t = stamps[i]
            if t>=horizon:
                attribution['outside']+=1
                continue
            if v['reason']=='begin_observation':
                starts = [ep['started_s'] for ep in episodes if ep['started_s']<t<ep['ended_s']]
                require(len(starts)==1 and sum(starts[0]<u<t for u in ends)==1)
                attribution['preparations']+=1
            if i==0:
                require(v['reason']=='start')
                continue
            end = min(stamps[i+1] if i+1<len(stamps) else horizon,horizon)
            deadline = min(t+.25,end)
            k = bisect_right(ends,t)
            times = calls[i]
            q = v['state']
            if q==0:
                require(v['reason']=='agent_stopped')
            summary[str(q)].update(n=1,early_return=int(k<len(ends) and ends[k]<deadline),
                any_return=int(k<len(ends) and ends[k]<end),
                any_bound=int(bool(times)),early_bound=int(bool(times) and times[0][0]<deadline),
                early_confirmed=int(bool(times) and times[0][1]<deadline),
                ambiguous_in_interval=int(bool(unresolved[i])),
                horizon_censored=int(horizon<t+.25 and end==horizon))
    previous = json.loads((HERE/'results368b.json').read_bytes())['live']
    for q in range(6):
        require(changes[q]==previous['fused/admit/paired/into_q'+str(q)]['n'])
    require(attribution['retained']==19795 and attribution['unbound']==246)
    return dict(intervals=dict(summary),changes=dict(changes),attribution=attribution)


if __name__=='__main__':
    report = audit()
    print(report)
    verify_or_write('transitions369.json',report)
