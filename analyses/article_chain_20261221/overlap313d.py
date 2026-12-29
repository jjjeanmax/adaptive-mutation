"""Descriptive audit of collisions in frozen input vectors. No fitting."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import score313c as score
from score313c import b, c, check, p, x, local


def key(v):
    return () if v is None else tuple(v)


def groups():
    for name in ('routine308.json','routine308b.json','records312.json'):
        yield from local.legacy(name)
    for name in ('routine313','routine313b','routine313c'):
        data = json.loads((p.HERE/(name+'.json')).read_bytes())
        for group,obs,calls in local.current(data):
            yield name+'/'+group,obs,calls


def audit(root):
    controls = defaultdict(Counter)
    for name,obs,calls in groups():
        k = key(b.train.routine(calls,obs))
        controls[name.split('/')[0]+'/'+obs][k] += 1
        if name.startswith('routine313c/'):
            controls[name+'/'+obs][k] += 1
    filename = b.name('r06','clean')
    pins = json.loads((p.HERE/'pins313c.json').read_bytes())
    check(pins[filename.name]==x.sha(filename))
    data = filename.read_bytes()
    check(data[:32]==b.digest())
    raw = zlib.decompress(data[64:])
    digest = sha256()
    pos = 0
    schedule = defaultdict(Counter)
    q0, incident = Counter(), Counter()
    mistakes = defaultdict(Counter)
    confusions = defaultdict(Counter)
    t = defaultdict(Counter)
    cases = defaultdict(Counter)
    for row in p.rows(root,'r06'):
        digest.update(b'new')
        lanes = [p.ReceiptHistory(),p.ReceiptHistory()]
        seen = set()
        end = 0
        for e,j in p.wire(row,'clean'):
            digest.update(c.WIRE.pack(*e))
            dt, = c.LATENCY.unpack_from(raw,pos)
            pos += c.LATENCY.size
            start,kind,slot,a,status,_ = e
            end = max(end,start)+dt
            lane = lanes[slot]
            if j is None:
                check(kind==1)
                lane.returned(start,a,status)
                continue
            check(kind==0 and status==1)
            k = key(lane.enter(start,a))
            record = b.PAIR.unpack_from(raw,pos)
            pos += b.PAIR.size
            _,_,_,_,_,_,q,h,http,_ = row['calls'][j]
            (incident if q else q0)[k] += 1
            if q==1 and h>0 and h not in seen:
                tag = 'first' if not seen else 'later'
                seen.add(h)
                for label in ('all',tag):
                    schedule[label][k] += 1
            if q!=0 or row['profile']!='higher_legit':
                continue
            stop = min(row['stop'],http,start+x.DUE)
            for name,code in zip(b.ARMS,record[:2],strict=True):
                if code in (0,6) or end>=stop:
                    continue
                mistakes[name][k] += 1
                confusions[name][code] += 1
                t[name][k[4]] += 1
                cases[name][int(slot==row['slots'].get('agent'))] += 1
    check(digest.digest()==data[32:64] and pos==len(raw))
    check((q0.total(),incident.total())==(112114,56572))
    check((schedule['first'].total(),schedule['later'].total())==(180,699))
    truth = json.loads((p.HERE/'score313c.json').read_bytes())['r06_clean']
    # Tight bound for a single background set, considering q1 vs q0 only.
    # A decision q1 consumes all q0 from the identical bucket or none.
    summary = {}
    for src,neg in controls.items():
        limit = neg.total()//20
        item = dict(n=neg.total(),budget=limit)
        for tag,pool in schedule.items():
            shared = sorted(set(pool)&set(neg)-{()})
            dp = [0]*(limit+1)
            for k in shared:
                for i in range(limit,neg[k]-1,-1):
                    dp[i] = max(dp[i],dp[i-neg[k]]+pool[k])
            lost = sum(pool[k] for k in shared)
            item[tag] = dict(n=pool.total(),empty=pool[()],same=lost,
                             controls_in_common=sum(neg[k] for k in shared),
                             max_q1=pool.total()-pool[()]-lost+dp[-1])
        summary[src] = item
    byarm = {}
    for name,errors in mistakes.items():
        check(errors.total()==truth['cells'][name+'/higher_legit/0']['wrong'])
        byarm[name] = dict(n=errors.total(),distinct=len(errors),wrong=confusions[name],
            by_history_length=t[name],by_lane=cases[name],
            same_other_phase=sum(n for k,n in errors.items() if k in incident),
            same_q1_entry=sum(n for k,n in errors.items() if k in schedule['all']))
    files = ('overlap313d.py','pins313c.json','score313c.json','score313c.py','routine308.json',
             'routine308b.json','records312.json','routine313.json','routine313b.json',
             'routine313c.json','controls313.py','check312b.py')
    return dict(pins={f:x.sha(p.HERE/f) for f in files},high=byarm,controls=summary)


if __name__=='__main__':
    result = audit(Path(sys.argv[1]))
    x.save(p.HERE/'overlap313d.json',result)
    print(result['high'])
