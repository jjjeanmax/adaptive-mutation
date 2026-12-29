"""What separates otherwise equal inputs? Retrospective comparison, no new decisions."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import overlap313d as ov
from overlap313d import b,c,check,p,x


def projections(k):
    if not k:
        return [()]*4
    check(len(k)==88)
    # Omit exact ages and gaps but retain the four window summaries.
    structure = k[4:38]+k[38::5]+k[42::5]
    return [structure, structure+(k[0],), structure+(k[1],), k]


def audit(root):
    controls = defaultdict(Counter)
    for name,obs,calls in ov.groups():
        src = name.split('/')[0]+'/'+obs
        k = ov.key(b.train.routine(calls,obs))
        for i,v in enumerate(projections(k)):
            controls[src,i][v] += 1
    schedule = defaultdict(Counter)
    history = defaultdict(Counter)
    buckets = defaultdict(Counter)
    saved = b.name('r06','clean')
    check(x.sha(saved)==json.loads((p.HERE/'pins313c.json').read_bytes())[saved.name])
    raw = zlib.decompress(saved.read_bytes()[64:])
    pos = 0
    for part in ('train','r06'):
        for row in p.rows(root,part):
            seen = set()
            lanes = [p.ReceiptHistory(),p.ReceiptHistory()]
            end = 0
            for e,j in p.wire(row,'clean'):
                start,kind,slot,a,status,_ = e
                if part=='r06':
                    dt, = c.LATENCY.unpack_from(raw,pos)
                    pos += c.LATENCY.size
                    end = max(end,start)+dt
                if j is None:
                    lanes[slot].returned(start,a,status)
                    continue
                k = ov.key(lanes[slot].enter(start,a))
                _,_,_,_,_,_,q,h,http,_ = row['calls'][j]
                depth = k[4] if k else 0
                history[f'{part}/{q}'][depth] += 1
                if part!='r06':
                    continue
                rec = b.PAIR.unpack_from(raw,pos)
                pos += b.PAIR.size
                if q==1 and h>0 and h not in seen:
                    seen.add(h)
                    for i,v in enumerate(projections(k)):
                        schedule[i][v] += 1
                if q==0 and row['profile']=='higher_legit':
                    buckets['all'][depth] += 1
                    if end<min(start+x.DUE,http,row['stop']) and rec[1] not in (0,6):
                        buckets['wrong'][depth] += 1
                        if rec[1]==5:
                            buckets['to5'][depth] += 1
    check(pos==len(raw))
    result = {}
    for (name,i),neg in controls.items():
        pool = schedule[i]
        check(pool.total()==879 and not pool[()])
        shared = neg.keys() & pool.keys()
        cap = neg.total()//20
        dp = [0]*(cap+1)
        for k in shared:
            for j in range(cap,neg[k]-1,-1):
                dp[j] = max(dp[j],dp[j-neg[k]]+pool[k])
        overlap = sum(pool[k] for k in shared)
        result.setdefault(name,[]).append(dict(shared=overlap,
            controls=sum(neg[k] for k in shared),
            max_q1=pool.total()-overlap+dp[-1]))
    max_train = max(max(history['train/'+str(q)]) for q in range(6))
    def digest(v):
        return [v.total(),max(v),sum(n for d,n in v.items() if d>max_train)]
    stats = {k:digest(v) for k,v in {**history,**buckets}.items()}
    check(stats['wrong'][0]==9783 and stats['to5'][0]==9165)
    files = ['time313d.py','overlap313d.json','pins313c.json','fit313c.py','score313c.json']
    return dict(pins={f:x.sha(p.HERE/f) for f in files},controls=result,depth=stats)


if __name__=='__main__':
    data = audit(Path(sys.argv[1]))
    x.save(p.HERE/'time313d.json',data)
    print(data['depth'])
    for k,v in data['controls'].items():
        print(k,[(g['shared'],g['max_q1']) for g in v])
