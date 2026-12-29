"""Locate remaining pair failures and empty histories using the frozen local tape."""
from collections import Counter, defaultdict
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture314c as m
from capture314c import p,x,c,check,study


def audit(rows,mode,ref):
    path = m.file('r06',mode)
    check(x.sha(path)==json.loads((p.HERE/'pins314c.json').read_bytes())[path.name])
    data = path.read_bytes()
    check(data[:32]==m.seal())
    raw = zlib.decompress(data[64:])
    pos = 0
    digest = sha256()
    reasons,phase,first = defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    pairs,records = Counter(),Counter()
    for r,links in rows:
        digest.update(b'new')
        active = r['slots'].get('agent')
        edges = [x.v.clock(t['time_s']) for t in r['truth']]
        stop = r['stop']*x.UNIT
        histories = [m.b.OrderedHistory(),m.b.OrderedHistory()]
        seen,answers = set(),{}
        end = 0
        for e,j in p.wire(r,mode):
            digest.update(c.WIRE.pack(*e))
            delay, = c.LATENCY.unpack_from(raw,pos)
            pos += c.LATENCY.size
            t,kind,k,v,w,_ = e
            end = max(t,end)+delay
            if kind:
                histories[k].returned(t,v,w)
                continue
            vector = histories[k].enter(t,v,retain=bool(w))
            code = m.OUT.unpack_from(raw,pos)[2]
            pos += m.OUT.size
            *_,q,idx,http,key = r['calls'][j]
            when = t*x.UNIT
            i = bisect_right(edges,when)-1
            deadline = min(stop,(t+x.DUE)*x.UNIT,http*x.UNIT)
            if k==active and i+1<len(edges):
                deadline = min(deadline,edges[i+1])
            valid = (k!=active or idx==i) and end*x.UNIT<deadline
            why = 'late' if not valid else 'empty' if vector is None else 'unsure' if code==6 else 'ok' if code==q else 'q'+str(code)
            check(vector is not None or code==6)
            phase[str(q)][why] += 1
            answers[key] = (q,why)
            if k==active and q==1 and idx>0 and idx not in seen:
                group = 'first' if not seen else 'repeat' if r['truth'][idx-1]['state']==0 else 'active'
                seen.add(idx)
                first[group][why if edges[i]<when and end*x.UNIT<edges[i]+x.DUE*x.UNIT else 'late'] += 1
        failures = 0
        for tag,group in links.items():
            for a,b in group:
                qa,wa = answers[a]
                qb,wb = answers[b]
                check(qa==0 and qb==int(tag[-1]))
                if wa==wb=='ok':
                    pairs[tag]+=1
                else:
                    reasons[tag][wa+'/'+wb]+=1
                    failures+=1
        if any(links.values()):
            records['total']+=1
            records['with_failure']+=bool(failures)
    check(pos==len(raw) and data[32:64]==digest.digest())
    for tag in ('0_3','0_5','3_3','5_5'):
        y=ref['pairs']['symmetric/'+tag]
        check(y['ok']==pairs[tag] and y['n']==pairs[tag]+sum(reasons[tag].values()))
    for q in range(6):
        counts=phase[str(q)]
        y=ref['phases']['symmetric/'+str(q)]
        check(counts['ok']==y['ok'] and sum(counts.values())==y['n'])
        check(sum(counts[k] for k in ('empty','unsure','late'))==y.get('unknown',0))
    for k in ('first','repeat','active'):
        y=ref['onset']['symmetric/'+k]
        check(first[k]['ok']==y['first'] and sum(first[k].values())==y['n'])
    return dict(first_q1=first,phase=phase,records=records,missed_pairs=reasons)


if __name__=='__main__':
    rows=list(study.a.start_rows(Path(sys.argv[1]),'r06'))
    ref=json.loads((p.HERE/'score314c.json').read_bytes())
    summary={k:audit(rows,k,ref['r06_'+k]) for k in x.MODES}
    summary['pins']={n:x.sha(p.HERE/n) for n in ('audit314c.py','score314c.json','pins314c.json')}
    x.save(p.HERE/'audit314c.json',summary)
