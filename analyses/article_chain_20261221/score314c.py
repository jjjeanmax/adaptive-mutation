"""Validate each joint decision and score registered outcomes after capture."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture314c as joint
from capture314c import p,x,b,c,check,study
from score314b import ARMS,PreviousAction,add,first,enough

PREFIX = struct.Struct('<qBqi')


def evaluate(rows,part,mode):
    path = joint.file(part,mode)
    original = b.name(part,mode)
    pins = json.loads((p.HERE/'pins314c.json').read_bytes())
    check(pins[path.name]==x.sha(path))
    check(json.loads((p.HERE/'pins314.json').read_bytes())[original.name]==x.sha(original))
    tape,previous = path.read_bytes(),original.read_bytes()
    check(tape[:32]==joint.seal() and previous[:32]==b.digest())
    raw,old = zlib.decompress(tape[64:]),zlib.decompress(previous[64:])
    pos = prev = 0
    digest = sha256()
    cells,onset,totals,pairs,by_phase,changes,alternative = (defaultdict(Counter) for _ in range(7))
    lag,svc = [],[]
    cases = defaultdict(set)
    affected = Counter()
    for r,links in rows:
        digest.update(b'new')
        active = r['slots'].get('agent')
        edges = [x.v.clock(t['time_s']) for t in r['truth']]
        stop = r['stop']*x.UNIT
        state = [PreviousAction(),PreviousAction()]
        history = [sha256(),sha256()]
        last = [None,None]
        current,answers,seen = defaultdict(list),{},set()
        end = old_end = 0
        for e,j in p.wire(r,mode):
            t,kind,k,v,w,_ = e
            digest.update(c.WIRE.pack(*e))
            delay, = c.LATENCY.unpack_from(raw,pos)
            pos += c.LATENCY.size
            old_delay, = c.LATENCY.unpack_from(old,prev)
            prev += c.LATENCY.size
            check(min(delay,old_delay)>0)
            end = max(t,end)+delay
            old_end = max(t,old_end)+old_delay
            delta = 0 if last[k] is None else t-last[k]
            history[k].update(PREFIX.pack(delta,kind,t-v if kind else v,w))
            last[k] = t
            if kind:
                check(j is None)
                state[k].returned(t,v,w,bound=True)
                continue
            svc.append(delay)
            lag.append(end-t)
            rec = b.PAIR.unpack_from(old,prev)
            prev += b.PAIR.size
            packet = joint.OUT.unpack_from(raw,pos)
            pos += joint.OUT.size
            saved = rec[2]
            check(packet[4]==rec[6] and packet[:4]==state[k].enter(
                t,v,saved,retain=bool(w),bound=True))
            s,slot,method,_,_,_,q,idx,http,key = r['calls'][j]
            check((t,k,v)==(s,slot,method))
            when = t*x.UNIT
            i = bisect_right(edges,when)-1
            check(i>=0 and q==(r['truth'][i]['state'] if k==active else 0))
            deadline = min(stop,(t+x.DUE)*x.UNIT,http*x.UNIT)
            if k==active and i+1<len(edges):
                deadline = min(deadline,edges[i+1])
            valid = (k!=active or idx==i) and end*x.UNIT<deadline
            within = valid and edges[i]<when and end*x.UNIT<edges[i]+x.DUE*x.UNIT
            for name,code in zip(ARMS,packet[:4],strict=True):
                kept = code if valid else 6
                add(totals[name],kept,q)
                add(totals[name+'/raw'],code,q)
                add(cells[name+'/'+r['profile']+'/'+str(q)],kept,q)
                add(by_phase[name+'/'+str(q)],kept,q)
                answers[name,key] = kept==q
                if k==active and idx>0 and edges[idx]<stop:
                    current[name,idx].append((code,within))
                # Use original 314 timing only for the pre-specified
                # counterfactual analysis of 314B cases.
                if code!=saved and (k!=active or idx==i) and old_end*x.UNIT<deadline:
                    changes[name][f'{saved}/{code}/{q}'] += 1
                    seen.add(name)
                    cases[name].add(history[k].digest())
                    add(alternative[name+'/before'],saved,0)
                    add(alternative[name+'/after'],code,0)
        affected.update(seen)
        for name in ARMS:
            for tag,group in links.items():
                y = pairs[name+'/'+tag]
                y['n'] += len(group)
                y['ok'] += sum(answers[name,i] and answers[name,j] for i,j in group)
            entered = False
            for h,t in enumerate(edges):
                if not h or t>=stop:
                    continue
                q = r['truth'][h]['state']
                seq = current[name,h]
                first(onset[name+'/'+str(q)],seq,q)
                if q==1:
                    f = 'first' if not entered else 'repeat' if r['truth'][h-1]['state']==0 else 'active'
                    first(onset[name+'/'+f],seq,q)
                    entered = True
    check(pos==len(raw) and prev==len(old) and digest.digest()==tape[32:64]==previous[32:64])
    ref = json.loads((p.HERE/'score314b.json').read_bytes())[part+'_'+mode]
    check(changes==ref['changed'] and affected==ref['affected'])
    check(all(totals[n+'/raw']==ref['totals'][n+'/raw'] for n in ARMS))
    passed = Counter()
    for key,v in cells.items():
        passed[key.split('/')[0]] += enough(v)
    def quantiles(a):
        a.sort()
        return [a[(len(a)*q-1)//100] for q in (50,95,100)]
    print(part,mode,dict(passed),totals['symmetric']['ok'],flush=True)
    return dict(passed=passed,totals=totals,phases=by_phase,cells=cells,onset=onset,pairs=pairs,
                prefixes314b={k:len(v) for k,v in cases.items()},changed314b=changes,
                counterfactual314b=alternative,work_ns=quantiles(svc),end_ns=quantiles(lag))


if __name__=='__main__':
    docs = {}
    for part in ('test','r06'):
        rows = list(study.a.start_rows(Path(sys.argv[1]),part))
        for mode in x.MODES:
            docs[part+'_'+mode] = evaluate(rows,part,mode)
    docs['pins'] = {k:x.sha(p.HERE/k) for k in ('pins314c.json','score314c.py','score314b.json')}
    x.save(p.HERE/'score314c.json',docs)
