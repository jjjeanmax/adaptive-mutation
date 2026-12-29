"""Replay a local dispatcher and a lossy journal against a common clock."""
from bisect import bisect_left
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import time
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import silence314 as previous
from silence314 import p, x, check, UNIT
from phase_admission_watch import AdmissionWatch, WAIT, EXPIRY

HERE = p.HERE
PATH = HERE/'watch314t.z'
FIELDS = struct.Struct('<II')
ARMS = ('visible','local','unavailable','bypass')


def pins():
    paths = ('watch314t.py','PLAN314T.md','silence314.py','pins313.json','silence314.json',
             '../../experiments/article2-attack-state-lab-v02/phase_admission_watch.py')
    return {f:x.sha(HERE/f) for f in paths}


def simulate(row,slot,lines,starts,mode,tape,stats):
    # Anonymous line-local input. Never schedule an unbound start retrospectively.
    activity = []
    hidden = 0
    for s,a,_,_,_,lost,*_ in row['calls']:
        if a!=slot:
            continue
        absent = mode=='full_loss' and lost
        hidden += int(absent)
        activity.append((s,0,s,absent and hidden%10==0))
    completions = {t:s for t,a,s,_,lost,joined in row['replies']
                   if a==slot and (mode=='clean' or not lost) and joined}
    for t,ready,_ in lines:
        # The local receipt arrives at t and finishes processing at ready.
        # For unknown openings issue its token at t, never backdate it.
        if t not in completions:
            activity.append((t,0,t,False))
        key = completions.get(t,t)
        activity.append((ready,1,key,t))
        if ready+WAIT<t+EXPIRY:
            activity.append((ready+WAIT,2,key,t))
    activity.sort()
    real = [t for t,k,_,_ in activity if not k]
    damaged = [t for t,k,_,skip in activity if not k and not skip]
    now = [0]
    watch = [AdmissionWatch(lambda:now[0]) for _ in range(3)]
    outputs = defaultdict(list)
    tokens = {}
    count = 0
    for t,kind,key,u in activity:
        now[0] = t
        if not kind:
            check(key not in tokens)
            tokens[key] = [None if i==2 and u else lane.admit() for i,lane in enumerate(watch)]
        elif kind==1:
            for i,lane in enumerate(watch):
                lane.received(tokens[key][i],u)
        else:
            count += 1
            accepted = []
            for i,lane in enumerate(watch):
                token = tokens[key][i]
                visible = i!=1 or count%10!=0
                start = time.perf_counter_ns()
                out = lane.poll(token,available=visible)
                elapsed = time.perf_counter_ns()-start
                check(out is None or out==t)
                cost = tape(elapsed,int(out is not None))
                if out is not None:
                    stream = damaged if i==2 else real
                    j = bisect_left(stream,t)
                    if j<len(stream) and stream[j]<=t+cost or t+cost>=u+EXPIRY:
                        stats['uncertain_order_or_expired'] += 1
                    else:
                        outputs[ARMS[i+1]].append(t+cost)
                    stats['accepted'] += 1
                accepted.append(out is not None)
            check(not accepted[1] or accepted[0])
            stats['timers'] += 1
    outputs['visible'] = [t for _,t,_,w,quiet in previous.pauses(lines,starts)
                          if quiet and w==200]
    return outputs


def reduce_row(row,obs,groups):
    # All timing, cost replay and decisions precede consultation of labels.
    slot = row['slots'].get('agent')
    if slot is None:
        return
    times = [x.v.clock(t['time_s']) for t in row['truth']]
    stop = row['stop']*UNIT
    first = True
    for i,entry in enumerate(row['truth']):
        s = times[i]
        if i==0 or s>=stop:
            continue
        q = entry['state']
        edge = times[i+1] if i+1<len(times) else stop
        limit = min(edge,stop,s+EXPIRY*UNIT if q==0 else stop)
        for arm in ARMS:
            ticks = obs[slot][arm]
            j = bisect_left(ticks,s//UNIT+1)
            hit = j<len(ticks) and ticks[j]*UNIT<limit
            keys = [str(q),row['profile']+'/'+str(q)]
            if q==0:
                keys.append('first' if first else 'repeat')
            else:
                keys.append('active')
            for k in keys:
                groups[arm+'/'+k].update(n=1,signal=int(hit))
        if not q:
            first = False


def main(root,write):
    hashes = pins()
    stamp = sha256(json.dumps(hashes,sort_keys=True).encode()).digest()
    if write:
        check(not PATH.exists())
        raw = bytearray()
    else:
        saved = PATH.read_bytes()
        check(saved[:32]==stamp)
        raw = zlib.decompress(saved[32:])
    costs = []
    def tape(value,signal):
        if write:
            raw.extend(FIELDS.pack(value,signal))
        cost,stored = FIELDS.unpack_from(raw,len(costs)*FIELDS.size)
        check(cost>0 and signal==stored)
        costs.append(cost)
        return cost
    docs = {}
    ref = json.loads((HERE/'silence314.json').read_bytes())['tables']
    rows = list(p.rows(root,'r06'))
    for mode in x.MODES:
        stream = previous.Replay(mode)
        groups = defaultdict(Counter)
        stats = Counter()
        for row in rows:
            lines,starts = stream.run(row)
            obs = [simulate(row,k,lines[k],starts[k],mode,tape,stats) for k in (0,1)]
            if not write:
                reduce_row(row,obs,groups)
        stream.verify()
        if not write:
            control = ref[mode+'/return_and_start/200']
            for k,t in [('0','any_stop'),('active','any_active')]:
                check(groups['visible/'+k]['signal']==control[t])
            check(groups['local/0']['n']==678 and groups['local/active']['n']==1916)
            docs[mode] = dict(groups=groups,stats=stats)
            print(mode,[(name,groups[name+'/0']['signal'],groups[name+'/active']['signal'])
                        for name in ARMS],flush=True)
    check(len(raw)==len(costs)*FIELDS.size)
    if write:
        with PATH.open('xb') as f:
            f.write(stamp+zlib.compress(raw,6))
        print(x.sha(PATH),len(costs))
    else:
        costs.sort()
        docs['pins'] = dict(hashes,**{PATH.name:x.sha(PATH)})
        docs['cost'] = dict(n=len(costs),median=costs[len(costs)//2],
                            p95=costs[len(costs)*95//100],maximum=max(costs))
        x.save(HERE/'watch314t.json',docs)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    main(Path(sys.argv[1]),bool(sys.argv[2:]))
