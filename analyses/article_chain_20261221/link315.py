"""Audit single-prior GET contexts; no fitting or new decision rule."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture314c as m
from capture314c import p, x, b, c, check
import controls313 as controls
import ownership108 as ref
from phase_gaps import GapModel
from phase_lane_links import category


def single(seq, at, method):
    """Reconstruct all 99 coordinates independently for a single prior operation."""
    start, prev, status, finish = seq
    ms = x.MS
    unit = (prev,status,(at-start)//ms,(finish-start)//ms if finish>=0 else -1,
            (at-finish)//ms if finish>=0 else -1)
    stats = (int(prev>=0 and prev!=method),int(prev<0),int(status<0),
             int(status==0),int(status==1),int(prev==1))
    result = [method]
    for i in range(16):
        result.extend(unit if i==0 else (-2,)*5)
        if i in (3,7,15):
            result.extend(stats)
    return tuple(result)


def source(root):
    path = m.file('r06','clean')
    check(x.sha(path)==json.loads((HERE/'pins314c.json').read_bytes())[path.name])
    data = path.read_bytes()
    check(data[:32]==m.seal())
    raw = zlib.decompress(data[64:])
    model = GapModel(json.loads((HERE/'trained314.json').read_bytes())['models']['order']['weights'])
    digest, pos = sha256(), 0
    groups, counts = defaultdict(Counter), defaultdict(Counter)
    waits = []
    rng = Random(30601)
    for src in x.records(root,'r06'):
        digest.update(b'new')
        row = p.prepare(src, rng.randrange(10))
        http = ref.direct(src)
        links = ref.compatibility(http, src['clients'])
        bound = {(k,t):(idx,x.v.clock(links[idx][1]))
                 for t,k,_,_,_,_,_,_,_,idx in row['calls']}
        lines = [b.OrderedHistory(), b.OrderedHistory()]
        edges = [x.v.clock(t['time_s']) for t in row['truth']]
        stop = row['stop']*x.UNIT
        first = next((i for i,t in enumerate(row['truth'])
                      if t['state']==1 and edges[i]<stop), None)
        found = False
        returns = [[],[]]
        ready = 0
        for event, j in p.wire(row,'clean'):
            digest.update(c.WIRE.pack(*event))
            cost, = c.LATENCY.unpack_from(raw,pos)
            pos += c.LATENCY.size
            t,k,slot,u,v,_ = event
            ready = max(ready,t)+cost
            lane = lines[slot]
            if k:
                returns[slot].append((u,t,v,ready))
                lane.returned(t,u,v)
                continue
            rec = m.OUT.unpack_from(raw,pos)
            pos += m.OUT.size
            _,_,_,_,_,_,q,h,arrival,key = row['calls'][j]
            vector = lane.enter(t,u)
            if q == 0:
                counts['r06_q0'][f'method_{u}'] += 1
                if len(lane.items) == 2:
                    counts['r06_q0'][f'one_prior_method_{u}'] += 1
            if found or q != 1 or h != first:
                continue
            found = True
            tag = 'abstain' if rec[2]==6 else 'right' if rec[2]==1 else 'wrong'
            facts = counts[tag]
            ttl = min(stop,arrival*x.UNIT,edges[h]+x.DUE*x.UNIT,
                      edges[h+1] if h+1<len(edges) else stop)
            check(rec[0]==rec[2] and edges[h]<t*x.UNIT<ready*x.UNIT<ttl)
            check(vector is not None and u==0 and len(vector)==99)
            vec = tuple(vector)
            groups[tag][vec] += 1
            proba = model.score(vector,'observed').probabilities
            confidence = round(max(proba)*10000)
            peak = proba.index(max(proba))
            check(confidence==rec[4] and rec[0]==(peak if confidence>=8564 else 6))
            facts['n'] += 1
            facts[f'max_q{peak}'] += 1
            facts['current_link_after_call'] += bound[slot,t][1] > t*x.UNIT
            facts['current_link_after_deadline'] += bound[slot,t][1] >= ttl
            firsts = returns[slot]
            facts['first_client_get_after_single_reply'] += len(firsts)==1
            facts['earlier_reply_after_transition'] += any(vv*x.UNIT>edges[h] for _,vv,_,_ in firsts)
            if len(lane.items) != 2:
                continue
            item = lane.items[0]
            check(single(item,t,u)==vec)
            start, end, status, received = firsts[-1]
            check(item[0]==start and item[2]==category(status) and item[3]==end<t)
            facts['prior_200'] += status==200
            facts['prior_receipt_processed_before_entry'] += received<t
            facts['pending_lost'] += item[2]<0
            facts['gap_zero_ms'] += vec[5]==0
            if tag=='abstain':
                waits.append(t-end)
            facts['unknown_verb'] += item[1]==-1
            if (slot,start) not in bound:
                check(item[1]==-1)
                continue
            prev, known = bound[slot,start]
            check(item[1]==int(http[prev]['method']=='POST'))
            facts['prior_link_available'] += known<t*x.UNIT
            if known>=t*x.UNIT:
                continue
            other = returns[1-slot]
            linked = [bound[1-slot,w] for w,z,stat,reg in other
                      if z<t and stat==200 and reg<t and (1-slot,w) in bound
                      and bound[1-slot,w][1]<t*x.UNIT]
            def same(i):
                return all(http[i][k]==http[prev][k] for k in ('target','path','method'))
            facts['other_earlier_same_object'] += any(same(idx) for idx,_ in linked)
            facts['other_first_same_object'] += bool(other and linked and
                bound.get((1-slot,other[0][0]))==linked[0] and same(linked[0][0]))
        check(found==(first is not None))
    check(pos==len(raw) and data[32:64]==digest.digest())
    check([counts[k]['n'] for k in ('abstain','wrong','right')]==[161,6,13])
    counts['abstain']['min_gap_ns']=min(waits)
    counts['abstain']['max_gap_ns']=max(waits)
    return groups,counts


def training(root, selected):
    """Reproduce 314 order's input population, keeping source populations separate."""
    fit = b.train
    pool, sources, total = [], defaultdict(Counter), Counter()
    for row in p.rows(root,'train'):
        pool.extend(f-t for t,_,method,f,status,*_ in row['calls'] if method==0 and status==200)
        for mode in x.MODES:
            for include in (False,True):
                for j,v in fit.series(row,mode,include).items():
                    if v is None:
                        continue
                    q = row['calls'][j][6]
                    total[q] += 2
                    if mode=='clean' and include:
                        if q==0 and v[0]==0 and v[6]==-2:
                            sources['native_q0_get_one'][tuple(v)] += 1
                        if tuple(v) in selected:
                            sources[f'native_q{q}'][tuple(v)] += 1
                    if tuple(v) in selected:
                        sources[f'order_q{q}'][tuple(v)] += 2
    rng = Random(313)
    extra=Counter()
    for i,(calls,mode) in enumerate(fit.prev.targets()):
        duration = rng.choice(pool)
        for label,delay in [('actual',None),('shifted',duration)]:
            f = fit.normal(calls,mode,delay)
            total[0] += 2
            if f and tuple(f) in selected:
                sources[label][tuple(f)] += 1
                sources['order_q0'][tuple(f)] += 2
                extra['routine308' if i < 96 else 'routine313']+=1
    weights = json.loads((HERE/'trained314.json').read_bytes())['models']['order']
    check([total[i] for i in range(6)]==weights['counts'])
    return sources,extra


def routine():
    streams = defaultdict(Counter)
    for name in ('routine308','routine308b','records312','routine313','routine313b',
                 'routine313c','routine314'):
        if name in ('routine308','routine308b','records312'):
            source = (w for _,_,w in controls.legacy(name+'.json'))
        else:
            source = (r['calls'] for r in json.loads((HERE/(name+'.json')).read_bytes())['rows'])
        for calls in source:
            f = b.train.normal(calls,'complete')
            streams[name][tuple(f) if f is not None else ()] += 1
    return streams


def paired():
    """Rebuild the previous shared-object control on the paired local sessions."""
    from check312b import PairPrefix, local_calls, emit
    summary = defaultdict(Counter)
    for name in ('routine308','routine308b','records312'):
        doc=json.loads((HERE/(name+'.json')).read_bytes())
        for r,ids,checks in local_calls(doc,name=='records312'):
            tracker=PairPrefix()
            for event,j in x.queries(r,'clean'):
                if event[2]==0:
                    continue
                flags=emit(tracker,event,None if j is None else ids[j])
                if j is not None and event[:2] in checks:
                    summary[name].update(n=1,shared=flags.shared)
    return summary


def overlap(selected, sources):
    out = {}
    for name,w in sorted(sources.items()):
        common = set(w)&set(selected)
        out[name] = dict(rows=sum(w.values()), matched=sum(w[k] for k in common),
                         keys=len(common), covered=sum(selected[k] for k in common))
    return out


def evaluate(root):
    groups, counts = source(root)
    target = groups['abstain']
    streams = routine()
    train,extra = training(root, target)
    common = set(train['order_q0']) & set(train['order_q1'])
    summary = dict(vectors=len(target), ambiguous=len(common),
                   covered=sum(target[v] for v in common))
    names = ('link315.py','pins314c.json','trained314.json','fit314.py',
             'score314c.py','audit314c.json','controls313.py','check312b.py',
             '../../experiments/article2-attack-state-lab-v02/phase_pair_prefix.py',
             *(name+'.json' for name in streams))
    coarse = lambda v:(v[0],v[1],v[2],v[6]) if v else ()
    shape = Counter()
    for v,n in target.items():
        shape[coarse(v)] += n
    by_shape = {}
    for name,rows in streams.items():
        big = Counter()
        for v,n in rows.items():
            big[coarse(v)] += n
        by_shape[name] = big
    return dict(counts=counts, summary=summary, train=overlap(target,train),
                matched_extra=extra, routine_by_form=overlap(shape,by_shape), shared=paired(),
                routine=overlap(target,streams), pins={name:x.sha(HERE/name) for name in names})


if __name__ == '__main__':
    result = evaluate(Path(sys.argv[1]))
    x.save(HERE/'link315.json',result)
