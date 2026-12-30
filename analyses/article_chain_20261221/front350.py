"""One-thread passive benchmark. Input to each observer excludes the reference."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
import sys
from time import perf_counter_ns as clock
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live349 as t
from live349 import verify
import trial341m as source
import phase_request_front as f
import phase_request_prepared_version as rx
import check349 as ref

FILE = Path('G:/dissertation/Lab02/series350/front.z')
OUT = HERE/'front350.json'
SEED = 'lab02-350-front-1'


def pins():
    paths = [Path(__file__), HERE/'PLAN350.md', Path(f.__file__), Path(rx.__file__),
             Path(ref.__file__), Path(source.__file__), HERE/'seal349.json', HERE/'seal349c.json',
             t.LAB/'phase_request_partial_index.py', t.LAB/'phase_request_boundary.py']
    return dict(training=t.pins(), changes={x.name:sha256(x.read_bytes()).hexdigest() for x in paths})


def plans():
    samples = []
    for family in ('plan','long'):
        pairs = [group for key,group in source.scenario(SEED, family) if key.startswith('nine/')]
        verify(len(pairs)==216)
        for i,group in enumerate(pairs[:24]):
            for mode in ('full','partial','field','burst'):
                samples.append((family,mode,i,[x for x,_ in group]))
    for i,group in enumerate(t.scenarios()):
        for mode in ('compiled','missing','partial'):
            samples.append(('replay',mode,i,group))
    Random(350).shuffle(samples)
    return samples


def view(family, mode, i, line, log):
    r = Random(f'{SEED}/{mode}/{i}/{line}')
    lost = False
    for j,(op, status, _) in enumerate(log):
        mask = mode in ('partial','missing') and j%16<4
        x,y = mask and mode=='partial', mask
        if mode=='field':
            x,y = r.randrange(4)==0, r.randrange(4)==0
        if mode=='burst':
            x=y=lost
            lost = (r.randrange(4)!=0 if lost else r.randrange(12)==0)
        yield ('POST' if op in 'OHJ' else 'GET', None if x else op, None if y else status)


def issue(lines, model):
    model.guard.cache_clear()
    batch = []
    for log in lines:
        s = model.stream()
        result = []
        for method, op, status in log:
            start = clock()
            a,b = s.issue(method,op)
            seen = clock()
            s.finish(status)
            done = clock()
            result.append((a,b,seen-start,done-seen))
        batch.append(result)
    return batch


def prepared(lines, model):
    model.guard.cache_clear()
    batch = []
    for line,log in enumerate(lines):
        s = model.stream()
        key = rx.Key(b'access',bytes([line+1]),b'v1')
        receiver = rx.Receiver(key)
        result = []
        for i,(method,op,status) in enumerate(log):
            start = clock()
            row = rx.Row(key,i,s.prepare())
            ready = clock()
            pair = receiver.choose(key,i,method,op,row)
            seen = clock()
            # Record history using exactly the visible part of the call.
            s.record(method,op,status)
            done = clock()
            result.append((*pair,ready-start,seen-ready,done-seen))
        batch.append(result)
    return batch


def capture():
    verify(FILE.parent.resolve(strict=True).drive.upper()=='G:' and not FILE.exists())
    frozen = pins()
    args = t.inputs()
    old = f.Boundary(*args)
    reference = f.m.Marginal(*args)
    start = clock()
    model = f.Front(*args)
    elapsed = clock()-start
    rng = Random(378)
    logs = []
    for family,mode,i,group in plans():
        lines = [list(view(family,mode,i,k,line)) for k,line in enumerate(group)]
        runs = [0,1,2]
        rng.shuffle(runs)
        batch = {}
        for n in runs:
            batch[n] = prepared(lines,model) if n==2 else issue(lines,(old,model)[n])
        pairs = []
        for k,line in enumerate(lines):
            stream = reference.stream()
            state = model.stream()
            events = []
            for (method,op,status),x,y,z in zip(line,batch[0][k],batch[1][k],batch[2][k],strict=True):
                count = state.slow
                verify(x[:2]==y[:2]==z[:2]==state.issue(method,op))
                verify(x[0]==stream.issue(method,op) and x[0]&x[1]==x[0])
                events.append((*x,*y[2:],*z[2:],state.slow-count,
                               reference._lookup(f.m.choices(method,op),())))
                state.finish(status)
                stream.finish(status)
            pairs.append(events)
        logs.append([family,mode,i,pairs])
    verify(len(logs)==240 and frozen==pins())
    data = dict(pins=frozen, setup=[model.states,model.edges,model.uncompiled,elapsed],
                rows=logs)
    raw=zlib.compress(json.dumps(data,separators=(',',':'),sort_keys=True).encode())
    with FILE.open('xb') as file:
        file.write(raw)
    print(sha256(raw).hexdigest())


def earlier_logs():
    for series,suffix,tag in [('349','',''),('349c','B','c')]:
        seal=ref.read('seal349'+tag+'.json')
        c=ref.rows(seal,'client'+suffix+'.z')
        w=ref.rows(seal,'worker'+suffix+'.z')
        yield series,c,w


def charge(c,w,ctrl,base,events,truth,variant):
    # One serial observer per lane. It cannot learn a result before receipt.
    free = 0
    for a,b,x,y,e,(_,_,q) in zip(c,w,ctrl,base,events,truth,strict=True):
        j,start,put,_,mask,_,received,_,_,_ = a
        verify(mask==e[0] and b[0]==x[0]==y[0]==j)
        if variant=='prep':
            # Initial row available at session open. No speculative next result.
            ready = free+e[6]
            late = ready>=put
            reg = put+e[7]
            free = max(ready,received,reg)+e[8]
        else:
            issue_pos = 2 if variant=='base' else 4
            reg = max(free,put)+e[issue_pos]
            free = max(received,reg)+e[issue_pos+1]
            late = False
        strict = reg-start < y[3]-x[1] and reg-start<=250_000_000
        # The receipt register is local. No delivery time is silently subtracted.
        yield q,(63 if late else e[1]),reg<b[1],reg<b[3],strict and reg<b[3],late


def times(logs, fixed):
    answers = defaultdict(Counter)
    passes = defaultdict(Counter)
    for series,c,w in earlier_logs():
        for (family,mode,i,group),(tag,kind,j,pairs) in zip(fixed,logs,strict=True):
            if family!='replay':
                continue
            for variant in ('base','front','prep'):
                key = '/'.join((series,mode,variant))
                local = defaultdict(Counter)
                for k,events in enumerate(pairs):
                    for q,mask,arrive,work,both,late in charge(
                            c[i,mode,k], w[i,mode,k], c[i,'control',k], w[i,'control',k],
                            events,group[k],variant):
                        ok = mask==1<<q
                        counts = dict(n=1, correct=ok,excluded=not mask&(1<<q),late=late,
                                      arrival=ok and arrive,work=ok and work,paired=ok and both)
                        local[q].update(counts)
                        answers[key].update(counts)
                verify(len(local)==6)
                passes[key].update(n=1)
                for col in ('arrival','work','paired'):
                    passes[key][col]+=all(5*d[col]>=4*d['n'] and 20*d['excluded']<=d['n']
                                          for d in local.values())
    return dict(counts=answers, gates=passes)


def dist(v):
    v.sort()
    return [len(v),median(v),v[(95*len(v)-1)//100],sum(v)]


def score():
    data=FILE.read_bytes()
    verify(sha256(data).hexdigest()==ref.read('seal350.json')['sha256'])
    obj=json.loads(zlib.decompress(data))
    verify(obj['pins']==pins())
    logs=obj['rows']
    fixed=plans()
    counts,gates=defaultdict(Counter),defaultdict(Counter)
    clocks=defaultdict(list)
    for (family,mode,i,group),(tag,kind,j,pairs) in zip(fixed,logs,strict=True):
        verify((family,mode,i)==(tag,kind,j))
        key = family+'/'+mode
        local = defaultdict(Counter)
        for k,(log,rows) in enumerate(zip(group,pairs,strict=True)):
            prev=None
            for (_,_,q),(_,op,code),r in zip(log,view(family,mode,i,k,log),rows,strict=True):
                a,b,x,u,y,v,p,s,z,slow,current=r
                verify(a&b==a and 1<=b<=63)
                for name,val in zip(('base','base_total','front','front_total','prep','pick','row_total'),
                                    (x,x+u,y,y+v,p,s,p+s+z)):
                    clocks[key+'/'+name].append(val)
                for part in ('all','initial') if prev!=q else ('all',):
                    for method,mask in zip(('current','344','349R'),(current,a,b)):
                        dim=part+'/'+method
                        item=dict(n=1,correct=mask==1<<q,excluded=not mask&(1<<q),
                                  miss_op=op is None,miss_code=code is None,slow=slow)
                        local[dim,q].update(item)
                        for suffix in ('all','q'+str(q)):
                            counts[key+'/'+dim+'/'+suffix].update(item)
                prev=q
        for dim in set(x for x,q in local):
            rows=[local[dim,q] for q in range(6)]
            verify(all(d['n'] for d in rows))
            gates[key+'/'+dim].update(n=1,passed=all(5*d['correct']>=4*d['n'] and
                                  20*d['excluded']<=d['n'] for d in rows))
    return dict(setup=obj['setup'],counts=counts,gates=gates,replay=times(logs,fixed),
                ns={k:dist(v) for k,v in clocks.items()})


if __name__ == '__main__':
    if sys.argv[1:]==['--collect-once']:
        capture()
    else:
        verify(sys.argv[1:] in ([],['--write']))
        raw=(json.dumps(score(),sort_keys=True,indent=2)+'\n').encode()
        if sys.argv[1:]:
            with OUT.open('xb') as f:
                f.write(raw)
        verify(raw==OUT.read_bytes())
        print(sha256(raw).hexdigest())
