"""Two local processes, pre-existing arithmetic work and first-request observation."""
from base64 import b64encode
from hashlib import sha256
import json
import multiprocessing as mp
from pathlib import Path
import random
import sys
from time import perf_counter_ns
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_request_pending_demand import Snapshot, applicable, decide

DEST = HERE/'records243b.zb64'
PLAN = '154dd93a7674b67dbfee0ffa0953421504d966ee580cdd6212be8ff97082f31a'
SIZES = (256,8192)
REPEATS = 12
DUE = 250_000_000
FAULTS = ('loss','blind','neighbor','withdrawn','one_swap','both_swap','cancel','silent')
CASES = [(mask,'ok') for mask in range(4)] + [(mask,fault) for fault in FAULTS for mask in (1,2)]


def require(condition):
    if not condition:
        raise ValueError('inconsistent numeric record')


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()


def pins():
    paths = (HERE/'PLAN243B.md',Path(__file__),LAB/'phase_request_pending_demand.py')
    result = {p.name:digest(p) for p in paths}
    require(result['PLAN243B.md']==PLAN)
    return result


def pack(data):
    return (json.dumps(data,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def design(reps):
    schedule = [(i,n,mask,fault) for i in range(reps) for n in SIZES for mask,fault in CASES]
    random.Random(243002).shuffle(schedule)
    return schedule


def inputs(i,n):
    rng = random.Random(343120+i+n)
    numbers = tuple(rng.randrange(1<<24) for _ in range(n))
    archive = sorted(numbers)
    cached = archive[3*n//4]-archive[n//4]
    key = tuple(rng.randrange(1,1<<30) for _ in range(4))
    return numbers,cached,key


def computation(prefix):
    total = sum(prefix)
    bins = [0]*7
    for v in prefix:
        bins[v%7] += 1
    # The same two instructions run in every consumer, regardless of demand.
    left,right = yield
    total += left+11
    bins[(right+11)%7] += 1
    yield total,tuple(bins)


class Consumer:
    def __init__(self,numbers,key,mask,cached):
        self.ports = [key if mask & (1<<port) else key[:2]+(key[2]+port+1,key[3])
                      for port in (0,1)]
        self.waiters = {}
        for port,source in enumerate(self.ports):
            self.waiters.setdefault(source,[]).append(port)
        self.cached = {s:cached for s in self.ports if s!=key}
        self.previous = cached
        self.cancelled = False
        self.work = [computation(numbers[:48]) for _ in range(3)]
        for gen in self.work:
            next(gen)

    def evaluate(self,instance,key,v):
        values = {**self.cached,key:self.previous if self.cancelled else v}
        return self.work[instance].send(tuple(values[source] for source in self.ports))


def snapshot(keys,rng,registered,expires):
    left,right,a,b,s,m,g = rng.sample(range(1,1<<20),7)
    roots = list(zip((left,right),keys))
    rng.shuffle(roots)
    lanes = [[(a,'plus',(left,)),(s,'sum',(a,))],
             [(b,'plus',(right,)),(m,'mod',(b,)),(g,'index',(m,))]]
    nodes = []
    while lanes:
        lane = rng.choice(lanes)
        nodes.append(lane.pop(0))
        if not lane:
            lanes.remove(lane)
    return Snapshot(registered,expires,tuple(roots),tuple(nodes))


def observe_pending(consumer,key,registered,fault,i,rng):
    # The notification list and suspended input ports refer to the same work.
    first = [None,None]
    for source,ports in consumer.waiters.items():
        for port in ports:
            first[port] = source
    second = list(consumer.ports)
    if fault in ('one_swap','both_swap'):
        first.reverse()
    if fault=='both_swap':
        second.reverse()
    if fault=='neighbor':
        other = list(key)
        other[i%4] += 17
        first = [tuple(other) if k==key else k for k in first]
        second = [tuple(other) if k==key else k for k in second]
    expiry = registered if fault=='withdrawn' else registered+10_000_000_000
    a = snapshot(first,rng,registered,expiry)
    b = snapshot(second,rng,registered,expiry)
    return (None if fault in ('loss','blind') else a,None if fault=='blind' else b)


def raw(view):
    if view is None:
        return None
    return [view.registered,view.expires,view.pending,view.nodes]


def observer(pipe,origin):
    def tick():
        return perf_counter_ns()-origin
    pipe.send('ready')
    while True:
        views = pipe.recv()
        if views is None:
            break
        available = tick()
        key,issued = pipe.recv()
        received = tick()
        answer = decide(*views,key,issued)
        emit = tick()
        pipe.send((key,available,received,answer,emit))
    pipe.close()


def run(pipe,tick,precomputed,i,n,mask,fault,rng):
    numbers,cached,key = precomputed
    start = tick()
    consumer = Consumer(numbers,key,mask,cached)
    registered = tick()
    views = observe_pending(consumer,key,registered,fault,i,rng)
    frozen = tick()
    pipe.send(views)
    issued = tick()
    pipe.send((key,issued))
    ordered = sorted(numbers)
    v = ordered[3*n//4]-ordered[n//4]
    done = tick()
    delivered = pipe.recv() if pipe.poll(0) else None
    read = tick() if delivered is not None else None
    cancelled = None
    revoked = False
    if fault in ('cancel','silent'):
        consumer.cancelled = True
        cancelled = tick()
        revoked = fault=='cancel'
    cells = [0,0]
    actions = []
    for k in ((0,1) if i%2==0 else (1,0)):
        eligibility = tick()
        apply = False
        if delivered is not None:
            predicted = delivered[3][2*k]
            expiry = min((view.expires for view in views[:k+1] if view is not None),default=0)
            apply = applicable(predicted,delivered[0],key,issued,read,eligibility,DUE,expiry,revoked)
        at = tick()
        if apply and at<min(issued+DUE,expiry):
            cells[k] = predicted
        actions.append((k,eligibility,at,tick(),cells[k]))
    before_use = tick()
    baseline = consumer.evaluate(0,key,v)
    finish = tick()
    if delivered is None:
        delivered = pipe.recv()
        read = tick()
    changed = (consumer.evaluate(1,key,v-1),consumer.evaluate(2,key,v+1))
    after = tick()
    return dict(block=i,n=n,group=mask,fault=fault,key=key,views=list(map(raw,views)),
                start=start,registered=registered,frozen=frozen,issued=issued,done=done,
                returned=delivered,read=read,actions=actions,revoked=revoked,cancelled=cancelled,
                use=before_use,finish=finish,after=after,v=v,baseline=baseline,changed=changed)


def capture(reps):
    stamp = pins()
    origin = perf_counter_ns()
    def tick():
        return perf_counter_ns()-origin
    datasets = {(i,n):inputs(i,n) for i in range(reps) for n in SIZES}
    rng = random.Random(32604)
    context = mp.get_context('spawn')
    pipe, child = context.Pipe()
    proc = context.Process(target=observer,args=(child,origin))
    proc.start()
    child.close()
    try:
        require(pipe.recv()=='ready')
        rows = [run(pipe,tick,datasets[i,n],i,n,m,fault,rng)
                for i,n,m,fault in design(reps)]
        pipe.send(None)
    finally:
        pipe.close()
        proc.join(5)
        if proc.is_alive():
            proc.terminate()
            proc.join(5)
    require(proc.exitcode==0 and stamp==pins())
    return dict(pins=stamp,rows=rows,python=list(sys.version_info[:3]))


if __name__=='__main__':
    require(sys.argv[1:] in (['--probe'],['--write']))
    if sys.argv[1]=='--probe':
        data = capture(1)
        print('probe',len(data['rows']),'sessions, no file')
    else:
        require(not DEST.exists())
        blob = b64encode(zlib.compress(pack(capture(REPEATS)),9))+b'\n'
        with DEST.open('xb') as f:
            f.write(blob)
        print('sha256',digest(DEST))
