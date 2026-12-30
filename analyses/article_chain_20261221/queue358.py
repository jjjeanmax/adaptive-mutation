"""Paired admitted/late replacement. Single owner FIFO, real SQL, no sleeps."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from itertools import product
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now, sleep

sys.path.insert(0,str(Path(__file__).absolute().parent))
from trial357 import HOME, TTL, hashtext, encode, percentile
from sql358 import Store, Statement, version
from workflow_phase_review.task_bound_statement import Accepted, ActiveCommand, Evidence, PHASES

MODES = ('stable','batch','late','wrong')
NAMES = ('control','early','pickup')


@dataclass(frozen=True, eq=False)
class Job:
    item: Accepted
    cmd: Statement
    approval: Evidence


class Predictor:
    """Immutable version AND handle identity. Only valid on this private service."""
    def __init__(self,store):
        self.map = {}
        observer = ActiveCommand('desk', Statement.shape)
        for i,cmd in enumerate(store.hot):
            item = Accepted('desk',i)
            with observer.dispatch(item, cmd, store.hot):
                for key,ticket,case in ((0,'registered',None),(1,None,'linked'),(2,None,None)):
                    self.map[cmd,key] = observer.observe(cmd,Evidence(item,ticket,case))[2]

    def compute(self, job):
        a = job.approval
        if type(a) is not Evidence or a.accepted is not job.item:
            return PHASES
        if type(a.order) is str and a.order.strip() and a.case is None:
            k = 0
        elif type(a.case) is str and a.case.strip() and a.order is None:
            k = 1
        else:
            k = 2
        return self.map.get((job.cmd,k),PHASES)

    def publish(self, job):
        return job, job.cmd, self.compute(job)

    def receive(self, job, cached):
        if cached is not None and cached[0] is job and cached[1] is job.cmd:
            return cached[2]
        return self.compute(job)


def batch(store,observer,tasks,mode,kind):
    # All forks receive identical events, same frozen versions and credentials.
    early = kind=='early'
    observed = kind!='control'
    output = []
    jobs = []
    original = []
    cache = []
    sent = []
    issued = []
    for before,_ in tasks:
        t = now()
        jobs.append(before)
        cached = observer.publish(before) if early else None
        original.append(cached)
        cache.append(cached)
        sent.append(now()-t if early else None)
        issued.append(t)
    if mode=='batch':
        for i,(_,after) in enumerate(tasks):
            t = now()
            jobs[i] = after
            cache[i] = observer.publish(after) if early else None
            sent[i] = now()-t if early else None
            issued[i] = t
    for i,(_,after) in enumerate(tasks):
        if mode=='late':
            issued[i] = now()
            jobs[i] = after
            sent[i] = None
        job = jobs[i]
        t = issued[i]
        if observed:
            forecast = observer.receive(job,cache[i])
            arrived = now()-t
        else:
            forecast = arrived = None
        read = now()-t
        data = store.fetch(0)
        job.cmd.bind(data,1)
        launch = now()-t
        effect = store.execute(job.cmd)
        output.append((read,launch,effect,forecast,arrived,sent[i],
                       original[i][2] if early else None))
    return output


def collect(seed,smoke):
    rng = Random(seed)
    store = Store()
    observer = Predictor(store)
    work,results,ledger = [],[],[]
    serial = 0
    for mode,size in product(MODES,(1,4,16)):
        plans = list(product((0,1),repeat=4))*(1 if smoke else 12)
        rng.shuffle(plans)
        for pos in range(0,len(plans),size):
            work.append((mode,size,plans[pos:pos+size]))
    rng.shuffle(work)
    try:
        for mode,size,plans in work:
            def create(role,op):
                nonlocal serial
                serial += 1
                item = Accepted('desk',serial)
                uid = '%032x'%rng.getrandbits(128)
                a = Evidence(item,None,uid) if role else Evidence(item,uid,None)
                return Job(item,store.hot[op],a)
            tasks,truth = [],[]
            for r0,o0,r1,o1 in plans:
                before = create(r0 ^ int(mode=='wrong'),o0)
                if mode in ('batch','late'):
                    after = create(r1,o1)
                    truth.append((r1,o1))
                else:
                    after = before
                    truth.append((r0,o0))
                tasks.append((before,after))
            order = list(NAMES)
            rng.shuffle(order)
            groups = {k:batch(store,observer,tasks,mode,k) for k in order}
            for i,(r,o) in enumerate(truth):
                effects = [groups[k][i][2] for k in NAMES]
                ledger.append((mode,size,i,r,o,effects,order))
                results.append({k:groups[k][i][:2]+groups[k][i][3:] for k in NAMES})
    finally:
        store.close()
    return results,ledger


def score(results,ledger):
    total,phase,by_size,by_position,order_check = (defaultdict(Counter) for _ in range(5))
    stale = defaultdict(Counter)
    times = defaultdict(list)
    for result,(mode,size,i,r,o,effects,order) in zip(results,ledger,strict=True):
        assert effects==[(False,64) if o else (True,0)]*3
        target = ('q5' if o else 'q3') if r else 'q0'
        rd,step = result['control'][:2]
        carried = result['early'][-1]
        stale[mode].update(n=1,correct=int(carried==(target,)),excluded=int(target not in carried))
        assert result['early'][2]==result['pickup'][2]
        for k in ('early','pickup'):
            read,launch,pred,arr,pub,_ = result[k]
            assert 0<=arr<=read<launch and 0<=rd<step
            correct = pred==(target,)
            base = k+'/'+mode
            row = dict(n=1,correct=int(correct),excluded=int(target not in pred),
                       ambiguous=int(len(pred)>1),read=int(correct and arr<min(read,rd,TTL)),
                       step=int(correct and arr<min(launch,step,TTL)),
                       posted=int(correct and pub is not None and pub<min(read,rd,TTL)),
                       ties=int(arr==read),zero_delivery=int(arr==0),zero_control=int(rd==0))
            total[base].update(row)
            phase[base+'/'+target].update(row)
            by_size[base+'/'+str(size)].update(row)
            by_position[base+('/head' if i==0 else '/later')].update(row)
            order_check[base+('/earlier' if order.index(k)<order.index('control') else '/later')].update(row)
            for label,t in (('margin',rd-arr),('overhead',read-rd),('control',rd),('delivery',arr)):
                times[base+'/'+label].append(t)
    return dict(total=total,phase=phase,by_size=by_size,by_position=by_position,
                stale=stale,order=order_check,
                us={k:[percentile(v,p) for p in (0.05,0.5,0.95,1)] for k,v in times.items()})


def main():
    assert len(sys.argv)==2 and __debug__
    seed = sys.argv[1]
    smoke = seed=='--smoke'
    p = HOME/'SEAL358R.md'
    assert smoke or (len(seed)==40 and int(seed,16)>0 and not p.exists())
    calls,ledger = collect(seed,smoke)
    seal = hashtext(encode(calls))
    if not smoke:
        print(encode(dict(seed=seed,n=len(calls),forecasts_sha256=seal)),flush=True)
        for _ in range(1200):
            if p.is_file() and seal in p.read_text('utf8'):
                break
            sleep(1)
        else:
            raise TimeoutError('no matching seal')
        assert seal==hashtext(encode(calls))
    result = score(calls,ledger)
    if smoke:
        print(version(),len(calls),result['total']['early/stable'])
    else:
        print(encode(dict(seed=seed,sqlite=version().decode(),sha256=seal,**result)),flush=True)


if __name__=='__main__':
    main()
