"""Cross over first dispatch while keeping the receiver and arithmetic from 333F."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from threading import Barrier, Event
from time import perf_counter_ns as clock
from uuid import uuid4
from hashlib import sha256
import itertools
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import eve333f as base
from eve333f import check, encode, digest, jobs, save, ARCHIVE, ROLES
from score333f import load, rows, percentiles

ARMS = ('control','data_first','estimate_first')


def pins():
    return dict(base.pins(), **{f.name:sha256(base.contents(f)).hexdigest() for f in
                                (Path(__file__),HERE/'PLAN333G.md',HERE/'score333f.py')})


class Sender(base.Channel):
    def send(self, key, fingerprint, release):
        raw = encode(['run',key,[fingerprint,None,None]])+b'\n'
        start = clock()
        self.pipe.write(raw)
        self.pipe.flush()
        finish = clock()
        if release is not None:
            release.set()
        line = self.out.readline(16384)
        if isinstance(line,str):
            line = line.encode('ascii')
        check(line.endswith(b'\n'))
        a,k,(fp,reply) = base.json.loads(line)
        check((a,k,fp)==('run',key,fingerprint))
        self.history.update(line)
        return start,finish,clock(),reply


def branch(peers,gate,key,fp,first,second,release,wait):
    gate.wait(timeout=30)
    if wait is not None:
        check(wait.wait(timeout=30))
    start,sent,received,payload = peers[first].send(key,fp,release)
    forward,done,reply = peers[second].request('run',key,[fp,payload,None])
    check(reply[:2]==[fp,digest(payload)])
    return [start,sent,received,forward,done]


def attempt(peers,pool,key,program,inputs,condition,arm,nonce):
    fp = digest(program)
    payload = {'data':inputs, 'exercise':None}
    if arm:
        prior = {'active':2,'missing':None,'changed':1}[condition]
        payload.update(service=None,source=[prior,False])
    begin = clock()
    prep = {r:pool.submit(peers[r].request,'prepare',key,[program,item,nonce])
            for r,item in payload.items()}
    for role, f in prep.items():
        check(f.result()[2][:2] == [fp, digest(payload[role])])
    if arm:
        a,b = [prep[r].result()[2][2] for r in ('service','exercise')]
        check(a[0]==b[0] and a[1]!=b[1])
    ready = clock()
    start = []
    gate = Barrier(2+bool(arm),action=lambda:start.append(clock()))
    flag = Event()
    data = pool.submit(branch,peers,gate,key,fp,'data','exercise',
                       flag if arm==1 else None,flag if arm==2 else None)
    if arm:
        pred = pool.submit(branch,peers,gate,key,fp,'source','service',
                           flag if arm==2 else None,flag if arm==1 else None)
    gate.wait(timeout=30)
    return [key,begin,ready,start[0],data.result(),pred.result() if arm else None]


def collect(clients,out):
    out = Path(out)
    check(out.drive.upper()=='G:' and out.resolve().drive.upper()=='G:')
    check(clients['service'] is clients['exercise'])
    check(len({c.get_transport().get_remote_server_key().asbytes() for c in clients.values()})==2)
    out.mkdir(exist_ok=False)
    nonce = uuid4().hex
    code = pins()
    schedule = [(meta,[[uuid4().hex,arm] for arm in arms]) for meta,arms in jobs()]
    save(out,'keys.json',schedule)
    with ExitStack() as stack, ThreadPoolExecutor(4) as pool:
        peers = {r:Sender(stack,clients['source' if r=='data' else r],r) for r in ROLES}
        with (out/'timing.jsonl').open('xb') as f:
            for meta,arms in schedule:
                _,_,_,condition,_,p,inputs = meta
                for key,arm in arms:
                    result = attempt(peers,pool,key,p,inputs,condition,arm,nonce)
                    f.write(encode(result)+b'\n')
                    f.flush()
        for peer in peers.values():
            peer.close(out)
    check(pins()==code)
    seal = dict(code=code,files={f:sha256((out/f).read_bytes()).hexdigest() for f in ARCHIVE})
    save(out,'seal333g.json',seal)
    return seal

def score(root):
    root = Path(root).resolve(strict=True)
    check(root.drive.upper()=='G:')
    seal = load(root,'seal333g.json')
    check(seal==dict(code=pins(),files={f:sha256((root/f).read_bytes()).hexdigest() for f in ARCHIVE}))
    schedule = load(root,'keys.json')
    timing = rows(root,'timing')
    ordered = [k for _,arms in schedule for k,_ in arms]
    check(len(set(ordered))==len(ordered)==180 and ordered==[x[0] for x in timing])
    expected = {(doc,form,kind,condition,purpose)
                for doc,form,kind,condition in itertools.product(
                (1,2),(1,3),(1,8,32),('active','missing','changed'))
                for purpose in ([1] if kind==1 else [1,kind])}
    check(len(expected)==len(schedule)==60)
    peers = {}
    for r in ROLES:
        log = rows(root,r)
        want = [(a,k) for _,arms in schedule for k,arm in arms
                if arm or r in ('data','exercise')
                for a in (('prepare','run','flushed') if r=='service' else ('prepare','run'))]
        check([(a,k) for a,k,_ in log]==want)
        peers[r] = {(a,k):v for a,k,v in log}
    stages,ns,ids,twins = defaultdict(Counter),defaultdict(list),defaultdict(set),defaultdict(list)
    cross = Counter()
    it = iter(timing)
    last = 0
    for meta,arms in schedule:
        doc,form,kind,condition,purpose,p,inputs = meta
        expected.remove(tuple(meta[:5]))
        check(sorted(x for _,x in arms)==[0,1,2])
        check(digest(p)==digest([[p[0][0],2,doc,1,1,2],1,*base.expressions(kind,form)]))
        check(inputs==[[10**6+doc*1024+i,3+(doc+7*i)%37,5+(3*doc+i)%83] for i in range(16)])
        calculated = [{1:y*z,8:x,32:y}[kind] for x,y,z in inputs]
        fp = digest(p)
        result,stamp,total = {},{},{}
        for key,arm in arms:
            k,begin,ready,start,data,pred = next(it)
            check(k==key and last<begin<=ready<=start<=data[0] and data==sorted(data))
            for r in ROLES:
                if not arm and r in ('source','service'):
                    continue
                prior = {'active':2,'missing':None,'changed':1}[condition]
                extra = {'data':inputs,'source':[prior,False]}.get(r)
                prep = peers[r]['prepare',k]
                check(prep[:2]==[fp,digest(extra)] and len(prep)==5 and prep[3] is None)
                ids[r].add(tuple(prep[2]))
            check(peers['data']['run',k]==[fp,inputs])
            use = peers['exercise']['run',k]
            check(use[:3]==[fp,digest(inputs),calculated] and use[-1] is None)
            receive,first,done = use[3:6]
            check(peers['exercise']['prepare',k][4]<=receive<=first<=done)
            last = data[-1]
            stamp[arm] = [t-start for t in data]
            total[arm] = data[-1]-begin
            label = ARMS[arm]
            ns[label+'_return'].append(data[-1]-start)
            ns[label+'_total'].append(total[arm])
            if not arm:
                check(pred is None)
                continue
            check(start<=pred[0] and pred==sorted(pred))
            check(data[1]<pred[0] if arm==1 else pred[1]<data[0])
            last = max(last,pred[-1])
            bind,forecast = peers['source']['run',k]
            event = peers['service']['run',k]
            check(bind==fp and event[:3]==[fp,digest(forecast),forecast])
            arrived,verified = event[3:]
            flushed = peers['service']['flushed',k]
            check(peers['service']['prepare',k][4]<=arrived<=verified<=flushed)
            kinds,roles,stop = forecast
            answer = roles[3]
            check(stop is False and len(kinds)==4 and len(roles)==7 and answer==kinds[2])
            check(answer in (kind,63) and (condition=='active' or answer==63))
            result[arm] = (flushed<first,flushed<receive,answer,pred[-1]-start)
            ns[label+'_estimate_lead_at_dispatch'].append(data[0]-pred[0])
            ns[label+'_estimate_lead_at_forward'].append(data[3]-pred[3])
            ns[label+'_first_minus_flush'].append(first-flushed)
            ns[label+'_confirmed'].append(pred[-1]-start)
            if kind!=1:
                twins[label,condition,fp].append((answer,purpose))

        a,b = result[1][0],result[2][0]
        cross['both' if a and b else 'data_only' if a else 'estimate_only' if b else 'neither'] += 1
        for arm in (1,2):
            label = ARMS[arm]
            hit,before,answer,elapsed = result[arm]
            ns[label+'_paired_return_change'].append(stamp[arm][-1]-stamp[0][-1])
            ns[label+'_paired_total_change'].append(total[arm]-total[0])
            for group in ('all',condition):
                stages[label+'_'+group].update(
                    n=1,under_250ms=int(elapsed<250_000_000),
                    confirmed_early=int(elapsed<min(250_000_000,stamp[0][3],stamp[arm][3])),
                    before_first=int(hit),before_data=int(before),unknown=int(answer==63),
                    function_correct=int(answer==kind),purpose_correct=int(answer==purpose),
                    timely_function=int(hit and answer==kind),timely_purpose=int(hit and answer==purpose))
    check(not expected and len(twins)==48 and all(len(ids[r])==1 for r in ROLES))
    ident = {r:next(iter(ids[r])) for r in ROLES}
    for a,b in (('source','data'),('service','exercise')):
        check(ident[a][0]==ident[b][0] and ident[a][1]!=ident[b][1])
    check(ident['source'][0]!=ident['service'][0])
    pairs = Counter()
    for (arm,cond,_),group in twins.items():
        check(len(group)==2 and len({b for a,b in group})==2)
        key = arm+'_'+cond
        pairs[key+'_n'] += 1
        pairs[key+'_same'] += group[0][0]==group[1][0]
        pairs[key+'_both'] += all(a==b for a,b in group)
    return dict(paired_jobs=60,computations=180,confirmations=120,conditions=stages,
                twins=pairs,paired_before_first=cross,ns_p50_p95_max={k:percentiles(x) for k,x in ns.items()})


if __name__=='__main__':
    print(base.json.dumps(score(Path(sys.argv[1])),sort_keys=True,indent=2))
