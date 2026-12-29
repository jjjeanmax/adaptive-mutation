"""Two local numerical jobs read the same eight measurements from one file.

Scheduled data changes and task wakes are real thread events. Nothing is sent
over the network. The checking procedure is separate from the generator.
"""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
from queue import Queue
from random import Random
from struct import Struct
import sys
from tempfile import TemporaryDirectory
from threading import Event, Timer
from time import perf_counter_ns as now
from uuid import uuid4

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import numeric308
from inputs308 import Dispatch
from phase_release_scope import Binding, Permit, Part, infer, protect_routine

FILES = ('PLAN310.md','capture310.py','oracle310.py','trained308.json','numeric308.py',
         '../../experiments/article2-attack-state-lab-v02/phase_release_scope.py')
FLAT = Struct('<8q')
MS = 10**6


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def pins():
    return {f:sha(HERE/f) for f in FILES}


def check(condition):
    if not condition:
        raise ValueError('invalid numerical trial')


def recipes(rng,copy):
    # Both first fragments carry mixtures of the four adjacent sums.
    # All fragments have four rows. Hide order and signs in two independent
    # changes of basis. Operands are signed one-based element addresses.
    halves = []
    for side in range(2):
        ops = [[k,k+1 if not side or not copy else -(k+1)] for k in (1,3,5,7)]
        for _ in range(5):
            i,j = rng.sample(range(4),2)
            sign = rng.choice((-1,1))
            ops[i] = ops[i] + [sign*t for t in ops[j]]
        rng.shuffle(ops)
        halves.append(tuple(tuple(a) for a in ops))
    return tuple(halves)


def compile_part(ops):
    return tuple(tuple(tokens.count(k)-tokens.count(-k) for k in range(1,9)) for tokens in ops)


def compute(ops,src):
    return [sum(src[i-1] if i>0 else -src[-i-1] for i in terms) for terms in ops]


def deliver(recipe,src):
    return FLAT.pack(*(compute(recipe[0],src)+compute(recipe[1],src)))


def receiver(inbox):
    got = {}
    while len(got)<2:
        key,packet = inbox.get(timeout=5)
        received = now()
        check(key not in got)
        got[key] = (received, list(FLAT.unpack(packet)))
    return got


def measure_probes(recipe,src,observed,permit):
    # Only after the actual run. Repeat with artificial integer inputs.
    def send(values):
        return list(FLAT.unpack(deliver(recipe,values)))

    singles,swaps = [],[]
    for i in range(8):
        x = list(src)
        x[i] += 1
        singles.append(send(x))
        if i%2==0:
            x[i+1] -= 1
            swaps.append(send(x))
    return dict(original=list(src),observed=observed,zero=send([0]*8),
                perturbed=singles,swaps=swaps,copy_permit=permit)


def job(plan, directory, notice, timer, inbox, started, predictor, origin):
    lane = Dispatch()
    binding,recipe,permit,on_notice = plan
    t0 = now()
    file = (directory/'catalog').read_bytes().decode('ascii')
    t1 = now()
    lane.observe(t1,t0,0,200)
    # The source supplies a fixed expression, not measurements or the checker's probe results.
    t2 = now()
    parts = tuple(Part(binding,j,compile_part(ops)) for j,ops in enumerate(recipe))
    permission = Permit(binding,permit)
    decision = infer(binding,parts,permission,current=binding,complete=True)
    ready = now()
    # Both event sources are shared. An early timer may win before the notice.
    # Only the subscribed source can resume this invocation.
    event = notice if on_notice else timer
    started.set()
    check(event.wait(5))
    awake = now()
    seen = notice.is_set()
    source = 'notification' if event is notice else 'timer'
    # Take a fresh view at the actual entry. Never use an expired calculation.
    t3 = now()
    active = decision if ready < t3 < t2+250*MS else type(decision)()
    code,confidence = predictor.predict(lane.vector(t3,0))
    guarded = protect_routine(code,active)
    accepted = now()
    # No sleep or remote wait for a later estimate before the read.
    if not t3 < accepted < t2+250*MS:
        active = type(decision)()
        guarded = 63
    begin = now()
    buf = (directory/file).read_bytes()
    end = now()
    numbers = FLAT.unpack(buf)
    packet = deliver(recipe,numbers)
    finished = now()
    inbox.put((binding,packet))
    return dict(binding=list(binding),parts=[x.rows for x in parts],file=file,
                fingerprint=sha256(buf).hexdigest(),bytes=[len(buf),len(packet)],
                notification=seen,trigger=source,
                times=[t-origin for t in (t0,t1,t2,ready,awake,t3,accepted,begin,end,finished)],
                prediction=list(active),primary=[code,confidence],mask=guarded)


def one(pool,folder,predictor,rng,block,order,case):
    permit,wake = case
    # The owner selects permissions separately from the numerical expression.
    # Within each pair, the two task identities are fresh, the version and
    # recipient coincide, and the permission is identical.
    def token():
        return uuid4().int%((1<<62)-1)+1
    sid,v,recipient = token(),token(),token()
    path = folder/'record'
    numbers = tuple(rng.randint(-25000,25000) for _ in range(8))
    path.write_bytes(FLAT.pack(*numbers))
    plans = [(Binding(sid,1,token(),v,recipient),recipes(rng,bool(i)),permit,wake[i])
             for i in range(2)]
    rng.shuffle(plans)
    notice,timer = Event(),Event()
    inbox = Queue()
    ready = [Event(),Event()]
    recipient_job = pool.submit(receiver,inbox)
    origin = now()
    running = [pool.submit(job,p,folder,notice,timer,inbox,e,predictor,origin)
               for p,e in zip(plans,ready,strict=True)]
    check(all(e.wait(5) for e in ready))
    # Notification releases its own waiters. The independent timer expires
    # without needing the notification. Delays overlap the 308B range.
    planned = rng.choice((3,4,5,6,8,10))
    import time
    due = now()+planned*MS
    due_timer = due + rng.randint(600,1500)*1000
    ticks = []
    def release():
        ticks.append(now())
        timer.set()
    alarm = Timer(max(0,(due_timer-now())/1e9),release)
    alarm.start()
    time.sleep(max(0,(due-now())/1e9))
    sent = now()
    notice.set()
    alarm.join(5)
    tick, = ticks
    got = recipient_job.result(timeout=5)
    result = []
    for future,plan in zip(running,plans,strict=True):
        row = future.result(timeout=5)
        key,recipe,permit,_ = plan
        receipt,observed = got[key]
        row.update(block=block,order=order,pause=planned,
                   sent=sent-origin,tick=tick-origin,received=receipt-origin,
                   evidence=measure_probes(recipe,numbers,observed,permit))
        result.append(row)
    return result


def run():
    model = numeric308.load()[1]
    rng = Random(310029)
    records = []
    with TemporaryDirectory() as d, ThreadPoolExecutor(4) as pool:
        folder = Path(d)
        (folder/'catalog').write_bytes(b'record')
        for b in range(32):
            variants = [(False,False),(False,True),(True,False),(True,True)]
            # Every trigger combination gets 16 permitted copies and 16 restrictions.
            cases = [((k+b)%2==1,w) for k,w in enumerate(variants)]
            rng.shuffle(cases)
            for i,case in enumerate(cases):
                records += one(pool,folder,model,rng,b,i,case)
    return dict(inputs=pins(),records=records)


if __name__=='__main__':
    dest = HERE/'records310.json'
    check(not dest.exists())
    payload = json.dumps(run(),sort_keys=True,separators=(',',':'))+'\n'
    with dest.open('xb') as f:
        f.write(payload.encode('ascii'))
    print('sealed',sha(dest))
