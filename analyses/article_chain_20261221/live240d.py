"""240D. Closed-history conditional estimates for an isolated numeric profile."""
from base64 import b64encode
from itertools import permutations
import multiprocessing as mp
import random
import sys
import zlib

import guard240
import live240 as trial
from live240 import HERE, Path, LAB, DUE, SIZES, receive, owner, token, linked, require, now
from live240 import digest, pack, observe239
from phase_request_relative_span import FIRST

PLAN = '50fd43d09d8ef1e8985d4dbce952bcbb147567616b6fa0ad6cbaf4f9dadb7556'
DEST = HERE/'records240d.zb64'
MODES = ('control','return','local')
FAULTS = ('normal','missing','conflict','expired','lost')
UNKNOWN = (63,63)
SIG = ('k','GET',0,6)


def pins():
    paths = (Path(__file__),HERE/'PLAN240D.md',HERE/'guard240.py',
             LAB/'phase_request_direct.py',LAB/'phase_request_relative_span.py')
    freeze = {p.name:digest(p) for p in paths}
    require(freeze['PLAN240D.md']==PLAN)
    return dict(base=trial.pins(),extra=freeze)


def design():
    for order in permutations(MODES):
        for size in SIZES:
            for condition in FAULTS:
                yield list(order),size,condition


def assign(j,t):
    return dict(op='bind',at=t['bind'],session='s',token=token(j),issued=t['issued'],
                until=t['until'],method=SIG[1],service=SIG[2],**owner(j//3))


def prepare(session,record):
    """No client returns, acceptance record, clock of arrival or future outcome.

    One immutable GET alias with at most two prior requests of this attempt.
    For the allowed domain a time series has no previous scale. The maximum
    fresh age is 2*GAP < FIRST. The only other time-dependent gate is freshness.
    On expiry replace the source mask by UNKNOWN. Never choose a different key.
    """
    task = observe239.job(record)
    require(not session.gap and not session.failed and session.pending is None)
    require(not session.change and task not in session.ended and 2*observe239.GAP<FIRST)
    require(all(not entry[3] for entry in session.tracker.live.values()))
    require(record['method']==SIG[1] and record['service']==SIG[2])
    if session.closed_owner.get(SIG[0])!=task:
        return None,UNKNOWN
    hist = session.histories[task]
    require(not hist.interrupted and not hist.transfer and 1<=len(hist.past)<=2)
    require(hist.run[0]==SIG[1] and hist.run[4]==0 and hist.kept.trails[0].opened<0)
    call = observe239.Call(record['token'],*SIG)
    pair, = hist.estimate(hist.last+1,[call],None)
    return hist.last,pair


def resolve(record, candidate, marker, accepted, seen, available, at, signature):
    """Local validation at the actual issue time. No inference and no service IO."""
    require(signature==SIG and record['session']=='s' and record['method']==signature[1]
            and record['service']==signature[2] and available<at)
    assigned = observe239.job(record)
    state, who, pair = 'source',assigned,UNKNOWN
    if marker is not None and observe239.job(marker)!=assigned:
        state,who = 'conflict',None
    elif marker is None:
        # Without receipts the anonymous lane has no confirmed predecessor.
        state,who = 'absent',None
    elif (record['issued']>=accepted or max(record['at'],seen)>=at or
          at>=min(record['until'],accepted+DUE,available+DUE)):
        state,who = 'late',None
    else:
        last,conditional = candidate
        if last is not None and 0<at-last<=observe239.GAP:
            pair = conditional
    return dict(session='s',token=record['token'],at=at,method=signature[1],service=signature[2],
                binding=state,main=pair[0],fixed=pair[1],task=who[0] if who else None,
                version=who[1] if who else None,attempt=who[2] if who else None)


def worker(pipe, origin):
    def tick():
        return now()-origin
    samples = {}
    for size in SIZES:
        rng = random.Random(590+size)
        samples[size] = tuple(rng.randrange(1<<24) for _ in range(size))
    pipe.send('ready')
    while True:
        job = receive(pipe)
        if job is None:
            break
        size,condition,mode = job
        numbers = samples[size]
        pipe.send('configured')
        for j in range(6):
            record,candidate = receive(pipe)
            accepted = tick()
            actual = owner(j//3)
            require(record['token']==token(j) and observe239.job(record)==observe239.job(actual))
            fault = trial.effect(condition,j)
            marker = None if fault=='missing' else owner(1-j//3) if fault=='conflict' else actual
            seen = tick()
            available = tick()
            report = dict(accepted=accepted,fields=available,
                          marker=None if marker is None else int(marker['attempt'][1:]))
            answer = received = local = None
            if mode=='return':
                pipe.send(report)
            elif mode=='local':
                issue = tick()
                local = resolve(record,candidate,marker,accepted,seen,available,issue,SIG)
                emitted = tick()
                if fault!='lost':
                    answer = local.copy()
                    require(answer['token']==record['token'])
                    received = tick()
                report.update(seen=seen,issue=issue,emitted=emitted)
            first = sorted(numbers)
            step = tick()
            if mode=='return' and pipe.poll(0):
                answer = pipe.recv()
                received = tick()
            ok = (linked(answer,j) and answer['main'].bit_count()==1 and
                  (mode!='local' or emitted<received))
            used = tick()
            applied = bool(ok and received<used<min(record['until'],accepted+DUE,available+DUE))
            second = sorted(numbers,reverse=applied)
            value = abs(second[0]-second[-1])
            require(value==first[-1]-first[0])
            finished = tick()
            ended = tick() if j%3==2 else None
            if mode=='return' and fault!='lost' and received is None:
                answer = receive(pipe)
                received = tick()
            require((answer is not None)==(mode!='control' and fault!='lost'))
            report.update(step=step,received=received,used=used,applied=applied,finish=finished,
                          ended=ended,value=value,attempt=int(actual['attempt'][1:]))
            pipe.send((report,answer,local))
    pipe.close()


def run(pipe, origin, model, size, condition, mode):
    def tick():
        return now()-origin
    session = guard240.Session('s',0,model,original=True) if mode!='control' else None
    pipe.send((size,condition,mode))
    require(receive(pipe)=='configured')
    logs = []
    for j in range(6):
        fault = trial.effect(condition,j)
        t = dict(issued=tick())
        t['until'] = t['issued']+(1 if fault=='expired' else DUE)
        t['bind'] = tick()
        record = assign(j,t)
        if session:
            session.feed(record)
        conditional = None
        if mode=='local':
            t['prep'] = tick()
            conditional = prepare(session,record)
            t['ready'] = tick()
        t['sent'] = tick()
        pipe.send((record,conditional))
        if mode=='return':
            info = receive(pipe)
            t.update(seen=tick(),**info)
            answer = trial.predict(session.feed,j,t,tick)
            t['emitted'] = tick()
            if fault!='lost':
                pipe.send(answer)
        report,copy,local = receive(pipe)
        t['ledger'] = tick()
        if mode=='return':
            require(all(t[k]==report[k] for k in info))
        t.update(report)
        require(t['attempt']==j//3)
        if session:
            if mode=='local':
                # Reproduce after execution, before advancing any history.
                answer = trial.predict(session.feed,j,t)
                require(local==answer)
            require((copy is None and fault=='lost') or copy==answer)
            t.update(state=answer['binding'],main=answer['main'],fixed=answer['fixed'],
                     bound=linked(answer,j),claimed=answer['task'] is not None)
            t['before_end'],t['after_end'] = trial.finish(session,j,t,tick)
        t['done'] = tick()
        logs.append(t)
    return logs


def capture(probe):
    stamp = pins()
    model = observe239.model()
    origin = now()
    context = mp.get_context('spawn')
    pipe, child = context.Pipe()
    proc = context.Process(target=worker,args=(child,origin))
    proc.start()
    child.close()
    triples = []
    try:
        require(receive(pipe)=='ready')
        for order,size,condition in design():
            arms = {arm:run(pipe,origin,model,size,condition,arm) for arm in order}
            triples.append(dict(size=size,condition=condition,order=order,arms=arms))
            if probe and len(triples)==len(FAULTS)*len(SIZES):
                break
        pipe.send(None)
    finally:
        pipe.close()
        proc.join(5)
        if proc.is_alive():
            proc.terminate()
            proc.join(5)
    require(proc.exitcode==0 and stamp==pins())
    return dict(pins=stamp,triples=triples,python=list(sys.version_info[:3]))


if __name__ == '__main__':
    require(sys.argv[1:] in (['--probe'],['--write']))
    if sys.argv[1]=='--probe':
        data = capture(True)
        print('probe',len(data['triples']),'triples, no file')
    else:
        require(not DEST.exists())
        blob = b64encode(zlib.compress(pack(capture(False)),9))+b'\n'
        with DEST.open('xb') as f:
            f.write(blob)
        print('sha256',digest(DEST))
