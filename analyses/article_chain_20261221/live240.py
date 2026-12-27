"""Two local processes and no network. Run live240.py --probe before --write."""
from base64 import b64encode
from hashlib import sha256
import json
import multiprocessing as mp
from pathlib import Path
import random
import sys
from time import perf_counter_ns as now
import zlib

import observe239
import observe240 as reader
from observe239 import HERE, LAB, require

PLAN = 'c001c9b1b4e1bcb17e7d435742914b468ad906f0a934320374e7b62d1db1bd0b'
DEST = HERE/'records240.zb64'
DUE = 250_000_000
SIZES = (256,16384)
CONDITIONS = ('normal','missing','conflict','lost')
REPEATS = 12


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()


def pins():
    paths = [Path(__file__),HERE/'observe240.py',HERE/'observe239.py',HERE/'PLAN240B.md',
             HERE/'model222.json',LAB/'phase_request_attempt_history.py']
    result = {p.name:digest(p) for p in paths}
    require(result['PLAN240B.md']==PLAN)
    return result


def pack(data):
    return (json.dumps(data,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def design(reps):
    for rep in range(reps):
        for size in SIZES:
            for condition in CONDITIONS:
                first = rep%2
                yield rep,size,condition,(first,1-first)


def owner(attempt):
    return dict(task='t',version=1,attempt=f'a{attempt}')


def token(j):
    return f'c{j}'


def effect(condition,j):
    return 'normal' if j%3==1 else condition


def linked(answer,j):
    if answer is None:
        return False
    expected = dict(session='s',token=token(j),method='GET',service=0,binding='source',
                    **owner(j//3))
    return all(answer[k]==value for k,value in expected.items())


def receive(pipe):
    if not pipe.poll(15):
        raise TimeoutError('no local completion')
    return pipe.recv()


def worker(pipe, origin):
    """No waiting for a prediction between fields becoming available and finish."""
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
        size,condition,live = job
        numbers = samples[size]
        pipe.send('configured')
        for j in range(6):
            sent, label, until = receive(pipe)
            accepted = tick()
            # Execute only a locally registered attempt. The observation
            # fault below affects its copy to the observer, never this ledger.
            actual = owner(j//3)
            require(sent==token(j) and label==actual)
            fault = effect(condition,j)
            marker = None if fault=='missing' else owner(1-j//3) if fault=='conflict' else actual
            available = tick()
            pipe.send((accepted,available,marker))
            part = sorted(numbers)
            poll = tick()
            answer = pipe.recv() if pipe.poll(0) else None
            received = tick() if answer is not None else None
            ok = (linked(answer,j) and answer['main'].bit_count()==1)
            used = tick()
            applied = bool(ok and received<used<min(until,accepted+DUE,available+DUE))
            # The two choices change sort direction, preserving the range.
            other = sorted(numbers,reverse=applied)
            check = abs(other[0]-other[-1])
            require(check==part[-1]-part[0])
            finished = tick()
            ended = tick() if j%3==2 else None
            # Drain anything late only after the actual operation has finished.
            if live and fault!='lost' and received is None:
                answer = receive(pipe)
                received = tick()
            require((answer is not None)==bool(live and fault!='lost'))
            pipe.send((poll,received,used,applied,finished,ended,check,answer,actual))
    pipe.close()


def start(feed,j,t):
    meta = dict(session='s',token=token(j),method='GET',service=0,**owner(j//3))
    feed(dict(op='bind',at=t['bind'],issued=t['issued'],until=t['issued']+DUE,**meta))


def predict(feed,j,t,now_at=None):
    if t['marker'] is not None:
        key = owner(t['marker'])
        feed(dict(op='accept',session='s',at=t['seen'],issued=t['accepted'],
                  until=t['accepted']+DUE,token=token(j),method='GET',service=0,**key))
    if now_at:
        t['issue'] = now_at()
    call = dict(token=token(j),before='k',method='GET',service=0,kind=6,available=t['fields'])
    answer, = feed(dict(op='issue',session='s',at=t['issue'],calls=[call],receipts=[],change=None))
    return answer


def finish(session,j,t,now_at=None):
    who = owner(j//3)
    key = ('t',1,who['attempt'])
    before = after = None
    if t['ended'] is not None:
        if now_at:
            t['end_seen'] = now_at()
        before = session.active(key,token(j),t['end_seen'])
        session.feed(dict(op='end',session='s',at=t['end_seen'],ended=t['ended'],**who))
        after = session.active(key,token(j),t['end_seen'])
    result = dict(token=token(j),before='k',after='k',status=200,witness=None,joined=False,
                  **owner(t['attempt']))
    if now_at:
        t['close'] = now_at()
    session.feed(dict(op='close',session='s',at=t['close'],results=[result]))
    return before,after


def run(pipe, origin, model, size, condition, live):
    def tick():
        return now()-origin
    session = reader.Session('s',0,model,original=True) if live else None
    pipe.send((size,condition,live))
    require(receive(pipe)=='configured')
    logs = []
    for j in range(6):
        fault = effect(condition,j)
        t = dict(issued=tick())
        if live:
            t['bind'] = tick()
            start(session.feed,j,t)
        t['sent'] = tick()
        pipe.send((token(j),owner(j//3),t['issued']+DUE))
        accepted,fields,marker = receive(pipe)
        t.update(seen=tick(),accepted=accepted,fields=fields,
                 marker=None if marker is None else int(marker['attempt'][1:]))
        require(marker is None or marker==owner(t['marker']))
        if live:
            answer = predict(session.feed,j,t,tick)
            t['emitted'] = tick()
            if fault!='lost':
                pipe.send(answer)
        poll,received,used,applied,finished,ended,value,copy,registered = receive(pipe)
        require(registered==owner(j//3))
        t.update(ledger=tick(),poll=poll,received=received,used=used,applied=applied,
                 finish=finished,ended=ended,value=value,attempt=int(registered['attempt'][1:]))
        if live:
            require((copy is None and fault=='lost') or copy==answer)
            t.update(state=answer['binding'],main=answer['main'],fixed=answer['fixed'],
                     bound=linked(answer,j),claimed=answer['task'] is not None)
            t['before_end'],t['after_end'] = finish(session,j,t,tick)
        logs.append(t)
    return logs


def capture(reps):
    stamp = pins()
    model = observe239.model()
    origin = now()
    context = mp.get_context('spawn')
    pipe, child = context.Pipe()
    proc = context.Process(target=worker,args=(child,origin))
    proc.start()
    child.close()
    pairs = []
    try:
        require(receive(pipe)=='ready')
        for rep,size,condition,order in design(reps):
            trials = {str(arm):run(pipe,origin,model,size,condition,arm) for arm in order}
            pairs.append(dict(rep=rep,size=size,condition=condition,order=list(order),trials=trials))
        pipe.send(None)
    finally:
        pipe.close()
        proc.join(5)
        if proc.is_alive():
            proc.terminate()
            proc.join(5)
    require(proc.exitcode==0 and stamp==pins())
    return dict(pins=stamp,pairs=pairs,python=list(sys.version_info[:3]),repeats=reps)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--probe'],['--write']))
    if sys.argv[1]=='--probe':
        data = capture(1)
        print('probe',len(data['pairs']),'paired sessions, no file')
    else:
        require(not DEST.exists())
        blob = b64encode(zlib.compress(pack(capture(REPEATS)),9))+b'\n'
        with DEST.open('xb') as f:
            f.write(blob)
        print('sha256',digest(DEST))
