"""Numeric execution by a separate local registrar. No network or phase labels."""
from base64 import b64encode
from hashlib import sha256
import multiprocessing as mp
import random
import sys
import zlib

import guard240
import observe241
import live240
from live240 import HERE, Path, DUE, receive, owner, token, require, now, digest, pack, observe239

PLAN = 'b27871a2c428b52361862fe41b3a9985886ef5691f9cd97dfd6aa91b4ee2eecc'
DEST = HERE/'records241c.zb64'
MODES = ('old','local')
CONDITIONS = ('normal','missing_accept','missing_work','missing_both','old_seat',
              'redirect','redirect_missing','common_pair','common_all')
REPEATS = 12
LEASE = 10_000_000_000


def pins():
    paths = (Path(__file__),HERE/'PLAN241C.md',HERE/'guard240.py',HERE/'observe241.py')
    freeze = {p.name:digest(p) for p in paths}
    require(freeze['PLAN241C.md']==PLAN)
    return dict(base=live240.pins(),extra=freeze)


def design(reps):
    schedule = [(i,stage,case) for i in range(reps)
                for case in CONDITIONS for stage in (0,1)]
    random.Random(2410031).shuffle(schedule)
    return schedule


def intended(j):
    return 0 if j<2 else 1 if j<4 else 2


def alias(j):
    return 'h' if 2<=j<4 else 'k'


def worker(pipe, origin, reps):
    """The coordinator never transmits the requested owner to this process."""
    def tick():
        return now()-origin
    rng = random.Random(2410032)
    numbers = tuple(rng.randrange(1<<24) for _ in range(8192))
    arrays = (numbers,tuple(list(numbers)))
    pipe.send('ready')
    for _,stage,case in design(reps):
        jobs = {}
        def register(slot,who):
            prior = jobs.get(slot)
            generation = 1 if prior is None else prior[0]+1
            jobs[slot] = (generation,who)
            pipe.send((slot,generation,who,tick()))
        register(0,0)
        register(1,1)
        for j in range(5+stage):
            if j==4:
                end = tick()
                register(0,2)
            require(receive(pipe)==token(j))
            accepted = tick()
            fault = case if j==4+stage else 'normal'
            # The actual work queue is selected here, not from a dispatch label.
            slot = int(2<=j<4 or fault in CONDITIONS[5:])
            generation,who = jobs[slot]
            entered = tick()
            intake = who
            local = (slot,generation)
            if fault in ('missing_accept','missing_both','old_seat','redirect_missing'):
                intake = None
            if fault in ('missing_work','missing_both'):
                local = None
            if fault=='old_seat':
                local = (slot,generation-1)
            if fault in ('common_pair','common_all'):
                intake = jobs[0][1]
            if fault=='common_all':
                local = (0,jobs[0][0])
            event = dict(accepted=accepted,entered=entered,intake=intake,work=local,
                         before=alias(j),fields=tick())
            pipe.send(event)
            # Execute on the array of the actually occupied seat. Both inputs
            # are identical by value so no marker encodes its expected owner.
            values = sorted(arrays[slot])
            poll = tick()
            envelope = pipe.recv() if pipe.poll(0) else None
            read = tick() if envelope is not None else None
            actions = {}
            cells = [0,0]
            for k,mode in enumerate(MODES):
                answer = None if envelope is None else envelope['answers'][mode]
                allowed = (answer is not None and answer['binding']=='source' and
                           answer['token']==token(j) and answer['main'].bit_count()==1 and
                           observe239.job(answer)==observe239.job(owner(jobs[slot][1])))
                used = tick()
                applied = bool(allowed and read<used<envelope['deadline'])
                if applied:
                    cells[k] += values[-1]-values[0]
                actions[mode] = (used,tick(),cells[k])
            finished = tick()
            if envelope is None:
                envelope = receive(pipe)
                read = tick()
            # These facts are not available to the estimator until forecasts are sealed.
            pipe.send(dict(slot=slot,generation=generation,who=who,poll=poll,read=read,
                           actions=actions,finish=finished,amount=values[-1]-values[0],
                           old_end=end if j==4 else None,seal=envelope['seal']))
        pipe.send(tick())
    pipe.close()


def sessions(model):
    return {'old':guard240.Session('s',0,model,original=True),
            'local':observe241.Session('s',0,model,original=True)}


def seat(session,registration):
    slot,generation,who,issued,at = registration
    session.feed(dict(op='seat',session='s',slot=f'w{slot}',generation=generation,
                      issued=issued,at=at,until=issued+LEASE,**owner(who)))


def dispatch(s,j,t):
    who = owner(intended(j))
    for obs in s.values():
        obs.feed(dict(op='bind',session='s',at=t['bind'],issued=t['issued'],
                      until=t['issued']+DUE,token=token(j),method='GET',service=0,**who))


def forecast(s,j,t,order,tick=None):
    if t['intake'] is not None:
        for obs in s.values():
            obs.feed(dict(op='accept',session='s',token=token(j),at=t['seen'],
                          issued=t['accepted'],until=t['accepted']+DUE,
                          method='GET',service=0,**owner(t['intake'])))
    if t['work'] is not None:
        slot,generation = t['work']
        s['local'].feed(dict(op='work',session='s',token=token(j),at=t['seen'],
                             issued=t['entered'],until=t['entered']+DUE,
                             method='GET',service=0,before=t['before'],kind=6,
                             slot=f'w{slot}',generation=generation))
    if tick:
        t['issue'] = tick()
    call = dict(token=token(j),method='GET',service=0,before=t['before'],kind=6,
                available=t['fields'])
    answers = {}
    for mode in order:
        answer, = s[mode].feed(dict(session='s',op='issue',calls=[call],at=t['issue'],
                                    receipts=[],change=None))
        answers[mode] = answer
        if tick:
            t['emit_'+mode] = tick()
    return answers


def close(s,j,t,truth):
    result = dict(token=token(j),before=t['before'],after=t['before'],status=200,
                  joined=False,witness=None,**owner(truth['who']))
    for session in s.values():
        session.feed(dict(op='close',session='s',at=t['closed'],results=[result]))
    return {k:int(obs.gap) for k,obs in s.items()}


def seal(answers):
    return sha256(pack(answers)).hexdigest()


def summary(answers):
    return {k:[a['binding'],None if a['task'] is None else int(a['attempt'][1:]),
               a['main'],a['fixed']] for k,a in answers.items()}


def run(pipe, origin, model, stage, order):
    def tick():
        return now()-origin
    observer = sessions(model)
    registrations = []
    calls = []
    for j in range(5+stage):
        if j in (0,4):
            for _ in range(2 if j==0 else 1):
                registration = (*receive(pipe),tick())
                registrations.append(registration)
                seat(observer['local'],registration)
        t = dict(issued=tick())
        t['bind'] = tick()
        dispatch(observer,j,t)
        pipe.send(token(j))
        event = receive(pipe)
        t.update(seen=tick(),**event)
        answers = forecast(observer,j,t,order,tick)
        digest_pair = seal(answers)
        t['sealed'] = tick()
        pipe.send(dict(answers=answers,seal=digest_pair,deadline=t['issued']+DUE))
        truth = receive(pipe)
        require(truth.pop('seal')==digest_pair)
        t['closed'] = tick()
        gaps = close(observer,j,t,truth)
        calls.append(dict(inputs=t,seal=digest_pair,masks=summary(answers),actual=truth,gaps=gaps))
    return dict(seats=registrations,records=calls,end=receive(pipe))


def capture(repeats):
    stamp = pins()
    model = observe239.model()
    origin = now()
    context = mp.get_context('spawn')
    pipe, child = context.Pipe()
    proc = context.Process(target=worker,args=(child,origin,repeats))
    proc.start()
    child.close()
    runs = []
    try:
        require(receive(pipe)=='ready')
        for i,stage,case in design(repeats):
            order = MODES if i%2==0 else MODES[::-1]
            data = run(pipe,origin,model,stage,order)
            runs.append(dict(stage=stage,case=case,order=order,**data))
    finally:
        pipe.close()
        proc.join(5)
        if proc.is_alive():
            proc.terminate()
            proc.join(5)
    require(proc.exitcode==0 and stamp==pins())
    return dict(pins=stamp,runs=runs,python=list(sys.version_info[:3]))


if __name__ == '__main__':
    require(sys.argv[1:] in (['--probe'],['--write']))
    if sys.argv[1]=='--probe':
        data = capture(1)
        print('probe',len(data['runs']),'sessions, no file')
    else:
        require(not DEST.exists())
        blob = b64encode(zlib.compress(pack(capture(REPEATS)),9))+b'\n'
        with DEST.open('xb') as f:
            f.write(blob)
        print('sha256',digest(DEST))
