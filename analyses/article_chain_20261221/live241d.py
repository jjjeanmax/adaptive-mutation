"""Direct worker observation before copying a local entry. Numeric arrays only."""
from base64 import b64encode
from itertools import permutations
import multiprocessing as mp
import random
import sys
import zlib

import live241c as prev
from live241c import HERE, Path, DUE, receive, owner, token, require, now, digest, pack, observe239
from live241c import observe241, seat, seal, summary, alias, REPEATS

PLAN = '8780af6078d1f538db699e37c4d1c6568ae5764ac99cebfae859eecc40b53348'
DEST = HERE/'records241d.zb64'
MODES = (*prev.MODES,'direct')
ORDERS = tuple(permutations(MODES))
CONDITIONS = (*prev.CONDITIONS,'source_error')


def pins():
    paths = (Path(__file__),HERE/'PLAN241D.md',HERE/'live241c.py')
    freeze = {p.name:digest(p) for p in paths}
    require(freeze['PLAN241D.md']==PLAN)
    return dict(base=prev.pins(),extra=freeze)


def design(reps):
    schedule = [(i,stage,case) for i in range(reps)
                for case in CONDITIONS for stage in (0,1)]
    random.Random(2410041).shuffle(schedule)
    return schedule


def bind(j,t):
    return dict(op='bind',session='s',at=t['bind'],issued=t['issued'],until=t['issued']+DUE,
                token=token(j),method='GET',service=0,**owner(prev.intended(j)))


def local_answer(s,record,j,t,tick=None):
    s.feed(dict(record,at=t['accepted']))
    if t['intake'] is not None:
        s.feed(dict(op='accept',session='s',token=token(j),at=t['local_seen'],
                    issued=t['accepted'],until=t['accepted']+DUE,method='GET',service=0,
                    **owner(t['intake'])))
    slot,generation = t['source']
    s.feed(dict(op='work',session='s',token=token(j),at=t['local_seen'],issued=t['entered'],
                until=t['entered']+DUE,method='GET',service=0,before=t['before'],kind=6,
                slot=f'w{slot}',generation=generation))
    if tick:
        t['local_issue'] = tick()
    call = dict(token=token(j),method='GET',service=0,before=t['before'],kind=6,
                available=t['fields'])
    answer, = s.feed(dict(op='issue',session='s',at=t['local_issue'],calls=[call],
                          receipts=[],change=None))
    return answer


def view(fault,actual,jobs):
    """The original slot pointer and its transmitted copy can fail separately."""
    source = 0 if fault=='source_error' else actual
    entry = (source,jobs[source][0])
    intake = jobs[source][1]
    copy = entry
    if fault in ('missing_accept','missing_both','old_seat','redirect_missing'):
        intake = None
    if fault in ('missing_work','missing_both'):
        copy = None
    if fault=='old_seat':
        copy = (source,jobs[source][0]-1)
    if fault in ('common_pair','common_all'):
        intake = jobs[0][1]
    if fault=='common_all':
        copy = (0,jobs[0][0])
    return entry,intake,copy


def apply(mode,answer,j,position,jobs,source,work,read,deadline,amount,cells,tick):
    slot,generation = source
    live = jobs[slot]
    ok = (answer is not None and answer['binding']=='source' and
          answer['session']=='s' and answer['token']==token(j) and
          answer['main'].bit_count()==1 and live[0]==generation and
          observe239.job(answer)==observe239.job(owner(live[1])) and
          (mode!='local' or work==source))
    used = tick()
    if ok and read<used<deadline:
        cells[position] += amount
    return used,tick(),cells[position],live


def worker(pipe, origin, reps):
    def tick():
        return now()-origin
    model = observe239.model()
    rng = random.Random(2410032)
    numbers = tuple(rng.randrange(1<<24) for _ in range(8192))
    arrays = (numbers,tuple(list(numbers)))
    require(arrays[0] is not arrays[1])
    physical = {id(a):slot for slot,a in enumerate(arrays)}
    pipe.send('ready')
    for i,stage,case in design(reps):
        jobs = {}
        observer = observe241.Session('s',0,model,original=True)
        def register(slot,who):
            prior = jobs.get(slot)
            generation = 1 if prior is None else prior[0]+1
            jobs[slot] = (generation,who)
            row = (slot,generation,who,tick(),tick())
            seat(observer,row)
            pipe.send(row)
        register(0,0)
        register(1,1)
        for j in range(5+stage):
            if j==4:
                end = tick()
                register(0,2)
            fault = case if j==4+stage else 'normal'
            # Choose the array and reserve it before receiving sender intent.
            actual = int(2<=j<4 or fault in CONDITIONS[5:])
            array = arrays[actual]
            reserved = tick()
            record = receive(pipe)
            accepted = tick()
            require(record['token']==token(j))
            entered = tick()
            source,intake,copy = view(fault,actual,jobs)
            event = dict(accepted=accepted,entered=entered,intake=intake,work=copy,
                         before=alias(j),fields=tick())
            local = dict(source=source,local_seen=tick())
            frame = {**event,**local}
            answer = local_answer(observer,record,j,frame,tick)
            local.update(local_issue=frame['local_issue'],emit_direct=tick())
            local['seal'] = seal(answer)
            local['read'] = tick()
            pipe.send(event)
            values = sorted(array)
            amount = values[-1]-values[0]
            poll = tick()
            envelope = pipe.recv() if pipe.poll(0) else None
            read = tick() if envelope is not None else None
            cells = [0]*3
            actions = {}
            for mode in ORDERS[i%6]:
                response = answer if mode=='direct' else (
                    None if envelope is None else envelope['answers'][mode])
                receipt = local['read'] if mode=='direct' else read
                actions[mode] = apply(mode,response,j,MODES.index(mode),jobs,source,copy,
                                      receipt,record['until'],amount,cells,tick)
            finished = tick()
            if envelope is None:
                envelope = receive(pipe)
                read = tick()
            # Independently identify the physical array used to produce this result.
            actual_slot = physical[id(array)]
            generation,who = jobs[actual_slot]
            local['closed_direct'] = tick()
            actual_row = dict(slot=actual_slot,generation=generation,who=who,poll=poll,
                              read=read,actions=actions,finish=finished,amount=amount,
                              reserved=reserved,old_end=end if j==4 else None)
            gap = prev.close({'direct':observer},j,dict(closed=local['closed_direct'],
                             before=event['before']),actual_row)['direct']
            pipe.send((actual_row,local,answer,envelope['seal'],gap))
        pipe.send(tick())
    pipe.close()


def run(pipe, origin, model, stage, order):
    def tick():
        return now()-origin
    observer = prev.sessions(model)
    registrations = []
    calls = []
    for j in range(5+stage):
        if j in (0,4):
            for _ in range(2 if j==0 else 1):
                registration = (*receive(pipe),tick())
                registrations.append(registration)
                seat(observer['local'],(*registration[:4],registration[5]))
        t = dict(issued=tick())
        t['bind'] = tick()
        record = bind(j,t)
        for obs in observer.values():
            obs.feed(record)
        pipe.send(record)
        event = receive(pipe)
        t.update(seen=tick(),**event)
        answers = prev.forecast(observer,j,t,order,tick)
        digest_pair = seal(answers)
        t['sealed'] = tick()
        pipe.send(dict(answers=answers,seal=digest_pair))
        truth,local,answer,confirmed,gap = receive(pipe)
        require(confirmed==digest_pair and local['seal']==seal(answer))
        t['closed'] = tick()
        gaps = prev.close(observer,j,t,truth)
        gaps['direct'] = gap
        calls.append(dict(inputs=t,local=local,seal=digest_pair,
                          masks=summary(dict(answers,direct=answer)),actual=truth,gaps=gaps))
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
            order = prev.MODES if i%2==0 else prev.MODES[::-1]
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
