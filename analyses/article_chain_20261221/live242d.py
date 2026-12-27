"""Paired executor-local observation and copied observation on numerical arrays."""
from base64 import b64encode
from dataclasses import dataclass
import random
import sys
import zlib

import live242b as b
from live242b import f, d, HERE, Path, DUE, require, now, digest, pack, observe239, observe242
from phase_request_worker_instance import WorkerInstance

DEST = HERE/'records242d.zb64'
PLAN = '3a0d805a299a1a17e5e3c2491fb9d0e2a79fd9bfcac239d989658adb314f8167'
EXTRA = ('misregistered_intent','misregistered','misregistered_close')
CASES = (*b.CASES,*EXTRA)
MODES = ('copy','worker')
REPEATS = 6


def pins():
    extra = {p.name:digest(p) for p in (Path(__file__),HERE/'PLAN242D.md',HERE/'live242b.py',
                                        observe239.LAB/'phase_request_worker_instance.py')}
    require(extra['PLAN242D.md']==PLAN)
    return dict(base=b.pins(),extra=extra)


def design(reps):
    schedule = [(i,k,c) for i in range(reps) for c in CASES for k in (0,1)]
    random.Random(242004).shuffle(schedule)
    return schedule


def start(model):
    return {m:observe242.Session('s',0,model,original=True) for m in MODES}


@dataclass(frozen=True,eq=False)
class Runner:
    worker: WorkerInstance
    frame: object
    number: int
    operand: tuple
    stamps: list


def sort_call(a):
    values = sorted(a)
    return a,values[-1]-values[0]


def current_call(a):
    return a,a[17]+a[23]


def audit(ledger,caller,active,receipt,current=False):
    a,value = receipt
    physical = ledger[caller]
    require(caller in active and a is physical.numbers)
    owners = [ledger[w].who for w in active if ledger[w].numbers is a]
    require(all(ledger[w].numbers==a for w in active))
    require(value==(sum(a[i] for i in (17,23)) if current else max(a)-min(a)))
    return dict(slot=physical.slot,generation=physical.generation,
                who=physical.who,amount=value,owners=owners)


def run(model,numbers,stage,case,i,tick):
    observers = start(model)
    copy = observers['copy']
    priority = MODES if i%2==0 else MODES[::-1]
    order = MODES if (i//2+i)%2==0 else MODES[::-1]
    opened = [None,None]
    ledger,jobs,seats,rows = {},{},[],[]
    pool = []
    completion = {}

    def address(array):
        if not any(array is a for a in pool):
            pool.append(array)
        return next(n for n,a in enumerate(pool) if array is a)

    def register(slot,actual,hidden=False):
        old = opened[slot]
        gen = 1 if old is None else jobs[slot][0]+1
        array = (old.operand if gen==3 else
                 opened[1].operand if actual==2 and case.startswith('shared')
                 else tuple(list(numbers)))
        physical = f.Allocation(slot,gen,actual,array)
        # Registration is corrupted before either observer opens the seat.
        label = 5-actual if case in EXTRA and actual in (2,3) else actual
        params = {}
        frame = None
        if not hidden:
            jobs[slot] = (gen,label)
            seat = (slot,gen,label,tick(),tick())
            for s in observers.values():
                d.seat(s,seat)
            params = dict(slot='w'+str(slot),generation=gen)
            stamp = tick()
            frame = copy.open_frame(**params,operand=array,at=stamp)
        local = []
        def clock():
            t = tick()
            local.append(t)
            return t
        worker = WorkerInstance(observers['worker'],array,clock,**params)
        if not hidden:
            seats.append((*seat,stamp,local[0],address(array)))
        runner = Runner(worker,frame,None if hidden else label,array,local)
        ledger[worker] = physical
        completion[worker] = label if case=='misregistered_close' else actual
        opened[slot] = runner

    register(0,0)
    register(1,1)
    for j in range(5+stage):
        if j==4:
            old_end = tick()
            previous = opened[0]
            register(0,2)
            if case in EXTRA:
                register(1,3)
        fault = case if j==4+stage else 'normal'
        remapped = ('source_error' if fault in ('shared_error','swap','common_fault') else fault)
        index = int(2<=j<4 or remapped in d.CONDITIONS[5:] or
                    j>=4 and case in ('misregistered','misregistered_close'))
        initial = tuple(o.worker for o in opened)
        runner = opened[index]
        work = runner.worker
        reserved = tick()
        t = dict(issued=tick(),bind=tick())
        record = d.bind(j,t)
        t.update(accepted=tick(),entered=tick())
        source,intake,_ = d.view(remapped,index,jobs)
        t.update(source=source,intake=intake,before=d.alias(j),fields=tick())
        predictions,answers = {},{}

        def issue(mode,entry):
            entry['local_seen'] = tick()
            params = {**t,**entry}
            r = d.local_answer(observers[mode],record,j,params,tick)
            entry.update(local_issue=params['local_issue'],emit=tick(),seal=d.seal(r),read=tick())
            predictions[mode] = entry
            answers[mode] = r

        def copied():
            p = {}
            if fault!='missing_frame':
                shown = (previous if fault=='old_frame' else
                         opened[0] if fault=='common_fault' else runner)
                p.update(frame=shown.number,array=address(shown.operand),observed=tick())
                copy.observe(token=d.token(j),frame=shown.frame,operand=shown.operand,at=p['observed'])
            issue('copy',p)

        def observed(stamp):
            issue('worker',dict(entry=runner.number,observed=stamp))
            if priority[1]=='copy':
                copied()

        if priority[0]=='copy':
            copied()
        first = work.execute(d.token(j),observed,sort_call)
        done = tick()
        retired = None
        if fault in ('reopen','hidden'):
            retired = tick()
            require(copy.retire(runner.frame,at=retired))
            require(work.retire())
            retired = (retired,runner.stamps[-1])
            register(0,3,fault=='hidden')
        current = opened[index]
        active = current.worker
        second = active.current(current_call)
        fresh = tick()
        shown = opened[0] if fault=='common_fault' else current
        actions,cells = {},dict.fromkeys(MODES,0)
        def effect(a):
            cells['worker'] += first[1]
        for mode in order:
            read = predictions[mode]['read']
            if mode=='worker':
                status = active.apply(d.token(j),read,record['until'],effect)
                require(status.applied==bool(cells[mode]))
                actions[mode] = (*status[:4],cells[mode])
            else:
                check_at = tick()
                permit = copy.usable(token=d.token(j),frame=shown.frame,
                                     operand=shown.operand,at=check_at)
                at = tick()
                if permit and read<at<record['until']:
                    cells[mode] += first[1]
                actions[mode] = (check_at,permit,at,tick(),cells[mode])
        finish = tick()
        at_issue = audit(ledger,work,initial,first)
        at_use = audit(ledger,active,tuple(o.worker for o in opened),second,True)
        feedback = completion[work]
        closed = tick()
        gaps = d.prev.close(observers,j,dict(before=t['before'],closed=closed),dict(who=feedback))
        rows.append(dict(inputs=t,reserved=reserved,predictions=predictions,masks=d.summary(answers),
                         done=done,retired=retired,frame_use=shown.number,array_use=address(shown.operand),
                         worker_use=current.number,old_end=old_end if j==4 else None,fresh=fresh,
                         actions=actions,finish=finish,at_issue=at_issue,at_use=at_use,
                         closed=closed,gaps=gaps,feedback=feedback))
    return dict(case=case,stage=stage,order=order,priority=priority,seats=seats,rows=rows)


def capture(reps):
    stamp = pins()
    rng = random.Random(2410032)
    numbers = tuple(rng.randrange(1<<24) for _ in range(8192))
    model = observe239.model()
    origin = now()
    def tick():
        return now()-origin
    runs = [run(model,numbers,k,c,i,tick) for i,k,c in design(reps)]
    require(stamp==pins())
    return dict(runs=runs,pins=stamp,python=list(sys.version_info[:3]))


if __name__=='__main__':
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
