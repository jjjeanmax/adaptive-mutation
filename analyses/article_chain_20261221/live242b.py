"""Passive numerical comparison on two slots in one local process."""
from base64 import b64encode
from dataclasses import dataclass
from itertools import permutations
from types import MappingProxyType
import random
import sys
import zlib

import live241f as f
from live241f import d, HERE, Path, DUE, require, now, digest, pack, observe239, observe241
import observe242

PLAN = '40358348a575a931109a3a2fb5573a14aecb49497f6eda4333dc2598aca65296'
DEST = HERE/'records242b.zb64'
MODES = ('direct','checked','early')
ORDERS = tuple(permutations(MODES))
CASES = (*f.CASES,'swap','reopen','hidden','missing_frame','old_frame','common_fault')
REPEATS = 6


def pins():
    extra = {p.name:digest(p) for p in (Path(__file__),HERE/'PLAN242B.md',
                                        HERE/'live241f.py',HERE/'observe242.py',
                                        observe239.LAB/'phase_request_execution_frame.py')}
    require(extra['PLAN242B.md']==PLAN)
    return dict(base=f.pins(),extra=extra)


def design(reps):
    schedule = [(i,k,c) for i in range(reps) for c in CASES for k in (0,1)]
    random.Random(242002).shuffle(schedule)
    return schedule


@dataclass(frozen=True,eq=False)
class Call:
    allocation: f.Allocation
    frame: object

    def execute(self):
        # The worker always uses the allocated array, including for the
        # counterfactual where the observer's copy of both fields is corrupt.
        operand = self.frame.operand
        ordered = sorted(operand)
        return self.allocation,operand,ordered[-1]-ordered[0]

    def current(self):
        a = self.allocation
        return a,a.numbers,a.numbers[17]+a.numbers[23]


def audit(calls,receipt,second=False):
    allocation,used,amount = receipt
    opened = [c.allocation for c in calls]
    matches = [a for a in opened if a is allocation]
    require(len(matches)==1 and used is allocation.numbers)
    if not second:
        return f.audit(matches[0],opened,receipt)
    require(amount==sum(used[k] for k in (17,23)))
    return dict(who=allocation.who,slot=allocation.slot,generation=allocation.generation,
                owners=[a.who for a in opened if a.numbers is used],amount=amount)


def start(model):
    return {'direct':observe241.Session('s',0,model,original=True),
            'early':observe242.Session('s',0,model,original=True)}


def run(model,numbers,stage,case,i,tick):
    observers = start(model)
    early = observers['early']
    priority = ('direct','early') if i%2==0 else ('early','direct')
    order = ORDERS[i]
    opened = [None,None]
    refs,jobs,seats,rows = {},{},[],[]
    pool = []

    def address(array):
        if not any(array is a for a in pool):
            pool.append(array)
        return next(n for n,a in enumerate(pool) if array is a)

    def register(slot,who,hidden=False):
        old = opened[slot]
        gen = 1 if old is None else old.allocation.generation+1
        array = (old.allocation.numbers if who==3 else
                 opened[1].allocation.numbers if who==2 and case.startswith('shared')
                 else tuple(list(numbers)))
        allocation = f.Allocation(slot,gen,who,array)
        if hidden:
            opened[slot] = Call(allocation,None)
            return
        if old is not None:
            del refs[old.allocation.who]
        refs[who] = (None if who==2 and case=='lost_ref' else
                     old.allocation.numbers if who==2 and case=='old_ref' else array)
        jobs[slot] = (gen,who)
        row = (slot,gen,who,tick(),tick())
        for s in observers.values():
            d.seat(s,row)
        at = tick()
        frame = early.open_frame(slot='w'+str(slot),generation=gen,operand=array,at=at)
        require(frame.operand is array)
        seats.append((*row,at,address(array)))
        opened[slot] = Call(allocation,frame)

    register(0,0)
    register(1,1)
    for j in range(5+stage):
        if j==4:
            old_end = tick()
            previous = opened[0]
            register(0,2)
        fault = case if j==4+stage else 'normal'
        remapped = ('source_error' if fault in ('shared_error','swap','common_fault') else fault)
        choice = int(2<=j<4 or remapped in d.CONDITIONS[5:])
        initial = tuple(opened)
        work = initial[choice]
        if fault in ('swap','common_fault'):
            refs[1],refs[2] = refs[2],refs[1]
        reserved = tick()
        t = dict(issued=tick(),bind=tick())
        record = d.bind(j,t)
        t.update(accepted=tick(),entered=tick())
        source,intake,_ = d.view(remapped,choice,jobs)
        t.update(source=source,intake=intake,before=d.alias(j),fields=tick())
        predictions = {}
        answers = {}
        for mode in priority:
            p = {}
            if mode=='early' and fault!='missing_frame':
                shown = (previous if fault=='old_frame' else
                         initial[0] if fault=='common_fault' else work)
                operand = shown.allocation.numbers
                p.update(frame=shown.allocation.who,array=address(operand),observed=tick())
                early.observe(token=d.token(j),frame=shown.frame,operand=operand,at=p['observed'])
            p['local_seen'] = tick()
            params = {**t,**p}
            r = d.local_answer(observers[mode],record,j,params,tick)
            p.update(local_issue=params['local_issue'],emit=tick(),seal=d.seal(r),read=tick())
            predictions[mode] = p
            answers[mode] = r
        first = work.execute()
        done = tick()
        retired = None
        if fault in ('reopen','hidden'):
            retired = tick()
            early.retire(work.frame,at=retired)
            register(0,3,fault=='hidden')
        current = opened[choice]
        second = current.current()
        fresh = tick()
        snapshot = MappingProxyType(dict(refs))
        operand = current.allocation.numbers
        shown = opened[0] if fault=='common_fault' else current
        subject = shown.allocation.numbers
        frame_use = None if shown.frame is None else shown.allocation.who
        cells = [0]*3
        actions = {}
        for mode in order:
            pos = MODES.index(mode)
            base = 'early' if mode=='early' else 'direct'
            read = predictions[base]['read']
            if mode=='early':
                check_at = tick()
                permit = early.usable(token=d.token(j),frame=shown.frame,operand=subject,at=check_at)
                at = tick()
                if permit and read<at<record['until']:
                    cells[pos] += first[2]
                actions[mode] = (check_at,permit,at,tick(),cells[pos])
            else:
                check_at = tick()
                permit = (mode=='direct' or f.check(snapshot,operand,jobs[source[0]][1]))
                effect = d.apply('direct',answers[base] if permit else None,j,pos,
                                 jobs,source,None,read,record['until'],first[2],cells,tick)
                actions[mode] = (check_at,permit,*effect[:3])
        finish = tick()
        initial_truth = audit(initial,first)
        final_truth = audit(opened,second,True)
        closed = tick()
        gaps = d.prev.close(observers,j,dict(before=t['before'],closed=closed),initial_truth)
        rows.append(dict(inputs=t,reserved=reserved,predictions=predictions,masks=d.summary(answers),
                         done=done,retired=retired,frame_use=frame_use,array_use=address(subject),
                         refs=sorted((who,None if a is None else address(a)) for who,a in snapshot.items()),
                         operand=address(operand),current=jobs[source[0]],
                         old_end=old_end if j==4 else None,fresh=fresh,actions=actions,finish=finish,
                         at_issue=initial_truth,at_use=final_truth,closed=closed,gaps=gaps))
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
