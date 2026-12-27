"""Direct observer and identity check at a local numerical worker, no external I/O."""
from base64 import b64encode
from dataclasses import dataclass
from types import MappingProxyType
import random
import sys
import zlib

import live241d as d
from live241d import HERE, Path, DUE, require, now, digest, pack, observe239, observe241

PLAN = 'fa71f6e63fa49912380e096819f547d15ac9f2030caef604422000e1b95fa9d0'
DEST = HERE/'records241f.zb64'
MODES = ('direct','checked')
REPEATS = 4
CASES = (*d.CONDITIONS,'lost_ref','old_ref','shared','shared_error')


def pins():
    extra = {p.name:digest(p) for p in (Path(__file__),HERE/'PLAN241F.md',HERE/'live241d.py')}
    require(extra['PLAN241F.md']==PLAN)
    return dict(base=d.pins(),extra=extra)


def design(reps):
    schedule = [(i,k,c) for i in range(reps) for c in CASES for k in (0,1)]
    random.Random(241006).shuffle(schedule)
    return schedule


@dataclass(frozen=True,eq=False)
class Allocation:
    slot: int
    generation: int
    who: int
    numbers: tuple

    def execute(self):
        ordered = sorted(self.numbers)
        return self, self.numbers, ordered[-1]-ordered[0]


def check(refs,operand,claim):
    """No equality by value, no admission with a missing or ambiguous registry."""
    return (len(refs)==2 and all(r is not None for r in refs.values())
            and refs.get(claim) is operand and
            sum(r is operand for r in refs.values())==1)


def audit(work,opened,receipt):
    # This path never reads the verifier's reference table or primary pointer.
    allocation,used,amount = receipt
    require(work is allocation and used is allocation.numbers)
    require(amount==max(used)-min(used)>0)
    active = [a for a in opened if a is not None]
    require(any(a is allocation for a in active))
    owners = [a.who for a in active if a.numbers is used]
    require(all(a.numbers==used for a in active))
    return dict(who=allocation.who,slot=allocation.slot,generation=allocation.generation,
                owners=owners,amount=amount)


def run(model,numbers,stage,case,order,tick):
    observer = observe241.Session('s',0,model,original=True)
    opened = [None,None]
    refs,jobs,seats,rows = {},{},[],[]
    def register(slot,who):
        old = opened[slot]
        generation = 1 if old is None else old.generation+1
        array = (opened[1].numbers if who==2 and case.startswith('shared')
                 else tuple(list(numbers)))
        require(old is None or old.numbers is not array)
        opened[slot] = Allocation(slot,generation,who,array)
        if old is not None:
            del refs[old.who]
        refs[who] = (None if who==2 and case=='lost_ref' else
                     old.numbers if who==2 and case=='old_ref' else array)
        jobs[slot] = (generation,who)
        row = (slot,generation,who,tick(),tick())
        seats.append(row)
        d.seat(observer,row)
    register(0,0)
    register(1,1)
    for j in range(5+stage):
        if j==4:
            old_end = tick()
            register(0,2)
        fault = case if j==4+stage else 'normal'
        remapped = 'source_error' if fault=='shared_error' else fault
        choice = int(2<=j<4 or remapped in d.CONDITIONS[5:])
        work = opened[choice]
        operand = work.numbers
        snapshot = MappingProxyType(dict(refs))
        reserved = tick()
        t = dict(issued=tick(),bind=tick())
        record = d.bind(j,t)
        t.update(accepted=tick(),entered=tick())
        source,intake,_ = d.view(remapped,choice,jobs)
        t.update(source=source,intake=intake,before=d.alias(j),fields=tick(),local_seen=tick())
        answer = d.local_answer(observer,record,j,t,tick)
        emit = tick()
        seal = d.seal(answer)
        read = tick()
        receipt = work.execute()
        done = tick()
        cells = [0,0]
        actions = {}
        for mode in order:
            permit = True
            if mode=='checked':
                permit = check(snapshot,operand,jobs[source[0]][1])
            actions[mode] = d.apply('direct',answer if permit else None,j,MODES.index(mode),
                                    jobs,source,None,read,record['until'],receipt[2],cells,tick)
        finish = tick()
        actual = audit(work,opened,receipt)
        t['closed'] = tick()
        gap = d.prev.close({'direct':observer},j,t,actual)['direct']
        rows.append(dict(inputs=t,reserved=reserved,emit=emit,seal=seal,read=read,done=done,
                         old_end=old_end if j==4 else None,actions=actions,finish=finish,
                         permit=permit,actual=actual,gap=gap,mask=d.summary({'m':answer})['m']))
    return dict(case=case,stage=stage,order=order,seats=seats,rows=rows)


def capture(reps):
    stamp = pins()
    rng = random.Random(2410032)
    numbers = tuple(rng.randrange(1<<24) for _ in range(8192))
    model = observe239.model()
    origin = now()
    def tick():
        return now()-origin
    runs = [run(model,numbers,k,c,MODES if i%2==0 else MODES[::-1],tick)
            for i,k,c in design(reps)]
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
