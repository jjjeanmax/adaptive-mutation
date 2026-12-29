"""Local copies into already opened sinks. Predictions see no outcomes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from errno import EACCES
from hashlib import sha256
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from threading import Barrier, get_ident
from time import perf_counter_ns as now
from uuid import uuid4
import json
import msvcrt
import os
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import numeric308
from inputs308 import Dispatch, LAB
import phase_copy_destination as m

MODES = ('plain','misroute','missing','stale','collision','common','late','refresh')
OUT = HERE/'records312.json'
FILES = [HERE/name for name in ('PLAN312.md','SPEC312.md','live312.py','score312.py',
         'trained308.json','numeric308.py','dispatch308.c')]
FILES += [LAB/name for name in ('phase_copy_destination.py','phase_lane_dispatch.py',
          'tests/test_phase_copy_destination.py')]


def check(ok):
    if not ok:
        raise ValueError('inconsistent copy trial')


def pins():
    return {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for f in FILES}


def ident(fd):
    entry = os.fstat(fd.fileno())
    check(entry.st_nlink==2)
    return m.Object(entry.st_dev,entry.st_ino)


def key():
    return uuid4().hex


def watch(owners,work,mode):
    # The observer receives reservations for both destinations in every work.
    names = ('B','A') if mode=='common' else ('A','B')
    edition = work._replace(edition='old') if mode=='stale' else work
    history = []
    for i,name in enumerate(names):
        target = ident(owners[0 if mode=='collision' else i])
        history.append(m.Reservation(edition,name,target,now()))
    if mode=='missing':
        history.pop()
    return tuple(history)


def mark(output, offset):
    output.seek(offset)
    msvcrt.locking(output.fileno(),msvcrt.LK_NBLCK,1)
    output.seek(0)


def held(fd, offset):
    # Independent verifier sees only the owner handles, never the aliases or fstat.
    fd.seek(offset)
    try:
        msvcrt.locking(fd.fileno(),msvcrt.LK_NBLCK,1)
    except OSError as e:
        if e.errno != EACCES:
            raise
        return True
    msvcrt.locking(fd.fileno(),msvcrt.LK_UNLCK,1)
    return False


def sender(observer,work,orders,mode,source,paths,gate,home,offset,model,start):
    lane = Dispatch()
    t0 = now()
    filename = (source/'catalog').read_text('ascii')
    t1 = now()
    lane.observe(t1,t0,0,200)
    gate.wait(5)
    active = paths[home].open('r+b',buffering=0)
    try:
        def destination():
            obj = ident(active)
            seen = now()
            answer = observer.observe(m.Reading(work,obj,seen),orders,now())
            return answer.recipient,answer.reason,now()-start

        ready = now()
        first = destination()
        if mode in ('late','refresh'):
            active.close()
            active = paths[1-home].open('r+b',buffering=0)
        final = destination() if mode=='refresh' else first
        moment = now()
        code,conf = model.predict(lane.vector(moment,0))
        mask = m.admissible(63 if code==6 else 1<<code,observer.output,frozenset(('A','B')))
        accepted = now()
        before = now()
        buf = (source/filename).read_bytes()
        after = now()
        # Separate witness, after forecast and source read. Same handle for lock and write.
        mark(active,offset)
        check(active.write(buf)==len(buf))
        done = now()
        record = dict(first=first,final=final,base=code,confidence=conf,mask=mask,
            times=[x-start for x in (t0,t1,ready,moment,accepted,before,after,done)])
        return get_ident(),active,record
    except BaseException:
        active.close()
        raise


def consume(owner,size,raw):
    owner.seek(0)
    x = owner.read()
    check(len(x)==size and x==raw)
    return sha256(x).hexdigest()


def audit(roots,size,payload,offsets):
    # A confirms equality to the current source, B keeps a copy through another version.
    with ExitStack() as stack:
        owners = [stack.enter_context(x.open('r+b',buffering=0)) for x in roots]
        locks = [[int(held(f,k)) for f in owners] for k in offsets]
        current = consume(owners[0],size,payload)
        retained = consume(owners[1],size,payload)
        return locks,current,retained


def pair(pool,contexts,work,model,origin,rng,folder,size,mode,slot,version,raw,side):
    with ExitStack() as stack:
        roots = [folder/key(),folder/key()]
        aliases = [folder/key(),folder/key()]
        for p,q in zip(roots,aliases,strict=True):
            with p.open('xb') as f:
                f.write(b'\xff'*size)
            os.link(p,q)
        owners = [stack.enter_context(x.open('r+b',buffering=0)) for x in roots]
        offsets = [size+65,size+130]
        check(not any(held(f,k) for k in offsets for f in owners))
        for ctx,w in zip(contexts,work,strict=True):
            ctx.begin(w,now())
            check(ctx.output.recipient is None)
        orders = [watch(owners,w,mode) for w in work]
        if rng.randrange(2):
            orders = [o[::-1] for o in orders]
        # An erroneous declaration does not change the opened target.
        assigned = [int(side ^ i ^ (mode in ('misroute','common'))) for i in range(2)]
        order = [0,1]
        rng.shuffle(order)
        barrier = Barrier(2)
        jobs = {i:pool[i].submit(sender,contexts[i],work[i],orders[i],mode,folder,aliases,
                    barrier,side^i,offsets[i],model,origin) for i in order}
        records,threads = [],[]
        for i in range(2):
            thread,fd,obs = jobs[i].result(timeout=10)
            stack.enter_context(fd)
            threads.append(thread)
            obs.update(start=contexts[i].start-origin,claimed='AB'[assigned[i]])
            records.append(obs)
        locks,latest,saved = audit(roots,size,raw,offsets)
        check(len(set(threads))==2 and all(sum(x)==1 for x in locks))
        check(all(sum(x)==1 for x in zip(*locks,strict=True)))
        for f in owners:
            f.seek(0)
            check(f.read()==raw)
        # Bytes already copied to the second receiver must outlive the source version.
        (folder/'record').write_bytes(b'\0'*size)
        check((folder/'record').read_bytes()!=raw)
        retained = sha256(roots[1].read_bytes()).hexdigest()
        check(retained==saved==latest==sha256(raw).hexdigest())
        (folder/'record').write_bytes(raw)
        return dict(block=slot,gen=version,mode=mode,size=size,observed=records,
                    audit=locks,source=latest,retained=retained),tuple(threads)


def run():
    fixed = pins()
    rng = Random(312021)
    model = numeric308.load()[1]
    cases = [(size,mode,n%2) for n in range(8) for size in (4096,262144) for mode in MODES]
    rng.shuffle(cases)
    rows = []
    previous = None
    origin = now()
    with ExitStack() as stack:
        pool = [stack.enter_context(ThreadPoolExecutor(1)) for _ in range(2)]
        contexts = [m.CopyObserver(),m.CopyObserver()]
        lanes = [key(),key()]
        for slot,(size,mode,side) in enumerate(cases):
            with TemporaryDirectory() as loc:
                folder = Path(loc)
                (folder/'catalog').write_text('record',encoding='ascii')
                payload = rng.randbytes(size)
                (folder/'record').write_bytes(payload)
                resource = key()
                for version in (1,2):
                    edition = key()
                    work = [m.Binding(lane,2*slot+version,resource,edition) for lane in lanes]
                    row,threads = pair(pool,contexts,work,model,origin,rng,folder,size,mode,
                                       slot,version,payload,side^(version-1))
                    check(previous is None or previous==threads)
                    previous = threads
                    rows.append(row)
    check(fixed==pins())
    return dict(pins=fixed,workers=2,rows=rows)


if __name__=='__main__':
    check(sys.argv[1:]==['--write'] and not OUT.exists())
    doc = run()
    raw = (json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode()
    with OUT.open('xb') as f:
        f.write(raw)
    print(sha256(raw).hexdigest())
