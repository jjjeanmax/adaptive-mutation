"""Passive measurements, numeric local work only. Run score312t separately."""
from concurrent.futures import ThreadPoolExecutor, Future
from hashlib import sha256
import json
import os
from pathlib import Path
from queue import Queue
from random import Random
import sys
from threading import Event, Thread, get_ident
from time import perf_counter_ns, sleep, get_clock_info

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_task_last_writer import LastWriter, Receiver, Generation, Signal

OUTPUT = HERE/'records312t.json'
FILES = (HERE/'PLAN312T.md', Path(__file__), HERE/'score312t.py',
         LAB/'phase_task_last_writer.py', LAB/'tests'/'test_phase_task_last_writer.py')
MODES = ('proper','extra','hidden','unverified')


def require(ok):
    if not ok:
        raise ValueError('inconsistent local collection')


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()


def pins():
    return {f.name:digest(f) for f in FILES}


def schedule():
    rows = [(mode,line) for mode in MODES for line in (0,1) for _ in range(4)]
    Random(312).shuffle(rows)
    return rows


class Inbox:
    """Only receives generations, promises and separate passive signals."""

    def __init__(self,now):
        self.queue = Queue()
        self.now = now
        self.thread = Thread(target=self._serve)
        self.thread.start()

    def _serve(self):
        receivers = {name:Receiver(clock=self.now) for name in ('root','pipe')}
        while True:
            kind,value,response = self.queue.get()
            if kind=='stop':
                return
            try:
                if kind=='install':
                    task,assured = value
                    result = {k:c.install(task,assured=(k=='root' or assured))
                              for k,c in receivers.items()}
                elif kind=='check':
                    result = {k:c.retained(value) for k,c in receivers.items()}
                else:
                    receipt = receivers[kind].receive(value)
                    result = [value.observed,*receipt]
                response.set_result(result)
            except Exception as exc:
                response.set_exception(exc)

    def send(self,kind,value):
        response = Future()
        self.queue.put((kind,value,response))
        return response

    def request(self,kind,value):
        return self.send(kind,value).result(timeout=5)

    def close(self):
        self.queue.put(('stop',None,None))
        self.thread.join(timeout=5)
        require(not self.thread.is_alive())


def squares(lo,hi):
    return sum(k*k for k in range(lo,hi+1))


def accept(pool, inbox, now, task, assured):
    starts = inbox.request('install',(task,assured))
    channel = LastWriter(task,clock=now)
    fd = channel.take_writer()

    def watch():
        msg = channel.observe()
        if msg is None:
            return None
        return inbox.request('pipe',msg)

    return fd,dict(task=list(task),installed=starts),pool.submit(watch)


def submit_root(pool,inbox,now,task,work):
    # This gate installs the baseline callback before the first instruction.
    gate = Event()
    delivery = Future()
    def execute():
        require(gate.wait(5))
        return work()
    def callback(_):
        delivery.set_result(inbox.send('root',Signal(task,now())))
    job = pool.submit(execute)
    job.add_done_callback(callback)
    gate.set()
    return job,delivery


def complete(row,root,delivery,watch):
    root.result(timeout=5)
    row['root'] = delivery.result(timeout=5).result(timeout=5)
    row['pipe'] = watch.result(timeout=5)


def delegated(pool,inbox,now,task,mode,limit,prior_signal,workers):
    fd,row,watch = accept(pool,inbox,now,task,mode!='unverified')
    if prior_signal is not None:
        row['replay'] = inbox.request('pipe',prior_signal)
        row['before'] = inbox.request('check',task)
    logging = []
    leaf = Future()
    extra = os.dup(fd) if mode=='extra' else None
    if extra is not None:
        finished = Event()
        def retain():
            try:
                require(finished.wait(5))
                sleep(.300)
            finally:
                os.close(extra)
            return now()
        held = pool.submit(retain)

    def step(handle,lo,previous,remaining,arrived=None,released=None,parent=None):
        # The linked child accepts ownership before the predecessor closes.
        start = now()
        other = get_ident()!=parent if parent is not None else None
        if arrived is not None:
            arrived.set()
            require(released.wait(5))
        hi = limit if remaining==0 else lo+4095+(limit%13 if remaining is None else 0)
        value = previous + squares(lo,hi)
        end = now()
        entry = dict(first=lo,last=hi,subtotal=value,entered=start,calculated=end,
                     changed_thread=other,writer=handle is not None)
        workers.add(get_ident())
        logging.append(entry)
        if remaining==0:
            if handle is not None:
                os.close(handle)
            entry['released'] = now()
            if extra is not None:
                finished.set()
            leaf.set_result((end,value))
            return
        hops = 1+value%3 if remaining is None else remaining
        child = os.dup(handle) if handle is not None and mode not in ('hidden','unverified') else None
        entry['offered'] = now()
        accepted,detached = Event(),Event()
        pool.submit(step,child,hi+1,value,hops-1,accepted,detached,get_ident())
        require(accepted.wait(5))
        entry['accepted'] = now()
        if handle is not None:
            os.close(handle)
        entry['released'] = now()
        detached.set()

    root,delivery = submit_root(pool,inbox,now,task,lambda:step(fd,1,0,None))
    row['done'],row['result'] = leaf.result(timeout=5)
    row['steps'] = logging
    if extra is not None:
        row['extra_release_upper'] = held.result(timeout=5)
    complete(row,root,delivery,watch)
    row['after'] = inbox.request('check',task)
    return row


def session(pool,inbox,now,index,mode,line,workers):
    # The other line keeps calculating throughout both delegated jobs.
    neighbor = Generation(index,1-line,1)
    fd,aux,watch = accept(pool,inbox,now,neighbor,True)
    ready,stop = Event(),Event()

    def continuous():
        hi,value = 0,0
        start = now()
        try:
            while not stop.is_set():
                value += squares(hi+1,hi+2048)
                hi += 2048
                if hi==2048:
                    aux['busy'] = now()
                    ready.set()
            aux.update(done=now(),entered=start,result=value,last=hi)
        finally:
            os.close(fd)
            aux['released'] = now()

    root,delivery = submit_root(pool,inbox,now,neighbor,continuous)
    try:
        require(ready.wait(5))
        first = Generation(index,line,1)
        second = Generation(index,line,2)
        one,two = set(),set()
        original = delegated(pool,inbox,now,first,'proper',160000+index,None,one)
        aux['after_one'] = inbox.request('check',neighbor)
        replay = Signal(first,original['pipe'][0])
        later = delegated(pool,inbox,now,second,mode,180000+index,replay,two)
        later['common_workers'] = len(one & two)
        later['workers_seen_earlier'] = len((one | two) & workers)
        workers.update(one | two)
        aux['after_two'] = inbox.request('check',neighbor)
    finally:
        stop.set()
    complete(aux,root,delivery,watch)
    aux['after'] = inbox.request('check',neighbor)
    return dict(mode=mode,first=original,second=later,neighbor=aux)


def collect(plan):
    stamp = pins()
    origin = perf_counter_ns()
    def now():
        return perf_counter_ns()-origin
    inbox = Inbox(now)
    try:
        with ThreadPoolExecutor(max_workers=10) as pool:
            workers = set()
            cases = [session(pool,inbox,now,j,m,l,workers) for j,(m,l) in enumerate(plan)]
    finally:
        inbox.close()
    require(stamp==pins())
    return dict(sources=stamp,resolution_s=get_clock_info('perf_counter').resolution,
                unit='ns',last_application_messages=0,sessions=cases)


if __name__=='__main__':
    require(sys.argv[1:]==['--record'] and not OUTPUT.exists())
    raw = json.dumps(collect(schedule()),sort_keys=True,separators=(',',':'))+'\n'
    with OUTPUT.open('xb') as f:
        f.write(raw.encode('ascii'))
    print(OUTPUT.stat().st_size,digest(OUTPUT))
