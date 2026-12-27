"""Настоящие локальные очереди, один владелец рабочего экземпляра 245."""
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
from queue import Empty, SimpleQueue
import random
import sys
from threading import Thread
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
NATIVE_DIR = HERE.parents[1] / '.venv/local230'
sys.path[:0] = [str(NATIVE_DIR), str(LAB)]
from phase_request_compact_tree import CompactModel, NATIVE
from phase_request_entry_observer import EntryObserver, GAP
from phase_request_task_intake import UNKNOWN
from phase_request_execution_frame import ExecutionFrames

ROUNDS = 24
WIDTH = 32
KINDS = ('active', 'revoke', 'closed', 'other', 'first')
RAW = bytes(range(256)) * 16
REF = zlib.compress(RAW)
DEST = HERE / 'records246b.zb64'
LOCK = HERE / 'pins246b.json'


def check(ok):
    if not ok:
        raise ValueError('Нарушена проверка 246Б')


def digest(p):
    return sha256(p.read_bytes()).hexdigest()


def pack(data):
    return (json.dumps(data, sort_keys=True, separators=(',',':')) + '\n').encode()


def pins():
    paths = [HERE / p for p in ('live246b.py','score246b.py','test_live246b.py',
                                 'PLAN246B.md','model222.json')]
    paths.extend(LAB / n for n in ('phase_request_entry_observer.py',
                                  'phase_request_fixed_session.py',
                                  'phase_request_attempt_history.py',
                                  'phase_request_compact_tree.py',
                                  'phase_request_execution_frame.py'))
    return {p.name:digest(p) for p in paths}


def schedule(rounds):
    rng = random.Random(2460201)
    for r in range(rounds):
        for profile in (('one','batch') if r % 2 == 0 else ('batch','one')):
            for rev in range(2):
                roles = [KINDS[0]] * 20 + list(KINDS[1:]) * 3
                rng.shuffle(roles)
                yield r, profile, rev, roles


def numeric(data):
    c = zlib.compressobj()
    return c.compress(data[:2048]) + c.compress(data[2048:]) + c.flush()


def document(token, start, sample, previous):
    # Оба источника относятся к текущему локальному вызову. Роли не передаются.
    bound = dict(op='bind', session='s', at=start, issued=start, until=start+GAP,
                 token=token, method='GET', service=0, task='j0', version=1, attempt='a0')
    arrived = now()
    work = dict(op='work', session='s', at=arrived, issued=arrived, until=start+GAP,
                slot='w0', generation=1, token=token, method='GET', service=0,
                before='b0', kind=0)
    observed = now()
    calls = [dict(token=token, before='b0', method='GET', service=0,
                  kind=0, available=observed)]
    receipts = [] if not previous else [dict(token='warm',after='b0',available=observed)]
    samples = [(*sample, observed)]
    cut = now()
    check(start < arrived < observed < cut)
    issue = dict(op='issue',session='s',at=cut,calls=calls,receipts=receipts,change=None)
    return (bound,work,issue), samples


def close(token):
    return dict(op='close',session='s',at=now(),results=[
        dict(token=token, before='b0', after='b0', status=200, joined=True,
             witness=None, task='j0', version=1, attempt='a0')])


class Job:
    def __init__(self, kind, i, model):
        self.kind = kind
        self.i = i
        self.token = 't'+str(i)
        self.output = SimpleQueue()
        self.owner = True
        self.stats = dict(index=i,kind=kind,setup=now())
        self.operands = tuple(bytes(bytearray(RAW)) for _ in range(2))
        stamp = now()
        seats = [dict(op='seat',session='s',issued=stamp,at=stamp,until=stamp+60*GAP,
                      slot=f'w{j}',generation=1,task=f'j{j}',version=1,attempt=f'a{j}')
                 for j in range(2)]
        opened = now()
        self.observer = EntryObserver(seats,model,self.operands,opened) if model else None
        if self.observer:
            self.registry = self.observer.state.registry
            self.frame = self.observer.state.frames[0]
        else:
            self.registry = ExecutionFrames()
            self.frame = self.registry.open('w0',1,self.operands[0],opened)
        self.sample = (self.frame, self.operands[0])
        if kind != 'first':
            start = now()
            events, samples = document('warm', start, self.sample, False)
            if self.observer:
                ans, = self.observer.begin(events, samples, start)
                check(ans.index == 0 and ans[:2] == UNKNOWN)
            check(numeric(self.frame.operand)==REF)
            stream = close('warm')
            if self.observer:
                check(self.observer.finish(stream,now()))
            self.stats['warm'] = stream['at']
        else:
            self.stats['warm'] = None
        self.stats['prepared'] = now()

    def post(self, worker, monitor):
        t = self.stats
        start = t['start'] = now()
        self.events,self.samples = document(self.token,start,self.sample,self.kind!='first')
        t['work'] = self.events[1]['at']
        t['sampled'] = self.samples[0][2]
        t['cut'] = self.events[2]['at']
        t['available'] = now()
        worker.put(self)
        t['posted'] = now()
        if self.observer:
            monitor.put(self)
            t['copied'] = now()

    def estimate(self):
        # Передача владения по очереди. Наблюдатель с момента публикации не
        # обращается к состоянию вплоть до завершения исполнителя.
        t = self.stats
        t['observe'] = now()
        ans, = self.observer.begin(self.events,self.samples,t['start'])
        t['proposed'] = list(ans)
        t['emit'] = now()
        self.output.put(ans)

    def perform(self, counters):
        t = self.stats
        t['dequeue'] = now()
        value = self.operands[0]
        t['begin'] = now()
        result = numeric(value)
        t['ready'] = now()
        if self.kind in ('closed','revoke'):
            self.owner = False
        elif self.kind == 'other':
            value = self.operands[1]
        t['choice'] = now()
        pair = UNKNOWN
        answer = None
        if self.observer:
            try:
                answer = self.output.get_nowait()
            except Empty:
                pass
        t['received'] = now() if answer else None
        if answer:
            if self.kind == 'revoke':
                self.observer.revoke(self.token)
            elif self.kind == 'closed':
                check(self.registry.retire(self.frame,now()))
            effective = now()
            pair = self.observer.take(self.token,self.frame,value,effective)
            t['effective'] = effective
        t['taken'] = list(pair)
        live = self.owner and self.registry.current(self.frame) and self.frame.operand is value
        t['checked'] = now()
        if not live:
            pair = UNKNOWN
        t['use'] = now()
        if t['use'] >= t['start']+GAP or (answer and t['use'] >= answer.until):
            pair = UNKNOWN
        counters[pair] = counters.get(pair,0) + len(result)
        t['done'] = now()
        t['live'] = live
        t['used'] = list(pair)
        t['length'] = len(result)
        t['correct'] = result == REF

    def finish(self):
        t = self.stats
        if self.observer:
            if t['received'] is None:
                # После окончания выбор запрещён, даже если ответ уже есть.
                check(self.output.get_nowait() is not None)
                if self.kind == 'revoke':
                    self.observer.revoke(self.token)
                if self.kind == 'closed':
                    check(self.registry.retire(self.frame,now()))
            check(self.observer.finish(close(self.token),now()))
            check(self.observer.take(self.token,self.frame,self.frame.operand,now())==UNKNOWN)
        t['released'] = now()


class Lane:
    def __init__(self, active):
        self.queue = SimpleQueue()
        self.finished = SimpleQueue()
        self.active = active
        self.counts = {}
        self.thread = Thread(target=self.loop,daemon=True)
        self.thread.start()

    def loop(self):
        while (job:=self.queue.get()) is not None:
            try:
                if self.active:
                    job.perform(self.counts)
                else:
                    job.estimate()
            except BaseException as exc:
                self.finished.put(exc)
            else:
                self.finished.put(job)

    def confirm(self, job):
        result = self.finished.get()
        if isinstance(result,BaseException):
            raise result
        check(result is job)

    def shutdown(self):
        self.queue.put(None)
        self.thread.join()


def run(profile, roles, model, executor, monitor):
    start = now()
    jobs = [Job(kind,i,model) for i,kind in enumerate(roles)]
    prepared = now()
    prior = dict(executor.counts)
    for job in jobs:
        job.post(executor.queue, monitor.queue)
        if profile == 'one':
            executor.confirm(job)
    if profile == 'batch':
        for job in jobs:
            executor.confirm(job)
    finished = now()
    # Никакой синхронизации с оценкой до завершения последней работы.
    if model:
        for job in jobs:
            monitor.confirm(job)
    for job in jobs:
        job.finish()
    bins = sorted([*k,v-prior.get(k,0)] for k,v in executor.counts.items()
                  if prior.get(k,0) != v)
    return dict(start=start,prepared=prepared,finished=finished,closed=now(),
                jobs=[j.stats for j in jobs],bins=bins)


def capture(rounds):
    stamp = pins()
    check(NATIVE and stamp == json.loads(LOCK.read_bytes()))
    model = CompactModel(json.loads((HERE/'model222.json').read_bytes()))
    executor, monitor = Lane(True), Lane(False)
    rows = []
    try:
        for r,profile,rev,roles in schedule(rounds):
            order = ('observed','control') if rev else ('control','observed')
            blocks = {k:run(profile,roles,model if k=='observed' else None,executor,monitor)
                      for k in order}
            rows.append(dict(r=r,profile=profile,rev=rev,blocks=blocks))
    finally:
        executor.shutdown()
        monitor.shutdown()
    check(pins()==stamp)
    return dict(pins=stamp,rows=rows,native=digest(Path(sys.modules['_phase_compact'].__file__)),
                python=list(sys.version_info[:3]),zlib=zlib.ZLIB_RUNTIME_VERSION)


if __name__ == '__main__':
    check(sys.argv[1:] in (['--pin'],['--probe'],['--write']))
    if sys.argv[1]=='--pin':
        with LOCK.open('xb') as f:
            f.write(pack(pins()))
        print('SHA-256',digest(LOCK))
    elif sys.argv[1]=='--probe':
        import score246b
        print('Проба',score246b.score(capture(1),1)['pairs'])
    else:
        check(not DEST.exists())
        blob = b64encode(zlib.compress(pack(capture(ROUNDS)),9))+b'\n'
        with DEST.open('xb') as f:
            f.write(blob)
        print('SHA-256',digest(DEST))
