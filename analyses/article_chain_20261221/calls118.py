"""Two local readers, one separate receiver. Only toy values, no network."""
from contextlib import ExitStack, contextmanager
from itertools import product
from pathlib import Path
from random import SystemRandom
from secrets import token_hex
from subprocess import Popen, PIPE
from time import perf_counter_ns as clock
import json
import sys

HERE = Path(__file__).resolve().parent
MODES = ('early', 'late', 'lost', 'other')


def send(pipe, value):
    pipe.write(json.dumps(value, separators=(',', ':')).encode('ascii') + b'\n')
    pipe.flush()


def recv(pipe):
    row = pipe.readline()
    if not row.endswith(b'\n'):
        raise RuntimeError('missing reply')
    return json.loads(row)


def reader():
    """Private log remains here until after the four reads of the receiver."""
    raw = bytes(range(64))
    log = []
    active = None
    for line in sys.stdin.buffer:
        op, *args = json.loads(line)
        if op == 'begin' and active is None:
            session, task, number, call, role, width = args
            key = args[:4]
            active = dict(call=call, role=role, begin=clock())
            value = key
        elif op == 'compute' and active is not None and 'computed' not in active:
            block = memoryview(raw).tobytes()
            widths = {width}
            if role in (3, 5):
                widths.add(4 if role == 3 else 16)
            out = []
            for n in sorted(widths):
                if n == 0:
                    out.append(bytes([len(block)//16]).hex())
                else:
                    out.append(b''.join(block[j:j+n] for j in range(0, len(block), 16)).hex())
            active.update(products=out, computed=clock())
            value = [key, out]
        elif op == 'finish' and active is not None and 'computed' in active:
            active['finish'] = clock()
            log.append(active)
            active = None
            value = True
        elif op == 'reveal' and active is None and len(log) == 2:
            value, log = log, []
        else:
            raise RuntimeError('reader order')
        send(sys.stdout.buffer, value)
    if active is not None or log:
        raise RuntimeError('incomplete reader')


def observe():
    sys.path.insert(0, str((HERE/'../../experiments/article2-attack-state-lab-v02').resolve()))
    from phase_invocation import Invocation, InvocationReceiver
    from workflow_phase_review.task_product import recognize, compatible
    group = None
    for line in sys.stdin.buffer:
        op, *args = json.loads(line)
        t = clock()
        if op == 'setup':
            session, tasks, width = args
            group = [[InvocationReceiver(session, task, m) for m in ('ttl','open','check')]
                     for task in tasks]
            answer = True
        elif op == 'opening':
            # Input slot is the enrolled channel. Do not select by the submitted task.
            slot, packet = args
            for obj in group[slot]:
                obj.opening(Invocation(*packet), t)
            answer = t
        elif op == 'products':
            slot, packet, outputs = args
            observed = recognize(bytes(range(64)), outputs)
            phases = tuple(int(q[1:]) for q in compatible(observed, (width,)))
            for obj in group[slot]:
                if not obj.estimate(Invocation(*packet), phases, t, clock()):
                    raise RuntimeError('product rejected')
            answer = t
        elif op == 'query':
            owners, ask = args
            if ask > t:
                raise RuntimeError('invalid query clock')
            answer = [[obj.read(ask, Invocation(*owners[j]) if obj.mode == 'check' else None)
                       for obj in objects] for j, objects in enumerate(group)]
        else:
            raise RuntimeError('unexpected request')
        send(sys.stdout.buffer, answer)


@contextmanager
def process(name):
    with Popen([sys.executable, '-I', '-B', str(Path(__file__).resolve()), name],
               stdin=PIPE, stdout=PIPE) as p:
        try:
            yield p
        finally:
            p.stdin.close()
            try:
                status = p.wait(timeout=10)
            except TimeoutError:
                p.kill()
                p.wait()
                raise
            if status:
                raise RuntimeError('worker exited with code '+str(status))


def request(p, *args):
    send(p.stdin, args)
    return recv(p.stdout)


def both(workers, msgs):
    for p, msg in zip(workers, msgs, strict=True):
        send(p.stdin, msg)
    return [recv(p.stdout) for p in workers]


def trial(workers, observer, width, mode, roles):
    session, a, b = [token_hex(8) for _ in range(3)]
    tasks = [a,b]
    request(observer, 'setup', session, tasks, width)
    extra = [[],[]]
    reads = []

    def query():
        ask = clock()
        answers = request(observer, 'query', owners, ask)
        reads.append(dict(ask=ask, received=clock(), answers=answers))

    def open_both():
        for i, original in enumerate(registered):
            msg = list(original)
            if second and mode == 'other':
                msg[1] = tasks[1-i]
            at = request(observer, 'opening', i, msg)
            extra[i][-1].update(opened=at, offered=msg[1])

    for second in (0, 1):
        owners = [[session, t, second+1, token_hex(8)] for t in tasks]
        registered = both(workers, [['begin', *k, roles[2*i+second], width] for i,k in enumerate(owners)])
        if registered != owners:
            raise ValueError('wrong invocation')
        for side in extra:
            side.append(dict(opened=None, offered=None))
        if not second or mode in ('early','other'):
            open_both()
        if second:
            query()
            if mode == 'late':
                open_both()
            query()
        observations = both(workers, [['compute'], ['compute']])
        for i, value in enumerate(observations):
            extra[i][-1]['delivered'] = request(observer, 'products', i, *value)
        query()
        both(workers, [['finish'], ['finish']])
    original = both(workers, [['reveal'], ['reveal']])
    for records, side in zip(original, extra, strict=True):
        for record, changes in zip(records, side, strict=True):
            record.update(changes)
    return dict(session=session, tasks=tasks, width=width, mode=mode, workers=original, reads=reads)


def collect(dest):
    schedule = list(product((0,4,16), MODES, product((0,3,5), repeat=4)))
    SystemRandom().shuffle(schedule)
    with dest.open('xb') as f, ExitStack() as stack:
        observer = stack.enter_context(process('observe'))
        workers = [stack.enter_context(process('reader')) for _ in range(2)]
        for row in schedule:
            send(f, trial(workers, observer, *row))


if __name__ == '__main__':
    if sys.argv[1:] == ['observe']:
        observe()
    elif sys.argv[1:] == ['reader']:
        reader()
    elif len(sys.argv) == 2:
        collect(Path(sys.argv[1]))
    else:
        raise SystemExit('specify a new local file')
