"""Local arithmetic only. Workers continue without waiting for predictions."""
from hashlib import sha256
from itertools import product
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now
from uuid import uuid4

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_buffer_lineage import Binding, Mandate, Transfer, estimate, partial

SEED = 193301
LOGS = ('input', 'results', 'observations', 'answers')
CATALOG = {k: 7*k+13 for k in range(1, 4*128+1)}
TABLE = tuple(((4*i+1, 4*i+3), (4*i+2, 4*i+4)) for i in range(128))


def require(ok):
    if not ok:
        raise ValueError('capture invariant')


def line(out, row):
    out.write(json.dumps(row, separators=(',', ':')) + '\n')


def order(lock, next_id, active, slot, kind):
    with lock:
        if kind == 'begin':
            require(not active[slot])
            active[slot] = 1
        elif kind == 'end':
            require(active[slot])
            active[slot] = 0
        next_id.value += 1
        return next_id.value, now(), bool(active[slot])


def design(smoke):
    rows = list(product((1, 128), (0, 1), (0, 1), (0, 1), (0, 1),
                        (0, 3, 5), (0, 3, 5), (0, 3, 5), (0, 3, 5)))
    Random(SEED).shuffle(rows)
    for sid, (n, fault, p, x, y, *roles) in enumerate(rows[:8] if smoke else rows):
        yield [(uuid4().hex, sid, lane, pos, n, fault, p, roles[2*lane+pos], x, y)
               for lane in range(2) for pos in range(2)]


def execute(row, slot, wire, clock):
    rid, _, _, _, n, fault, p, q, x, y = row
    key_flip = q == 3 or (fault and q == 0 and p == 0)
    val_flip = q == 5 or (fault and q == 0 and p == 1)
    # Private work schedule. Never passed to the observer.
    lanes = (x ^ p ^ int(key_flip), y ^ p ^ int(val_flip))
    result = []
    first, start, _ = order(*clock, slot, 'begin')
    for i in range(n):
        page = TABLE[i]
        # Trace the row index during the actual load and the cell index
        # during the actual use. Both columns independently permuted.
        keys = [(r, page[r][0]) for r in (x, 1-x)]
        values = [(r, page[r][1]) for r in (y, 1-y)]
        products = []
        used = []
        for d in (0, 1):
            a, b = d ^ lanes[0], d ^ lanes[1]
            products.append((CATALOG[keys[a][1]], values[b][1]))
            used.append((a, b))
        result.append(products)
        if i == 0:
            origin = (keys[0][0], values[0][0])
            require((keys[1][0], values[1][0]) == tuple(1-v for v in origin))
            require(used[1] == tuple(1-v for v in used[0]))
            sent = now()
            wire.send((rid, start, origin, used[0]))
    finish = now()
    end, closed, _ = order(*clock, slot, 'end')
    total = sum((d+1)*(i+1)*(a*10000+b)
                for i, block in enumerate(result) for d, (a, b) in enumerate(block))
    return rid, first, start, sent, finish, end, closed, total


def worker(conn, wire, clock, sync):
    conn.send(True)
    while True:
        work = conn.recv()
        if work is None:
            return
        sync.wait(20)
        conn.send([execute(job, slot, wire, clock) for slot, job in work])


def perm(bit):
    require(type(bit) is int and bit in (0, 1))
    return (bit, 1-bit)


def predict(key, mandate, foreign, origin, use, start, seen):
    a = Transfer("origin", key, seen, *map(perm, origin))
    b = Transfer("use", key, seen, *map(perm, use))
    t = dict(start=start, at=seen, exercise=True)

    def both(right, cautious=False):
        return estimate(key, mandate, a, right, **t,
                        allow_routine_error=cautious).possible

    return [partial(key, mandate, a, **t), partial(key, mandate, b, **t),
            both(b), both(b, True), both(None), both(b._replace(binding=foreign)),
            both(b._replace(keys=b.keys[::-1]))]


def observer(register, wires, target, folder):
    from multiprocessing.connection import wait
    with (folder/'observations.jsonl').open('x', encoding='utf8', newline='\n') as out:
        register.send(True)
        while True:
            registered = register.recv()
            if registered is None:
                return
            register.send(True)
            for _ in range(4):
                ready = wait(wires, timeout=30)
                require(ready)
                wire = ready[0]
                rid, start, origin, use = wire.recv()
                seen = now()
                lane, key, mandate, foreign = registered.pop(rid)
                require(wires[lane] is wire and rid == key.request)
                masks = predict(key, mandate, foreign, origin, use, start, seen)
                target.send((rid, seen, now(), masks))
                line(out, (rid, origin, use, mandate.registered))
            require(not registered)


def receiver(register, source, folder, clock):
    with (folder/'answers.jsonl').open('x', encoding='utf8', newline='\n') as out:
        register.send(True)
        while True:
            slots = register.recv()
            if slots is None:
                return
            register.send(True)
            used = {}
            for _ in range(4):
                require(source.poll(30))
                rid, seen, issued, masks = source.recv()
                received = now()
                slot = slots.pop(rid)
                lock, next_id, active = clock
                with lock:
                    next_id.value += 1
                    seq, live = next_id.value, bool(active[slot])
                    # A passive consumer records the current decision for
                    # the named invocation. No effect on service output.
                    used[rid] = tuple(masks) if live else None
                    applied = now()
                line(out, (rid, seen, issued, received, seq, applied, live, masks))
            require(not slots and len(used) == 4)
            register.send(True)


def collect(folder, smoke):
    ctx = mp.get_context('spawn')
    clock = (ctx.Lock(), ctx.RawValue('q', 0), ctx.RawArray('b', 4))
    sync = ctx.Barrier(2)
    registrations = [ctx.Pipe() for _ in range(4)]
    ports = [pair[0] for pair in registrations]
    workers = [pair[1] for pair in registrations]
    observations = [ctx.Pipe(duplex=False) for _ in range(2)]
    incoming, outgoing = ctx.Pipe(duplex=False)
    children = [
        ctx.Process(target=observer, args=(workers[2], [r for r, _ in observations],
                                           outgoing, folder)),
        ctx.Process(target=receiver, args=(workers[3], incoming, folder, clock)),
        *(ctx.Process(target=worker, args=(workers[lane], observations[lane][1],
                                           clock, sync)) for lane in (0, 1))
    ]

    def ready(port):
        require(port.poll(40) and port.recv() is True)

    folder.mkdir()
    try:
        for proc in children:
            proc.start()
        for port in ports:
            ready(port)
        with (folder/'input.jsonl').open('x', encoding='utf8', newline='\n') as labels, (
             folder/'results.jsonl').open('x', encoding='utf8', newline='\n') as results:
            for i, jobs in enumerate(design(smoke), 1):
                keys = [Binding(str(row[1]), str(row[2]), row[0], uuid4().hex, 1)
                        for row in jobs]
                for row in jobs:
                    line(labels, row)
                ports[2].send({j[0]: (j[2], keys[k], Mandate(keys[k], perm(j[6]), now()), keys[k ^ 2])
                               for k, j in enumerate(jobs)})
                ports[3].send({job[0]: k for k, job in enumerate(jobs)})
                ready(ports[2])
                ready(ports[3])
                for lane in (0, 1):
                    ports[lane].send([(k, jobs[k]) for k in (lane*2, lane*2+1)])
                for port in ports[:2]:
                    require(port.poll(40))
                    for row in port.recv():
                        line(results, row)
                ready(ports[3])
                require(not any(clock[2]) and clock[1].value == i*12)
        for port in ports:
            port.send(None)
        for proc in children:
            proc.join(20)
            require(proc.exitcode == 0)
    finally:
        for proc in children:
            if proc.is_alive():
                proc.terminate()
                proc.join(10)
    pins = {}
    for filename in [folder/(name+'.jsonl') for name in LOGS] + [
            HERE/'PLAN193.md', HERE/'capture193.py', LAB/'phase_buffer_lineage.py',
            HERE/'verify193.py']:
        pins[filename.name] = sha256(filename.read_bytes().replace(b'\r\n', b'\n')).hexdigest()
    with (folder/'manifest.json').open('x', encoding='utf8', newline='\n') as manifest:
        line(manifest, dict(smoke=smoke, sessions=i, seed=SEED, files=pins,
                            python=list(sys.version_info[:3])))
    print(i, 'sessions sealed')


if __name__ == '__main__':
    require(len(sys.argv) in (2, 3) and sys.argv[2:] in ([], ['--smoke']))
    collect(Path(sys.argv[1]).resolve(), bool(sys.argv[2:]))
