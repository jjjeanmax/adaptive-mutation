"""Only our two short-lived, gated numeric workers and in-memory SQL."""
from contextlib import closing, ExitStack
from time import perf_counter_ns as now, sleep
import json
from pathlib import Path
import sqlite3
import sys


def transaction(x, factor, offset):
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('CREATE TABLE outbox(y INTEGER)')
        db.execute('INSERT INTO outbox SELECT ?*?+?', (x, factor, offset))
        lo = now()
        db.commit()
        hi = now()
        [(value,)] = db.execute('SELECT y FROM outbox').fetchall()
        return value, lo, hi


def worker():
    # The parent enrolls this process before it authorizes any computation.
    print('ready', flush=True)
    job = sys.stdin.readline()
    if not job or job.strip() == 'cancel':
        return 2
    print(json.dumps(transaction(*json.loads(job))), flush=True)
    return 0


if __name__ == '__main__' and sys.argv[1:] == ['--worker']:
    sys.exit(worker())

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from random import Random
import subprocess as sp
from threading import Event

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]
from channel368 import commit, digest, require
from phase_end486b import Retirement, RULES
import job298 as win

MODES = ('pause', 'child', 'cancel', 'queued', 'hidden')
STARTS = ('near', 'later')
N = 12
LIMIT = 250_000_000


def load(name):
    return json.loads((HERE/name).read_bytes())


def start(stack):
    proc = sp.Popen([sys._base_executable, '-I', '-B', '-S', str(Path(__file__).resolve()),
                     '--worker'], stdin=sp.PIPE, stdout=sp.PIPE, creationflags=sp.CREATE_NO_WINDOW)

    def done():
        proc.stdin.close()
        proc.wait(timeout=15)
        proc.stdout.close()

    stack.callback(done)
    return proc


def send(proc, args):
    data = 'cancel' if args is None else json.dumps(args)
    proc.stdin.write((data+'\n').encode())
    proc.stdin.flush()


def receive(proc):
    return tuple(json.loads(proc.stdout.readline()))


def signal(proc):
    v = win.wait(int(proc._handle), 0)
    require(v in (0, 258))
    return v == 0


def watch(group, workers, reg, delivered, token, launched, gate, seen, quit_watch):
    """The observer gets no write timestamps, SQL values or trial mode."""
    approved = False
    while not quit_watch.is_set():
        if delivered.is_set() and not approved:
            require(not reg.receipt(reg.sibling, token))
            require(reg.receipt(reg.owner, token))
            require(not reg.receipt(reg.owner, token))
            approved = True
        pending_probe = gate.is_set()
        snapshot = group.sample()
        states = tuple(signal(p) for p in workers)
        reg.sample(reg.owner, snapshot.total, snapshot.active, states)
        if pending_probe:
            seen.set()
        launched.set()
        if len(reg.stamps) == len(RULES):
            return
        sleep(.0002)


def trial(mode, when, x, pool):
    with ExitStack() as stack:
        root, child = workers = (start(stack), start(stack))
        group = win.Group(root, 1, 1)
        stack.callback(group.close)
        win.ok(win.assign(group.job, int(child._handle)))
        group.verify(int(child._handle))
        for p in workers:
            require(p.stdout.readline().strip() == b'ready')
        initial = group.sample()
        require(initial.active == initial.total == 2)
        owner, side = object(), object()
        reg = Retirement(owner, side, initial.total)
        token = reg.accept(owner)
        delivered, gate, seen, launched, quit_watch = (Event() for _ in range(5))
        release, sibling_ready, sibling_done = Event(), Event(), Event()
        hidden_ready, hidden_go, read_go, read_done = (Event() for _ in range(4))
        reading = []
        source = (x,)

        def hidden():
            hidden_ready.set()
            require(hidden_go.wait(10))
            return transaction(x, 11, 17)

        def external():
            require(release.wait(10))
            out = transaction(x, 5, 11)
            delivered.set()
            return out

        def sibling():
            sibling_ready.set()
            require(read_go.wait(10))
            if when == 'later':
                sleep(.015)
            edge = now()
            value = source[0]
            reading.append((edge, now()))
            read_done.set()
            require(sibling_done.wait(10))
            return transaction(value, 7, 13)

        def control():
            quit_watch.set()
            read_go.set()
            sibling_done.set()
            hidden_go.set()
            release.set()

        stack.callback(control)
        outside = pool.submit(external)
        neighbor = pool.submit(sibling)
        require(sibling_ready.wait(10))
        if mode == 'hidden':
            missing = pool.submit(hidden)
            require(hidden_ready.wait(10))
        reg.close(owner)
        monitor = pool.submit(watch, group, workers, reg, delivered, token, launched,
                              gate, seen, quit_watch)
        try:
            require(launched.wait(10))
            writes = {}
            if mode != 'queued':
                release.set()
                writes['service'] = outside.result(10)
            if mode != 'pause':
                send(root, None if mode == 'cancel' else (x, 2, 1))
                if mode != 'cancel':
                    writes['root'] = receive(root)
                require(root.wait(10) == (2 if mode == 'cancel' else 0))
            if mode not in ('child', 'cancel'):
                send(child, (x, 3, 7))
                writes['child'] = receive(child)
                require(child.wait(10) == 0)

            # The observer also runs throughout the pause. It never uses the
            # presence of a probe to decide whether to remove a subscription.
            pause = now()
            gate.set()
            sleep(.008)
            require(seen.is_set() or monitor.done() or seen.wait(1))
            release_at = now()
            if mode == 'pause':
                send(root, (x, 2, 1))
                writes['root'] = receive(root)
            elif mode in ('child', 'cancel'):
                send(child, (x, 3, 7))
                writes['child'] = receive(child)
            elif mode == 'queued':
                release.set()
                writes['service'] = outside.result(10)
            else:
                # Negative control: another accepted numeric write is absent
                # from the observer's ledger. The oracle still records it.
                hidden_go.set()
                writes['hidden'] = missing.result(10)

            # The first read never waits for the watcher or an OS exit.
            available = now()
            read_go.set()
            require(read_done.wait(10) and not neighbor.done())
            [(edge, finish)] = reading
            exit_codes = [p.wait(10) for p in workers]
            monitor.result(10)
            require(reg.retained() and all(reg.live[k] == {side} for k in RULES))
            sibling_done.set()
            sibling_result = neighbor.result(10)
            final = group.sample()
            require(final.total == 2 and final.active == 0)
        finally:
            control()
            monitor.result(10)
        values = {k: v[0] for k, v in writes.items()}
        intervals = {k: v[1:] for k, v in writes.items()}
        logical = (mode, when, x, values, exit_codes, sibling_result[0], reg.retained())
        times = (intervals, pause, release_at, available, edge, finish, reg.stamps)
        return logical, times


def capture(smoke):
    rng = Random(486021)
    docs, pins, ticks = [], [], []
    with ThreadPoolExecutor(max_workers=5) as pool:
        for _ in range(1 if smoke else N):
            modes = list(product(MODES, STARTS))
            rng.shuffle(modes)
            for mode, when in modes:
                data, times = trial(mode, when, rng.randrange(1, 1_000_000), pool)
                docs.append((data, times))
                pins.append(digest(data))
                ticks.append(digest(times))
    return docs, pins, ticks


def score(docs, pins, ticks):
    outcomes, schedule = defaultdict(Counter), defaultdict(Counter)
    periods = defaultdict(list)
    for (record, clock), pin, tick in zip(docs, pins, ticks, strict=True):
        require(digest(record) == pin and digest(clock) == tick)
        mode, when, x, results, codes, neighbor, retained = record
        spans, pause, release, available, edge, finish, stamps = clock
        expected = dict(child=3*x+7, service=5*x+11)
        if mode != 'cancel':
            expected['root'] = 2*x+1
        if mode == 'hidden':
            expected['hidden'] = 11*x+17
        require(retained and neighbor == 7*x+13 and expected == results)
        require(codes == [2 if mode == 'cancel' else 0, 0] and set(spans) == set(expected))
        require(all(0 < lo <= hi for lo, hi in spans.values()))
        lo = max(a for a, _ in spans.values())
        hi = max(b for _, b in spans.values())
        require(pause+8_000_000 <= release <= lo <= hi <= available <= edge <= finish)
        require(set(stamps) == set(RULES))
        prefix = mode+'/'+when
        schedule[prefix].update(n=1, writes=len(results), cancel=int(codes[0] == 2),
                                retained=int(retained), read=1)
        periods[prefix+'/slack'].append(edge-hi)
        for k, stamp in stamps.items():
            ok = hi <= stamp < lo+LIMIT
            outcomes[prefix+'/'+k].update(n=1, early=int(stamp < lo), uncertain=int(lo <= stamp < hi),
                    ok=int(ok), late=int(stamp >= lo+LIMIT), before=int(ok and stamp < edge),
                    after=int(ok and stamp >= edge), before_release=int(stamp < release))
            periods[prefix+'/'+k].append(stamp-hi)

    def summary(v):
        a = sorted(v)
        return [len(a), a[0], a[(len(a)-1)//2], a[(len(a)*95-1)//100], a[-1]]

    return dict(observed=schedule, retire=outcomes, ns={k: summary(v) for k, v in periods.items()})


def audit(doc, count):
    require(len(doc['observed']) == 10 and len(doc['retire']) == 10*len(RULES))
    require(len(doc['ns']) == 10*(len(RULES)+1))
    for mode, when in product(MODES, STARTS):
        prefix = mode+'/'+when
        row = doc['observed'][prefix]
        require(row['read'] == row['retained'] == row['n'] == count)
        require(row['writes'] == count*(3+(mode == 'hidden')-(mode == 'cancel')))
        require(row['cancel'] == count*(mode == 'cancel'))
        for name in (*RULES, 'slack'):
            key = prefix+'/'+name
            n, *v = doc['ns'][key]
            require(n == count and v == sorted(v))
            if name == 'slack':
                require(v[0] >= 0)
                continue
            t = doc['retire'][key]
            require(min(t.values()) >= 0 and t['n'] == count ==
                    sum(t[j] for j in ('early', 'ok', 'uncertain', 'late')))
            require(t['before']+t['after'] == t['ok'] and t['before_release'] <= t['early'])


def main():
    require(sys.argv[1:] in (['--audit'], ['--smoke'], ['--verify'], ['--collect']))
    name = 'seal486b.json'
    result = HERE/'results486b.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode == '--audit':
        saved = load(result.name)
        require(saved['seal'] == load(name))
        audit(saved, N)
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    docs, pins, ticks = capture(smoke)
    seal = {}
    if not smoke:
        meta = dict(modes=list(MODES), starts=list(STARTS), rules=list(RULES), n=N,
                    clock=digest(ticks), python=sys.version.split()[0], sqlite=sqlite3.sqlite_version)
        seal = commit(pins, meta, name) if create else load(name)
        require(seal['observations'] == digest(pins) and seal['blocks'] == len(pins) == N*10)
        require(all(seal[k] == meta[k] for k in ('modes', 'starts', 'rules', 'n')))
        require(not create or seal['clock'] == meta['clock'])
    doc = dict(seal=seal, **score(docs, pins, ticks))
    audit(doc, 1 if smoke else N)
    if smoke:
        print('Technical checks passed', len(docs))
        return
    if create:
        with result.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    saved = load(result.name)
    audit(saved, N)
    require(saved['seal'] == seal and saved['observed'] == doc['observed'])
    require(not create or saved == doc)
    print('486B member counts, arithmetic and subscriptions match. Clocks and races vary.')


if __name__ == '__main__':
    main()
