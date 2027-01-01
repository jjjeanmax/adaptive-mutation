"""Passive race between two memory readers and one measurement subscriber."""
from dataclasses import dataclass
from itertools import zip_longest
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sys
from threading import Thread
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture455 import fit, require, commit, seal_digest, load, c, NAMES, WIDTH
from capture447d import inputs

ARMS = ('notice', 'read', 'notice_bad', 'read_bad')
PAGE = bytes(range(256))*256
CHECK = zlib.crc32(PAGE)


@dataclass(slots=True, eq=False)
class Call:
    owner: object
    rank: int
    kind: str
    published: object = None


class Pool:
    def __init__(self, issue):
        self.issue = issue
        self.lines = [SimpleQueue(), SimpleQueue()]
        self.receipts = SimpleQueue()
        self.inbox = SimpleQueue()
        self.threads = [Thread(target=self.worker, args=(q,)) for q in self.lines]
        self.threads.append(Thread(target=self.predict))
        for t in self.threads:
            t.start()

    def close(self):
        for q in (*self.lines, self.inbox):
            q.put(None)
        for t in self.threads:
            t.join(10)
            require(not t.is_alive())

    def worker(self, queue):
        owner = None
        for msg in iter(queue.get, None):
            try:
                if type(msg) is tuple:
                    owner, cells = msg
                    rank = 0
                    continue
                require(msg.owner is owner and msg.rank == rank)
                seen = msg.published
                start = now()
                kind, code = cells[rank]
                check = zlib.crc32(PAGE)
                end = now()
                require(kind == msg.kind and check == CHECK)
                rank += 1
                self.receipts.put((msg, code, seen, start, end))
            except Exception as exc:
                self.receipts.put(exc)

    def predict(self):
        for item in iter(self.inbox.get, None):
            if type(item) is SimpleQueue:
                item.put(True)
                continue
            call, history = item
            try:
                masks = self.issue(history, call.kind)
                require(call.published is None)
                call.published = (now(), masks)
            except Exception as exc:
                call.published = exc

    def drain(self):
        # Fence only after every read in this generation.
        fence = SimpleQueue()
        self.inbox.put(fence)
        require(fence.get(timeout=10))


def steps(lines, seed):
    rng = Random(seed)
    for i, pair in enumerate(zip_longest(*lines)):
        order = [j for j in (0, 1) if pair[j] is not None]
        rng.shuffle(order)
        yield i, order, rng.randrange(2)


def run(pool, model, lines, arm, seed, flip):
    owners = object(), object()
    if pool:
        for j, cells in enumerate(lines):
            pool.lines[j ^ flip].put((owners[j], cells))
    histories = [(), ()]
    changed = {}
    last = -WIDTH-2
    limit = min(map(len, lines))
    pending = []
    for i, order, victim in steps(lines, seed):
        receipts = {}
        sent = {}
        for j in order:
            op = lines[j][i][0]
            call = Call(owners[j], i, op)
            if pool:
                queue = pool.lines[j ^ flip]
                sent[j] = call, now()
                if arm.startswith('notice'):
                    pool.inbox.put((call, histories[j]))
                queue.put(call)
                if arm.startswith('read'):
                    pool.inbox.put((call, histories[j]))
            else:
                if arm != 'control':
                    call.published = (0, model(histories[j], op))
                sent[j] = call, 0
                receipts[j] = lines[j][i][1], None, 0, 0
        if pool:
            for _ in order:
                result = pool.receipts.get(timeout=10)
                if isinstance(result, Exception):
                    raise result
                call, code, *times = result
                j = owners.index(call.owner)
                require(j not in receipts and sent[j][0] is call)
                receipts[j] = (code, *times)
        # An error can be injected only after both actual completions.
        if (len(order) == 2 and i > last+WIDTH+1 and i+WIDTH+1 < limit
                and receipts[0][0] == receipts[1][0]
                and sent[0][0].kind != sent[1][0].kind):
            changed[i] = victim
            last = i
        overlap = (len(order) == 2 and
                   max(r[2] for r in receipts.values()) < min(r[3] for r in receipts.values()))
        for j in order:
            call, start = sent[j]
            code, seen, read, end = receipts[j]
            require((call.kind, code) == lines[j][i] and start <= read <= end)
            kind = (sent[1-j][0].kind if arm.endswith('_bad') and changed.get(i) == j
                    else call.kind)
            histories[j] = histories[j][1-WIDTH:] + ((kind, code),)
            pending.append((j, call, start, seen, read, end, overlap))
    if pool and arm != 'control':
        pool.drain()
    results = {}
    for j, call, start, seen, read, end, overlap in pending:
        packet = call.published
        if isinstance(packet, Exception):
            raise packet
        require((packet is None) == (arm == 'control'))
        ready, masks = packet if packet else (start, ())
        require(start <= ready and (seen is None or seen is packet and ready <= read))
        results[call.rank, j] = masks, (ready-start, read-start, end-start,
                                        int(seen is not None), int(overlap))
    return results, changed


def block(lines, rng, pool, model):
    seed = rng.randrange(2**32)
    order = [*ARMS, 'control']
    rng.shuffle(order)
    results = {}
    planned = None
    flips = []
    for arm in order:
        flip = rng.randrange(2)
        flips.append(flip)
        results[arm], changed = run(pool, model, lines, arm, seed, flip)
        require(planned is None or changed == planned)
        planned = changed
    lag = {(i+d, j):d for i,j in changed.items() for d in range(1, WIDTH+2)}
    outputs, clocks = [], []
    for i, j in sorted(results['control']):
        pos = i,j
        good, bad = results['notice'][pos][0], results['notice_bad'][pos][0]
        require(good == results['read'][pos][0] and bad == results['read_bad'][pos][0])
        d = lag.get(pos, 0)
        if d == 0 or d > WIDTH:
            require(good == bad)
        require(len(good) == len(bad) == len(NAMES) and
                all(type(m) is int and 1 <= m <= 63 for m in (*good, *bad)))
        outputs.append((i, j, d, good, bad))
        clocks.append([results[arm][pos][1] for arm in ('control', *ARMS)])
    require(len(outputs) == sum(map(len, lines)))
    return outputs, clocks, (seed, order, flips, sorted(changed.items()))


class Dummy:
    def issue(self, h, op):
        return (1 + sum(ord(k) for k, _ in h) % 62,) * len(NAMES)


def capture(live, smoke):
    rng = Random(455021)
    if smoke:
        model = Dummy()
        sessions = [('smoke', k, [[('G', 200)]*18, [('D', 200)]*20]) for k in range(4)]
    else:
        model = fit()
        sessions = [(src, key, [[(c.a.operation(r), r[4]) for r in line] for line in raw])
                    for src, key, raw in inputs()]
    rng.shuffle(sessions)
    pool = Pool(model.issue) if live else None
    records, pins, timing = [], [], []
    n = edits = 0
    try:
        for src, key, lines in sessions:
            out, clock, plan = block(lines, rng, pool, model.issue)
            n += len(out)
            edits += len(plan[-1])
            pins.append(seal_digest([src, key, lines, plan, out]))
            timing.append(seal_digest(clock))
            records.append((src, key, out, clock))
    finally:
        if pool:
            pool.close()
    require(smoke or (len(records) == 48 and n == 29190))
    require(edits > 0)
    return records, pins, dict(calls=n, substitutions=edits, methods=list(NAMES),
                               orders=list(ARMS)), seal_digest(timing)


def main():
    require(sys.argv[1:] in (['--collect'], ['--smoke'], ['--verify']))
    action = sys.argv[1]
    path = HERE/'results455b.json'
    create = action == '--collect'
    if create:
        require(not path.exists() and not (HERE/'seal455b.json').exists())
    records, pins, info, clock = capture(action != '--verify', action == '--smoke')
    if action == '--smoke':
        duplicate, other, meta, _ = capture(False, True)
        require(other == pins and info == meta and len(records) == len(duplicate))
        print(info)
        return
    seal = (commit(pins, dict(**info, clock=clock), 'seal455b.json') if create
            else load('seal455b.json'))
    require(seal['blocks'] == len(records) and seal['observations'] == seal_digest(pins)
            and all(seal[k] == v for k,v in info.items()))
    if create:
        require(seal['clock'] == clock)
    from score455b import score, check
    data = score(records, ARMS, NAMES, inputs)
    if create:
        check(data, data, info, ARMS, NAMES)
        with path.open('x', encoding='utf8', newline='\n') as f:
            json.dump(dict(seal=seal, metrics=data), f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    saved = load(path.name)
    require(saved['seal'] == seal)
    check(data, saved['metrics'], info, ARMS, NAMES)
    for arm in ARMS:
        section = saved['metrics'][arm]['affected']
        print(arm, section['n'], section['returns'], section['either'])


if __name__ == '__main__':
    main()
