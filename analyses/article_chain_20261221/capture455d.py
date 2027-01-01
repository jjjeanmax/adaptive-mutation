"""Publish speculative rows on completed work. Confirm once in the actual reader."""
from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture455b as prior
from capture455b import (require, fit, commit, seal_digest, load, inputs, steps, c,
                         NAMES, WIDTH, PAGE, CHECK, SimpleQueue, zlib)
from phase_request_graph402 import OPS
from score455d import timing, score, check

ARMS = ('direct','prepared','direct_bad','prepared_bad')
KINDS = tuple(sorted(OPS))


@dataclass(slots=True, eq=False)
class Slot:
    owner: object
    rank: int
    packet: object = None


def take(slot, owner, rank, op):
    p = slot.packet
    if p is None or slot.owner is not owner or slot.rank != rank:
        return None
    if isinstance(p, Exception):
        raise p
    return p[1].get(op)


class Workers(prior.Pool):
    def predict(self):
        @lru_cache(maxsize=16384)
        def table(h):
            return {op:self.issue(h,op) for op in KINDS}

        for item in iter(self.inbox.get, None):
            if type(item) is SimpleQueue:
                item.put(True)
                continue
            cell, h, op = item
            try:
                row = table(h) if op is None else {op:self.issue(h,op)}
                require(cell.packet is None)
                cell.packet = now(), row
            except Exception as exc:
                cell.packet = exc

    def worker(self, queue):
        for msg in iter(queue.get, None):
            try:
                if len(msg) == 2:
                    owner, cells = msg
                    rank = 0
                    continue
                arrival = now()
                cell, op, request = msg
                mask = take(cell, owner, rank, op)
                confirmed = now()
                read = now()
                actual, code = cells[rank]
                check_sum = zlib.crc32(PAGE)
                end = now()
                require(cell.owner is owner and rank == cell.rank and op == actual
                        and check_sum == CHECK)
                rank += 1
                self.receipts.put((request, code, mask, arrival, confirmed, read, end))
            except Exception as exc:
                self.receipts.put(exc)


def execute(pool, issue, lines, arm, seed, flip, ordering):
    warm = arm.startswith('prepared')
    enabled = arm != 'control'
    histories = [(), ()]
    changed = {}
    last = -WIDTH-2
    limit = min(map(len, lines))
    pending = []
    start = now()
    owners = object(), object()
    if pool:
        for j, cells in enumerate(lines):
            pool.lines[j ^ flip].put((owners[j], cells))

    def prepare(rank):
        active = {}
        for j, lane in enumerate(lines):
            if rank < len(lane):
                active[j] = Slot(owners[j], rank)
                if warm and pool:
                    pool.inbox.put((active[j], histories[j], None))
        return active

    slots = prepare(0)
    for i, order, victim in steps(lines, seed):
        sent = {}
        receipts = {}
        for j in order:
            cell = slots[j]
            before = cell.packet is not None
            op = lines[j][i][0]
            token = object()
            sent[j] = cell, before, op, token, now()
            if pool:
                if enabled and not warm and ordering[i,j]:
                    pool.inbox.put((cell,histories[j],op))
                pool.lines[j ^ flip].put((cell,op,token))
                if enabled and not warm and not ordering[i,j]:
                    pool.inbox.put((cell,histories[j],op))
            else:
                if enabled:
                    cell.packet = 0, ({k:issue(histories[j],k) for k in KINDS} if warm
                                      else {op:issue(histories[j],op)})
                receipts[j] = lines[j][i][1], None, 0, 0, 0, 0
        if pool:
            for _ in order:
                reply = pool.receipts.get(timeout=10)
                if isinstance(reply, Exception):
                    raise reply
                j = next(j for j in order if sent[j][3] is reply[0])
                require(j not in receipts)
                receipts[j] = reply[1:]
        restart = now()
        if (len(order) == 2 and i > last+WIDTH+1 and i+WIDTH+1 < limit
                and receipts[0][0] == receipts[1][0] and sent[0][2] != sent[1][2]):
            changed[i] = victim
            last = i
        for j in order:
            cell, before, op, _, posted = sent[j]
            code, mask, *stamps = receipts[j]
            require((op, code) == lines[j][i])
            kind = (sent[1-j][2] if arm.endswith('_bad') and changed.get(i) == j else op)
            histories[j] = histories[j][1-WIDTH:] + ((kind, code),)
            pending.append((j, cell, op, mask, before, start, posted, stamps))
        slots = prepare(i+1)
        start = restart
    if pool and enabled:
        pool.drain()
    results = {}
    for j, cell, op, mask, before, start, posted, stamps in pending:
        packet = cell.packet
        if isinstance(packet, Exception):
            raise packet
        require((packet is not None) == enabled)
        if enabled:
            require(set(packet[1]) == (OPS if warm else {op}))
        answers = packet[1][op] if enabled else ()
        tm = ()
        if pool:
            arrival, confirmed, read, end = stamps
            ready = packet[0] if packet else start
            require(start <= posted <= arrival <= confirmed <= read <= end and ready >= start)
            require(mask is None or (mask is answers and ready <= confirmed))
            require(not before or warm and ready <= posted and mask is not None)
            tm = (int(before), int(mask is not None), posted-start, ready-start,
                  arrival-start, confirmed-start, read-start, end-start)
        results[cell.rank,j] = answers, tm
    return results, changed


def block(lines, rng, schedule, pool, issue):
    seed = rng.randrange(2**32)
    order = [*prior.ARMS,'control']
    rng.shuffle(order)
    plans = dict(zip(prior.ARMS, ARMS, strict=True))
    plans['control'] = 'control'
    flips, results, planned = [], {}, None
    ordering = {(i,j):schedule.randrange(2) for j in range(2) for i in range(len(lines[j]))}
    for name in order:
        flip = rng.randrange(2)
        flips.append(flip)
        arm = plans[name]
        results[arm], changed = execute(pool, issue, lines, arm, seed, flip, ordering)
        require(planned is None or planned == changed)
        planned = changed
    lag = {(i+d,j):d for i,j in changed.items() for d in range(1,WIDTH+2)}
    outputs, clocks = [], []
    for pos in sorted(results['control']):
        good, bad = results['direct'][pos][0], results['direct_bad'][pos][0]
        require(good == results['prepared'][pos][0] and bad == results['prepared_bad'][pos][0])
        d = lag.get(pos, 0)
        require(1 <= d <= WIDTH or good == bad)
        outputs.append((*pos,d,good,bad))
        clocks.append([results[arm][pos][1] for arm in ('control',*ARMS)])
    require(len(outputs) == sum(map(len,lines)))
    return outputs, clocks, (seed,order,flips,sorted(changed.items()))


def capture(live, smoke):
    rng, schedule = Random(455021), Random(455041)
    if smoke:
        model = prior.Dummy()
        sessions = [('smoke', k, [[('G',200)]*18, [('D',200)]*20]) for k in range(4)]
    else:
        model = fit()
        sessions = [(src,key,[[(c.a.operation(r),r[4]) for r in line] for line in raw])
                    for src,key,raw in inputs()]
    rng.shuffle(sessions)
    records, pins, times = [], [], []
    pool = Workers(model.issue) if live else None
    try:
        for src,key,lines in sessions:
            out, clock, plan = block(lines, rng, schedule, pool, model.issue)
            pins.append(seal_digest([src,key,lines,plan,out]))
            times.append(seal_digest(clock))
            records.append((src,key,out,clock))
    finally:
        if pool:
            pool.close()
    n = sum(len(r[2]) for r in records)
    if not smoke:
        require(n == 29190 and len(pins) == 48 and
                seal_digest(pins) == load('seal455b.json')['observations'])
    return records, pins, dict(calls=n, methods=list(NAMES), arms=list(ARMS)), seal_digest(times)


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    action = sys.argv[1]
    path = HERE/'results455d.json'
    create = action == '--collect'
    if create:
        require(not path.exists() and not (HERE/'seal455d.json').exists())
    records, pins, info, clock = capture(action != '--verify', action == '--smoke')
    if action == '--smoke':
        old = Slot(object(),1,(0,{'G':(1,)}))
        require(take(old,object(),1,'G') is take(old,old.owner,2,'G')
                is take(old,old.owner,1,'D') is None)
        require(take(old,old.owner,1,'G') == (1,))
        require(capture(False,True)[1] == pins == prior.capture(False, True)[1])
        print(info, timing(records,ARMS)['prepared']['read_ns'])
        return
    summary = timing(records,ARMS) if create else load(path.name)['timing']
    meta = dict(**info, timing=seal_digest(summary))
    seal = (commit(pins,dict(**meta,clock=clock),'seal455d.json') if create
            else load('seal455d.json'))
    require(seal['blocks'] == len(records) and seal['observations'] == seal_digest(pins)
            and all(seal[k] == v for k,v in meta.items()))
    if create:
        require(seal['clock'] == clock)
    metrics = score(records,ARMS,NAMES,inputs)
    if create:
        check(metrics, metrics, ARMS,NAMES)
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,metrics=metrics,timing=summary),f,sort_keys=True,
                      separators=(',',':'))
            f.write('\n')
    old = load(path.name)
    require(old['seal'] == seal)
    check(metrics,old['metrics'],ARMS,NAMES)
    for arm in ARMS:
        t = old['metrics'][arm]['all']
        print(arm,t['before'],t['seen'],t['either'])


if __name__ == '__main__':
    main()
