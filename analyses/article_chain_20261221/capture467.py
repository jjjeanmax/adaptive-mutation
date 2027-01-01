"""An external clock and single-producer FIFO, local SQLite service, no network."""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
from itertools import groupby
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import multiprocessing as mp
import sqlite3
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture466d import SOURCES, LIMIT, load, require, commit, seal_digest, source_rows
from capture461c import c
from phase_scope467 import refine, build, Scoped
from phase_admission466 import Lane

RULES = ('open', 'copy', 'simple', 'blended', 'direct', 'scope')
LOADS = dict(serial=0, light=80000, heavy=4000)
N = 24
LABELS = ('start', 'q1', 'q2', 'q3', 'q4', 'q5', 'back', 'repeat', 'side', 'quiet')
TRUE = (0, 1, 2, 3, 4, 5, 0, 1, 0, 0)
ALPHABET = 'GDCRXOHJL'
CAP = 128
TIMEOUT = 15


def coarse(op):
    return 'C' if op == 'L' else op


def sources():
    ordinary = source_rows()
    rows = []
    for path, digest in c.a.PINS.items():
        name = Path(path).stem
        if name not in SOURCES:
            continue
        data = c.safe(c.a.BASE / path).read_bytes()
        require(sha256(data).hexdigest() == digest)
        for rec in json.loads(zlib.decompress(data)):
            if rec['split'] != 'train':
                continue
            for actor in c.ref.ACTORS:
                key = name, rec['split'], rec['id'], actor
                line = [(refine(c.a.operation(x), x[3]), x[4], x[6])
                        for x in rec['rows'] if x[5] == actor]
                rows.append((key, line))
    require([(k, collapse(a)) for k, a in rows] == ordinary)
    return rows


def collapse(line):
    return [(coarse(o), k, q) for o, k, q in line]


def pieces(lines):
    # Same eligibility as 466d, project back for an exact comparison.
    from capture466d import fragments
    buckets = [[] for _ in range(6)]
    for line in lines:
        for q, part in groupby(line, key=lambda x: x[2]):
            segment = [(op, k) for op, k, _ in part]
            if q == 0:
                if len(segment) >= 56 and segment[0][0] == 'G':
                    buckets[0].append(segment)
                continue
            h = segment[-8:]
            if len(h) != 8 or q == 1 and h[-1][0] != 'G':
                continue
            if q == 2 and (h[-1][1] != 200 or any(o != 'O' for o, k in h)):
                continue
            if q == 4 and ''.join(o for o, k in h) != 'HJ'*4:
                continue
            if q >= 3 and any(k != 200 for o, k in h):
                continue
            buckets[q].append(h)
    require([[[(coarse(o), k) for o, k in h] for h in b] for b in buckets] ==
            fragments([collapse(a) for a in lines]))
    return buckets


def examples(rows, smoke):
    for src in SOURCES:
        b = pieces([line for k, line in rows if k[0] == src])
        for n in range(1 if smoke else N):
            rng = Random(f'467/block/{src}/{n}/{smoke}')
            for ending in rng.sample((6, 7, 9), 3):
                def piece(q, segment):
                    size = rng.randint(1, 8)
                    p = rng.randrange(len(segment) - size + 1)
                    return [(o, k, q) for o, k in segment[p:p+size]]
                first, last, side = rng.sample(b[0], 3)
                active = piece(0, first)
                for q in range(1, 6):
                    active += piece(q, rng.choice(b[q]))
                if ending != 9:
                    active += piece(ending, last if ending == 6 else rng.choice(b[1]))
                p = rng.randrange(len(side) - len(active) + 1)
                focus = rng.randrange(2)
                commands = []
                for j, a in enumerate(active):
                    for i in rng.sample((0, 1), 2):
                        commands.append((i, *(a if i == focus else (*side[p+j], 8))))
                jitter = [rng.randrange(50, 151) for _ in range(len(commands))]
                orders = [(mode, rng.sample(RULES, len(RULES)))
                          for mode in rng.sample(list(LOADS), len(LOADS))]
                yield (src, n, ending), commands, jitter, orders


def deadlines(jitter, mode):
    period = LOADS[mode]
    due = [0]
    for j in jitter:
        due.append(due[-1] + period*j//100)
    return due


def source(pipe, ready, ack, queue):
    # The producer never waits for a service response under external load.
    while True:
        task = pipe.recv()
        if task is None:
            return
        commands, due, serial, silent = task
        changes, emitted, active = {}, [], {}
        origin = now()
        for j, (i, op, label) in enumerate(commands):
            if serial and j:
                require(ack.acquire(timeout=TIMEOUT))
            while now() - origin < due[j]:
                pass
            if active.get(i) != label:
                active[i] = label
                changes[label] = now()
            queue[j] = 2*ALPHABET.index(op) + i
            sent = now()
            ready.release()
            emitted.append(sent)
        if serial:
            require(ack.acquire(timeout=TIMEOUT))
        if silent:
            while now() - origin < due[-1]:
                pass
            lane = next(i for i, label in active.items() if label == 5)
            active[lane] = 9
            changes[9] = now()
        pipe.send((origin, changes, emitted))


SCHEMA = """
create table source(slot integer primary key,value integer);
insert into source values(0,2187),(1,2187);
create table pending(slot integer,kind text);
create table sink(slot integer,kind text,amount integer);
create table received(slot integer,kind text,amount integer);
create trigger receipt after insert on sink begin
  insert into received values(new.slot,new.kind,new.amount);
end;
"""


def consume(db, tables, rule, ready, ack, queue, serial, codes):
    control = rule in ('open', 'copy')
    full = rule in ('direct', 'scope')
    lanes = [Lane() if control else Scoped(tables[rule]) for _ in range(2)]
    out = []
    for j in range(len(codes)):
        require(ready.acquire(timeout=TIMEOUT))
        received = now()
        a, i = divmod(queue[j], 2)
        op = ALPHABET[a]
        lane = lanes[i]
        if control:
            ticket = lane.accept(coarse(op))
            mask = 63
        else:
            ticket, mask = lane.accept(op if full else coarse(op))
        issued = now()
        db.execute('insert into pending values(?,?)', (i, op))
        slot, kind = db.execute('select * from pending').fetchone()
        gate = now()
        value = db.execute('select value from source where slot=?', (slot,)).fetchone()[0]
        db.execute('insert into sink values(?,?,?)', (slot, kind, value))
        db.execute('delete from pending')
        if control:
            lane.release(ticket)
        else:
            lane.release(ticket, codes[j])
        end = now()
        if serial:
            ack.release()
        out.append((mask, received, issued, gate, end))
    for lane in lanes:
        lane.close()
    return out


class Producer:
    def __init__(self):
        ctx = mp.get_context('spawn')
        self.ready, self.ack = ctx.Semaphore(0), ctx.Semaphore(0)
        self.pipe, remote = ctx.Pipe()
        self.queue = ctx.RawArray('i', CAP)
        self.worker = ctx.Process(target=source, args=(remote, self.ready, self.ack, self.queue))
        self.worker.start()
        remote.close()

    def close(self):
        try:
            self.pipe.send(None)
        finally:
            self.pipe.close()
            self.worker.join(TIMEOUT+1)
            if self.worker.is_alive():
                self.worker.terminate()
                self.worker.join()
            require(self.worker.exitcode == 0)

    def serve(self, tables, rule, commands, due, mode, silent):
        require(0 < len(commands) <= CAP)
        serial = mode == 'serial'
        work = [(i, o, q) for i, o, k, q in commands]
        codes = [k for i, o, k, q in commands]
        with closing(sqlite3.connect(':memory:')) as db:
            db.executescript(SCHEMA)
            # Arm before first arrival. The worker receives only one job at a time.
            self.pipe.send((work, due, serial, silent))
            out = consume(db, tables, rule, self.ready, self.ack, self.queue, serial, codes)
            require(self.pipe.poll(TIMEOUT))
            origin, changes, emitted = self.pipe.recv()
            require(db.execute('select * from received order by rowid').fetchall() ==
                    [(i, o, 2187) for i, o, k, q in commands])
        return ([x[0] for x in out], (origin, changes, [
            (t, *x[1:]) for t, x in zip(emitted, out, strict=True)]))


def validate(commands, due, clock, serial):
    origin, changes, rows = clock
    seen = set()
    prior = arrival = origin
    for j, ((_, _, _, label), times) in enumerate(zip(commands, rows, strict=True)):
        sent, received, issue, read, end = times
        require(origin+due[j] <= sent <= received <= issue <= read <= end)
        require(arrival <= sent and prior <= received and (not serial or prior <= sent))
        if label not in seen:
            require(max(arrival, origin+due[j]) <= changes[label] <= sent)
            seen.add(label)
        prior, arrival = end, sent
    if 9 in changes:
        require(changes[9] >= max(origin+due[-1], arrival))
        require(not serial or changes[9] >= prior)
        seen.add(9)
    require(set(changes) == seen)
    require(len(seen) == 8 and seen.issuperset([*range(6), 8]))


def fit(rows):
    tables, prep = {}, {}
    for src in SOURCES:
        lines = [a for k, a in rows if k[0] != src]
        tables[src] = {}
        for rule in RULES[2:]:
            ext = rule in ('direct', 'scope')
            training = lines if ext else [collapse(line) for line in lines]
            t = now()
            tables[src][rule], size = build(training, direct=rule in ('direct', 'simple'))
            prep[f'{src}/{rule}'] = dict(states=size, ns=now()-t)
    return tables, prep


def capture(smoke):
    rows = sources()
    tables, prep = fit(rows)
    records, pins, ticks = [], [], []
    with closing(Producer()) as p:
        for key, commands, jitter, orders in examples(rows, smoke):
            masks, clocks = {}, {}
            for mode, order in orders:
                due = deadlines(jitter, mode)
                clock = {}
                for rule in order:
                    answers, t = p.serve(tables[key[0]], rule, commands, due, mode, key[2] == 9)
                    validate(commands, due, t, mode == 'serial')
                    require(all(0 < a <= 63 for a in answers))
                    require(answers == masks.setdefault(rule, answers))
                    clock[rule] = t
                clocks[mode] = clock
            pins.append(seal_digest((key, commands, jitter, orders, masks)))
            ticks.append(seal_digest(clocks))
            records.append((masks, clocks))
    return rows, records, pins, ticks, prep


def until_next(changes, label):
    if label < 5:
        return changes[label+1]
    if label == 5:
        return next(changes[i] for i in (6, 7, 9) if i in changes)
    # Right-censored state, no subsequent observed boundary on this lane.
    return None


def phase_at(changes, label, t):
    if label == 8:
        return 0
    return TRUE[max((q for q, start in changes.items() if q != 8 and start <= t),
                    key=lambda q: (changes[q], q))]


def eligible(due, clock, j, label, first, controls):
    origin, changes, ticks = clock
    sent, received, issued, gate, end = ticks[j]
    start = changes[label] if first else sent
    cutoff = until_next(changes, label)
    fresh = cutoff is None or issued < cutoff
    recent = cutoff is None or gate < cutoff
    ctrl_fresh = ctrl_offered = True
    local = issued < gate and end-start < LIMIT
    paired = strict = local
    for t0, transitions, rows in controls:
        b, _, _, p, e = rows[j]
        change = until_next(transitions, label)
        ctrl_fresh &= change is None or p < change
        ctrl_offered &= not due[-1] or e-(t0+due[j]) < LIMIT
        f = transitions[label] if first else b
        paired &= e-f < LIMIT and issued-sent < p-b
        strict &= issued-origin < p-t0 and issued-start < p-f
    # In paced modes also enforce the budget relative to the offered schedule.
    offered = local and (due[-1] == 0 or end-(origin+due[j]) < LIMIT)
    precise = paired and strict and recent and offered and ctrl_offered and ctrl_fresh
    return (local, paired, paired and strict, precise, fresh,
            cutoff is not None and received >= cutoff, recent, ctrl_fresh)


def quantiles(data):
    data = sorted(data)
    n = len(data)
    return dict(n=n, total=sum(data), p50=data[(n-1)//2], p95=data[(95*n-1)//100], peak=data[-1])


def score(rows, records, pins, ticks, smoke):
    actual = defaultdict(Counter)
    by, delays, block = defaultdict(Counter), defaultdict(list), defaultdict(Counter)
    for (key, commands, jitter, orders), (masks, clocks), pin, tick in zip(
            examples(rows, smoke), records, pins, ticks, strict=True):
        src, n, ending = key
        require(pin == seal_digest((key, commands, jitter, orders, masks)) and tick == seal_digest(clocks))
        for mode, order in orders:
            due = deadlines(jitter, mode)
            ctrl = [clocks[mode][ref] for ref in ('open', 'copy')]
            for rule in RULES:
                clock = clocks[mode][rule]
                origin, changes, stamps = clock
                seen = set()
                for j, (_, _, _, label) in enumerate(commands):
                    q = TRUE[label]
                    mask = masks[rule][j]
                    first = label not in seen
                    seen.add(label)
                    ok, err = mask == 1 << q, not mask & (1 << q)
                    local, pair, strict, valid, fresh, queued, recent, comparable = eligible(
                        due, clock, j, label, first, ctrl)
                    sent, received, issued, gate, end = stamps[j]
                    delay = dict(fifo=received-sent, compute=issued-received, until_answer=issued-sent,
                                 work=end-received, response=end-sent)
                    if due[-1]:
                        delay.update(lag=sent-origin-due[j], offered=end-origin-due[j])
                    if first:
                        delay['from_change'] = issued-changes[label]
                    for name, val in delay.items():
                        delays[f'{mode}/{rule}/{name}'].append(val)
                    at_issue = phase_at(changes, label, issued)
                    at_gate = phase_at(changes, label, gate)
                    for when, phase in [('issue', at_issue), ('read', at_gate)]:
                        current = actual[f'{mode}/{rule}/{when}/{phase}']
                        current.update(n=1, h=int(mask == 1 << phase),
                                       e=int(not mask & 1 << phase), shifted=int(phase != q))
                    row = by[f'{mode}/{rule}/{LABELS[label]}']
                    row.update(n=1, h=int(ok), e=int(err), w=int(first), first=int(first and ok),
                               excluded=int(first and err), local=int(local and ok),
                               read_fresh=int(recent), crossed=int(fresh and not recent),
                               control_stale=int(not comparable),
                               issue_h=int(mask == 1 << at_issue), issue_e=int(not mask & 1 << at_issue),
                               gate_h=int(mask == 1 << at_gate), gate_e=int(not mask & 1 << at_gate),
                               fresh_correct=int(recent and local and ok), strict_old=int(strict and ok and not valid),
                               pair=int(pair and ok), strict=int(strict and ok),
                               valid=int(ok and valid), possible=int(valid), stale=int(not fresh),
                               in_fifo=int(queued), live=int(ok and local and fresh),
                               local_possible=int(local), first_live=int(first and local and fresh and ok),
                               first_strict=int(first and strict and ok), first_valid=int(first and valid and ok),
                               first_stale=int(first and not fresh), twin_e=int(not mask & 1),
                               stale_h=int(ok and not fresh), changed=int(mask != masks['blended'][j]),
                               missed=int(bool(due[-1] and end-origin-due[j] >= LIMIT)),
                               behind=int(bool(due[-1] and j+1<len(commands) and end-origin>=due[j+1])))
                    index = block[src, n, mode, rule]
                    index.update(valid=int(ok and valid), e=int(err), h=int(ok),
                                 first=int(first and valid and ok))
                if ending == 9:
                    by[f'{mode}/{rule}/quiet'].update(n=1, w=1)
    pairs = defaultdict(Counter)
    for (src, n, mode, rule), a in block.items():
        if rule != 'scope':
            continue
        for other in ('direct', 'blended', 'simple'):
            b = block[src, n, mode, other]
            for metric in ('h', 'valid', 'e', 'first'):
                delta = a[metric]-b[metric]
                pairs[f'{src}/{mode}/{other}/{metric}'].update(
                    n=1, up=int(delta>0), down=int(delta<0), delta=delta)
    return dict(by=by, actual=actual, delays={k:quantiles(v) for k,v in delays.items()}, pairs=pairs)


FIXED = ('n', 'w', 'h', 'first', 'e', 'excluded', 'twin_e', 'changed')


def audit(doc, smoke=False):
    for k, x in doc['by'].items():
        mode, rule, label = k.split('/')
        if label == 'quiet':
            require(x == dict(n=2 if smoke else 2*N, w=2 if smoke else 2*N))
            continue
        require(x['valid'] <= x['strict'] <= x['pair'] <= x['local'] <= x['h'] <= x['n']-x['e'])
        require(x['first_valid'] <= x['first_live'] <= x['first'] <= x['w']-x['excluded'])
        require(x['valid'] <= x['live'] <= x['h']-x['stale_h'])
        require(x['in_fifo'] <= x['stale'] <= x['n'])
        require(x["read_fresh"] + x["crossed"] + x["stale"] == x["n"])
        require(x["valid"] <= x["fresh_correct"] and x["valid"] + x["strict_old"] == x["strict"])
        require(mode != 'serial' or not x['stale'])
        for name in FIXED:
            require(x[name] == doc['by'][f'serial/{rule}/{label}'][name])
    require(len(doc['by']) == len(RULES)*len(LOADS)*len(LABELS))


def main():
    require(sys.argv[1:] in (['--audit'], ['--collect'], ['--smoke'], ['--verify']))
    result = HERE/'results467.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode == '--audit':
        saved = load(result.name)
        require(saved['seal'] == load('seal467.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal467.json').exists())
    rows, records, pins, ticks, prep = capture(smoke)
    seal = {}
    if not smoke:
        meta = dict(rules=list(RULES), loads=LOADS, clock=seal_digest((ticks, prep)))
        seal = commit(pins, meta, 'seal467.json') if create else load('seal467.json')
        require(seal['blocks'] == len(pins) == 6*N and seal['observations'] == seal_digest(pins))
        require(not create or meta['clock'] == seal['clock'])
    doc = dict(seal=seal, prep=prep, **score(rows, records, pins, ticks, smoke))
    audit(doc, smoke)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    saved = load(result.name)
    require(saved['seal'] == seal)
    audit(saved)
    for key, x in saved['by'].items():
        for name in FIXED:
            require(x.get(name) == doc['by'][key].get(name))
    print(saved['by']['light/scope/q1'])


if __name__ == '__main__':
    main()
