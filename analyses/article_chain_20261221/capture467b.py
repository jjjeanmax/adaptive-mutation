"""An estimator at publication and the same forecast at receipt.

Executable with Python 3.12. All messages and feedback stay in local memory.
"""
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import multiprocessing as mp
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture467 as a
from capture467 import (SOURCES, LABELS, ALPHABET, LOADS, LIMIT, TRUE, CAP, TIMEOUT,
                        Lane, Scoped, deadlines, sources, eligible, validate, commit,
                        require, seal_digest, load, quantiles, until_next)
from phase_pending467b import build, Pending

RULES = ('open', 'copy', 'scope', 'direct', 'early', 'plain', 'blind')
BEFORE = ('early', 'plain', 'blind')


def models(rows):
    out, prep = {}, {}
    for src in SOURCES:
        lines = [line for k, line in rows if k[0] != src]
        tables = {}
        for rule in ('early', 'plain'):
            t = now()
            tables[rule], n = build(lines, direct=rule == 'plain')
            prep[f'{src}/{rule}'] = dict(states=n, ns=now()-t)
        tables['blind'] = tables['early']
        out[src] = tables
    return out, prep


def source(pipe, ready, ack, queue, codes):
    tables, prep = models(sources())
    pipe.send(prep)
    while True:
        task = pipe.recv()
        if task is None:
            return
        src, commands, due, serial, silent, rule = task
        changes, emitted, active = {}, [], {}
        early = rule in BEFORE
        lines = [Pending(tables[src][rule]) for _ in range(2)] if early else []
        history = []
        completed = 0

        def observe(wait):
            nonlocal completed
            require(completed < len(history))
            if not (ack.acquire(timeout=TIMEOUT) if wait else ack.acquire(False)):
                require(not wait)
                return False
            line, token = history[completed]
            if early and rule != 'blind':
                line.finish(token, codes[completed])
            completed += 1
            return True

        origin = now()
        for j, (i, op, label) in enumerate(commands):
            if serial and j:
                observe(True)
            while now()-origin < due[j]:
                pass
            if active.get(i) != label:
                active[i] = label
                changes[label] = now()
            start = now()
            if early and not serial and rule != 'blind':
                while completed < j and observe(False):
                    pass
            cutoff = now()
            if early:
                line = lines[i]
                token, mask = line.begin(op)
                history.append((line, token))
            else:
                history.append((None, None))
                mask = 63
            queue[j] = (2*ALPHABET.index(op) + i)*64 + mask
            sent = now()
            ready.release()
            emitted.append((start, sent, -1 if rule == 'blind' else completed, mask, cutoff))
        if serial:
            observe(True)
        if silent:
            while now()-origin < due[-1]:
                pass
            lane = next(i for i, label in active.items() if label == 5)
            active[lane] = 9
            changes[9] = now()
        while completed < len(commands):
            observe(True)
        if early:
            if rule == 'blind':
                for line, token in history:
                    line.finish(token, None)
            for line in lines:
                line.close()
        pipe.send((origin, changes, emitted))


def serve(p, key, work, codes, due, mode, rule, tables):
    serial = mode == 'serial'
    local = rule in ('direct', 'scope')
    lanes = [Scoped(tables[rule]) if local else Lane() for _ in range(2)]
    output = []
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript(a.SCHEMA)
        p.pipe.send((key[0], work, due, serial, key[2] == 9, rule))
        for j in range(len(work)):
            require(p.ready.acquire(timeout=TIMEOUT))
            received = now()
            sym, mask = divmod(p.queue[j], 64)
            aidx, i = divmod(sym, 2)
            op = ALPHABET[aidx]
            lane = lanes[i]
            if local:
                ticket, mask = lane.accept(op)
            else:
                ticket = lane.accept(a.coarse(op))
            issued = now()
            db.execute('insert into pending values(?,?)', (i, op))
            slot, kind = db.execute('select * from pending').fetchone()
            gate = now()
            value = db.execute('select value from source where slot=?', (slot,)).fetchone()[0]
            db.execute('insert into sink values(?,?,?)', (slot, kind, value))
            db.execute('delete from pending')
            if local:
                lane.release(ticket, codes[j])
            else:
                lane.release(ticket)
            p.codes[j] = codes[j]
            end = now()
            p.ack.release()
            output.append((mask, received, issued, gate, end))
        for lane in lanes:
            lane.close()
        require(p.pipe.poll(TIMEOUT))
        origin, changes, emitted = p.pipe.recv()
        require(db.execute('select * from received order by rowid').fetchall() ==
                [(i, o, 2187) for i, o, _ in work])
    masks = [x[0] for x in output]
    clock = origin, changes, [(start, *x[1:]) for (start, sent, n, mask, cutoff), x in
                              zip(emitted, output, strict=True)]
    posted, counts, cutoffs = [], [], []
    for j, (start, sent, n, mask, cutoff) in enumerate(emitted):
        require(start <= cutoff <= sent <= output[j][1] and masks[j] in range(1,64))
        require(rule not in BEFORE or masks[j] == mask)
        require(n == -1 if rule == 'blind' else 0 <= n <= j)
        if n > 0:
            require(output[n-1][-1] <= cutoff)
        if serial and rule != 'blind':
            require(n == j)
        require(not counts or counts[-1] <= n)
        counts.append(n)
        posted.append(sent)
        cutoffs.append(cutoff)
    return masks, clock, posted, counts, cutoffs


class Producer(a.Producer):
    def __init__(self):
        ctx = mp.get_context('spawn')
        self.ready, self.ack = ctx.Semaphore(0), ctx.Semaphore(0)
        self.pipe, remote = ctx.Pipe()
        self.queue = ctx.RawArray('i', CAP)
        self.codes = ctx.RawArray('i', CAP)
        self.worker = ctx.Process(target=source, args=(remote, self.ready, self.ack, self.queue, self.codes))
        self.worker.start()
        remote.close()


def examples(rows, smoke):
    # Reuse the exact paired inputs, randomize every ordering anew.
    for key, commands, jitter, old in a.examples(rows, smoke):
        rng = Random(f'467b/{key}/{smoke}')
        orders = [(m, rng.sample(RULES, len(RULES))) for m in rng.sample(list(LOADS), len(LOADS))]
        yield key, commands, jitter, orders


def replay(tables, rule, commands, counts):
    # Independent reconstruction. Each forecast starts from the fully
    # completed prefix and all previously published operations on this lane.
    lines = [[], []]
    root = tables[rule]
    out = []
    for j, ((i, op, code, _), n) in enumerate(zip(commands, counts, strict=True)):
        row = root
        for pos, prev, k in lines[i]:
            _, partial, done = row[prev]
            row = done.get(k, root) if pos < n else partial
        out.append(row[op][0])
        lines[i].append((j, op, code))
    return out


def capture(smoke):
    rows = sources()
    local, _ = a.fit(rows)
    pending, _ = models(rows)
    ledger, ref, records = [], [], []
    with closing(Producer()) as p:
        require(p.pipe.poll(60))
        prep = p.pipe.recv()
        for key, commands, jitter, orders in examples(rows, smoke):
            work = [(i, o, q) for i, o, k, q in commands]
            codes = [k for i, o, k, q in commands]
            src = key[0]
            results = {}
            fixed = {}
            for mode, order in orders:
                due = deadlines(jitter, mode)
                results[mode] = {}
                for rule in order:
                    x = serve(p, key, work, codes, due, mode, rule, local[src])
                    masks, clock, posted, counts, cutoffs = x
                    validate(commands, due, clock, mode == 'serial')
                    if rule in BEFORE:
                        require(masks == replay(pending[src], rule, commands, counts))
                    if rule not in ('early', 'plain'):
                        require(masks == fixed.setdefault(rule, masks))
                    results[mode][rule] = x
                for r, b in [('early','scope'),('plain','direct')]:
                    if mode == 'serial':
                        require(results[mode][r][0] == results[mode][b][0])
            ledger.append(seal_digest((key, commands, jitter, orders, results)))
            ref.append(seal_digest((key, commands, jitter, orders, fixed)))
            records.append(results)
    return rows, records, ledger, ref, prep


def score(rows, records, ledger, smoke):
    actual = defaultdict(Counter)
    delays, by, pairs, blocks = defaultdict(list), defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
    for (key, commands, jitter, orders), results, pin in zip(
            examples(rows, smoke), records, ledger, strict=True):
        src, n, ending = key
        require(pin == seal_digest((key, commands, jitter, orders, results)))
        for mode, order in orders:
            ctrl = [results[mode][ref][1] for ref in ('open', 'copy')]
            due = deadlines(jitter, mode)
            planned = {}
            for j, (i, op, k, label) in enumerate(commands):
                planned.setdefault(label, due[j])
            if ending == 9:
                planned[9] = due[-1]
            for rule in RULES:
                masks, clock, posted, counts, cutoffs = results[mode][rule]
                origin, changes, stamps = clock
                pub = (origin, changes, [(start, start, t, gate, end)
                    for (start, _, _, gate, end), t in zip(stamps, posted, strict=True)])
                seen = set()
                for j, (i, op, code, label) in enumerate(commands):
                    q, mask = TRUE[label], masks[j]
                    first = label not in seen
                    seen.add(label)
                    ok, err = mask == 1 << q, not mask & (1 << q)
                    local, _, strict, valid, fresh, queued, recent, comparable = eligible(
                        due, clock, j, label, first, ctrl)
                    start, received, issue, gate, end = stamps[j]
                    early = rule in BEFORE
                    made = posted[j] if early else issue
                    budget = until_next(planned, label)
                    paced = mode != 'serial' and budget is not None
                    # For a paced job do not credit a slower producer with extra time.
                    scheduled = not paced or (gate-origin < budget and all(
                        ref[2][j][3]-ref[0] < budget for ref in ctrl))
                    if early:
                        _, _, early_strict, _, early_fresh, *_ = eligible(due, pub, j, label, first, ctrl)
                    else:
                        early_strict, early_fresh = strict, fresh
                    success = int(ok and valid and scheduled)
                    for when, moment in [('made', made), ('issue', issue), ('read', gate)]:
                        phase = a.phase_at(changes, label, moment)
                        current = actual[f'{mode}/{rule}/{when}/{phase}']
                        current.update(n=1, h=int(mask == 1 << phase),
                                       e=int(not mask & 1 << phase), shifted=int(phase != q),
                                       shifted_e=int(phase != q and not mask & 1 << phase))
                    row = by[f'{mode}/{rule}/{LABELS[label]}']
                    row.update(n=1, w=int(first), h=int(ok), e=int(err), first=int(first and ok),
                               excluded=int(first and err), twin_e=int(not mask & 1),
                               ready=int(early_strict and early_fresh and ok),
                               current=int(fresh and local and ok), strict=int(strict and ok),
                               valid=int(ok and valid), first_valid=int(first and ok and valid),
                               final=success, first_final=int(first and success),
                               ceiling=int(scheduled and recent and comparable),
                               late_start=int(paced and start-origin >= budget),
                               stale=int(not fresh), past=int(not recent), timer=int(not scheduled),
                               changed=int(mask != results[mode]['scope'][0][j]),
                               pending=int(any(stamps[k][-1] > cutoffs[j] and commands[k][0] == i
                                                   for k in range(j))),
                               unseen=int(early and any(k >= counts[j] and commands[k][0] == i
                                                   for k in range(j))),
                               shift=int(not early_fresh), unserved=int(not local),
                               lagged=int(mode != 'serial' and end-origin-due[j] >= LIMIT))
                    idx = blocks[src, n, mode, rule]
                    idx.update(final=success, first=int(first and success), e=int(err))
                    values = dict(pre=posted[j]-start, fifo=received-posted[j], make=made-start,
                                  deliver=issue-start, response=end-start)
                    if mode != 'serial':
                        values['lag'] = start-origin-due[j]
                    for name, val in values.items():
                        delays[f'{mode}/{rule}/{name}'].append(val)
                if ending == 9:
                    by[f'{mode}/{rule}/quiet'].update(n=1,w=1)
    for (src, n, mode, r), row in blocks.items():
        if r != 'early':
            continue
        for other in ('scope', 'plain', 'blind'):
            for metric in ('final', 'first', 'e'):
                delta = row[metric] - blocks[src, n, mode, other][metric]
                pairs[f'{src}/{mode}/{other}/{metric}'].update(
                    n=1, up=int(delta>0), down=int(delta<0), delta=delta)
    return dict(by=by, actual=actual, pairs=pairs, delays={k:quantiles(v) for k,v in delays.items()})


def audit(doc, smoke=False):
    old = load('results467.json')['by']
    require(len(doc['by']) == len(RULES)*len(LOADS)*len(LABELS))
    for k, x in doc['by'].items():
        mode, rule, label = k.split('/')
        if label == 'quiet':
            require(x == dict(n=2 if smoke else 2*a.N, w=2 if smoke else 2*a.N))
            continue
        require(x['first_final'] <= x['first_valid'] <= x['first'] <= x['w']-x['excluded'])
        require(x['first_final'] <= x['final'] <= x['valid'] <= x['current'] <= x['h'] <= x['n']-x['e'])
        require(x['final'] <= x['ceiling'] and x['valid'] <= min(x['strict'], x['ready']))
        if rule in ('scope','direct') and not smoke:
            require(all(old[k][name] == x[name] for name in ('n','h','e','first','twin_e','excluded','w')))
        if mode == 'serial' and rule == 'early':
            require(not x['pending'] and not x['unseen'] and not x['changed'])


def main():
    require(sys.argv[1:] in (['--audit'], ['--collect'], ['--smoke'], ['--verify']))
    result = HERE/'results467b.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode == '--audit':
        saved = load(result.name)
        require(saved['seal'] == load('seal467b.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal467b.json').exists())
    rows, records, ledger, ref, prep = capture(smoke)
    seal = {}
    if not smoke:
        meta = dict(rules=list(RULES), loads=LOADS, fixed=seal_digest(ref), prep=seal_digest(prep))
        seal = commit(ledger, meta, 'seal467b.json') if create else load('seal467b.json')
        require(seal['blocks'] == len(ledger) == 6*a.N and seal['fixed'] == meta['fixed'])
        require(not create or seal['observations'] == seal_digest(ledger))
    doc = dict(seal=seal, prep=prep, **score(rows, records, ledger, smoke))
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
        mode, rule, label = key.split('/')
        require(x['n'] == doc['by'][key]['n'] and x['w'] == doc['by'][key]['w'])
        if rule not in ('early', 'plain') or mode == 'serial':
            for name in ('n','w','h','e','first','excluded','twin_e','changed'):
                require(x.get(name) == doc['by'][key].get(name))
    print(saved['by']['light/early/q1'])


if __name__ == '__main__':
    main()
