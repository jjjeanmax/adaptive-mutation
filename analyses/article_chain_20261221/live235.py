"""Two local processes. The numerical worker never waits for a phase answer."""
from base64 import b64encode
from collections import Counter
import json
import multiprocessing as mp
from pathlib import Path
import sys
from time import perf_counter_ns as now
import zlib

import live234b as b
import score234 as s
from live234b import HERE, a, check, t, f, prev, MODES, SIZES, UNKNOWN, JOBS
from phase_request_source_choice import BranchHistory, SourceChoice, resolve
from phase_request_early_history import EarlyHistory, NotifiedHistory
from phase_request_delivery_pair import PairDelivery, LIMIT

DEST = HERE/'records235.zb64'
ARMS = ('plain', 'split', 'both', 'one', 'notice')
CONTROLS = ARMS[:2]
HEAD = ('serial', 'sent', 'closed', 'issued', 'bound', 'chosen', 'published', 'released',
        'arrived')
ROW = ('owner', 'source', 'sent_main', 'sent_fixed', 'begin', 'half', 'probe1', 'ready',
       'probe2', 'selected', 'used', 'done', 'hit', 'main', 'fixed', 'length')


def pins():
    paths = (Path(__file__), HERE/'PLAN235.md', HERE/'live234b.py',
             a.LAB/'phase_request_origin.py', a.LAB/'phase_request_source_choice.py',
             a.LAB/'phase_request_delivery_pair.py', a.LAB/'phase_request_early_history.py',
             a.LAB/'phase_request_compact_tree.py', a.LAB/'phase_request_compact_tree.c',
             a.LAB/'build_phase_compact.py', a.LAB/'phase_request_two_lines.py',
             a.LAB/'phase_request_history.py')
    return dict(prior=s.h.pins(), responses=s.LOCK,
                added={p.name: a.c.digest(p) for p in paths})


def compress_one(raw, ticket, j, split, start, totals):
    """No forecast is needed for either compression step or for completion."""
    begin = now()
    hit = half = early = late = selected = 0
    pair = None
    if split:
        codec = zlib.compressobj()
        mid = len(raw)//2
        head = codec.compress(raw[:mid])
        half = now()
        if ticket is not None:
            pair = ticket.probe(j)
            early = now()
            if pair is not None:
                hit, selected = 1, early
        chunk = head + codec.compress(raw[mid:]) + codec.flush()
    else:
        chunk = zlib.compress(raw)
    ready = now()
    if ticket is not None and pair is None:
        pair = ticket.probe(j)
        late = now()
        if pair is not None:
            hit, selected = 2, late
    if pair is None:
        pair = UNKNOWN
    use = now()
    if use-start >= LIMIT:
        pair = UNKNOWN
    totals[j, pair] += len(chunk)
    end = now()
    row = (begin, half, early, ready, late, selected, use, end)
    return (*(v-start if v else -1 for v in row), hit, *pair, len(chunk)), chunk


def consumer(pipe, slot):
    """Only receives wiring and timing metadata, no jobs, phases or forecasts by pipe."""
    with pipe:
        serial = 0
        pipe.send('ready')
        while True:
            config = pipe.recv()
            if config is None:
                return
            size, repeat, arm, n = config
            raw = b.z.BODY[:size]
            ref = zlib.compress(raw)
            totals = Counter()
            pipe.send('configured')
            for _ in range(n):
                group, start, count = pipe.recv()
                arrived = now()
                serial += 1
                check(group == serial and arrived >= start)
                ticket = slot.open(serial, start, count) if arm not in CONTROLS else None
                order = range(count-1, -1, -1) if repeat else range(count)
                values = [None]*count
                for j in order:
                    values[j] = compress_one(raw, ticket, j, arm != 'plain', start, totals)
                check(all(block == ref for _, block in values))
                pipe.send((serial, arrived-start, [row for row, _ in values]))
            pipe.send(sorted([j, *pair, value] for (j, pair), value in totals.items()))


def recv(pipe):
    check(pipe.poll(30))
    return pipe.recv()


def run(pipe, slot, serial, groups, alert, model, order, arm, size, repeat):
    enabled = arm not in CONTROLS
    source = tracker = None
    if enabled:
        cls = {'both': BranchHistory, 'one': EarlyHistory, 'notice': NotifiedHistory}[arm]
        source = SourceChoice(JOBS, order)
        tracker = cls(model)
    tasks = [b.numbers(p, None) for p in (source.callers if enabled else (None, None))]
    if arm != 'notice':
        alert = None
    pipe.send((size, repeat, arm, len(groups)))
    check(recv(pipe) == 'configured')
    log = []
    previous = None
    for at, actual, receipts, ledger, producers, sibling in groups:
        serial += 1
        n = len(actual)
        start = now()
        pipe.send((serial, start, n))
        sent = now()
        if tracker and previous is not None:
            tracker.reconcile(*previous)
        closed = now()
        jobs = [next(tasks[k]) for k in producers]
        issued = now()
        shown = actual if sibling is None else (actual[0]._replace(before=sibling),)
        proof = tuple(source.read(q, m) for q, m, _ in jobs) if source else (-1,)*n
        bound = now()
        if arm == 'both':
            candidates = tracker.evaluate(at, shown, receipts)
            pairs = tuple(x if other is None else resolve(x, other, k, v)
                          for (k, x, other), v in zip(candidates, proof, strict=True))
        elif enabled:
            notice = None
            if alert and alert[1] < at:
                notice, alert = alert, None
            pairs = tracker.select(at, shown, receipts, proof, notice=notice)
        else:
            pairs = (UNKNOWN,)*n
        chosen = now()
        published = slot.publish(serial, start, pairs) if enabled else None
        released = now()
        # This barrier also prevents overwriting a late estimate before use.
        k, arrived, values = recv(pipe)
        check(k == serial and len(values) == n)
        clock = (sent, closed, issued, bound, chosen, published, released)
        header = (serial, *(v-start if v is not None else -1 for v in clock), arrived)
        rows = [(owner, v, *pair, *row)
                for owner, v, pair, row in zip(producers, proof, pairs, values, strict=True)]
        log.append((header, rows))
        previous = ledger
    totals = recv(pipe)
    if tracker:
        tracker.reconcile(*previous)
    return serial, (log, totals)


def capture(root):
    sys.path.insert(0, str(HERE.parents[1]/'.venv'/'local230'))
    from phase_request_compact_tree import CompactModel, NATIVE
    check(NATIVE)
    stamp = pins()
    past = prev.load()
    expected = s.load()
    frozen = json.loads(f.MODEL.read_bytes())
    records = {}
    serial = 0
    ctx = mp.get_context('spawn')
    slot = PairDelivery(ctx)
    pipe, child = ctx.Pipe()
    worker = ctx.Process(target=consumer, args=(child, slot))
    worker.start()
    child.close()
    try:
        check(recv(pipe) == 'ready')
        for i, rec in enumerate(f.m.source(root)):
            for mode in MODES:
                prefix = f'{i}/{mode}'
                old = prev.cap.decode(past.pop(prefix))
                groups = b.workload(rec, i, mode, {j for j,x in enumerate(old) if x[2]})
                alert = s.h.alerts(rec, 0)
                offset = (i+MODES.index(mode)) % len(ARMS)
                sequence = ARMS[offset:]+ARMS[:offset]
                for repeat in range(2):
                    first = (i+repeat)%2
                    for size in (SIZES[::-1] if repeat else SIZES):
                        for arm in (sequence[::-1] if repeat else sequence):
                            model = None
                            if arm not in CONTROLS:
                                model = (b.DispatchModel if arm=='both' else CompactModel)(frozen)
                            serial, log = run(pipe, slot, serial, groups, alert, model,
                                              (first, 1-first), arm, size, repeat)
                            records[f'{prefix}/{repeat}/{size}/{arm}'] = log
                            if arm not in CONTROLS:
                                key = 'notice' if arm=='notice' else 'original'
                                target = s.h.decode(expected[prefix+'/'+key])
                                check([row[2:4] for _, rows in log[0] for row in rows] == target)
            print(i, serial, flush=True)
        pipe.send(None)
    finally:
        pipe.close()
        worker.join(10)
        if worker.is_alive():
            worker.terminate()
            worker.join(5)
    check(worker.exitcode == 0 and not past and stamp == pins())
    check(len(records) == 480 and serial == 204800)
    return dict(pins=stamp, head=HEAD, row=ROW, records=records,
                python=list(sys.version_info[:3]), compression=zlib.ZLIB_RUNTIME_VERSION,
                original_delivery=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==3)
    target = Path(sys.argv[2])
    check(not target.exists())
    raw = json.dumps(capture(Path(sys.argv[1])), sort_keys=True, separators=(',',':')).encode()
    with target.open('xb') as stream:
        stream.write(b64encode(zlib.compress(raw, 9))+b'\n')
    print(len(raw), target.stat().st_size, a.c.digest(target))
