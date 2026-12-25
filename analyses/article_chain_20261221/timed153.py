"""Time the frozen server estimates with the local two-process protocol of 146."""
from itertools import count, groupby
from pathlib import Path
from random import Random
from time import perf_counter_ns as clock
import sys

import running146 as engine
import capture153 as t
from capture153 import a, p, Query, Completion, HERE, LAB, read, check, digest, save
from phase_request_routed import Receiver

PIN = 'ce1e321fc0313ee796bd46e841b337abc7fdfa1f82c431bc8051d0a2745c6476'
SEED = 153601
CELLS = ((256,'clean'), (2048,'clean'), (2048,'single'), (2048,'bursts'))


def pins():
    paths = (HERE/'PLAN153T.md', Path(__file__), LAB/'phase_request_routed.py',
             HERE/'running146.py', HERE/'engine145.py')
    return dict(t.pins(), **{file.name:digest(file) for file in paths})


def observe(conn, size, rng, serial, receiver, version, call):
    q, service = call
    current = Query(*q)
    raw_first = rng.randrange(2)
    opened = clock()
    conn.send_bytes(engine.PACK.pack(serial, size*2+raw_first))
    token, entry = engine.PACK.unpack(conn.recv_bytes())
    at = clock()
    check(serial == token and opened <= entry <= at)
    mask = receiver.take(version, current, service, live=True)
    issued = clock()
    sink = (token, current, mask)
    check(sink[0] == serial and sink[1] == q)
    accepted = clock()
    ticket, begin, sent, done, closed, raw = engine.END.unpack(conn.recv_bytes())
    check(ticket == serial and opened <= begin <= entry <= sent <= done <= closed <= clock())
    return mask, (raw_first, raw, entry-begin, sent-entry, at-entry, issued-entry,
                  accepted-entry, done-entry, closed-entry)


def replay(conn, size, rows, model, rng, serial, hidden, frozen):
    pair = [Receiver(*model, prepared=flag) for flag in (False, True)]
    services, objects, times = {}, {}, []
    cost = (0,0)
    for tick, items in groupby(rows, key=lambda x:x[0]):
        calls, batch = [], list(items)
        offset = len(times)
        for _, (request, before, key, method), _ in batch:
            s = services.setdefault(key[0], len(services))
            o = objects.setdefault(key, len(objects))
            calls.append((Query(request, before, o, method), s))
        versions = [r.register(tick, tuple(calls)) for r in pair]
        check(all(v is not None for v in versions))
        for call in calls:
            first = rng.randrange(2)
            result = [None, None]
            x,y,index = frozen[len(times)]
            expected = 63 if index is None else (x,y)[index]
            for k in (first,1-first):
                mask, result[k] = observe(conn, size, rng, next(serial), pair[k], versions[k], call)
                check(mask == expected)
            times.append((first, cost, *result))
        completions = []
        for j, ((query, _), (_, _, (after, status))) in enumerate(zip(calls, batch, strict=True)):
            gap = hidden[offset+j]
            completions.append(Completion(query, after, 200 if gap else status, not gap))
        changes = tuple(completions)
        durations = []
        for r,v in zip(pair, versions, strict=True):
            start = clock()
            ok = r.finish(v, changes, complete=True)
            durations.append(clock()-start)
            check(ok)
        cost = tuple(durations)
    check(len(times) == len(hidden) == len(frozen))
    return times


def collect(root):
    p.provenance(root)
    check(digest(HERE/'sealed153.json') == PIN)
    prior = read('sealed153')
    frozen = pins()
    check(prior['pins'] == t.pins())
    model = p.models()
    batches = {}
    rng, serial = Random(SEED), count(1)
    with engine.pair() as (conn,vers):
        for i,run in enumerate(p.m.source(root)):
            rows = p.m.incoming(run)
            for size,mode in CELLS:
                sealed = prior['cases'][f'r08b/{mode}/{i}']
                values = p.unpack(sealed['masks'])
                check(a.sealed(values) == sealed)
                times = replay(conn, size, rows, model, rng, serial, a.gaps(len(rows),mode,i), values)
                batches[f'{size}/{mode}/{i}'] = p.coded(times)
    check(len(batches) == 48 and next(serial) == 48705 and frozen == pins())
    return dict(seed=SEED,pins=frozen,forecasts=PIN,python=sys.version_info[:3],versions=vers,batches=batches)


if __name__ == '__main__':
    check(sys.argv[2:] == ['--write'] and not (HERE/'times153.json').exists())
    save('times153', collect(Path(sys.argv[1])), sys.argv[2:])
