"""Passive numerical work alongside a local reader. No reference labels."""
import json
from pathlib import Path
import sys
import zlib

import live250b as prior
from live250b import x, HERE, LAB, MODES, SIZES, check, calibration, save, pack, digest
from live250 import now, GRANT

OUT = HERE/'records253.zb64'
LOCK = HERE/'pins253.json'
ARMS = ('plain', 'split', 'serial', 'whole', 'overlap')


def pins():
    paths = (Path(__file__), HERE/'PLAN253.md', HERE/'records250b.sha256',
             HERE/'score250b.py', LAB/'phase_request_concurrent_receiver.py')
    return dict(base=prior.pins(), extra={p.name: digest(p) for p in paths})


def schedule(i, mode, reverse):
    offset = (i+MODES.index(mode)) % len(ARMS)
    arms = ARMS[offset:] + ARMS[:offset]
    return tuple(reversed(arms)) if reverse else arms


def parallel(data, model, size, reverse, split):
    from phase_request_concurrent_receiver import ConcurrentReceiver
    seats, batches = data
    raw = x.past.u.h.prev.b.z.BODY[:size]
    reference = zlib.compress(raw)
    ops = tuple(bytes(bytearray(raw)) for _ in range(2))
    check(ops[0] is not ops[1])
    obs = ConcurrentReceiver(seats, model, ops, 2, (GRANT, GRANT), GRANT)
    trace = []
    try:
        for events, owners, close in batches:
            start = now()
            n = len(owners)
            order = reversed(range(n)) if reverse else range(n)
            frames = obs.frames
            tick = events[-1]['at']
            samples = [(frames[k], ops[k], tick-1) for k in owners]
            job = obs.submit(events, samples, start)
            submitted = now()
            rows = [None]*n
            arrival = None
            for j in order:
                k = owners[j]
                operand = ops[k]
                begin = now()
                mid = -1
                if split:
                    half = size//2
                    codec = zlib.compressobj()
                    head = codec.compress(operand[:half])
                    mid = now()-start
                    if arrival is None:
                        arrival = obs.probe(job)
                    out = head + codec.compress(operand[half:]) + codec.flush()
                else:
                    out = zlib.compress(operand)
                ready = now()
                if arrival is None:
                    arrival = obs.probe(job)
                token = events[-1]['calls'][j]['token']
                applied = obs.record(job, token, frames[k], operand, len(out))
                rows[j] = (out, begin, mid, ready, arrival, applied)
            # All byte counts are committed before this barrier.
            answers, issued = obs.finish(job, close)
            end = now()
            record = []
            for j, (out, begin, mid, ready, got, result) in enumerate(rows):
                check(out == reference)
                answer = answers[j]
                checked, used, done, ok, pair = result
                record.append([owners[j], *answer[:3], answer[3]-tick, begin-start,
                               ready-start, checked-start if checked >= 0 else -1,
                               used-start, done-start, ok, *pair, len(out), mid,
                               -1 if got is None else got-start])
            trace.append([submitted-start, issued-start, end-start, record])
        ledger = sorted([k, *pair, v] for (k, pair), v in obs.totals().items())
        return [trace, ledger], obs.optimized
    finally:
        obs.close()


def capture(root, smoke=False):
    for sub in ('local230', 'local250', 'local250b'):
        sys.path.insert(0, str(HERE.parents[1]/'.venv'/sub))
    from phase_request_compact_tree import CompactModel, NATIVE
    from phase_request_prepared_receiver import PreparedReceiver
    stamp = pins()
    check(NATIVE and PreparedReceiver.fast)
    check(smoke or stamp == json.loads(LOCK.read_bytes()))
    info = calibration()
    model = CompactModel(json.loads((HERE/'model222.json').read_bytes()))
    records, counts = {}, {}
    for i, rec in enumerate(x.past.u.h.old.h.f.m.source(root)):
        for mode in MODES:
            data = x.past.u.h.inputs(rec, i, mode)
            if smoke:
                data = data[0], data[1][:32]
            for reverse in range(2):
                prefix = f'{i}/{mode}/{reverse}/'
                for size in (reversed(SIZES) if reverse else SIZES):
                    for arm in schedule(i, mode, reverse):
                        key = prefix+str(size)+'/'+arm
                        if arm in ('whole', 'overlap'):
                            records[key], n = parallel(data, model, size, reverse, arm=='overlap')
                        else:
                            method = 'group' if arm=='serial' else arm
                            records[key], n = x.clocks(data, model, size, reverse, method,
                                                       PreparedReceiver)
                        if arm in ARMS[2:]:
                            counts[key] = n
        print(i, flush=True)
        if smoke and i == 1:
            break
    check(stamp == pins() and (smoke or (len(records), len(counts)) == (480, 288)))
    return dict(pins=stamp, clock=info, python=list(sys.version_info[:3]), optimized=counts,
                zlib=zlib.ZLIB_RUNTIME_VERSION, records=records, original_delivery=None, corporate=None)


if __name__ == '__main__':
    args = sys.argv[1:]
    if args == ['--pin']:
        with LOCK.open('xb') as f:
            f.write(pack(pins()))
    elif len(args) == 2 and args[1] == '--smoke':
        capture(Path(args[0]), True)
    else:
        check(len(args) == 2 and args[1] == '--record' and not OUT.exists())
        save(OUT, capture(Path(args[0])))
