"""Passive experiment. Record predictions before looking up any reference phases."""
import json
from pathlib import Path
import sys
import zlib
from base64 import b64decode, b64encode
from itertools import product

import capture281d as base
import capture281e as fault
import diagnostic284 as earlier
from capture281d import HERE, a, b, control, f, check, verify_or_write
from phase_service_pair import ServicePair
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, DESCRIBE, OPEN
from phase_request_outcome_history import Note


DEST = HERE / 'forecasts287.json'
STEPS = control.old.STEPS
PATTERNS = ('both_ok', 'one_unavailable', 'both_unavailable')
OPTIONS = ('intact', 'initial_lost', 'silent', 'same_service')


def pins():
    check(a.c.digest(base.DEST) == earlier.ARCHIVE)
    paths = (Path(__file__), HERE / 'PLAN287.md', a.LAB / 'phase_service_pair.py',
             Path(earlier.__file__), Path(base.__file__), base.DEST, control.old.SOURCE)
    return fault.pins() | {p.name: a.c.digest(p) for p in paths}


def observe(stream, setup):
    obs, history = ServicePair(*setup), {}
    for at, q, receipts, notice, change, batch in stream:
        estimate = obs.compare_pair(at, q, receipts, notes=batch, notice=notice,
                                    change=change, proof=history.get(q.before))
        check(not obs.broken)
        yield q.method, estimate
        result, witness, size, verified = next(stream)
        ticket = obs.close(result, witness, size=size, access_source=verified)
        check(not obs.broken)
        if q.before != result.after:
            history.pop(q.before, None)
            history[result.after] = ticket


def pack(values):
    raw = bytes(x for row in values for x in row)
    check(len(raw) and not len(raw) % 4)
    return b64encode(zlib.compress(raw, 9)).decode('ascii'), len(raw)//4, a.pin(raw)


def unpack(entry):
    encoded, n, digest = entry
    raw = zlib.decompress(b64decode(encoded, validate=True))
    check(a.pin(raw) == digest and len(raw) == n*4)
    for old, pair, chain, used in zip(*[iter(raw)]*4, strict=True):
        check(1 <= old <= 63 and 1 <= pair <= 63 and 1 <= chain <= 63)
        check(used in (0, 1, 2) and (not used or old == 63))
        check(pair == (chain if used == 1 else old) and (used or chain == old))
    return raw[::4], raw[1::4], raw[2::4], raw[3::4]


def routine(pattern, mode, start, step, repeats):
    # A routine health monitor reads two local service descriptions and catalogue
    # availability reports. Some reports require a registration. Numerical only.
    timeline = []
    for _ in range(repeats):
        for service in (start, 1-start):
            unavailable = (pattern == 'both_unavailable' or
                           pattern == 'one_unavailable' and service == 1)
            timeline.append((service, CATALOG if unavailable else DESCRIBE,
                             401 if unavailable else 200))
    rows, batch = (), ()
    for i, (service, kind, status) in enumerate(timeline):
        at = (i+1) * step * 1_000_000
        token = 'op' + str(i)
        q = Call(token, 'monitor', 'GET', 0 if mode == 'same_service' else service, kind)
        yield at, q, rows, None, None, batch
        yield Result(token, q.before, status, False), None, None, False
        keep = mode != 'silent' and (i != 0 or mode == 'intact')
        rows = (Seen(token, q.before, at+1),) if keep else ()
        batch = (Note(token, q.before, q.before, at+1, at+1, status == 200),) if keep else ()


def controls(setup, prior):
    jobs = json.loads(control.old.SOURCE.read_bytes())['runs']
    out = {}
    saved = earlier.load(fault.DEST, earlier.STRESS, fault.pins)
    for step in STEPS:
        for cause in control.old.CAUSES:
            key = f'{cause}/{step}'
            entry = pack(v for job in jobs for verb, v in observe(
                base.routine(job, cause, step), setup) if verb == 'GET')
            check(unpack(entry)[0] == base.unpack(prior['control'].pop(key))[1])
            out['old/' + key] = entry
        for source, mode in product(fault.PROVENANCE, fault.MODES):
            key = f'{source}/{mode}/{step}'
            entry = pack(v for job in jobs for verb, v in observe(
                fault.project(job['events'], source, mode, step), setup) if verb == 'GET')
            check(unpack(entry)[0] == base.unpack(saved.pop(key))[1])
            out['stress/' + key] = entry
        for shared in (False, True):
            rows = {k: [] for k in ('POST', 'GET')}
            for job in jobs:
                stream = earlier.original(earlier.routine(job['events'], step, shared=shared))
                for verb, value in observe(stream, setup):
                    rows[verb].append(value)
            for verb, items in rows.items():
                out[f'first/{int(shared)}/{verb}/{step}'] = pack(items)
        for mode, pattern in product(OPTIONS, PATTERNS):
            values = (v for start, n in product((0, 1), (2, 4, 8, 16, 32))
                      for _, v in observe(routine(pattern, mode, start, step, n), setup))
            out[f'monitor/{mode}/{pattern}/{step}'] = pack(values)
    check(not saved and not prior['control'])
    return out


def capture(root):
    stamp = pins()
    doc = json.loads(base.DEST.read_bytes())
    check(doc['pins'] == base.pins())
    setup = f.model()
    comparisons = controls(setup, doc)
    records = {}
    for i, rec in enumerate(a.ARCH.m.source(root)):
        for mode in b.MODES:
            key = f'{i}/{mode}'
            # The previous adapter withholds even the client's status until
            # after close. Strip its extra third projection of the same row.
            stream = earlier.original(earlier.archive(rec, i, mode))
            entry = pack(v for _, v in observe(stream, setup))
            check(unpack(entry)[0] == base.unpack(doc['records'].pop(key))[1])
            records[key] = entry
        print('finished', i, flush=True)
    check(not doc['records'] and len(records) == 12*195 and pins() == stamp)
    return dict(pins=stamp, records=records, controls=comparisons, corporate=None,
                delivery=None)


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv) == 3))
