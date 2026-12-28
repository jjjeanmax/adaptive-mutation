"""Passive service history after a lost client opening. No current response."""
from base64 import b64encode
import json
from pathlib import Path
import sys
import zlib

import capture281b as b
import capture279b as control
from capture281b import f, a, HERE, check, verify_or_write
from phase_request_service_exchange import ServiceExchange

DEST = HERE/'forecasts281c.json'
LOCK = "7a0967f7b4ea10f30878844f707b52d7e0f8a4ae904d1db33e4caa2d3b9d951a"
CONTROL = '7a976a40bf7605d9133eeb50c47419c1d7af8f356b10d49b9718a1dfda30c1dc'


def pins():
    check(a.c.digest(b.DEST)==LOCK and a.c.digest(control.DEST)==CONTROL)
    paths = (Path(__file__), HERE/'PLAN281C.md', b.DEST, control.DEST,
             Path(control.__file__), control.old.SOURCE, a.LAB/'phase_request_service_exchange.py')
    return b.pins() | {p.name:a.c.digest(p) for p in paths}


def replay(rec, i, mode, setup, reference):
    kept, run, case, full = b.prepare(rec, i, mode)
    rows = [{k:v[k] for k in ('actual_response_binding','status','time_s')} for v in kept]
    stream = f.observations(dict(events=rec['events'], mutations=rec['mutations'],
                                 clients=rows), run, case)
    check(reference[4]==full and reference[3]==f.included_losses(rec, kept))
    _, before, used = f.unpack(reference)
    obs, history = ServiceExchange(*setup), {}
    data = bytearray()
    for j,(at,q,receipts,notice,change,batch) in enumerate(stream):
        out = obs.continuation(at, q, receipts, notice=notice, change=change,
                               proof=history.get(q.before), notes=batch).joint
        check(not used[j] or (obs.recovered and out==before[j]))
        data.extend((before[j],out,int(obs.recovered and not used[j])))
        result, witness, size = next(stream)
        ticket = obs.close(result, witness, size=size, access_source=witness is not None)
        check(not obs.broken)
        if q.before != result.after:
            history.pop(q.before, None)
            history[result.after] = ticket
    check(len(data)==len(before)*3)
    return (b64encode(zlib.compress(data, 9)).decode('ascii'), len(before), a.pin(data),
            reference[3], full)


def neutral(job, cause, step, setup):
    obs = ServiceExchange(*setup)
    baseline = f.t.ContinuationHistory(*setup)
    stream = control.inputs(job['events'], cause, step)
    proof = original = None
    for at, q, receipts in stream:
        answer = obs.continuation(at,q,receipts,proof=proof)
        reference = baseline.continuation(at,q,receipts,proof=original)
        check(not obs.recovered and answer==reference)
        if q.method=='GET':
            yield answer.joint
        result, bit = next(stream)
        proof = obs.close(result,bit,access_source=False)
        original = baseline.close(result,bit,access_source=False)
        check(not obs.broken and not baseline.broken)


def normal(setup):
    earlier = json.loads(control.DEST.read_bytes())['normal']
    jobs = json.loads(control.old.SOURCE.read_bytes())['runs']
    results = {}
    for cause in control.old.CAUSES:
        for step in control.old.STEPS:
            k = f'{cause}/{step}'
            saved = control.unpack(earlier.pop(k), len(control.FIELDS))
            data = bytes(v for job in jobs for v in neutral(job,cause,step,setup))
            # 279B column zero also includes bounded and possible refinements.
            # Verify its own intake separately and compare masks at scoring.
            prior = [row for job in jobs for row in control.stream(job['events'], cause, step, setup)]
            check(len(data)==len(saved)==675 and prior==saved)
            results[k] = (b64encode(zlib.compress(data, 9)).decode('ascii'),a.pin(data))
    check(not earlier)
    return results


def capture(root):
    stamp = pins()
    initial = json.loads(b.DEST.read_bytes())
    check(initial['pins']==b.pins())
    setup = f.model()
    records = {}
    controls = normal(setup)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in b.MODES:
            key = f'{i}/{mode}'
            entry = replay(rec, i, mode, setup, initial['records'].pop(key))
            f.unpack(entry)
            records[key] = entry
        print('finished', i, flush=True)
    check(not initial['records'] and len(records)==12*195 and pins()==stamp)
    return dict(pins=stamp, records=records, control=controls, corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv)==3))
