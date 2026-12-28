"""Freeze partial-observation estimates, with and without opening confirmation."""
from base64 import b64encode, b64decode
from pathlib import Path
import json
import sys
import zlib

import capture259 as old
from capture259 import HERE, a, p, check, MODES, verify_or_write
from score259 import LOCK as BASE
from phase_request_completion_set import CompletionModel, CompletionArrival

DEST = HERE/'forecasts260c.json'
ARMS = ('current','possible','restored','restored_possible')


def pins():
    check(a.c.digest(old.DEST)==BASE)
    paths = (Path(__file__),HERE/'PLAN260B.md',old.DEST,Path(old.__file__),
             *(a.LAB/f'phase_request_{k}.py' for k in (
               'completion_set','path_model','dispatch_tree','handler_history',
               'relative_span','two_lines','opening_scope')))
    return old.pins() | {f.name:a.c.digest(f) for f in paths}


def replay(rec,i,mode,model):
    receivers = [(CompletionArrival(model,recover=flag),{}) for flag in (False,True)]
    stream = old.inputs(rec,i,mode)
    for at,call,receipts,notice,change in stream:
        values = []
        for observer,proofs in receivers:
            value = observer.begin(at,call,receipts,notice=notice,change=change,
                                   proof=proofs.get(call.before))
            check(not observer.broken)
            values.extend((value.current,value.safe))
        yield tuple(values)
        result,witness = next(stream)
        for observer,proofs in receivers:
            got = observer.close(result,witness)
            check(not observer.broken)
            if call.before!=result.after:
                proofs.pop(call.before,None)
                proofs[result.after] = got
    check(all(x.pending is None and not x.broken for x,_ in receivers))


def unpack(entry):
    encoded,n,digest = entry
    data = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(data)==digest and len(data)==len(ARMS)*n)
    rows = list(zip(*[iter(data)]*len(ARMS),strict=True))
    for raw,expanded,recovered,both in rows:
        check(1<=raw<=expanded<=63 and 1<=recovered<=both<=63)
        check(raw&expanded==raw and recovered&both==recovered)
    return rows


def capture(root):
    meta = pins()
    tree = CompletionModel(json.loads(p.f.MODEL.read_bytes()))
    reference = json.loads(old.DEST.read_bytes())['records']
    records = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            key = f'{i}/{mode}'
            rows = list(replay(rec,i,mode,tree))
            expected = old.unpack(reference.pop(key))
            check([x[0] for x in rows]==[x[0] for x in expected])
            if mode=='clean':
                check(all(len(set(row))==1 for row in rows))
            data = bytes(x for row in rows for x in row)
            record = [b64encode(zlib.compress(data,9)).decode('ascii'),len(rows),a.pin(data)]
            check(rows==unpack(record))
            records[key] = record
    check(len(records)==24 and not reference and pins()==meta)
    return dict(pins=meta,arms=list(ARMS),records=records,delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
