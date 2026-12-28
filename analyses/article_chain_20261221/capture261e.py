"""Preserve baseline and three ordinary alternatives on identical arrivals."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
import zlib
from base64 import b64encode,b64decode

import cause261d as routine
import capture261c as control
from capture261c import MODES, HERE, a, old, p, check, verify_or_write, fit, notes, CompletionModel
from score261c import LOCK
from phase_request_registration_history import RegistrationHistory,Options
from phase_request_arrival import Call,Seen,Result
from phase_request_handler_history import CATALOG,OPEN

ARMS = Options._fields
DEST = HERE/'forecasts261e.json'


def replay(rec,i,case,model,rules):
    mode,_,offset = case.partition('/')
    stream = old.inputs(rec,i+int(offset or 0),mode)
    sizes = iter((e['request_id'],e['bytes']) for e in rec['events'] if p.direct(e))
    x = RegistrationHistory(model,rules)
    proofs = {}
    clients = notes(rec['clients'],0,'both')
    note = next(clients,None)
    for at,q,receipts,notice,change in stream:
        batch = []
        while note is not None and note.received<at:
            batch.append(note)
            note = next(clients,None)
        yield x.options(at,q,receipts,notice=notice,change=change,
                        proof=proofs.get(q.before),notes=tuple(batch))
        result,witness = next(stream)
        token,size = next(sizes)
        check(token==q.token)
        # old.inputs returns a bit only from the separate auth channel.
        receipt = x.close(result,witness,size=size,access_source=witness is not None)
        check(not x.broken)
        if q.before!=result.after:
            proofs.pop(q.before,None)
            proofs[result.after] = receipt
    check(next(sizes,None) is None)


def paired(history,step,hidden,mode,model,rules):
    o = RegistrationHistory(model,rules)
    key,receipt,proof = 'waiting',(),None
    gap = step*1_000_000
    for j,status in enumerate(history):
        at = (j+1)*gap
        call = Call('batch'+str(j),key,'POST',0,OPEN)
        o.options(at,call,receipt,proof=proof)
        code,bit = (200,True) if status==200 else routine.MODES[mode]
        after = 'registered' if status==200 else key
        proof = o.close(Result(call.token,after,code,False),bit,access_source=False)
        check(not o.broken)
        receipt = (Seen(call.token,after,at+1),)
        key = after
    q = Call('ledger',key,'GET',0,0 if hidden else CATALOG)
    result = o.options((len(history)+1)*gap,q,receipt,proof=proof)
    check(not o.broken)
    return result


def routine_masks(model,rules):
    previous = json.loads(routine.DEST.read_bytes())['masks']
    inputs = Counter(map(routine.prefix,json.loads(routine.SOURCE.read_bytes())['runs']))
    masks = {}
    for history,n in inputs.items():
        for step in routine.STEPS:
            for hidden in (True,False):
                key = f'{len(history)-1}/{step}/{int(hidden)}'
                orig = previous.pop(key)
                for mode in routine.MODES:
                    r = paired(history,step,hidden,mode,model,rules)
                    check(r.conditioned==orig[mode][1] and r.scoped==r.untrusted)
                    masks[key+'/'+mode] = [n,r]
    check(not previous)
    return masks


def unpack(entry):
    encoded,n,digest = entry
    data = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(data)==digest and len(data)==len(ARMS)*n)
    rows = list(zip(*[iter(data)]*len(ARMS),strict=True))
    for row in rows:
        check(1<=row[0]<=63 and all(y in (x,x|1) for x,y in zip(row,row[1:])))
    return rows


def pins():
    check(a.c.digest(control.DEST)==LOCK)
    paths = (Path(__file__),Path(control.__file__),control.DEST,HERE/'PLAN261E.md',
             Path(routine.__file__),routine.SOURCE,routine.DEST,
             a.LAB/'phase_request_registration_history.py')
    return control.pins() | {f.name:a.c.digest(f) for f in paths}


def capture(root):
    meta = pins()
    tree = CompletionModel(json.loads(p.f.MODEL.read_bytes()))
    rules = fit.table()
    reference = json.loads(control.DEST.read_bytes())['records']
    records = {}
    idx = control.ARMS.index('original_conditioned')
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            key = f'{i}/{mode}'
            rows = list(replay(rec,i,mode,tree,rules))
            expected = control.unpack(reference.pop(key))
            check([x[0] for x in rows]==[x[idx] for x in expected])
            data = bytes(x for row in rows for x in row)
            record = [b64encode(zlib.compress(data,9)).decode('ascii'),len(rows),a.pin(data)]
            check(rows==unpack(record))
            records[key] = record
    check(len(records)==204 and not reference and pins()==meta)
    return dict(pins=meta,arms=list(ARMS),records=records,routine=routine_masks(tree,rules),
                delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
