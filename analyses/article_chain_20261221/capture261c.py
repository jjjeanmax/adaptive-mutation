"""Freeze transition contrasts for passive R08B archives and omission masks."""
from base64 import b64encode,b64decode
from pathlib import Path
import json
import sys
import zlib

import capture261b as before
from capture261b import a, old, p, HERE, check, verify_or_write, CompletionModel, fit
from capture261 import notes
from score261b import LOCK
from phase_request_transition_contrast import TransitionHistory

DEST = HERE/'forecasts261c.json'
MODES = (*before.MODES,*(m+'/'+str(offset) for offset in (400,500,600,700)
                         for m in ('both_single','both_bursts')))
TREATMENTS = ('original','no_notice','client_bad')
ARMS = ('current',*(t+'_'+k for t in TREATMENTS for k in ('base','conditioned','forced')))


def pins():
    check(a.c.digest(before.DEST)==LOCK)
    paths = (Path(__file__),Path(before.__file__),before.DEST,HERE/'PLAN261C.md',
             a.LAB/'phase_request_transition_contrast.py')
    return before.pins() | {f.name:a.c.digest(f) for f in paths}


def replay(rec,i,case,model,rules):
    mode,_,offset = case.partition('/')
    stream = old.inputs(rec,i+int(offset or 0),mode)
    sizes = iter((e['request_id'],e['bytes']) for e in rec['events'] if p.direct(e))
    obs = [(label,TransitionHistory(model,rules),{}) for label in TREATMENTS]
    plain = old.Arrival(model)
    proofs = {}
    clients = notes(rec['clients'],0,'both')
    note = next(clients,None)
    for at,q,receipts,notice,change in stream:
        batch = []
        while note is not None and note.received<at:
            batch.append(note)
            note = next(clients,None)
        flipped = tuple(n._replace(ok=not n.ok) for n in batch)
        original = plain.begin(at,q,receipts,notice=notice,change=change,
                               proof=proofs.get(q.before)).current
        row = [original]
        for label,x,tickets in obs:
            omit = label=='no_notice'
            row.extend(x.compare(at,q,receipts,notice=None if omit else notice,
                                 change=None if omit else change,proof=tickets.get(q.before),
                                 notes=flipped if label=='client_bad' else tuple(batch)))
            check(not x.broken)
        yield tuple(row)
        result,witness = next(stream)
        token,size = next(sizes)
        check(token==q.token)
        receipt = plain.close(result,witness)
        check(not plain.broken)
        if q.before!=result.after:
            proofs.pop(q.before,None)
            proofs[result.after] = receipt
        for _,x,tickets in obs:
            receipt = x.close(result,witness,size=size)
            check(not x.broken)
            if q.before!=result.after:
                tickets.pop(q.before,None)
                tickets[result.after] = receipt
    check(next(sizes,None) is None)


def unpack(entry):
    encoded,n,digest = entry
    data = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(data)==digest and len(data)==len(ARMS)*n)
    rows = list(zip(*[iter(data)]*len(ARMS),strict=True))
    for row in rows:
        check(all(1<=x<=63 for x in row))
        for j in range(1,len(row),3):
            x,y,z = row[j:j+3]
            check(y in (x,z) and (z==x or (z==8 and x==10)))
    return rows


def capture(root):
    meta = pins()
    tree = CompletionModel(json.loads(p.f.MODEL.read_bytes()))
    rules = fit.table()
    reference = json.loads(before.DEST.read_bytes())['records']
    records = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            key = f'{i}/{mode}'
            rows = list(replay(rec,i,mode,tree,rules))
            if mode in before.MODES:
                expected = before.unpack(reference.pop(key))
                check([(x[0],x[1],x[7]) for x in rows]==[
                    tuple(x[before.ARMS.index(l)] for l in ('current','agree','client_bad'))
                    for x in expected])
            data = bytes(x for row in rows for x in row)
            record = [b64encode(zlib.compress(data,9)).decode('ascii'),len(rows),a.pin(data)]
            check(rows==unpack(record))
            records[key] = record
    check(len(records)==204 and not reference and pins()==meta)
    return dict(pins=meta,arms=list(ARMS),records=records,delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
