"""Issue passive alternatives before reading the matching outcome."""
from base64 import b64encode,b64decode
from pathlib import Path
import json
import sys
import zlib

import capture261e as ref
import format262
from capture261e import HERE, a, old, p, check, verify_or_write, fit, notes, CompletionModel
from capture261b import alternative
from score261e import LOCK
from phase_request_continuation import ContinuationHistory

DEST = HERE/'forecasts262.json'
EXTRA = tuple(f'both_{shape}/{10000+1000*j}' for j in range(16)
              for shape in ('single','bursts'))
MODES = (*ref.MODES,*EXTRA)
ARMS = ('current','previous','sequence','pooled','joint','transfer_only',
        'tree_only','untrusted','common_fault')
PATH = a.LAB/'phase_request_continuation.py'


def pins():
    check(a.c.digest(ref.DEST)==LOCK)
    paths = (Path(__file__),Path(ref.__file__),ref.DEST,HERE/'PLAN262.md',
             Path(format262.__file__),format262.DEST,PATH)
    return ref.pins() | {f.name:a.c.digest(f) for f in paths}


def replay(rec,i,case,model,rules,extra):
    mode,_,offset = case.partition('/')
    stream = old.inputs(rec,i+int(offset or 0),mode)
    sizes = iter((e['request_id'],e['bytes']) for e in rec['events'] if p.direct(e))
    obs = [ContinuationHistory(model,r) for r in (rules,extra,extra)]
    plain = old.Arrival(model)
    tickets = [{} for _ in range(4)]
    clients = notes(rec['clients'],0,'both')
    note = next(clients,None)
    for at,q,receipts,notice,change in stream:
        batch = []
        while note is not None and note.received<at:
            batch.append(note)
            note = next(clients,None)
        flipped = tuple(n._replace(ok=not n.ok) for n in batch)
        original = plain.begin(at,q,receipts,notice=notice,change=change,
                               proof=tickets[0].get(q.before)).current
        v,b,z = (x.continuation(at,q,receipts,notice=notice,change=change,
                 proof=tickets[j].get(q.before),notes=flipped if j==3 else tuple(batch))
                 for j,x in enumerate(obs,1))
        yield original,v.original,v.joint,*b,z.joint
        result,witness = next(stream)
        token,size = next(sizes)
        check(token==q.token)
        wrong = alternative(extra,q.method,size,False)
        for j,x in enumerate((plain,*obs)):
            proof = (x.close(result,witness) if not j else
                     x.close(result,witness,size=wrong if j==3 else size,
                             access_source=witness is not None))
            check(not x.broken)
            if q.before!=result.after:
                tickets[j].pop(q.before,None)
                tickets[j][result.after] = proof
    check(next(sizes,None) is None)


def unpack(entry):
    encoded,n,digest = entry
    data = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(data)==digest and len(data)==len(ARMS)*n)
    rows = list(zip(*[iter(data)]*len(ARMS),strict=True))
    for row in rows:
        check(all(1<=x<=63 for x in row))
        for i,j in ((1,2),(3,4),(3,5),(3,6)):
            check(row[i]==row[j] or (row[i],row[j])==(49,16))
        check((row[4]!=row[3])==bool(row[5]!=row[3] and row[6]!=row[3]))
        check(row[7] in (row[4],row[4]|1))
    return rows


def capture(root):
    meta = pins()
    tree = CompletionModel(json.loads(p.f.MODEL.read_bytes()))
    rules,extra = fit.table(),format262.table()
    previous = json.loads(ref.DEST.read_bytes())['records']
    records = {}
    seeds = set()
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            key = f'{i}/{mode}'
            if mode!='clean':
                shape,offset = mode.split('/')
                seed = i+int(offset)+100*p.f.m.MODES.index(shape.removeprefix('both_'))
                if mode in EXTRA:
                    check(seed not in seeds)
                seeds.add(seed)
            rows = list(replay(rec,i,mode,tree,rules,extra))
            if mode in ref.MODES:
                expected = ref.unpack(previous.pop(key))
                check([x[1] for x in rows]==[x[1] for x in expected])
            data = bytes(x for row in rows for x in row)
            record = [b64encode(zlib.compress(data,9)).decode('ascii'),len(rows),a.pin(data)]
            check(rows==unpack(record))
            records[key] = record
    check(len(records)==12*len(MODES) and not previous and pins()==meta)
    return dict(pins=meta,arms=list(ARMS),records=records,delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
