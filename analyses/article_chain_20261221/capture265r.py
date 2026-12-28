"""One-way passive replay. No phase references or numerical ledger values."""
from base64 import b64encode,b64decode
import json
from pathlib import Path
import sys
import zlib

import capture262 as base
from capture262 import HERE, a, old, p, check, verify_or_write, format262, notes, CompletionModel
from cause261d import MODES as CAUSES, STEPS, SOURCE
from phase_request_arrival import Call,Result,Seen
from phase_request_handler_history import CATALOG,OPEN
from phase_request_routine_chain import Alternatives, RoutineChain

DEST = HERE/'forecasts265r.json'
LAB = a.LAB/'phase_request_routine_chain.py'
ARMS = Alternatives._fields[:-1]
FROZEN = '6d4d7a1cd036f514d2fe054826be4acfb1281aa149c87606f6566572ed44162a'


def pins():
    check(a.c.digest(base.DEST)==FROZEN and a.c.digest(SOURCE)==
          'c92d7347b83d004f60cff000da5beddc5be47d0b9c7cd028dfb8aaa0a52661db')
    return {f.name:a.c.digest(f) for f in (Path(__file__),HERE/'PLAN265R.md',LAB,
            HERE/'cause261d.py',base.DEST,SOURCE)}


def unpack(entry):
    payload,n,digest = entry
    data = zlib.decompress(b64decode(payload,validate=True))
    check(a.pin(data)==digest and len(data)==n*len(Alternatives._fields))
    rows = [Alternatives(*r) for r in zip(*[iter(data)]*len(Alternatives._fields),strict=True)]
    for row in rows:
        mask = row.original
        check(1<=mask<=63 and all(x in (mask,mask|1) for x in row[1:-1]))
        check(row.support in (0,2,4,7) and row.bounded==mask|int(bool(row.support&1))
              and row.sliding==mask|int(bool(row.support&2)))
    return rows


def pack(rows):
    raw = bytes(x for row in rows for x in row)
    entry = [b64encode(zlib.compress(raw,9)).decode('ascii'),len(rows),a.pin(raw)]
    check(unpack(entry)==rows)
    return entry


def replay(rec,i,case,model,rules):
    mode,_,offset = case.partition('/')
    stream = old.inputs(rec,i+int(offset or 0),mode)
    sizes = iter((e['request_id'],e['bytes']) for e in rec['events'] if p.direct(e))
    obs = RoutineChain(model,rules)
    proofs = {}
    clients = notes(rec['clients'],0,'both')
    note = next(clients,None)
    for at,q,receipts,notice,change in stream:
        batch = []
        while note is not None and note.received<at:
            batch.append(note)
            note = next(clients,None)
        yield obs.chain(at,q,receipts,notice=notice,change=change,
                        proof=proofs.get(q.before),notes=tuple(batch))
        result,witness = next(stream)
        token,size = next(sizes)
        check(token==q.token)
        proof = obs.close(result,witness,size=size,access_source=witness is not None)
        check(not obs.broken)
        if q.before!=result.after:
            proofs.pop(q.before,None)
            proofs[result.after] = proof
    check(next(sizes,None) is None)


def ordinary(runs,step,cause,model,rules):
    for record in runs:
        after_read = False
        obs = None
        for pos,event in enumerate(record['events'],1):
            method,service,kind = event[:3]
            read = method=='GET'
            check(service==0 and kind==(CATALOG if read else OPEN))
            if obs is None or (not read and after_read):
                obs = RoutineChain(model,rules)
                key,receipt,proof = 'waiting',(),None
            at = pos*step*1_000_000
            call = Call('item'+str(pos),key,method,service,kind)
            mask = obs.chain(at,call,receipt,proof=proof)
            if read:
                yield mask
            status = event[3]
            check(status==200 or (not read and status==409))
            if read:
                code,bit = status,None
            elif status==200:
                code,bit,key = 200,True,'registered'
            else:
                code,bit = CAUSES[cause]
            proof = obs.close(Result(call.token,key,code,False),bit,access_source=False)
            check(not obs.broken)
            receipt = (Seen(call.token,key,at+1),)
            after_read = read


def capture(root):
    stamp = pins()
    tree = CompletionModel(json.loads(p.f.MODEL.read_bytes()))
    rules = format262.table()
    saved = json.loads(base.DEST.read_bytes())
    check(saved['pins']==base.pins() and saved['arms']==list(base.ARMS))
    runs = json.loads(SOURCE.read_bytes())['runs']
    normal = {}
    for cause in CAUSES:
        for step in STEPS:
            rows = list(ordinary(runs,step,cause,tree,rules))
            check(len(rows)==675)
            normal[f'{cause}/{step}'] = pack(rows)
    records = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in base.MODES:
            key = f'{i}/{mode}'
            rows = list(replay(rec,i,mode,tree,rules))
            reference = base.unpack(saved['records'].pop(key))
            for v,w in zip(rows,reference,strict=True):
                check(v.original==w[base.ARMS.index('joint')])
                check(v.untrusted==w[base.ARMS.index('untrusted')]|bool(v.support&4))
            records[key] = pack(rows)
    check(not saved['records'] and len(records)==12*49 and pins()==stamp)
    return dict(pins=stamp,arms=list(ARMS),records=records,normal=normal,
                corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
