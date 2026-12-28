"""Preserve forecast order. The current response becomes available only at close."""
from base64 import b64encode,b64decode
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

import capture260c as prior
from capture260c import HERE, a, p, check, old, verify_or_write
from score260c import LOCK
from phase_request_outcome_history import EvidenceArrival, MarkModel, Note
from phase_request_completion_set import CompletionModel

DEST = HERE/'forecasts261.json'
MODES = (*prior.MODES,'both_single')
# Each stream has a separate observer. Only the added record is delayed.
CONFIGS = (('open',False,None),('client',False,0),('relay',True,None),
           ('both',True,0),('delay25',True,25),('delay250',True,250),
           ('wrong_link',True,0),('flipped',True,0))
ARMS = ('current',*(key+suffix for key,_,_ in CONFIGS
                   for suffix in ('','_marks','_possible')))


def pins():
    check(a.c.digest(prior.DEST)==LOCK)
    paths = (Path(__file__),Path(prior.__file__),prior.DEST,HERE/'PLAN261.md',
             a.LAB/'phase_request_outcome_history.py')
    return prior.pins() | {f.name:a.c.digest(f) for f in paths}


def notes(rows,delay,key):
    last = -1
    for row in rows:
        at = p.ns(row['time_s'])
        check(at>=last)
        last = at
        status = row['status']
        if type(status) is not int or not 100<=status<=599:
            continue
        binding = row['actual_response_binding']
        ok = 200<=status<300
        yield Note(binding['request_id'],
                   ('0' if binding['prior_session_id']!='0' else '1')
                   if key=='wrong_link' else binding['prior_session_id'],
                   binding['server_session_id'],at,at+delay*1_000_000,
                   not ok if key=='flipped' else ok)


class Reader:
    def __init__(self,model,forward,rows,delay,name):
        self.est = EvidenceArrival(model,forward=forward)
        self.stream = iter(()) if delay is None else notes(rows,delay,name)
        self.next = next(self.stream,None)
        self.proofs = {}

    def begin(self,at,call,earlier,notice,change):
        batch = []
        while self.next is not None and self.next.received<at:
            batch.append(self.next)
            self.next = next(self.stream,None)
        result = self.est.begin(at,call,earlier,notice=notice,change=change,
                                proof=self.proofs.get(call.before),notes=tuple(batch))
        check(not self.est.broken)
        return result

    def close(self,call,result,witness):
        proof = self.est.close(result,witness)
        check(not self.est.broken)
        if call.before!=result.after:
            self.proofs.pop(call.before,None)
            self.proofs[result.after] = proof


def replay(rec,i,mode,models,counts):
    obs = [(key,*(Reader(m,forward,rec['clients'],delay,key) for m in models))
           for key,forward,delay in CONFIGS]
    # The unmodified 259 is evaluated also on the extra single-loss stream.
    plain = old.Arrival(models[0])
    proofs = {}
    stream = old.inputs(rec,i,mode)
    for at,call,receipts,notice,change in stream:
        base = plain.begin(at,call,receipts,notice=notice,change=change,
                           proof=proofs.get(call.before))
        row = [base.current]
        for name,x,y in obs:
            one = x.begin(at,call,receipts,notice,change)
            two = y.begin(at,call,receipts,notice,change)
            check(one.current==two.current)
            row.extend((one.current,two.safe,one.safe))
        yield tuple(row)
        result,witness = next(stream)
        proof = plain.close(result,witness)
        check(not plain.broken)
        if call.before!=result.after:
            proofs.pop(call.before,None)
            proofs[result.after] = proof
        for _,x,y in obs:
            x.close(call,result,witness)
            y.close(call,result,witness)
    for name,x,y in obs:
        attrs = ('restored','relayed','conflicts')
        check(all(getattr(x.est,k)==getattr(y.est,k) for k in attrs))
        counts[mode+'/'+name].update({k:getattr(x.est,k) for k in attrs})


def unpack(entry):
    encoded,n,digest = entry
    data = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(data)==digest and len(data)==len(ARMS)*n)
    rows = list(zip(*[iter(data)]*len(ARMS),strict=True))
    for row in rows:
        check(all(1<=x<=63 for x in row))
        for j in range(1,len(row),3):
            check(row[j]&row[j+1]==row[j] and row[j]&row[j+2]==row[j])
        for tag in ('','_marks','_possible'):
            check(row[ARMS.index('relay'+tag)]==row[ARMS.index('wrong_link'+tag)])
    return rows


def capture(root):
    meta = pins()
    tree = json.loads(p.f.MODEL.read_bytes())
    models = CompletionModel(tree),MarkModel(tree)
    reference = json.loads(prior.DEST.read_bytes())['records']
    counts = {mode+'/'+key:Counter() for mode in MODES for key,_,_ in CONFIGS}
    records = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            key = f'{i}/{mode}'
            rows = list(replay(rec,i,mode,models,counts))
            if mode in prior.MODES:
                expected = prior.unpack(reference.pop(key))
                check([(x[0],x[1],x[3]) for x in rows]==[(x[0],x[2],x[3]) for x in expected])
            if mode=='clean':
                check(all(len(set(row))==1 for row in rows))
            data = bytes(x for row in rows for x in row)
            record = [b64encode(zlib.compress(data,9)).decode('ascii'),len(rows),a.pin(data)]
            check(rows==unpack(record))
            records[key] = record
    check(len(records)==36 and not reference and pins()==meta)
    return dict(pins=meta,arms=list(ARMS),records=records,updates=counts,
                delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
