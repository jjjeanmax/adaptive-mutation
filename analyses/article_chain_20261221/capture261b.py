"""Streaming replay of format and client checks. Read widths only at close."""
from base64 import b64encode,b64decode
from pathlib import Path
import json
import sys
import zlib

import capture261 as prev
from capture261 import a, old, p, HERE, check, verify_or_write, CompletionModel
from score261 import LOCK
import format261b as fit
from phase_request_checked_history import CheckedHistory, fallback

DEST = HERE/'forecasts261b.json'
MODES = ('clean',*(m+'/'+str(offset) for offset in (0,100,200,300)
                   for m in ('both_single','both_bursts')))
CONFIGS = ('secondary','client','format','agree_bit','agree','late','client_bad',
           'lost_bad','size_bad','kind_bad','common_bad','no_size','no_client')
ARMS = ('current',*(name+k for name in CONFIGS for k in ('','_keep','_hold')))


def pins():
    check(a.c.digest(prev.DEST)==LOCK)
    paths = (Path(__file__),Path(prev.__file__),prev.DEST,HERE/'PLAN261B.md',
             Path(fit.__file__),fit.DEST,a.LAB/'phase_request_checked_history.py')
    return prev.pins() | {f.name:a.c.digest(f) for f in paths}


def alternative(rules,method,size,kind_only):
    current = rules.get((method,size))
    if current is None:
        return None
    for (verb,width),value in sorted(rules.items()):
        if verb!=method:
            continue
        if kind_only:
            if current[0]==value[0] and current[1] and value[1] and current[1]!=value[1]:
                return width
        elif current[0]!=value[0]:
            return width
    return None


class Reader:
    def __init__(self,model,rules,rows,name):
        source = {'secondary':'neither','client':'client','format':'format'}.get(name,'agreement')
        self.est = CheckedHistory(model,rules,source=source,use_kind=name!='agree_bit')
        self.name = name
        self.proofs = {}
        self.stream = (iter(()) if name in ('secondary','format','no_client') else
                       prev.notes(rows,250 if name=='late' else 0,
                                  'flipped' if name in ('client_bad','common_bad') else 'both'))
        self.next = next(self.stream,None)

    def issue(self,at,q,receipts,notice,change,lost):
        batch = []
        while self.next is not None and self.next.received<at:
            note = self.next
            if self.name=='lost_bad' and note.token in lost:
                note = note._replace(ok=not note.ok)
            batch.append(note)
            self.next = next(self.stream,None)
        answer = self.est.begin(at,q,receipts,notice=notice,change=change,
                                proof=self.proofs.get(q.before),notes=tuple(batch))
        check(not self.est.broken)
        return answer.current

    def close(self,q,result,witness,size,wrong,other):
        if self.name in ('size_bad','common_bad'):
            size = wrong
        elif self.name=='kind_bad':
            size = other
        elif self.name in ('no_size','secondary','client'):
            size = None
        proof = self.est.close(result,witness,size=size)
        check(not self.est.broken)
        if q.before!=result.after:
            self.proofs.pop(q.before,None)
            self.proofs[result.after] = proof


def replay(rec,i,case,model,rules):
    mode,_,offset = case.partition('/')
    stream = old.inputs(rec,i+int(offset or 0),mode)
    sizes = iter((e['request_id'],e['bytes']) for e in rec['events'] if p.direct(e))
    obs = [Reader(model,rules,rec['clients'],name) for name in CONFIGS]
    base = old.Arrival(model)
    proofs = {}
    lost = set()
    for at,q,receipts,notice,change in stream:
        original = base.begin(at,q,receipts,notice=notice,change=change,
                              proof=proofs.get(q.before)).current
        row = [original]
        for x in obs:
            current = x.issue(at,q,receipts,notice,change,lost)
            row.extend((current,fallback(current,original,q.kind,only_expanded=True),
                         fallback(current,original,q.kind)))
        yield tuple(row)
        result,witness = next(stream)
        if not q.kind:
            lost.add(q.token)
        token,size = next(sizes)
        check(token==q.token)
        wrong = alternative(rules,q.method,size,False)
        other = alternative(rules,q.method,size,True)
        proof = base.close(result,witness)
        check(not base.broken)
        if q.before!=result.after:
            proofs.pop(q.before,None)
            proofs[result.after] = proof
        for x in obs:
            x.close(q,result,witness,size,wrong,other)
    check(next(sizes,None) is None)


def unpack(entry):
    encoded,n,digest = entry
    data = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(data)==digest and len(data)==len(ARMS)*n)
    rows = list(zip(*[iter(data)]*len(ARMS),strict=True))
    for row in rows:
        check(all(1<=x<=63 for x in row))
        for suffix in ('','_keep','_hold'):
            check(row[ARMS.index('secondary'+suffix)]==row[ARMS.index('no_client'+suffix)]
                  ==row[ARMS.index('no_size'+suffix)])
            check(row[ARMS.index('client_bad'+suffix)]==row[ARMS.index('lost_bad'+suffix)])
    return rows


def capture(root):
    meta = pins()
    tree = CompletionModel(json.loads(p.f.MODEL.read_bytes()))
    rules = fit.table()
    reference = json.loads(prev.DEST.read_bytes())['records']
    records = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            key = f'{i}/{mode}'
            rows = list(replay(rec,i,mode,tree,rules))
            if mode=='clean' or mode.endswith('/0'):
                expected = prev.unpack(reference.pop(f"{i}/{mode.split('/')[0]}"))
                check([(x[0],x[1],x[4]) for x in rows]==[
                    tuple(x[prev.ARMS.index(l)] for l in ('current','relay','both'))
                    for x in expected])
            if mode=='clean':
                check(all(len(set(row))==1 for row in rows))
            data = bytes(x for row in rows for x in row)
            record = [b64encode(zlib.compress(data,9)).decode('ascii'),len(rows),a.pin(data)]
            check(rows==unpack(record))
            records[key] = record
    check(len(records)==108 and not reference and pins()==meta)
    return dict(pins=meta,arms=list(ARMS),records=records,delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
