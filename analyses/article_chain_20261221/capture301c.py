"""Passive measurements. Emit before resuming the stream for a current response."""
import json
import sys
import zlib
from base64 import b64encode,b64decode
from pathlib import Path
from itertools import product,combinations

import controls299 as ctrl
import combine299b as old
from combine299b import c, cap, check, HERE, prev
from phase_request_kind_check import KindCheck
import phase_request_opening_order as rule
import phase_request_access_route as route
import capture301 as parent

DEST = HERE/'forecasts301c.json'
ARMS = rule.Decisions._fields[:-1]


def pins():
    c.pins()
    check(cap.a.c.digest(c.DEST)==old.PIN and cap.a.c.digest(prev.DEST)==old.OLD)
    check(cap.a.c.digest(parent.DEST)=='112bc909066041d915bc692170301ed1bed3a5d0bde6ed18f04e3907d012bb0e')
    return {p.name:cap.a.c.digest(p) for p in (c.DEST,prev.DEST,c.MODEL,HERE/'PLAN301C.md',parent.DEST,Path(parent.__file__),Path(route.__file__),
        cap.a.LAB/'phase_request_confirmed_catalog.py',
        Path(__file__),Path(rule.__file__),Path(ctrl.__file__),Path(old.__file__),
        Path(cap.__file__),cap.a.LAB/'phase_request_kind_check.py')}


def answers(stream, base, sub, table):
    model = KindCheck(table)
    track = rule.OpeningOrder()
    changes = set()
    for at,q,receipts,notice,change,batch in stream:
        reset = notice is not None
        if change is not None and change not in changes:
            changes.add(change)
            reset = True
        op = sub.get(q.token) if q.kind == 4 else None
        previous = model.issue(next(base),at,q,receipts,changed=reset,subtype=op)
        value = track.issue(previous,at,q,receipts,changed=reset,subtype=op)
        check(not model.stopped and not track.stopped)
        yield value
        result,witness,size,source = next(stream)
        model.close(result,witness,verified=source)
        track.close(result,witness,verified=source)
        check(not model.stopped and not track.stopped)
    check(next(base,None) is None)


def pack(rows):
    raw = bytes(x for row in rows for x in row)
    check(len(raw)==7*len(rows))
    return [len(rows),b64encode(zlib.compress(raw,9)).decode(),cap.a.pin(raw)]


def unpack(item):
    n,blob,signature = item
    raw = zlib.decompress(b64decode(blob,validate=True))
    check(len(raw)==7*n and cap.a.pin(raw)==signature)
    return list(zip(*[iter(raw)]*7,strict=True))


def extra():
    # Identical A and B suffixes across opening routes. The two B calls may
    # occupy any two of the six slots preceding A's fifth and final read.
    for prefix,kind,step in product(('O','TO','OHJ','TOHJ'),('CC','HR','RR'),ctrl.d.STEPS):
        for slots in combinations(range(6),2):
            order = ''.join('B' if j in slots else 'A' for j in range(7))
            calls = [('B',ch) for ch in 'OCHJ'] + [('A',ch) for ch in prefix.replace('HJ','CHJ')]
            sec = iter(kind)
            calls.extend((lane,'C' if lane=='A' else next(sec)) for lane in order)
            keys = dict(A='a',B='b')
            receipts = notes = ()
            stream,sub = [],{}
            for i,(lane,code) in enumerate(calls):
                token = str(i)
                op = 'O' if code=='T' else code
                if op in 'HJ':
                    sub[token] = op
                before = keys[lane]
                at = (1+i)*step
                verb = 'POST' if op in 'OHJ' else 'GET'
                call = ctrl.d.Call(token,before,verb,0,ctrl.KINDS[op])
                stream.append((at,call,receipts,None,None,notes))
                auth = op=='O'
                ok = code!='T'
                after = 'linked'+before if auth and ok else before
                result = ctrl.d.Result(token,after,200 if ok else 401,op in 'JR')
                stream.append((result,ok if auth else None,ctrl.SIZES[op] if ok else 25,auth))
                receipts = (ctrl.d.Seen(token,after,at+1),)
                notes = (ctrl.Note(token,before,after,at+1,at+1,ok),)
                keys[lane] = after
            yield 'inserted',(prefix,kind,step,order),stream,sub,()


def controls(table):
    setup = cap.base.f.model()
    for source in (ctrl.scenarios(),old.logical(),parent.extra(),extra()):
        for name,meta,stream,sub,expected in source:
            base = list(c.b.issued(iter(stream),setup))
            if expected:
                check(tuple(base[-5:])==expected)
            rows = list(answers(iter(stream),iter(base),sub,table))
            trace = list(c.predict(iter(stream),iter(base),sub,{'kind':table,'split':{},'merged':{}}))
            suffix = 7 if name in ('paired','inserted') else 2 if name=='extended' else 5
            if name in ('paired','five','inserted'):
                key = trace[-1][2][-1]
                end = [key,base[-1]]
            else:
                end = []
            yield [name,meta,rows[-suffix:],end]


def capture(root):
    stamp = pins()
    table = json.loads(c.MODEL.read_bytes())['tables']['kind']
    baseline = json.loads(prev.DEST.read_bytes())['archive']
    previous = json.loads(c.DEST.read_bytes())
    archive = {}
    for i,rec in enumerate(c.a.ARCH.m.source(root)):
        sub = {e['request_id']:c.subtype(e['path']) for e in rec['events']
               if cap.base.f.t.p.direct(e)}
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            stored = prev.unpack(baseline.pop(key))
            seq = c.unpack(previous['archive'].pop(key),previous['book'])
            out = list(answers(cap.remote(rec,i,mode),(row[0] for row in stored),sub,table))
            for x,y,(z,_,_) in zip(out,stored,seq,strict=True):
                check(x.previous == y[1] | z[2] and x.previous & x.wide == x.previous)
            archive[key] = pack(out)
    check(not baseline and not previous['archive'] and len(archive)==588)
    return dict(pins=stamp,arms=ARMS,archive=archive,control=list(controls(table)))


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
