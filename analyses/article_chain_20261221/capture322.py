"""Passive archive adapter. The time of the synthetic intake is a replay coordinate."""
from base64 import b64encode,b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live311t as original
from live311t import MODES, FULL, t, check, a
import reference_order146 as audit
import phase_request_ingress as ing
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import OPEN
from phase_request_opening_scope import Change

DEST = HERE/'forecasts322.json'
p = t.p
digest = a.c.digest


def pins():
    files = (HERE/'PLAN322.md',Path(__file__),Path(ing.__file__),Path(original.__file__),
             Path(t.__file__),Path(t.old.__file__),Path(p.__file__),p.f.MODEL,
             Path(t.format262.__file__),Path(p.support.__file__),Path(audit.__file__),
             a.LAB/'phase_request_dense.pyx', a.LAB/'phase_request_record_receiver.pyx')
    return {f.name:digest(f) for f in files}


def engines():
    (_,dense), wire, _, binary = original.setup()
    tree = t.CompletionModel(json.loads(p.f.MODEL.read_bytes()))
    rules = t.format262.table()
    return lambda:ing.Ingress(dense(tree,rules)), wire, binary


def source(rec):
    """Split by route for every request, before examining any rotation or status.

    Only forward the opening call's old binding. The outcome of a call
    comes from the authorization feed or, on non-opening routes, HTTP.
    """
    lookup = defaultdict(list)
    downstream = defaultdict(list)
    for e in rec['events']:
        if e['source'] in ('auth','flow'):
            lookup[e['request_id']].append(e)
        if e['source']=='http' and e['target']=='peer':
            downstream[e['request_id']].append(e)
        if not p.direct(e):
            continue
        token = e['request_id']
        kind = p.handler(e['method'],e['path'])
        yield p.stamp(e), token, e['server_session_before_id'], e['method'], e['target'], kind
        messages = lookup.pop(token,[])
        if kind==OPEN:
            yield tuple((m['request_id'],m['server_session_before_id'],m['target_scope_id'],
                         m['server_session_after_id'],m['success']) for m in messages if
                         m['source']=='auth' and m['session_binding_status']=='actual_server_request_session')
        else:
            current = [e,*messages]
            for m in messages:
                if m['source']=='flow':
                    current.extend(downstream.pop(m['downstream_request_id'],[]))
            (uid,origin,flag), = p.support.support(current)
            check(p.support.identity(e)==uid and origin!='auth')
            yield Result(token,e['server_session_after_id'],e['status'],
                         origin=='flow' and bool(flag)),None,e['bytes']


def stream(rec,i,mode):
    case,_,offset = mode.partition('/')
    lost = iter(p.f.m.losses(sys.maxsize,case.removeprefix('both_'),i+int(offset or 0)))
    notes = t.notes(rec['clients'],0,'both')
    note = next(notes,None)
    check(len(rec['mutations'])<=1)
    mutation = next(iter(rec['mutations']),None)
    mapping = {}
    notice = old = None
    data = source(rec)
    for at,token,lane,verb,target,kind in data:
        missing = next(lost)
        site = mapping.setdefault(target,len(mapping))
        call = Call(token,lane,verb,site,0 if missing else kind)
        seen,batch = [],[]
        while note is not None and note.received<at:
            batch.append(note)
            seen.append(Seen(note.token,note.after,note.received))
            note = next(notes,None)
        current = None
        if mutation and p.stamp(mutation)<at:
            current = notice = (p.ns(mutation['completed_s']),p.stamp(mutation))
            old = mutation['from']
            mutation = None
        change = Change(mapping[old],*notice) if notice and old in mapping else None
        yield (at,call,tuple(seen),current,change,tuple(batch))
        tail = next(data)
        if kind==OPEN:
            grants = tuple(ing.Grant(k,before,mapping.get(place,-1),after,ok)
                           for k,before,place,after,ok in tail)
            yield grants,None,missing
        else:
            result,bit,size = tail
            if missing:
                result = result._replace(status=None)
            yield None,(result,bit,size),missing


def forecast(rec,i,mode,factory):
    normal,missing = factory(),factory()
    seq = stream(rec,i,mode)
    out = bytearray()
    stats = Counter()
    for event in seq:
        v = normal.issue(event)
        w = missing.issue(event)
        out.extend((v,w))
        grants,ordinary,drop = next(seq)
        k = event[1].token
        done = normal.finish(k,authorizations=grants,ordinary=ordinary)
        other = missing.finish(k,authorizations=() if grants is not None else None,ordinary=ordinary)
        stats.update(n=1,open=int(grants is not None),no_auth=int(grants==()),
                     damaged=int(not done),blocked=int(not other),drop=int(drop))
    check(1<=min(out)<=max(out)<=63)
    return bytes(out),stats


def pack(raw):
    return [len(raw),sha256(raw).hexdigest(),b64encode(zlib.compress(raw,9)).decode()]


def unpack(cell):
    n,code,value = cell
    raw = zlib.decompress(b64decode(value,validate=True))
    check(len(raw)==n and sha256(raw).hexdigest()==code)
    return raw


def run(root):
    audit.provenance(root)
    origin = pins()
    factory, _, binary = engines()
    counts = Counter()
    records = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            raw,stats = forecast(rec,i,mode,factory)
            records[f'{i}/{mode}'] = pack(raw)
            counts.update(stats)
        print(i,counts['n'],flush=True)
    check(counts['n']==298312 and counts['open']==1599*49 and origin==pins())
    return dict(pins=origin,binary=binary,counts=counts,records=records)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(t.verify_or_write(DEST,run(Path(sys.argv[1])),len(sys.argv)==3))
