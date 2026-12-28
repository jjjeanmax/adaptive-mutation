"""One streaming observer for the archive and both routine controls."""
from base64 import b64encode, b64decode
from itertools import product
from pathlib import Path
import json
import sys
import zlib

import capture281d as base
import capture274 as cases
import support293s as prior
import fit294 as fit
from fit294 import HERE, a, new, check, verify_or_write, rule
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, OPEN, DESCRIBE

DEST = HERE/'forecasts294.json'
ARMS = rule.ARMS
MODES = cases.base.MODES
RETRIES = (0,1,3,5,8,12,16,20,24)
ROUTINE = base.control.old.SOURCE


def pins():
    paths = (Path(__file__),Path(prior.__file__),Path(base.__file__),Path(base.f.__file__),
             Path(cases.base.__file__),new.OUT,fit.MODEL,new.fit.MODEL,ROUTINE,
             a.LAB/'phase_request_scoped_exchange.py')
    return fit.pins() | {p.name:a.c.digest(p) for p in paths}


def remote(rec,i,case):
    kind,_,offset = case.partition('/')
    stream = base.f.observations(rec,i+int(offset or 0),kind)
    for row in stream:
        yield row
        result, bit, size = next(stream)
        yield result, bit, size, bit is not None


def schedule(counts,first,step,extra,authenticated):
    # Two local, ordinary tasks. Initial activity is on a different service.
    at, keys, receipts = 0,['left','right'],()
    for j in range(-max(counts)-int(extra),65):
        for lane in (first,1-first):
            start = j == -counts[lane]-1 and extra
            if j < -counts[lane] and not start:
                continue
            at += step*1_000_000
            token = str(at)
            verb = 'GET' if j>0 or start else 'POST'
            kind = DESCRIBE if start else CATALOG if j>0 else OPEN
            call = Call(token,keys[lane],verb,int(start),kind)
            yield at,call,receipts,None,None,()
            if j == 0:
                keys[lane] = 'new'+token
            ok = start or j>=0
            status = 200 if ok else 401
            bit = None if verb=='GET' else ok
            yield Result(token,keys[lane],status,False),bit,None,bit is not None and (ok or authenticated)
            receipts = (Seen(token,keys[lane],at+1),)


def replay(stream,setup,forest,model,reference=None):
    observer = base.ScopedExchange(*setup)
    proofs, live, pending = {}, {}, []
    previous = -1
    c = new.c
    for at,call,receipts,notice,change,batch in stream:
        check(at>=previous)
        if at != previous:
            for before, after, signal in pending:
                h = live.pop(before,c.History())
                check(after not in live)
                live[after] = c.advance(h,previous,signal,0)
            check(len(live)<=2)
            pending.clear()
            previous = at
        estimate = observer.chain(at,call,receipts,notes=batch,notice=notice,change=change,
                                  proof=proofs.get(call.before)).grouped
        check(not observer.broken and 0 < estimate <= 63)
        idx = tuple(live).index(call.before) if call.before in live else None
        if reference is not None or (idx is not None and estimate!=63 and estimate.bit_count()>1):
            histories = tuple((list(live.values())+[c.History()]*2)[:2])
            args = at,call.method,call.service,call.kind
            signatures = {tuple(None if x is None else x[:new.pc.WIDTH] for x in h)
                          for h in c.options((histories,),*args)}
            pair = forest.predict(signatures,call.kind)[0][:2]
            if reference is not None:
                saved = next(reference)
                check(pair==saved[:2] and (idx if idx is not None else 2)==saved[10])
            samples = ()
            if idx is not None:
                key = rule.position(histories[idx],*args[:3])
                samples = tuple((s[idx],key) for s in signatures)
            values = model.answers(estimate,pair,idx,samples)
        else:
            values = (estimate,)*len(ARMS)
        check(all(z==estimate or (z==values[1] and z>0 and z&estimate==z) for z in values))
        yield call.kind,values
        result,bit,size,source = next(stream)
        ticket = observer.close(result,bit,size=size,access_source=source)
        check(not observer.broken)
        if call.before != result.after:
            proofs.pop(call.before,None)
            proofs[result.after] = ticket
        mark = 0 if result.status is None else 1 if 200<=result.status<300 else 2
        pending.append((call.before,result.after,(c.METHOD[call.method],mark,
                                                 call.service*c.COUNT+call.kind)))
    if reference is not None:
        check(next(reference,None) is None)


def pack(sequence):
    raw = bytes(x for row in sequence for x in row)
    n,r = divmod(len(raw),len(ARMS))
    check(not r and n>0)
    return [n,b64encode(zlib.compress(raw,9)).decode(),a.pin(raw)]


def unpack(data):
    n,text,pin = data
    raw = zlib.decompress(b64decode(text,validate=True))
    check(a.pin(raw)==pin and len(raw)==n*len(ARMS) and min(raw)>0 and max(raw)<=63)
    return tuple(zip(*[iter(raw)]*len(ARMS),strict=True))


def capture(folder,root):
    stamp = pins()
    reference = json.loads(new.OUT.read_bytes())
    check(stamp[new.OUT.name]==prior.LOCK and reference['pins']==new.pins())
    own = prior.train(folder).own
    check(len(own)==json.loads(prior.OUT.read_bytes())['histories'])
    setup = base.f.model(),new.fit.load(),fit.load(own)
    archive, normal, parallel = {},{},{}
    checked = 0
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            saved = None
            if mode in ('clean','both_bursts/0'):
                rows = new.decode(reference['records'][f'r08b/{i}/'+mode.partition('/')[0]])
                saved = iter(rows)
                checked += len(rows)
            out = replay(remote(rec,i,mode),*setup,saved)
            archive[f'{i}/{mode}'] = pack(v for _,v in out)
        print('archive',i,flush=True)
    jobs = json.loads(ROUTINE.read_bytes())['runs']
    for cause,step in product(base.control.old.CAUSES,base.control.old.STEPS):
        def normal_rows():
            for job in jobs:
                for kind,values in replay(base.routine(job,cause,step),*setup):
                    if kind!=OPEN:
                        yield values
        data = pack(normal_rows())
        check(data[0]==675)
        normal[f'{cause}/{step}'] = data
    for step,extra,verified in product((4,40),(False,True),(False,True)):
        def parallel_rows():
            for left,right,first in product(RETRIES,RETRIES,(0,1)):
                stream = schedule((left,right),first,step,extra,verified)
                for kind,values in replay(stream,*setup):
                    if kind==CATALOG:
                        yield values
        data = pack(parallel_rows())
        check(data[0]==len(RETRIES)**2*2*128)
        parallel[f'{step}/{int(extra)}/{int(verified)}'] = data
        print('control',step,extra,verified,flush=True)
    check(checked==12176 and len(archive)==12*49 and len(normal)==20)
    return dict(pins=stamp,arms=ARMS,matched=checked,archive=archive,normal=normal,parallel=parallel)


if __name__ == '__main__':
    check(sys.argv[3:] in ([],['--write']))
    print(verify_or_write(DEST,capture(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:])))
