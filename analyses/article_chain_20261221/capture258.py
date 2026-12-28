"""Passive two-task replay. No phase references or current reply in observation."""
from base64 import b64encode,b64decode
from itertools import groupby
import json
from pathlib import Path
import sys
import zlib

import score246 as old
import score257c as prior
from capture257c import HERE,a,MODES,check,verify_or_write
from phase_request_handler_history import handler
from phase_request_shared_read import Bound, Call, Unbound, EXACT, SERVICE, ANY_TIME

DEST = HERE/'forecasts258.json'
PARTS = ('r08b',*a.PARTS)
ARMS = ('base','order','retain_routine','without_object','without_order')


def pins():
    paths = (Path(__file__),a.LAB/'phase_request_shared_read.py',
             a.LAB/'phase_request_handler_history.py', HERE/'PLAN258.md',
             prior.p.DEST,old.cap.PATH,HERE/'capture221.py',HERE/'fit222.py')
    return {f.name:a.c.digest(f) for f in paths}


def request(objects,verb,site,path,missing):
    if missing:
        return Call(verb,site,0,None)
    return Call(verb,site,handler(verb,path),objects.setdefault((site,path),len(objects)))


def proposal(base,must):
    if base in (8,63) or not base & 8:
        return (base,)*5
    main = 8 if must & EXACT else base
    keep = (base & 9) if must & EXACT and base & 1 else base
    return base,main,keep,8 if must & SERVICE else base,8 if must & ANY_TIME else base


def record(base,must,may):
    check(not (must & ~may))
    return (*proposal(base,must),must,may)


def observed(rec,i,mode,baseline):
    # Source binding is the identifier of an earlier request; never client role.
    replies = [(round(c['time_s']*1e9),c['actual_response_binding']['request_id'])
               for c in rec['clients']]
    pointer = 0
    closed,links,objects,sites = {},{},{},{}
    obs = Bound()
    masks = iter(baseline)
    missing = iter(a.ARCH.m.losses(len(baseline),mode.removeprefix('both_'),i))
    for cut,batch in groupby(a.ARCH.m.incoming(rec),lambda z:z[0]):
        while pointer<len(replies) and replies[pointer][0]<cut:
            at,token = replies[pointer]
            pointer += 1
            lane,call,status,change = closed.pop(token)
            obs.returned(lane,at,call,status,change)
        current = []
        for _,(token,before,(site,path),method),result in batch:
            lost = next(missing)
            call = request(objects,method,sites.setdefault(site,len(sites)),path,lost)
            entry = links.get(before)
            linked = entry is not None and entry[1] not in closed
            flags = obs.observe(entry[0] if linked else None,cut,call)
            yield record(next(masks),flags,flags)
            current.append((token,before,call,result,lost))
        # Finish only after every prediction from this clock group.
        for token,before,call,(after,status),lost in current:
            lane,birth = links.pop(before,(len(links),token))
            check(lane in (0,1) and after not in links and token not in closed)
            changed = before!=after
            links[after] = lane,token if changed else birth
            closed[token] = lane,call,None if lost else status,changed
    check(next(masks,None) is None)


def unbound(rec,i,mode,baseline):
    # Each stream sees only two opaque return labels. The duplicate checks
    # invariance after exchanging the two labels, even on ambiguous prefixes.
    trackers = Unbound(),Unbound()
    objects = {}
    missing = iter(a.ARCH.m.losses(len(baseline),mode.removeprefix('both_'),i))
    masks = iter(baseline)
    for at,j,data,status in old.cap.p.timed(rec):
        if j is None:
            for flip,tracker in enumerate(trackers):
                tracker.returned(data^flip,at,status)
            continue
        verb,site,_ = data
        lost = next(missing)
        call = request(objects,verb,site,rec['events'][j]['path'],lost)
        x,y = (tracker.begin(at,call) for tracker in trackers)
        check(x==y)
        yield record(next(masks),*x)
        for tracker in trackers:
            tracker.closed(None if lost else status)
    check(next(masks,None) is None)


def pack(rows):
    raw = bytes(x for row in rows for x in row)
    return [len(rows),a.pin(raw),b64encode(zlib.compress(raw,9)).decode('ascii')]


def unpack(entry):
    size,pin,code = entry
    raw = zlib.decompress(b64decode(code,validate=True))
    check(a.pin(raw)==pin and len(raw)==size*7)
    rows = list(zip(*[iter(raw)]*7,strict=True))
    for row in rows:
        check(1<=row[0]<=63 and 0<=row[5]<=row[6]<=7)
        check(row==record(row[0],row[5],row[6]))
    return rows


def capture(folder,root):
    stamp = pins()
    check(a.c.digest(prior.p.DEST)==prior.LOCK)
    sealed = json.loads(prior.p.DEST.read_bytes())['records']
    older = old.sealed()['records']
    records = {}
    for part in PARTS:
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        for i,rec in enumerate(source):
            for mode in MODES:
                k = f'{part}/{i}/{mode}'
                if part=='r08b':
                    base = [x[1] for x in prior.p.unpack(sealed.pop(f'{i}/{mode}'))]
                    rows = list(observed(rec,i,mode,base))
                else:
                    base = [x[0] for x in old.cap.unpack(older.pop(k))]
                    rows = list(unbound(rec,i,mode,base))
                records[k] = pack(rows)
                check(rows==unpack(records[k]) and len(rows)==len(base))
        print(part,flush=True)
    check(len(records)==672 and not sealed and pins()==stamp)
    return dict(records=records,arms=list(ARMS),pins=stamp,delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
