"""Re-bin observations only. Preserve local processing order and original scoring clock."""
from base64 import b64encode,b64decode
import json
from pathlib import Path
import sys
import zlib

import capture257c as p
from capture257c import HERE, a, live, MODES, check, verify_or_write, choose

DEST = HERE/'forecasts257d.json'
GRIDS = tuple((w,o) for w in (10,50,100,250) for o in (0,w//2))
ARMS = ('tree','receipt','agreement')


def pins():
    paths = (Path(__file__),HERE/'PLAN257D.md',p.DEST)
    return dict(p.pins(),**{f.name:a.c.digest(f) for f in paths})


def rounded(at, step, offset):
    # Shift the origin forward uniformly to avoid negative timestamps.
    return ((at+offset*1_000_000)//(step*1_000_000))*step*1_000_000


def replay(model,events,i,mode,grid):
    obs = live.Receiver(model)
    sites,receipts = {},{}
    loss = iter(a.ARCH.m.losses(len(events),mode.removeprefix('both_'),i))
    for raw,(ident,before,(site,path),verb),completion in events:
        at = rounded(raw,*grid)
        absent = next(loss)
        family = live.handler(verb,path)
        q = live.Request(ident,before,verb,sites.setdefault(site,len(sites)),0 if absent else family)
        proof = receipts.get(before)
        ticket = obs.begin(at,q,proof=proof)
        check(obs.accept(ticket))
        old = ticket.results[0]
        final = choose(obs,ticket,old,proof)
        for missing in (None,object()):
            check(choose(obs,ticket,old,missing)==(old,)*3)
        yield (*final,int(ticket.linked))
        after,status = completion
        next_receipt = obs.close(ticket,live.Finish(ident,after,None if absent else status))
        check(not obs.broken)
        if before!=after:
            receipts.pop(before,None)
            receipts[after] = next_receipt


def unpack(info):
    text,n,pin = info
    raw = zlib.decompress(b64decode(text,validate=True))
    check(a.pin(raw)==pin and len(raw)==4*n)
    rows = list(zip(*[iter(raw)]*4,strict=True))
    for old,vote,agreed,linked in rows:
        check(all(1<=x<=63 for x in (old,vote,agreed)) and linked in (0,1))
        check(agreed in (old,vote))
        check(old==vote or (old==63 and linked and vote.bit_count()==1))
    return rows


def capture(root):
    stamp = pins()
    model = live.cap.estimator()
    records = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        events = a.ARCH.m.incoming(rec)
        for mode in MODES:
            for grid in GRIDS:
                rows = list(replay(model,events,i,mode,grid))
                raw = bytes(x for row in rows for x in row)
                record = [b64encode(zlib.compress(raw,9)).decode('ascii'),len(rows),a.pin(raw)]
                check(unpack(record)==rows)
                records[f'{i}/{mode}/{grid[0]}/{grid[1]}'] = record
    check(len(records)==192 and pins()==stamp)
    return dict(pins=stamp,arms=list(ARMS),records=records,delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
