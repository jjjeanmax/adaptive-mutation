"""Generate masks before scored evaluation. All symbols are observations of a passive replay."""
from base64 import b64encode, b64decode
import json
from pathlib import Path
import sys
import zlib

import prefix238 as prefix
import score257b as prev
from score257b import live, HERE, a, MODES, check, verify_or_write
from phase_request_opening_receipt import choose
from phase_request_two_lines import GAP

DEST = HERE/'forecasts257c.json'
BASE = '942c676291ac5b4270f4e9e88dcec1e1a2911709342f46950c3db4174906d37a'
ARMS = ('previous238','receipt','agreement','constant','tree','sequential')


def pins():
    check(a.c.digest(prefix.DEST)==BASE)
    meta = json.loads(prefix.DEST.read_bytes())
    for name,value in meta['pins'].items():
        file = (a.LAB if name.startswith('phase_') else HERE)/name
        check(a.c.digest(file)==value)
    files = (Path(__file__),a.LAB/'phase_request_opening_receipt.py',HERE/'PLAN257C.md',
             live.DEST,prefix.DEST,HERE/'score257b.py')
    return {f.name:a.c.digest(f) for f in files}


def replay(rec,model,i,mode,baseline,prior):
    obs = live.Receiver(model)
    sites,receipts,last = {},{},{}
    loss = iter(a.ARCH.m.losses(len(prior),mode.removeprefix('both_'),i))
    stream = a.ARCH.m.incoming(rec)
    for (at,(ident,before,(site,path),verb),completion),base,expected in zip(
            stream,baseline,prior,strict=True):
        absent = next(loss)
        family = live.handler(verb,path)
        q = live.Request(ident,before,verb,sites.setdefault(site,len(sites)),0 if absent else family)
        proof = receipts.get(before)
        ticket = obs.begin(at,q,proof=proof)
        check(obs.accept(ticket))
        check(ticket.results==expected[:12] and ticket.linked==expected[12])
        final = choose(obs,ticket,base[0],proof)
        for missing in (None,object()):
            check(choose(obs,ticket,base[0],missing)==(base[0],)*3)
        # Cohort flags and unmasked family are only for the subsequent audit.
        # They do not enter the estimator. Bindings use the prior service chain.
        earlier = last.get(before)
        age = at-earlier[0] if earlier else None
        bucket = 0
        if earlier and earlier[1] and 0<=age<=GAP and earlier[2]==site:
            bucket = 1 if not age else 2
        check((bucket==1)==ticket.linked)
        tree,_,seq,_ = ticket.results[4:8]
        yield (*final,1,tree,seq,bucket,family,earlier[3] if earlier else 0)
        after,status = completion
        next_receipt = obs.close(ticket,live.Finish(ident,after,None if absent else status))
        check(not obs.broken)
        last.pop(before,None)
        last[after] = at,before!=after,site,family
        if before!=after:
            receipts.pop(before,None)
            receipts[after] = next_receipt


def unpack(info):
    text,n,pin = info
    raw = zlib.decompress(b64decode(text,validate=True))
    check(a.pin(raw)==pin and len(raw)==9*n)
    rows = list(zip(*[iter(raw)]*9,strict=True))
    for row in rows:
        old,tree,agreed,constant,t,u,bucket,op,k = row
        check(all(1<=x<=63 for x in row[:6]) and constant==1 and bucket in (0,1,2))
        check(1<=op<=6 and 0<=k<=6)
        check(old==tree or (bucket==1 and old==63 and tree==t))
        check(agreed==old or (tree==t==u==agreed))
    return rows


def capture(root):
    meta = pins()
    earlier = prev.sealed()
    model = live.cap.estimator()
    control = prefix.DispatchModel(json.loads(prefix.f.MODEL.read_bytes()))
    records = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            previous = prefix.flatten(prefix.prefix(rec,i,mode,control),0)
            rows = live.unpack(earlier[f'{i}/{mode}/valid'])
            result = list(replay(rec,model,i,mode,previous,rows))
            raw = bytes(x for row in result for x in row)
            record = [b64encode(zlib.compress(raw,9)).decode('ascii'),len(rows),a.pin(raw)]
            check(unpack(record)==result)
            records[f'{i}/{mode}'] = record
    check(len(records)==24 and pins()==meta)
    return dict(pins=meta,arms=list(ARMS),records=records,delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
