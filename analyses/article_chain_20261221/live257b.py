"""Local read-only task trial. No network activity or original payloads."""
from base64 import b64encode,b64decode
from collections import Counter
import json
from pathlib import Path
from time import perf_counter_ns as now
import sys
import zlib

import score257 as s
from score257 import a, c, check, HERE, cap, MODES, verify_or_write
from phase_request_ordered_receiver import Request, Finish, Receiver
from phase_request_handler_history import handler

DEST = HERE/'records257b.json'
METHODS = ('control','proof','latest')
ARMS = tuple(m+'_'+k for m in METHODS for k in s.COLUMNS[:4])
TYPES = ('valid','missing','other')


def pins():
    paths = (Path(__file__),a.LAB/'phase_request_ordered_receiver.py',cap.DEST,
             HERE/'PLAN257B.md',cap.f.MODEL,c.MODEL)
    return {p.name:a.c.digest(p) for p in paths}


def run(model,events,i,mode,case):
    obs = Receiver(model)
    sites,receipts = {},{}
    losses = iter(a.ARCH.m.losses(len(events),mode.removeprefix('both_'),i))
    counts = Counter()
    rows = bytearray()
    ledger = tuple(range(1,129))
    used = 0
    for at,(ident,before,(site,path),verb),completion in events:
        absent = next(losses)
        kind = 0 if absent else handler(verb,path)
        q = Request(ident,before,verb,sites.setdefault(site,len(sites)),kind)
        proof,closed = receipts.get(before,(None,None))
        if case=='missing':
            proof = None
        if case=='other':
            proof = object()
        arrival = now()
        ticket = obs.begin(at,q,proof=proof)
        issued = now()
        check(obs.accept(ticket))
        received = now()
        answer = sum(ledger)
        check(answer==8256)
        used += answer
        applied = now()
        # This outcome is available only after the current forecast and work.
        after,status = completion
        next_proof = obs.close(ticket,Finish(ident,after,None if absent else status))
        finished = now()
        check(not obs.broken and ticket.order+2==obs.order)
        check(arrival<=issued<=received<=applied<=finished)
        if ticket.linked:
            check(proof is not None and proof[1] < ticket.order and closed <= arrival)
        if before!=after:
            receipts.pop(before,None)
            check(next_proof is not None)
            receipts[after] = next_proof,finished
        original,early,latest = (ticket.results[i:i+4] for i in (0,4,8))
        check(ticket.linked or original==early)
        counts.update(n=1,linked=int(ticket.linked),
                      predecessor_strict=int(ticket.linked and closed<arrival),
                      distinct_times=int(arrival<issued<received<applied<finished),
                      receive_before_use=int(received<applied),
                      under_limit=int(received-arrival<250_000_000),
                      changed=int(original!=early))
        rows.extend(ticket.results)
        rows.extend((ticket.linked,int(received<applied),int(received-arrival<250_000_000)))
    check(used==8256*len(events) and obs.order==3*len(events))
    return bytes(rows),counts


def unpack(info):
    raw = zlib.decompress(b64decode(info['payload'],validate=True))
    check(a.pin(raw)==info['pin'] and len(raw)==15*info['counts']['n'])
    data = list(zip(*[iter(raw)]*15,strict=True))
    check(all(all(1<=x<=63 for x in r[:12]) and max(r[12:])<=1 for r in data))
    return data


def capture(root):
    stamp = pins()
    forecasts = s.sealed()
    model = cap.estimator()
    records = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        events = a.ARCH.m.incoming(rec)
        for mode in MODES:
            key = f'r08b/{i}/{mode}/linked'
            expected = c.unpack(forecasts[key],len(s.COLUMNS))
            for case in TYPES:
                raw,counts = run(model,events,i,mode,case)
                entry = dict(payload=b64encode(zlib.compress(raw,9)).decode('ascii'),
                             pin=a.pin(raw),counts=counts)
                decoded = unpack(entry)
                check(all(x[:4]==y[:4] for x,y in zip(decoded,expected,strict=True)))
                if case!='valid':
                    check(not counts['linked'] and not counts['changed'])
                    check(all(x[:4]==x[4:8] and x[8:12]==y[8:12]
                              for x,y in zip(decoded,valid,strict=True)))
                else:
                    valid = decoded
                records[f'{i}/{mode}/{case}'] = entry
    check(stamp==pins() and len(records)==72)
    return dict(pins=stamp,arms=list(ARMS),records=records,archive_delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--write')
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),True))
