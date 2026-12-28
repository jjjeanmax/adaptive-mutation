"""Freeze a possible routine explanation from the request prefix before scoring."""
from pathlib import Path
from base64 import b64decode, b64encode
from itertools import product
import json
import sys
import zlib

import capture288 as c
from capture288 import HERE, a, b, base, check, f, old, verify_or_write
from phase_routine_poll import PollHypothesis, Call, Result, CATALOG, DESCRIBE, UNKNOWN
from phase_request_arrival import Seen
from phase_request_outcome_history import Note


DEST = HERE/'forecasts288m.json'


def pins():
    paths = (Path(__file__), HERE/'PLAN288M.md', a.LAB/'phase_routine_poll.py')
    return c.pins() | {p.name:a.c.digest(p) for p in paths}


def intake(stream):
    model = PollHypothesis()
    for at,q,*_ in stream:
        # Prediction is exactly mask | compatible. The dummy base mask 2
        # records the additional bit once for all three transport policies.
        yield model.predict(at,q,2) & 1
        result,*_ = next(stream)
        model.close(result)


def pack(raw):
    return b64encode(zlib.compress(raw, 9)).decode('ascii'),len(raw),a.pin(raw)


def unpack(entry):
    encoded,n,digest = entry
    raw = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(raw)==digest and n == len(raw) and max(raw)<=1)
    return raw


def irregular(reversed_sites, missing, pattern):
    """One trace, used with two opposite possible assignments after capture."""
    batches = ()
    marks = ()
    at = 0
    for j in range(32):
        at += (37, 6, 126, 238, 70, 302, 81)[j%7]*1_000_000
        site = int(reversed_sites) ^ (0,0,1,1,1,0,1)[j%7]
        kind = (DESCRIBE,CATALOG,CATALOG,DESCRIBE,DESCRIBE)[j%5]
        if missing and j%4==0:
            kind = UNKNOWN
        q = Call('r'+str(j),'base','GET',site,kind)
        yield at,q,marks,None,None,batches
        status = (200,401,200,401,401,200,200)[(j+pattern)%7]
        yield Result(q.token,q.before,status,False),None,None,False
        marks = (Seen(q.token,q.before,at+1),)
        batches = (Note(q.token,q.before,q.before,at+1,at+1,status==200),)


def capture(root):
    stamp = pins()
    records,controls,extra = {},{},{}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        # No client fields affect eligibility. For a fixed service projection
        # all corresponding client erasures give exactly the same flags.
        computed = {}
        for mode in b.MODES:
            _,run,case,_ = b.prepare(rec,i,mode)
            identity = ('clean',i) if case=='clean' else (case,run)
            if identity not in computed:
                computed[identity] = pack(bytes(intake(base.archive(rec,i,mode))))
            records[f'{i}/{mode}'] = computed[identity]
        check(len(computed)==49)
    for option, pattern, step in product(old.OPTIONS, old.PATTERNS, old.STEPS):
        name = f'monitor/{option}/{pattern}/{step}'
        controls[name] = pack(bytes(x for start,n in product((0,1),(2,4,8,16,32))
                                    for x in intake(old.routine(pattern,option,start,step,n))))
    setup = f.model()
    for left,missing,pattern in product((0,1),(0,1),range(7)):
        args = left,missing,pattern
        flags = bytes(intake(irregular(*args)))
        before,_ = c.compare(irregular(*args),{},'opening',setup,no_history=True)
        extra[f'{left}/{missing}/{pattern}'] = (list(before),list(flags))
    check(len(records)==12*195 and len(extra)==28 and stamp==pins())
    return dict(pins=stamp, flags=records, monitors=controls, irregular=extra,
                delivery=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv)>2))
