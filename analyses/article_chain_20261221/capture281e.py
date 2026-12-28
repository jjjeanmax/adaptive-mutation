"""Lost enrollment and agreement failures in known routine histories only."""
import json
from pathlib import Path
import sys

from capture281d import HERE, a, check, control, f, pack, replay, verify_or_write
import capture281d as base
from phase_request_outcome_history import Note

DEST = HERE/'forecasts281e.json'
PROVENANCE = ('absent','verified_success','common_error')
MODES = ('clean','no_registration','silent')


def pins():
    paths = (Path(__file__),Path(base.__file__),HERE/'PLAN281E.md')
    return base.pins() | {p.name:a.c.digest(p) for p in paths}


def project(events, source, mode, step):
    cause = 'collapsed' if source=='common_error' else 'reason'
    stream = control.inputs(events, cause, step)
    keep = False
    note = None
    for at,q,receipts in stream:
        yield at, q, receipts if keep else (), None, None, (note,) if keep else ()
        result, bit = next(stream)
        verified = source!='absent' and bit is not None
        yield result, bit, None, verified
        keep = mode=='clean' or (mode=='no_registration' and q.method!='POST')
        note = Note(q.token, q.before, result.after, at+1, at+1, result.status==200)


def capture():
    stamp = pins()
    setup = f.model()
    jobs = json.loads(control.old.SOURCE.read_bytes())['runs']
    records = {}
    for source in PROVENANCE:
        for mode in MODES:
            for step in control.old.STEPS:
                reads = (v for job in jobs
                         for method,v in replay(project(job['events'], source, mode, step),setup)
                         if method=='GET')
                records[f'{source}/{mode}/{step}'] = pack(reads)
    check(pins()==stamp and len(records)==45)
    return dict(pins=stamp,records=records,corporate=None,delivery=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST, capture(), len(sys.argv)==2))
