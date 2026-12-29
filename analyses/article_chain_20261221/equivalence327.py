"""Mask equality against the pre-existing complete-start column. No outcome labels."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live326t as w
from live326t import v, cap, check, digest, MODES

DEST = HERE/'equivalence327.json'
LAB = cap.a.LAB


def setup():
    check(digest(v.DEST) == w.PIN)
    forecasts = json.loads(v.DEST.read_bytes())
    make, wire, binary = cap.engines()
    check(forecasts['binary'] == binary and forecasts['pins'] == v.pins())
    table = json.loads(v.h.MODEL.read_bytes())['tables']['kind']
    out = LAB.parents[1] / '.venv' / 'local327'
    sys.path.insert(0,str(out))
    import phase_request_intake_fused as fast
    check(Path(fast.__file__).parent == out)
    binary['fused'] = sha256(Path(fast.__file__).read_bytes()).hexdigest()
    return forecasts, wire, binary, lambda: w.Selected(make(),table), lambda: fast.Fused(make(),table)


def pins():
    paths = (Path(__file__), HERE/'PLAN327.md', HERE/'stress327.py',
             LAB/'phase_request_intake_fused.pyx', LAB/'build_phase_intake_fused.py',
             LAB/'tests/test_phase_request_intake_fused.py')
    return w.pins() | {f.name:digest(f) for f in paths}


def run(root):
    stamp = pins()
    cap.audit.provenance(root)
    forecasts, _, binary, _, factory = setup()
    results = v.controls(factory)
    for mode, saved in forecasts['controls'].items():
        check(results[mode] == [[r[1] for r in row] for row in saved])
    disabled = total = count = 0
    trace = sha256()
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        types = {e['request_id']:v.h.subtype(e['path']) for e in rec['events'] if cap.p.direct(e)}
        for mode in MODES:
            obs = factory()
            stream = cap.stream(rec,i,mode)
            out = bytearray()
            fallback = 0
            key = f'{i}/{mode}'
            for event in stream:
                q = event[1]
                sub = types.get(q.token) if q.kind == 4 else None
                fallback += obs.disabled
                out.append(obs.issue(event,subtype=sub))
                auth,reply,drop = next(stream)
                obs.finish(q.token,authorizations=auth,ordinary=reply)
            check(fallback == forecasts['disabled_before_issue'][key])
            check(bytes(out) == cap.unpack(forecasts['records'][key])[1::5])
            trace.update(out)
            total += len(out)
            disabled += fallback
            count += 1
        print(i, total, flush=True)
    check(count == 588 and total == 298312 and stamp == pins())
    return dict(pins=stamp,binary=binary,forecasts=w.PIN,streams=count,actions=total,
                control_positions={k:sum(map(len,val)) for k,val in results.items()},
                disabled_before_issue=disabled,trace=trace.hexdigest(),disagreements=0)


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']))
    print(cap.t.verify_or_write(DEST,run(Path(sys.argv[1])),len(sys.argv)==3))
