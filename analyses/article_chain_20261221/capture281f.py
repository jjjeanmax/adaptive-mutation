"""Direct and alternate estimates. Verify direct output against 281D and 281E."""
from pathlib import Path
import json
import sys
import zlib
import capture281e as fault
from capture281e import HERE, a, base, check, control, f, pack, verify_or_write
from phase_request_source_alternatives import SourceAlternatives

DEST = HERE/'forecasts281f.json'
ARCH = '1e74d7dca2db428a40b897cd9196a7d311da845fa8aa4aeff31abe232cdf03e2'
STRESS = '80c42e8825ac6bb6429b5c5871358553a69fd3b88820804e990759f167158640'


def pins():
    check(a.c.digest(base.DEST)==ARCH and a.c.digest(fault.DEST)==STRESS)
    paths = (Path(__file__),HERE/'PLAN281F.md',a.LAB/'phase_request_source_alternatives.py',
             base.DEST,fault.DEST)
    return fault.pins() | {p.name:a.c.digest(p) for p in paths}


def observe(stream, setup, *, reads):
    obs = SourceAlternatives(*setup)
    for at,q,receipts,notice,change,batch in stream:
        prediction = obs.estimate(at,q,receipts,notice=notice,change=change,notes=batch)
        if not reads or q.method=='GET':
            yield prediction
        result, witness, size, verified = next(stream)
        obs.close(result,witness,size=size,access_source=verified)
        check(not obs.broken)


def unpack(entry, baseline):
    data,n,seal = entry
    raw = zlib.decompress(f.b64decode(data,validate=True))
    check(a.pin(raw)==seal and len(raw)==3*n)
    check(base.unpack(baseline)[1]==raw[::3])
    check(all(0<x<=63 and 0<y<=63 and u==x|y for x,y,u in zip(*[iter(raw)]*3,strict=True)))
    return raw[::3],raw[1::3],raw[2::3]


def capture(root):
    stamp = pins()
    earlier = json.loads(base.DEST.read_bytes())
    stress = json.loads(fault.DEST.read_bytes())
    check(earlier['pins']==base.pins() and stress['pins']==fault.pins())
    setup = f.model()
    jobs = json.loads(control.old.SOURCE.read_bytes())['runs']
    records, normal, controls = {}, {}, {}
    for key,item in earlier['control'].items():
        cause,step = key.split('/')
        normal[key] = pack(row for job in jobs
                           for row in observe(base.routine(job,cause,int(step)),setup,reads=True))
        unpack(normal[key],item)
    for key,item in stress['records'].items():
        source,mode,step = key.split('/')
        controls[key] = pack(row for job in jobs
                             for row in observe(fault.project(job['events'],source,mode,int(step)),
                                                setup,reads=True))
        unpack(controls[key],item)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in base.b.MODES:
            key = f'{i}/{mode}'
            entry = pack(observe(base.archive(rec,i,mode),setup,reads=False))
            unpack(entry,earlier['records'].pop(key))
            records[key] = entry
        print('finished',i,flush=True)
    check(not earlier['records'] and pins()==stamp)
    return dict(pins=stamp,records=records,normal=normal,stress=controls,
                corporate=None,delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv)==3))
