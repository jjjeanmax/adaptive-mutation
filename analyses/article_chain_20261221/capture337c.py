"""Passive conditional re-entry experiment. Predictions precede scoring."""
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
import json
import os
import sys
import zlib
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture337 as a
from capture337 import D,ROOT,c,cap,check,digest,z
import phase_request_revisit as rule

MODES = ('chain','shape','prior')
SEAL = HERE/'seal337c.json'
F = D/'forecasts337c.json'


def pins():
    seal = json.loads(c.b.SEAL.read_bytes())
    check(c.b.pins()==seal['code'] and digest(c.b.F)==seal['forecasts'])
    mod = Path(rule.__file__)
    return {p.name:digest(p) for p in (mod,mod.parent/'tests'/('test_'+mod.name),
            c.b.SEAL,HERE/'PLAN337C.md',Path(__file__),HERE/'score337c.py',
            HERE/'audit337.py',HERE/'check337.py',HERE/'ownership108.py')}


def models():
    base = c.b.fac()[c.b.BASE]
    return {k:lambda v=k:rule.Revisit(base(),require_prior=v=='prior')
            for k in MODES[1:]}


def older(path):
    name = Path(path).stem
    records = json.loads(zlib.decompress((c.OLD/path).read_bytes()))
    ref = json.loads(c.b.F.read_bytes())[name]
    fac = models()
    result = {}
    for j,r in enumerate(records):
        rows = r['rows']
        prev = cap.unpack(ref[str(j)]['chain'])
        out = {k:bytearray(len(rows)) for k in fac}
        hits = []
        check(len(prev)==len(rows))
        for actor in ('legit','agent'):
            indices = [i for i,x in enumerate(rows) if x[5]==actor]
            seq = [rows[i] for i in indices]
            alg = {k:f() for k,f in fac.items()}
            for i,fr in zip(indices,z.c.old_events(seq),strict=True):
                for k,model in alg.items():
                    out[k][i] = z.predict(model,fr)
                    check(model.original==prev[i])
                check(alg['prior'].pattern==alg['shape'].pattern)
                if alg['prior'].pattern:
                    hits.append(i)
        check(all(min(v)>0 for v in out.values()))
        result[str(j)] = {k:cap.pack(bytes(v)) for k,v in out.items()}
        result[str(j)].update(chain=ref[str(j)]['chain'],hits=sorted(hits))
    return name,result


def recent():
    fac = models()
    ref = json.loads(c.b.F.read_bytes())['r08b']
    result = {}
    for j,r in enumerate(cap.a.ARCH.m.source(ROOT)):
        frames = list(z.p.streams(r,j,'clean'))
        prev = cap.unpack(ref[str(j)]['chain'])
        check(len(prev)==len(frames))
        out = {}
        for k,f in fac.items():
            hits,stops = [],[]
            m = z.p.Split(f)
            masks = bytearray()
            for i,(ev,sub,g,h,_) in enumerate(frames):
                masks.append(m.issue(ev,subtype=sub))
                lane = m.pending[0] if m.pending is not None else None
                if m.stop_all or lane in m.failed:
                    check(masks[-1]==prev[i]==63)
                else:
                    check(lane is not None and not lane.disabled and lane.original==prev[i])
                    if lane.pattern:
                        hits.append(i)
                if not m.finish(ev[1].token,authorizations=g,ordinary=h):
                    stops.append(i)
            check(len(stops)==(92 if j==2 else 0))
            check('hits' not in out or out['hits']==hits)
            out['hits']=hits
            out[k]=cap.pack(bytes(masks))
        out['chain']=ref[str(j)]['chain']
        result[str(j)] = out
    return result


if __name__=='__main__':
    check(not F.exists() and not (D/SEAL.name).exists())
    cap.audit.provenance(ROOT)
    before = pins()
    os.environ.update(TEMP=str(D),TMP=str(D),TMPDIR=str(D))
    with ProcessPoolExecutor(max_workers=3) as pool:
        out = dict(pool.map(older,z.c.ZIPS))
    out['r08b'] = recent()
    check(pins()==before)
    with F.open('xb') as f:
        f.write(json.dumps(out,sort_keys=True,separators=(',',':')).encode())
    with (D/SEAL.name).open('x',encoding='utf8',newline='\n') as f:
        f.write(json.dumps(dict(code=before,forecasts=digest(F)),indent=2,sort_keys=True)+'\n')
    print(digest(F))
