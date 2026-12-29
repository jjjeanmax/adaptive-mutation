"""Interleaved variants. Freeze forecasts and the measured joint local registration cost."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import time
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs313 as p
from inputs313 import check, x
import numeric308

WIRE = struct.Struct('<qBBqiB')
REGISTER = struct.Struct('<4B4H4B')
LATENCY = struct.Struct('<I')
NAMES = ['capture313.py','numeric308.py','dispatch308.c','trained313.json']


def pins():
    return dict(p.pins(), **{f:x.sha(p.HERE/f) for f in NAMES})


def load():
    f = json.loads(p.WEIGHTS.read_bytes())
    check(f['files']==p.pins())
    return [numeric308.Fast(f['models'][k]['weights']) for k in ('partial','blind')]


def answer(state, models, event, verify=False):
    a = p.step(state,event)
    if a is None:
        return None
    codes,conf,depth = [],[],[]
    for i,feature in enumerate(a):
        u,v = models[i//2].predict(feature,verify)
        codes.append(u)
        conf.append(v)
        depth.append(min(2,feature[4]) if feature else 0)
    return REGISTER.pack(*codes,*conf,*depth)


def paths(part,mode):
    stem = p.HERE/f'{part}_{mode}313'
    return stem.with_suffix('.z'),stem.with_suffix('.json')


def digest_inputs():
    return sha256(json.dumps(pins(),sort_keys=True).encode()).digest()


def capture(rows,part,mode,models):
    path,_ = paths(part,mode)
    check(not path.exists())
    raw = bytearray()
    inputs = sha256()
    for r in rows:
        state = p.state()
        inputs.update(b'new')
        receiver = {}
        for e,j in p.wire(r,mode):
            before = time.perf_counter_ns()
            packet = WIRE.pack(*e)
            event = WIRE.unpack(packet)
            result = answer(state,models,event)
            if result is not None:
                receiver[event[2]] = REGISTER.unpack(result)
            elapsed = time.perf_counter_ns()-before
            check(0<elapsed<2**32 and (j is None)==(result is None))
            inputs.update(packet)
            raw.extend(LATENCY.pack(elapsed))
            if result is not None:
                raw.extend(result)
    with path.open('xb') as f:
        f.write(digest_inputs()+inputs.digest()+zlib.compress(raw,6))
    print(path.name,x.sha(path),len(raw),flush=True)


def run(root):
    models = load()
    for part in ('test','r06'):
        corpus = list(p.rows(root,part))
        for mode in x.MODES:
            capture(corpus,part,mode,models)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'])
    run(Path(sys.argv[1]))
