"""Time the fixed 314B algorithms end to end on a shared in-process receiver.
Replay never transmits data, queries resources or triggers a policy.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import time
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import score314b as study
from score314b import x,p,c,b,check,PreviousAction

OUT = struct.Struct('<4BH')


def file(part,mode):
    return p.HERE/f'{part}_{mode}314c.z'


def pins():
    return dict(b.pins(),**{f:x.sha(p.HERE/f) for f in (
        'score314b.py','score314b.json','capture314c.py','PLAN314C.md','pins314.json',
        '../../experiments/article2-attack-state-lab-v02/phase_previous_action.py')})


def seal():
    return sha256(json.dumps(pins(),sort_keys=True).encode()).digest()


def capture(rows,part,mode,model):
    path = file(part,mode)
    check(not path.exists())
    raw,inputs = bytearray(),sha256()
    for r in rows:
        inputs.update(b'new')
        lines = [(b.OrderedHistory(),PreviousAction()) for _ in range(2)]
        receiver = {}
        for e,j in p.wire(r,mode):
            start = time.perf_counter_ns()
            packet = c.WIRE.pack(*e)
            t,kind,slot,a,w,_ = c.WIRE.unpack(packet)
            history,state = lines[slot]
            if kind:
                history.returned(t,a,w)
                state.returned(t,a,w,bound=True)
            else:
                code,conf = model.predict(history.enter(t,a,retain=bool(w)))
                labels = state.enter(t,a,code,retain=bool(w),bound=True)
                answer = OUT.pack(*labels,conf)
                receiver[slot] = OUT.unpack(answer)
            elapsed = time.perf_counter_ns()-start
            check(0<elapsed<2**32 and (j is None)==bool(kind))
            inputs.update(packet)
            raw.extend(c.LATENCY.pack(elapsed))
            if not kind:
                raw.extend(answer)
    check(inputs.digest()==b.name(part,mode).read_bytes()[32:64])
    with path.open('xb') as f:
        f.write(seal()+inputs.digest()+zlib.compress(raw,6))
    print(path.name,x.sha(path),flush=True)


def run(root):
    trained = b.models()[2]
    result = pins()
    for part in ('test','r06'):
        rows = list(p.rows(root,part))
        for mode in x.MODES:
            capture(rows,part,mode,trained)
            path = file(part,mode)
            result[path.name]=x.sha(path)
    x.save(p.HERE/'pins314c.json',result)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'])
    run(Path(sys.argv[1]))
