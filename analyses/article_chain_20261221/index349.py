"""Second, separate timing trial. Same worker, histories and evaluation rules."""
from pathlib import Path
from hashlib import sha256
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live349 as t
import judge349 as j
import phase_request_partial_index as a

old = t.pins
t.PRED, t.USED = t.ROOT/'clientB.z', t.ROOT/'workerB.z'


def pins():
    return dict(first=old(), more={p.name:sha256(p.read_bytes()).hexdigest() for p in
        (HERE/'PLAN349C.md',HERE/'index349.py',Path(a.__file__))})


def load():
    seal = json.loads((HERE/'seal349c.json').read_bytes())
    for path in (t.PRED,t.USED):
        raw = path.read_bytes()
        t.verify(sha256(raw).hexdigest()==seal['files'][path.name])
        obj=json.loads(zlib.decompress(raw))
        t.verify(obj['pins']==pins() and obj['setup']==seal['setup'])
        yield obj['rows']


class Engine:
    __file__ = t.engine.__file__
    Compiled = a.Indexed
    m = a.m


if __name__ == '__main__':
    t.pins = pins
    t.engine = Engine
    if sys.argv[1:] == ['--collect-once']:
        t.run()
    else:
        t.verify(sys.argv[1:] in ([],['--write']))
        j.load = load
        raw = (json.dumps(j.score(),sort_keys=True,indent=2)+'\n').encode()
        out = HERE/'results349c.json'
        if sys.argv[1:]:
            with out.open('xb') as f:
                f.write(raw)
        t.verify(raw==out.read_bytes())
        print(sha256(raw).hexdigest())
