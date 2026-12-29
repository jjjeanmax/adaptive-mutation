"""Store actual predictions and joint local queue costs before attaching labels."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import time
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture313 as c
from capture313 import p, x, check
import fit314 as train
from fit314 import ARMS, OrderedHistory

PAIR = struct.Struct('<4B4H')


def pins():
    extra = {f:x.sha(p.HERE/f) for f in ('capture314.py','capture313.py',
             'trained314.json','numeric308.py','dispatch308.c')}
    return dict(train.pins(),**extra)


def digest():
    return sha256(json.dumps(pins(),sort_keys=True).encode()).digest()


def models():
    doc = json.loads(train.FILE.read_bytes())
    check(doc['files']==train.pins())
    return [c.numeric308.Fast(doc['models'][name]['weights']) for name in ARMS]


def name(part,mode):
    return p.HERE/f'{part}_{mode}314.z'


def capture(rows,part,mode,trained):
    file = name(part,mode)
    check(not file.exists())
    raw,inputs = bytearray(),sha256()
    for r in rows:
        inputs.update(b'new')
        lines = [(p.ReceiptHistory(),OrderedHistory()) for _ in range(2)]
        receiver = {}
        for e,j in p.wire(r,mode):
            start = time.perf_counter_ns()
            packet = c.WIRE.pack(*e)
            t,kind,slot,a,b,_ = c.WIRE.unpack(packet)
            pair = lines[slot]
            if kind:
                for line in pair:
                    line.returned(t,a,b)
            else:
                features = [line.enter(t,a,retain=bool(b)) for line in pair]
                guesses = [m.predict(features[i//2]) for i,m in enumerate(trained)]
                labels,confidence = zip(*guesses)
                answer = PAIR.pack(*labels,*confidence)
                receiver[slot] = PAIR.unpack(answer)
            elapsed = time.perf_counter_ns()-start
            check(0<elapsed<2**32 and (j is None)==bool(kind))
            inputs.update(packet)
            raw.extend(c.LATENCY.pack(elapsed))
            if not kind:
                raw.extend(answer)
    check(inputs.digest()==c.paths(part,mode)[0].read_bytes()[32:64])
    with file.open('xb') as f:
        f.write(digest()+inputs.digest()+zlib.compress(raw,6))
    print(file.name,x.sha(file),flush=True)


def run(root):
    trained = models()
    hashes = pins()
    for part in ('test','r06'):
        rows = list(p.rows(root,part))
        for mode in x.MODES:
            capture(rows,part,mode,trained)
            hashes[name(part,mode).name]=x.sha(name(part,mode))
    x.save(p.HERE/'pins314.json',hashes)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'])
    run(Path(sys.argv[1]))
