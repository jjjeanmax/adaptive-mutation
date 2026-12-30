"""Separate acquisition and reference join for low-support alternatives."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live349 as t
from live349 import verify
import trial341m as source
import phase_request_boundary as b
import phase_request_partial_index as p

FILE = t.ROOT/'boundary.z'
OUT = HERE/'boundary349.json'
MODES = ('full','partial')


def pins():
    return dict(raw=t.pins(), changes={x.name:sha256(x.read_bytes()).hexdigest() for x in
        (HERE/'PLAN349R.md', Path(__file__), Path(p.__file__), Path(b.__file__))})


def cases():
    for group in t.scenarios():
        yield 'known',group
    for split,name,group in source.history():
        if split != 'train':
            verify(split in ('test','held_out_test'))
            yield 'old', [row for row,_ in group]
    for family in ('plan','long'):
        for name,group in source.scenario('lab02-349-boundary-1',family):
            if name.startswith('nine/'):
                yield family, [row for row,_ in group]


def forecast(seq, model, base, mode):
    answers = bytearray()
    a, ref = model.stream(), base.stream()
    for j,(op, status) in enumerate(seq):
        miss = mode == 'partial' and j%16 < 4
        req = ('GET' if op in 'GDCRX' else 'POST', None if miss else op)
        old, fresh = a.issue(*req)
        verify(ref.issue(*req) == old and fresh & old == old)
        answers.extend((old, fresh))
        a.finish(None if miss else status)
        ref.finish(None if miss else status)
    return answers.hex()


def capture():
    verify(not FILE.exists())
    frozen = pins()
    args = t.inputs()
    model, base = b.Boundary(*args), b.m.Marginal(*args)
    result = []
    for family, group in cases():
        result.append([family, [[forecast(((op,status) for op,status,_ in line),
                                 model,base,mode) for line in group] for mode in MODES]])
    verify(frozen == pins() and len(result)==16+276+432)
    raw = zlib.compress(json.dumps(dict(pins=frozen, rows=result),
                                  sort_keys=True,separators=(',',':')).encode())
    with FILE.open('xb') as f:
        f.write(raw)
    print(sha256(raw).hexdigest())


def score():
    data = FILE.read_bytes()
    verify(sha256(data).hexdigest() == json.loads((HERE/'seal349r.json').read_bytes())['sha256'])
    rows = json.loads(zlib.decompress(data))
    verify(rows['pins'] == pins())
    metrics, gates = defaultdict(Counter),defaultdict(Counter)
    for (family,group),(tag,conditions) in zip(cases(),rows['rows'],strict=True):
        verify(family==tag)
        for mode,outputs in zip(MODES,conditions,strict=True):
            key = family+'/'+mode
            block = defaultdict(Counter)
            for log, line in zip(outputs,group,strict=True):
                v = bytes.fromhex(log)
                for (_,_,q), x,y in zip(line,v[::2],v[1::2],strict=True):
                    truth = 1<<q
                    values = dict(n=1, old=x==truth, new=y==truth,
                                  old_excluded=not x&truth, new_excluded=not y&truth,
                                  changed=x!=y, rescued=not x&truth and bool(y&truth),
                                  lost=x==truth and x!=y)
                    block[q].update(values)
                    for suffix in ('all','q'+str(q)):
                        metrics[key+'/'+suffix].update(values)
            if set(block)==set(range(6)):
                gate = gates[key]
                gate.update(n=1)
                for variant in ('old','new'):
                    gate[variant] += all(5*d[variant]>=4*d['n'] and
                        20*d[variant+'_excluded']<=d['n'] for d in block.values())
    return dict(metrics=metrics, gates=gates)


if __name__ == '__main__':
    if sys.argv[1:] == ['--collect-once']:
        capture()
    else:
        verify(sys.argv[1:] in ([], ['--write']))
        raw=(json.dumps(score(),sort_keys=True,indent=2)+'\n').encode()
        if sys.argv[1:]:
            with OUT.open('xb') as f:
                f.write(raw)
        verify(raw==OUT.read_bytes())
        print(sha256(raw).hexdigest())
