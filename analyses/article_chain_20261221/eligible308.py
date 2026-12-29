"""Remove nonexistent channels only, without modifying original timing measurements."""
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs308 as x
import capture308 as c
from score306 import enough


def eligible(part,mode,corpus):
    path = c.path(part,mode)
    old = json.loads(path.with_suffix('.json').read_bytes())
    buf = path.read_bytes()
    x.check(x.sha(path)==json.loads((x.HERE/'pins308.json').read_bytes())[path.name])
    outputs = c.FMT.iter_unpack(zlib.decompress(buf[32:]))
    digest = c.sha256()
    absent = Counter()
    before = Counter()
    for r in corpus:
        first = {}
        for e,_ in x.queries(r,mode):
            stamp,slot,k,*_ = e
            digest.update(c.WIRE.pack(*e))
            _,a,b,pa,pb = next(outputs)
            if k==1:
                first.setdefault(slot,stamp)
            if k==0 and slot not in first:
                x.check((a,b,pa,pb)==(6,6,0,0))
                group = absent if slot not in r['slots'].values() else before
                group[r['profile']] += 1
    x.check(next(outputs,None) is None and data_hash(buf)==digest.digest())
    cells = {key:Counter(v) for key,v in old['cells'].items() if '/clock/' in key}
    for key,cell in cells.items():
        name,kind,profile,q = key.split('/')
        if q=='0':
            for field in ('n','unknown'):
                cell[field] -= absent[profile]
        x.check(cell['n']==cell['ok']+cell['wrong']+cell['unknown'] and cell['unknown']>=0)
    passed = Counter()
    for key,v in cells.items():
        passed[key.split('/')[0]] += enough(v)
    n = old['info']['clock_all'] - sum(absent.values())
    x.check(n==sum(len(r['slots'])*len(range(4*x.STEP,r['stop'],x.STEP)) for r in corpus))
    print(part,mode,n,absent,before,passed)
    return dict(n=n,absent=absent,before_first=before,cells=cells,passed=passed)


def data_hash(buf):
    return buf[:32]


if __name__=='__main__':
    data = {}
    for part in ('test','r06'):
        corpus = x.corpus(Path(sys.argv[1]),part)
        data[part] = {m:eligible(part,m,corpus) for m in x.MODES}
    x.save(x.HERE/'eligible308.json',data)
