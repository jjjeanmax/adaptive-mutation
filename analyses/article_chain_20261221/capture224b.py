"""Transform three frozen masks per request. No inputs from a task reference."""
from pathlib import Path
import json
import sys
import zlib
from base64 import b64encode, b64decode

import fit224b as b
from fit224b import c, HERE, check, verify_or_write, a, Expansion, combine

RAW = 'bd6e7c700336c7d4d7e0d9083a294df1beb98dab2614d1cf1e18effa390c5bb4'
MODEL = '425cfe30d9669e31400626d69cbb62460d562236aa0799174e7b2e7cb31926f2'
SEAL = HERE/'sealed224b.json'
METHODS = ('vote','union','expand')


def sealed():
    d = json.loads(c.SEAL.read_bytes())
    check(verify_or_write(c.SEAL,d,False)==RAW and d['pins']==c.pins())
    check(d['methods']==list(c.METHODS) and d['membership']==list(c.SEEN))
    check(d['corporate'] is None and len(d['jobs'])==1644)
    data = json.loads(b.DEST.read_bytes())
    check(verify_or_write(b.DEST,data,False)==MODEL and data['pins']==b.pins())
    return d['jobs'],Expansion(data['table'])


def convert(rows,model):
    for row in rows:
        s = row[:6:2]
        yield (*combine(s),model.apply(s),int(s in model.table))


def pack(rows,model):
    raw = bytes(x for out in convert(rows,model) for x in out)
    return [b64encode(zlib.compress(raw,9)).decode('ascii'),len(rows),a.pin(raw)]


def decode(job):
    body,n,digest = job
    raw = zlib.decompress(b64decode(body,validate=True))
    check(a.pin(raw)==digest and len(raw)==4*n)
    return list(zip(*[iter(raw)]*4,strict=True))


def freeze():
    jobs,model = sealed()
    outputs = {k:pack(c.decode(v),model) for k,v in jobs.items()}
    return dict(raw=RAW,model=MODEL,methods=list(METHODS),jobs=outputs,
                script=a.c.digest(Path(__file__)),corporate=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(SEAL,freeze(),bool(sys.argv[1:])))
