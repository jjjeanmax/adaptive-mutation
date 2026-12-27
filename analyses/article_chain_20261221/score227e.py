"""Audit singleton speedup using the exact frozen local receiver metrics."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

import live227e as live
import score227d as prior
from score227d import HERE, a, check, c, t
from collections import Counter

LOCK = '1c0b8c68d791d45c5bfe3d40f7b81d18cedd1026b0ee8ecee48d33befc54e808'




def load():
    raw = (HERE/'records227e.zb64').read_bytes()
    check(sha256(raw).hexdigest()==LOCK)
    doc = json.loads(zlib.decompress(b64decode(raw.strip(),validate=True)))
    check(doc['pins']==live.pins())
    check(doc['compressed']=={str(n):len(zlib.compress(live.PAYLOAD[:n])) for n in live.SIZES})
    return doc



def score(root):
    doc = load()
    mapping = {'control':'control','path':'direct','unique':'path'}
    reverse = {v:k for k,v in mapping.items()}
    fast = Counter()
    shadow = dict(records={},compressed=doc['compressed'])
    for k,v in doc['records'].items():
        block,arm = k.rsplit('/',1)
        check(len(v)==5 and type(v[4]) is int and 0<=v[4]<=len(v[0]))
        if arm=='unique':
            fast[block.split('/',1)[1]] += v[4]
        else:
            check(v[4]==0)
        shadow['records'][block+'/'+mapping[arm]] = v[:4]
    # Reuse the checked time and label join without changing any 227D pins.
    out = prior.grade(root,*prior.validate(root,shadow))
    out.update(script=a.c.digest(Path(__file__)),grading=a.c.digest(Path(prior.__file__)),
               records=LOCK,fast=fast)
    for section in ('stats','request_weighted_ns','per_run_ns'):
        out[section] = {'/'.join(reverse.get(p,p) for p in k.split('/')):v
                        for k,v in out[section].items()}
    checks = {}
    for key in fast:
        for cut in t.frozen.CUTS:
            base,new = (out['stats'][f'{key}/{arm}/{cut}'] for arm in ('path','unique'))
            slower,faster = (out['request_weighted_ns'][f'{key}/{arm}']['choice']['median2']
                             for arm in ('path','unique'))
            checks[f'{key}/{cut}'] = (faster<slower and all(
                new[p]['common']>=base[p]['common'] for p in ('all','pairs')))
    out['comparisons'] = checks
    return out


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = score(Path(sys.argv[1]))
    print(c.verify_or_write(HERE/'score227e.json',result,len(sys.argv)==3))
