"""Audit dispatch forecasts with locked 227D timings and 228 order analysis."""
from base64 import b64decode
from collections import Counter
from itertools import product
from pathlib import Path
import json
import sys
import zlib

import live228c as live
import ordering228 as ordering
import score227d as prior
from score227d import HERE, a, check, c, t

LOCK = 'f2dcde89964be93c3ef51b1946a725162d8a556079db4d4ed688da8603c0fac0'


def load():
    src = HERE/'records228c.zb64'
    check(a.c.digest(src)==LOCK)
    doc = json.loads(zlib.decompress(b64decode(src.read_bytes().strip(),validate=True)))
    check(doc['pins']==live.pins())
    check(doc['compressed']=={str(n):len(zlib.compress(live.PAYLOAD[:n])) for n in live.SIZES})
    return doc


def compare(doc, stats):
    checks = {}
    for key in doc['singles']:
        for cut in t.frozen.CUTS:
            base,new = (stats[f'{key}/{arm}/{cut}'] for arm in ('unique','dispatch'))
            slower,faster = (doc['request_weighted_ns'][f'{key}/{arm}']['choice']['median2']
                             for arm in ('unique','dispatch'))
            checks[f'{key}/{cut}'] = (faster<slower and all(
                new[p]['common']>=base[p]['common'] for p in ('all','pairs')))
    return checks


def score(root):
    doc = load()
    for name,pin in ordering.PINS.items():
        check(a.c.digest(HERE/name)==pin)
    old = ordering.prior.load()['records']
    mapping = {'control':'control','unique':'direct','dispatch':'path'}
    reverse = {v:k for k,v in mapping.items()}
    fast,singles = Counter(), Counter()
    shadow = dict(records={},compressed=doc['compressed'])
    for k,v in doc['records'].items():
        block,arm = k.rsplit('/',1)
        check(len(v)==6 and all(type(x) is int for x in v[4:]) and 0<=v[5]<=v[4]<=len(v[0]))
        if arm!='control':
            check(v[4]==old[block+'/unique'][4])
            for group,past in zip(v[0],old[block+'/unique'][0],strict=True):
                check(group[:3]==past[:3])
        else:
            check(v[4]==0)
        if arm=='dispatch':
            key = block.split('/',1)[1]
            fast[key] += v[4]
            singles[key] += v[5]
        else:
            check(v[5]==0)
        shadow['records'][block+'/'+mapping[arm]] = v[:4]
    out = prior.grade(root,*prior.validate(root,shadow))
    out.update(script=a.c.digest(Path(__file__)),grading=a.c.digest(Path(prior.__file__)),
               records=LOCK,fast=fast,singles=singles)
    for section in ('stats','request_weighted_ns','per_run_ns'):
        out[section] = {'/'.join(reverse.get(p,p) for p in k.split('/')):v
                        for k,v in out[section].items()}
    out['comparisons'] = compare(out,out['stats'])
    labels,groups,counts = ordering.get_groups(root)
    patterns = list(product(*(range(k,len(ids)+1) for ids,k,_ in groups)))
    check(len(patterns)==1024 and t.frozen.CUTS[0]=='common')
    # One common cut per timestamp, across both arms and all eight conditions.
    out['ordering'] = {}
    for arm in ('unique','dispatch'):
        records = {k.rsplit('/',1)[0]+'/unique':v for k,v in doc['records'].items()
                   if k.endswith('/'+arm)}
        records.update({k:v for k,v in doc['records'].items() if k.endswith('/control')})
        cases,passed = {},{}
        for key in singles:
            mode,r,size = key.split('/')
            forecasts = ordering.read_forecasts(records,mode,r,size)
            base = out['stats'][f'{key}/{arm}/common']
            cases[key],_,passed[key] = ordering.orders(labels,groups,forecasts,base,patterns)
        jointly = {str(size):sum(all(ok[j] for name,ok in passed.items()
                                    if name.endswith('/'+str(size))) for j in range(len(patterns)))
                   for size in live.SIZES}
        out['ordering'][arm] = dict(cases=cases,jointly=jointly)
    return out


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = score(Path(sys.argv[1]))
    print(c.verify_or_write(HERE/'score228c.json',result,len(sys.argv)==3))
