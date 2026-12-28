"""Seal both task branches without the allocation of the archived current call."""
from base64 import b64encode,b64decode
from itertools import groupby,repeat
from pathlib import Path
import json
import struct
import sys
import zlib

import fit293 as fit
from fit293 import a,rule,pc,check,verify_or_write,HERE
import score292 as old
from capture292 import c, service

OUT = HERE/'forecasts293.json'
SOURCE = '6a02b32bec1159321674ecbd02fa7fb5b86111ceb3f402d2ad7399225b5d7812'
NAMES = ('mixture','preferred','equal')
N = struct.Struct('<11B18I')


def pins():
    paths = (HERE/'PLAN293.md',Path(__file__),Path(rule.__file__),Path(fit.__file__),fit.MODEL,
             Path(old.__file__),a.LAB/'phase_request_two_lines.py')
    return dict(source=SOURCE,previous=old.trial.pins(),added={p.name:a.c.digest(p) for p in paths})


def selected(rec):
    """Match only the before key against sessions live before the entire time group."""
    live = {}
    for _,block in groupby(a.ARCH.m.incoming(rec),lambda z:z[0]):
        updates = []
        keys = tuple(live)
        for _,(_,before,_,_),(after,_) in block:
            yield keys.index(before) if before in live else 2
            updates.append((before,after))
        for before,after in updates:
            live.pop(before,None)
            check(after not in live)
            live[after] = True
        check(len(live)<=2)


def predict(model,pairs,kind):
    x,values = model.predict(pairs,kind)
    y,reverse = model.predict({(v,u) for u,v in pairs},kind)
    check(x==(y[1],y[0],*y[2:]) and values==reverse)
    return x,values


def write_one(model,rec,part,i,mode,reference):
    direct = selected(rec) if part=='r08b' else repeat(2,len(reference))
    raw = bytearray()
    for frame,ctrl,index in zip(c.frames(rec,part,i,mode),reference,direct,strict=True):
        pairs = {tuple(None if x is None else x[:pc.WIDTH] for x in pair)
                 for pair in c.options(*frame)}
        kind,proposal = ctrl[6:8]
        check(kind==frame[-1])
        masks,scores = predict(model,pairs,kind)
        recovered = masks
        if not kind and proposal:
            substitute = {tuple(service.projected(x,proposal) for x in pair) for pair in pairs}
            recovered,_ = predict(model,substitute,proposal)
        weights = (0,)*18 if scores is None else sum(scores,())
        raw.extend(N.pack(*masks,*recovered,index,*weights))
    check(len(raw)==N.size*len(reference))
    return [b64encode(zlib.compress(raw,9)).decode(),len(reference),a.pin(raw)]


def decode(obj):
    text,n,pin = obj
    raw = zlib.decompress(b64decode(text,validate=True))
    check(a.pin(raw)==pin and len(raw)==N.size*n)
    rows = list(N.iter_unpack(raw))
    for row in rows:
        check(row[10]<=2 and max(row[:10])<=63)
        for k in (0,5):
            check(any(row[k:k+2]) and all(row[k+2:k+5]))
        sums = [sum(row[j:j+6]) for j in (11,17,23)]
        check(sums in ([0]*3,[pc.SCALE]*3))
    return rows


def capture(folder,root):
    stamp = pins()
    model = fit.load()
    prior = json.loads(old.trial.OUT.read_bytes())
    check(a.c.digest(old.trial.OUT)==SOURCE and stamp['previous']==prior['pins'])
    data = {}
    n = 0
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        for i,rec in enumerate(source):
            for mode in c.MODES:
                key = f'{part}/{i}/{mode}'
                before = old.decode(prior['records'].pop(key))
                data[key]=write_one(model,rec,part,i,mode,before)
                n+=len(before)
        print(part,n,flush=True)
    check(n==458500 and not prior['records'] and pins()==stamp)
    return dict(pins=stamp,n=n,records=data,delivery=None,corporate=None)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']))
    print(verify_or_write(OUT,capture(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:])))
