"""Preserve baseline and competing estimates before revealing test references."""
from base64 import b64encode
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

import capture256 as c
import fit291b as f
from fit291b import HERE, a, check, pc, verify_or_write

OUT = HERE/'forecasts291b.json'
ARMS = ('base81','single81','joint81','base50','single50','joint50')


def pins():
    paths = (HERE/'PLAN291B.md',Path(__file__),Path(f.__file__),Path(f.f.__file__),
             Path(c.__file__),Path(pc.__file__),f.MODEL,c.DEST,f.f.MODEL,
             a.LAB/'phase_request_return_rank.py',a.LAB/'phase_request_two_lines.py',
             a.LAB/'phase_request_handler_history.py')
    return {p.name:a.c.digest(p) for p in paths}


def evaluate(models,baseline,frame):
    pairs = {tuple(None if x is None else x[:pc.WIDTH] for x in pair)
             for pair in c.options(*frame)}
    kind = frame[-1]
    votes = [baseline.evidence(pairs,kind)]
    votes.extend(model.evidence(pairs,kind) for model in models)
    return tuple(pc.apply(v,threshold) for threshold in (81,50) for v in votes)


def run(folder,root):
    stamp = pins()
    models = list(f.load())
    base = f.f.HandlerPhase(json.loads(f.f.MODEL.read_bytes()))
    ref = json.loads(c.DEST.read_bytes())
    check(tuple(ref['arms'])==c.ARMS)
    raw = {}
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        stats = Counter()
        for i,rec in enumerate(source):
            for mode in c.MODES:
                name = f'{part}/{i}/{mode}'
                data = [evaluate(models,base,frame) for frame in c.frames(rec,part,i,mode)]
                old = c.unpack(ref['records'][name])
                check(len(data)==len(old) and all(x[0]==y[2] and x[3]==y[0]
                      for x,y in zip(data,old,strict=True)))
                payload = bytes(v for row in data for v in row)
                raw[name] = [b64encode(zlib.compress(payload,9)).decode('ascii'),
                             len(data),a.pin(payload)]
                stats[mode] += len(data)
        check(stats==dict.fromkeys(c.MODES,6088 if part=='r08b' else a.N[part]))
        print(part,stats,flush=True)
    check(raw.keys()==ref['records'].keys() and pins()==stamp)
    return dict(pins=stamp,arms=ARMS,records=raw,delivery=None,corporate=None)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']))
    print(verify_or_write(OUT,run(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:])))
