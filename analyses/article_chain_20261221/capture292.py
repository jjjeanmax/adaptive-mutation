"""Passive two-source inference. No grading or current reply at the estimator."""
from base64 import b64encode
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

import capture291b as prev
from capture291b import HERE, a, c, check, pc, verify_or_write
import phase_service_evidence as service

OUT = HERE/'forecasts292.json'
ARMS = ('base','joint','both','single','shift','keep')
SOURCE = '5f4a2c19938c58ef199433449119bf510eb225aa31c10a9261fecb470a43de08'


def pins():
    paths = (HERE/'PLAN292.md',Path(__file__),Path(service.__file__),prev.OUT)
    return dict(prior=prev.pins(),code={p.name:a.c.digest(p) for p in paths})


def proposals(rec):
    both = service.CompletionWindow()
    single = service.CompletionWindow()
    delayed = None
    # Simulator log arrival order only, no request ID or correlation on content.
    for e in rec['events']:
        if e['received_s']>=rec['observation_end_s']:
            continue
        at = round(e['received_s']*1e9)
        if e['source']=='flow':
            both.notice(at,None)
        elif e['source']=='http':
            verb = e['method']
            if e['target']=='peer':
                both.notice(at,verb)
                single.notice(at,verb)
            else:
                x,_,prior = both.register(at,verb)
                _,y,_ = single.register(at,verb)
                yield at,verb,(x,y,service.evidence(verb,delayed))
                delayed = prior


def run(folder,root):
    stamp = pins()
    check(a.c.digest(prev.OUT)==SOURCE)
    source = json.loads(prev.OUT.read_bytes())
    check(source['pins']==stamp['prior'] and tuple(source['arms'])==prev.ARMS)
    old = source['records']
    base = prev.f.f.HandlerPhase(json.loads(prev.f.f.MODEL.read_bytes()))
    _,joint = prev.f.load()
    records = {}
    n = 0
    for part in ('r08b',*a.PARTS):
        stream = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        for i,rec in enumerate(stream):
            for mode in c.MODES:
                key = f'{part}/{i}/{mode}'
                raw = bytearray()
                prior = c.unpack(old.pop(key),len(prev.ARMS))
                for row,frame,(at,verb,signals) in zip(prior,c.frames(rec,part,i,mode),
                                                        proposals(rec),strict=True):
                    check((at,verb)==frame[1:3])
                    pairs = {tuple(None if x is None else x[:pc.WIDTH] for x in pair)
                             for pair in c.options(*frame)}
                    kind = frame[-1]
                    x = pc.apply(base.evidence(pairs,kind),81)
                    y = pc.apply(joint.evidence(pairs,kind),81)
                    check(x==row[0] and y==row[2])
                    masks = service.variants(joint,pairs,kind,signals,y)
                    check(not kind or masks==(y,)*4)
                    check(not y&1 or masks[3]&1)
                    raw.extend((x,y,*masks,kind,*signals))
                check(len(raw)==10*len(prior))
                records[key]=[b64encode(zlib.compress(raw,9)).decode(),len(prior),a.pin(raw)]
                n+=len(prior)
        print(part,n,flush=True)
    check(n==458500 and not old and pins()==stamp)
    return dict(pins=stamp,arms=ARMS,records=records,n=n)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']))
    print(verify_or_write(OUT,run(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:])))
