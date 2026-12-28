"""Paired sensitivity to a unique free line and a perfectly recorded current class."""
from base64 import b64encode
from pathlib import Path
import sys
import json
import zlib

import score292 as old
from capture292 import HERE, a, c, check, pc, prev, service, verify_or_write
import phase_service_owner as policy

ALTS = ('unique','agreement','true45','true_all')
OUT = HERE/'forecasts292b.json'
SOURCE = '6a02b32bec1159321674ecbd02fa7fb5b86111ceb3f402d2ad7399225b5d7812'


def pins():
    paths = (HERE/'PLAN292B.md',Path(__file__),Path(policy.__file__),Path(old.__file__))
    return dict(prior=old.trial.pins(),source=SOURCE,code={p.name:a.c.digest(p) for p in paths})


def outputs(frame,row,truth,modelo,base):
    # Guard the two deployable arms from any access to the observed class
    # of a missing request; use class data only in the two diagnostics below.
    check(row[6]==frame[-1])
    prior = row[1]
    if row[6]:
        check(row[6]==truth and prior==row[2])
        return (prior,)*4
    states = frame[0]
    lanes = tuple(tuple(None if h.pending else () for h in state) for state in states)
    proposal = row[7]
    pairs = {tuple(None if x is None else x[:pc.WIDTH] for x in pair)
             for pair in c.options(*frame)}
    check(pc.apply(modelo.evidence(pairs,0),81)==prior)
    if proposal:
        updated = {tuple(service.projected(x,proposal) for x in pair) for pair in pairs}
        check(pc.apply(modelo.evidence(updated,proposal),81)==row[2])
        alt = pc.apply(base.evidence(updated,proposal),81)
        guarded = policy.reconcile(lanes,prior,row[2],alt)
    else:
        check(prior==row[2])
        guarded = (prior,prior)
    check(0<truth<pc.COUNT)
    full = {tuple(None if x is None else x[:pc.WIDTH] for x in pair)
            for pair in c.options(*frame[:-1],truth)}
    if proposal==truth:
        check(full==updated)
    result = pc.apply(modelo.evidence(full,truth),81)
    return guarded+(result if truth in (4,5) else prior,result)


def run(folder,root):
    stamp = pins()
    check(a.c.digest(old.trial.OUT)==SOURCE)
    source = json.loads(old.trial.OUT.read_bytes())
    check(source['pins']==stamp['prior'])
    base = prev.f.f.HandlerPhase(json.loads(prev.f.f.MODEL.read_bytes()))
    _,joint = prev.f.load()
    records = {}
    n = 0
    for part in ('r08b',*a.PARTS):
        stream = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        for i,rec in enumerate(stream):
            key = f'{part}/{i}/both_bursts'
            masked = old.decode(source['records'][key])
            clean = old.decode(source['records'][f'{part}/{i}/clean'])
            raw = bytearray()
            for row,unmasked,frame in zip(masked,clean,c.frames(rec,part,i,'both_bursts'),strict=True):
                raw.extend(outputs(frame,row,unmasked[6],joint,base))
            check(len(raw)==4*len(masked))
            records[key]=[b64encode(zlib.compress(raw,9)).decode(),len(masked),a.pin(raw)]
            n+=len(masked)
        print(part,n,flush=True)
    check(n*2==source['n'] and pins()==stamp)
    return dict(pins=stamp,arms=ALTS,records=records,n=n)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']))
    print(verify_or_write(OUT,run(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:])))
