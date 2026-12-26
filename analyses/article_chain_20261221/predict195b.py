"""Seal continuation, pause and pause-with-observed-break forecasts separately."""
from bisect import bisect_right
from pathlib import Path
import sys

import predict195 as base
from predict195 import c, HERE, LAB, check, digest, save
from phase_request_change_gap import LocalChange, NAMES

MODES = ('continuous','pause','broken')


def pins():
    paths = (Path(__file__), HERE/'PLAN195B.md', LAB/'phase_request_change_gap.py')
    return base.pins() | {f.name:digest(f) for f in paths}


def gaps(rec, part):
    if part=='r08b':
        return []
    p = base.archives.p
    direct = p.ref.direct(rec)
    links = p.ref.compatibility(direct,rec['clients'])
    return [round(at*1e9) for at,i,_ in p.events(rec)
            if i in direct and links[i][0] not in p.ref.ACTORS]


def replay(groups, values, missing, variant):
    check(variant in MODES)
    obs = LocalChange(expire=variant!='continuous')
    out = []
    pos = 0
    for tick, items in groups:
        end = bisect_right(missing, tick)
        check(end==pos or missing[end-1]<tick)
        names = tuple(x.query[:2] for _,x,_ in items)
        batch = obs.begin(tick, names, bytes(values[i] for i,_,_ in items),
                          complete=True, gap=variant=='broken' and end>pos)
        out.extend(batch)
        check(obs.close(tuple(l for _,_,l in items), verified=True))
        pos = end
    check(tuple(x.phases for x in out)==tuple(values))
    return out


def runs(folder,root):
    last = None
    for part,i,mode,name,groups,values,rec in base.samples(folder,root):
        if last!=(part,i):
            last = (part,i)
            missing = gaps(rec,part)
        yield part,i,mode,name,groups,values,rec,missing


def freeze(folder,root):
    profile = pins()
    records = {}
    for part,i,mode,name,groups,values,_,missing in runs(folder,root):
        key = f'{part}/{mode}/{name}/{i}'
        records[key] = [base.seal(groups,replay(groups,values,missing,v)) for v in MODES]
        if not missing:
            check(records[key][1]==records[key][2])
    check(len(records)==840 and profile==pins())
    return dict(records=records, modes=MODES, names=NAMES, pins=profile)


if __name__ == '__main__':
    save('sealed195b', freeze(*map(Path,sys.argv[1:3])), sys.argv[3:])
