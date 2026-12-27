"""Record selective refinements of the already locked six-phase result."""
import json
from pathlib import Path
import sys
import capture220d as d
from capture220d import HERE, LAB, pin, pack, check, c, b64decode, verify_or_write
from phase_request_supported import Supported

LOCK = '1a16c7aedc23cb83b06d32af20bd8803a153fd61303e544e10f826c7c0bbf80b'
SEAL = HERE/'sealed220e.json'


def patterns(raw,cuts,run):
    for mode in c.v.MODES:
        hidden = tuple(c.ARCH.m.losses(len(raw),mode,run))
        yield mode,d.features(raw,cuts,hidden)


def develop(folder,root):
    samples = {mode:[] for mode in c.v.MODES}
    for part in d.DEVELOP:
        n = 0
        for i,rec in enumerate(d.cases(folder,root,part)):
            raw,cuts = d.data(rec,part)
            same,y,_ = c.ARCH.frozen.c.model.w.p.assigned(rec)
            check(same==raw)
            n += len(raw)
            for mode,keys in patterns(raw,cuts,i):
                samples[mode].extend((rec['family'],k,label) for k,label in zip(keys,y,strict=True))
        check(n==d.N[part])
    return {m:Supported(data) for m,data in samples.items()}


def freeze(folder,root):
    check(c.digest(d.SEAL)==LOCK)
    doc = json.loads(d.SEAL.read_bytes())
    for name,value in doc['pins'].items():
        check(c.digest((LAB if name.startswith('phase_') else HERE)/name)==value)
    models = develop(folder,root)
    out,records = {},{}
    for part in d.PARTS:
        for i,rec in enumerate(d.cases(folder,root,part)):
            raw,cuts = d.data(rec,part)
            for mode,keys in patterns(raw,cuts,i):
                tag = f'{part}/{mode}/{i}/pair'
                prev = doc['jobs'].pop(tag)
                base,proposal = [b64decode(prev[d.COLUMNS.index(k)],validate=True)
                                 for k in ('base','base_families')]
                rows = [(k,b,*models[mode].choose(k,b,p))
                        for k,b,p in zip(keys,base,proposal,strict=True)]
                out[tag] = pin(pack(rows).encode())
                records[tag] = rows
    check(not doc['jobs'])
    support = {m:pin(pack(sorted(table.counts.items(),key=pack)).encode())
               for m,table in models.items()}
    files = (Path(__file__),LAB/'phase_request_supported.py',HERE/'PLAN220E.md')
    return dict(pins={x.name:c.digest(x) for x in files},base=LOCK,
                support=support,records=out),records


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    seal,_ = freeze(*map(Path,sys.argv[1:3]))
    print(verify_or_write(SEAL,seal,len(sys.argv)==4))
