"""Restore the original r04 client masks in bursts. Preserve the off-plan trace."""
from pathlib import Path
import random
import sys
import measure132 as a

STEM = 'r04_bursts132_fixed'
ARCHIVE = 'r04'
MODE = 'bursts'


def inputs(folder):
    masks = random.Random(1227300)
    records = a.o.earlier.read(folder)
    original = a.o.streams(records,MODE)
    for (pos,batches,slots,_),expected in zip(a.inputs(folder,ARCHIVE,MODE),original,strict=True):
        lost = [[masks.random()<.1 for _ in range(2)] for _ in batches]
        data = pos,batches,slots,lost
        for (msg,packet),(ref,snapshot) in zip(a.messages(data,0),expected[:-1],strict=True):
            a.require(packet==snapshot and msg['events']==ref['events'],'original input changed')
        yield data


def pins():
    base = a.pins(ARCHIVE,MODE)
    base['files']['r04control132.py'] = a.sha(a.HERE/'r04control132.py')
    return dict(base,auxiliary_seed=1227300)


def measure(folder,write):
    path = a.HERE/(STEM+'.json')
    a.require(not(write and path.exists()),'existing trace')
    meta = pins()
    prior = None if write else a.z.read(STEM)
    a.require(write or (prior['meta']==meta and len(prior['runs'])==72),'inputs')
    out = []
    with a.o.earlier.threadpool_limits(limits=1):
        engines = [a.Worker(),a.Worker()]
        for data in inputs(folder):
            pos = data[0]
            rows = [None,None]
            for j in (pos%2,1-pos%2):
                offset = a.OFFSETS[j]
                rows[j] = a.capture(engines[j],a.messages(data,offset))
                if not write:
                    saved = prior['runs'][pos][j]
                    a.unpack(saved,data,offset)
                    a.require(saved[:2]==rows[j][:2],'decision drift')
            out.append(rows)
            if len(out)%24==0:
                print(STEM,len(out),flush=True)
    a.require(len(out)==72 and meta==pins(),'coverage')
    if write:
        with path.open('xb') as f:
            f.write(a.pack(dict(meta=meta,runs=out)))
    print(path.name,a.sha(path),flush=True)


if __name__ == '__main__':
    a.require(sys.argv[2:] in ([],['--write']),'flags')
    measure(Path(sys.argv[1]),bool(sys.argv[2:]))
