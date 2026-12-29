"""Paired deletion sensitivity for sealed 335 synthetic categories."""
import json
import os
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture335 as z
from capture335 import ARMS, cap, check, digest


def pins(directory,old):
    prev = json.loads((HERE/'seal335.json').read_bytes())
    check(prev['forecasts']==digest(directory/'forecasts335.json')
          and prev['code']==z.pins(directory,old))
    return {f.name:digest(f) for f in (HERE/'seal335.json',HERE/'PLAN335B.md',
                                        Path(__file__),HERE/'score335b.py')}


def cases(old):
    for i,sections in z.sources(old):
        for d in (1000,2000,4000):
            for step in (50,125,300):
                pair = z.grid(i,sections,d,step)
                streams = [list(z.c.old_events(z.inputs(line))) for line in pair]
                rotation, = [j for j,(ev,_,_,_) in enumerate(streams[1])
                             if ev[-1] and ev[-1][0].before!=ev[-1][0].after]
                check(rotation>2)
                yield f'{i}/{d}/{step}',pair,streams,rotation


def drop(mode,lane,j,rotation):
    if mode<4:
        return bool(j and j%4==mode)
    return lane==1 and j==rotation-(mode==5)


def capture(directory,old):
    base = json.loads((directory/'forecasts335.json').read_bytes())['grid']
    fac = z.factories(directory)
    result = {}
    for key,pair,streams,rotation in cases(old):
        full = base[key+'/0/0']
        for mode in range(6):
            row = {}
            for k in ARMS:
                entry = []
                for lane,stream in enumerate(streams):
                    m = fac[k]()
                    flags = [drop(mode,lane,j,rotation) for j in range(len(stream))]
                    answers = bytes(z.predict(m,frame,erase)
                                    for frame,erase in zip(stream,flags,strict=True))
                    before = flags.index(True) if any(flags) else len(flags)
                    check(answers[:before]==cap.unpack(full[k][lane])[:before])
                    entry.append(cap.pack(answers))
                row[k] = entry
            if mode==0:
                check(row==base[key+'/1/0'])
            result[f'{key}/{mode}'] = row
    check(len(result)==324)
    return result


if __name__=='__main__':
    old,directory = map(Path,sys.argv[1:])
    directory = directory.resolve(strict=True)
    check(directory.drive.upper()=='G:')
    out,seal = directory/'forecasts335b.json',directory/'seal335b.json'
    check(not out.exists() and not seal.exists())
    os.environ.update(TEMP=str(directory),TMP=str(directory),TMPDIR=str(directory))
    code = pins(directory,old)
    raw = capture(directory,old)
    check(code==pins(directory,old))
    with out.open('xb') as f:
        f.write(json.dumps(raw,sort_keys=True,separators=(',',':')).encode('ascii'))
    with seal.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(code=code,forecasts=digest(out)),f,indent=2,sort_keys=True)
        f.write('\n')
    print(digest(out))
