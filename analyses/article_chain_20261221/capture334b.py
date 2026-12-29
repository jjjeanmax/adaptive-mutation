"""Fixed comparison to a sealed stream, including unmodified physical time."""
import json
import os
from pathlib import Path
import sys
from concurrent.futures import ProcessPoolExecutor
from bisect import bisect_right

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture334 as c
from capture334 import cap, check, digest, p
from phase_request_work_clock import ByWork


def pins(directory):
    previous = json.loads((HERE/'seal334.json').read_bytes())
    check(previous['code']==c.pins(directory))
    check(previous['forecasts']==digest(directory/'forecasts334.json'))
    return {f.name:digest(f) for f in (HERE/'seal334.json',HERE/'PLAN334B.md',Path(__file__),
            HERE/'score334b.py',p.d.LAB/'phase_request_work_clock.py',
            p.d.LAB/'tests/test_phase_request_work_clock.py')}


def work(job):
    i,root,directory = job
    rec = next(rec for j,rec in enumerate(cap.a.ARCH.m.source(root)) if j==i)
    _,_,binary,core = p.d.prior.prior.engines()
    facs = (lambda:p.Paced(core()),lambda:ByWork(core()))
    intervals = c.profiles(directory)
    source = p.d.sources(rec)
    frozen = json.loads((directory/'forecasts334.json').read_bytes())[str(i)]
    original = json.loads((directory.parent/'series333'/'forecasts333.json').read_bytes())[str(i)]
    row = {}
    for m,mode in enumerate(cap.MODES if i in cap.FULL else ('clean',)):
        base = list(p.streams(rec,i,mode))
        stamps = [r[0][0] for r in base]
        ticks = sorted(set(stamps))
        jobs = [] if m else [(None,None,0)]+[(j,None,(len(ticks)-1-len(x))*k//44)
                                            for k,(j,x) in enumerate(intervals.items())]
        if i in cap.FULL:
            _,first = p.d.prior.targets([r[:4] for r in base])
            for gap in sorted(first.values()):
                jobs.append((None,gap,0))
                for j in c.IDX:
                    jobs.append((j,gap,min(bisect_right(ticks,stamps[gap])-1,len(ticks)-1-len(intervals[j]))))
        for j,gap,start in jobs:
            key = 'base' if j is None else str(j)
            if gap is not None:
                key += f'/{m}/{gap}'
            if j is None:
                clock = lambda t:p.clock(t,100)
                lo,hi = 0,len(base)
                control = (original['intact']['100'][5] if gap is None else
                           original['loss'][f'{m}/{gap}/100'][2][0])
                rejoin = [] if gap is None else original['loss'][f'{m}/{gap}/100'][2][1:]
            else:
                lo,hi,old,rejoin = frozen.pop(key)
                control = old[1]
                clock = c.Clock(ticks,start,intervals[j])
                check([lo,hi]==[bisect_right(stamps,t) for t in (clock.x[0],clock.x[-1])])
            events = [(c.scaled(e,clock),*rest) for e,*rest in base]
            if gap is None:
                answers = [c.intact(events,f) for f in facs]
            else:
                loc = tuple({k:[r._replace(received=clock(r.received)) for r in rows]
                             for k,rows in table.items()} for table in source)
                replay = [p.run.replay(events,loc,f,gap,30) for f in facs]
                check(all(list(r[1:])==rejoin for r in replay))
                answers = [cap.pack(cap.unpack(r[0])[::4]) for r in replay]
            if j is not None:
                clock.audit()
            check(key not in row and answers[0]==control)
            row[key] = [lo,hi,answers]
    check(not frozen and len(row)==46+(392 if i in cap.FULL else 0))
    return i,row,binary


if __name__=='__main__':
    root = Path(sys.argv[1])  # sibling index lives next to the archive junction
    directory = Path(sys.argv[2]).resolve(strict=True)
    check(root.resolve(strict=True).drive.upper()==directory.drive.upper()=='G:')
    out = directory/'forecasts334b.json'
    seal = directory/'seal334b.json'
    check(not out.exists() and not seal.exists())
    os.environ.update(TEMP=str(directory),TMP=str(directory),TMPDIR=str(directory))
    cap.audit.provenance(root)
    origin = pins(directory)
    binary = json.loads((HERE/'seal334.json').read_bytes())['binary']
    results = {}
    with ProcessPoolExecutor(max_workers=4) as pool:
        for i,row,code in pool.map(work,[(i,root,directory) for i in range(12)]):
            check(binary==code)
            results[i] = row
            print('record',i,len(row),flush=True)
    check(pins(directory)==origin and len(results)==12)
    with out.open('xb') as f:
        f.write(json.dumps(results,sort_keys=True,separators=(',',':')).encode('ascii'))
    with seal.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(code=origin,forecasts=digest(out),binary=binary),f,indent=2,sort_keys=True)
        f.write('\n')
    print(digest(out))
