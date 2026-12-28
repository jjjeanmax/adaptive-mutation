"""Generate passive masks, without opening phase or owner labels for scoring."""
from base64 import b64encode
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from itertools import groupby
import json
from pathlib import Path
import sys
import zlib

import fit257 as f
from fit257 import a,c,check,Estimator,HERE,MODES,COLUMNS,verify_or_write,inputs
from phase_request_sequence_filter import ALL, previous
from phase_request_handler_history import handler
from phase_request_return_rank import History, advance, COUNT, METHOD

DEST = HERE/'forecasts257.json'
VIEWS = ('linked','hidden')


def pins():
    paths = (Path(__file__), HERE/'PLAN257.md', HERE/'fit257.py', f.MODULE,
             f.MODEL, c.MODEL, c.DEST, c.LINKED, HERE/'capture256.py',
             HERE/'capture221.py', HERE/'fit256.py', HERE/'fit222.py',
             HERE/'measure138.py', HERE/'prepare135.py')
    return {p.name:a.c.digest(p) for p in paths}


def estimator():
    saved = json.loads(f.MODEL.read_bytes())
    check(saved['inputs']==c.pins() and a.c.digest(f.MODULE)==saved['module']
          and a.c.digest(c.MODEL)==saved['control']
          and a.c.digest(HERE/'fit257.py')==saved['script']
          and a.c.digest(HERE/'PLAN257.md')==saved['plan'])
    return Estimator(saved['table'],json.loads(c.MODEL.read_bytes()))


def linked(rows,index,mode):
    """The current before-key is supplied by the service at input, never inferred."""
    losses = iter(a.ARCH.m.losses(len(rows),mode.removeprefix('both_'),index))
    live, retired, sites = {}, set(), {}
    for at,group in groupby(rows,lambda t:t[0]):
        closed = []
        for _,(_,before,(service,path),verb),(after,status) in group:
            check(before not in retired)
            site = sites.setdefault(service,len(sites))
            absent = next(losses)
            kind = 0 if absent else handler(verb,path)
            if live and before not in live:
                choices = set()
            else:
                choices = {(previous(live.get(before,History()),at),)}
            yield choices,verb,site,kind
            closed.append((before,after,verb,site,kind,0 if absent else 1 if 200<=status<300 else 2))
        for before,after,verb,site,kind,mark in closed:
            check(before not in retired and after not in retired)
            past = live.pop(before,History())
            if before!=after:
                retired.add(before)
            check(after not in live)
            live[after] = advance(past,at,(METHOD[verb],mark,site*COUNT+kind),0)
            check(len(live)<=2)


def frames(rec,part,index,mode,view):
    if view == 'linked':
        check(part == 'r08b')
        yield from linked(a.ARCH.m.incoming(rec),index,mode)
    else:
        check(view == 'hidden')
        for frame in c.frames(rec,part,index,mode):
            yield inputs(frame)


def init():
    global observer
    observer = estimator()


def run(job):
    part, i, rec = job
    record = {}
    for mode in MODES:
        for view in (VIEWS if part=='r08b' else ('hidden',)):
            rows = [observer.issue(*x) for x in frames(rec,part,i,mode,view)]
            raw = bytes(v for row in rows for v in row)
            record[f'{part}/{i}/{mode}/{view}'] = [
                b64encode(zlib.compress(raw,9)).decode('ascii'),len(rows),a.pin(raw)]
    return record


def check_baselines(records):
    old = json.loads(c.DEST.read_bytes())
    check(old['pins']==c.pins() and old['arms']==list(c.ARMS))
    saved = json.loads(c.LINKED.read_bytes())
    expected = set()
    for tag,group in old['records'].items():
        part,i,mode = tag.split('/')
        for view in (VIEWS if part=='r08b' else ('hidden',)):
            key = tag+'/'+view
            expected.add(key)
            if view=='linked':
                names = saved['methods']
                ids = [names.index('kind_linked_'+t) for t in ('fixed','common')]
                control = c.unpack(saved['jobs'][i+'/'+mode],len(names))
            else:
                ids = [c.ARMS.index('base81'),c.ARMS.index('base50')]
                control = c.unpack(group)
            rows = c.unpack(records[key],len(COLUMNS))
            check(all(new[:2] == (old[ids[0]],old[ids[1]])
                      for new,old in zip(rows,control,strict=True)))
    check(set(records)==expected)


def capture(folder,root):
    stamp = pins()
    records = {}
    with ProcessPoolExecutor(max_workers=6,initializer=init) as pool:
        for part in ('r08b','test','r04','r06'):
            source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
            jobs = ((part,i,rec) for i,rec in enumerate(source))
            for result in pool.map(run,jobs):
                check(not records.keys() & result.keys())
                records.update(result)
            print(part,len(records),flush=True)
    check_baselines(records)
    check(stamp==pins())
    return dict(pins=stamp,arms=list(COLUMNS),modes=list(MODES),records=records,
                corporate=None,delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
