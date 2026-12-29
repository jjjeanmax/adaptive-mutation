"""One omitted secondary rotation message per replay on R08B."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import os
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture335c as c
from capture335c import KEYS, b, cap, check, digest, p


def pins(directory,old):
    prev = json.loads((HERE/'seal335c.json').read_bytes())
    check(prev['forecasts']==digest(directory/'forecasts335c.json')
          and prev['code']==c.pins(directory,old))
    return {f.name:digest(f) for f in (HERE/'seal335c.json',HERE/'PLAN335D.md',
          HERE/'score335d.py',Path(__file__))}


def load(root,i):
    rec = next(rec for j,rec in enumerate(cap.a.ARCH.m.source(root)) if j==i)
    frames = list(p.streams(rec,i,'clean'))
    receipts = {}
    for j,(ev,*_) in enumerate(frames):
        for ack in ev[2]:
            check(ack.token not in receipts)
            receipts[ack.token] = j
    cases = {}
    for j,(ev,sub,g,r,site) in enumerate(frames):
        if g and g[0].granted:
            check(len(g)==1 and g[0].after!=ev[1].before and receipts[ev[1].token]>j)
            cases[j] = receipts[ev[1].token]
    return frames,cases


def replay(stream,k,new):
    raw = []
    def factory():
        m,r = new(k)
        raw.append(r)
        return m
    obj = p.Split(factory)
    answer,recovered = bytearray(),[]
    total = 0
    for j,(event,sub,g,r,_) in enumerate(stream):
        answer.append(obj.issue(event,subtype=sub))
        check(obj.finish(event[1].token,authorizations=g,ordinary=r))
        n = sum(m.recovered for m in raw)
        if n!=total:
            check(n==total+1)
            recovered.append(j)
            total = n
    check(not obj.stop_all and not obj.failed)
    return cap.pack(bytes(answer)),recovered


def work(job):
    root,directory,i = job
    new = c.models(directory)
    factory = b.z.factories(directory)
    original = json.loads((directory/'forecasts335.json').read_bytes())['r08b'][str(i)]
    frames,cases = load(root,i)
    rows = {}
    for j,pos in [(-1,len(frames)),*cases.items()]:
        stream = list(frames)
        if j>=0:
            token = frames[j][0][1].token
            ev,*args = stream[pos]
            at,q,seen,notice,change,batch = ev
            keep = [(s,n) for s,n in zip(seen,batch,strict=True) if s.token!=token]
            check(len(keep)==len(seen)-1)
            stream[pos] = ((at,q,tuple(a for a,_ in keep),notice,change,
                            tuple(x for _,x in keep)),*args)
        row = {}
        for k in KEYS:
            before = b.z.c.c.intact(stream,factory[k])
            after,events = replay(stream,k,new)
            if j<0:
                check(before==original[k])
            else:
                for packet,prev in zip((before,after),rows[-1][k][:2]):
                    check(cap.unpack(packet)[:pos]==cap.unpack(prev)[:pos])
            row[k] = [before,after,events]
        rows[j] = row
    return i,rows


if __name__=='__main__':
    root,old,directory = map(Path,sys.argv[1:])
    directory = directory.resolve(strict=True)
    check(root.resolve(strict=True).drive.upper()==directory.drive.upper()=='G:')
    out,seal = directory/'forecasts335d.json',directory/'seal335d.json'
    check(not out.exists() and not seal.exists())
    os.environ.update(TEMP=str(directory),TMP=str(directory),TMPDIR=str(directory))
    cap.audit.provenance(root)
    code = pins(directory,old)
    with ProcessPoolExecutor(max_workers=4) as pool:
        rows = dict(pool.map(work,[(root,directory,i) for i in cap.FULL]))
    check(sum(len(v)-1 for v in rows.values())==386 and code==pins(directory,old))
    with out.open('xb') as f:
        f.write(json.dumps(rows,sort_keys=True,separators=(',',':')).encode('ascii'))
    with seal.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(code=code,forecasts=digest(out)),f,indent=2,sort_keys=True)
        f.write('\n')
    print(digest(out))
