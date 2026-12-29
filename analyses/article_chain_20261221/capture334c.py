"""Passive cross-archive check of duration rules. No output leaves the local machine."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from bisect import bisect_right
import json
import os
import sys
import zlib
import sysconfig

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build334c as build
import capture334 as c
from capture334 import cap, check, digest, p
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import handler
from phase_request_outcome_history import Note
from phase_request_work_clock import ByWork

ZIPS = {'HARD/r04.z':'8764c9d2e72ce2f94988f762268ec6a2f02cbe950a0c7de858bc7428778a1289',
        'r05.z':'9487ec71ccdb0297f24d81bc0efa96fef1e63a53a3b7e7b400c3c59d4bf8bc27',
        'r06.z':'4ae18e9e31895a4f501101317d4d35c5b650e1b03c0866417d351e890823a62e'}
ARMS = ('physical','adaptive','bywork')
OPTIONS = ('all','relative','none')


def pins(directory,old):
    import capture334b as b
    prev = json.loads((HERE/'seal334b.json').read_bytes())
    check(prev['code']==b.pins(directory) and prev['forecasts']==digest(directory/'forecasts334b.json'))
    for path,sha in ZIPS.items():
        check(build.sha256((old/path).read_bytes()).hexdigest()==sha)
    k = directory/'kernel'
    check((k/(build.NAME+'.pyx')).read_text('utf8')==build.variant())
    return {f.name:(build.sha256(f.read_bytes()).hexdigest() if f.suffix==".pyd" else digest(f))
            for f in (HERE/'seal334b.json',HERE/'PLAN334C.md',Path(__file__),
        HERE/'score334c.py',HERE/'build334c.py',k/(build.NAME+sysconfig.get_config_var('EXT_SUFFIX')))}


def models(directory):
    _,_,binary,stock = p.d.prior.prior.engines()
    check(binary==json.loads((HERE/'seal334.json').read_bytes())['binary'])
    sys.path.insert(0,str(directory/'kernel'))
    import duration334c
    import phase_request_intake_fused as fast
    check(Path(duration334c.__file__).parent==directory/'kernel')
    tree = json.loads(cap.p.f.MODEL.read_bytes())
    rules = cap.t.format262.table()
    table = json.loads(p.v.h.MODEL.read_bytes())['tables']['kind']
    def variant(name):
        return fast.Fused(cap.ing.Ingress(duration334c.Incremental(
            tree,rules,name=='all',name!='none')),table)
    out = {'stock':stock}
    for clock,wrapper in zip(ARMS,(lambda obj:obj,p.Paced,ByWork)):
        for mode in OPTIONS:
            out[clock+'/'+mode] = lambda w=wrapper,m=mode:w(variant(m))
    return out


def old_events(rows):
    # Reconstruct a single serialized input with ideal previous receipts.
    site = {}
    alias = 'b'
    last = 0
    prev = batch = ()
    for i,x in enumerate(rows):
        target,method,path,status = x[0],x[1],x[3],x[4]
        tick = max(last+1,round(x[7]*1e9)+1)
        last = tick
        q = Call(str(i),alias,method,site.setdefault(target,len(site)),handler(method,path))
        opening = method=='POST' and path=='/session'
        success = status==200
        after = 'b'+str(i) if opening and success else alias
        if opening:
            grant = (cap.ing.Grant(q.token,alias,q.service,after,success),)
            reply = None
        else:
            width = {401:25,404:20,409:34}.get(status)
            if width is None:
                width = {'/session':47,'/handoff':50,'/relay':47,'/info':36,'/':15}.get(
                    path,1212 if path.startswith('/relay/') else 73)
            grant = None
            reply = Result(q.token,alias,status,success and path.startswith('/relay')),None,width
        yield (tick,q,prev,None,None,batch),p.v.h.subtype(path) if q.kind==4 else None,grant,reply
        mark = tick+1
        if i+1<len(rows) and round(rows[i+1][7]*1e9)+1<=mark:
            mark = tick
        prev = (Seen(q.token,after,mark),)
        batch = (Note(q.token,alias,after,mark,mark,success),)
        alias = after


def archive(old,path,part,fac):
    rows = json.loads(zlib.decompress((old/path).read_bytes()))
    result = {}
    for j in range(part,len(rows),4):
        record = rows[j]['rows']
        masks = {k:bytearray(len(record)) for k in fac}
        for role in ('agent','legit'):
            ids = [idx for idx,x in enumerate(record) if x[5]==role]
            seq = [record[k] for k in ids]
            engines = {k:fn() for k,fn in fac.items()}
            for pos,(event,sub,g,r) in zip(ids,old_events(seq),strict=True):
                for name,model in engines.items():
                    mask = model.issue(event,subtype=sub)
                    check(1<=mask<=63 and not model.disabled)
                    masks[name][pos] = mask
                    check(model.finish(event[1].token,authorizations=g,ordinary=r) and not model.disabled)
        check(masks.pop('stock')==masks['physical/all'])
        check(all(min(m)>=1 for m in masks.values()))
        result[j] = {k:cap.pack(bytes(v)) for k,v in masks.items()}
    return result


def clocks(root,directory,i,fac):
    rec = next(rec for j,rec in enumerate(cap.a.ARCH.m.source(root)) if j==i)
    frozen = json.loads((directory/'forecasts334b.json').read_bytes())[str(i)]
    locators = p.d.sources(rec)
    profiles = c.profiles(directory)
    admitted = {k:v for k,v in fac.items() if k.endswith('/none') or k=='adaptive/all'}
    output = {}
    for m,mode in enumerate(cap.MODES if i in cap.FULL else ('clean',)):
        base = list(p.streams(rec,i,mode))
        stamps = [r[0][0] for r in base]
        ticks = sorted(set(stamps))
        for key,(lo,hi,answers) in frozen.items():
            ds,*rest = key.split('/')
            if (not rest and m) or (rest and int(rest[0])!=m):
                continue
            if ds=='base':
                conv = lambda t:p.clock(t,100)
            else:
                start = bisect_right(ticks,stamps[lo-1])-1
                conv = c.Clock(ticks,start,profiles[int(ds)])
                check(hi==bisect_right(stamps,conv.x[-1]))
            events = [(c.scaled(e,conv),*data) for e,*data in base]
            if rest:
                loc = tuple({k:[r._replace(received=conv(r.received)) for r in rows]
                             for k,rows in table.items()} for table in locators)
                replay = {k:p.run.replay(events,loc,f,int(rest[1]),30) for k,f in admitted.items()}
                check(len(set(tuple(r[1:]) for r in replay.values()))==1)
                masks = {k:cap.pack(cap.unpack(r[0])[::4]) for k,r in replay.items()}
            else:
                masks = {k:c.intact(events,f) for k,f in admitted.items()}
            if ds!='base':
                conv.audit()
            check(masks.pop('adaptive/all')==answers[0] and key not in output)
            output[key] = masks
    check(output.keys()==frozen.keys())
    return output


def work(job):
    root,old,directory,k = job
    fac = models(directory)
    if k<12:
        return str(k),clocks(root,directory,k,fac)
    path = tuple(ZIPS)[(k-12)//4]
    return Path(path).stem,archive(old,path,k%4,fac)


if __name__=='__main__':
    root,old,directory = map(Path,sys.argv[1:])
    directory = directory.resolve(strict=True)
    check(root.resolve(strict=True).drive.upper()==directory.drive.upper()=='G:')
    out = directory/'forecasts334c.json'
    seal = directory/'seal334c.json'
    check(not out.exists() and not seal.exists())
    os.environ.update(TEMP=str(directory),TMP=str(directory),TMPDIR=str(directory))
    cap.audit.provenance(root)
    origin = pins(directory,old)
    results = {}
    with ProcessPoolExecutor(max_workers=4) as pool:
        for k,r in pool.map(work,[(root,old,directory,i) for i in [*range(12,24),*range(12)]]):
            dst = results.setdefault(k,{})
            check(not set(dst).intersection(r))
            dst.update(r)
            print(k,len(r),flush=True)
    check(pins(directory,old)==origin and len(results)==15)
    with out.open('xb') as f:
        f.write(json.dumps(results,sort_keys=True,separators=(',',':')).encode('ascii'))
    with seal.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(code=origin,forecasts=digest(out)),f,indent=2,sort_keys=True)
        f.write('\n')
    print(digest(out))
