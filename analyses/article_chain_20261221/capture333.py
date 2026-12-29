"""Frozen archive replay. Retain the entire original cohort and all simultaneous events."""
from concurrent.futures import ProcessPoolExecutor
import json
from hashlib import sha256
from pathlib import Path
import sys
import os

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture330 as run
from capture330 import cap, check, digest, d, v
import capture311b as b
import logic328 as g
from phase_request_cadence import Paced
from phase_request_epoch_quarantine import Isolated
from phase_request_independent import Split

FACTORS = (50,100,125,150,200,300,400,500,1000,14,41)
ARMS = ('legacy','fixed','adaptive')
CORE = ('311b','327','328','329','fixed','adaptive')
PIN = '1a1d7a6bd605bf90e277d1633094c736a5855b6dff68873b896d17bf9c94020a'


def pins():
    m = d.LAB/'phase_request_cadence.py'
    return {f.name:digest(f) for f in [m,HERE/'PLAN333.md',Path(__file__),HERE/'score333.py',
            run.DEST,b.DEST,d.prior.prior.DEST,d.prior.prior.old.v.DEST]}


def clock(t,f):
    if f in (14,41):
        first = min(t,12_000_000_000)
        return (first+4*(t-first) if f==14 else 4*first+t-first)+10
    check((t*f)%100==0)
    return t*f//100+10


def scaled(event,f):
    t,q,seen,notice,change,batch = event
    conv = lambda x: clock(x,f)
    if notice is not None:
        notice = tuple(map(conv,notice))
    if change is not None:
        change = change._replace(ended=conv(change.ended),received=conv(change.received))
    return (conv(t),q,tuple(r._replace(stamp=conv(r.stamp)) for r in seen),notice,change,
            tuple(r._replace(returned=conv(r.returned),received=conv(r.received)) for r in batch))


def locators(rec,f):
    return tuple({k:[r._replace(received=clock(r.received,f)) for r in rows] for k,rows in table.items()}
                 for table in d.sources(rec))


def streams(rec,i,mode):
    stream = cap.stream(rec,i,mode)
    targets = {e['request_id']:(e['target'],v.h.subtype(e['path'])) for e in rec['events'] if cap.p.direct(e)}
    for e in stream:
        site,kind = targets[e[1].token]
        grant,reply,_ = next(stream)
        yield e,kind if e[1].kind==4 else None,grant,reply,site


def factories(factory):
    return (factory,lambda:Paced(factory(),fixed=True),lambda:Paced(factory()))


def intact(events,core,task_factory):
    # Register aliases only. Never expose the future opening or a role.
    keys = []
    afters = set()
    for e,_,auth,_,_ in events:
        q = e[1]
        if q.before not in keys and q.before not in afters:
            keys.append(q.before)
        if auth:
            afters.add(cap.ing.reconcile(q,auth)[0].after)
    check(1<=len(keys)<=2)
    if len(keys)==1:
        keys.append('unused-alias')
    tasks = tuple(g.Task('work'+str(n),1,'worker'+str(n),alias,1) for n,alias in enumerate(keys))
    track = task_factory(tasks)
    engines = [core(),track,Split(core),Split(factories(core)[1]),Split(factories(core)[2])]
    outs = [bytearray() for _ in engines]
    for event,sub,grant,reply,_ in events:
        q = event[1]
        if not track.broken:
            task, = [t for t,alias in track.alias.items() if alias==q.before]
            pos = track.index[task]+1
            starts = (g.Start(task,q.token,2,3),) if pos==1 else ()
        for out,obj in zip(outs,engines):
            if obj is track and track.broken:
                out.append(63)
                continue
            if obj is track:
                answer = obj.issue(task,pos,event,starts=starts,subtype=sub)
                check(answer.verified)
                mask = answer.mask
            else:
                mask = obj.issue(event,subtype=sub)
            check(1<=mask<=63)
            out.append(mask)
            ok = obj.finish(q.token,authorizations=grant,ordinary=reply)
            if obj is track:
                check(ok or obj.broken)
            elif obj is not engines[0]:
                check(ok or obj.stop_all or obj.failed)
    return list(map(bytes,outs))


def early(stream,sub,params,table,f):
    s = []
    for event in stream:
        s.extend((scaled(event,f), next(stream)))
    _,rows = b.a.derived(s,sub,params,table)
    cols = b.capture(iter(s),sub,(r[0] for r in rows))
    return bytes(x[-1] for x in cols[0])


def work(job):
    i,root = job
    rec = next(rec for j,rec in enumerate(cap.a.ARCH.m.source(root)) if j==i)
    _,_,binary,core = d.prior.prior.engines()
    task_factory,_ = g.w.engine()
    params = b.a.cap.base.f.model()
    table = json.loads(b.a.old.c.MODEL.read_bytes())['tables']['kind']
    sub = {e['request_id']:b.a.old.c.subtype(e['path']) for e in rec['events'] if cap.p.direct(e)}
    frozen = json.loads(b.DEST.read_bytes())['results']['complete']['archive'][str(i)+'/clean']
    old311 = bytes(row[-1] for row in b.a.unpack(frozen))
    saved = json.loads(d.prior.prior.old.v.DEST.read_bytes())
    original = cap.unpack(saved['records'][str(i)+'/clean'])[1::5]
    separate = cap.unpack(json.loads(d.prior.prior.DEST.read_bytes())['records'][str(i)+'/clean'])
    intact_rows,loss_rows = {},{}
    for m,mode in enumerate(cap.MODES if i in cap.FULL else ('clean',)):
        base = list(streams(rec,i,mode))
        if i in cap.FULL:
            _,first = d.prior.targets([row[:4] for row in base])
            refs = json.loads(run.DEST.read_bytes())['runs'] if not m else refs
        for f in FACTORS:
            if m and f in (14,41):
                continue
            events = [(scaled(e,f),*rest) for e,*rest in base]
            if not m:
                old = early(b.cap.remote(rec,i,mode),sub,params,table,f)
                cols = [old,*intact(events,core,task_factory)]
                if f==100:
                    check(old==old311 and cols[1]==original and cols[3]==separate)
                    check(cols[2]==original if i!=2 else cols[2][:418]==original[:418] and set(cols[2][418:])=={63})
                intact_rows[str(f)] = [cap.pack(z) for z in cols]
            if i not in cap.FULL or f in (14,41):
                continue
            evidence = locators(rec,f)
            for gap in sorted(first.values()):
                row = []
                for fac in factories(core):
                    packet,start,branch = run.replay(events,evidence,fac,gap,30)
                    if f==100 and not row:
                        check([packet,start,branch]==refs[f'{i}/{m}/{gap}'][2])
                    row.append([cap.pack(cap.unpack(packet)[::4]),start,branch])
                check(len(set((a,b) for _,a,b in row))==1)
                loss_rows[f'{m}/{gap}/{f}'] = row
    return i,dict(intact=intact_rows,loss=loss_rows),binary


def capture(root,out):
    check(root.resolve(strict=True).drive.upper()=='G:' and out.resolve().drive.upper()=='G:')
    check(not out.exists() and digest(run.DEST)==PIN and json.loads(run.DEST.read_bytes())['pins']==run.pins())
    cap.audit.provenance(root)
    origin = pins()
    results = {}
    binary = None
    with ProcessPoolExecutor(max_workers=4) as pool:
        for i,row,code in pool.map(work,[(i,root) for i in range(12)]):
            check(binary is None or binary==code)
            binary = code
            results[i] = row
            print('record',i,len(row['loss']),flush=True)
    check(pins()==origin and len(results)==12 and sum(len(r['loss']) for r in results.values())==3528)
    payload = json.dumps(results,sort_keys=True,separators=(',',':')).encode('ascii')
    with out.open('xb') as f:
        f.write(payload)
    print(json.dumps(dict(code=origin,forecasts=sha256(payload).hexdigest(),binary=binary),sort_keys=True))


if __name__=='__main__':
    dest = Path(sys.argv[2]).resolve()
    check(dest.parent.is_dir() and dest.drive.upper()=='G:')
    os.environ.update(TEMP=str(dest.parent),TMP=str(dest.parent),TMPDIR=str(dest.parent))
    capture(Path(sys.argv[1]),dest)
