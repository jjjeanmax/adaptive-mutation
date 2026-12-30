"""Paired replay, using only operations. Emit masks before phase joins."""
from pathlib import Path
import sys
import json
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture342 as c
from capture342 import check,H,HERE
import frequency342 as f
import r08_342 as r
import numpy as np
import sklearn

DEST=c.DEST.with_name('frequency342.z')
PIN='e5b771e6ff3bc66a671a2322428d7a287a60804cfa00de2d0321e0fbc029ace8'


def pins():
    return c.pins() | {k:H((HERE/k).read_bytes()) for k in (
        'PLAN342F.md','frequency342.py','freq_capture342.py','freq_score342.py',
        'r08_342.py','seal342.json')} | dict(numpy=np.__version__,sklearn=sklearn.__version__,
                                            r08=r.digest(r.RAW))


def old_lines():
    check(r.digest(r.RAW)==PIN)
    prev=json.loads(zlib.decompress(r.RAW.read_bytes()))
    check(prev['pins']==r.pins())
    for string,rec in zip(prev['records'],r.cap.a.ARCH.m.source(r.ROOT),strict=True):
        codes=bytes.fromhex(string)
        lanes=[[],[],[]]
        tokens=r.cap.source(rec)
        trace=[]
        for i,event in enumerate(e for e in rec['events'] if r.cap.p.direct(e)):
            at,token,before,method,site,action=next(tokens)
            check(token==event['request_id'])
            op={1:'G' if event['path']=='/' else 'D',2:'C',3:'O',
                4:'H' if event['path']=='/handoff' else 'J',5:'R',6:'X'}[action]
            lane,_,blocked=codes[8*i+4:8*i+7]
            trace.append((lane,len(lanes[lane]),blocked))
            lanes[lane].append(op)
            next(tokens)
        check(len(trace)*8==len(codes) and next(tokens,None) is None)
        yield lanes,trace


def switches():
    plan,script=c.d.modules()
    for number in range(2):
        a,b=plan.build(H(('lab02-342-restart-'+str(number)).encode()))
        for row,private in zip(a['rows'],b['rows'],strict=True):
            if row['reserve'] or row['part']!=2:
                continue
            line=script.timeline(row,private)
            for x in line['executors']:
                message,=[m for m in line['messages'] if
                          m['slot']==x['slot'] and m['source']=='works' and m['turn']==1]
                changed=message['kind']=='work_start'
                check(changed or message['kind']=='work_continue')
                requests=x['requests']
                cut=next(i for i,v in enumerate(requests) if v['at_ms']>message['at_ms'])
                yield requests,cut,changed


def capture():
    check(not DEST.exists() and DEST.resolve().drive.upper()=='G:')
    pin=pins()
    model=f.fit(c.training())
    rows=[]
    restarts=[]
    traces=[]
    batches=[]
    def add(ops):
        batches.append(f.features(ops))
        return len(batches)-1
    for family,name,group in c.batches():
        rows.append((family,name,[add([op for op,_,_ in case]) for case,_ in group]))
    for lanes,trace in old_lines():
        traces.append(([add(ops) for ops in lanes],trace))
    for requests,cut,changed in switches():
        ops=[x['op'] for x in requests]
        restarts.append((add(ops),add(ops[cut:]),cut,changed))
    length=np.array([len(x) for x in batches])
    all_masks=[]
    model.n_jobs=4
    for i in range(0,len(batches),256):
        x=np.concatenate(batches[i:i+256])
        all_masks.append(f.masks(model.predict_proba(x)))
    masks=np.split(np.concatenate(all_masks),length.cumsum()[:-1])
    check(len(masks)==len(batches))
    # Verify a sequential call on a full non-empty line, before opening labels.
    model.n_jobs=1
    for i,z in enumerate(batches):
        if len(z)>=40:
            reader=f.Online(model)
            for h,entry in enumerate(z):
                check(reader.issue(f.OPS[int(entry[:8].argmax())])==masks[i][h])
            break
    out=[]
    for family,name,idx in rows:
        obs=[(masks[i][-1:] if family=='pair' else masks[i]).tobytes().hex() for i in idx]
        out.append((family,name,obs))
    r08=[]
    for idx,trace in traces:
        stream=bytearray()
        for lane,j,blocked in trace:
            y=int(masks[idx[lane]][j]) if lane else f.ALL
            stream.extend([y,f.ALL if blocked else y])
        r08.append(stream.hex())
    again=[]
    for i,j,cut,changed in restarts:
        prior=masks[i][cut:].tobytes().hex()
        reset=masks[j].tobytes().hex()
        again.append([prior,reset if changed else prior,reset])
    check(len(out)==3060 and len(r08)==12 and len(again)==1152 and pins()==pin)
    payload=dict(pins=pin,rows=out,r08=r08,again=again)
    with DEST.open('xb') as fh:
        fh.write(zlib.compress(json.dumps(payload,separators=(',',':'),sort_keys=True).encode(),9))
    print(H(DEST.read_bytes()),len(out),len(r08),len(again),sum(length))


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    capture()
