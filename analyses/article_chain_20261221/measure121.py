"""A causal passive decision for each supplied tick. Same replays and masks as 120."""
from hashlib import sha256
from pathlib import Path
import random
import sys
import time
from held121 import load,PIN
import fit121 as f
from fit121 import z,MODES,server,pack,HERE,sha,require
from phase_dual import Joint,NAMES,STEP,UNKNOWN
from phase_return_snapshot import Snapshot
from parallel109 import encode,decode

BASE=('agree','renew','ten')
ALL=(*BASE,*NAMES)
FILES=('measure121.py','held121.py','dual121_weights.json',*f.FILES)


def binding(mode):
    require(mode in MODES,'mode')
    return {path:sha(HERE/path) for path in (*FILES,mode+'120_snaptrace.json',
            mode+'120_snap.json',mode+'120_trace.json',mode+'120_result.json')}


def streams(root,mode):
    group,meta=z.checked(root,mode)
    clock=z.read(mode+'120_snaptrace')
    snap=z.read(mode+'120_snap')
    require(meta==z.read(mode+'120_result')['meta'] and len(group)==len(clock['runs'])==216
            and snap['trace']==sha(HERE/(mode+'120_snaptrace.json')) and
            clock['files']=={n:sha(HERE/n) for n in (*z.FILES,mode+'120_trace.json',mode+'120_result.json')},
            'previous clock')
    i=MODES.index(mode)
    drop,delay=random.Random(1192026+i),random.Random(1193026+i)
    digest=sha256()
    for (r,answers,raw),saved,loss in zip(group,clock['runs'],z.masks()):
        batches,_=server(r['events'],mode,drop,delay)
        digest.update(sha256(b''.join(pack(b) for b in batches)).digest())
        slots=z.lanes(r)
        prior=decode(saved[1])
        require(len(raw)==len(batches)==len(loss)==len(prior)==477,'ticks')
        messages=[]
        for j,(batch,row,mask) in enumerate(zip(batches,raw,loss,strict=True)):
            tick=j+4
            packet=f.snapshot(slots,tick*STEP,mask[0])
            renew=answers['renew'][j][4]
            ten=z.audit_row(packet,tick*STEP,10,renew,bool(row[6]))
            messages.append((tick,batch,packet,renew,ten,bool(row[6])))
        yield r,answers['agree'],messages,[[v[1]+cost,*v[2:]] for v,cost in zip(raw,prior,strict=True)]
    require(digest.hexdigest()==z.read(mode+'119_verify')['inputs_sha256'],'event schedule')


def predict(engine,ids,messages):
    control=Snapshot(f.DELAY)
    extra=[]
    codes=[]
    signs=sha256()
    for tick,batch,packet,renew,expected,observed in messages:
        final=tick==480
        status='observed' if observed else 'empty_window'
        ten=control.apply(ids,tick,packet,renew,status,final)
        require(ten==expected,'prior output')
        start=time.perf_counter_ns()
        payload=pack([batch,packet,ten,status])
        events,frame,q,src=z.parse(payload)
        choices,p=engine.step(ids,tick,events,frame,final,q,src)
        reply=pack([choices,p])
        require(z.parse(reply)[0]==choices,'delivery')
        extra.append(time.perf_counter_ns()-start)
        signs.update(payload)
        signs.update(reply)
        codes.append([choices[k] for k in NAMES])
    require(not engine.features.state and not control.entries,'release')
    return [signs.hexdigest(),encode(codes),encode(extra)]


def measure(root,mode,write):
    dest=HERE/(mode+'121_trace.json')
    require(not write or not dest.exists(),'trace already exists')
    old=None if write else z.read(mode+'121_trace')
    pins=binding(mode)
    require(write or old['files']==pins and len(old['runs'])==216,'code mismatch')
    engine=Joint(load())
    records=[]
    for i,(_,_,messages,_) in enumerate(streams(root,mode)):
        entry=predict(engine,('scope',str(i)),messages)
        if old is not None:
            require(entry[:2]==old['runs'][i][:2],'decision seal')
        records.append(entry)
        if len(records)%72==0:
            print(mode,len(records),flush=True)
    require(len(records)==216,'population')
    if write:
        with dest.open('xb') as f0:
            f0.write(pack(dict(files=pins,runs=records,mode=mode,weights=PIN)))
    print(sha(dest))


if __name__=='__main__':
    root,mode,*args=sys.argv[1:]
    require(args in ([],['--write']),'flags')
    measure(Path(root),mode,bool(args))
