"""Record r05 candidate proposals before joining reference intervals."""
from hashlib import sha256
import json
from pathlib import Path
import random
import sys
import time
from measure133 import a,fit,m,z,sha,pack,require,encode,decode,GapModel,Episode,WEIGHT,SHIFT,HERE
from phase_restore_gate import RestoreGate

FILES=('measure133b.py','PLAN133B.md','measure133.py',*fit.FILES,
       '../../experiments/article2-attack-state-lab-v02/phase_restore_gate.py')


def pins(mode,stage):
    require(mode in m.MODES and stage in ('validation','test'),'partition')
    require(sha(fit.DEST)==WEIGHT and json.loads(fit.DEST.read_bytes())['files']==fit.pins(),'model')
    roster=[]
    selection=None
    if stage=='test':
        import calibrate133b as c
        selection=sha(HERE/'selection133b.json')
        require(selection==c.SEAL,'unfrozen roster')
        roster=z.read('selection133b')['eligible']
    return dict(mode=mode,stage=stage,offset=SHIFT,model=WEIGHT,source=a.ARCHIVES['r05'][1],
                eligible=roster,selection=selection,files={p:sha(HERE/p) for p in FILES})


def inputs(folder,mode,stage):
    seed=1330000+100*('train','validation','test').index(stage)
    i=m.MODES.index(mode)
    drop,delay,aux=(random.Random(seed+20*i+k) for k in range(3))
    for pos,record in enumerate(fit.f.partition(folder,stage)):
        batches,_=m.server(record['events'],mode,drop,delay)
        require(len(batches)==477,'r05 grid')
        yield pos,batches,z.lanes(record),[[aux.random()<.1 for _ in range(2)] for _ in batches]


def one(worker,model,gate,data):
    digest=sha256()
    codes,costs=[],[]
    reader=Episode(model)
    for msg in a.messages(data,SHIFT):
        start=time.perf_counter_ns()
        wire=pack(msg)
        row,frame=z.parse(wire)
        response=worker.update([row,frame])
        a.check(response[3:])
        strict=response[6]
        support=reader.step(row['tick'],row['events'],frame,strict)[1]
        reply=pack(response[:3]+[strict,support,gate.apply(strict,support)])
        got=z.parse(reply)
        costs.append(time.perf_counter_ns()-start)
        require(got[:3]==[row['session'],row['task'],row['tick']],'binding')
        codes.append(got[3:])
        digest.update(wire)
        digest.update(reply)
    worker.closed()
    require(reader.pattern.valid,'invalid input')
    raw=[digest.hexdigest(),encode(codes),encode(costs)]
    return [*raw,sha256(pack(raw)).hexdigest()]


def restore(entry,data,gate):
    require(sha256(pack(entry[:3])).hexdigest()==entry[3],'clock seal')
    codes,costs=decode(entry[1]),decode(entry[2])
    digest=sha256()
    for msg,row,t in zip(a.messages(data,SHIFT),codes,costs,strict=True):
        strict,support,admitted=row
        require(type(t) is int and t>0 and type(admitted) is int and
                admitted==gate.apply(strict,support),'frozen decision')
        h=msg[0]
        digest.update(pack(msg))
        digest.update(pack([h['session'],h['task'],h['tick'],*row]))
    require(digest.hexdigest()==entry[0],'message seal')
    return codes,costs


def name(mode,stage):
    return 'r05_'+stage+'_'+mode+'133b_trace'


def measure(folder,mode,stage,write):
    path=HERE/(name(mode,stage)+'.json')
    meta=pins(mode,stage)
    gate=RestoreGate(frozenset(meta['eligible']))
    worker=a.Worker()
    model=GapModel(json.loads(fit.DEST.read_bytes())['weights'])
    old=None if write else z.read(path.stem)
    require(not write or not path.exists(),'existing file')
    require(write or (old['meta']==meta and len(old['runs'])==36),'source')
    out=[]
    for data in inputs(folder,mode,stage):
        entry=one(worker,model,gate,data)
        if not write:
            saved=old['runs'][len(out)]
            restore(saved,data,gate)
            require(saved[:2]==entry[:2],'prediction drift')
        out.append(entry)
    require(len(out)==36 and pins(mode,stage)==meta,'changed inputs')
    if write:
        with path.open('xb') as f:
            f.write(pack(dict(meta=meta,runs=out)))
    print(path.name,sha(path),flush=True)


if __name__=='__main__':
    folder,mode,stage,*flags=sys.argv[1:]
    require(flags in ([],['--write']),'flags')
    with fit.f.threadpool_limits(limits=1):
        measure(Path(folder),mode,stage,bool(flags))
