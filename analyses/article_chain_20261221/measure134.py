"""Forward-only passive series age replay, reusing sealed sensor streams."""
from hashlib import sha256
from pathlib import Path
import sys
import time

import calibrate133b as c
import measure133 as old
import measure133b as val
from measure133 import a,z,sha,pack,require,encode,decode,SHIFT,HERE
from phase_run_age import AgeMonitor,MAX_GAP,RULES,STEP

SIZES={'r05':(36,480),**a.SIZES}
FILES=('measure134.py','PLAN134.md','calibrate133b.py',*val.FILES,
       '../../experiments/article2-attack-state-lab-v02/phase_run_age.py')
NAMES=(*a.RULES[:4],*RULES)


def lengths(codes,groups):
    last=6
    for i,code in enumerate(codes):
        if code==6:
            continue
        if code!=last or i-seen>MAX_GAP:
            if last!=6 and seen-first>=9:
                groups[last].append(seen-first+1)
            first=i
        last=code
        seen=i


def limits():
    groups=[[] for _ in range(6)]
    for mode,digest in c.VALIDATION.items():
        stem=val.name(mode,'validation')
        require(sha(HERE/(stem+'.json'))==digest,'validation seal')
        doc=z.read(stem)
        require(len(doc['runs'])==36 and doc['meta']==val.pins(mode,'validation'),'partition')
        for entry in doc['runs']:
            lengths([r[0] for r in decode(entry[1])],groups)
    require(all(groups),'no completed series')
    return [sorted(g)[(len(g)-1)//5]*STEP for g in groups],[len(g) for g in groups]


def pins(archive,mode):
    require(archive in SIZES and mode in c.MODES,'unknown conditions')
    if archive=='r05':
        prior=z.read('testpins133b')[mode]
        require(sha(HERE/(val.name(mode,'test')+'.json'))==prior,'test seal')
    else:
        prior=old.pins(archive,mode)['previous']
    times,n=limits()
    return dict(archive=archive,mode=mode,prior=prior,calibration=c.VALIDATION,
                limits=times,counts=n,offset=SHIFT,rules=list(NAMES),
                files={x:sha(HERE/x) for x in FILES})


def inputs(folder,archive,mode):
    if archive=='r05':
        data=z.read(val.name(mode,'test'))
        require(data['meta']==val.pins(mode,'test'),'test metadata')
        gate=val.RestoreGate(frozenset(data['meta']['eligible']))
        for stream,item in zip(val.inputs(folder,mode,'test'),data['runs'],strict=True):
            rows,costs=val.restore(item,stream,gate)
            yield stream,[[r[0]] for r in rows],costs
    else:
        for stream,rows,costs in old.inputs(folder,archive,mode):
            yield stream,[r[:4] for r in rows],costs


def one(limits,data,base):
    reader=AgeMonitor(tuple(limits))
    last=-1
    digest=sha256()
    out=[]
    elapsed=[]
    for msg,oldrow in zip(a.messages(data,SHIFT),base,strict=True):
        start=time.perf_counter_ns()
        payload=pack([msg,oldrow[-1]])
        (row,frame),strict=z.parse(payload)
        for e in row['events']:
            last=max(last,round(e['occurred_s']*1e9))
        available=all(row['sources'].values())
        recent=last>=0 and last>=row['tick']*STEP-200000000
        values=reader.step(row['tick'],frame,strict,available=available,recent=recent)
        reply=pack([row['session'],row['task'],row['tick'],*values])
        got=z.parse(reply)
        require(got[:3]==[row['session'],row['task'],row['tick']],'binding')
        elapsed.append(time.perf_counter_ns()-start)
        out.append(got[3:])
        digest.update(payload)
        digest.update(reply)
    require(reader.valid,'bad snapshot')
    raw=[digest.hexdigest(),encode(out),encode(elapsed)]
    return [*raw,sha256(pack(raw)).hexdigest()]


def restore(entry,data,base,costs):
    require(sha256(pack(entry[:3])).hexdigest()==entry[3],'damaged tape')
    rows=decode(entry[1])
    times=decode(entry[2])
    digest=sha256()
    merged=[]
    for msg,y,v,dt in zip(a.messages(data,SHIFT),base,rows,times,strict=True):
        require(type(dt) is int and dt>0 and len(v)==5 and
                all(type(q) is int and q in range(7) for q in v),'code')
        header=msg[0]
        digest.update(pack([msg,y[-1]]))
        digest.update(pack([header['session'],header['task'],header['tick'],*v]))
        merged.append(y+v)
    require(digest.hexdigest()==entry[0],'message seal')
    return merged,[x+y for x,y in zip(costs,times,strict=True)]


def measure(folder,archive,mode,write):
    path=HERE/(archive+'_'+mode+'134_trace.json')
    meta=pins(archive,mode)
    before=None if write else z.read(path.stem)
    n=SIZES[archive][0]
    require(not write or not path.exists(),'existing file')
    require(write or (before['meta']==meta and len(before['runs'])==n),'tape')
    out=[]
    for data,codes,costs in inputs(folder,archive,mode):
        raw=one(meta['limits'],data,codes)
        if not write:
            saved=before['runs'][len(out)]
            restore(saved,data,codes,costs)
            require(saved[:2]==raw[:2],'prediction drift')
        out.append(raw)
    require(len(out)==n and pins(archive,mode)==meta,'clock drift')
    if write:
        with path.open('xb') as f:
            f.write(pack(dict(meta=meta,runs=out)))
    print(path.name,sha(path),flush=True)


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    require(flags in ([],['--write']),'flags')
    for archive in SIZES:
        measure(Path(folder),archive,mode,bool(flags))
