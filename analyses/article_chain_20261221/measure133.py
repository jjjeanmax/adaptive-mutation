"""Forward-only passive extension of the two frozen lead10 streams. No label join."""
import json
from hashlib import sha256
from pathlib import Path
import sys
import time
import fit133 as fit
from measure132 import SIZES,HERE,OFFSETS,z,m,sha,pack,require,encode,decode,messages,unpack
import measure132 as a
import r04control132 as fixed
from phase_episode_age import Episode,MODES,GapModel

WEIGHT='952d4667778e21fe691495b614e52e42e1bca0b5e07313590a8918a9798957d5'
RULES=(*a.RULES[:4],*MODES)
SHIFT=OFFSETS[1]


def source(archive,mode):
    require(archive in SIZES and mode in m.MODES,'archive')
    return fixed.STEM if (archive,mode)==('r04','bursts') else archive+'_'+mode+'132_trace'


def pins(archive,mode):
    path=source(archive,mode)
    before=z.read('pins132')[path+'.json']
    require(sha(HERE/(path+'.json'))==before and sha(fit.DEST)==WEIGHT,'baseline changed')
    return dict(archive=archive,mode=mode,previous=before,weights=WEIGHT,algorithms=list(RULES),
                files={x:sha(HERE/x) for x in ('measure133.py','r04control132.py',*fit.FILES)})


def inputs(folder,archive,mode):
    name=source(archive,mode)
    old=z.read(name)
    corrected=name==fixed.STEM
    require(old['meta']==(fixed.pins() if corrected else a.pins(archive,mode)),'source drift')
    stream=fixed.inputs(folder) if corrected else a.inputs(folder,archive,mode)
    for data,prior in zip(stream,old['runs'],strict=True):
        codes,costs=unpack(prior[1],data,SHIFT)
        yield data,codes,costs


def one(head,data,codes):
    reader=Episode(head)
    digest=sha256()
    out=[]
    elapsed=[]
    for msg,old in zip(messages(data,SHIFT),codes,strict=True):
        start=time.perf_counter_ns()
        payload=pack([msg,old[3]])
        (row,frame),strict=z.parse(payload)
        decisions=reader.step(row['tick'],row['events'],frame,strict)
        reply=pack([row['session'],row['task'],row['tick'],*decisions])
        values=z.parse(reply)
        require(values[:3]==[row['session'],row['task'],row['tick']],'scope')
        elapsed.append(time.perf_counter_ns()-start)
        out.append(values[3:])
        digest.update(payload)
        digest.update(reply)
    require(reader.pattern.valid,'invalid history')
    raw=[digest.hexdigest(),encode(out),encode(elapsed)]
    return [*raw,sha256(pack(raw)).hexdigest()]


def restore(entry,data,codes,costs):
    require(sha256(pack(entry[:3])).hexdigest()==entry[3],'trace integrity')
    rows=decode(entry[1])
    times=decode(entry[2])
    digest=sha256()
    combined=[]
    for msg,old,v,t in zip(messages(data,SHIFT),codes,rows,times,strict=True):
        require(type(t) is int and t>0 and len(v)==3 and
                all(type(k) is int and k in range(7) for k in v),'extension')
        require(v[0] in (old[3],6) and (old[3]==6 or v[1]==old[3]) and
                v[2]==(v[1] if old[3]==6 else v[0]),'comparison')
        header=msg[0]
        digest.update(pack([msg,old[3]]))
        digest.update(pack([header['session'],header['task'],header['tick'],*v]))
        combined.append(old[:4]+v)
    require(digest.hexdigest()==entry[0],'input or output changed')
    return combined,[x+y for x,y in zip(costs,times,strict=True)]


def measure(folder,archive,mode,write):
    path=HERE/(archive+'_'+mode+'133_trace.json')
    meta=pins(archive,mode)
    model=json.loads(fit.DEST.read_bytes())
    require(model['files']==fit.pins(),'model source')
    head=GapModel(model['weights'])
    before=None if write else z.read(path.stem)
    n=SIZES[archive][0]
    require(not write or not path.exists(),'existing file')
    require(write or (before['meta']==meta and len(before['runs'])==n),'tape')
    out=[]
    for data,codes,costs in inputs(folder,archive,mode):
        raw=one(head,data,codes)
        if not write:
            saved=before['runs'][len(out)]
            restore(saved,data,codes,costs)
            require(saved[:2]==raw[:2],'prediction drift')
        out.append(raw)
        if len(out)%72==0:
            print(archive,mode,len(out),flush=True)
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
