"""One local execution, four frozen estimates and their conditional variants."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import time
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture314c as old
from capture314c import c,p,x,check,PreviousAction
import fit315 as fit

OUT = struct.Struct('<8B4H')
NAMES = (*fit.ARMS,*(n+'_context' for n in fit.ARMS))


def pins():
    extra=('capture315.py','trained315.json','numeric308.py','dispatch308.c','pins314c.json',
           '../../experiments/article2-attack-state-lab-v02/phase_previous_action.py')
    return dict(fit.pins(),**{k:x.sha(p.HERE/k) for k in extra})


def seal():
    return sha256(json.dumps(pins(),sort_keys=True).encode()).digest()


def models():
    doc=json.loads(fit.TARGET.read_bytes())
    check(doc['files']==fit.pins())
    return [c.numeric308.Fast(doc['models'][name]['weights']) for name in fit.ARMS]


class Estimate:
    """Feature-only input at call admission. One instance per bound serial stream."""
    def __init__(self, models):
        self.models=models
        self.lanes=[fit.GapHistory(quantum_ns=q) for q in fit.QUANTA]
        self.context=[PreviousAction() for _ in models]

    def returned(self,t,s,status):
        for lane in self.lanes:
            lane.returned(t,s,status)
        for link in self.context:
            link.returned(t,s,status,bound=True)

    def call(self,t,m,retain,verify=False):
        features=[lane.enter(t,m,retain=retain) for lane in self.lanes]
        guesses=[model.predict(features[i//2],verify) for i,model in enumerate(self.models)]
        labels,conf=zip(*guesses)
        alt=[ctx.enter(t,m,code,retain=retain,bound=True)[2]
             for ctx,code in zip(self.context,labels,strict=True)]
        return OUT.pack(*labels,*alt,*conf)


def file(part,mode):
    return p.HERE/f'{part}_{mode}315.z'


def capture(rows,part,mode,trained):
    path=file(part,mode)
    check(not path.exists())
    raw,inputs=bytearray(),sha256()
    for r in rows:
        inputs.update(b'new')
        lines=[Estimate(trained),Estimate(trained)]
        receiver={}
        for e,j in p.wire(r,mode):
            start=time.perf_counter_ns()
            packet=c.WIRE.pack(*e)
            t,kind,slot,a,w,_=c.WIRE.unpack(packet)
            if kind:
                lines[slot].returned(t,a,w)
            else:
                answer=lines[slot].call(t,a,bool(w))
                receiver[slot]=OUT.unpack(answer)
            elapsed=time.perf_counter_ns()-start
            check(0<elapsed<2**32 and (j is None)==bool(kind))
            inputs.update(packet)
            raw.extend(c.LATENCY.pack(elapsed))
            if not kind:
                raw.extend(answer)
    check(inputs.digest()==old.file(part,mode).read_bytes()[32:64])
    with path.open('xb') as f:
        f.write(seal()+inputs.digest()+zlib.compress(raw,6))
    print(path.name,x.sha(path),flush=True)


def run(root):
    trained=models()
    result=pins()
    for part in ('test','r06'):
        rows=list(p.rows(root,part))
        for mode in x.MODES:
            capture(rows,part,mode,trained)
            path=file(part,mode)
            result[path.name]=x.sha(path)
    x.save(p.HERE/'pins315.json',result)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'])
    run(Path(sys.argv[1]))
