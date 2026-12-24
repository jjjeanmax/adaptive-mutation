"""Replay the scoped history checks without passing labels to the estimator."""
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score122 as q
import audit123
from measure122 import HERE, sha, pack, encode, require, z, m
from phase_rhythm import Rhythm, NAMES

CONTROL=('agree','renew','ten','fresh')
ALL=CONTROL+NAMES
FILES=('PLAN123.md','audit123.py','measure123.py','score122.py',
       '../../experiments/article2-attack-state-lab-v02/phase_rhythm.py',
       '../../experiments/article2-attack-state-lab-v02/phase_return_snapshot.py')


def pins(mode):
    source=mode+'122_trace.json'
    require(sha(HERE/source)==q.PINS[mode] and NAMES==audit123.RULES,'binding')
    return {f:sha(HERE/f) for f in (*FILES,source)}


def process(rule,ids,calls,messages):
    rows=[]
    elapsed=[]
    digest=sha256()
    for msg,call in zip(messages,calls['fresh'],strict=True):
        tick,_,frame,*_=msg
        start=time.perf_counter_ns()
        payload=pack([tick,frame,call[4],tick==480])
        values=rule.step(ids,*z.parse(payload))
        row=[values[k] for k in NAMES]
        reply=pack(row)
        require(z.parse(reply)==row,'unpack')
        elapsed.append(time.perf_counter_ns()-start)
        digest.update(payload)
        digest.update(reply)
        rows.append(row)
    require(ids not in rule.state,'stale state')
    saved=[digest.hexdigest(),encode(rows),encode(elapsed)]
    audit123.check(calls,messages,saved)
    return saved


def replay(root,mode,write):
    path=HERE/(mode+'123_trace.json')
    require(mode in m.MODES and not (write and path.exists()),'mode or path')
    info=dict(mode=mode,files=pins(mode),names=list(NAMES))
    stored=None if write else z.read(path.stem)
    require(write or all(stored[k]==v for k,v in info.items()) and len(stored['runs'])==216,'input')
    data,_=q.restore(root,mode)
    prepared=q.repeated(data,0)
    rule=Rhythm()
    out=[]
    for i,((r,calls,_),(same,_,_,messages,_)) in enumerate(zip(prepared,data,strict=True)):
        require(r is same,'order')
        row=process(rule,('scope',str(i)),calls,messages)
        if not write:
            saved=stored['runs'][i]
            require(saved[:2]==row[:2],'prediction drift')
            audit123.check(calls,messages,saved)
        out.append(row)
    require(len(out)==216 and not rule.state,'population')
    if write:
        with path.open('xb') as f:
            f.write(pack(dict(info,runs=out)))
    print(mode,sha(path))


if __name__=='__main__':
    root,mode,*flags=sys.argv[1:]
    require(flags in ([],['--write']),'flags')
    with localcontext() as ctx:
        ctx.prec=60
        replay(Path(root),mode,bool(flags))
