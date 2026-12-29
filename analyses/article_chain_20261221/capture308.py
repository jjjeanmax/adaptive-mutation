"""Lock output codes and measured elapsed times before scoring against the archive."""
from hashlib import sha256
from pathlib import Path
import json
import struct
import subprocess
import sys
import time
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs308 as x
import numeric308 as n

WIRE = struct.Struct('<qiiiqq')
OUT = struct.Struct('<BBHH')
FMT = struct.Struct('<QBBHH')
FILES = ['inputs308.py','capture308.py','numeric308.py','dispatch308.c','trained308.json',
         'PLAN308.md','score308.py','../../experiments/article2-attack-state-lab-v02/phase_lane_dispatch.py']


def path(part,mode):
    return x.HERE/f'{part}_{mode}308.z'


def wire(r,mode):
    # Drop reference identifiers. Only the current method is present at entry.
    for e,_ in x.queries(r,mode):
        yield WIRE.pack(*e)


def serve():
    models = n.load()
    read, write, flush = sys.stdin.buffer.read, sys.stdout.buffer.write, sys.stdout.buffer.flush
    write(bytes.fromhex(x.sha(x.WEIGHTS)))
    flush()
    while data:=read(WIRE.size):
        e = WIRE.unpack(data)
        t,slot,k,m,start,aux = e
        if slot == -1:
            early, late = [x.Dispatch(),x.Dispatch()], [x.Dispatch(),x.Dispatch()]
            ans = (6,6,0,0)
        else:
            a = x.step(early,e)
            b = x.step(late,(t,slot,k,m,start,0) if k==1 else e)
            if k==2:
                ans = (6,6,0,0)
            else:
                u,pa = models[k].predict(a)
                v,pb = models[k].predict(b) if a!=b else (u,pa)
                ans = (u,v,pa,pb)
        write(OUT.pack(*ans))
        flush()


def capture(root,part,mode):
    f = path(part,mode)
    x.check(not f.exists())
    raw = bytearray()
    inputs = sha256()
    rows = x.corpus(root,part)
    x.check(len(rows)==x.N[part][0])
    cmd = [sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker']
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as w:
        try:
            x.check(w.stdout.read(32).hex()==x.sha(x.WEIGHTS))
            for r in rows:
                w.stdin.write(WIRE.pack(0,-1,0,0,0,0))
                w.stdin.flush()
                x.check(w.stdout.read(OUT.size)==OUT.pack(6,6,0,0))
                for e,_ in x.queries(r,mode):
                    start = time.perf_counter_ns()
                    buf = WIRE.pack(*e)
                    w.stdin.write(buf)
                    w.stdin.flush()
                    answer = OUT.unpack(w.stdout.read(OUT.size))
                    spent = time.perf_counter_ns()-start
                    x.check(spent>0)
                    raw.extend(FMT.pack(spent,*answer))
                    inputs.update(buf)
        finally:
            w.stdin.close()
        x.check(w.wait(timeout=20)==0)
    with f.open('xb') as out:
        out.write(inputs.digest())
        out.write(zlib.compress(raw,6))
    print(f.name,x.sha(f),len(raw)//FMT.size,flush=True)


def seal():
    files = [x.HERE/name for name in FILES]
    files.extend(path(part,mode) for mode in x.MODES for part in ('test','r06'))
    x.save(x.HERE/'pins308.json',{f.name:x.sha(f) for f in files})


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        serve()
    elif sys.argv[1:]==['--seal']:
        seal()
    else:
        for part in sys.argv[3:]:
            capture(Path(sys.argv[1]),part,sys.argv[2])
