"""Replay both classifiers with the same input and joint measured response time."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json
import time
import subprocess
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture306 as c
from inputs306 import HERE, check, sha, STEP, save, streams, records
import score306 as s

WEIGHTS = HERE/'trained306t.json'


def serve():
    data=json.loads(WEIGHTS.read_bytes())
    check(data['source']==c.p.ARCHIVES['r05'][1])
    check(all(sha(HERE/n)==v for n,v in data['files'].items()))
    models=[c.load()[1],c.GapModel(data['model'])]
    print(sha(WEIGHTS),flush=True)
    for line in sys.stdin.buffer:
        i,t,http,clients=json.loads(line)
        if t==4*STEP:
            state=c.p.Lanes()
            current=i
        check(current==i)
        x=state.update(t,http,clients)
        rows=[None if v is None else (v[1],v[1]) for v in x]
        sys.stdout.buffer.write(c.packet([i,t,*c.predict(models,rows)]))
        sys.stdout.buffer.flush()


def dst(part,mode):
    check(mode in ('both','burst') and part in c.SIZES)
    return HERE/f'{part}_{mode}306t.z'


def capture(root,part,mode):
    out=dst(part,mode)
    check(not out.exists())
    trace=bytearray()
    inputs=c.sha256()
    cmd=[sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker']
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as w:
        try:
            check(w.stdout.readline().decode().strip()==sha(WEIGHTS))
            rows=records(root,part)
            for i,(groups,_) in enumerate(streams(rows,mode)):
                for t,http,clients in groups:
                    start=time.perf_counter_ns()
                    buf=c.packet([i,t,http,clients])
                    w.stdin.write(buf)
                    w.stdin.flush()
                    answer=json.loads(w.stdout.readline())
                    lag=time.perf_counter_ns()-start
                    check(answer[:2]==[i,t] and lag>0)
                    trace.extend(c.FMT.pack(lag,*answer[2:]))
                    inputs.update(buf)
        finally:
            w.stdin.close()
        check(w.wait(timeout=30)==0)
    check(len(trace)==c.FMT.size*c.SIZES[part][0]*c.SIZES[part][1])
    with out.open('xb') as f:
        f.write(inputs.digest())
        f.write(zlib.compress(trace,9))
    print(out.name,sha(out),flush=True)


def score(root,part,mode):
    path=dst(part,mode)
    data=path.read_bytes()
    base=c.path(part,mode).read_bytes()
    check(base[:32]==data[:32])
    old=c.FMT.iter_unpack(zlib.decompress(base[32:]))
    raw=c.FMT.iter_unpack(zlib.decompress(data[32:]))
    cells,splits,pairs,confidence,times=(defaultdict(Counter) for _ in range(5))
    info=Counter()
    digest=c.sha256()
    rows=records(root,part)
    for r,(groups,slots) in zip(rows,streams(rows,mode),strict=True):
        stream=s.lanes(raw,groups,digest,info)
        for _,values in stream[1]:
            previous=next(old)[1:]
            check(values[:2]+values[4:6]==list(previous[2:4]+previous[6:8]))
        s.eval_run(r,stream,None,slots,cells,splits,pairs,confidence,times,info)
    check(next(raw,None) is None and next(old,None) is None and digest.digest()==data[:32])
    results={}
    for tag,name in (('base','returns'),('stretch','links')):
        def take(d):
            return {k.split('/',1)[1]:v for k,v in d.items() if k.startswith(name+'/')}
        group=take(cells)
        check(sum(x['n'] for x in group.values())==info['known'])
        results[tag]=dict(cells=group,passed=sum(map(s.enough,group.values())),
            splits=take(splits),pairs=take(pairs),confidence=take(confidence),times=take(times))
    a,b=results['base']['cells'],results['stretch']['cells']
    info['worse']=sum(b[k]['ok']<x['ok'] or b[k]['wrong']>x['wrong'] for k,x in a.items())
    print(path.name,[x['passed'] for x in results.values()],info['worse'],flush=True)
    save(path.with_suffix('.json'),dict(results=results,info=info,files={f.name:sha(f) for f in
        [path,c.path(part,mode),WEIGHTS,c.p.MODEL,HERE/'compare306t.py',HERE/'score306.py']}))


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        serve()
    else:
        check(sys.argv[1] in ('capture','score'))
        for part in ('r06','r04'):
            (capture if sys.argv[1]=='capture' else score)(Path(sys.argv[2]),part,sys.argv[3])
