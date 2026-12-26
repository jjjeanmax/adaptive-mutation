"""Cross-archive parity and passive projections. No decision-time claim."""
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import sys
import capture177 as run
from capture177 import HERE,c,check,digest,save,Sensor,Indexed,PROJECT
import score176 as prior
import shift176 as shifts


SHIFT = '1ac91b5544a0de9b9ea69fce59d1b1bce889e0503c335c66349ca630b16276c0'


def pins():
    paths = (Path(__file__),HERE/'PLAN177X.md')
    return run.pins() | shifts.pins() | {v.name:digest(v) for v in paths}


def replay(groups,lost,*,both):
    streams = (Indexed(),Sensor()) if both else (Indexed(),)
    tape = []
    for t,batch in groups:
        wire = tuple(c.Missing(x.query.request,x.query.before) if j in lost else x
                     for j,x,_ in batch)
        links = tuple(link for _,_,link in batch)
        answers = []
        for obs in streams:
            obs.batch = tuple(x for _,x,_ in batch)
            answers.append(obs.begin(t,wire,complete=True))
            check(obs.valid and len(answers[-1])==len(wire))
            check(obs.finish(links))
        check(answers[0]==answers[-1] and [j for j,_,_ in batch]==list(range(len(tape),len(tape)+len(wire))))
        tape.extend(answers[0])
    return tape


def compare_shift(raw,width,offset,trace):
    lost = shifts.hidden(len(raw),width,offset)
    base,both,_,repeat = c.recover(trace,4)
    tape = replay(c.r.batches(raw),lost,both=False)
    check(tape==list(zip(base,both,repeat,strict=True)))
    return len(tape)


def compare(raw,i,prev):
    groups = c.r.batches(raw)
    output = {}
    for mode in c.MODES:
        n,*trace = prev[mode]
        lost = {j for j,v in enumerate(c.r.losses(len(raw),mode,i)) if v}
        check(len(lost)==n)
        expected = dict(prior.views(trace,lost))
        tape = replay(groups,lost,both=True)
        a,b,r = zip(*tape,strict=True)
        check(a==expected['base'] and b==expected['both'] and len(a)==len(raw))
        check(all((j in lost and y in (63,z)) or z==y==x for j,(x,y,z) in enumerate(tape)))
        output[mode] = [n,*c.model.stored(tape)]
    return output


def capture(folder,root,outside):
    manifest,parent = pins(),prior.forecasts()
    check(digest(HERE/'shifts176.json')==SHIFT)
    known = c.read('shifts176')
    check(known['pins']==shifts.pins() and tuple(known['names'])==shifts.NAMES)
    entries,extras,counts = {},defaultdict(list),{}
    with ProcessPoolExecutor(max_workers=6) as pool:
        jobs = []
        for i,rec in enumerate(c.model.b.m.source(root)):
            raw = c.model.b.m.incoming(rec)
            for w in shifts.WIDTHS:
                for offset in range(10*w):
                    name = f'{i}/{w}/{offset}'
                    jobs.append((name,pool.submit(compare_shift,raw,w,offset,known['entries'].pop(name))))
        counts = {name:f.result() for name,f in jobs}
        check(not known['entries'] and len(counts)==720 and sum(counts.values())==60*6088)
        print('shift parity',sum(counts.values()),flush=True)
        for part in ('test','r06'):
            jobs = []
            for i,rec in enumerate(c.model.partition(folder,part)):
                raw,_,missing = c.model.w.p.assigned(rec)
                name = f'{part}/{i}'
                n,prev = parent['entries'].pop(name)
                check(n==missing)
                jobs.append((name,n,pool.submit(compare,raw,i,prev)))
            for name,n,f in jobs:
                entries[name] = [n,f.result()]
            print(part,len(jobs),flush=True)
        for part,seq in c.model.controls(outside):
            i = len(extras[part])
            prev = parent['external'][part][i]
            extras[part].append(pool.submit(compare,c.model.external(seq),i,prev))
        extra = {part:[f.result() for f in jobs] for part,jobs in extras.items()}
    check(set(parent['entries'])=={f'r08b/{i}' for i in range(12)} and len(entries)==252)
    check({k:len(v) for k,v in extra.items()}=={k:len(v) for k,v in parent['external'].items()})
    check(manifest==pins())
    return dict(pins=manifest,source=prior.PIN,shift=SHIFT,shift_counts=counts,names=PROJECT,
                entries=entries,external=extra)


if __name__=='__main__':
    save('crosssealed177',capture(*map(Path,sys.argv[1:4])),sys.argv[4:])
