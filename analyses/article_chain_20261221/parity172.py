"""Verify every issued mask against both frozen series without phase labels."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys
import capture168t as original
import capture171t as prior
from capture168t import c, digest, check, HERE, save
from phase_request_schedule import Observer


def pins():
    paths = (Path(__file__), HERE/'PLAN172.md', HERE/'capture171t.py',
             c.model.LAB/'phase_request_schedule.py')
    return original.pins() | prior.pins() | {p.name:digest(p) for p in paths}


def observer():
    return Observer(*c.setup())


def emit(groups, lost, renamed=False):
    obs = observer()
    for tick, items in groups:
        batch = c.rename(items) if renamed else items
        calls = tuple(c.Missing(x.query.request, x.query.before) if i in lost else x
                      for i,x,_ in batch)
        values = obs.begin(tick+1234567 if renamed else tick, calls, complete=True)
        check(obs.valid and len(batch)==len(values))
        check(obs.finish(tuple(link for _,_,link in batch)))
        yield from (values[::-1] if renamed else values)


def replay(folder, root):
    one, two = original.forecasts(), prior.forecasts()
    sums, sizes, sources = {}, {}, pins()
    for part in ('r08b','test','r06'):
        source = c.model.b.m.source(root) if part=='r08b' else c.model.partition(folder,part)
        counts = Counter()
        for i,rec in enumerate(source):
            if part=='r08b':
                raw, unbound = c.model.b.m.incoming(rec), 0
            else:
                raw, _, unbound = c.model.w.p.assigned(rec)
            key = f'{part}/{i}'
            n, ref = one['entries'].pop(key)
            m, prev = two['entries'].pop(key)
            check(n==m==unbound)
            groups = c.r.batches(raw)
            counts.update(runs=1,requests=len(raw),unbound=unbound)
            for case in c.MODES:
                lost = {j for j,b in enumerate(c.r.losses(len(raw),case,i)) if b}
                check(len(lost)==ref[case][0]==prev[case][0])
                columns = c.recover(ref[case][1:],3)
                check(columns[2]==prior.masks(prev[case][1:])[1])
                expected = list(zip(*columns,strict=True))
                actual = list(emit(groups,lost))
                check(len(actual)==len(raw) and actual==expected)
                if part=='r08b':
                    check(list(emit(groups,lost,True))==actual)
                sums[key+'/'+case] = sha256(bytes(b for row in actual for b in row)).hexdigest()
                counts.update(positions=len(actual))
        sizes[part] = counts
        print(part, counts, flush=True)
    check(not one['entries'] and not two['entries'] and len(sums)==792 and pins()==sources)
    return dict(pins=sources, base=original.PIN, comparison=prior.PIN, sizes=sizes, sums=sums)


if __name__ == '__main__':
    save('parity172',replay(*map(Path,sys.argv[1:3])),sys.argv[3:])
