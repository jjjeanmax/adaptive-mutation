"""Cross-check all archived projections against the passive streaming implementation."""
from pathlib import Path
import sys
from collections import Counter
import capture173t as timing
from capture173 import check, digest, HERE, c, replay, MODES, recover, model, save


def confirm(folder,root):
    doc = timing.forecasts()
    counts = {}
    for part in ('r08b','test','r06'):
        counts[part] = row = Counter()
        source = model.b.m.source(root) if part=='r08b' else model.partition(folder,part)
        for i,rec in enumerate(source):
            if part=='r08b':
                raw,unbound = model.b.m.incoming(rec),0
            else:
                raw,_,unbound = model.w.p.assigned(rec)
            u,entries = doc['entries'].pop(f'{part}/{i}')
            check(u==unbound)
            groups = c.r.batches(raw)
            row.update(runs=1,requests=len(raw),unbound=u)
            for case in MODES:
                lost = {j for j,b in enumerate(c.r.losses(len(raw),case,i)) if b}
                n,*tape = entries[case]
                check(n==len(lost))
                expected = list(zip(*recover(tape,3),strict=True))
                actual = replay(groups,lost,renamed=True,prepared=False)
                check(len(expected)==len(raw) and expected==actual)
                row.update(positions=len(expected))
        print(part, row, flush=True)
    check(not doc['entries'] and sum(row['positions'] for row in counts.values())==597387)
    return dict(script=digest(Path(__file__)),sealed=timing.PIN,rows=counts)


if __name__=='__main__':
    save('direct173',confirm(*map(Path,sys.argv[1:3])),sys.argv[3:])
