"""Count support in older corpora under retrospective lane assignment only."""
from collections import Counter
import sys
from pathlib import Path
import transfer262 as prior
from capture301 import cap, check, HERE
from fit299 import subtype
from phase_request_sequence_support import symbol
from phase_request_two_lines import GAP

DEST = HERE/'weaker301.json'


def inspect(rec,counts):
    prior.support(rec,counts)
    labels = prior.a.ARCH.p.targets(rec)
    steps = [[],[]]
    tally = set()
    sites = {}
    mutation = prior.routing.change(rec)
    reset = False
    for stamp,index,event in prior.a.ARCH.p.events(rec):
        if event['target']=='peer':
            continue
        lane,phase = labels[index]
        counts['n'] += 1
        site = sites.setdefault(event['target'],len(sites))
        at = round(stamp*1e9)
        if not reset and prior.routing.visible(mutation,sites,at):
            steps = [[],[]]
            reset = True
        if lane is None:
            counts['unresolved'] += 1
            steps = [[],[]]
            continue
        path = event['path']
        op = symbol(prior.handler(event['method'],path),subtype(path))
        buf = steps[lane]
        if buf and (buf[-1][1]!=site or not 0<at-buf[-1][0]<=GAP):
            buf.clear()
        text = ''.join(v[2] for v in buf)
        phase = phase if lane else 0
        if op in ('C','H','J','R'):
            for stage in ('HJ','OHJ','OCHJ','OCHJC','TOHJ','OHJC'):
                if not text.endswith(stage):
                    continue
                if stage.startswith('O') and text.endswith('T'+stage):
                    continue
                counts[stage] += 1
                tally.add(stage)
                counts[f'{stage}/q{phase}'] += 1
        # The signature above never sees the result of the current event.
        status = event['status']
        tag = 'T' if status==401 and op=='O' else op if status==200 else '-'
        buf.append((at,site,tag))
        del buf[:-6]
    for stage in tally:
        counts[stage+'/runs'] += 1


def report(folder):
    result = {}
    for part in prior.a.PARTS:
        rows = prior.a.source(folder,part)
        counts = Counter(runs=len(rows))
        for r in rows:
            inspect(r,counts)
        check(counts['n']==prior.a.N[part])
        result[part] = counts
        print(part,counts)
    return dict(results=result,pins=prior.version() | {Path(__file__).name:cap.a.c.digest(Path(__file__)),
                 'PLAN301C.md':cap.a.c.digest(HERE/'PLAN301C.md')},linked=False)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST,report(Path(sys.argv[1])),len(sys.argv)==3))
