"""Preserve original order and publish predictions without role or interval inputs."""
from pathlib import Path
import sys
import score141 as s
import request141 as f
from request141 import p, read, save, digest, check, HERE, LAB
from phase_request_transition import Transition, ServiceCall


def stream(rows,support,base,source):
    check(source in ('both','wrong','lost'))
    model = Transition()
    index = {x[0]:x[2][0] for _,x,_ in rows}
    answers = iter(base)
    for tick,batch in f.groups(rows):
        group = []
        for call in batch:
            q = call.query
            orig = next(answers)
            yield [model.refine(tick,q,orig,n) for n in (2,12)]
            k = (q.request,q.before if source!='wrong' else None,call.after,index[q.request])
            evidence = support.get(k,(None,None)) if source!='lost' else (None,None)
            group.append(ServiceCall(q,call.after,*evidence))
        model.commit(tick,tuple(group))
        check(model.valid)
    check(next(answers,None) is None)


def datasets(root):
    p.provenance(root)
    _,aux = s.sealed()
    partial = s.b.tape()
    for i,run in enumerate(p.m.source(root)):
        rows = p.m.incoming(run)
        support = {k:(src,status) for k,src,status in s.a.support(run['events'])}
        for mode in ('clean',*s.a.MODES):
            union = [r[0] for r in partial[f'r08b/{i}'][mode]]
            for source in ('both','wrong','lost'):
                base = aux[f'{mode}/both/{i}'] if mode!='clean' and source=='both' else union
                tape = list(stream(rows,support,base,source))
                if source!='both':
                    check(tape==[[v,v] for v in union])
                yield f'{mode}/{source}/{i}',tape


def pins():
    return {f.name:digest(f) for f in (Path(__file__),HERE/'PLAN141B.md',HERE/'aux141.json',
            HERE/'recover141.py',LAB/'phase_request_transition.py',HERE/'trace140b.json')}


def collect(root):
    outputs = dict(datasets(root))
    return dict(pins=pins(),tape=p.coded(outputs),sha256=p.sha256(p.pack(outputs)).hexdigest())


if __name__=='__main__':
    save('transitions141',collect(Path(sys.argv[1])),sys.argv[2:])
