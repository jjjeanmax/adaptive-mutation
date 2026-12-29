"""Replay both branches incrementally before disclosing the current result."""
from collections import Counter
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score320e as e
from score320e import cap, check, c, digest, r, d
from phase_request_streaming_union import Change, StreamingUnion
import phase_request_streaming_union as module

DEST = HERE/'online320f.json'


def run(root):
    check(digest(e.e.DEST)==e.SEAL)
    doc = json.loads(e.e.DEST.read_bytes())
    check(doc['pins']==e.e.pins())
    setup = cap.base.f.model()
    table = json.loads(d.a.old.c.MODEL.read_bytes())['tables']['kind']
    counts = Counter()
    for i,(rec,cols) in enumerate(zip(cap.a.ARCH.m.source(root),doc['results'],strict=True)):
        masked = d.masked(rec)
        evidence, views, _, _, _, change = d.inputs(masked,i)
        visible = [x for x in masked['events'] if d.p.direct(x)]
        for variant in ('both','late25','late100','late250','wrong'):
            estimator = StreamingUnion(setup,table)
            events = r.evidence(evidence,variant)
            nxt = next(events,None)
            primary = iter(cap.base.f.t.notes(masked['clients'],0,'both'))
            ticket = next(primary,None)
            previous = iter(cap.remote(masked,i,'clean'))
            mutation = Change(change[0],*change[1]) if change else None
            left,right = [c.prev.unpack(cols[f'{order}/{variant}']['unknown'])
                          for order in ('strict','ties')]
            for j,(x,(t,site,key),s,u) in enumerate(zip(visible,views,left,right,strict=True)):
                at,q,*_ = next(previous)
                check(at==t and q.before==key)
                while nxt is not None and nxt[0]<at:
                    estimator.register(nxt[1])
                    nxt = next(events,None)
                while ticket is not None and ticket.received<at:
                    if ticket.token in estimator.observed:
                        estimator.register(ticket)
                    ticket = next(primary,None)
                if mutation and mutation.received < at:
                    estimator.register(mutation)
                    mutation = None
                answer = estimator.issue(at,site,q,d.a.old.c.subtype(x['path']))
                if tuple(answer)!=(s[1],u[1]) or answer.possible != (s[1]|u[1]):
                    raise ValueError((i,variant,j,tuple(answer),s[1],u[1]))
                counts[variant]+=1
                estimator.close(*next(previous))
            check(next(previous,None) is None)
    return dict(code=digest(Path(__file__)),module=digest(Path(module.__file__)),
                capture=e.SEAL,verified=counts)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
