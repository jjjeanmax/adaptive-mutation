"""Issue five passive comparisons before consuming each current operation's outcome."""
from base64 import b64encode, b64decode
from collections import Counter
from hashlib import sha256
import zlib
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import online320f as on
from online320f import cap, check, c, digest, r, d, Change
import phase_request_deferred_link as alg
import reference_order146 as reference

DEST = HERE/'forecasts321.json'
VARIANTS = ('both','late25','late100','late250','wrong')
NAMES = ('U','C','P','O0','O')
BRANCHES = (('strict','off'), ('tied','off'), ('strict','clock'), ('tied','clock'),
            ('strict','journal'), ('tied','journal'), ('journal','off'), ('journal','journal'))


def pins():
    check(digest(on.e.e.DEST)==on.e.SEAL)
    return {**on.e.e.pins(), **{f.name:digest(f) for f in (HERE/'PLAN321.md',
        Path(__file__),Path(alg.__file__),Path(on.module.__file__),on.e.e.DEST)}}


def events(masked, i, variant):
    """Emit callbacks from the visible prefix. Ordinals are local to the service journal."""
    evidence, views, _, _, _, change = d.inputs(masked,i)
    stream = masked['events']
    check(all(d.p.stamp(x)<=d.p.stamp(y) for x,y in zip(stream,stream[1:])))
    positions = {x['request_id']:j for j,x in enumerate(stream) if x['source']=='auth'}
    visible = ((j,x) for j,x in enumerate(stream) if d.p.direct(x))
    secondary = r.evidence(evidence,variant)
    nxt = next(secondary,None)
    primary = iter(cap.base.f.t.notes(masked['clients'],0,'both'))
    ticket = next(primary,None)
    previous = iter(cap.remote(masked,i,'clean'))
    mutation = Change(change[0],*change[1]) if change else None
    observed = set()
    for (j,x),(t,site,key) in zip(visible,views,strict=True):
        at,q,*_ = next(previous)
        check(at==t and q.before==key)
        batch = []
        while nxt is not None and nxt[0]<at:
            m = nxt[1]
            pos = positions[m.token] if type(m) is d.Authorization else None
            check(pos is None or pos<j)
            batch.append((m,pos))
            nxt = next(secondary,None)
        while ticket is not None and ticket.received<at:
            if ticket.token in observed:
                batch.append((ticket,None))
            ticket = next(primary,None)
        if mutation and mutation.received<at:
            batch.append((mutation,None))
            mutation = None
        yield batch,at,site,q,d.a.old.c.subtype(x['path']),j
        yield next(previous)
        observed.add(q.token)
    check(next(previous,None) is None)


def union(raw):
    a,b,u,v,x,y,o,p = raw
    return (a|b,u|v,x|y,o,p)


def run(root):
    origin = pins()
    reference.provenance(root)
    doc = json.loads(on.e.e.DEST.read_bytes())
    check(doc['pins']==on.e.e.pins())
    setup = cap.base.f.model()
    table = json.loads(d.a.old.c.MODEL.read_bytes())['tables']['kind']
    result = []
    counts = Counter()
    for i,(rec,cols) in enumerate(zip(cap.a.ARCH.m.source(root),doc['results'],strict=True)):
        masked = d.masked(rec)
        answers = {}
        for variant in VARIANTS:
            engines = [alg.DeferredLink(setup,table,order=order,late=mode)
                       for order,mode in BRANCHES]
            left,right = [c.prev.unpack(cols[f'{order}/{variant}']['unknown'])
                          for order in ('strict','ties')]
            source = events(masked,i,variant)
            column = []
            for j,(s,u) in enumerate(zip(left,right,strict=True)):
                batch,at,site,q,op,position = next(source)
                for message,pos in batch:
                    for m in engines:
                        m.register(message,position=pos)
                raw = tuple(m.issue(at,site,q,op,position=position) for m in engines)
                if raw[:2]!=(s[1],u[1]):
                    raise ValueError(('baseline disagreement',i,j,variant))
                if variant=='wrong':
                    check(len(set(raw))==1)
                column.append(raw)
                outcome = next(source)
                for m in engines:
                    m.close(*outcome)
            check(next(source,None) is None)
            for k,engine in enumerate(engines):
                counts[variant+f'/{k}/links'] += engine.linked
                counts[variant+f'/{k}/late'] += engine.delayed
            raw = bytes(x for row in column for x in row)
            answers[variant] = (len(column),b64encode(zlib.compress(raw,9)).decode('ascii'),
                                sha256(raw).hexdigest())
        result.append(answers)
    check(len(result)==12 and origin==pins())
    return dict(pins=origin,branches=BRANCHES,variants=VARIANTS,results=result,counts=counts)


def decode(item):
    n,code,pin = item
    raw = zlib.decompress(b64decode(code,validate=True))
    check(len(raw)==n*len(BRANCHES) and sha256(raw).hexdigest()==pin and 1<=min(raw)<=max(raw)<=63)
    yield from zip(*[iter(raw)]*len(BRANCHES),strict=True)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
