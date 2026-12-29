"""Negative controls at the full grouped output, not just the feature (PLAN298B)."""
from collections import Counter
from itertools import combinations, product
from pathlib import Path
import sys
import study295d as d
from study295d import cap, check, HERE
from phase_request_outcome_history import Note

DEST = HERE/'controls298b.json'
MODES = ('exact','opened','missing')
TYPES = (d.CATALOG,*d.TYPES)


def cases():
    for slots, kinds, step in product(combinations(range(5), 2), product(TYPES,repeat=2),d.STEPS):
        yield ''.join('B' if j in slots else 'A' for j in range(5)),kinds,step


def observations(mode, order, kinds, step, reverse=False):
    if mode=='exact':
        src = d.ordinary(order,kinds,step,reverse)
        for row in src:
            yield *row, None, None, ()
            yield *next(src), None, False
        return
    check(mode in ('opened','missing'))
    keys = dict(zip('AB','xy' if reverse else 'yx'))
    # Logical events at a single front end. No data are transmitted.
    prefix = [('A',cap.OPEN,False),('B',cap.OPEN,False),
              ('B',d.FORWARD,False),('B',d.FORWARD,True)]
    suffix = []
    b = iter(kinds)
    for lane in order:
        typ = d.CATALOG if lane=='A' else next(b)
        suffix.append((lane,typ,typ==d.READ_REMOTE))
    receipts = notes = ()
    for i,(lane,typ,joined) in enumerate(prefix+suffix):
        at = (1+i)*step
        method = 'POST' if typ in (cap.OPEN,d.FORWARD) else 'GET'
        before = keys[lane]
        token = str(i)
        call = d.Call(token,before,method,0,typ)
        yield at,call,receipts,None,None,notes
        auth = typ==cap.OPEN
        after = 'linked'+before if auth else before
        keys[lane] = after
        size = {cap.OPEN:47,d.CATALOG:73,d.FORWARD:47 if joined else 50,
                d.READ_REMOTE:1212}[typ]
        yield d.Result(token,after,200,joined), True if auth else None, size, auth
        if mode=='opened':
            receipts = (d.Seen(token,after,at+1),)
            notes = (Note(token,before,after,at+1,at+1,True),)


def issued(stream, setup):
    # This is the first column of capture294.replay, before optional refinements.
    obs = cap.base.ScopedExchange(*setup)
    proofs = {}
    for at,call,receipts,notice,change,batch in stream:
        answer = obs.chain(at,call,receipts,notes=batch,notice=notice,change=change,
                           proof=proofs.get(call.before)).grouped
        check(not obs.broken and 0<answer<=63)
        yield answer
        result, bit, size, source = next(stream)
        ticket = obs.close(result,bit,size=size,access_source=source)
        check(not obs.broken)
        if result.after!=call.before:
            proofs.pop(call.before,None)
            proofs[result.after]=ticket


def decision(mode, case, setup):
    def feed(swap=False):
        return observations(mode,*case,reverse=swap)
    flags = tuple(d.observe(feed()))
    masks = tuple(issued(feed(),setup))
    check(masks == tuple(values[1] for _,values in cap.base.replay(feed(),setup)))
    check(flags==tuple(d.observe(feed(True))) and masks==tuple(issued(feed(True),setup)))
    if mode=='exact':
        check(flags==tuple(d.observe(d.ordinary(*case))))
    check(len(masks)==len(flags)==(5 if mode=='exact' else 9))
    return [(v,int(f),d.Q3 if v==d.AMBIGUOUS and f else v)
            for v,f in zip(masks[-5:],flags[-5:],strict=True)]


def collect():
    setup = cap.base.f.model()
    lab = cap.a.LAB
    sources = [Path(__file__),HERE/'PLAN298B.md',Path(d.__file__),Path(cap.__file__),
               Path(cap.base.__file__),HERE/'model222.json',HERE/'format262.json',
               HERE/'format261b.json',lab/'phase_request_scoped_exchange.py']
    pins = {p.name:cap.a.c.digest(p) for p in sources}
    rows = []
    for case in cases():
        order,ks,step = case
        record = [order,*ks,step]
        for mode in MODES:
            record.append(decision(mode,case,setup))
        rows.append(record)
    check(len(rows)==450 and sum(f for row in rows for v,f,w in row[4])==16)
    return dict(pins=pins,modes=MODES,rows=rows)


def count(items):
    ctr = Counter()
    seen, hits = Counter(), Counter()
    for v,f,w in items:
        ctr.update(n=1, flag=f, changed=int(w!=v),
                   prior_correct=int(v==1),prior_excluded=int(v&1==0),
                   prior_ambiguous_with_zero=int(v!=1 and v&1==1),
                   new_exclusions=int(v&1==1 and w&1==0),after_correct=int(w==1),
                   after_excluded=int(w&1==0))
        seen[str(v)] += 1
        if f:
            hits[str(v)] += 1
    return dict(ctr,masks=seen,hit_masks=hits)


def summary(record):
    result = {}
    for i,name in enumerate(MODES,4):
        rows = record['rows']
        result[name] = dict(last_A=count(r[i][r[0].rindex('A')] for r in rows),
                            all=count(x for r in rows for x in r[i]))
    return result


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    doc = collect()
    doc['result']=summary(doc)
    print(cap.verify_or_write(DEST,doc,len(sys.argv)>1))
    for k,v in doc['result'].items():
        print(k,v['last_A'])
