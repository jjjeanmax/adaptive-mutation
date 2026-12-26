"""Freeze the grouped evidence alternatives. No phase references."""
from pathlib import Path
import sys
import predict202 as p
from predict202 import LAB, check, c, digest, HERE, m, save, flags, Intake, Query, Link, Hint
from phase_request_read_groups import GroupHistory

NAMES = ('base','one','two','recent_two','no_codes','always')
PREFIX = {'original':(), 'error':('e',), 'post':('p',), 'double':('e','e'),
          'both':('p','p'), 'together':('ee',), 'mixed':('p','e')}
TRIALS = (*PREFIX, *(key+'_new' for key in PREFIX if key!='original'))


def pins():
    paths = (Path(__file__), HERE/'PLAN202B.md', LAB/'phase_request_read_groups.py')
    return dict(parent=p.pins(), **{x.name:digest(x) for x in paths})


def observe(raw):
    full, methods = GroupHistory(), GroupHistory()
    out = [None]*len(raw)
    for t,batch in c.r.batches(raw):
        fields = tuple(field for _,field,_ in batch)
        a,b = (h.begin(t,fields,complete=True) for h in (full,methods))
        for (j,_,_),x,y in zip(batch,a,b,strict=True):
            check(out[j] is None and x.posts==y.batches==y.posts<=x.batches)
            out[j] = flags(x)
        links = tuple(l for _,_,l in batch)
        status = {x.query.request:raw[j][2][1] for j,x,_ in batch}
        check(full.close(links,status,verified=True) and methods.close(links,{},verified=True))
    check(None not in out)
    return out


def replay(models,seq,hidden,name):
    def reset(version):
        table,prefix,weights = models
        return m.live.TaskObserver(version,table,prefix,*weights,m.p.LIMITS), GroupHistory()

    def group(t,work,loss=False):
        fields = tuple(Hint(w.request,w.session,method,w.service) if loss else
                       Intake(Query(w.request,w.session,w.resource,method),w.service)
                       for w,method,_ in work)
        before = guard.begin(t,fields,complete=True)
        choices = owner.begin(t,fields,complete=True)
        replies = {}
        for (w,_,_),v in zip(work,choices,strict=True):
            q = v.question
            if q:
                replies[w.request] = m.p.Answer(q,w.resource in q.members,t+1)
        estimates = owner.issue(t+2,replies,trusted=True)
        results = [(r.candidate,flags(f)) for r,f in zip(estimates,before,strict=True)]
        links = tuple(Link(w.request,w.session) for w,_,_ in work)
        status = {w.request:code for w,_,code in work}
        check(owner.close(links,t+3,status,verified=True) and guard.close(links,status,verified=True))
        return results

    extra = int(name.endswith('_new'))
    w = m.Work(*seq[0][0])
    scope = w[:3]
    owner,guard = reset(scope)
    prefix = PREFIX[name.removesuffix('_new')]
    for j,kinds in enumerate(prefix):
        work = []
        for pos,kind in enumerate(kinds):
            other = w._replace(request=f'p{j}_{pos}',resource=4+j+pos,
                               service=1-w.service if name.startswith('mixed') and j==0 else w.service)
            work.append((other,'POST',200) if kind=='p' else (other,'GET',500))
        group(seq[0][3][0][0]-(len(prefix)-j)*1_000_000,work)
    out = []
    for key,_,_,run in seq:
        w = m.Work(*key)._replace(version=key[2]+extra)
        if scope!=w[:3]:
            scope = w[:3]
            owner,guard = reset(scope)
        row, = group(run[0][0],[(w,'GET',200)],hidden)
        out.append(row)
    return out


def freeze(folder,root):
    stamp = pins()
    records = {}
    for part,key,_,raw,modes in p.archives_with_forecasts(folder,root):
        marks = observe(raw)
        selected = [(j,flag) for j,flag in enumerate(marks)
                    if any(2 in v[j] for v in modes.values())]
        records[key] = [len(raw),selected]
    print('archives',len(records),flush=True)
    data = c.read('live201')
    models = m.engine()
    check(data['pins']==m.pins())
    ordinary = {name:[] for name in TRIALS}
    for (_,_,hidden,_,_),seq in zip(m.design(),data['records'],strict=True):
        for name in TRIALS:
            ordinary[name].append(replay(models,seq,bool(hidden),name))
    check(pins()==stamp)
    return dict(pins=stamp,records=records,ordinary=ordinary,names=NAMES)


if __name__ == '__main__':
    save('sealed202b',freeze(*map(Path,sys.argv[1:3])),sys.argv[3:])
