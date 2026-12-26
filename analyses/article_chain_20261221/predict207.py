"""One pass over each projection. No labels or new phase assignments here."""
from collections import Counter
from pathlib import Path
import sys
import predict206 as p
from predict206 import c, check, digest, save, HERE, LAB, v, Completed
from phase_request_prior_shape import form
from phase_request_step import Options, Route, StepStream

FROZEN = '50c0d182e83e1be2cb01c364423308fa5c48db24c329e3d4ce79cfe1022fe360'
CASES = ('pair','no_bit','wrong_bit','no_code','shared','checked')
PARTS = ('r08b','test','r06')


def pins():
    paths = (HERE/'PLAN207.md',Path(__file__),LAB/'phase_request_step.py',
             LAB/'phase_request_prior_shape.py')
    check(digest(HERE/'sealed206.json')==FROZEN)
    return dict(parent=p.pins(),prior=FROZEN,**{x.name:digest(x) for x in paths})


def route(path):
    depth,number = form(path)
    return Route(path in ('/','/info'),depth>1 and bool(number))


def issue(stream,tick,observed,batch,flags,routes,case):
    fields = tuple(v.p.Hint(x.query.request,x.query.before,x.query.method,x.service)
                   if flags[j] else x for j,x,_ in batch)
    visible = {x.query.request:routes[j] for j,x,_ in batch if not flags[j]}
    choices = stream.begin(tick,observed,fields,complete=True,routes=visible)
    replies = {}
    for (_,x,_),choice in zip(batch,choices,strict=True):
        q = choice.question
        if q and case!='no_bit':
            yes = (x.query.resource in q.members)^(case=='wrong_bit')
            replies[q.hint.request] = v.m.p.Answer(q,yes,tick+1)
    out = stream.issue(tick+2,replies,trusted=True)
    check(stream.valid)
    return out


def columns(rows):
    return [v.m.p.coded(col) for col in zip(*rows,strict=True)]


def replay(models,data,flags,routes,case):
    raw,groups,times,receipts = data
    feed = p.Feed(models,flags,case)
    feed.stream = StepStream(v.m.p.SCOPE,*models)
    out = []
    for at,batch in groups:
        tick = at+10
        observed = times[batch[0][0]]
        check(all(times[j]==observed for j,_,_ in batch))
        feed.send_earlier(observed)
        out.extend(issue(feed.stream,tick,observed,batch,flags,routes,case))
        feed.finish(tick,batch,raw,receipts)
    check(len(raw)==len(out))
    return columns(out)


def legacy(run):
    # Old collections have no observable global task key. Their reconstructed
    # caller tracks are conditional, offline comparisons only. Split both
    # histories at every unattributed direct observation.
    a = v.p.archives
    raw = a.historical_inputs(run)
    cuts = set()
    ids = {int(x[1][0]) for x in raw}
    k = 0
    for _,i,e in a.p.events(run):
        if e['target']=='peer':
            continue
        if i not in ids:
            cuts.add(k)
        else:
            check(int(raw[k][1][0])==i)
            k += 1
    check(k==len(raw))
    return raw,cuts


def conditional(models,raw,groups,flags,routes,cuts):
    out = []
    for at,batch in groups:
        j = batch[0][0]
        if j==0 or j in cuts:
            stream = StepStream(v.m.p.SCOPE,*models)
            prior = ()
        for entry in prior:
            check(stream.receipt(entry,verified=True))
        tick = at+10
        out.extend(issue(stream,tick,at,batch,flags,routes,'pair'))
        # One recorded service status only. Duplicate here to exercise
        # identical computation under the explicit single-source assumption.
        codes = {l.request:raw[j][2][1] for j,x,l in batch}
        prior = tuple(Completed(v.m.p.SCOPE,l.request,x.query.before,l.after,
                                codes[l.request],at) for _,x,l in batch)
        check(stream.close(tuple(l for _,_,l in batch),tick+4,codes,verified=True))
    check(len(raw)==len(out))
    return columns(out)


def freeze(folder,root):
    stamp = pins()
    models = p.build()
    earlier = c.read('sealed206')
    check(earlier['pins']==p.pins())
    runs = {}
    total = Counter()
    for part in PARTS:
        for i,rec in enumerate(v.p.archives.series(folder,root,part)):
            if part=='r08b':
                data = p.source(rec)
                raw,groups = data[:2]
            else:
                raw,cuts = legacy(rec)
                groups = c.r.batches(raw)
                check(cuts <= {j for _,((j,_,_),*_) in groups}|{len(raw)})
            total[part] += len(raw)
            routes = [route(x[1][2][1]) for x in raw]
            for mode in v.MODES:
                flags = tuple(v.p.archives.m.losses(len(raw),mode,i))
                if part=='r08b':
                    for case in CASES:
                        key = f'{mode}/{i}/{case}'
                        cols = replay(models,data,flags,routes,case)
                        check(cols[0]==earlier['jobs'][key]['columns'][2])
                        runs[part+'/'+key] = cols
                else:
                    runs[f'{part}/{mode}/{i}/pair'] = conditional(
                        models,raw,groups,flags,routes,cuts)
            if i%20==0:
                print(part,i,flush=True)
    check(total=={'r08b':6088,'test':24355,'r06':168686})
    check(len(runs)==648 and pins()==stamp)
    return dict(pins=stamp,total=total,names=Options._fields,runs=runs)


if __name__=='__main__':
    save('sealed207',freeze(Path(sys.argv[1]),Path(sys.argv[2])),sys.argv[3:])
