"""Apply unchanged object-loss decisions on r05 TEST/r06 conditional histories."""
from pathlib import Path
import sys
import predict192 as archives
import predict198 as plan
from predict198 import p, HERE, check, c, save, digest, Observer, Closed


def pins():
    return dict(plan.pins(),archives=archives.pins(),**{path.name:digest(path)
                for path in (Path(__file__), HERE/'PLAN198B.md')})


def replay(model,raw,groups,lost):
    owner = Observer(p.SCOPE, *model, p.LIMITS)
    a, b, now, prior = [], [], [], []
    last = -1
    for at,batch in groups:
        t = at + 10
        check(t>last)
        fields = tuple(p.Hint(x.query.request, x.query.before, x.query.method, x.service)
                       if lost[j] else x for j,x,_ in batch)
        choices = owner.begin(t,fields,complete=True)
        replies = {}
        for (_,item,_),choice in zip(batch,choices,strict=True):
            if choice.question:
                q = choice.question
                replies[q.hint.request] = p.Answer(q,item.query.resource in q.members,t+1)
        estimates = owner.issue(t+2,replies,trusted=True)
        for choice,est in zip(choices,estimates,strict=True):
            check(est.checked==est.conditional and not est.support.paired)
            x = y = est.checked
            if choice.question:
                check(x in (choice.yes,choice.no) and choice.yes!=choice.no)
                y = choice.no if x==choice.yes else choice.yes
            check(x|y==choice.fallback)
            a.append(x)
            b.append(y)
            now.append(int(est.support.eligible))
            prior.append(int(est.support.posts))
        links = tuple(x for _,_,x in batch)
        closures = {}
        for j,item,link in batch:
            q = item.query
            step,(rid,sid,_,method),(after,status) = raw[j]
            check((at,q.request,q.before,q.method,link.after)==(step,rid,sid,method,after))
            closures[rid] = Closed(p.SCOPE,t,rid,sid,after,200<=status<300)
        check(owner.close(links,t+4,closures))
        last = t+4
    check(owner.valid and len(a)==len(raw))
    return dict(columns=[p.coded(v) for v in (a,b)],
                eligible=''.join(map(str,now)),posts=''.join(map(str,prior)))


def run(folder):
    profile = pins()
    model = p.models()
    records = {}
    for part in ('test','r06'):
        for i,rec in enumerate(archives.p.partition(folder,part)):
            raw = archives.historical_inputs(rec)
            groups = c.r.batches(raw)
            for mode in ('single','bursts'):
                lost = tuple(archives.m.losses(len(raw),mode,i))
                records[f'{part}/{mode}/{i}'] = replay(model,raw,groups,lost)
            if i%36==0:
                print(part,i,flush=True)
    check(len(records)==504 and profile==pins())
    return dict(records=records,pins=profile)


if __name__ == '__main__':
    save('sealed198b',run(Path(sys.argv[1])),sys.argv[2:])
