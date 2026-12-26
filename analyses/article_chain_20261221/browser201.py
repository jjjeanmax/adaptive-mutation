"""Two published browser fixtures. Keep no addresses, parameters, bodies or headers."""
from urllib.request import urlopen
from hashlib import sha256
from datetime import datetime, timedelta
import json
from urllib.parse import urlsplit
sources=[('https://raw.githubusercontent.com/sitespeedio/sitespeed.io/b66f988cf917da5dcfb00089e40a3992c63676f2/test/fixtures/www-sitespeed-io.har','87362110c78b1681c7a21ab0e5ecf177e0f2ef92f7ba44b995b13f9be39d948e'),
         ('https://raw.githubusercontent.com/sitespeedio/pagexray/1ab48dd431f61d23ddc2491f0fd38a95a7c9071a/test/files/en.wikipedia.org.spdy-wpt.har','bbb91df069025c1067f5ec149be09203f9614ad3ca69377460f635ebc60c90db')]

import sys
import live201 as m
from live201 import live, c, check, save, p


def page(index,first):
    url,expected = sources[index]
    with urlopen(url,timeout=30) as f:
        data = f.read()
    check(sha256(data).hexdigest()==expected)
    rows = json.loads(data)['log']['entries']
    ref = rows[first]['pageref']
    graph = []
    services,objects = {},{}
    for i,e in enumerate(rows):
        if e['pageref']!=ref:
            continue
        x = e['request']
        host = urlsplit(x['url']).hostname
        check(host and x['method']=='GET' and type(e['time']) is int and e['time']>=0)
        graph.append((datetime.fromisoformat(e['startedDateTime']),i,
                      services.setdefault(host,len(services)),objects.setdefault(x['url'],len(objects)),
                      e['response']['status'],e['time']))
    graph.sort()
    rows = [((t-graph[0][0])//msec,i,h,v,code,d) for t,i,h,v,code,d in graph]
    start = next(j for j,r in enumerate(rows) if r[1]==first)
    four = rows[start:start+4]
    check([x[1] for x in four]==list(range(first,first+4)))
    check(all(x[4]==200 for x in four))
    return rows,four


def replay(rows,hidden,strict,engine):
    table,prefixes,models = engine
    owner = live.TaskObserver(p.SCOPE,table,prefixes,*models,p.LIMITS)
    raw = [(t*1000000+10,(str(i),'x',(h,v),'GET'),('x',code)) for t,i,h,v,code,d in rows]
    groups = c.r.batches(raw)
    out = []
    unknown = []
    for pos,(at,batch) in enumerate(groups):
        fields = tuple(p.Hint(x.query.request,'x','GET',x.service) if hidden else x
                       for j,x,_ in batch)
        options = owner.begin(at,fields,complete=True)
        replies = {}
        for (_,x,_),choice in zip(batch,options,strict=True):
            if choice.question:
                q = choice.question
                replies[q.hint.request] = p.Answer(q,x.query.resource in q.members,at+1)
        answers = owner.issue(at+2,replies,trusted=True)
        if not owner.valid:
            return dict(rejected_at=at,estimates=out,hidden_codes=unknown)
        updates = {}
        for (j,x,_),result in zip(batch,answers,strict=True):
            out.append((rows[j][1],*result))
            if strict and pos+1<len(groups) and at+rows[j][-1]*1000000>=groups[pos+1][0]:
                unknown.append(rows[j][1])
            else:
                updates[x.query.request] = rows[j][4]
        if not owner.close(tuple(link for _,_,link in batch),at+4,updates,verified=True):
            return dict(rejected_at=at,estimates=out,hidden_codes=unknown)
    return dict(rejected_at=None,estimates=out,hidden_codes=unknown)


msec = timedelta(milliseconds=1)


def report():
    engine = m.engine()
    results = {}
    for i,start in enumerate((10,62)):
        rows,clip = page(i,start)
        summary = dict(n=len(rows),start=start,intervals_ms=[
            y[0]-x[0] for x,y in zip(clip,clip[1:])],
            slack_ms=[y[0]-x[0]-x[-1] for x,y in zip(clip,clip[1:])],
            same_service=[r[2]==clip[-1][2] for r in clip],
            unique=len(set(r[3] for r in clip)),views={})
        for key,items in (('page',rows),('four',clip)):
            for mode in ('visible','hidden'):
                for policy in ('serialize','causal_codes'):
                    r = replay(items,mode=='hidden',policy=='causal_codes',engine)
                    result = {j:[x,y] for j,x,y in r['estimates']}
                    summary['views'][f'{key}/{mode}/{policy}'] = dict(
                        completed=len(result),rejected=r['rejected_at'] is not None,
                        missing=len(r['hidden_codes']),last=result.get(start+3))
        results[str(i)] = summary
    return dict(fixtures=results,server_lineage=None,independent_truth=None,
                digests=[x[1] for x in sources])


if __name__ == '__main__':
    save('browser201',report(),sys.argv[1:])
