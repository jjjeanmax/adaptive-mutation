"""Passive historical support. No reference labels, actors or client outcomes."""
from collections import Counter
from itertools import groupby
from pathlib import Path
import sys
import predict197b as prior
from predict197b import p, HERE, LAB, digest, check, c, save
from phase_request_exchange import Closed, History, Observer

BASE = 'fe8696e467c05b67cfe756a86e612ec840d8618c7a270c6fccc26508b4df4388'
FAULTS = ('absent','alternate','all','first')
ARMS = ('eligible','posts','paired','uninterrupted',*FAULTS)


def pins():
    check(digest(HERE/'sealed197b.json')==BASE)
    return dict(prior.pins(),base198=BASE,**{path.name:digest(path) for path in
         (HERE/'PLAN198.md',Path(__file__),LAB/'phase_request_exchange.py')})


def closures(events):
    # Read each time group only once. The caller advances this iterator after issue.
    peers = {}
    seen = set()
    for at, chunk in groupby(events, lambda e:round(e['received_s']*1e9)):
        direct, flows = {}, {}
        for e in chunk:
            if e['source'] not in ('http','flow'):
                continue
            check(e['session_binding_status']=='actual_server_request_session')
            rid = e['request_id']
            if e['source']=='flow':
                check(rid not in flows)
                flows[rid] = e
            elif e['target']=='peer':
                check(rid not in seen)
                seen.add(rid)
                peers[rid] = e
            else:
                check(rid not in direct)
                direct[rid] = e
        check(flows.keys() <= direct.keys())
        if not direct:
            continue
        out = {}
        for rid,event in direct.items():
            peer = None
            if rid in flows:
                flow = flows[rid]
                pid = flow['downstream_request_id']
                child = peers.pop(pid)
                check(all(event[k]==flow[k] for k in ('server_session_before_id',
                          'server_session_after_id','target_scope_id')))
                check(child['received_s']<=flow['received_s']==event['received_s'])
                check(child['method']==event['method'] and child['bytes']==flow['bytes'])
                if 200<=child['status']<300:
                    peer = pid
            out[rid] = Closed(p.SCOPE,at+10,rid,event['server_session_before_id'],
                              event['server_session_after_id'],200<=event['status']<300,peer)
        yield at,out


def alternatives(fields, observations, histories, serial):
    altered = {name:{} for name in histories}
    for item in fields:
        q = item if type(item) is p.Hint else item.query
        v = observations[q.request]
        check(q.before==v.before)
        post = q.method=='POST' and v.success
        if post and v.peer is not None:
            serial['linked'] += 1
        row = histories['first'].rows.get(q.before)
        first = not row or row.service!=item.service or not row.posts
        for kind, group in altered.items():
            peer = v.peer
            if kind=='absent' or (kind=='alternate' and serial['linked']%2==0):
                peer = None
            elif ((kind=='all' or kind=='first' and first) and post and peer is None):
                peer = 'fault'+str(serial['n'])
                serial[kind] += 1
            group[q.request] = v._replace(peer=peer)
        serial['n'] += 1
    return altered


def replay(groups,lost,model,events,original):
    owner = Observer(p.SCOPE, *model, p.LIMITS)
    controls = {k:History(p.SCOPE) for k in FAULTS}
    source = closures(events)
    serial = Counter()
    x, y = [], []
    arms = {k:[] for k in ARMS}
    for at,batch in groups:
        t = at+10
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
            v = est.checked
            other = v
            if choice.question:
                check(v in (choice.yes,choice.no) and choice.yes!=choice.no)
                other = choice.no if v==choice.yes else choice.yes
            check(v|other==choice.fallback)
            check(est.conditional==(16 if est.support.paired else v))
            x.append(v)
            y.append(other)
            for k,enabled in est.support._asdict().items():
                arms[k].append(int(enabled))
        for k,h in controls.items():
            arms[k].extend(int(s.paired) for s in h.batch_support(fields,choices))
        stamp, observations = next(source)
        links = tuple(x for _,_,x in batch)
        check(stamp==at and observations.keys()=={x.request for x in links})
        check(all(observations[x.request].after==x.after for x in links))
        faults = alternatives(fields,observations,controls,serial)
        check(owner.close(links,t+4,observations))
        for k,h in controls.items():
            h.commit(t,fields,links,faults[k])
    check([p.coded(x),p.coded(y)]==original['columns'])
    check(arms['all']==arms['posts'] and not any(arms['absent']))
    return dict(arms={k:''.join(map(str,v)) for k,v in arms.items()}, input=serial)


def run(root):
    profile = pins()
    doc = c.read('sealed197b')
    check(doc['pins']==prior.pins())
    model = p.models()
    records = {}
    archives = iter(c.model.b.m.source(root))
    for i, block in groupby(p.batches(root),lambda r:r[0]):
        rec = next(archives)
        for _,mode,groups,_,lost,_ in block:
            key = f'{mode}/{i}'
            records[key] = replay(groups,lost,model,rec['events'],doc['records'].pop(key))
    check(not doc['records'] and next(archives,None) is None and pins()==profile)
    return dict(pins=profile,records=records)


if __name__ == '__main__':
    save('sealed198',run(Path(sys.argv[1])),sys.argv[2:])
