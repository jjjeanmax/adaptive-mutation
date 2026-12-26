"""Passive zone-support replay on fixed local files. No task labels in model inputs."""
from collections import Counter
import sys
from pathlib import Path
import capture209 as old
import verify_service_phases as ev
from capture209 import t, p, v, digest, check, HERE
from phase_request_zone import ZoneStream, qualify, Edge, Other, Zone, Entry, Operation

ARMS = ('first','tie','after','missing','neighbor')


def pins():
    return dict(parent=old.pins(),capture=digest(Path(__file__)),plan=digest(HERE/'PLAN210C.md'),
                model=digest(p.LAB/'phase_request_zone.py'),eve=ev.INDEX,
                service=digest(HERE/'verify_service_phases.py'))


def edge(call):
    q = call['request']
    r = call.get('result',q)
    base = (r['id'],r['src'],r['dst'])
    check(all(r[k]==q[k] for k in ('id','src','dst','channel')))
    if q['fields']==['channel']:
        check(r.get('items') is None and r.get('access') is None)
        return Edge(*base,r['channel'])
    check(q['fields'] in (['items'],['access']) and r['channel'] is None)
    if 'result' in call:
        check(bool(r['items'])==(q['fields']==['items']) and
              (r['access'] is not None)==(q['fields']==['access']))
    return Other(*base,q['fields'][0])


def service():
    # Project only the three primary channels from the pinned archive.
    files,_,jobs,_ = ev.load(ev.TRIAL/'eve_service_measured')
    last = 0
    for job in jobs:
        for version in (1,2):
            sides = [[],[]]
            for source in ev.PEERS:
                for lane,task in enumerate(job['tasks']):
                    call = next(files['calls'])
                    r = next(files[source])
                    check(call['peer']==source and ev.same(call['reply'],r)
                          and last<=call['sent_ns']<=call['arrived_ns'])
                    if source=='origin' and lane==0:
                        start = call['sent_ns']
                    last = call['arrived_ns']
                    op = Operation(r['session'],r['task'],r['version'],r['operation'])
                    check(op[:3]==(job['session'],task,version))
                    point = (tuple(Zone(**z) for z in r['entries']) if source=='zones' else edge(r))
                    sides[lane].append(Entry(op,source,last,point))
            for lane,items in enumerate(sides):
                a,b,z = items
                def use(cut,rows):
                    y = qualify(63,a.work,start,cut,rows,complete=True)
                    return (y.mechanism,y.status,y.phases)
                yield (use(a.arrived+1,tuple(items)),use(z.arrived,tuple(items)),
                       use(z.arrived+1,tuple(items)),use(z.arrived+1,(a,z)),
                       use(last+1,(a,sides[1-lane][1],z)))
    check(all(next(files[k],None) is None for k in ('calls',*ev.PEERS)))


def links(rec,n):
    events = rec['events']
    peer = {e['request_id']:e for e in events if e.get('target')=='peer'}
    flows = {e['request_id']:e for e in events if e['source']=='flow'}
    incoming = [e for e in events if e['source']=='http' and e['target']!='peer' and e['received_s']<24]
    check(n==len(incoming))
    at = []
    for e in incoming:
        link = flows.get(e['request_id'])
        if link is None:
            at.append('absent')
            continue
        child = peer[link['downstream_request_id']]
        check(child['received_s']<=link['received_s']==e['received_s'])
        at.append('earlier_unlinked' if child['received_s']<e['received_s'] else 'tied')
    return at


def replay(root):
    stamp = pins()
    models = p.build()
    check(digest(HERE/'sealed206.json')==t.FROZEN)
    frozen = p.c.read('sealed206')['jobs']
    out = {}
    counts = Counter()
    for i,rec in enumerate(v.p.archives.m.source(root)):
        raw,groups,stamps,receipts = p.source(rec)
        counts.update(links(rec,len(raw)))
        for mode in v.MODES:
            lost = tuple(v.p.archives.m.losses(len(raw),mode,i))
            feed = p.Feed(models,lost,'pair')
            feed.stream = ZoneStream(v.m.p.SCOPE,*models)
            seq,baseline = [],[]
            for at,batch in groups:
                tick = at+10
                answer = feed.estimate(tick,stamps[batch[0][0]],batch)
                seq.extend(e[2] for e in answer)
                baseline.extend(feed.stream.forecasts)
                feed.finish(tick,batch,raw,receipts)
            k = f'{mode}/{i}/pair'
            check(v.m.p.coded(baseline)==frozen[k]['columns'][2] and len(seq)==len(raw))
            out[k] = t.coded(seq)
    records = list(service())
    check(len(records)==5184 and len(out)==24 and pins()==stamp)
    return dict(pins=stamp,connections=counts,r08=out,service=t.coded(records))


if __name__=='__main__':
    t.save('sealed210c2',replay(Path(sys.argv[1])),sys.argv[2:])
