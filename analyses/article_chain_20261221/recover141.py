"""Only earlier service observations. No client returns or task labels."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import partial140 as b
from partial140 import p, HERE, LAB, save, digest, check
from score135 import clock

MODES = ('single','bursts','empty')
SOURCES = ('auth','flow','both','wrong','flipped')


def identity(e):
    return (e['request_id'],e['server_session_before_id'],e['server_session_after_id'],e['target_scope_id'])


def support(events):
    """Use a unique record at or before this HTTP log emission.

    The update is visible only after the tick. A repeated record is never
    substituted for a missing event by matching on method or resource.
    """
    secondary = defaultdict(list)
    downstream = defaultdict(list)
    # Equal receive times form a group. No information crosses back into this tick.
    for at,rows in p.groupby(sorted(events,key=lambda e:clock(e['received_s'])),
                             lambda e:clock(e['received_s'])):
        items = list(rows)
        for e in items:
            if e['session_binding_status']!='actual_server_request_session':
                continue
            if e['source'] in ('auth','flow'):
                secondary[identity(e)].append(e)
            elif e['source']=='http' and e['target']=='peer':
                downstream[e['request_id']].append(e)
        for x in items:
            if x['source']!='http' or x['target']=='peer' or x['received_s']>=24:
                continue
            key = identity(x)
            origin,bit = None,None
            if len(secondary[key])==1:
                e, = secondary[key]
                if (e['source']=='auth' and x['method']=='POST' and type(e['success']) is bool):
                    origin,bit = 'auth',e['success']
                elif e['source']=='flow' and len(downstream[e['downstream_request_id']])==1:
                    y, = downstream[e['downstream_request_id']]
                    if (y['method']==x['method'] and clock(y['received_s'])<=clock(e['received_s'])
                            and y['bytes']==e['bytes'] and 100<=y['status']<=599):
                        origin,bit = 'flow',200<=y['status']<300
            yield key,origin,bit


def recover(rows,extra,source,stats):
    check(source in SOURCES)
    for tick,(req,sid,obj,verb),(new,status),gap in rows:
        key = (req,sid,new,obj[0])
        if source=='wrong':
            key = (req,None,new,obj[0])
        origin,bit = extra.get(key,(None,None))
        if gap:
            stats['missing'] += 1
            if origin and source in ('both','flipped',origin):
                stats[origin] += 1
                gap = False
                status = 200 if bit != (source=='flipped') else 500
        yield tick,(req,sid,obj,verb),(new,None if gap else status),gap


def pins():
    return {f.name:digest(f) for f in (Path(__file__),HERE/'PLAN141.md',HERE/'trace140b.json',
            HERE/'partial140.py',LAB/'phase_request_partial.py')}


def collect(root):
    p.provenance(root)
    out = {}
    stats = defaultdict(Counter)
    model = p.models()
    for i,run in enumerate(p.m.source(root)):
        original = p.m.incoming(run)
        extra = {key:(origin,bit) for key,origin,bit in support(run['events'])}
        check(len(extra)==len(original))
        for mode in MODES:
            for src in SOURCES:
                rows = recover(b.archive(original,mode,i),extra,src,stats[mode+'/'+src])
                out[f'{mode}/{src}/{i}'] = [r[0] for r in b.replay(model,rows)]
    return dict(pins=pins(),coverage=stats,tape=p.coded(out),sha256=p.sha256(p.pack(out)).hexdigest())


if __name__=='__main__':
    save('aux141',collect(Path(sys.argv[1])),sys.argv[2:])
