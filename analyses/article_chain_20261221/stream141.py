"""An independent streaming implementation. No maps of future outcomes."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import sys
import score141b as scored
from score141b import s,p,read,save,digest,check,HERE
from phase_request_observer import Query, Completion, Witness, Observer


def replay(events,mode,i,expected,model):
    observer = Observer(*model)
    symbols = iter(p.m.losses(expected,mode,i) if mode!='empty' else (True,)*expected)
    objects = {}
    aux = defaultdict(list)
    linked = defaultdict(list)
    last = -1
    for tick,batch in groupby(events,lambda e:round(e['received_s']*1e9)):
        check(tick>last)
        last = tick
        records = list(batch)
        start = []
        for event in records:
            if event['source']=='http' and event['target']!='peer' and event['received_s']<24:
                ident = event['target'],event['path']
                q = Query(event['request_id'],event['server_session_before_id'],
                          objects.setdefault(ident,len(objects)),event['method'])
                # Test harness only. This is not an independent executor binding.
                answer = observer.decide(tick,q,Query(*q),live=True)
                check(answer.reason!='invalid')
                yield answer
                start.append((event,q))
        # Consume auxiliary and completion records *after* the answers, never before.
        for event in records:
            if event['session_binding_status']!='actual_server_request_session':
                continue
            if event['source']=='http' and event['target']=='peer':
                linked[event['request_id']].append((tick,event['method'],event['status'],event['bytes']))
            elif event['source'] in ('auth','flow'):
                sid = event['request_id'],event['server_session_before_id'],event['server_session_after_id'],event['target_scope_id']
                aux[sid].append((tick,event))
        group = []
        for event,q in start:
            after = event['server_session_after_id']
            seen = not next(symbols)
            key = q.request,q.before,after,event['target_scope_id']
            records = aux.pop(key,[])
            witness = None
            if len(records)==1:
                time,e = records[0]
                if e['source']=='auth':
                    witness = Witness(q,after,time,'auth',e['success'])
                else:
                    replies = linked.pop(e['downstream_request_id'],[])
                    if len(replies)==1:
                        received,method,status,size = replies[0]
                        if (received<=time and method==q.method and size==e['bytes']
                                and 100<=status<=599):
                            witness = Witness(q,after,time,'flow',200<=status<300)
            group.append((Completion(q,after,event['status'] if seen else 200,seen),witness))
        if group:
            check(observer.finish(tick,tuple(group),complete=True))
    check(next(symbols,None) is None)


def measure(root):
    p.provenance(root)
    check(digest(HERE/'transitions141.json')==scored.PIN)
    frozen = p.unpack(read('transitions141')['tape'])
    _,aux = s.sealed()
    partial = s.b.tape()
    model = p.models()
    totals = defaultdict(Counter)
    reasons = defaultdict(Counter)
    marks = {}
    for i,run in enumerate(p.m.source(root)):
        for mode in ('clean',*s.a.MODES):
            prev = frozen[f'{mode}/both/{i}']
            baseline = (aux[f'{mode}/both/{i}'] if mode!='clean' else
                        [v[0] for v in partial[f'r08b/{i}']['clean']])
            rows = list(replay(iter(run['events']),mode,i,len(prev),model))
            check([x.lab for x in rows]==[x[1] for x in prev])
            check([x.prior for x in rows]==baseline)
            marks[f'{mode}/{i}'] = p.sha256(p.pack(rows)).hexdigest()
            for answer,ref in zip(rows,s.ref.reference(run),strict=True):
                q = ref[3]
                reasons[mode][answer.reason] += 1
                check(answer.phases & answer.prior==answer.prior)
                for tag in ('all',f'q{q}'):
                    for name,v in zip(('cautious','lab','prior'),answer[:3]):
                        s.b.add(totals[f'{mode}/{tag}/{name}'],v,q)
    return dict(program=digest(Path(__file__)),observer=digest(p.LAB/'phase_request_observer.py'),
                marks=marks,totals=totals,reasons=reasons,trace=scored.PIN)


if __name__=='__main__':
    save('stream141',measure(Path(sys.argv[1])),sys.argv[2:])
