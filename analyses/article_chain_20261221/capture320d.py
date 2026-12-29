"""Mask every successful HTTP opening. Predict separately within each observed key."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture320c as r
from capture320c import cap, check, c, digest, a, p, Seen, Call, Result, Receipt, Authorization

DEST = HERE/'forecasts320d.json'


def pins():
    return {f.name:digest(f) for f in (HERE/'PLAN320D.md', Path(__file__), Path(r.__file__),
        Path(r.alg.__file__), Path(c.model.__file__), Path(c.__file__), c.DEST,
        a.old.c.MODEL, Path(cap.__file__), Path(a.old.c.b.__file__), Path(r.b.__file__))}


def masked(rec):
    def hide(e):
        return p.direct(e) and e['method']=='POST' and e['path']=='/session' and e['status']==200
    return dict(events=[e for e in rec['events'] if not hide(e)],
                mutations=rec['mutations'], clients=rec['clients'])


def inputs(obs, i):
    entries = [Authorization(*p.support.identity(e), p.stamp(e), e['success'])
               for e in obs['events'] if e['source']=='auth' and
               e['session_binding_status']=='actual_server_request_session']
    notes = tuple(cap.base.f.t.notes(obs['clients'],0,'both'))
    entries.extend(Receipt(*m) for m in notes)
    messages = {m.token:m for m in notes}
    check(len(messages)==len(notes))
    requests = [e for e in obs['events'] if p.direct(e)]
    sub = {e['request_id']:a.old.c.subtype(e['path']) for e in requests}
    check(len(sub)==len(requests))
    views, groups, names = [], defaultdict(list), {}
    # Rebuild service numbers from visible requests only. A masked HTTP row
    # supplies neither its session binding nor the time, byte count or status.
    stream = iter(cap.remote(obs, i, 'clean'))
    for j,e in enumerate(requests):
        at, call, *_ = next(stream)
        result = next(stream)
        site = e['target_scope_id']
        check(site == e['target'] and call.service == names.setdefault(site,len(names)))
        check(call.token==e['request_id'] and call.before==result[0].after)
        groups[call.before].append((j, at, call, result))
        views.append((at,site,call.before))
    check(next(stream,None) is None)
    check(len(obs['mutations']) <= 1)
    change = None
    if obs['mutations']:
        m, = obs['mutations']
        change = names.get(m['from']), (p.ns(m['completed_s']), p.stamp(m))
    return entries, views, groups, sub, messages, change


def history(group, pair, messages, change):
    """Only session-local receipts. Send a mutation notice once per local history."""
    rows = []
    pending = []
    if pair:
        e, client = pair
        q = group[0][2]
        check(e.after == q.before and e.stamp <= client.received < group[0][1])
        request = Call(e.token, e.before, 'POST', q.service, c.model.OPEN)
        response = Result(e.token, e.after, 200, False)
        rows.append((None, e.stamp, request, (response,True,None,True)))
    rows.extend(group)
    seen_sites, notified = set(), False
    for j, at, call, result in rows:
        seen_sites.add(call.service)
        first = mutation = None
        if change and change[1][1] < at:
            if not notified:
                first = change[1]
                notified = True
            if change[0] in seen_sites:
                mutation = p.Change(change[0], *change[1])
        ready = tuple(sorted((m for m in pending if m.received < at), key=lambda x:x.received))
        pending = [m for m in pending if m.received >= at]
        yield at, call, tuple(Seen(x.token,x.after,x.received) for x in ready), first, mutation, ready
        yield result
        if j is None:
            pending.append(a.ctrl.Note(*client))
        elif call.token in messages:
            pending.append(messages[call.token])


def run(root):
    origin = pins()
    setup = cap.base.f.model()
    table = json.loads(a.old.c.MODEL.read_bytes())['tables']['kind']
    result = []
    cross = json.loads(r.DEST.read_bytes())['secondary']
    total = Counter()
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        entries, views, groups, sub, messages, change = inputs(masked(rec),i)
        predictions = {}
        cache = {}
        for variant in ('auth','both','late25','late100','late250','wrong','client'):
            pairs = list(r.observe(r.evidence(entries,variant),views))
            total[variant] += sum(x is not None for x in pairs)
            answers = {s:[None]*len(views) for s in r.b.START}
            for lane, group in groups.items():
                pair = pairs[group[0][0]]
                check(not any(pairs[j] for j,*_ in group[1:]))
                key = lane, pair
                if key not in cache:
                    stream = tuple(history(group,pair,messages,change))
                    cache[key] = r.replay(stream,sub,setup,table)
                for start, state in cache[key].items():
                    for j, _, q, _ in group:
                        row = state[q.token]
                        check(answers[start][j] is None)
                        answers[start][j] = (row[0], row[2], row[-1])
            predictions[variant] = {s:c.prev.packed(rows) for s,rows in answers.items()}
        for name in ('client','wrong','late250'):
            check(predictions[name] == predictions['auth'])
        result.append(predictions)
    check(len(result)==12 and pins()==origin)
    check(all(total[k]==v.get('verified',0) for k,v in cross.items()))
    return dict(pins=origin,opened=total,results=result,columns=['base','widen','combined'])


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
