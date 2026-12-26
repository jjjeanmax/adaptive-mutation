"""Pass only agreed and already available codes into the full history."""
from collections import Counter
from pathlib import Path
import sys
import score204 as previous
from score204 import live, p, m, c, check, HERE, LAB, MODES, digest, save
from phase_request_status_pair import Completed, status
from phase_request_series import Intake, Link
from phase_request_history import Query
from score135 import clock, UNIT

TRIALS = ('base','pair','wait1','none','wrong','checked','shared')
FAULTS = ('base','pair','absent','tie','wrong','checked','shared')


def pins():
    paths = (Path(__file__),HERE/'PLAN204B.md',HERE/'score204.py',LAB/'phase_request_status_pair.py')
    check(digest(HERE/'live204.json')==previous.RAW and digest(HERE/'sealed204.json')==previous.SEAL)
    return dict(parent=live.pins(),prior=previous.SEAL,live=previous.RAW,
                **{x.name:digest(x) for x in paths})


def records(run):
    rows = {}
    for entry in run['clients']:
        item = entry['actual_response_binding']
        rid = item['request_id']
        check(rid not in rows)
        rows[rid] = Completed(m.p.SCOPE,rid,item['prior_session_id'],item['server_session_id'],
                              entry['status'],clock(entry['time_s']))
    return rows


def accepted(first,second,cutoff,fault,affected):
    if affected and fault in ('wrong','checked','shared'):
        first = first._replace(code=401 if first.code==200 else 200)
        if fault=='shared':
            second = second._replace(code=first.code)
    if fault in ('base','wrong'):
        return first.code
    if fault in ('none','absent'):
        return None
    if fault=='tie':
        second = second._replace(arrived=cutoff)
    if fault=='wait1':
        second = second._replace(arrived=second.arrived+1_000_000*UNIT)
    return status(first,second,cutoff,verified=True)


def replay(raw,groups,receipts,stamps,lost,models,tables,fault):
    table,prefix,weights = models
    tracker = p.IdleHistory(split=True)
    guard = p.StartGuard(tables)
    owner = m.live.TaskObserver(m.p.SCOPE,table,prefix,*weights,m.p.LIMITS)
    out = []
    audit = Counter()
    for pos,(at,batch) in enumerate(groups):
        t = at+10
        inputs = tuple(p.Hint(x.query.request,x.query.before,x.query.method,x.service)
                       if lost[j] else x for j,x,_ in batch)
        state = tracker.begin(t,inputs,complete=True)
        check(state is not None)
        evidence = guard.begin(t,state.fields,complete=True)
        choices = owner.begin(t,state.fields,complete=True)
        replies = {}
        for (_,x,_),choice in zip(batch,choices,strict=True):
            q = choice.question
            if q:
                replies[q.hint.request] = m.p.Answer(q,x.query.resource in q.members,t+1)
        results = owner.issue(t+2,replies,trusted=True)
        for (j,_,_),result,ev in zip(batch,results,evidence,strict=True):
            check(len(out)==j)
            out.append((result.candidate,p.flag(ev)))
        # Flush completed evidence immediately before the next group. No
        # outgoing code of this group can affect its own archived answers.
        cutoff = stamps[groups[pos+1][1][0][0]] if pos+1<len(groups) else 0
        codes = {}
        for j,x,l in batch:
            rid = x.query.request
            row = Completed(m.p.SCOPE,rid,x.query.before,l.after,raw[j][2][1],stamps[j])
            v = accepted(row,receipts[rid],cutoff,fault,lost[j])
            if v is not None:
                codes[rid] = v
            if cutoff:
                audit.update(n=1,marked=int(lost[j]),retained=int(v is not None),
                             incorrect=int(v is not None and v!=row.code))
        links = tuple(l for _,_,l in batch)
        mapped = tracker.close(links,codes,verified=True)
        check(mapped and guard.close(mapped,codes,verified=True)
              and owner.close(mapped,t+4,codes,verified=True) and owner.valid)
    return [m.p.coded(v) for v in zip(*out,strict=True)],audit


def local(models,tables):
    out = {}
    for fault in FAULTS:
        for index in (range(4) if fault in ('wrong','checked','shared') else (-1,)):
            records = []
            for seq,(_,hidden,_) in zip(c.read('live204')['records'],live.design(),strict=True):
                scope = tuple(seq[0][0][:3])
                engine = live.Local(scope,models,tables)
                for j,(key,_,_,run) in enumerate(seq):
                    w = live.Work(*key)
                    t = run[0]
                    check(w[:3]==scope)
                    field = (p.Hint(w.request,w.session,'GET',w.service) if hidden else
                             Intake(Query(w.request,w.session,w.resource,'GET'),w.service))
                    ev, = engine.guard.begin(t[1],(field,),complete=True)
                    choice, = engine.base.begin(t[1],(field,),complete=True)
                    replies = {}
                    if choice.question:
                        q = choice.question
                        replies[w.request] = m.p.Answer(q,w.resource in q.members,t[1]+1)
                    result, = engine.base.issue(t[1]+2,replies,trusted=True)
                    records.append((result.candidate,p.flag(ev)))
                    row = Completed(scope,w.request,w.session,w.session,200,t[5])
                    cutoff = seq[j+1][3][0][1] if j<3 else 0
                    v = accepted(row,row,cutoff,fault,index==j)
                    codes = {} if v is None else {w.request:v}
                    links = (Link(w.request,w.session),)
                    check(engine.guard.close(links,codes,verified=True)
                          and engine.base.close(links,t[5],codes,verified=True) and engine.base.valid)
            out[f'{fault}/{index}'] = [m.p.coded(v) for v in zip(*records,strict=True)]
    return out


def freeze(root):
    stamp = pins()
    models = m.engine()
    tables = p.restore(c.read('model204'))
    jobs = local(models,tables)
    print('local',len(jobs),flush=True)
    answers = {}
    for i,rec in enumerate(p.archives.m.source(root)):
        raw = p.archives.m.incoming(rec)
        stamps = [clock(e['received_s']) for e in rec['events'] if e['source']=='http'
                  and e['target']!='peer' and e['received_s']<24]
        check(len(stamps)==len(raw) and stamps==sorted(stamps))
        groups = c.r.batches(raw)
        receipts = records(rec)
        for mode in MODES:
            lost = tuple(p.archives.m.losses(len(raw),mode,i))
            for fault in TRIALS:
                answers[f'{mode}/{i}/{fault}'] = replay(
                    raw,groups,receipts,stamps,lost,models,tables,fault)
        print(i+1,flush=True)
    check(len(answers)==168 and pins()==stamp)
    return dict(pins=stamp,local=jobs,answers=answers)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'])
    save('sealed204b',freeze(Path(sys.argv[1])),sys.argv[2:])
