"""Replay existing forecasts without looking up reference phases."""
from pathlib import Path
import sys
import score200b as b
import score201 as known
from prepare135 import LAB
from score200b import check, digest, HERE, c, archives, save, MODES
from phase_request_read_history import ReadHistory
from phase_request_series import Intake, Query, Link
from phase_request_restored import Hint

m = known.m
NAMES = ('base', 'reads', 'successful', 'recent_reads', 'recent_successful', 'always')
TRIALS = ('original', 'error', 'post', 'error_new', 'post_new')


def pins():
    paths = (Path(__file__), HERE/'PLAN202.md', LAB/'phase_request_read_history.py',
             LAB/'phase_request_service_history.py', HERE/'score200b.py')
    check(digest(HERE/'sealed200b.json') == b.SEAL and digest(HERE/'live201.json') == known.SEAL)
    return dict(plan=b.b.pins(), work=m.pins(), prior=b.SEAL, source=known.SEAL,
                **{x.name:digest(x) for x in paths})


def flags(witness):
    check(witness is not None)
    return sum(int(x)<<i for i,x in enumerate((False,*witness.alternatives(),True)))


def histories(raw):
    live, absent = ReadHistory(), ReadHistory()
    out = [None]*len(raw)
    for at, batch in c.r.batches(raw):
        fields = tuple(x for _, x, _ in batch)
        a, b0 = (h.begin(at, fields, complete=True) for h in (live, absent))
        for (j, _, _), v, missing in zip(batch, a, b0, strict=True):
            check(out[j] is None and missing is not None)
            out[j] = flags(v)
            r, s, x, y = missing.alternatives()
            check(r == s and x == y and (r,x) == v.alternatives()[::2])
        links = tuple(l for _, _, l in batch)
        status = {x.query.request:raw[j][2][1] for j,x,_ in batch}
        check(live.close(links, status, verified=True) and absent.close(links, {}, verified=True))
    check(None not in out)
    return out


def archives_with_forecasts(folder, root):
    initial = c.read('sealed200')['records']
    extra = c.read('sealed200b')['records']
    previous = b.b.p.baseline()
    for part in b.b.PARTS:
        for i,rec in enumerate(archives.series(folder, root, part)):
            key = f'{part}/{i}'
            raw = archives.m.incoming(rec) if part == 'r08b' else archives.historical_inputs(rec)
            rows, prior = extra.pop(key), initial.pop(key)
            modes = {}
            for k,mode in enumerate(MODES):
                old = previous.pop(f'{part}/{mode}/{i}')
                prefix = b.revised(old, prior, k, 1)
                modes[mode] = b.variant(rows, old, k, prefix, 'agreed')
                check(len(modes[mode]) == len(raw))
            yield part, key, rec, raw, modes
    check(not initial and not extra and not previous)


def replay_work(models, sequence, hidden, trial):
    owner = guard = scope = None
    out = []
    def issue(work, at, method, code, lost):
        nonlocal owner, guard, scope
        if work[:3] != scope:
            scope = work[:3]
            owner = m.live.TaskObserver(scope, models[0], models[1], *models[2], m.p.LIMITS)
            guard = ReadHistory()
        f = (Hint(work.request,work.session,method,work.service) if lost else
             Intake(Query(work.request,work.session,work.resource,method),work.service))
        fact, = guard.begin(at,(f,),complete=True)
        choice, = owner.begin(at,(f,),complete=True)
        q = choice.question
        response = {work.request:m.p.Answer(q,work.resource in q.members,at+1)} if q else {}
        result, = owner.issue(at+2, response, trusted=True)
        recorded = result.candidate, flags(fact)
        links = (Link(work.request,work.session),)
        status = {work.request:code}
        check(owner.close(links,at+3,status,verified=True) and
              guard.close(links,status,verified=True))
        return recorded

    for j,(key,_,_,run) in enumerate(sequence):
        w = m.Work(*key)
        if trial.endswith('_new'):
            w = w._replace(version=w.version+1)
        t = run[0][0]
        if j==0 and trial != 'original':
            extra = w._replace(request='earlier', resource=4)
            if trial.endswith('_new'):
                extra = extra._replace(version=w.version-1)
            method,code = ('GET',500) if trial.startswith('error') else ('POST',200)
            issue(extra,t-1_000_000,method,code,False)
        out.append(issue(w,t,'GET',200,hidden))
    return out


def freeze(folder,root):
    stamp = pins()
    records = {}
    for part,key,_,raw,modes in archives_with_forecasts(folder,root):
        marks = histories(raw)
        selected = [(j,flag) for j,flag in enumerate(marks)
                    if any(2 in v[j] for v in modes.values())]
        records[key] = [len(raw),selected]
    print('archives',len(records),flush=True)
    data = c.read('live201')
    models = m.engine()
    check(data['pins']==m.pins())
    ordinary = {name:[] for name in TRIALS}
    for (_,_,hidden,_,_),seq in zip(m.design(),data['records'],strict=True):
        # Store only masks and widening flags, never the input task identifiers.
        for name in TRIALS:
            rows = replay_work(models,seq,bool(hidden),name)
            ordinary[name].append(rows)
    check(pins()==stamp)
    return dict(pins=stamp,records=records,ordinary=ordinary,names=NAMES)


if __name__ == '__main__':
    save('sealed202',freeze(*map(Path,sys.argv[1:3])),sys.argv[3:])
