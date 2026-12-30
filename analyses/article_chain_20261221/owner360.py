"""Paired non-timing laboratory check. See PLAN360B.md. No raw files."""
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now, sleep

HERE = Path(__file__).absolute().parent
sys.path.insert(0,str(HERE))
import trial359 as lab
from trial359 import s, encode, MODES, TTL, N
from workflow_phase_review.task_prefix_assignment import PrefixObserver, Spend

METHODS = ('channels','direct','owner','either')
CASES = ('clean','common','miss1','miss3','miss6','owner_bad','both_bad','revision')
JOURNEYS = ('aligned','opposite')


def enroll(con, design):
    _, work, _, truth, _, revision = design[:6]
    con.executescript("""
        create table reserved(destination primary key, revision, owner unique, slot unique);
        create table spent(destination primary key, revision, owner unique, slot unique, moment);
        create trigger debit after insert on consumed begin
            insert into spent select r.*,new.moment from reserved r
              where r.destination=new.destination and r.owner=new.owner
              and r.revision=new.revision;
            select case when changes()<>1 then raise(abort,'unbound reservation') end;
        end;
    """)
    con.executemany('insert into reserved values(?,?,?,?)',
                    [(job.receiver,revision,job.token,t.name)
                     for (job,_,_),t in zip(work,truth,strict=True)])


def read_spends(con, jobs, batch):
    spends = []
    for job in jobs:
        dest, rev, token, slot, stamp = con.execute(
            'select * from spent where destination=?',(job.receiver,)).fetchone()
        view = s.Use(replace(job,receiver=dest,token=token),batch,'item',rev,stamp,now())
        spends.append(Spend(view,slot,now()))
    return tuple(spends)


def scenario(design, book, channels, cutoff, uses, spends):
    # Reuse the preselected permutation for a coherent error on either side.
    damaged = lab.variants(design,book,channels,cutoff,uses,'all')[1]
    rotated = dict(damaged[0].rows)
    wrong = tuple(replace(x,slot=rotated[x.use.job][0]) for x in spends)
    assert all(x.slot!=y.slot for x,y in zip(spends,wrong))
    drop = design[7]
    for case in CASES:
        out = channels if case in ('clean','owner_bad','revision') else damaged
        owner = spends
        if case in ('both_bad','owner_bad'):
            owner = wrong
        elif case.startswith('miss'):
            owner = tuple(x for i,x in enumerate(spends) if i not in drop[:int(case[-1])])
        elif case=='revision':
            owner = tuple(replace(x,use=replace(x.use,revision='stale')) if i==drop[0] else x
                          for i,x in enumerate(spends))
        yield case,out,owner


def predict(book, channels, cutoff, uses, spends, samples, tick, policy, journal):
    alg = PrefixObserver(book,channels,cutoff,lab.SOURCES,journal,TTL,policy=policy)
    snap = alg.advance(tick,lab.observations(samples),uses,() if policy=='channels' else spends)
    assert all(not x['automatic_defender_action_authorized'] for x in snap.answers)
    return bool(snap.stopped),tuple(tuple(x['phases']) for x in snap.answers)


def record(group, design, journals):
    mode, work, _, truth, batch, revision = design[:6]
    # The destinations are fixed before service. No route or downstream
    # audit is handed to predict(). The two futures share a single prefix.
    routes = [[bool(t.ticket)^opposite for t in truth] for opposite in (False,True)]
    with closing(lab.initialize()) as con:
        enroll(con,design)
        book, channels, cutoff = lab.build(con,design)
        opened = now()
        assert con.execute("select v from records where k='first'").fetchone()
        history = [dict(endpoint='server',scope='item',access_ns=opened,target_ns=now())]
        samples, uses, _, materials = zip(*(lab.start_job(con,mode,w,revision,batch,history)
                                            for w in work))
        spends = read_spends(con,book.jobs,batch)
        tick = now()
        assert tick-book.received < TTL
        rows = []
        for case, reports, owned in scenario(design,book,channels,cutoff,uses,spends):
            provided = {r.use.job for r in owned}
            mask = tuple(job in provided for job in book.jobs)
            for method in METHODS:
                stopped, pred = predict(book,reports,cutoff,uses,owned,samples,tick,method,
                                        journals[case,method])
                rows.append((case,method,mask,stopped,pred))

        activity = dict(con.execute('select task,method from activity'))
        original = tuple((bool(t.ticket),activity[j.receiver])
                         for j,t in zip(book.jobs,truth,strict=True))
        assert len(activity)==N and {x[1] for x in original}=={mode}
        checked = []
        for route in routes:
            with closing(lab.db()) as dest:
                dest.create_function('mark',0,now)
                dest.executescript("""
                    create table routine(id primary key, payload, receipt);
                    create table exercise(id primary key, payload, receipt);
                """)
                for job,value,regular in zip(book.jobs,materials,route,strict=True):
                    query = ('insert into routine values(?,?,mark())' if regular else
                             'insert into exercise values(?,?,mark())')
                    dest.execute(query,(job.receiver,encode(value)))
                receipts = {key:(bool(r),data,date) for key,r,data,date in dest.execute(
                    'select id,1,payload,receipt from routine union all '
                    'select id,0,payload,receipt from exercise')}
                assert len(receipts)==N
                labels = []
                for job,value in zip(book.jobs,materials,strict=True):
                    regular, data, date = receipts[job.receiver]
                    assert data==encode(value) and tick<date
                    labels.append((regular,activity[job.receiver]))
                checked.append(tuple(labels))
    return (group,rows),(group,original,checked)


def collect(seed, repeats):
    rng = Random(seed)
    journals = {(case,m):s.Journal() for case in CASES for m in METHODS}
    plans = [lab.assignment(rng,mode,3) for mode in MODES for _ in range(repeats)]
    rng.shuffle(plans)
    return tuple(zip(*(record(g,d,journals) for g,d in enumerate(plans)),strict=True))


def count(result, answers, labels, mask):
    for pred,(ticket,method),received in zip(answers,labels,mask,strict=True):
        truth = 'q0' if ticket else lab.REFERENCE[method]
        key = 'excluded' if truth not in pred else 'correct' if len(pred)==1 else 'ambiguous'
        result[key] += 1
        if not received:
            result['absent_'+key] += 1


def score(rows, audit):
    counts, futures = defaultdict(Counter),defaultdict(Counter)
    for (g,reports),(gid,truth,checks) in zip(rows,audit,strict=True):
        assert g==gid and truth==checks[0] and len(reports)==len(CASES)*len(METHODS)
        assert all(t!=u and m==z for (t,m),(u,z) in zip(*checks,strict=True))
        for case,method,mask,stopped,pred in reports:
            item = counts[case+'/'+method]
            count(item,pred,truth,mask)
            item['stopped_groups'] += int(stopped)
            if case=='clean':
                for future,labels in zip(JOURNEYS,checks,strict=True):
                    count(futures[future+'/'+method],pred,labels,mask)
    for counter in (*counts.values(),*futures.values()):
        assert sum(counter[x] for x in ('excluded','correct','ambiguous'))==N*len(rows)
    return dict(counts=counts,futures=futures)


def digest(x):
    return sha256(encode(x).encode()).hexdigest()


def main():
    assert __debug__ and len(sys.argv)==2
    arg = sys.argv[1]
    seal = HERE/'SEAL360B.md'
    smoke = arg=='--smoke'
    assert smoke or (len(arg)==40 and not seal.exists())
    rows, audit = collect(921 if smoke else int(arg,16),1 if smoke else 12)
    pins = dict(commit=arg,groups=len(rows),forecasts_sha256=digest(rows),
                references_sha256=digest(audit))
    if not smoke:
        print(encode(pins),flush=True)
        for _ in range(1200):
            if seal.is_file() and all(pins[k] in seal.read_text('utf8') for k in
                                      ('forecasts_sha256','references_sha256')):
                break
            sleep(1)
        else:
            raise TimeoutError('no local commitment')
        assert pins['forecasts_sha256']==digest(rows) and pins['references_sha256']==digest(audit)
    result = score(rows,audit)
    if smoke:
        for case in ('clean','miss1','revision'):
            print(case,[result['counts'][case+'/'+x] for x in METHODS])
    else:
        print(encode(dict(pins=pins,**result)),flush=True)


if __name__=='__main__':
    main()
