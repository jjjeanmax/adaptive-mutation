"""Paired isolated-process experiment for PLAN360.md. Memory-only data."""
from collections import Counter, defaultdict
from dataclasses import replace
from hashlib import sha256
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now, sleep
import zlib

HERE = Path(__file__).absolute().parent
sys.path.insert(0,str(HERE))
import trial359 as lab
from trial359 import s, encode, MODES, TTL, N, PAGE, percentile, perm
from timing359 import wait_message
from workflow_phase_review.task_prefix_assignment import PROFILE, PrefixObserver, Receiver, Snapshot

METHODS = ('control','joint','prefix')


def predict(source, sink):
    sink.send('ready')
    journals = {name:s.Journal() for name in METHODS[1:]}
    while (header := source.recv()) is not None:
        method, book, channels, cutoff = header
        sink.send((method,book))
        jobs = tuple(j.key for j in book.jobs)
        journal = journals[method]
        if method=='prefix':
            stream = PrefixObserver(book,channels,cutoff,lab.SOURCES,journal,TTL)
        else:
            joint = s.AssignmentCohort(jobs,lab.SOURCES,journal,TTL)
        ready = now()
        for serial in range(1, N+1 if method=='prefix' else 2):
            packets = source.recv()
            received = now()
            # Source formation and true local availability are different.
            samples = [(*sample[:-1],received) for sample,_ in packets]
            uses = tuple(replace(use,received=received) for _,use in packets)
            tick = now()
            assert tick>received
            parsed = lab.observations(samples)
            if method=='prefix':
                snap = stream.advance(tick,parsed,uses)
            else:
                answers = joint.estimate(tick,parsed,book,channels,cutoff,uses)
                # Common delivery envelope only. Do not remove base profile or vetoes.
                body = tuple(dict(r,base_profile=r['observer_profile'],observer_profile=PROFILE)
                             for r in answers)
                snap = Snapshot(book.batch,1,tick,body,(),None)
            sink.send((snap,ready,received,now()))
    sink.send(None)


def consume(source,sink):
    assert source.recv()=='ready'
    sink.send('ready')
    while (header := source.recv()) is not None:
        method, book = header
        rx = Receiver(book)
        first = [None]*N
        revoked = [False]*N
        stamps = []
        for _ in range(N if method=='prefix' else 1):
            snap,ready,received,sent = source.recv()
            arrival = now()
            accepted = rx.install(snap,arrival)
            assert accepted or snap.stopped is not None or rx.closed and snap.retracted
            installed = now()
            values = [rx.phase(j.key,installed) for j in book.jobs]
            stamp = now()
            stamps.append((ready,received,sent,arrival,stamp))
            for i,phase in enumerate(values):
                if phase is not None and first[i] is None:
                    first[i] = (stamp,phase,snap.answers[i]['valid_until_ns'],snap.serial)
                if first[i] and (phase!=first[i][1] or snap.stopped is not None):
                    revoked[i] = True
        sink.send((book.batch,first,revoked,stamps))


def run(design,size,method,pipe,reader):
    con = lab.initialize()
    mode, work = design[:2]
    book,channels,cutoff = lab.build(con,design)
    if method!='control':
        pipe.send((method,book,channels,cutoff))
    header_sent = now()
    assert con.execute('select count(*) from records').fetchone()==(3,)
    opened = now()
    assert con.execute('select v from records where k=?',('first',)).fetchone()
    history = [dict(endpoint='server',scope='item',access_ns=opened,target_ns=now())]
    inputs, sends = [], []
    for w in work:
        sample, use, read, material = lab.start_job(con,mode,w,book.revision,book.batch,history)
        inputs.append((sample,use,read,material))
        if method=='prefix':
            before = now()
            pipe.send(((sample,use),))
            sends.append(now()-before)
    samples,uses,reads,materials = zip(*inputs)
    if method=='joint':
        before = now()
        pipe.send(tuple(zip(samples,uses)))
        sends.append(now()-before)
    ends, nextstep = [], []
    con.execute('create table done(destination primary key, checksum, moment)')
    for value, use in zip(materials, uses):
        nextstep.append(now())
        crc = zlib.crc32(encode(value).encode())
        for _ in range(size):
            crc = zlib.crc32(PAGE,crc)
        end, = con.execute('insert into done values(?,?,mark()) returning moment',
                           (use.job.receiver,crc)).fetchone()
        ends.append(end)
    traces = dict(con.execute('select task,method from activity'))
    accepted = dict(con.execute("select c.owner,a.target from consumed c join admission a "
                                "on c.destination=a.destination and c.revision=a.revision "
                                "and c.owner=a.owner"))
    assert accepted=={j.token:t.name for j,t in zip(book.jobs,design[3])}
    assert [u.job for u in uses]==list(book.jobs)
    assert len(traces)==N==con.execute('select count(*) from done').fetchone()[0]
    con.close()
    out = dict(cut=cutoff,header_sent=header_sent,reads=reads,starts=[a[1] for a in samples],
               ready=[a[-1] for a in samples],blocked=sum(sends),nextstep=nextstep,ends=ends)
    if method!='control':
        batch, answers,revoked,stamps = wait_message(reader)
        assert book.batch==batch and len(answers)==len(revoked)==N
        for i,(ready,received,sent,arrival,stamp) in enumerate(stamps):
            assert out['ready'][i if method=='prefix' else -1]<=received<=sent<=arrival<=stamp
            assert cutoff<=ready<=received
        out.update(answers=answers,revoked=revoked,stamps=stamps)
    return out, traces


def measure(seed, smoke):
    rng = Random(seed)
    plan = perm(rng, [(mode,size,i) for mode in MODES for size in (0,4,64)
                      for i in range(1 if smoke else 4)])
    ctx = mp.get_context('spawn')
    source, pipe = ctx.Pipe(False)
    incoming, send = ctx.Pipe(False)
    reader, publish = ctx.Pipe(False)
    workers = (ctx.Process(target=predict,args=(source,send),daemon=True),
               ctx.Process(target=consume,args=(incoming,publish),daemon=True))
    for w in workers:
        w.start()
    assert wait_message(reader)=='ready'
    rows, audit = [], []
    try:
        warmup = lab.assignment(rng,'lookup',3)
        for method in METHODS:
            run(warmup,4,method,pipe,reader)
        for mode,size,_ in plan:
            design = lab.assignment(rng,mode,3)
            answers = {}
            evidence = []
            for method in perm(rng,METHODS):
                answers[method],actual = run(design,size,method,pipe,reader)
                evidence.append(actual)
            assert evidence[0]==evidence[1]==evidence[2]
            rows.append((design[4],size,answers))
            audit.append([(slot.ticket is not None,evidence[0][record[0].receiver])
                          for record,slot in zip(design[1],design[3])])
    finally:
        pipe.send(None)
        for w in workers:
            w.join(timeout=10)
        assert all(w.exitcode==0 for w in workers)
    return rows, audit

def boot(blocks):
    rng = Random(360)
    n = sum(len(v) for v in blocks.values())*N
    estimates = sorted(sum(sum(rng.choices(values,k=len(values))) for values in blocks.values())
                       for _ in range(10000))
    return dict(n=n, delta=sum(map(sum,blocks.values())),interval_counts=[estimates[249],estimates[9749]],
                deltas={k:values for k,values in sorted(blocks.items())})


def evaluate(rows,audit):
    stats = defaultdict(Counter)
    times = defaultdict(list)
    diffs = defaultdict(list)
    for (batch,size,all_times),labels in zip(rows,audit,strict=True):
        base = all_times['control']
        assert len(labels)==N and len(set(method for _,method in labels))==1
        score = {}
        for k in METHODS[1:]:
            a = all_times[k]
            scope = f'{k}/{size}'
            for event,idx in (('reads',0),('nextstep',0),('ends',-1)):
                for tag,rec in (('measured',a),('base',base)):
                    times[f'{scope}/{event}_{tag}'].append(rec[event][idx]-rec['cut'])
                times[f'{scope}/{event}_paired'].append((a[event][idx]-a['cut'])-(base[event][idx]-base['cut']))
            times[f'{scope}/blocked'].append(a['blocked']+a['header_sent']-a['cut'])
            for pos,(_,rcv,sent,arr,done) in enumerate(a['stamps']):
                times[f'{scope}/compute'].append(sent-rcv)
                times[f'{scope}/delivery'].append(done-sent)
                times[f'{scope}/to_observer'].append(rcv-a['ready'][pos if k=='prefix' else -1])
            counts = Counter()
            for i,(ticket,method) in enumerate(labels):
                phase = 'q0' if ticket else lab.REFERENCE[method]
                prediction = a['answers'][i]
                revoked = a['revoked'][i]
                valid = ok = wrong = early = False
                if prediction:
                    arrival,y,expiry,serial = prediction
                    assert arrival>=a['ready'][i]
                    cost = arrival-a['cut']
                    ok = y==phase
                    wrong = not ok
                    valid = ok and not revoked and arrival<min(expiry,a['starts'][i]+TTL)
                    early = valid and arrival<a['ready'][-1]
                    times[f'{scope}/elapsed'].append(cost)
                    times[f'{scope}/after_input'].append(arrival-a['ready'][i])
                cases = dict(jobs=1, correct=int(ok),excluded=int(wrong),abstained=int(not prediction),
                             revoked=int(revoked),before_last_input=int(early),
                             next_live=int(valid and arrival<a['nextstep'][i]),
                             next_control=int(valid and cost<base['nextstep'][i]-base['cut']),
                             phase=int(valid and arrival<a['ends'][i]),
                             phase_control=int(valid and cost<base['ends'][i]-base['cut']))
                for key in ('all',str(size),phase,f'pos{i+1}'):
                    stats[f'{k}/{key}'].update(cases)
                counts.update(cases)
            score[k] = counts['next_control']
            for key in ('all',str(size)):
                stats[f'{k}/{key}'].update(groups=1,**{'g_'+x:int(counts[x]==N) for x in
                    ('next_live','next_control','phase','phase_control')})
        diffs[f'{labels[0][1]}/{size}'].append(score['prefix']-score['joint'])
    paired = boot(diffs)
    assert paired['delta']==stats['prefix/all']['next_control']-stats['joint/all']['next_control']
    return dict(results=stats,paired=paired,
                timing_us={k:[len(v),percentile(v,.5),percentile(v,.95)] for k,v in times.items()})


def main():
    assert __debug__ and len(sys.argv)==2
    arg = sys.argv[1]
    seal = HERE/'SEAL360.md'
    smoke = arg=='--smoke'
    assert smoke or (len(arg)==40 and not seal.exists())
    rows, audit = measure(920 if smoke else int(arg,16),smoke)
    pins = dict(commit=arg,groups=len(rows),forecasts_sha256=sha256(encode(rows).encode()).hexdigest())
    if not smoke:
        print(encode(pins),flush=True)
        for _ in range(1200):
            if seal.is_file() and pins['forecasts_sha256'] in seal.read_text('utf8'):
                break
            sleep(1)
        else:
            raise TimeoutError('no local commitment')
        assert pins['forecasts_sha256']==sha256(encode(rows).encode()).hexdigest()
    result = evaluate(rows,audit)
    if smoke:
        print(result['results']['prefix/all'])
        print(result['results']['joint/all'])
    else:
        print(encode(dict(pins=pins,**result)),flush=True)


if __name__=='__main__':
    main()
