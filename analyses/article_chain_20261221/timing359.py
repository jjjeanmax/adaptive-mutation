"""Paired delivery experiment. No live network, EVE, scheduler waits or files."""
from collections import Counter, defaultdict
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

METHODS = ('control','full','early')


def unanimous(book, channels, cutoff):
    """Only for an identical singleton assignment in every world.

    All inputs are validated first, including uniqueness and freshness.
    No confirmation of actual use before receipt by the independent mirror.
    """
    worlds = s.constraints(book,channels,cutoff,TTL)
    first = worlds[0]
    if (len(channels)==3 and all(w==first for w in worlds)
            and all(len(row)==1 for row in first) and len(set(first))==len(first)):
        orders = {x.name for x in book.slots if x.ticket}
        return {j.key:'ticket' if row<=orders else 'case'
                for j,row in zip(book.jobs,first,strict=True)}
    return s.roles(book,worlds)


def predict(source, sink):
    sink.send('ready')
    journals = {name:s.Journal() for name in METHODS[1:]}
    while (header := source.recv()) is not None:
        received = now()
        method, book, channels, cutoff = header
        if method=='early':
            by_key = unanimous(book,channels,cutoff)
        else:
            by_key = s.roles(book,s.constraints(book,channels,cutoff,TTL))
        answer = [by_key.get(j.key) for j in book.jobs]
        sink.send((book.batch,answer,received,now()))
        samples, uses = source.recv()
        tick = now()
        # Even with an early classification, run the full execution vetoes,
        # fresh matching, and causal service/consumer checks before any phase.
        rows = lab.decision(tuple(j.key for j in book.jobs),journals[method],tick,
                            lab.observations(samples),(book,channels,cutoff,uses),'shared')
        answer = [(r['phases'],r['valid_until_ns']) for r in rows]
        sink.send((book.batch,answer,tick,now()))
    sink.send(None)


def consumer(source, sink):
    while (item := source.recv()) is not None:
        arrived = now()
        sink.send((item,arrived))


def wait_message(channel):
    if not channel.poll(15):
        raise TimeoutError('no consumer message')
    return channel.recv()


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
    samples,uses,reads,materials = zip(*(lab.start_job(con,mode,w,book.revision,book.batch,history)
                                       for w in work))
    ready = now()
    if method!='control':
        pipe.send((samples,uses))
    phase_sent = now()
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
               ready=ready,phase_sent=phase_sent,nextstep=nextstep,ends=ends,expires=book.received+TTL)
    if method!='control':
        (batch, role, received, sent), arrival = wait_message(reader)
        (batch2, phases, tick, issued), delivery = wait_message(reader)
        assert batch==batch2==book.batch and len(phases)==len(role)==N
        assert cutoff<=received<=sent<=arrival<=delivery and ready<=tick<=issued<=delivery
        out.update(role=role,received=received,sent=sent,arrival=arrival,phases=phases,
                   tick=tick,issued=issued,delivery=delivery)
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
               ctx.Process(target=consumer,args=(incoming,publish),daemon=True))
    for w in workers:
        w.start()
    assert wait_message(reader)[0]=='ready'
    rows, audit = [], []
    try:
        # Distinct warmup appointments outside all denominators.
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
            audit.append([(record[0].receiver,slot.ticket is not None,evidence[0][record[0].receiver])
                          for record,slot in zip(design[1],design[3])])
    finally:
        pipe.send(None)
        for w in workers:
            w.join(timeout=10)
        assert all(w.exitcode==0 for w in workers)
    return rows, audit


def evaluate(rows,audit):
    stats = defaultdict(Counter)
    times = defaultdict(list)
    for (batch,size,all_times),labels in zip(rows,audit,strict=True):
        base = all_times['control']
        both = [all_times[k] for k in METHODS[1:]]
        assert both[0]['role']==both[1]['role']
        assert [x[0] for x in both[0]['phases']]==[x[0] for x in both[1]['phases']]
        for k in METHODS[1:]:
            a = all_times[k]
            scope = f'{k}/{size}'
            t = times
            for name,start,end in (('input_role','cut','received'),('role_compute','received','sent'),
                                   ('out_role','sent','arrival'),('role','cut','arrival'),
                                   ('input_phase','ready','tick'),('compute','tick','issued'),
                                   ('out_phase','issued','delivery'),('phase','ready','delivery'),
                                   ('block_before_read','cut','header_sent'),
                                   ('block_before_next','ready','phase_sent')):
                t[f'{scope}/{name}'].append(a[end]-a[start])
            for name,edge,idx in (('read','reads',0),('end','ends',-1)):
                for tag,rec in (('measured',a),('base',base)):
                    t[f'{scope}/{name}_{tag}'].append(rec[edge][idx]-rec['cut'])
                t[f'{scope}/{name}_paired'].append((a[edge][idx]-a['cut'])-(base[edge][idx]-base['cut']))
            counts = Counter()
            for i,(_,ticket,method) in enumerate(labels):
                phase = 'q0' if ticket else lab.REFERENCE[method]
                prediction, expiry = a['phases'][i]
                good = prediction==[phase]
                valid = good and expiry and a['delivery']<min(expiry,a['starts'][i]+TTL)
                present = int(bool(valid and a['delivery']<a['ends'][i]))
                r = a['role'][i]==('ticket' if ticket else 'case') and a['arrival']<a['expires']
                cost = a['arrival']-a['cut']
                shift = a['delivery']-a['cut']
                after = a['delivery']-a['ready']
                cases = dict(jobs=1,correct=int(good),excluded=int(phase not in prediction),
                             role=int(r and a['arrival']<a['reads'][i]),
                             role_control=int(r and cost<base['reads'][i]-base['cut']),
                             next_live=int(bool(valid and a['delivery']<a['nextstep'][i])),
                             next_control=int(bool(valid and shift<base['nextstep'][i]-base['cut'])),
                             phase=present,
                             phase_control=int(bool(valid and shift<base['ends'][i]-base['cut'])),
                             phase_after=int(bool(valid and after<base['ends'][i]-base['ready'])))
                for key in ('all',str(size),phase,f'{size}/{phase}'):
                    stats[f'{k}/{key}'].update(cases)
                counts.update(cases)
            for key in ('all',str(size)):
                stats[f'{k}/{key}'].update(groups=1,**{'g_'+x:int(counts[x]==N) for x in
                    ('role','role_control','next_live','next_control','phase','phase_control','phase_after')})
    return dict(results=stats,timing_us={k:[len(v),percentile(v,.5),percentile(v,.95)] for k,v in times.items()})


def main():
    assert __debug__ and len(sys.argv)==2
    arg = sys.argv[1]
    seal = HERE/'SEAL359C.md'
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
        print(result['results']['early/all'])
    else:
        print(encode(dict(pins=pins,**result)),flush=True)


if __name__=='__main__':
    main()
