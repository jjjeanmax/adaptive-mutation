"""Paired, benign six-job batches. No network, private data, VM or disk database.

Users of this file must keep the clock, admission log and final execution
receipt independent of the three simulated assignment report channels.
These are separate records in one process, not independent organisations.
"""
from collections import Counter, defaultdict
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from queue import Queue
from random import Random
import sys
from threading import Thread
from time import perf_counter_ns as now, sleep
import zlib

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
from trial357 import TTL, SOURCES, KINDS, PAGE, hashtext, register_unclassified, db, percentile
from workflow_phase_review import task_shared_assignment as s
from workflow_phase_review.task_replay import read_observation

MODES = ('list','permission','lookup','link','copy')
REFERENCE = dict(zip(MODES, ('q1','q2','q3','q4','q5')))
FAULTS = ('clean','loss','pairs','random','one','two','all','partial',
          'incomplete','late','revision','receiver')
METHODS = ('base','catalogue','dispatcher','separate','mixed','shared','dependent')
CH = s.CHANNELS
N = 6


def perm(rng, seq):
    return rng.sample(list(seq), len(seq))


def encode(a):
    return json.dumps(a, separators=(',',':'), sort_keys=True)


def initialize():
    con = db()
    con.create_function('mark', 0, now)
    con.create_function('fingerprint', 1, hashtext)
    con.executescript("""
        create table admission(destination primary key, revision, owner unique, target unique);
        create table consumed(destination primary key, revision, owner unique, moment);
        create table records(k primary key, v);
        insert into records values('first','page1'),('second','page2'),('third','page3');
        create table opened(destination primary key, channel);
        create table vault(obj primary key, body);
        create table activity(task primary key, method, stamp, arg, found, written);
        create trigger stored after insert on vault begin
            insert into activity values(new.obj,'copy',mark(),fingerprint(new.body),null,new.obj);
        end;
    """)
    def record(task, method, key, answer):
        arg, hit = (hashtext(key), answer) if method=='lookup' else (None,None)
        con.execute('insert into activity values(?,?,mark(),?,?,null)',(task,method,arg,hit))
        return answer
    con.create_function('observed',4,record)
    return con


def assignment(rng, mode, regular):
    uid = lambda: '%032x'%rng.getrandbits(128)
    slots = [s.Slot(uid(),uid(),None) if i<regular else s.Slot(uid(),None,uid()) for i in range(N)]
    jobs = tuple(s.Job(('host',uid(),'boot','item','perf',uid()),uid(),1,uid()) for _ in slots)
    ordered = perm(rng, slots)
    workload = tuple((job, uid(), uid()) for job in jobs)
    return (mode, workload, tuple(perm(rng,slots)), tuple(ordered), uid(), uid(),
            perm(rng,range(N)), perm(rng,range(N)), tuple(tuple(rng.randrange(2)
                for _ in jobs) for _ in CH),tuple(perm(rng,range(N)) for _ in CH))


def build(con, design):
    mode, work, slots, truth, batch, revision, shift, pairing, mask, orders = design
    jobs = tuple(w[0] for w in work)
    con.executemany('insert into admission values(?,?,?,?)',
                    [(j.receiver, revision, j.token, t.name) for j,t in zip(jobs,truth)])
    # Three interfaces to a common simulated appointment. This is a shared
    # dependency even in the nominal conditions. A bad catalogue is out of model.
    assigned = tuple(t.name for t in truth)
    remote = tuple(con.execute('select target from admission where destination=? and revision=?',
                   (job.receiver, revision)).fetchone()[0] for job in jobs)
    worker = tuple(con.execute('select target from admission where owner=?',(job.token,)).fetchone()[0]
                   for job in jobs)
    book = s.Book(batch, 'item', revision, now(), slots, jobs, True)
    channels = tuple(s.Channel(name,batch,'item',revision,now(),
                     tuple((jobs[i],(targets[i],)) for i in order))
                     for name,targets,order in zip(CH,(assigned,remote,worker),orders))
    return book, channels, now()


def variants(design, book, channels, cutoff, uses, fault):
    _, _, _, truth, _, _, shift, pairing, mask, _ = design
    jobs = book.jobs
    actual = [t.name for t in truth]
    rotated = actual.copy()
    for i,j in zip(shift,shift[1:]+shift[:1]):
        rotated[i] = actual[j]
    result = []
    for k,c in enumerate(channels):
        if fault=='loss' or (fault=='pairs' and k==2):
            continue
        rows = []
        for j, choice in c.rows:
            i = jobs.index(j)
            if fault=='random' and not mask[k][i]:
                continue
            if fault=='partial' and k==2 and i in shift[:3]:
                continue
            if fault=='pairs':
                p = pairing.index(i)
                if p%2!=k:
                    choice = tuple(sorted((actual[i],actual[pairing[p^1]])))
            if k < dict(one=1,two=2,partial=2,all=3).get(fault,0):
                choice = (rotated[i],)
            rows.append((j,choice))
        result.append(replace(c,rows=tuple(rows),
                      received=cutoff if k==1 and fault=='late' else c.received))
    if fault=='incomplete':
        book = replace(book,complete=False)
    if fault in ('revision','receiver'):
        use = uses[shift[0]]
        use = (replace(use,revision='stale') if fault=='revision' else
               replace(use,job=replace(use.job,receiver=uses[shift[1]].job.receiver)))
        uses = tuple(use if i==shift[0] else u for i,u in enumerate(uses))
    switched = tuple((t.ticket is None)!=(truth[actual.index(r)].ticket is None)
                     for t,r in zip(truth,rotated))
    return book, tuple(result), cutoff, uses, switched


def observations(samples):
    for job, start, cut, rows, received in samples:
        key = job.key
        ident = dict(binding=list(key[:5]), task_id=key[-1])
        reg = register_unclassified(ident,job.token,job.version,start)
        yield key,read_observation(key,SOURCES,True,reg['evidence_id'],'owner',reg['body'],
                                   received,measured_work=True)
        for src, items in rows.items():
            body = dict(ident,source_id=src,kind=KINDS[src],asof_ns=cut)
            if src!='queue':
                body.update(operation_id=job.token,operation_version=job.version)
            if src!='runtime':
                body.update(complete=True,items=items)
            yield key,read_observation(key,SOURCES,True,job.token+'-'+src,src,body,received,
                                       measured_work=True)


def start_job(con, mode, record, revision, batch, history):
    job, tx, handle = record
    field = dict(list='items',permission='access',lookup='content',link='channel',copy='content')[mode]
    src = {'items':'public','channel':'relay'}.get(field,'desk')
    start = now()
    dest, rev, owner, stamp = con.execute(
        'insert into consumed select destination,revision,owner,mark() from admission '
        'where destination=? returning *',(job.receiver,)).fetchone()
    observed = s.Use(replace(job,receiver=dest,token=owner),batch,'item',rev,stamp,now())
    read = now()
    entries, access, channel = None, None, None
    returned, sink, audit, pending = [], [], [], []
    if field=='items':
        entries = [r[0] for r in con.execute('select k from records')]
        con.execute("select observed(?,'list',null,?)",(dest,len(entries))).fetchone()
    elif field=='access':
        access = bool(con.execute("select observed(?,'permission',null,exists("
                                  "select * from records))",(dest,)).fetchone()[0])
    elif field=='channel':
        channel, = con.execute("insert into opened values (?,?) returning "
                               "observed(destination,'link',null,channel)",(dest,handle)).fetchone()
    else:
        entries = ['item']
        reply = con.execute('select k,v from records order by rowid').fetchall()
        key, body = reply[0]
        returned = [dict(id=tx,part=1,returned_ns=now(),key_digest=hashtext(key),
                         body_digest=hashtext(body))]
        before = now()
        hits = query = stored = target = None
        if mode=='lookup':
            hit, = con.execute("select observed(?,'lookup',k,v) from records where k=?",
                               (dest,key)).fetchone()
            hits, query = [hit], hashtext(key)
        else:
            target, = con.execute('insert into vault values (?,?) returning obj',(dest,body)).fetchone()
            stored = hashtext(body)
        sink = [dict(id=tx,part=1,used_ns=before,query_digest=query,matches=hits,
                     stored_digest=stored,object_id=target)]
        stamp, arg, match, oid = con.execute('select stamp,arg,found,written from activity '
                                             'where task=?',(dest,)).fetchone()
        audit = [dict(id=tx,part=1,observed_ns=stamp,input_digest=arg,
                      found_ids=[match] if match else None,write_id=oid)]
        pending = [dict(operation_id=job.token,resource_kind='file',
                        admitted_units=len(reply),remaining_units=len(reply)-1)]
    cut = now()
    call = dict(id=tx,src=src,dst='server',channel=channel)
    zones = [dict(endpoint=e,zone=z,external=external) for e,z,external in
             [('public','edge',True),('relay','office',False),('desk','store',False),('server','store',False)]]
    payload = dict(runtime=[],queue=pending,history=history,
                   client=[dict(call,fields=[field])],service=[dict(call,items=entries,access=access)],
                   map=zones,returned=returned,sink=sink,audit=audit,dispatch=[],process=[],
                   orders=[],anchors=[])
    material = reply if field=='content' else (entries,access,channel)
    return (job,start,cut,payload,now()),observed,read,material

def decision(keys, journal, tick, records, packet, method):
    observer = s.AssignmentCohort(keys, SOURCES, journal, TTL,
                domains=s.DEPENDENT if method=='dependent' else s.SINGLE,
                rule=method if method in ('separate','mixed') else 'shared')
    if method=='base':
        return observer.cut(tick,keys,records)
    book, channels, cutoff, uses = packet
    return observer.estimate(tick,records,book,channels,cutoff,uses)


def compute(inbox, delivery):
    journal = s.Journal()
    while (item := inbox.get()) is not None:
        try:
            kind, packet = item
            if kind=='roles':
                book,channels,cutoff = packet
                by_key = s.roles(book,s.constraints(book,channels,cutoff,TTL))
                answer = [by_key.get(j.key) for j in book.jobs]
            else:
                samples, signal = packet
                keys = tuple(row[0].key for row in samples)
                tick = now()
                out = decision(keys,journal,tick,observations(samples),signal,'shared')
                answer = (tick,[(r['phases'],r['valid_until_ns']) for r in out])
            delivery.put((kind,answer,now()))
        except Exception as exc:
            delivery.put(('error',exc,now()))


def collect(delivery, finished):
    while (item := delivery.get()) is not None:
        finished.put((*item,now()))


def execute(design, size, observe, inbox, finished):
    con = initialize()
    mode, work = design[:2]
    book, channels, cutoff = build(con, design)
    if observe:
        inbox.put(('roles',(book,channels,cutoff)))
    assert con.execute('select count(*) from records').fetchone()==(3,)
    opened = now()
    assert con.execute('select v from records where k=?',('first',)).fetchone()
    history = [dict(endpoint='server',scope='item',access_ns=opened,target_ns=now())]
    samples, uses, reads, materials = zip(*(start_job(con,mode,w,book.revision,book.batch,history)
                                         for w in work))
    if observe:
        inbox.put(('phase',(samples,(book,channels,cutoff,uses))))
    ends = []
    con.execute('create table done(destination primary key, checksum, moment)')
    for value, use in zip(materials, uses):
        crc = zlib.crc32(encode(value).encode())
        for _ in range(size):
            crc = zlib.crc32(PAGE,crc)
        end, = con.execute('insert into done values(?,?,mark()) returning moment',
                           (use.job.receiver,crc)).fetchone()
        ends.append(end)
    # No wait for either prediction before the entire workload finishes.
    actual = dict(con.execute('select task,method from activity'))
    accepted = dict(con.execute("select c.owner,a.target from consumed c join admission a "
                                "on c.destination=a.destination and c.revision=a.revision "
                                "and c.owner=a.owner"))
    assert accepted=={j.token:t.name for j,t in zip(book.jobs,design[3])}
    assert [u.job for u in uses]==list(book.jobs)
    assert len(actual)==len(uses)==con.execute('select count(*) from done').fetchone()[0]
    con.close()
    clock = dict(first=reads[0]-cutoff, duration=ends[-1]-cutoff)
    if not observe:
        return clock, None
    r, p = [finished.get(timeout=10) for _ in range(2)]
    for kind, answer, _, _ in (r,p):
        if kind=='error':
            raise answer
    assert (r[0],p[0])==('roles','phase')
    roles, before_sent, before_arrived = r[1:]
    (tick, live), sent, arrived = p[1:]
    assert cutoff<=before_sent<=before_arrived<=arrived and tick<=sent<=arrived
    timed = dict(roles=roles,live=live,starts=[a[1] for a in samples],reads=reads,ends=ends,
                 cutoff=cutoff,before_sent=before_sent,before_arrived=before_arrived,
                 tick=tick,sent=sent,arrived=arrived,expires=book.received+TTL)
    return clock,(samples,book,channels,cutoff,uses,timed,actual)


def controls(book, channels, base, valid, method):
    # Positive labels come only from the same closed, validated catalogue.
    if not valid:
        return base
    order = {slot.name for slot in book.slots if slot.ticket}
    all_names = {slot.name for slot in book.slots}
    seen = ({} if method=='catalogue' else
            next((dict(c.rows) for c in channels if c.source==CH[0]),{}))
    result = []
    for job,p in zip(book.jobs,base):
        choices = set(seen.get(job,all_names))
        result.append(p[:1] if choices<=order else p[1:] if order.isdisjoint(choices) else p)
    return result


def compare(design, observed, journals):
    samples,book,channels,cutoff,uses,timed,actual = observed
    keys = tuple(row[0].key for row in samples)
    records = list(observations(samples))
    tick = timed['tick']
    base = [r['phases'] for r in decision(keys,s.Journal(),tick,records,None,'base')]
    calls = {}
    for fault in FAULTS:
        *packet,changed = variants(design,book,channels,cutoff,uses,fault)
        calls[fault] = {'base':base}
        for method in ('shared','dependent','separate','mixed'):
            out = decision(keys,journals[method,fault],tick,records,packet,method)
            assert all(not r['automatic_defender_action_authorized'] for r in out)
            calls[fault][method] = [r['phases'] for r in out]
            if method=='shared':
                valid = all(r['assignment_status'] in ('feasible','infeasible_shared') for r in out)
                for k in ('dispatcher','catalogue'):
                    calls[fault][k] = controls(*packet[:2],base,valid,k)
                if fault=='clean':
                    assert timed['live']==[(r['phases'],r['valid_until_ns']) for r in out]
    # The audit sidecar uses the pre-injection roster and the recorded first use.
    # No claim of independent labelling of a real attack.
    label = [(j.token, t.ticket is not None, actual[j.receiver])
             for j,t in zip(book.jobs,design[3])]
    return calls, label, changed


def measure(seed, smoke):
    rng = Random(seed)
    plan = perm(rng, [(mode,i) for mode in MODES for i in range(1 if smoke else 12)])
    inbox, delivery, finished = Queue(), Queue(), Queue()
    threads = [Thread(target=compute,args=(inbox,delivery),daemon=True),
               Thread(target=collect,args=(delivery,finished),daemon=True)]
    for t in threads:
        t.start()
    cache, audit = [], []
    for mode,i in plan:
        regular = (3,3,3,3,3,3,3,3,1,5,0,6)[i]
        design = assignment(rng,mode,regular)
        size = 4 if i%2==0 else 64
        clocks = {}
        for active in perm(rng,[False,True]):
            clocks[int(active)], detail = execute(design,size,active,inbox,finished)
            if active:
                observed = detail
        cache.append((design,observed,size,clocks))
    inbox.put(None)
    delivery.put(None)
    for t in threads:
        t.join(timeout=3)
        assert not t.is_alive()
    forecasts = []
    journals = defaultdict(s.Journal)
    for design,observed,size,clocks in cache:
        calls,labels,changed = compare(design,observed,journals)
        forecasts.append(([x[0] for x in labels],size,clocks,observed[-2],calls))
        audit.append((labels,changed))
    return forecasts, audit

def status(expected, ans):
    return 'correct' if ans==[expected] else 'ambiguous' if expected in ans else 'excluded'


def evaluate(forecasts,audit):
    stats = defaultdict(Counter)
    live = defaultdict(Counter)
    delays = defaultdict(list)
    for (tokens,size,clocks,t,calls),(refs,changed) in zip(forecasts,audit,strict=True):
        assert tokens==[x[0] for x in refs]
        mixed = len({r for _,r,_ in refs})>1
        segment = 'mixed' if mixed else 'homogeneous'
        assert len({name for _,_,name in refs})==1 and len(refs)==N
        expected = ['q0' if ticket else REFERENCE[name] for _,ticket,name in refs]
        for fault, methods in calls.items():
            for method in METHODS:
                answers = methods[method]
                results = [status(y,p) for y,p in zip(expected,answers,strict=True)]
                for scope in (segment,'all'):
                    counter = stats[f'{fault}/{method}/{scope}']
                    counter.update(results)
                    counter.update(jobs=N,groups=1,full=int(set(results)=={'correct'}),
                                   switched=sum(changed) if fault in ('one','two','all','partial') else 0)
                if fault in ('one','two','all','partial'):
                    for switched, result in zip(changed,results):
                        part = 'changed' if switched else 'same'
                        stats[f'{fault}/{method}/{part}'].update(['jobs',result])
                for q,result in zip(expected,results):
                    stats[f'{fault}/{method}/{q}'].update(['jobs',result])
        for z in ('first','duration'):
            delays[f'{size}/{z}_control'].append(clocks[0][z])
            delays[f'{size}/{z}_live'].append(clocks[1][z])
            delays[f'{size}/{z}_paired_delta'].append(clocks[1][z]-clocks[0][z])
        for name,value in (('role_latency',t['before_arrived']-t['cutoff']),
                           ('phase_calculation',t['sent']-t['tick']),
                           ('phase_received',t['arrived']-t['cutoff'])):
            delays[f'{size}/{name}'].append(value)
        full = True
        for i,(q,ref) in enumerate(zip(expected,refs)):
            correct_role = t['roles'][i]==('ticket' if ref[1] else 'case')
            read, start, end = t['reads'][i],t['starts'][i],t['ends'][i]
            sent = correct_role and t['before_sent']<min(read, t['expires'])
            ready = correct_role and t['before_arrived']<min(read, t['expires'])
            pred, expiry = t['live'][i]
            result = status(q,pred)
            in_time = bool(expiry and start<=t['tick']<=t['arrived']<min(end,expiry)
                           and t['arrived']-start<=TTL)
            correct = result=='correct' and in_time
            full &= correct
            for key in ('all',q,str(size),segment):
                z = live[key]
                z.update([result])
                z.update(jobs=1,timely=int(correct),role_sent=int(sent),role_received=int(ready),
                         late_after_end=int(t['arrived']>=end))
        for key in ('all',str(size),segment):
            live[key].update(groups=1,all_timely=int(full))
    for z in list(stats.values())+list(live.values()):
        for event in ('correct','excluded','ambiguous'):
            z.setdefault(event,0)
        assert z['jobs']==sum(z[k] for k in ('correct','excluded','ambiguous'))
    # Keep counters sparse for phases to avoid duplicate zero cells.
    keep = {k:{name:v for name,v in vals.items() if v}
            for k,vals in stats.items() if k.split('/')[-1] in ('mixed','all','homogeneous')
            or k.split('/')[1] in ('shared','dependent')}
    return dict(static=keep,live=live,
                timing_us={k:[len(v),percentile(v,.5),percentile(v,.95)] for k,v in delays.items()})


def main():
    assert __debug__ and len(sys.argv)==2
    arg = sys.argv[1]
    smoke = arg=='--smoke'
    seal = HERE/'SEAL359B.md'
    if not smoke:
        assert len(arg)==40 and not seal.exists()
    forecasts, audits = measure(971 if smoke else int(arg,16), smoke)
    pins = dict(commit=arg, groups=len(forecasts),
                forecasts_sha256=sha256(encode(forecasts).encode()).hexdigest())
    if not smoke:
        print(encode(pins),flush=True)
        for _ in range(1200):
            if seal.is_file() and pins['forecasts_sha256'] in seal.read_text('utf8'):
                break
            sleep(1)
        else:
            raise TimeoutError('no commitment')
        assert pins['forecasts_sha256']==sha256(encode(forecasts).encode()).hexdigest()
    result = evaluate(forecasts,audits)
    if smoke:
        print(result['live']['all'])
        for k in FAULTS:
            print(k,*[result['static'][f'{k}/{m}/all'].get('correct',0) for m in METHODS])
    else:
        print(encode(dict(pins=pins,**result)),flush=True)


if __name__=='__main__':
    main()
