"""Paired benign work. Python 3.12. All operational records remain in memory.

Use -I -B, argument --smoke or the frozen program commit. A separate observer
process receives no scenario, role of the selected client, timing target or end.
"""
from dataclasses import replace
from hashlib import sha256
from itertools import product
import json
from math import ceil
import multiprocessing as mp
from pathlib import Path
from queue import Queue
from random import Random
import sqlite3
import sys
import threading
from time import perf_counter_ns as now, sleep
import zlib

HOME = Path(__file__).absolute().parent
sys.path.insert(0,str(HOME.parents[1]/'experiments'/'article2-attack-state-lab-v02'))
from workflow_phase_review import task_lineage as L, task_service as S, task_secondary as D
from workflow_phase_review.task_pickup import Offer, PickupPolicy, Pickup, Snapshot, Inlet
from workflow_phase_review.task_assignment import register_unclassified, OPERATION, EXECUTION
from workflow_phase_review.task_replay import TaskPhaseObserver, QUEUE, COMPLETION

TTL = 250_000_000
KINDS = dict(owner=OPERATION, runtime=EXECUTION, queue=QUEUE, history=S.RESOURCE,
             service=S.RESULT, client=S.REQUEST, map=S.MAP, returned=D.RETURN_FIELDS,
             sink=D.SECONDARY_RESULTS, audit=L.AUDIT, dispatch=L.DISPATCH, process=L.RUNTIME,
             orders=L.ORDERS, anchors=L.ANCHORS, terminal=COMPLETION)
SOURCES = {k:dict(kinds=[v], max_age_ns=TTL) for k,v in KINDS.items()}
SOURCES['owner']['without_purpose'] = True
POLICY = PickupPolicy('broker','worker','user',TTL)
METHODS = ('base','process','pickup','peer','joint')
FAULTS = ('clean','noWorker','stale','workerCross','peerCross','common','noPeer','neither','incomplete')
KINDS_OF_WORK = ('list','permission','lookup','link','copy')


def short_rule(phases, proc, rows):
    # Rival classifiers. The selected ID and process table suffice if the
    # process observations are correct, isolated, unique and fully linked.
    if len(phases)!=2 or phases[0]!='q0' or proc is None:
        return phases
    roots = [r['root'] for r in rows['process'] if r['process']==proc and r['isolated']]
    if len(roots)!=1:
        return phases
    a,b = [any(r['root']==roots[0] for r in rows[k]) for k in ('orders','anchors')]
    if a==b:
        return phases
    return phases[:1] if a else phases[1:]


def observe(payload, method):
    key,token,start,cut,rows,issued,worker,peer,complete = payload
    identity = dict(binding=list(key[:5]), task_id=key[-1])
    policy = (replace(POLICY,inlet='endpoint') if method=='joint'
              else POLICY if method=='pickup' else None)
    o = TaskPhaseObserver(key,SOURCES,measured_work=True,pickup_policy=policy)
    reg = register_unclassified(identity,token,1,start)
    o.receive(reg['evidence_id'],'owner',reg['body'],now())
    fields = dict(operation_id=token,operation_version=1)
    for src,items in rows.items():
        b = dict(identity, source_id=src, kind=KINDS[src], asof_ns=cut)
        if src!='queue':
            b.update(fields)
        if src!='runtime':
            b.update(items=items, complete=complete if src=='audit' else True)
        o.receive(src,src,b,now())
    if policy:
        o.receive_pickup('offers','broker',issued,now())
        if worker:
            o.receive_pickup('picked','worker',worker,now())
        if method=='joint' and peer:
            o.receive_pickup('inlet','endpoint',peer,now())
    tick = now()
    a = o.decide(tick)
    p = a['phases']
    end = a['valid_until_ns']
    if method in ('process','peer'):
        snap = worker if method=='process' else peer
        pid = snap.rows[0].process if snap else None
        p = short_rule(p, pid, rows)
        if len(p)==1:
            end = start+TTL
    return p, tick, now(), end, a['reason']


def observer(pipe):
    pipe.send('ready')
    while True:
        work = pipe.recv()
        if work is None:
            return
        payload,methods = work
        for method in methods:
            pipe.send((method, *observe(payload,method)))


def ordered(rng, seq):
    return rng.sample(list(seq),len(seq))


def db():
    c = sqlite3.connect(':memory:', isolation_level=None)
    c.execute('PRAGMA temp_store=MEMORY')
    return c


def client(port, feedback, transaction, ready, private, command, size, progress, outcome):
    # A dedicated session per actual worker, not a phase or an identity in the request.
    with db() as c:
        c.create_function('session_id',0,lambda:private)
        c.create_function('mark',0,now)
        c.execute('create table evidence(session_id, activity, checksum, stamp)')
        for k in KINDS_OF_WORK:
            c.execute('create table done_'+k+'(checksum integer)')
            c.execute(f"""create trigger log_{k} after insert on done_{k}
                      begin insert into evidence values (session_id(),'{k}',new.checksum,mark()); end""")
        ready.put((str(threading.get_native_id()), now()))
        job = command.get()
        if job is None:
            return
        resource,field,data = job
        start = now()
        port.put((transaction,resource,field,start))
        reply = feedback.get()
        # SQLite records the actually used first field, independently of
        # the Python-side result. No access to these tables by the scorer.
        c.execute('create table observed(arg, result, written, stamp)')
        c.create_function('fingerprint',1,hashtext)
        c.execute('create table catalogue(k primary key, v)')
        c.execute("insert into catalogue values ('first','value-1'),('second','value-2'),('third','value-3')")
        c.execute('create table vault(obj primary key, body)')
        c.execute("""create trigger store after insert on vault begin
            insert into observed values(fingerprint(new.body),null,new.obj,mark()); end""")
        def log_hit(arg, result):
            c.execute('insert into observed values (?,?,null,mark())',(hashtext(arg),result))
            return result
        c.create_function('log_hit',2,log_hit)
        if field=='content':
            key,body = reply.get()
            before = now()
            if data=='lookup':
                result, = c.execute('select log_hit(k,v) from catalogue where k=?',(key,)).fetchone()
                rec = dict(query_digest=hashtext(key), matches=[result], stored_digest=None, object_id=None)
            elif data=='copy':
                target, = c.execute('insert into vault values (?,?) returning obj',('one',body)).fetchone()
                rec = dict(query_digest=None, matches=None, stored_digest=hashtext(body), object_id=target)
            else:
                raise ValueError(data)
            digest,hit,oid,stamp = c.execute('select * from observed').fetchone()
            proof = dict(observed_ns=stamp, input_digest=digest,
                         found_ids=[hit] if hit else None,write_id=oid)
            action = 'copy' if oid else 'lookup'
            first = stamp
            rec.update(id=transaction,part=1,used_ns=before)
            proof.update(id=transaction,part=1)
            sink, audit = [rec], [proof]
        else:
            action = {'items':'list','access':'permission','channel':'link'}[field]
            first = now()
            sink,audit = [],[]
        left = reply.qsize() if field=='content' else 0
        progress.put((sink,audit,first,now(),left))
        # No waiting for the observer. Process a variable-size local data block.
        material = (key,body) if field=='content' else reply
        crc = zlib.crc32(repr(material).encode())
        for _ in range(size):
            crc = zlib.crc32(PAGE,crc)
        if field=='content':
            for j in (2,3):
                k,b = reply.get()
                if action=='lookup':
                    c.execute('select log_hit(k,v) from catalogue where k=?',(k,)).fetchone()
                else:
                    c.execute('insert into vault values (?,?)',(str(j),b))
            assert c.execute('select count(*) from observed').fetchone()==(3,)
        c.execute('insert into done_'+action+' values (?)',(crc,))
        end = now()
        trail, = c.execute('select * from evidence').fetchall()
        outcome.put((trail,end))
    c.close()


PAGE = b'x'*262144


def hashtext(s):
    return sha256(s.encode()).hexdigest()


def trial(rng, pipe, pair, chosen, mode, load, fault):
    uid = lambda: '%032x'%rng.getrandbits(128)
    token,tx = uid(),uid()
    key = ('host',uid(),'boot','item','perf',uid())
    assert type(chosen) is bool
    # No account changes and no fixed position reveals the ordinary role.
    business = rng.randrange(2)
    chosen = business if chosen else 1-business
    session = (uid(),uid())
    route = (uid(),uid())
    authority = {session[i]:(i==business) for i in range(2)}
    orders = [dict(root=route[business],ticket=uid(),approved_ns=now())]
    c = db()
    c.execute('create table roster(slot primary key, rev, root, job, accepted default 0)')
    slots = [uid(),uid()]
    previous = {s:uid() for s in slots}
    for i in ordered(rng,[0,1]):
        c.execute('insert into roster(slot,rev,root,job) values(?,?,?,?)',
                  (slots[i],previous[slots[i]],route[i],uid()))
        c.execute('update roster set rev=? where slot=?',(uid(),slots[i]))
    sent = now()
    offers = [Offer(*row,'allocator',sent) for row in c.execute('select slot,rev,root,job from roster')]
    by_root = {a.root:a for a in offers}
    dispatch = [dict(root=a.root,job=a.job,sent_ns=sent,exclusive=True) for a in ordered(rng,offers)]
    initial = rng.randrange(2)
    # A preliminary routing hint can be revised before the actual transaction.
    c.execute('create table choice(slot)')
    c.execute('insert into choice values (?)',(slots[initial],))
    c.execute('update choice set slot=?',(slots[chosen],))
    taken,rev = c.execute("""update roster set accepted=1
                   where slot=(select slot from choice) returning slot,rev""").fetchone()
    acquired = now()
    commands = {s:Queue() for s in slots}
    inboxes = [Queue(),Queue()]
    ready = [Queue(),Queue()]
    response,progress,outcome = Queue(),Queue(),Queue()
    threads = []
    for i in ordered(rng, [0,1]):
        t = threading.Thread(target=client,args=(inboxes[i],response,tx,ready[i],session[i],
                  commands[slots[i]],load,progress,outcome),daemon=True)
        t.start()
        threads.append(t)
    instance = [r.get(timeout=5) for r in ready]
    assert instance[0][0]!=instance[1][0]
    processes = [dict(root=route[i],process=instance[i][0],started_ns=instance[i][1],isolated=True)
                 for i in ordered(rng,[0,1])]
    anchors = [dict(root=route[1-business],case_ref=uid(),confirmed_ns=now())]
    actor = 'user'
    recipient = slots.index(taken)
    w = Pickup(taken,rev,instance[recipient][0],actor,acquired)
    alt = by_root[route[1-recipient]]
    if fault in ('workerCross','common'):
        w = replace(w,slot=alt.slot,revision=alt.revision,process=instance[1-recipient][0])
    elif fault=='stale':
        w = replace(w,revision=previous[taken])
    field = dict(list='items',permission='access',lookup='content',link='channel',copy='content')[mode]
    src = {'items':'public','channel':'relay'}.get(field,'desk')
    zones = [dict(endpoint=e,zone=z,external=external) for e,z,external in
             [('public','edge',True),('relay','office',False),('desk','store',False),('server','store',False)]]
    c.execute('create table records(resource, k, v)')
    c.executemany("insert into records values('item',?,?)",
                  [('first','page1'),('second','page2'),('third','page3')])
    access = c.execute("select count(*) from records where resource='item'").fetchone()[0]==3
    history = [dict(endpoint='server',scope='item',access_ns=now(),target_ns=now())]
    methods = ordered(rng,METHODS)
    commands[taken].put(('item',field,mode))
    # Service identifies which dedicated receive queue actually presented the call.
    limit = now()+5_000_000_000
    while True:
        assert now()<limit
        candidates = [i for i,q in enumerate(inboxes) if not q.empty()]
        if candidates:
            break
        sleep(0)
    peer, = candidates
    transaction,resource,operation,start = inboxes[peer].get()
    observed = now()
    worker_pid = instance[peer][0]
    if fault in ('peerCross','common'):
        worker_pid = instance[1-peer][0]
    inlet = Inlet(transaction,worker_pid,observed)
    handle,entries,allowed = None,None,None
    pending,returned = [],[]
    if operation=='items':
        entries = [r[0] for r in c.execute('select k from records')]
        reply = entries
    elif operation=='access':
        allowed = access
        reply = allowed
    elif operation=='channel':
        handle = reply = uid()
    else:
        reply = c.execute('select k,v from records where resource=?',(resource,)).fetchall()
        entries = [resource]
        pages = Queue()
        for page in reply:
            pages.put(page)
        returned = [dict(id=transaction,part=1,returned_ns=now(),
                         key_digest=hashtext(reply[0][0]),body_digest=hashtext(reply[0][1]))]
    response.put(pages if operation=='content' else reply)
    sink,audit,first,cut,left = progress.get(timeout=5)
    if operation=='content':
        pending = [dict(operation_id=token,resource_kind='file',
                        admitted_units=len(reply),remaining_units=left)]
    call = dict(id=transaction,src=src,dst='server',channel=handle)
    rows = dict(runtime=[],queue=pending,history=history,
                client=[dict(call,fields=[operation])],
                service=[dict(call,items=entries,access=allowed)],map=zones,
                returned=returned,sink=sink,audit=audit,dispatch=dispatch,
                process=processes,orders=orders,anchors=anchors)
    broker = Snapshot(key,token,1,start,True,tuple(ordered(rng,offers)))
    worker = None if fault in ('noWorker','neither') else replace(broker,rows=(w,))
    frame = None if fault in ('noPeer','neither') else replace(broker,asof=cut,rows=(inlet,))
    payload = (key,token,start,cut,rows,broker,worker,frame,fault!='incomplete')
    pipe.send((payload,methods))
    forecasts = {}
    for index in range(len(methods)):
        if not pipe.poll(5):
            raise TimeoutError('no forecast')
        method,p,tick,issued,end,reason = pipe.recv()
        received = now()
        assert method==methods[index] and start<=first<=cut<tick<=issued<=received
        forecasts[method] = (p,index,tick,issued,received,end,reason)
    for slot in commands:
        if slot!=taken:
            commands[slot].put(None)
    for t in threads:
        t.join(timeout=5)
        assert not t.is_alive()
    c.close()
    # Do not unpack the output record or select its role for scoring yet.
    return (token,start,forecasts), (token,pair,mode,load,fault,first,authority,
                                   outcome.get(timeout=5),initial!=recipient,cut)


def encode(o):
    return json.dumps(o,sort_keys=True,separators=(',',':'))


def run(seed,smoke):
    rng = Random(seed)
    transport,remote = mp.Pipe()
    worker = mp.Process(target=observer,args=(remote,),daemon=True)
    worker.start()
    assert transport.recv()=='ready'
    design = list(product(KINDS_OF_WORK,[1,128],FAULTS,range(1 if smoke else 12)))
    plan = [(i,flag,mode,size,noise) for i,(mode,size,noise,_) in enumerate(design)
            for flag in (True,False)]
    calls,ledger = [],[]
    try:
        for i,flag,mode,size,noise in ordered(rng,plan):
            a,b = trial(rng,transport,i,flag,mode,size,noise)
            calls.append(a)
            ledger.append(b)
        transport.send(None)
        worker.join(timeout=10)
        assert worker.exitcode==0
    finally:
        if worker.is_alive():
            worker.terminate()
            worker.join()
        transport.close()
        remote.close()
    return calls,ledger


def percentile(values,prob):
    return round(sorted(values)[ceil(prob*len(values))-1]/1000,1)


def score(calls,ledger):
    from collections import Counter, defaultdict
    overall = defaultdict(Counter)
    count = defaultdict(lambda: defaultdict(Counter))
    by_load = defaultdict(lambda: defaultdict(Counter))
    by_order = defaultdict(lambda: defaultdict(Counter))
    latencies = defaultdict(list)
    pairs = defaultdict(list)
    types = Counter()
    seen = set()
    for (token,start,fc),rec in zip(calls,ledger,strict=True):
        tag,i,mode,size,cond,first,roles,((session,activity,crc,stamp),finished),changed,cut = rec
        assert token==tag and tag not in seen and activity==mode and cut<=stamp<=finished
        seen.add(tag)
        regular = roles[session]
        q = 'q0' if regular else 'q'+str(1+KINDS_OF_WORK.index(activity))
        types[q] += 1
        types['replaced'] += int(changed)
        types['work_verified'] += int(stamp<=finished)
        assert set(fc)==set(METHODS)
        for k,(p,j,t,a,r,lifetime,reason) in fc.items():
            assert p and len(p)==len(set(p)) and (len(p)>1 or lifetime is not None)
            ok = p==[q]
            late = r>=min(stamp,start+TTL,lifetime or start+TTL)
            timely = ok and not late
            v = dict(n=1, correct=int(ok), exclusion=int(q not in p),
                     unresolved=int(len(p)>1), timely=int(timely),
                     before_use=int(ok and r<first), received_active=int(r<stamp))
            for z in [overall[k],count[cond+'/'+q][k],by_load[cond+'/'+str(size)][k],
                      by_order[str(j+1)][k], by_order[str(j+1)+'/'+str(size)][k]]:
                z.update(v)
            pairs[(i,k)].append((q,cond,timely,ok,mode))
            latencies[k+'/delivery'].append(r-start)
            latencies[k+'/calculation'].append(a-t)
            latencies[k+'/transport'].append(r-a)
        latencies[str(size)+'/duration'].append(stamp-start)
        latencies[str(size)+'/first'].append(first-start)
    for (i,k),v in pairs.items():
        assert len(v)==2 and sum(x[0]=='q0' for x in v)==1
        assert v[0][1]==v[1][1] and v[0][-1]==v[1][-1]
        q = next(a[0] for a in v if a[0]!='q0')
        pair = dict(pairs=1,both=int(all(x[2] for x in v)),both_correct=int(all(x[3] for x in v)))
        overall[k].update(pair)
        count[v[0][1]+'/'+q][k].update(pair)
    times = {key:[percentile(vals,p) for p in (0.5,0.95,1)] for key,vals in latencies.items()}
    return dict(n=dict(types),total=overall,phase=count,load=by_load,position=by_order,us=times)


def main():
    if not __debug__ or len(sys.argv)!=2:
        raise SystemExit('use -I -B trial357.py --smoke or PROGRAM_COMMIT')
    seed = sys.argv[1]
    smoke = seed=='--smoke'
    assert smoke or (len(seed)==40 and int(seed,16)>0)
    if not smoke and (HOME/'SEAL357.md').exists():
        raise SystemExit('measurement already sealed')
    calls,ledger = run(seed,smoke)
    seal = hashtext(encode(calls))
    if not smoke:
        print(encode(dict(seed=seed,n=len(calls),forecasts_sha256=seal)),flush=True)
        for _ in range(1200):
            p = HOME/'SEAL357.md'
            if p.is_file() and seal in p.read_text('utf8'):
                break
            sleep(1)
        else:
            raise TimeoutError('no matching seal')
        assert seal==hashtext(encode(calls))
    r = score(calls,ledger)
    if smoke:
        print(r['total'])
        for k in ('q0','q1','q2','q3','q4','q5'):
            print(k,r['phase']['clean/'+k]['joint'])
    else:
        print(encode(dict(seed=seed,sha256=seal,**r)),flush=True)


if __name__=='__main__':
    main()
