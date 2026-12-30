"""Matched local/IPC comparison for an identical read. No actions, RAM only."""
from collections import defaultdict, Counter
from itertools import product
import multiprocessing as mp
from pathlib import Path
from queue import Queue
from random import Random
import sys
import threading
from time import perf_counter_ns as now, sleep
import zlib

sys.path.insert(0,str(Path(__file__).absolute().parent))
from trial357 import HOME, TTL, PAGE, hashtext, encode, db, ordered, percentile
from workflow_phase_review.task_local_use import (
    current_invocation, TaskMap, Claim, feasible, interpret_use)

STAGES = ('read','field','confirmed')
WAYS = ('local','ipc','control')
CONDITIONS = ('distinct','same','changed')


def forecast(facts,fields,observed,audit):
    """The first two predictions concern the eventual use of this read.

    Within this trial only two kinds of use exist. The field-specific
    forecast is deliberately conditional on *no re-selection*.
    """
    roster,local,worker,inlet = facts
    possible = feasible(tuple(roster),local,worker,inlet)[2]
    roles = {roster[k] for k in possible}
    if roles=={'approved'}:
        return ('q0',)
    prefix = ('q0',) if 'approved' in roles else ()
    options = ('q3','q5')
    if observed is not None and audit is None:
        key,body = fields
        if key!=body and observed in fields:
            options = ('q3',) if observed==key else ('q5',)
    if audit is not None:
        arg,hit,target,used = audit
        if fields[0]==fields[1]:
            # Byte equality removes the early signal. A measured match
            # or storage event may still distinguish the two operations.
            if arg==fields[0] and hit==used and used and target is None:
                options = ('q3',)
            elif arg==fields[1] and target==used and used and hit is None:
                options = ('q5',)
        else:
            result = interpret_use('inside','content',fields,audit)
            if result:
                options = (result,)
    return prefix+options


def server(connection):
    connection.send(True)
    while True:
        job = connection.recv()
        if job is None:
            return
        connection.send(forecast(*job))


def measure(pipe,args):
    entered = now()
    if pipe is None:
        result = forecast(*args)
    else:
        pipe.send(args)
        result = pipe.recv()
    return result,entered,now()


def execute(plan,way,conn):
    token,first,final,fields,size,worker,role,roots,sessions,ordering = plan
    # Fresh in-memory database for each execution. Keep setup outside all times.
    sql = db()
    sql.execute('create table catalogue(k primary key, v)')
    sql.execute("insert into catalogue values (?, 'match')",(fields[0],))
    sql.execute('create table objects(obj primary key, body)')
    sql.execute('create table seen(arg, found, written, stamp)')
    sql.execute('create table source(k,v)')
    sql.execute('insert into source values (?,?)',fields)
    sql.create_function('clock',0,now)
    sql.execute("""create trigger store after insert on objects begin
        insert into seen values(new.body,null,new.obj,clock()); end""")
    def record(arg,result):
        sql.execute('insert into seen values(?,?,null,clock())',(arg,result))
        return result
    sql.create_function('record',2,record)
    sql.execute('create table result(v)')
    sql.execute('create table closed(id, v, stamp)')
    sql.create_function('recipient',0,lambda:sessions[worker])
    sql.execute("""create trigger done after insert on result begin
        insert into closed values(recipient(),new.v,clock()); end""")
    # Two registered candidates in one process. The second remains alive
    # across the measured call. Neither application nor destination waits
    # for the next execution before recording its own completion.
    ready,stop = Queue(),threading.Event()
    def standby():
        ready.put(current_invocation())
        stop.wait(timeout=15)
    other = threading.Thread(target=standby,daemon=True)
    other.start()
    current = current_invocation()
    peer = ready.get(timeout=5)
    jobs = tuple(Claim(current if i==worker else peer,roots[i],
                       'order' if role==i else None,None if role==i else 'case')
                 for i in ordering)
    reg = TaskMap(token,now(),now()+TTL,jobs)
    # This comparison assumes correct identity and agreement. The other
    # two identities are fixed conditions, NOT fresh independent witnesses.
    selected = roots[worker]
    route = None if way=='local' else conn
    active = way!='control'
    start = now()
    value = sql.execute('select k,v from source').fetchone()
    facts=({j.root:'approved' if j.ticket else 'case' for j in jobs},
           reg.local(token,start),selected,selected)
    out = []
    if active:
        out.append(measure(route,(facts,value,None,None)))
    picked = now()
    parcel = value[first]
    if active:
        out.append(measure(route,(facts,value,parcel,None)))
    # Re-selection, if any, is made only after the field forecast.
    actual = value[final]
    execute_at = now()
    if final==0:
        used, = sql.execute('select record(k,v) from catalogue where k=?',(actual,)).fetchone()
    else:
        used, = sql.execute("insert into objects values('local',?) returning obj",(actual,)).fetchone()
    seen,found,stored,committed = sql.execute('select * from seen').fetchone()
    if active:
        out.append(measure(route,(facts,value,None,(seen,found,stored,used))))
    crc = zlib.crc32(actual.encode())
    for _ in range(size):
        crc = zlib.crc32(PAGE,crc)
    sql.execute('insert into result values(?)',(crc,))
    record, = sql.execute('select * from closed').fetchall()
    objects = sql.execute('select count(*) from objects').fetchone()[0]
    sql.close()
    stop.set()
    other.join(5)
    assert not other.is_alive()
    return (start,out,reg.expires),(picked,execute_at,committed,record,objects,found,stored)


def collect(seed,smoke):
    rng = Random(seed)
    transport,remote = mp.Pipe()
    child = mp.Process(target=server,args=(remote,),daemon=True)
    child.start()
    assert transport.recv() is True
    combos = list(product(CONDITIONS,(0,1),(1,128),range(1 if smoke else 24)))
    uid = lambda: '%032x'%rng.getrandbits(128)
    scores,truth = [],[]
    for pair,ordinary in ordered(rng,list(product(range(len(combos)),(True,False)))):
        cond,final,size,_ = combos[pair]
        role = rng.randrange(2)
        worker = role if ordinary else 1-role
        first = 1-final if cond=='changed' else final
        fields = ('value','value' if cond=='same' else 'content')
        sessions = (uid(),uid())
        token = uid()
        plan = (token,first,final,fields,size,worker,role,(uid(),uid()),sessions,ordered(rng,[0,1]))
        order = ordered(rng,WAYS)
        data = {way:execute(plan,way,transport) for way in order}
        scores.append((token,{k:data[k][0] for k in WAYS}))
        truth.append((token,pair,cond,size,final,sessions[role],order,{k:data[k][1] for k in WAYS}))
    transport.send(None)
    child.join(10)
    assert child.exitcode==0
    return scores,truth


def score(scores,truth):
    phase,load,position = (defaultdict(Counter) for _ in range(3))
    pairs,times = defaultdict(list),defaultdict(list)
    totals = Counter()
    seen = set()
    for (token,r),(tag,pair,cond,size,final,business,order,a) in zip(scores,truth,strict=True):
        assert token==tag and token not in seen
        seen.add(token)
        assert len({m[3][:2] for m in a.values()})==1
        for picked,execute_at,committed,(session,crc,stamp),objects,hit,stored in a.values():
            assert picked<=execute_at<=committed<=stamp
            assert objects==final and ((not objects and hit=='match' and stored is None)
                                    or (objects and hit is None and stored=='local'))
        _,_,_,(session,_,_),objects,_,_ = a['control']
        q = 'q0' if session==business else 'q5' if objects else 'q3'
        s0 = r['control'][0]
        bounds = [a['control'][0]-s0,a['control'][1]-s0,a['control'][3][2]-s0]
        totals['measured']+=1
        for way in WAYS:
            start,out,expiry = r[way]
            k = str(size)+'/'+way
            duration = a[way][3][2]-start
            times[k+'/duration'].append(duration)
            times[k+'/operator'].append(a[way][1]-start)
            if way=='control':
                continue
            times[k+'/added'].append(duration-bounds[-1])
            other = 'local' if way=='ipc' else 'ipc'
            for j,(p,entered,received) in enumerate(out):
                assert start<=entered<=received and len(set(p))==len(p)>0
                line = STAGES[j]+'/'+way
                other_prediction = r[other][1][j][0]
                if way=='local':
                    totals['disagree']+=int(p!=other_prediction)
                ok = p==(q,)
                actual_limit = (a[way][0],a[way][1],a[way][3][2])[j]
                timely = ok and received<min(start+TTL,expiry,actual_limit,start+bounds[j])
                before = ok and received<min(start+TTL,expiry,a[way][1],start+bounds[1])
                v = dict(n=1, correct=int(ok),timely=int(timely), exclusion=int(q not in p),
                         unresolved=int(len(p)>1),before_sql=int(before),
                         in_order=int(ok and received<actual_limit))
                phase[cond+'/'+line+'/'+q].update(v)
                load[cond+'/'+line+'/'+str(size)].update(v)
                position[line+'/'+str(order.index(way)+1)].update(v)
                pairs[(pair,cond,line)].append((q,timely,before,ok))
                times[k+'/'+STAGES[j]].append(received-start)
                times[k+'/'+STAGES[j]+'_cost'].append(received-entered)
    matched = defaultdict(Counter)
    for (pair,cond,line),v in pairs.items():
        assert len(v)==2 and sum(x[0]=='q0' for x in v)==1
        matched[cond+'/'+line].update(dict(pairs=1,both=int(all(x[1] for x in v)),
                  both_before=int(all(x[2] for x in v)),both_correct=int(all(x[3] for x in v))))
    tim = {k:[percentile(v,p) for p in (0.05,0.5,0.95,1)] for k,v in times.items()}
    return dict(total=totals,phase=phase,load=load,position=position,pairs=matched,us=tim)


def main():
    assert len(sys.argv)==2 and __debug__
    seed = sys.argv[1]
    smoke = seed=='--smoke'
    p = HOME/'SEAL357C.md'
    assert smoke or (len(seed)==40 and int(seed,16)>0 and not p.exists())
    calls,ledger = collect(seed,smoke)
    seal = hashtext(encode(calls))
    if not smoke:
        print(encode(dict(seed=seed,n=len(calls),forecasts_sha256=seal)),flush=True)
        for _ in range(1200):
            if p.is_file() and seal in p.read_text('utf8'):
                break
            sleep(1)
        else:
            raise TimeoutError('no matching seal')
        assert seal==hashtext(encode(calls))
    r = score(calls,ledger)
    if smoke:
        print(r['total'],r['pairs']['distinct/confirmed/local'])
    else:
        print(encode(dict(seed=seed,sha256=seal,**r)),flush=True)


if __name__=='__main__':
    main()
