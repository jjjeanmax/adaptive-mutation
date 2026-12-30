"""Paired benign local witness experiment, RAM only. See PLAN357B.md."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
from queue import Queue
from random import Random
import sys
import threading
from time import perf_counter_ns as now, sleep
import zlib

sys.path.insert(0,str(Path(__file__).absolute().parent))
from trial357 import HOME, TTL, KINDS_OF_WORK, PAGE, hashtext, encode, db, ordered, percentile
from workflow_phase_review.task_local_use import Claim, TaskMap, current_invocation, predict

FAULTS = ('clean','remoteCross','remoteLoss','noUse','noLocal','localCross','allCross','wrongAlone')
METHODS = ('local','supported','one_group')
ASSET = (('first','value-1'),('second','value-2'),('third','value-3'))


def run_job(handle, ready, port, session, response, finished):
    conn = db()
    conn.create_function('clock',0,now)
    conn.create_function('session_id',0,lambda:session)
    conn.execute('create table ledger(s, action, crc, stamp)')
    for k in KINDS_OF_WORK:
        conn.execute(f'create table result_{k}(val)')
        conn.execute(f"""create trigger complete_{k} after insert on result_{k}
                      begin insert into ledger values(session_id(),'{k}',new.val,clock()); end""")
    conn.execute('create table catalogue(k primary key,v)')
    conn.executemany('insert into catalogue values(?,?)',ASSET)
    conn.execute('create table vault(obj primary key,v)')
    conn.execute('create table seen(arg,hit,stored,stamp)')
    conn.execute("""create trigger store after insert on vault begin
             insert into seen values(new.v,null,new.obj,clock()); end""")
    def hit(key,result):
        conn.execute('insert into seen values(?,?,null,clock())',(key,result))
        return result
    conn.create_function('hit',2,hit)
    ready.put(current_invocation())
    command = handle.get()
    if not command:
        conn.close()
        return
    token,field,action,size,registration,visible,show = command
    start = now()
    port.put((token,field))
    zone,value,accepted,peer = response.get()
    first_received = now()
    before = now()
    audit = None
    if field=='content':
        key,body = value[0]
        if action=='lookup':
            used, = conn.execute('select hit(k,v) from catalogue where k=?',(key,)).fetchone()
        else:
            used, = conn.execute('insert into vault values (?,?) returning obj',('one',body)).fetchone()
        arg,found,written,first = conn.execute('select * from seen').fetchone()
        audit = (arg,found,written,used)
        activity = 'lookup' if written is None else 'copy'
        evidence = (zone,field,(key,body),audit)
    else:
        activity = {'items':'list','access':'permission','channel':'link'}[field]
        first = now()
        evidence = (zone,field,value,None)
    estimate = None
    if registration is not None:
        entered = now()
        answers = predict(registration, token, start, accepted, peer, visible, evidence if show else None)
        # The local consumer receives the three phase sets synchronously.
        received = now()
        estimate = (answers, entered, received)
    crc = zlib.crc32(repr(value).encode())
    for i in range(size):
        crc = zlib.crc32(PAGE,crc)
    if field=='content':
        for i,(k,v) in enumerate(value[1:],2):
            if activity=='lookup':
                conn.execute('select hit(k,v) from catalogue where k=?',(k,)).fetchone()
            else:
                conn.execute('insert into vault values (?,?)',(str(i),v))
        assert conn.execute('select count(*) from seen').fetchone()==(3,)
    conn.execute('insert into result_'+activity+' values(?)',(crc,))
    record, = conn.execute('select * from ledger').fetchall()
    finished.put((start,first_received,before,first,estimate,record))
    conn.close()


def execute(rng, chosen, normal, mode, size, fault, active):
    uid = lambda: '%032x'%rng.getrandbits(128)
    token = uid()
    ids = (uid(),uid())
    roots = (uid(),uid())
    authorizations = {ids[i]:i==normal for i in range(2)}
    commands = [Queue(),Queue()]
    ports = [Queue(),Queue()]
    startup = [Queue(),Queue()]
    response,finished = Queue(),Queue()
    workers = []
    for i in ordered(rng,[0,1]):
        t = threading.Thread(target=run_job,args=(commands[i],startup[i],ports[i],
               ids[i],response,finished),daemon=True)
        t.start()
        workers.append(t)
    ready = [q.get(timeout=5) for q in startup]
    assert ready[0].tid!=ready[1].tid
    field = dict(list='items',permission='access',lookup='content',link='channel',copy='content')[mode]
    # The committed assignment identifies which queue receives the job.
    schedule = db()
    schedule.execute('create table available (slot, job, accepted default 0)')
    schedule.executemany('insert into available(slot,job) values(?,?)',list(enumerate(roots)))
    actual,accepted = schedule.execute('update available set accepted=1 where slot=? returning slot,job',
                                       (chosen,)).fetchone()
    schedule.close()
    origin = ordered(rng,[0,1])
    cross = fault in ('allCross','wrongAlone','localCross')
    retired = fault in ('remoteLoss','wrongAlone')
    if fault in ('remoteCross','allCross'):
        accepted = roots[1-actual]
    if retired:
        accepted = None
    begin = now()
    registry = None
    if active:
        claims = tuple(Claim(ready[1-i if cross else i],roots[i],
                        'work' if i==normal else None, 'case' if i!=normal else None) for i in origin)
        stamp = now()
        registry = TaskMap(token,stamp,stamp+TTL,claims)
    prep = now()-begin
    commands[actual].put((token,field,mode,size,registry,fault!='noLocal',fault!='noUse'))
    stop = now()+5_000_000_000
    while True:
        candidates = [i for i,q in enumerate(ports) if not q.empty()]
        if candidates:
            break
        assert now()<stop
        sleep(0)
    peer, = candidates
    request,operation = ports[peer].get()
    assert request==token
    inlet = roots[1-peer if fault in ('remoteCross','allCross') else peer]
    if retired:
        inlet = None
    zone,value = {'items':('edge',tuple(k for k,_ in ASSET)),
                  'access':('inside',bool(ASSET)), 'channel':('other','transfer'),
                  'content':('inside',ASSET)}[operation]
    response.put((zone,value,accepted,inlet))
    start,received,before,first,estimate,record = finished.get(timeout=5)
    commands[1-actual].put(None)
    for t in workers:
        t.join(timeout=5)
        assert not t.is_alive()
    assert start<=received<=before<=first
    return (token,start,estimate,registry.expires if active else None), (first,record,authorizations,prep)


def run(seed,smoke):
    rng = Random(seed)
    plan = list(product(KINDS_OF_WORK,[1,128],FAULTS,range(1 if smoke else 12)))
    readings,outcomes = [],[]
    for pair,business in ordered(rng,list(product(range(len(plan)),(True,False)))):
        mode,size,cond,_ = plan[pair]
        normal = rng.randrange(2)
        chosen = normal if business else 1-normal
        order = ordered(rng,(False,True))
        values = {a:execute(rng,chosen,normal,mode,size,cond,a) for a in order}
        (control,begin,none,expiry),ref = values[False]
        assert none is expiry is None
        call,truth = values[True]
        readings.append(call)
        outcomes.append((pair,size,cond,mode,order[0],truth,begin,ref))
    return readings,outcomes


def score(readings,outcomes):
    count = defaultdict(lambda:defaultdict(Counter))
    by_load = defaultdict(lambda:defaultdict(Counter))
    totals = defaultdict(Counter)
    pairs = defaultdict(list)
    times = defaultdict(list)
    scope = set()
    for (token,start,(preds,entered,received),expiry),labels in zip(readings,outcomes,strict=True):
        pair,size,cond,mode,evaluated_first,truth,begin,ref = labels
        first,(who,what,checksum,stamp),roles,prep = truth
        first0,(who0,what0,checksum0,stamp0),roles0,_ = ref
        assert token not in scope and first<=entered<=received<=stamp
        scope.add(token)
        assert roles[who]==roles0[who0] and what==what0==mode and checksum==checksum0
        q = 'q0' if roles[who] else 'q'+str(1+KINDS_OF_WORK.index(what))
        span = stamp0-begin
        delivery = received-start
        assert stamp0>=first0>=begin and delivery>=0
        k = str(size)+'/'
        for name,value in [('compute',received-entered),('prepare',prep),('delivery',delivery),
                           ('active',stamp-start),('control',span),('added',stamp-start-span),
                           ('remaining',span-delivery)]:
            times[k+name].append(value)
        for method,p in zip(METHODS,preds,strict=True):
            good = p==(q,)
            in_time = good and received<min(stamp,expiry,start+span,start+TTL)
            v = dict(n=1, correct=int(good), exclusion=int(q not in p),
                     unresolved=int(len(p)>1), timely=int(in_time),
                     before_use=int(good and received<first),
                     with_prep=int(in_time and delivery+prep<min(span,TTL)))
            for z in [totals[method],count[cond+'/'+q][method],
                      by_load[cond+'/'+k+str(int(evaluated_first))][method]]:
                z.update(v)
            pairs[(pair,method)].append((q,cond,in_time,good))
    for (i,k),v in pairs.items():
        assert len(v)==2 and sum(x[0]=='q0' for x in v)==1
        assert v[0][1]==v[1][1]
        q = next(a[0] for a in v if a[0]!='q0')
        pair = dict(pairs=1,both=int(all(x[2] for x in v)),both_correct=int(all(x[3] for x in v)))
        totals[k].update(pair)
        count[v[0][1]+'/'+q][k].update(pair)
    timing = {k:[percentile(v,p) for p in (0.05,0.5,0.95,1)] for k,v in times.items()}
    return dict(total=totals,phase=count,load_order=by_load,us=timing)


def main():
    assert len(sys.argv)==2 and __debug__
    seed = sys.argv[1]
    smoke = seed=='--smoke'
    p = HOME/'SEAL357B.md'
    assert smoke or (len(seed)==40 and int(seed,16)>0 and not p.exists())
    calls,ledger = run(seed,smoke)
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
        print(r['total'],r['us'])
    else:
        print(encode(dict(seed=seed,sha256=seal,**r)),flush=True)


if __name__=='__main__':
    main()
