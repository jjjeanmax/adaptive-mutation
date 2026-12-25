"""Local read-only observer of numeric work shared by two enrolled streams."""
from hashlib import sha256
from itertools import product
from multiprocessing import get_context
from multiprocessing.connection import wait
from pathlib import Path
from random import SystemRandom
from secrets import token_hex
from time import perf_counter_ns as clock
import json
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_handoff import Ticket, Insert, Invocation, infer, DUE_NS, ALL

def require(test, why):
    if not test:
        raise ValueError(why)


def pack(value):
    return json.dumps(value, separators=(',',':'), allow_nan=False).encode('ascii')


def digest(value):
    return sha256(pack(value)).hexdigest()


def pull(c):
    if not c.poll(30):
        raise TimeoutError('no message')
    return c.recv()


def run(db, key, handler, cache, receiver, gate, sensor):
    db.execute('DELETE FROM sink')
    db.commit()
    events = []
    columns = []

    def authorize(action,table,column,source,trigger):
        if action==sqlite3.SQLITE_READ and table=='inbox' and column in ('k','body'):
            columns.append(column)
        return sqlite3.SQLITE_OK

    def observe(target,value):
        if events:
            return
        kind = {str:'text',bytes:'blob',int:'integer'}[type(value)]
        if kind=='integer' and value in (0,1):
            kind = 'bit'
        at = clock()
        events.append(at)
        sensor.send(Insert(key,target,tuple(columns),kind,start,at))

    db.set_authorizer(authorize)
    db.create_function('first_insert',2,observe)
    gate.wait(timeout=20)
    start = clock()
    rows = db.execute('SELECT k,body FROM inbox').fetchall()
    if not cache and handler <= 3:
        query = ('SELECT k,length(k) FROM inbox','SELECT k,body IS NOT NULL FROM inbox',
                 'SELECT k,k=? FROM inbox')[handler-1]
        data = db.execute(query,('K0000',) if handler==3 else ()).fetchall()
    else:
        convert = (lambda k,b:len(k),lambda k,b:int(b is not None),
                   lambda k,b:int(k=='K0000'),lambda k,b:'from_a_to_b',lambda k,b:b)[handler-1]
        data = [(k,convert(k,b)) for k,b in rows]
    db.executemany('INSERT INTO sink VALUES(?,?,?)',((k,v,receiver) for k,v in data))
    db.commit()
    end = clock()
    db.set_authorizer(None)
    require(len(events)==1, 'no first insert')
    results = [[k,v.hex() if type(v) is bytes else v,t]
               for k,v,t in db.execute('SELECT k,result,target FROM sink ORDER BY k')]
    return dict(key=key,start=start,end=end,count=len(results),digest=digest(results))


def worker(control, sensor, gate):
    tables = {}
    for n in (1,256):
        db = sqlite3.connect(':memory:',cached_statements=0)
        db.executescript('''
          CREATE TABLE inbox(k PRIMARY KEY,body);
          CREATE TABLE sink(k PRIMARY KEY,result,target);
          CREATE TRIGGER visible AFTER INSERT ON sink BEGIN
            SELECT first_insert(NEW.target,NEW.result);
          END;
        ''')
        db.executemany('INSERT INTO inbox VALUES(?,?)',
            (('K%04d'%i,bytes((17*i+31*j+7)%251 for j in range(16))) for i in range(n)))
        db.commit()
        tables[n] = db
    while (job:=control.recv()) is not None:
        n,cache,tasks = job
        for key,handler,receiver in tasks:
            control.send(run(tables[n],key,handler,cache,receiver,gate,sensor))
    for db in tables.values():
        db.close()


def sets(owner):
    others = sorted({0,1,2}-{owner})
    return tuple(tuple(sorted([owner,j])) for j in others)


def compare(ticket, event, received, other):
    primary = infer(ticket,event,received,exercise=True)
    target = event.receiver
    neighbor = (target+1)%3
    broad = (target,neighbor)
    # Both original owner lists contain the intended recipient. A corrupted
    # pair indicating the opposite assignment is a control only.
    assigned = set(ticket.sets[0]) & set(ticket.sets[1])
    flipped = neighbor if target in assigned else target
    wide = infer(Ticket(ticket.key,(broad,broad)),event,received,exercise=True)
    remaining = tuple({0,1,2} - set(ticket.sets[0]))
    empty = infer(Ticket(ticket.key,(ticket.sets[0],remaining)),event,received,exercise=True)
    common = infer(Ticket(ticket.key,sets(flipped)),event,received,exercise=True)
    foreign = infer(ticket,event._replace(key=other),received,exercise=True)
    missing = infer(ticket,None,received,exercise=True)
    values = (*primary,wide.full,empty.full,common.full,foreign.full,missing.full)
    decided = clock()
    return decided, values if decided < event.start+DUE_NS else (ALL,)*9


def observer(control,streams,output):
    while (tickets:=control.recv()) is not None:
        index = [0,0]
        control.send(True)
        for _ in range(4):
            ready = wait(streams,timeout=20)
            require(ready,'sensor timeout')
            chan = ready[0]
            event = chan.recv()
            received = clock()
            i = streams.index(chan)
            j = index[i]
            ticket,other = tickets[i][j],tickets[1-i][j].key
            index[i] += 1
            require(event.key==ticket.key,'unexpected invocation')
            decided,views = compare(ticket,event,received,other)
            output.send(dict(key=event.key,receiver=event.receiver,docs=ticket.sets,
                        columns=event.columns,kind=event.kind,views=views,
                        t=[event.start,event.observed,received,decided]))
        require(index==[2,2],'missing task')


def design(rng):
    cases = []
    for n,cache,rep,bits in product((1,256),range(2),range(2),product(range(2),repeat=4)):
        first = list(product(range(1,6),repeat=2))
        second = first.copy()
        rng.shuffle(second)
        cases.extend((n,cache,rep,bits,x+y) for x,y in zip(first,second,strict=True))
    rng.shuffle(cases)
    return cases


def collect(folder):
    rng = SystemRandom()
    cases = design(rng)
    require(len(cases)==3200,'session count')
    ctx = get_context('spawn')
    gate = ctx.Barrier(2)
    a,b,monitor = controls = [ctx.Pipe() for _ in range(3)]
    channels = [ctx.Pipe(duplex=False) for _ in range(2)]
    result,from_monitor = ctx.Pipe(duplex=False)
    procs = [ctx.Process(target=worker,args=(c[1],s[1],gate))
             for c,s in zip((a,b),channels,strict=True)]
    procs.append(ctx.Process(target=observer,args=(monitor[1],[s[0] for s in channels],from_monitor)))
    folder.mkdir(exist_ok=False)
    with (folder/'handoff128.jsonl').open('xb') as log,(folder/'truth128.jsonl').open('xb') as refs:
        try:
            for proc in procs:
                proc.start()
            for n,cache,rep,bits,handlers in cases:
                sid = token_hex(8)
                keys = [Invocation(sid,task,serial,token_hex(8)) for task in 'ab' for serial in (1,2)]
                receivers = [rng.randrange(3) for _ in keys]
                owners = [((r+rng.choice((1,2)))%3 if diff else r)
                          for diff,r in zip(bits,receivers,strict=True)]
                tickets = [Ticket(k,sets(owner)) for k,owner in zip(keys,owners,strict=True)]
                monitor[0].send([tickets[:2],tickets[2:]])
                require(pull(monitor[0]) is True,'enrollment')
                tasks = list(zip(keys,handlers,receivers,strict=True))
                a[0].send((n,cache,tasks[:2]))
                b[0].send((n,cache,tasks[2:]))
                answers = {}
                for _ in range(4):
                    response = pull(result)
                    response['t'].append(clock())
                    answers[response['key']] = response
                log.write(pack([answers[k] for k in keys])+b'\n')
                # The receiver has all four answers before it reads either result.
                facts = []
                for i,channel in enumerate((a,a,b,b)):
                    fact = pull(channel[0])
                    require(fact['key']==keys[i], 'wrong result')
                    facts.append(dict(fact,rep=rep,n=n,cache=cache,handler=handlers[i],
                                      receiver=receivers[i],owner=owners[i]))
                refs.write(pack(facts)+b'\n')
            for channel in controls:
                channel[0].send(None)
            for proc in procs:
                proc.join(20)
                require(proc.exitcode==0,'worker exit')
        finally:
            for proc in procs:
                if proc.is_alive():
                    proc.terminate()
                    proc.join(5)
    print(sys.version.split()[0],sqlite3.sqlite_version)


if __name__=='__main__':
    collect(Path(sys.argv[1]))
