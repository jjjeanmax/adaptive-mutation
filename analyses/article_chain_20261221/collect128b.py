"""Exercise an independent reservation delivery and the effect of common errors."""
import sqlite3
import sys
from pathlib import Path
from collect128 import (clock, pull, require, sets, design, digest, get_context, wait,
                        token_hex, SystemRandom, Ticket, Insert, Invocation, infer, pack,
                        ALL, DUE_NS)
from phase_reservation import Booking, corroborate


def registrar(orders, grants):
    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE reservation(id TEXT PRIMARY KEY, target, alternate)')
    while (batch:=orders.recv()) is not None:
        with db:
            db.executemany('INSERT INTO reservation VALUES(?,?,?)',
                           ((key.call,allowed,other) for key,allowed,other in batch))
        committed = clock()
        snapshot = [(key,db.execute('SELECT target,alternate FROM reservation WHERE id=?',
                                    (key.call,)).fetchone()) for key,_,_ in batch]
        grants.send((committed,snapshot))
    db.close()


def database(n):
    db = sqlite3.connect(':memory:',cached_statements=0)
    db.executescript('''
      CREATE TABLE inbox(k PRIMARY KEY,body NOT NULL);
      CREATE TABLE sink(k PRIMARY KEY,result,target);
      CREATE TRIGGER visible AFTER INSERT ON sink BEGIN
        SELECT inserted(NEW.target,NEW.result);
      END;
    ''')
    db.executemany('INSERT INTO inbox VALUES(?,?)',
        (('K%04d'%i,bytes((17*i+31*j+7)%251 for j in range(16))) for i in range(n)))
    db.commit()
    return db


def operation(db, n, key, h, cache, target, gate, sensor):
    db.execute('DELETE FROM sink')
    db.commit()
    cols, first = [], []
    limit = min(2,n)

    def access(action,table,column,source,trigger):
        if action==sqlite3.SQLITE_READ and table=='inbox' and column in ('k','body'):
            cols.append(column)
        return sqlite3.SQLITE_OK

    def inserted(receiver,value):
        if len(first)>=limit:
            return
        first.append(value)
        if len(first)==limit:
            kind = {str:'text',bytes:'blob',int:'integer'}[type(first[0])]
            if kind=='integer' and first[0] in (0,1):
                kind = 'bit'
            changed = first[0]!=first[1] if kind=='bit' and len(first)==2 else None
            sensor.send((Insert(key,receiver,tuple(cols),kind,start,clock()),changed))

    db.set_authorizer(access)
    db.create_function('inserted',2,inserted)
    gate.wait(timeout=20)
    start = clock()
    rows = db.execute('SELECT k,body FROM inbox ORDER BY rowid').fetchall()
    if not cache and h<=3:
        sql = ('SELECT k,length(k) FROM inbox','SELECT k,body IS NOT NULL FROM inbox',
               'SELECT k,k=? FROM inbox')[h-1]
        data = db.execute(sql+' ORDER BY rowid',('K0000',) if h==3 else ()).fetchall()
    else:
        convert = (lambda k,b:len(k),lambda k,b:int(b is not None),
                   lambda k,b:int(k=='K0000'),lambda k,b:'from_a_to_b',lambda k,b:b)[h-1]
        data = [(k,convert(k,b)) for k,b in rows]
    db.executemany('INSERT INTO sink VALUES(?,?,?)',((k,v,target) for k,v in data))
    db.commit()
    end = clock()
    db.set_authorizer(None)
    require(len(first)==limit, 'missing observation')
    results = [[k,v.hex() if type(v) is bytes else v,t]
               for k,v,t in db.execute('SELECT k,result,target FROM sink ORDER BY k')]
    return dict(key=key,start=start,end=end,count=len(results),digest=digest(results))


def worker(control, sensor, gate):
    tables = {n:database(n) for n in (1,256)}
    while (job:=control.recv()) is not None:
        n,cache,tasks = job
        for key,h,target in tasks:
            control.send(operation(tables[n],n,key,h,cache,target,gate,sensor))
    for db in tables.values():
        db.close()


def estimates(tickets,bookings,event,changed,received):
    good,bad = tickets
    enrolled,other = bookings
    def use(ticket,grant,check=False):
        return corroborate(ticket,event,received,grant,exercise=True,
                           changed=changed if check else None,complete_values=True)
    views = (infer(good,event,received,exercise=True).full,
             infer(bad,event,received,exercise=True).full,
             use(good,enrolled),use(bad,enrolled),use(good,other),use(bad,other),
             use(good,None),use(good,enrolled,True),use(bad,other,True))
    decided = clock()
    return decided,views if decided < event.start+DUE_NS else (ALL,)*9


def observer(control,streams,grants,output):
    while (enrollment:=control.recv()) is not None:
        booked, batch = pull(grants)
        arrived = clock()
        require([t[0].key for t in enrollment]==[k for k,_ in batch],'grant sequence')
        books = [tuple(Booking(key,x,booked,arrived) for x in options) for key,options in batch]
        index = [0,2]
        control.send(True)
        for _ in range(4):
            ready = wait(streams,timeout=20)
            require(ready,'sensor timeout')
            chan = ready[0]
            event,changed = chan.recv()
            received = clock()
            i = streams.index(chan)
            j = index[i]
            index[i] += 1
            require(event.key==enrollment[j][0].key,'sensor channel')
            decided,views = estimates(enrollment[j],books[j],event,changed,received)
            output.send(dict(key=event.key,receiver=event.receiver,docs=enrollment[j][0].sets,
                              columns=event.columns,kind=event.kind,changed=changed,views=views,
                              booked=booked,arrived=arrived,reservations=batch[j][1],
                              t=[event.start,event.observed,received,decided]))
        require(index==[2,4],'incomplete session')


def collect(folder):
    rng = SystemRandom()
    cases = design(rng)
    ctx = get_context('spawn')
    gate = ctx.Barrier(2)
    a,b,monitor = controls = [ctx.Pipe() for _ in range(3)]
    channels = [ctx.Pipe(duplex=False) for _ in range(2)]
    result,from_monitor = ctx.Pipe(duplex=False)
    orders,submit = ctx.Pipe(duplex=False)
    grants,send = ctx.Pipe(duplex=False)
    procs = [ctx.Process(target=worker,args=(c[1],s[1],gate))
             for c,s in zip((a,b),channels,strict=True)]
    procs.append(ctx.Process(target=registrar,args=(orders,send)))
    procs.append(ctx.Process(target=observer,args=(monitor[1],[s[0] for s in channels],
                                                 grants,from_monitor)))
    folder.mkdir(exist_ok=False)
    with (folder/'handoff128b.jsonl').open('xb') as log,(folder/'truth128b.jsonl').open('xb') as refs:
        try:
            for proc in procs:
                proc.start()
            for n,cache,rep,bits,handlers in cases:
                sid = token_hex(8)
                keys = [Invocation(sid,task,serial,token_hex(8)) for task in 'ab' for serial in (1,2)]
                receivers = [rng.randrange(3) for _ in keys]
                owners = [((r+rng.choice((1,2)))%3 if diff else r)
                          for diff,r in zip(bits,receivers,strict=True)]
                orders = [(k,o,(r+1)%3 if r==o else r)
                          for k,o,r in zip(keys,owners,receivers,strict=True)]
                submit.send(orders)
                monitor[0].send([(Ticket(k,sets(o)),Ticket(k,sets(bad))) for k,o,bad in orders])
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
                facts = []
                for i,channel in enumerate((a,a,b,b)):
                    fact = pull(channel[0])
                    require(fact['key']==keys[i], 'wrong result')
                    facts.append(dict(fact,rep=rep,n=n,cache=cache,handler=handlers[i],
                                      receiver=receivers[i],owner=owners[i]))
                refs.write(pack(facts)+b'\n')
            for channel in controls:
                channel[0].send(None)
            submit.send(None)
            for proc in procs:
                proc.join(20)
                require(proc.exitcode==0,'worker exit')
        finally:
            for proc in procs:
                if proc.is_alive():
                    proc.terminate()
                    proc.join(5)


if __name__=='__main__':
    collect(Path(sys.argv[1]))
