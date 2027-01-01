"""434. Paired, passive observation of a concurrent result consumer."""
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import sys
from threading import Event, Lock, Thread
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from channel368 import commit, digest
from capture434b import fit, require
from phase_use_flow434 import Intake
from sink434 import setup, apply

ARMS = ('control','linear','side','bound','probe','structural','previous','history')
LINKS = ('full','loss','old','silent')
DESIGN = tuple(product(range(1,6),range(1,6),range(4),range(2),range(2),range(2),LINKS))


def make(sink,src,m):
    # The third intermediate is the sum of the first two. All paths exist.
    a,b = src&1,src>>1
    row = a*(m+1)-b*m-8,b-a-8,8
    first = ((1,1),(m,m+1),(m+1,m+2))
    last = (row,tuple(-v for v in row)) if sink in (1,3) else (row,)
    return sink,first,last


def observable(p):
    sink,first,last = p
    # Public facts of the particular installed receiver, not intent or role.
    return ((sink in (3,4,5),sink==4,sink==5),first,last)


def input_at(key,program,old_key,old_program,link,m):
    if link=='old':
        return (*old_key,(observable(old_program),))
    if link=='loss':
        return (*key,tuple(observable(make(program[0],x,m)) for x in range(4)))
    return (*key,(observable(old_program if link=='silent' else program),))


def work(queue,db,lock):
    while (job:=queue.get()) is not None:
        key,slot,replies = job
        arrival = now()
        with lock:
            begin = now()
            value, = db.execute('SELECT value FROM material WHERE id=1').fetchone()
            end = now()
        replies.put((key,slot,value,arrival,begin,end))


class Register(list):
    def __init__(self):
        super().__init__()
        self.done = Event()

    def append(self,item):
        super().append(item)
        self[0] = item[0],item[1],now()


def observe(inbox):
    while (job:=inbox.get()) is not None:
        flow,packet,box = job
        flow.consume(*packet)
        box.append((flow.answers(),now()))
        box.done.set()


def measure(env,arm,old_key,key,old_program,program,packet,swap):
    db,sink,queues,inbox,model = env
    flow = Intake()
    flow.bind(*old_key)
    flow.consume(*old_key,(observable(old_program),))
    prior = flow.answers()
    histories = [model.cursor(),model.cursor()]
    if arm=='history' and old_key[0]==key[0]:
        for h in histories:
            h.issue(0,'C')
            h.finish(200)
    replies,box = SimpleQueue(),Register()
    # Actual plan is installed in one transaction. Each arm uses a fresh
    # registration with the same logical key, just as in the paired control.
    db.execute('UPDATE binding SET generation=?, a=?, b=?, program=?',
               (1,*old_key[0],json.dumps(old_program)))
    db.commit()
    start = now()
    db.execute('UPDATE binding SET generation=?, a=?, b=?, program=?',
               (key[1],*key[0],json.dumps(program)))
    before = now()
    db.commit()
    ready = now()
    if arm=='side':
        flow.bind(*key)
        inbox.put((flow,packet,box))
    elif arm!='control':
        if arm=='bound':
            epoch,left,right,data = db.execute('SELECT * FROM binding').fetchone()
            number,u,v = json.loads(data)
            local = (number,tuple(map(tuple,u)),tuple(map(tuple,v)))
            flow.bind(*key)
            flow.consume((left,right),epoch,(observable(local),))
            out = flow.answers()
        elif arm=='previous':
            out = prior
        elif arm=='history':
            out = tuple(h.issue(int(key[0]==old_key[0]),'C') for h in histories)
        else:
            flow.bind(*key)
            flow.consume(*packet,mode=arm)
            out = flow.answers()
        box.append((out,now()))
        box.done.set()
    # Work starts independently of the observer in the side arm.
    for worker in (0,1):
        queues[worker].put((key,worker^swap,replies))
    messages = [replies.get(timeout=5),replies.get(timeout=5)]
    messages.sort(key=lambda t:t[1])
    epoch,left,right,data = db.execute('SELECT * FROM binding').fetchone()
    require(((left,right),epoch)==key)
    installed = json.loads(data)
    use = now()
    record = apply(sink,installed,tuple(t[2] for t in messages))
    end = now()
    if arm!='control':
        require(box.done.wait(timeout=5))
    pred = box[0] if box else None
    if arm=='history':
        for h in histories:
            h.finish(200)
    return (start,before,ready,pred,messages,use,end,record)


def collect(model,mini):
    rng = Random(434001 if mini else 434002)
    db = sqlite3.connect(':memory:',check_same_thread=False)
    db.executescript('''PRAGMA temp_store=MEMORY;
        CREATE TABLE material(id INTEGER PRIMARY KEY, value INTEGER);
        INSERT INTO material VALUES(1,1);
        CREATE TABLE binding(generation INTEGER, a INTEGER,b INTEGER,program TEXT);
        INSERT INTO binding VALUES(0,0,0,'');''')
    sink,lock = setup(),Lock()
    queues,inbox = (SimpleQueue(),SimpleQueue()),SimpleQueue()
    threads = [Thread(target=work,args=(q,db,lock)) for q in queues]
    threads.append(Thread(target=observe,args=(inbox,)))
    env = db,sink,queues,inbox,model
    rows = []
    for t in threads:
        t.start()
    try:
        cases = list(DESIGN)
        for block in range(1 if mini else len(ARMS)):
            value = rng.randrange(100,99999)
            db.execute('UPDATE material SET value=?',(value,))
            db.commit()
            rng.shuffle(cases)
            for case in (cases[:64] if mini else cases):
                old,new,src,flip,swap,replace,link = case
                m = rng.randrange(1,7)
                old_program = make(old,src,m)
                program = make(new,3-src if flip else src,m)
                base = 4*len(rows)+1
                old_key = (base,base+1),1
                key = ((base+2,base+3) if replace else old_key[0]),2
                packet = input_at(key,program,old_key,old_program,link,m)
                # Same registration and packet before clocks in all arms.
                order = list(ARMS)
                rng.shuffle(order)
                # Complete the preceding task in the same service.
                db.execute('UPDATE binding SET generation=?,a=?,b=?,program=?',
                           (1,*old_key[0],json.dumps(old_program)))
                db.commit()
                first = apply(sink,old_program,(value,value))
                runs = {arm:measure(env,arm,old_key,key,old_program,program,packet,swap)
                        for arm in order}
                rows.append((block,case,value,m,key,old_program,program,first,order,runs))
    finally:
        for q,t in zip((*queues,inbox),threads,strict=True):
            q.put(None)
            t.join()
        db.close()
        sink.close()
    return rows


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    smoke = sys.argv[1]=='--smoke'
    if not smoke:
        require(not any((HERE/p).exists() for p in ('seal434.json','results434.json')))
    model = fit()
    rows = collect(model,smoke)
    require(len(rows)==(64 if smoke else len(ARMS)*len(DESIGN)))
    if not smoke:
        seal = commit(rows,dict(repeats=len(ARMS),python=sys.version.split()[0],
                               table=digest(sorted((repr(k),v) for k,v in model.table.items()))),
                      'seal434.json')
    from verify434 import score
    result = score(rows,ARMS,LINKS,DESIGN,smoke)
    if smoke:
        print('Technical check only')
    else:
        require(digest(rows)==seal['observations'])
        with (HERE/'results434.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,**result),f,sort_keys=True,separators=(',',':'))
            f.write('\n')
        print('Scored',len(rows),'sets')
