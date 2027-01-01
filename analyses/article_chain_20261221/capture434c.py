"""434C. Observe the plan returned by the actual registration transaction."""
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import sys
from threading import Lock, Thread
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture434 import Register, observable, make, setup, apply, work, Intake, commit, digest, require
from phase_use_registry434 import Registry

ARMS = ('control','return','read','compute','precommit','lookup')
LINKS = ('catalogue','new')
DESIGN = tuple(product(range(1,6),range(1,6),range(4),range(2),range(2),range(2),LINKS))
WRITE = 'UPDATE binding SET generation=?, a=?, b=?, program=?'


def decode(text):
    number,u,v = json.loads(text)
    return observable((number,tuple(map(tuple,u)),tuple(map(tuple,v))))


def compute(key,record):
    generation,a,b,text = record
    flow = Intake()
    flow.bind(*key)
    flow.consume((a,b),generation,(decode(text),))
    return flow.answers()


def measure(env,arm,old_key,key,old_program,program,swap):
    db,sink,queues,registry = env
    replies,box = SimpleQueue(),Register()
    db.execute(WRITE,(1,*old_key[0],json.dumps(old_program)))
    db.commit()
    start = now()
    values = (key[1],*key[0],json.dumps(program))
    if arm in ('control','read','compute'):
        db.execute(WRITE,values)
    else:
        record, = db.execute(WRITE+' RETURNING *',values).fetchall()
        if arm=='precommit':
            out = registry.lookup(*key,record)
    before = now()
    db.commit()
    ready = now()
    if arm!='control':
        if arm in ('read','compute'):
            record = db.execute('SELECT * FROM binding').fetchone()
        if arm=='compute':
            out = compute(key,record)
        elif arm!='precommit':
            out = registry.lookup(*key,record)
            if arm=='lookup' and out==(63,63):
                out = compute(key,record)
        box.append((out,now()))
    # Both reading workers proceed, including on an unknown installation.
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
    return start,before,ready,(box[0] if box else None),messages,use,end,record


def collect(registry,mini):
    rng = Random(434011 if mini else 434012)
    db = sqlite3.connect(':memory:',check_same_thread=False)
    db.executescript('''PRAGMA temp_store=MEMORY;
        CREATE TABLE material(id INTEGER PRIMARY KEY, value INTEGER);
        INSERT INTO material VALUES(1,1);
        CREATE TABLE binding(generation INTEGER, a INTEGER,b INTEGER,program TEXT);
        INSERT INTO binding VALUES(0,0,0,'');''')
    sink,lock = setup(),Lock()
    queues = (SimpleQueue(),SimpleQueue())
    threads = [Thread(target=work,args=(q,db,lock)) for q in queues]
    env = db,sink,queues,registry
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
                m = rng.randrange(1,7) if link=='catalogue' else rng.randrange(7,13)
                old_program = make(old,src,m)
                program = make(new,3-src if flip else src,m)
                base = 4*len(rows)+1
                old_key = (base,base+1),1
                key = ((base+2,base+3) if replace else old_key[0]),2
                # Same registration before clocks in all arms.
                order = list(ARMS)
                rng.shuffle(order)
                # Complete the preceding task in the same service.
                db.execute('UPDATE binding SET generation=?,a=?,b=?,program=?',
                           (1,*old_key[0],json.dumps(old_program)))
                db.commit()
                first = apply(sink,old_program,(value,value))
                runs = {arm:measure(env,arm,old_key,key,old_program,program,swap)
                        for arm in order}
                rows.append((block,case,value,m,key,old_program,program,first,order,runs))
    finally:
        for q,t in zip(queues,threads,strict=True):
            q.put(None)
            t.join()
        db.close()
        sink.close()
    return rows


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    smoke = sys.argv[1]=='--smoke'
    if not smoke:
        require(not any((HERE/p).exists() for p in ('seal434c.json','results434c.json')))
    catalog = [json.dumps(make(i,j,m)) for i,j,m in product(range(1,6),range(4),range(1,7))]
    init = now()
    registry = Registry(catalog,decode)
    setup_ns = now()-init
    rows = collect(registry,smoke)
    require(len(rows)==(64 if smoke else len(ARMS)*len(DESIGN)))
    if not smoke:
        seal = commit(rows,dict(repeats=len(ARMS),python=sys.version.split()[0],
                               programs=digest(catalog),setup_ns=setup_ns),
                      'seal434c.json')
    from verify434 import score
    result = score(rows,ARMS,LINKS,DESIGN,smoke)
    from check434c import validate
    if smoke:
        print('Technical check only')
    else:
        require(digest(rows)==seal['observations'])
        with (HERE/'results434c.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,**result),f,sort_keys=True,separators=(',',':'))
            f.write('\n')
        validate(dict(seal=seal,**result))
        print('Scored',len(rows),'sets')
