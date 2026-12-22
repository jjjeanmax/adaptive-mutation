"""Isolated binary-control experiment. No external actions, no changes to any service."""
from contextlib import ExitStack, closing
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import random
import sqlite3
import sys
import tempfile
from time import monotonic_ns as now
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parent))
from adapter import AGE, MODES, SEQUENCE, decide, levels, trial_key, usable, wire
from enrolled import channel, check, get, message, send, start


def token():
    return uuid4().hex[:24]


def authority(pipe):
    # This process runs before randomization. Only delegations, scopes and deadlines enter.
    with closing(sqlite3.connect('authority.sqlite')) as db:
        db.execute('CREATE TABLE grants(id PRIMARY KEY,doc)')
        while True:
            work = get(pipe)
            if work=='done':
                send(pipe,'closed')
                break
            replies = []
            with db:
                for key,grant,deadline in work:
                    doc = dict(key=key,delegated=grant,signed=now(),end=deadline)
                    db.execute('INSERT INTO grants VALUES(?,?)',(key[3],wire(doc)))
                    replies.append(doc)
            send(pipe,replies)


def execute(op,tx):
    source,field = (None,('outside','items'),('inside','access'),
                    ('inside','content'),('peer','channel'),('inside','content'))[op]
    store = {'alpha':'record'}
    k, = store
    value = store[k]
    arg = value if op==5 else k
    side = tx if op==4 else None
    if op==1:
        result = sorted(store)
    if op==2:
        result = [arg in store]
    if op==3:
        result = ['match',next(item for item in store if item==arg)]
    if op==4:
        result = [source,side,'store']
    if op==5:
        result = ['copy',str(arg)]
    return dict(source=source,field=field,channel=side,page=[k,value],arg=arg,product=result)


def gates(owner,external):
    return {'internal':owner,'partner':external,'both':owner and external,'either':owner or external}


def worker(pipe,bus,fd):
    key,op,source,begin,missing = get(pipe)
    t = now()
    data = execute(op,key[3])
    permit = gates(1,1)[source]
    check(permit==1)
    readings = []
    for i,(x,y) in enumerate(SEQUENCE):
        value = gates(x,y)[source]
        if i!=missing:
            readings.append([x,y,value,now()])
    send(bus,dict(key=key,start=t,work=data,samples=readings))
    packet = get(pipe)
    accepted = now()
    deadline_check = now()
    answers = usable(packet,key,begin,deadline_check)
    used = now()
    # Read-only comparison. The exercise never acts on the forecast.
    blob = wire([key[3],data['product']])
    check(len(blob)<256 and os.pwrite(fd,blob,256*(int(key[4])-1))==len(blob))
    written = now()
    send(pipe,[dict(key=key,received=accepted,checked=deadline_check,
                    applied=used,written=written,answers=answers,sha=sha256(wire(packet)).hexdigest()),
               dict(driver=source,operation=op)])


def readback(pipe,files):
    check(get(pipe)=='finish')
    values = []
    for i,fd in enumerate(files):
        for v in range(2):
            ident,result = json.loads(os.pread(fd,256,v*256).rstrip(b'\x00'))
            values.append([ident,i,v+1,result,now()])
    send(pipe,values)


def submit(desk,sid,epoch,tasks,cells,files,spec,v):
    a,b,mode = spec
    inputs = []
    pending = []
    for (first,second,previous,current,m1,m2),task,cell in zip((a,b),tasks,cells):
        op,role,flip = (first,previous,m1) if v==1 else (second,current,m2)
        source = 'partner' if role else 'internal'
        if mode in ('delegate','wrong'):
            source = 'partner'
        if mode=='mixed':
            source = 'either' if role else 'both'
        if mode=='same':
            source = 'internal'
        key = trial_key(sid,epoch,task,token(),v,token(),cell)
        profile = dict(key=key,op=op,source=source,flip=flip,role=role,
                       grant=(mode in ('delegate','wrong') and not role))
        inputs.append(profile)
        pending.append(random.SystemRandom().randrange(5) if mode=='loss' else None)
    begin = now()
    send(desk,[[r['key'],r['grant'],begin+AGE] for r in inputs])
    grants = get(desk)
    at = now()
    rows = []
    for r,doc in zip(inputs,grants):
        rows.append(dict(key=r['key'],order=dict(doc,received=at,
                         delegated=doc['delegated']^(mode=='wrong')),mark=bool(r['role']^r['flip'])))
    with ExitStack() as stack:
        inbox,bus = channel(stack,True)
        owners,links = {},{}
        for i in random.SystemRandom().sample([0,1],2):
            link,peer = channel(stack)
            pid = start(stack,worker,peer,bus,files[i])
            owners[pid]=i
            links[i]=link
            peer.close()
        for i,r in enumerate(inputs):
            send(links[i],[r['key'],r['op'],r['source'],begin,pending[i]])
        for _ in inputs:
            pid,event = message(inbox)
            seen = now()
            row = rows[owners.pop(pid)]
            check(row['key']==event['key'])
            row['report']=dict(event,seen=seen)
        tick = now()
        predictions = decide(rows,begin,tick)
        issued = now()
        for i,r in enumerate(rows):
            send(links[i],dict(key=r['key'],answers=predictions[i],tick=tick,issued=issued))
        receipts = []
        for i,r in enumerate(inputs):
            ack,used = get(links[i])
            receipts.append(ack)
            check(used==dict(driver=r['source'],operation=r['op']))
            r.update(used)
        return dict(rows=rows,begin=begin,tick=tick,issued=issued,answers=predictions),inputs,receipts


def run(db,desk,spec):
    sid,epoch = token(),token()
    tasks,cells = [token(),token()],[token(),token()]
    with ExitStack() as stack:
        files = [stack.enter_context(tempfile.TemporaryFile(dir='.')).fileno() for _ in cells]
        reader,child = channel(stack)
        start(stack,readback,child,files)
        child.close()
        results = [submit(desk,sid,epoch,tasks,cells,files,spec,v) for v in (1,2)]
        send(reader,'finish')
        records = get(reader)
        with db:
            for tx,pos,version,result,stamp in records:
                db.execute('INSERT INTO product VALUES(?,?,?,?,?)',(tx,cells[pos],version,wire(result),stamp))
        return list(zip(*results))


def design():
    rng = random.SystemRandom()
    def positions():
        rows = levels()
        masks = list(product(range(2),repeat=2))*25
        rng.shuffle(rows)
        rng.shuffle(masks)
        return [r+m for r,m in zip(rows,masks)]
    schedule = [[a,b,m] for m in MODES for a,b in zip(positions(),positions())]
    rng.shuffle(schedule)
    return schedule


def main(smoke):
    with ExitStack() as stack:
        desk,child = channel(stack)
        desk.settimeout(45)
        child.settimeout(180)
        start(stack,authority,child)
        child.close()
        schedule = design()
        if smoke:
            schedule = [next(x for x in schedule if x[2]==m and x[0][0]==op)
                        for m in MODES for op in range(1,6)]
        db = stack.enter_context(closing(sqlite3.connect('result.sqlite')))
        db.execute('CREATE TABLE product(tx PRIMARY KEY,cell,v,data,stamp)')
        raw = wire(schedule)
        with open('schedule.json','xb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        print(sha256(raw).hexdigest(),flush=True)
        check(input()=='begin')
        files = [stack.enter_context(open(n+'.jsonl','xb')) for n in ('issued','reference','received')]
        for i,spec in enumerate(schedule,1):
            for file,row in zip(files,run(db,desk,spec)):
                file.write(wire(row))
            if i%100==0:
                print(i,flush=True)
        send(desk,'done')
        check(get(desk)=='closed')
        db.executescript("""ATTACH DATABASE 'authority.sqlite' AS initial;
          CREATE TABLE orders AS SELECT * FROM initial.grants;
          DETACH DATABASE initial;""")
        for f in files:
            f.flush()
            os.fsync(f.fileno())


if __name__=='__main__':
    check(sys.argv[1:] in (['smoke'],['full']))
    main(sys.argv[1]=='smoke')
