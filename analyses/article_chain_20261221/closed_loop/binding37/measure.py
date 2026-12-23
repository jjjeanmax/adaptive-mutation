"""Two equal-width local writes per task. Never watches files outside this run."""
from contextlib import ExitStack, closing
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import socket
import sqlite3
import struct
import sys
import tempfile
from time import monotonic_ns as now
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parent))
from adapter import AGE, CONDITIONS, SOURCES, apply, decide, levels, wire
from enrolled import channel, check, get, send, start

rng = random.SystemRandom()
WIDTH = 160


def token():
    return uuid4().hex[:20]


def identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


def pass_file(bus, fd, data):
    payload = wire(data)
    check(bus.sendmsg([payload], [(socket.SOL_SOCKET,socket.SCM_RIGHTS,struct.pack('i',fd))])
          == len(payload))


def transfer(bus, stack, credentials=False):
    space = socket.CMSG_SPACE(struct.calcsize('i')) + socket.CMSG_SPACE(struct.calcsize('3i'))
    payload,aux,flags,_ = bus.recvmsg(2048,space)
    check(not flags)
    sender = handle = None
    for level,kind,value in aux:
        check(level == socket.SOL_SOCKET)
        if kind == socket.SCM_RIGHTS:
            check(handle is None)
            handle, = struct.unpack('i',value)
            stack.callback(os.close,handle)
        else:
            check(kind == socket.SCM_CREDENTIALS and sender is None)
            sender,_,_ = struct.unpack('3i',value)
    check((sender is not None)==credentials and handle is not None)
    return sender,handle,json.loads(payload)


def authority(pipe):
    rng = random.SystemRandom()
    with closing(sqlite3.connect('authority.sqlite')) as db:
        db.execute('CREATE TABLE grants(id PRIMARY KEY,doc)')
        while True:
            batch = get(pipe)
            if batch=='done':
                send(pipe,'closed')
                return
            with ExitStack() as stack:
                files = {}
                for _ in range(4):
                    _, handle, cell = transfer(pipe,stack)
                    check(cell not in files and os.fstat(handle).st_size==0)
                    files[cell] = handle
                check(len(set(map(identity,files.values()))) == 4)
                grants = []
                with db:
                    for key,cells in batch:
                        check(len(cells)==2 and set(cells)<=files.keys())
                        doc = dict(key=key,cells=cells,assigned=rng.choice(cells),signed=now())
                        db.execute('INSERT INTO grants VALUES(?,?)',(key[3],wire(doc)))
                        grants.append(doc)
                send(pipe,grants)
                check(get(pipe)=='inspect')
                headers = []
                for cell,fd in files.items():
                    check(os.fstat(fd).st_size==WIDTH)
                    ticket = os.pread(fd,20,0).decode('ascii')
                    headers.append(dict(cell=cell,ticket=ticket,stamp=now()))
                send(pipe,headers)


def executor(pipe):
    # Only the one-use identifier selects the command to run. No fallback
    # to a supplied opcode, a predicted role or a caller-provided target.
    with closing(sqlite3.connect('service.sqlite')) as db:
        db.execute('CREATE TABLE jobs(ticket PRIMARY KEY,tx,op,sender,redeemed)')
        db.execute('CREATE UNIQUE INDEX used ON jobs(tx) WHERE redeemed IS NOT NULL')
        while True:
            entries = get(pipe)
            if entries=='done':
                send(pipe,'closed')
                break
            with db:
                db.executemany('INSERT INTO jobs VALUES(?,?,?,?,NULL)',entries)
            send(pipe,'ready')
            keys = get(pipe)
            answers = []
            with db:
                for key,selected in keys:
                    stamp = now()
                    tx = key[3]
                    row = db.execute('UPDATE jobs SET redeemed=? WHERE ticket=? AND tx=? '
                                     'AND redeemed IS NULL RETURNING op',(stamp,selected,tx)).fetchone()
                    check(row is not None)
                    data = operate(row[0],tx)
                    answers.append(dict(key=key,ticket=selected,started=stamp,work=data))
            send(pipe,answers)


def operate(op,tx):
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


def writer(pipe, bus, fd):
    # The worker does not receive a cell name, role or fault mode.
    ticket, tx, data = get(pipe)
    payload = ticket.encode('ascii')+wire([tx,data])
    check(len(payload) <= WIDTH)
    check(os.pwrite(fd,payload.ljust(WIDTH,b' '),0) == WIDTH)
    pass_file(bus,fd,[ticket,now()])


def reader(pipe,files):
    check(get(pipe)=='finish')
    results = []
    for cell,fd in files.items():
        raw = os.pread(fd,WIDTH+1,0)
        check(len(raw)==WIDTH)
        results.append([cell,raw.decode('ascii'),now()])
    send(pipe,results)


def observe(pipe):
    while True:
        task = get(pipe)
        if task=='done':
            send(pipe,'closed')
            return
        frame,begin = task
        tick = now()
        results = decide(frame,begin,tick)
        packet = dict(results=results,tick=tick,issued=now())
        send(pipe,packet)


def project(rows, original, mode):
    opposite = {}
    for row in rows:
        a,b = row['order']['cells']
        opposite.update({a:b,b:a})
        if mode=='wrong_order':
            row['order']['assigned'] = opposite[row['order']['assigned']]
    frame = dict(rows=rows)
    for name,suffix in zip(SOURCES,'dfh'):
        events = [r.copy() for r in original[name]]
        rng.shuffle(events)
        if mode in ('wrong_'+suffix,'all_maps') or (mode=='registry' and suffix in 'df'):
            for e in events:
                e['cell'] = opposite[e['cell']]
        frame[name] = None if mode=='lost_'+suffix else events
    return frame


def submit(stack, desk, service, observer, keys, spec, v):
    begin = now()
    cells = [[token(),token()] for _ in keys]
    files = {c:stack.enter_context(tempfile.TemporaryFile(dir='.')).fileno()
             for pair in cells for c in pair}
    names = {identity(fd):c for c,fd in files.items()}
    check(len(names)==4)
    send(desk,list(zip(keys,cells)))
    for c in rng.sample(list(files),4):
        pass_file(desk,files[c],c)
    grants = get(desk)
    observed = now()
    reading,peer = channel(stack)
    start(stack,reader,peer,files)
    peer.close()
    inbox,bus = channel(stack,True)
    pids, links = {}, {}
    for c in rng.sample(list(files),4):
        link,peer = channel(stack)
        pids[start(stack,writer,peer,bus,files[c])] = c
        links[c] = link
        peer.close()
    entries, requests, route = [], [], {}
    rows = []
    for i,(key,group,doc) in enumerate(zip(keys,cells,grants)):
        op = spec[i][v]
        other_op = rng.choice([j for j in range(1,6) if j!=op]) if rng.randrange(2) else op
        selected = token()
        other = token()
        target = group.index(doc['assigned']) ^ spec[i][v+2]
        route[selected],route[other] = group[target],group[1-target]
        for k,t,kind in ((key,selected,op),(key[:3]+[token(),key[4]],other,other_op)):
            entries.append([t,k[3],kind,token()])
            requests.append([k,t])
        rows.append(dict(key=key,order=dict(doc,seen=observed),
                         service=dict(key=key,tickets=rng.sample([selected,other],2),selected=selected)))
    rng.shuffle(entries)
    send(service,entries)
    check(get(service)=='ready')
    rng.shuffle(requests)
    send(service,requests)
    replies = get(service)
    returned = now()
    for r in rows:
        s = r['service']
        selected, = [e for e in replies if e['ticket']==s['selected']]
        check(r['key']==selected['key'])
        s.update(started=selected['started'],work=selected['work'],seen=returned)
    records = {name:[] for name in SOURCES}
    for r in rng.sample(replies,4):
        ticket = r['ticket']
        c = route[ticket]
        stamp = now()
        send(links[c],[ticket,r['key'][3],r['work']['product']])
        records['dispatch'].append(dict(ticket=ticket,cell=c,stamp=stamp,seen=now()))
    for _ in range(4):
        pid,fd,(ticket,written) = transfer(inbox,stack,True)
        c = names[identity(fd)]
        check(pids[pid]==c and os.fstat(fd).st_size==WIDTH)
        records['descriptor'].append(dict(ticket=ticket,cell=c,stamp=written,seen=now()))
    send(desk,'inspect')
    heads = get(desk)
    stamp = now()
    records['header'] = [dict(x,seen=stamp) for x in heads]
    frame = project(rows, records, spec[2])
    send(observer,[frame,begin])
    packet = get(observer)
    received = now()
    checked = now()
    decisions = [apply(packet,k,begin,checked) for k in keys]
    applied = now()
    receipt = dict(received=received,checked=checked,applied=applied,answers=decisions,
                   sha=sha256(wire(packet)).hexdigest())
    send(reading,'finish')
    products = get(reading)
    return dict(begin=begin,frame=frame,**packet),dict(records=records,replies=replies),receipt,products


def run(db,desk,service,observer,spec):
    session,tasks = [token(),token()],[token(),token()]
    out = []
    for version in (1,2):
        keys = [[*session,task,token(),str(version)] for task in tasks]
        with ExitStack() as stack:
            issued,ref,receipt,records = submit(stack,desk,service,observer,keys,spec,version-1)
        with db:
            db.executemany('INSERT INTO product VALUES(?,?,?)',records)
        out.append((issued,ref,receipt))
    return list(zip(*out))


def design():
    def permute():
        data = levels()
        rng.shuffle(data)
        return data
    schedule = [[a,b,m] for m in CONDITIONS for a,b in zip(permute(),permute())]
    rng.shuffle(schedule)
    return schedule


def main(smoke):
    with ExitStack() as stack:
        def launch(fn):
            link,peer = channel(stack)
            link.settimeout(45)
            peer.settimeout(120)
            start(stack,fn,peer)
            peer.close()
            return link
        observer = launch(observe)
        desk = launch(authority)
        service = launch(executor)
        schedule = design()
        if smoke:
            schedule = [next(x for x in schedule if x[2]==m and x[0][0]==op)
                        for m in CONDITIONS for op in range(1,6)]
        db = stack.enter_context(closing(sqlite3.connect('result.sqlite')))
        db.execute('CREATE TABLE product(cell PRIMARY KEY,raw,stamp)')
        raw = wire(schedule)
        with open('schedule.json','xb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        print(sha256(raw).hexdigest(),flush=True)
        check(input()=='begin')
        files = [stack.enter_context(open(n+'.jsonl','xb')) for n in ('issued','reference','received')]
        for i,spec in enumerate(schedule,1):
            for file,row in zip(files,run(db,desk,service,observer,spec)):
                file.write(wire(row))
            if i%50==0:
                print(i,flush=True)
        for link in (observer,desk,service):
            send(link,'done')
            check(get(link)=='closed')
        db.executescript("""ATTACH DATABASE 'authority.sqlite' AS initial;
          CREATE TABLE orders AS SELECT * FROM initial.grants;
          DETACH DATABASE initial;
          ATTACH DATABASE 'service.sqlite' AS redeemed;
          CREATE TABLE offers AS SELECT * FROM redeemed.jobs;
          DETACH DATABASE redeemed;""")
        for f in files:
            f.flush()
            os.fsync(f.fileno())


if __name__=='__main__':
    check(sys.argv[1:] in (['smoke'],['full']))
    main(sys.argv[1]=='smoke')
