"""Two local obligations, one selected ticket and two verified writes per operation."""
from contextlib import ExitStack, closing
from hashlib import sha256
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
from adapter import AGE, CONDITIONS, decide, levels, usable, wire
from enrolled import channel, check, get, message, send, start

rng = random.SystemRandom()


def token():
    return uuid4().hex[:20]


def authority(pipe):
    with closing(sqlite3.connect('authority.sqlite')) as db:
        db.execute('CREATE TABLE grants(id PRIMARY KEY,doc)')
        while True:
            work = get(pipe)
            if work=='done':
                send(pipe,'closed')
                break
            replies = []
            with db:
                for key,cell,end in work:
                    doc = dict(key=key,cell=cell,signed=now(),end=end)
                    db.execute('INSERT INTO grants VALUES(?,?)',(key[3],wire(doc)))
                    replies.append(doc)
            send(pipe,replies)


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


def proposer(pipe,bus,fd):
    key,op,reported = get(pipe)
    send(bus,[key,token(),op])
    for step in (0,1):
        call = get(pipe)
        if call is None:
            continue
        tx,ticket,product = call
        check(tx==key[3])
        payload = wire(call)
        check(len(payload)<256 and os.pwrite(fd,payload,step*256)==len(payload))
        send(bus,dict(key=key,ticket=ticket,cell=reported,product=product,written=now()))


def readback(pipe,files):
    check(get(pipe)=='finish')
    rows = []
    for cell,fd in files.items():
        for step in (0,1):
            raw = os.pread(fd,256,step*256).rstrip(b'\x00')
            if raw:
                rows.append([cell,step,json.loads(raw),now()])
    send(pipe,rows)


def enroll(spec,session,tasks,version):
    mode = spec[2]
    items = []
    for plan,task in zip(spec[:2],tasks):
        op,other = plan[version-1],plan[version+1]
        key = [*session,task,token(),str(version)]
        cells = [token(),token()]
        agents = [token(),token()]
        anchor = rng.randrange(2)
        initial = anchor^other
        picked = initial^(mode=='redirect')
        final = initial^(mode=='changed')
        items.append(dict(key=key,op=op,agents=agents,cells=cells,anchor=anchor,
                          selected=picked,initial=initial,final=final))
    return items


def submit(stack,desk,service,spec,session,tasks,version):
    jobs = enroll(spec,session,tasks,version)
    mode = spec[2]
    begin = now()
    send(desk,[[r['key'],r['cells'][r['anchor']],begin+AGE] for r in jobs])
    grants = get(desk)
    observed = now()
    rows = []
    files = {}
    for job,doc in zip(jobs,grants):
        cells = job['cells']
        for c in cells:
            files[c] = stack.enter_context(tempfile.TemporaryFile(dir='.')).fileno()
        job['offered'] = {}
        registered = cells[::-1] if mode=='common' else cells
        rows.append(dict(key=job['key'],order=dict(doc,received=observed),
                         roster=dict(zip(job['agents'],registered)),offers=[]))
    reader,peer = channel(stack)
    start(stack,readback,peer,files)
    peer.close()
    inbox,bus = channel(stack,True)
    owners,links = {},{}
    participants = [(i,j) for i in range(2) for j in range(2)]
    rng.shuffle(participants)
    for i,j in participants:
        job = jobs[i]
        link,peer = channel(stack)
        pid = start(stack,proposer,peer,bus,files[job['cells'][j]])
        peer.close()
        owners[pid] = i,j
        links[i,j] = link
    for i,j in rng.sample(participants,4):
        job = jobs[i]
        claimed = job['cells'][j^(mode in ('wrong','common'))]
        send(links[i,j],[job['key'],job['op'],claimed])
    entries = []
    for _ in participants:
        pid,(key,ticket,op) = message(inbox)
        seen = now()
        i,j = owners[pid]
        job = jobs[i]
        sender = job['agents'][j]
        check(key==job['key'] and sender not in job['offered'])
        job['offered'][sender] = ticket
        entries.append([ticket,key[3],op,sender])
        rows[i]['offers'].append(dict(key=key,ticket=ticket,sender=sender,seen=seen))
    send(service,entries)
    check(get(service)=='ready')
    send(service,[[r['key'],r['offered'][r['agents'][r['selected']]]] for r in jobs])
    replies = get(service)
    seen = now()
    for r,event in zip(rows,replies):
        check(event['key']==r['key'])
        r['service'] = dict(event,seen=seen)

    def settle(stage):
        for i,j in rng.sample(participants,4):
            s = rows[i]['service']
            item = [s['key'][3],s['ticket'],s['work']['product']]
            send(links[i,j],item if jobs[i][stage]==j else None)
        reports = {}
        for _ in jobs:
            pid,event = message(inbox)
            stamp = now()
            i,j = owners[pid]
            check(i not in reports and event['key']==jobs[i]['key'])
            reports[i] = dict(event,sender=jobs[i]['agents'][j],seen=stamp)
        return [reports[i] for i in range(2)]

    reports = settle('initial')
    for row,event in zip(rows,reports):
        row['use'] = None if mode=='missing' else event
    send(observer,[rows,begin])
    packet = get(observer)
    received = now()
    checked = now()
    answers = [usable(dict(key=r['key'],tick=packet['tick'],issued=packet['issued'],answers=a),
                      row['key'],begin,checked)
               for r,row,a in zip(packet['bindings'],rows,packet['answers'])]
    applied = now()
    receipt = dict(received=received,checked=checked,applied=applied,answers=answers,
                   sha=sha256(wire(packet)).hexdigest())
    final = settle('final')
    send(reader,'finish')
    written = get(reader)
    return dict(rows=rows,begin=begin,**packet),dict(jobs=jobs,reports=reports,final=final),receipt,written


def observe(pipe):
    while True:
        work = get(pipe)
        if work=='done':
            send(pipe,'closed')
            break
        rows,begin = work
        tick = now()
        answers = decide(rows,begin,tick)
        packet = dict(bindings=[dict(key=r['key']) for r in rows],tick=tick,answers=answers)
        packet['issued'] = now()
        send(pipe,packet)


def run(db,desk,service,spec):
    session,tasks = [token(),token()],[token(),token()]
    out = []
    for version in (1,2):
        with ExitStack() as stack:
            issued,ref,receipt,records = submit(stack,desk,service,spec,session,tasks,version)
        with db:
            for cell,step,(tx,ticket,product),stamp in records:
                db.execute('INSERT INTO product VALUES(?,?,?,?,?,?)',(tx,step,cell,ticket,wire(product),stamp))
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
    global observer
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
        db.execute('CREATE TABLE product(tx,step,cell,ticket,data,stamp,PRIMARY KEY(tx,step))')
        raw = wire(schedule)
        with open('schedule.json','xb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        print(sha256(raw).hexdigest(),flush=True)
        check(input()=='begin')
        files = [stack.enter_context(open(n+'.jsonl','xb')) for n in ('issued','reference','received')]
        for i,spec in enumerate(schedule,1):
            for file,row in zip(files,run(db,desk,service,spec)):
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
