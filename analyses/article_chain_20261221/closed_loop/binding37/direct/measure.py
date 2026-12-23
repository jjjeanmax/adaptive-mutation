"""Additional descriptor path. Restricted to live objects created by this trial."""
from contextlib import ExitStack, closing
from hashlib import sha256
import os
from pathlib import Path
import random
import sqlite3
import sys
import tempfile
from time import monotonic_ns as now

sys.path.insert(0,str(Path(__file__).resolve().parent))
import pair
from pair import (WIDTH, channel, check, get, send, pass_file, transfer, identity,
                  reader, start, token, project, rng)
from live import ALL, apply, decide, wire
from adapter import SOURCES


def authority(pipe):
    rng = random.SystemRandom()
    with closing(sqlite3.connect('authority.sqlite')) as db:
        db.execute('CREATE TABLE grants(id PRIMARY KEY,doc)')
        while True:
            batch = get(pipe)
            if batch=='done':
                send(pipe,'closed')
                return
            batch,reverse = batch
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
                for g in rng.sample(grants,2):
                    a,b = g['cells']
                    first = g['assigned']
                    second = b if first==a else a
                    if reverse:
                        first,second = second,first
                    for j,cell in enumerate((first,second)):
                        pass_file(owner_send,files[cell],[g['key'][3],j])
                send(pipe,grants)
                check(get(pipe)=='inspect')
                headers = []
                for cell,fd in files.items():
                    check(os.fstat(fd).st_size==WIDTH)
                    ticket = os.pread(fd,20,0).decode('ascii')
                    headers.append(dict(cell=cell,ticket=ticket,stamp=now()))
                send(pipe,headers)


def writer(pipe, bus, fd, live):
    # The worker does not receive a cell name, role or fault mode.
    ticket, tx, data = get(pipe)
    payload = ticket.encode('ascii')+wire([tx,data])
    check(len(payload) <= WIDTH)
    check(os.pwrite(fd,payload.ljust(WIDTH,b' '),0) == WIDTH)
    pass_file(bus,fd,[ticket,now()])
    pass_file(live,fd,ticket)


def submit(stack, desk, service, observer, keys, spec, v):
    begin = now()
    cells = [[token(),token()] for _ in keys]
    files = {c:stack.enter_context(tempfile.TemporaryFile(dir='.')).fileno()
             for pair in cells for c in pair}
    names = {identity(fd):c for c,fd in files.items()}
    check(len(names)==4)
    mode = spec[2]
    send(desk,[list(zip(keys,cells)),mode in ('bad_grant','shared_grant')])
    for c in rng.sample(list(files),4):
        pass_file(desk,files[c],c)
    grants = get(desk)
    observed = now()
    physical, private, by_key = {}, {}, {}
    for _ in range(4):
        _,fd,(tx,j) = transfer(owner_recv,stack)
        obj = identity(fd)
        check(obj not in physical and os.fstat(fd).st_size==0)
        alias = token()[:14]
        physical[obj] = alias
        private[alias] = names[obj]
        by_key.setdefault(tx,{})[j] = alias
    direct_grants = [[tx,g[0],g[1]] for tx,g in by_key.items()]
    armed = now()
    reading,peer = channel(stack)
    start(stack,reader,peer,files)
    peer.close()
    inbox,bus = channel(stack,True)
    live_recv,live_send = channel(stack,True)
    pids, links = {}, {}
    for c in rng.sample(list(files),4):
        link,peer = channel(stack)
        pids[start(stack,writer,peer,bus,files[c],live_send)] = c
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
    direct = []
    workers = set()
    for _ in range(4):
        pid,fd,ticket = transfer(live_recv,stack,True)
        check(pid in pids and pid not in workers and os.fstat(fd).st_size==WIDTH)
        workers.add(pid)
        direct.append([ticket,physical[identity(fd)]])
    arrived = now()
    send(desk,'inspect')
    heads = get(desk)
    stamp = now()
    records['header'] = [dict(x,seen=stamp) for x in heads]
    frame = project(rows,records,'wrong_order' if mode=='shared_grant' else mode)
    delivered = []
    for row in rows:
        wanted = row['service']['tickets']
        selected = [[t,o] for t,o in direct if t in wanted]
        check(len(selected)==2)
        rng.shuffle(selected)
        if mode=='no_handle':
            selected.pop()
        if mode=='bad_join':
            a,b = selected
            a[1],b[1] = b[1],a[1]
        delivered.extend(selected)
    rng.shuffle(delivered)
    frame['live'] = dict(grants=direct_grants,writes=delivered,armed=armed,seen=arrived)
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
    return dict(begin=begin,frame=frame,**packet),dict(records=records,replies=replies,private=private,direct=direct),receipt,products


if __name__=='__main__':
    check(sys.argv[1:] in (['full'],['smoke']))
    with ExitStack() as stack:
        owner_recv,owner_send = channel(stack)
        pair.authority = authority
        pair.submit = submit
        pair.CONDITIONS = ALL
        pair.decide = decide
        pair.main(sys.argv[1]=='smoke')
