"""Fresh isolated local trial. Only invented identifiers and ephemeral files."""
import gzip
import shutil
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
from policy40 import AGE, MODES, apply, decide, wire, complete, consume, request_plan
from adapter import SOURCES


def witness(control, contract, written):
    # Created before the schedule. The worker channel and the channel from
    # the assigning process both deliver kernel credentials. Hold objects open.
    principal = None
    while True:
        action = get(control)
        if action=='done':
            send(control,'closed')
            return
        check(action=='register')
        with ExitStack() as stack:
            by_object, orders, registry = {}, {}, {}
            for _ in range(4):
                sender, fd, (key, slot, cell) = transfer(contract,stack,True)
                if principal is None:
                    principal = sender
                handle = identity(fd)
                check(sender==principal and handle not in by_object and os.fstat(fd).st_size==0)
                tx = key[3]
                order = orders.setdefault(tx,dict(key=key,objects=[None,None]))
                check(key==order['key'] and slot in (0,1) and not order['objects'][slot])
                alias = token()
                order['objects'][slot] = alias
                registry[alias] = cell
                by_object[handle] = (tx,alias)
            check(len(orders)==2 and len(registry)==4 and len(set(registry.values()))==4)
            armed = now()
            send(control,armed)
            workers = set(get(control))
            check(len(workers)==4)
            sources = set()
            tickets, journals = {}, []
            for _ in range(4):
                sender, fd, (key, ticket, stamp) = transfer(written,stack,True)
                tx, alias = by_object[identity(fd)]
                check(sender in workers and alias not in sources and os.fstat(fd).st_size==WIDTH)
                workers.remove(sender)
                sources.add(alias)
                check(armed < stamp <= now() and ticket not in tickets)
                check(key[:3]+key[4:]==orders[tx]['key'][:3]+orders[tx]['key'][4:])
                tickets[ticket] = dict(key=key,actual=alias,written=stamp)
                journals.append(dict(ticket=ticket,actual=alias,writer=sender,key=key,written=stamp))
            check(not workers)
            send(control,'ready')
            while True:
                question = get(control)
                if question=='close':
                    send(control,dict(orderer=principal,armed=armed,orders=orders,
                                      cells=registry,records=journals))
                    break
                key, receipt = question
                match = tickets[receipt]
                order = orders[key[3]]
                check(order['key']==match['key']==key and match['actual'] in order['objects'])
                send(control,dict(**match,objects=order['objects'],ticket=receipt,
                                  armed=armed,handled=now()))


def observe(pipe):
    while True:
        data = get(pipe)
        if data=='done':
            send(pipe,'closed')
            return
        frame,begin = data
        cut = now()
        answers = decide(frame,begin,cut)
        plans = request_plan(frame,answers)
        send(pipe,dict(tick=cut,results=answers,issued=now()))
        check(get(pipe)=='continue')
        requests = []
        for plan in plans:
            posted = now()
            event = None
            if plan['ask'] and posted < begin+AGE:
                send(pipe,['lookup',plan['key'],plan['ticket']])
                reply = get(pipe)
                event = [posted,now(),reply]
            requests.append(event)
        tick = now()
        choices = complete(plans,requests,begin,cut,tick)
        send(pipe,dict(events=requests,tick=tick,results=choices,issued=now()))


def exchange(observer,channel,mode,keys):
    send(observer,'continue')
    while True:
        query = get(observer)
        if isinstance(query,dict):
            return query
        code,key,ticket = query
        check(code=='lookup')
        send(channel,[key,ticket])
        proof = get(channel)
        if mode=='missing_check':
            proof = None
        elif mode=='foreign_check':
            proof['key'] = next(k for k in keys if k!=key)
        elif mode=='old_check':
            proof['key'][-1] = str(int(key[-1])-1)
        elif mode in ('common_fault','bad_check'):
            proof['objects'].reverse()
        send(observer,proof)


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
                    for j,cell in enumerate((first,second)):
                        pass_file(contract_send,files[cell],[g['key'],j,cell])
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
    ticket, key, data = get(pipe)
    tx = key[3]
    payload = ticket.encode('ascii')+wire([tx,data])
    check(len(payload) <= WIDTH)
    check(os.pwrite(fd,payload.ljust(WIDTH,b' '),0) == WIDTH)
    stamp = now()
    pass_file(written_send,fd,[key,ticket,stamp])
    pass_file(bus,fd,[ticket,stamp])
    pass_file(live,fd,ticket)


def submit(stack, desk, service, observer, keys, spec, v):
    begin = now()
    cells = [[token(),token()] for _ in keys]
    files = {c:stack.enter_context(tempfile.TemporaryFile(dir='.')).fileno()
             for pair in cells for c in pair}
    names = {identity(fd):c for c,fd in files.items()}
    check(len(names)==4)
    fault = spec[2]
    mode = {'missing_check':'shared_grant', 'foreign_check':'shared_grant',
            'old_check':'shared_grant','common_fault':'shared_grant',
            'bad_check':'clean','silent_pair':'wrong_order'}.get(fault,fault)
    send(control,'register')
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
    registered = get(control)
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
    send(control,list(pids))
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
        send(links[c],[ticket,r['key'],r['work']['product']])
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
    check(get(control)=='ready')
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
        if mode=='no_handle' or fault=='silent_pair':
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
    second = exchange(observer,control,fault,keys)
    delivered = now()
    selections = [consume(second,k,begin,delivered) for k in keys]
    stamp = now()
    receipt['final'] = dict(received=delivered,applied=stamp,answers=selections,
                            sha=sha256(wire(second)).hexdigest())
    send(control,'close')
    path = get(control)
    check(path['armed']==registered and path['orderer'] not in pids)
    send(reading,'finish')
    products = get(reading)
    ref = dict(records=records,replies=replies,private=private,direct=direct,witness=path,
               writers=[[pid,cell] for pid,cell in pids.items()])
    return dict(begin=begin,frame=frame,final=second,**packet),ref,receipt,products


if __name__=='__main__':
    check(sys.argv[1:] in (['full'],['smoke']))
    with ExitStack() as stack:
        owner_recv,owner_send = channel(stack)
        contract_recv,contract_send = channel(stack,True)
        written_recv,written_send = channel(stack,True)
        control,peer = channel(stack)
        control.settimeout(45)
        peer.settimeout(120)
        start(stack,witness,peer,contract_recv,written_recv)
        peer.close()
        pair.authority = authority
        pair.submit = submit
        pair.CONDITIONS = MODES
        pair.observe = observe
        try:
            pair.main(sys.argv[1]=='smoke')
        finally:
            send(control,'done')
        check(get(control)=='closed')
    for name in ('issued.jsonl','reference.jsonl','received.jsonl'):
        with open(name,'rb') as src, gzip.open(name+'.gz','xb',compresslevel=3) as dest:
            shutil.copyfileobj(src,dest)
