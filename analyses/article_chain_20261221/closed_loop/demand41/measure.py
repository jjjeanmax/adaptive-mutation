"""An isolated, pending calculation per independent recipient. Only temporary files."""
from contextlib import ExitStack, closing
from hashlib import sha256
import gzip
import json
import os
from pathlib import Path
import random
import shutil
import sqlite3
import sys
import tempfile
from time import monotonic_ns as now

sys.path.insert(0,str(Path(__file__).resolve().parent))
import pair
import old40
from pair import (WIDTH, channel, check, get, send, pass_file, transfer, identity,
                  reader, start, token, project, rng)
from old40 import writer, exchange, apply, consume, wire, SOURCES
from config41 import MODES, previous_mode
import observer41


def units(product):
    # The tx name contained in the peer link is metadata, not a feature.
    if product[0]=='peer':
        product = product[::2]
    return sum(len(str(item)) for item in product)


def recipient(pipe):
    randomizer = random.SystemRandom()
    with closing(sqlite3.connect('pending.sqlite')) as db:
        db.execute('CREATE TABLE pending(id PRIMARY KEY,doc,total,cell,ticket,completed)')
        while True:
            batch = get(pipe)
            if batch=='done':
                send(pipe,'closed')
                return
            with ExitStack() as stack:
                files = {}
                for _ in range(4):
                    _,fd,cell = transfer(pipe,stack)
                    check(cell not in files and os.fstat(fd).st_size==0)
                    files[cell] = fd
                check(len(set(map(identity,files.values())))==4)
                jobs = []
                with db:
                    for key,slots in batch:
                        check(len(slots)==2 and len(set(slots))==2 and set(slots)<=files.keys())
                        doc = dict(key=key,reservation=token(),slots=slots,selected=randomizer.choice(slots),
                                   seed=randomizer.randrange(1,10000000),opened=now())
                        db.execute('INSERT INTO pending(id,doc) VALUES(?,?)',(key[3],wire(doc)))
                        jobs.append(doc)
                send(pipe,'pending')
                check(get(pipe)=='inspect')
                snapshots = []
                for job in jobs:
                    view = {k:v for k,v in job.items() if k!='seed'}
                    for cell in job['slots']:
                        check(os.fstat(files[cell]).st_size==WIDTH)
                    view['tickets'] = [os.pread(files[c],20,0).decode('ascii') for c in job['slots']]
                    view['read'] = now()
                    snapshots.append(view)
                send(pipe,snapshots)
                # No decision, label, schedule, supplier record or predicted role is sent here.
                change = get(pipe)
                check(type(change) is bool)
                with db:
                    for job in jobs:
                        tx = job['key'][3]
                        raw, = db.execute('SELECT doc FROM pending WHERE id=? AND total IS NULL',(tx,)).fetchone()
                        doc = json.loads(raw)
                        cell = doc['selected']
                        if change:
                            cell, = set(doc['slots'])-{cell}
                        data = os.pread(files[cell],WIDTH+1,0)
                        check(len(data)==WIDTH)
                        _,payload = json.loads(data[20:])
                        total = doc['seed']+units(payload)
                        check(db.execute('UPDATE pending SET total=?,cell=?,ticket=?,completed=? '
                                         'WHERE id=? AND total IS NULL',
                                         (total,cell,data[:20].decode('ascii'),now(),tx)).rowcount==1)
                send(pipe,'used')


def monitor(pipe):
    while True:
        evidence = get(pipe)
        if evidence=='done':
            send(pipe,'closed')
            return
        tick = now()
        result = observer41.calculate(evidence,tick)
        send(pipe,dict(tick=tick,results=result,issued=now()))


def follow(rows,fault,begin,previous):
    send(demand,'inspect')
    originals = get(demand)
    seen = now()
    snapshots = [dict(x,seen=seen) for x in originals]
    requests = [r.copy() for r in snapshots]
    if fault=='missing_need':
        requests = [None,None]
    if fault=='foreign_need':
        requests.reverse()
    if fault=='false_need':
        for r in requests:
            r['selected'], = set(r['slots'])-{r['selected']}
    if fault=='false_read':
        for r in requests:
            r['tickets'] = r['tickets'][::-1]
    packet = dict(begin=begin,jobs=[r['service'] for r in rows],requests=requests,prior=previous)
    send(watcher,packet)
    result = get(watcher)
    delivered = now()
    answers = [observer41.consume(result,row['key'],begin,delivered) for row in rows]
    stamp = now()
    ack = dict(received=delivered,applied=stamp,answers=answers,sha=sha256(wire(result)).hexdigest())
    send(demand,fault=='switch_after')
    check(get(demand)=='used')
    return snapshots,dict(input=packet,output=result),ack,now()


def submit(stack, desk, service, observer, keys, spec, v):
    begin = now()
    cells = [[token(),token()] for _ in keys]
    files = {c:stack.enter_context(tempfile.TemporaryFile(dir='.')).fileno()
             for pair in cells for c in pair}
    names = {identity(fd):c for c,fd in files.items()}
    check(len(names)==4)
    fault = previous_mode(spec[2])
    send(demand,list(zip(keys,cells)))
    for c in rng.sample(list(files),4):
        pass_file(demand,files[c],c)
    check(get(demand)=='pending')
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
    snapshots,bundle,receipt['demand'],used = follow(rows,spec[2],begin,selections)
    send(control,'close')
    path = get(control)
    check(path['armed']==registered and path['orderer'] not in pids)
    send(reading,'finish')
    products = get(reading)
    ref = dict(snapshots=snapshots,used=used,records=records,replies=replies,private=private,direct=direct,witness=path,
               writers=[[pid,cell] for pid,cell in pids.items()])
    return dict(begin=begin,frame=frame,final=second,demand=bundle,**packet),ref,receipt,products


if __name__=='__main__':
    check(sys.argv[1:] in (['full'],['smoke']))
    with ExitStack() as stack:
        old40.owner_recv,old40.owner_send = channel(stack)
        contract_recv,old40.contract_send = channel(stack,True)
        written_recv,old40.written_send = channel(stack,True)
        owner_recv = old40.owner_recv
        control,peer = channel(stack)
        control.settimeout(45)
        peer.settimeout(120)
        start(stack,old40.witness,peer,contract_recv,written_recv)
        peer.close()
        demand,peer = channel(stack)
        peer.settimeout(120)
        start(stack,recipient,peer)
        peer.close()
        watcher,peer = channel(stack)
        peer.settimeout(120)
        start(stack,monitor,peer)
        peer.close()
        pair.authority = old40.authority
        pair.submit = submit
        pair.CONDITIONS = MODES
        pair.observe = old40.observe
        pair.main(sys.argv[1]=='smoke')
        for link in (control,demand,watcher):
            send(link,'done')
            check(get(link)=='closed')
    with closing(sqlite3.connect('result.sqlite')) as db:
        db.executescript("""ATTACH DATABASE 'pending.sqlite' AS receiver;
          CREATE TABLE pending AS SELECT * FROM receiver.pending;
          DETACH DATABASE receiver;""")
    for name in ('issued.jsonl','reference.jsonl','received.jsonl'):
        with open(name,'rb') as src, gzip.open(name+'.gz','xb',compresslevel=3) as dest:
            shutil.copyfileobj(src,dest)
