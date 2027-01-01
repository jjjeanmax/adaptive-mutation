"""438C. Marginal cost of a separate, revocable ticket in the no-change case.

Two local processes. Identical route, payload, history and confirmation on the
two sides of each pair. The ordinary service has the current binding in hand.
It cannot process late changes. No model, original events, labels or sleeps.
"""
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture438 import (CELLS, SOURCE, COPY, Service, assignment, acceptable,
                        payload_for, DATA, digest, require)

SEED = 43803
REPEATS = 512
FILE = HERE/'results438c.json'
KEYS = ('read','body')
LEVELS = (5,50,95,99)


def receiver(pipe):
    pipe.send(True)
    while True:
        job = pipe.recv()
        if job is None:
            break
        history = now()
        entries,ticket = job
        if ticket is None:
            ticket = pipe.recv()
        arrived = now()
        sent = now()
        pipe.send(ticket)
        accepted = pipe.recv()
        ack = now()
        received = now()
        require(accepted==ticket)
        payload = pipe.recv_bytes()
        end = now()
        require(payload==payload_for(ticket))
        b = ticket.binding
        require((b.step,b.revision,b.owner) in [entry[:3] for entry in entries])
        pipe.send((0,None,(None,history,arrived,arrived,sent,ack,received,end)))
    pipe.close()


def ordinary(service,pipe,entries,ticket):
    sql = service.sql
    service.reads.clear()
    begin = now()
    pipe.send((entries,ticket))
    request = pipe.recv()
    submitted = now()
    require(request==ticket and acceptable(request))
    accepted = now()
    pipe.send(request)
    read = now()
    if request.route==SOURCE:
        payload, = sql('SELECT access(1,body) FROM original WHERE k=1').fetchone()
    else:
        payload, = sql('SELECT access(2,body) FROM cached WHERE k=?',
                       (1+request.origin-request.replica,)).fetchone()
    pipe.send_bytes(payload)
    sql('INSERT INTO delivered VALUES(?,?,?,?,?)',(
        *request.binding[:2],request.binding.owner,service.reads[0],len(payload)))
    rejected,preview,final = pipe.recv()
    _,history,initial,arrival,sent,ack,done,end = final
    require(not rejected and preview is None)
    require(begin<=history<=initial<=arrival<=sent<=submitted<=accepted<=ack<=done<=end)
    require(accepted<=read<=end)
    b = request.binding
    require(sql('SELECT * FROM delivered').fetchall()==[
        (*b[:2],b.owner,request.route,len(DATA)+1)])
    require(service.reads==[request.route])
    sql('DELETE FROM audit')
    sql('DELETE FROM delivered')
    return read-begin,end-begin


def collect(count):
    rng = Random(SEED)
    todo = [(c,j%2) for c in range(4) for j in range(count)]
    rng.shuffle(todo)
    warm = [(c,j) for c in range(4) for j in range(2)]
    ctx = mp.get_context('spawn')
    pipe,remote = ctx.Pipe()
    child = ctx.Process(target=receiver,args=(remote,))
    child.start()
    remote.close()
    service = Service()
    rows = []
    try:
        require(pipe.recv())
        for seq,(cell,first) in enumerate(warm+todo,1):
            ids = [rng.sample(range(1,2**30),2) for _ in range(3)]
            ids.extend(rng.sample(range(2,2**30),2))
            entries = tuple((ids[0][j],ids[1][j],ids[2][j],
                             (('D',200),('G',200),('R',None))) for j in (0,1))
            offers = assignment(seq,'D',ids,rng.randrange(2),cell,0)
            ticket, = offers
            require(ticket.route==(SOURCE if cell%2 else COPY))
            require(ticket.origin-ticket.replica==cell//2)
            observed = {}
            for split in (first,1-first):
                if split:
                    times,lead,_,elapsed,mask,preview = service.serve(
                        pipe,'controlA',entries,offers)
                    require(lead==0 and mask is None and preview is None)
                    observed[split] = times[0],elapsed
                else:
                    observed[split] = ordinary(service,pipe,entries,ticket)
                require(service.reads==[ticket.route])
            require(all(0<=a<=b for a,b in observed.values()))
            if seq>len(warm):
                rows.append((cell,first,observed[0],observed[1]))
        pipe.send(None)
    finally:
        service.db.close()
        pipe.close()
        child.join()
    audit = service.audit
    require(child.exitcode==0 and len(rows)==4*count)
    require(audit['replay_refused']==4*count+len(warm))
    require(audit['source']==audit['copy']==2*count+len(warm)//2 and not audit['refused'])
    return rows


def summary(xs):
    xs = sorted(xs)
    return dict(total=sum(xs),quantiles=[xs[(len(xs)*p-1)//100] for p in LEVELS])


def measure(rows):
    by_group = {}
    for key in ('all','ordinary_first','split_first',*CELLS):
        subset = [(a,b) for c,i,a,b in rows if key in
                  ('all','split_first' if i else 'ordinary_first',CELLS[c])]
        group = dict(n=len(subset))
        for j,label in enumerate(KEYS):
            x = [a[j] for a,b in subset]
            y = [b[j] for a,b in subset]
            delta = [v-u for u,v in zip(x,y)]
            group[label] = dict(ordinary=summary(x),split=summary(y),delta=summary(delta),
                                slower=sum(z>0 for z in delta),tied=delta.count(0),
                                faster=sum(z<0 for z in delta))
        by_group[key] = group
    return dict(seed=SEED,pairs=len(rows),warmup_pairs=8,body_bytes=len(DATA),route_tag=1,
                unit='ns',percentiles=LEVELS,clock_digest=digest(rows),groups=by_group,
                sqlite=sqlite3.sqlite_version,python=sys.version.split()[0])


def verify(doc,count):
    require(doc['seed']==SEED and doc['pairs']==count*4 and doc['warmup_pairs']==8)
    require(doc['body_bytes']==4096 and doc['route_tag']==1 and doc['unit']=='ns')
    require(tuple(doc['percentiles'])==LEVELS and len(doc['clock_digest'])==64)
    g = doc['groups']
    for name,row in g.items():
        n = count*(4 if name=='all' else 1 if name in CELLS else 2)
        require(n==row['n'])
        for label in KEYS:
            s = row[label]
            require(s['slower']+s['faster']+s['tied']==n)
            require(s['delta']['total']==s['split']['total']-s['ordinary']['total'])
            for k in ('delta','split','ordinary'):
                q = s[k]['quantiles']
                require(len(q)==len(LEVELS) and sorted(q)==q)
                require(k=='delta' or q[0]>=0)
    for group in (CELLS,('ordinary_first','split_first')):
        for label in KEYS:
            for k in ('delta','split','ordinary'):
                require(g['all'][label][k]['total']==sum(g[key][label][k]['total'] for key in group))
            for k in ('slower','faster','tied'):
                require(g['all'][label][k]==sum(g[key][label][k] for key in group))


def main():
    option, = sys.argv[1:]
    require(option in ('--collect','--smoke','--verify'))
    count = 4 if option=='--smoke' else REPEATS
    if option=='--verify':
        doc = json.loads(FILE.read_bytes())
    else:
        require(option=='--smoke' or not FILE.exists())
        doc = measure(collect(count))
    verify(doc,count)
    if option=='--collect':
        with FILE.open('x',encoding='utf8',newline='\n') as out:
            json.dump(doc,out,sort_keys=True,indent=1)
            out.write('\n')
    print(doc['pairs'],'pairs')
    if option!='--smoke':
        for k in KEYS:
            print(k,doc['groups']['all'][k])


if __name__=='__main__':
    main()
