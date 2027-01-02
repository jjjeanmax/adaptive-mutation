"""Streaming receipt-driven replay. Only numeric reads in a local in-memory DB."""
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture484 import train,setup,ARMS,LIMIT,join,require,seal_digest,commit,load
from capture470 import series
from capture471 import cases
from phase_overlap484c import Early,busy

RULES = ('phase','direct','event','simple')


def inputs(smoke):
    for key,row,lines in series(smoke):
        stages,items = cases(row,lines)
        public,facts = [],[]
        for actor,seq,(events,labels) in zip(('legit','agent'),lines,items,strict=True):
            require(all(x[5]==actor for x in seq))
            clients = [(e['time_s'],e['status']) for e in row['clients'] if e['actor']==actor]
            require(all(t<=s for (t,_),(s,_) in zip(clients,clients[1:])))
            # The replay window closes at this line's last observed request.
            # Only prior receipts strictly between two observed requests count.
            timeline = []
            j = 0
            for i,((op,k,_),(t,_)) in enumerate(zip(events,labels,strict=True)):
                while j<len(clients) and clients[j][0]<t:
                    u,code = clients[j]
                    if i and u>labels[i-1][0]:
                        timeline.append((round(u*1e9),None,code))
                    j+=1
                timeline.append((round(t*1e9),op,None))
            public.append(timeline)
            facts.append(labels)
        yield key[0],public,(stages,facts),row['observation_end_s']


def process(db,model,line,rng):
    # A worker for estimation only. SQL is the downstream read. The worker
    # does not rerun past operations and cannot see the next time or symbol.
    lane = None
    clock = []
    answers = bytearray()
    for stamp,op,code in line:
        if op is None:
            start = now()
            lane.completed(code)
            clock.append([now()-start])
            continue
        i = len(answers)//len(RULES)
        timers = {}
        for arm in rng.sample(ARMS,4):
            start = now()
            if arm=='feed':
                if lane is None:
                    lane = Early(model)
                answer = lane.request(op)
                issued = now()-start
            db.execute("INSERT OR REPLACE INTO arrivals VALUES(?,?)",(i,op))
            timers[arm] = now()-start
            value, = db.execute("SELECT n FROM numbers JOIN arrivals ON k=op WHERE id=?",(i,)).fetchone()
            db.execute("INSERT OR REPLACE INTO result VALUES(?,?)",(i,value))
            db.commit()
            pair = db.execute("SELECT op,n FROM arrivals JOIN observed USING(id) "
                              "WHERE id=?",(i,)).fetchone()
            require(pair==(op,10+ord(op)))
        require(0<=issued<=timers['feed'])
        answers.extend(answer)
        clock.append([issued,*[timers[r] for r in ARMS]])
    return answers.hex(),clock


def capture(smoke):
    model,metadata = train()
    rng = Random(484093)
    pins,ticks,docs = [],[],[]
    with closing(sqlite3.connect(':memory:')) as db:
        setup(db)
        for src,public,raw,stop in inputs(smoke):
            obs,clocks = zip(*(process(db,model,line,rng) for line in public))
            pins.append(seal_digest((src,public,obs)))
            ticks.append(seal_digest(clocks))
            docs.append((src,public,raw,stop,obs,zlib.compress(json.dumps(clocks).encode(),1)))
    require(len(pins)==(3 if smoke else 324))
    return docs,pins,ticks,metadata


def score(docs,pins,ticks):
    by,entry,paired,clock,notices = (defaultdict(Counter) for _ in range(5))
    times = defaultdict(list)
    for (src,public,raw,stop,obs,blob),pin,tick in zip(docs,pins,ticks,strict=True):
        t = json.loads(zlib.decompress(blob))
        require(seal_digest((src,public,obs))==pin and seal_digest(t)==tick)
        packets = [bytes.fromhex(s) for s in obs]
        lines = [''.join(o for _,o,_ in line if o) for line in public]
        stages,labels = raw
        checks = [[],[]]
        for side,seq in enumerate(public):
            prev = back = elapsed = n = effort = 0
            latest = None
            for (stamp,op,k),measure in zip(seq,t[side],strict=True):
                back = busy(back,elapsed,stamp-prev)
                prev,elapsed = stamp,measure[0]
                if not op:
                    n += 1
                    latest = k
                    effort += elapsed
                    times[src+'/receipt'].append(elapsed)
                    continue
                dt,a,b,c,x = measure
                for r,v in zip(('issue',*ARMS),measure,strict=True):
                    times[src+'/'+r].append(v)
                times[src+'/busy'].append(back)
                delay = back+dt
                own = dt<x and delay<LIMIT
                fast = own and delay<min(a,b)
                charged = fast and effort+dt<min(a,b) and effort+dt<LIMIT
                checks[side].append((delay,own,fast,charged,n,latest,effort+dt))
                clock[src].update(n=1,receipts=n,multi=int(n>1),back=int(back>0),
                   over=int(delay>=LIMIT),both=int(fast),allcost=int(charged),
                   null=int(c<min(a,b)),tie=int(delay==min(a,b)),own=int(own))
                n = effort = 0
                latest = None
            require(len(packets[side])==len(RULES)*len(checks[side])
                    ==len(RULES)*len(labels[side]))

        def at(side,i):
            a = len(RULES)*i
            return packets[side][a:a+len(RULES)]

        def record(table,q,side,i,mate=None,lag=0,limit=LIMIT):
            if i is None:
                for r in RULES:
                    table[f'{src}/{r}/q{q}'].update(n=1,empty=1)
                return
            delay,own,fast,cost,n,k,work = checks[side][i]
            own = own and lag+delay<limit
            cost = cost and lag+work<limit
            a = at(side,i)
            left = (1,)*len(a)
            if mate is not None:
                _,u,v,w,_,_,_ = checks[0][mate]
                own,fast,cost = own and u,fast and v,cost and w
                left = at(0,mate)
            for r,m,l in zip(RULES,a,left,strict=True):
                correct = m==1<<q and l==1
                error = not (m & (1<<q) and l&1)
                table[f'{src}/{r}/q{q}'].update(n=1,h=int(correct),e=int(error),
                    own=int(own and correct),strict=int(own and correct and fast),
                    allcost=int(own and correct and cost))
            if table is entry and n==1 and k==409:
                notices[f'{src}/q{q}'].update(n=1,h=int(a[2]==1<<q),
                    gained=int(a[0]!=1<<q and a[2]==1<<q),
                    strict=int(own and fast and a[2]==1<<q),
                    gainstrict=int(own and fast and a[2]==1<<q and a[0]!=1<<q),
                    gaincost=int(own and cost and a[2]==1<<q and a[0]!=1<<q))
        for side,seq in enumerate(labels):
            for i,(_,q) in enumerate(seq):
                record(by,q,side,i)
        for j,(q,i,kind,idx) in enumerate(join(lines,raw)[0],1):
            if i is None:
                record(entry,q,1,None)
                continue
            start = stages[j][0]
            lag = round((labels[1][i][0]-start)*1e9)
            end = stages[j+1][0] if j+1<len(stages) else stop
            limit = min(LIMIT,round((end-start)*1e9))
            require(0<=lag<limit)
            record(entry,q,1,i,lag=lag,limit=limit)
            if kind=='prior':
                record(paired,q,1,i,idx,lag,limit)
    def quant(v):
        a = sorted(v)
        return [len(a),a[0],a[(len(a)-1)//2],a[(len(a)*95-1)//100],a[-1]]
    return dict(by=by,entry=entry,paired=paired,clock=clock,notices=notices,
                timing={k:quant(v) for k,v in times.items()})


def audit(doc):
    before = load('results484.json')
    require(doc['seal']['rules']==list(RULES) and doc['seal']['blocks']==324)
    for name in ('by','entry','paired'):
        for k,r in doc[name].items():
            old = before[name][k]
            require(all(r.get(f,0)==old.get(f,0) for f in ('n','h','e','empty')))
            require(r.get('allcost',0)<=r.get('strict',0)<=r.get('own',0)<=r.get('h',0))


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results484c.json'
    name = 'seal484c.json'
    mode = sys.argv[1]
    create,smoke = mode=='--collect',mode=='--smoke'
    if mode=='--audit':
        audit(load(result.name))
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    docs,pins,ticks,metadata = capture(smoke)
    if smoke:
        score(docs,pins,ticks)
        print('Technical check',len(pins))
        return
    meta = dict(rules=list(RULES),clock=seal_digest(ticks),training=metadata,
                python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
    seal = commit(pins,meta,name) if create else load(name)
    require(seal['observations']==seal_digest(pins) and seal['training']==metadata)
    doc = dict(seal=seal,**score(docs,pins,ticks))
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved = load(result.name)
    audit(saved)
    if create:
        require(saved==doc)
    for name in ('by','entry','paired','notices'):
        def logic(rows):
            return {k:{col:v for col,v in r.items() if col not in ('own','strict','allcost','gainstrict','gaincost')}
                    for k,r in rows.items()}
        require(logic(doc[name])==logic(saved[name]))
    print('484c inputs, learned notices, frozen predictions and logical results match. Time varies.')


if __name__=='__main__':
    main()
