"""Paired serial observers and three shared numeric SQLite controls, no network."""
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
from capture484c import (train, setup, inputs, LIMIT, join, require, seal_digest,
                         commit, load, RULES, Early, busy)
from phase_product485 import Product, Stream

ENGINES = ('early','product')
ARMS = (*ENGINES,'open','copy','null')
DEADLINES = ('strict','allcost')
TAGS = ('empty','none','unique','multi')


def process(db, models, line, rng):
    readers = [None,None]
    out,clock = bytearray(),[]
    for _,op,code in line:
        if op is None:
            costs = [None,None]
            order = rng.sample(range(2),2)
            for arm in order:
                lane = readers[arm]
                start = now()
                lane.completed(code)
                costs[arm] = now()-start
            clock.append([*costs,order[0]])
            continue
        i = len(out)//len(RULES)
        answer,dt,edge = [None,None],[None,None],[None]*5
        order = rng.sample(range(5),5)
        for arm in order:
            feed = arm<2
            if feed:
                lane = readers[arm]
                constructor,model = models[arm]
            start = now()
            if feed:
                if lane is None:
                    lane = constructor(model)
                    readers[arm] = lane
                mask = lane.request(op)
                issued = now()-start
            db.execute("INSERT OR REPLACE INTO arrivals VALUES(?,?)",(i,op))
            edge[arm] = now()-start
            value, = db.execute("SELECT n FROM numbers JOIN arrivals ON k=op WHERE id=?",(i,)).fetchone()
            db.execute("INSERT OR REPLACE INTO result VALUES(?,?)",(i,value))
            db.commit()
            pair = db.execute("SELECT op,n FROM arrivals JOIN observed USING(id) "
                              "WHERE id=?",(i,)).fetchone()
            require(pair==(op,10+ord(op)))
            if feed:
                require(0<=issued<=edge[arm])
                answer[arm],dt[arm] = mask,issued
        require(answer[0]==answer[1])
        out.extend(answer[0])
        clock.append([*dt,*edge,order])
    return out.hex(),clock


def capture(smoke):
    start = now()
    model,metadata = train()
    fitted = now()
    product = Product(model)
    compiled = now()
    transitions = product.verify(model)
    checked = now()
    preparation = [fitted-start,compiled-fitted,checked-compiled]
    machines = ((Early,model),(Stream,product))
    rng = Random(485192)
    pins,ticks,docs = [],[],[]
    with closing(sqlite3.connect(':memory:')) as db:
        setup(db)
        for src,public,raw,stop in inputs(smoke):
            obs,clocks = zip(*(process(db,machines,line,rng) for line in public))
            pins.append(seal_digest((src,public,obs)))
            ticks.append(seal_digest(clocks))
            docs.append((src,public,raw,stop,obs,zlib.compress(json.dumps(clocks).encode(),1)))
    require(len(pins)==(3 if smoke else 324))
    details = dict(phase=product.phase_count,direct=product.direct_count,
                   states=len(product.table),unique=product.unique,transitions=transitions)
    if not smoke:
        old = load('seal484c.json')
        require(seal_digest(pins)==old['observations'] and metadata==old['training']
                and list(RULES)==old['rules'])
    return docs,pins,ticks,dict(training=metadata,product=details,preparation_ns=preparation)


def classify(src,seq,measurements,clock,times):
    checks = []
    prev = n = 0
    elapsed,back,effort = [0,0],[0,0],[0,0]
    for (stamp,op,_),m in zip(seq,measurements,strict=True):
        for j in (0,1):
            back[j] = busy(back[j],elapsed[j],stamp-prev)
            elapsed[j] = m[j]
        prev = stamp
        if op is None:
            n += 1
            for j,name in enumerate(ENGINES):
                effort[j] += elapsed[j]
                times[f'{src}/{name}_receipt'].append(elapsed[j])
            continue
        a,b,c = m[4:7]
        bound = min(a,b)
        for name,value in zip(ARMS,m[2:7],strict=True):
            times[f'{src}/{name}'].append(value)
        clock[src].update(n=1,receipts=n,multi=int(n>1),null=int(c<bound),
                           early_first=int(m[-1].index(0)<m[-1].index(1)),
                           product_faster=int(m[1]<m[0]),early_faster=int(m[0]<m[1]),
                           equal_time=int(m[0]==m[1]))
        gates = []
        for j,name in enumerate(ENGINES):
            dt = m[j]
            delay,work = back[j]+dt,effort[j]+dt
            own = dt<m[j+2] and delay<LIMIT
            fast = own and delay<bound
            cost = fast and work<bound and work<LIMIT
            times[f'{src}/{name}_issue'].append(dt)
            times[f'{src}/{name}_busy'].append(back[j])
            times[f'{src}/{name}_work'].append(work)
            clock[src].update({name+'_'+k:int(v) for k,v in (
                ('own',own),('strict',fast),('allcost',cost),
                ('back',back[j]>0),('tie',delay==bound))})
            gates.append((delay,work,own,fast,cost))
            effort[j] = 0
        checks.append((TAGS[min(n,2)+1],gates))
        n = 0
    return checks


def score(docs,pins,ticks):
    views = {name:defaultdict(Counter) for name in ('by','entry','paired')}
    splits,sessions,clock = (defaultdict(Counter) for _ in range(3))
    times = defaultdict(list)
    for (src,public,raw,stop,obs,blob),pin,tick in zip(docs,pins,ticks,strict=True):
        t = json.loads(zlib.decompress(blob))
        require(seal_digest((src,public,obs))==pin and seal_digest(t)==tick)
        packets = [bytes.fromhex(s) for s in obs]
        lines = [''.join(o for _,o,_ in line if o) for line in public]
        stages,labels = raw
        checks = [classify(src,seq,m,clock,times) for seq,m in zip(public,t,strict=True)]
        for side in range(2):
            require(len(packets[side])==len(RULES)*len(checks[side])
                    ==len(RULES)*len(labels[side]))
        delta = defaultdict(Counter)

        def at(side,i):
            a = len(RULES)*i
            return packets[side][a:a+len(RULES)]

        def record(view,q,side,i,mate=None,lag=0,limit=LIMIT):
            if i is None:
                tag,flags = 'empty',[(False,False,False)]*2
                a = left = (63,)*len(RULES)
            else:
                tag,gates = checks[side][i]
                a = at(side,i)
                left = at(0,mate) if mate is not None else (1,)*len(a)
                flags = []
                for j,(delay,work,own,strict,cost) in enumerate(gates):
                    own = own and lag+delay<limit
                    strict = strict and own
                    cost = cost and own and lag+work<limit
                    if mate is not None:
                        _,_,u,v,w = checks[0][mate][1][j]
                        own,strict,cost = own and u,strict and v,cost and w
                    flags.append((own,strict,cost))
            for rule,m,l in zip(RULES,a,left,strict=True):
                h = m==1<<q and l==1
                e = not (m & (1<<q) and l&1)
                row = dict(n=1,empty=int(i is None),h=int(h),e=int(e))
                for name,ok in zip(ENGINES,flags,strict=True):
                    for suffix,v in zip(('own',*DEADLINES),ok,strict=True):
                        row[name+'_'+suffix] = int(h and v)
                for k in DEADLINES:
                    x = row['product_'+k]-row['early_'+k]
                    row['gain_'+k],row['loss_'+k] = int(x>0),int(x<0)
                views[view][f'{src}/{rule}/q{q}'].update(row)
                group = f'{src}/{view}/{rule}'
                splits[f'{group}/q{q}/{tag}'].update(row)
                for key in (group,f'{group}/q{q}'):
                    for k in DEADLINES:
                        delta[key][k] += row['gain_'+k]-row['loss_'+k]

        for side,seq in enumerate(labels):
            for i,(_,q) in enumerate(seq):
                record('by',q,side,i)
        for j,(q,i,kind,idx) in enumerate(join(lines,raw)[0],1):
            if i is None:
                record('entry',q,1,None)
                continue
            start = stages[j][0]
            lag = round((labels[1][i][0]-start)*1e9)
            end = stages[j+1][0] if j+1<len(stages) else stop
            limit = min(LIMIT,round((end-start)*1e9))
            require(0<=lag<limit)
            record('entry',q,1,i,lag=lag,limit=limit)
            if kind=='prior':
                record('paired',q,1,i,idx,lag,limit)
        for key,row in delta.items():
            summary = sessions[key]
            summary['n'] += 1
            for k,v in row.items():
                summary.update({k+'_better':int(v>0),k+'_worse':int(v<0),
                                k+'_same':int(v==0),k+'_plus':max(0,v),k+'_minus':max(0,-v)})
    def quant(v):
        a = sorted(v)
        return [len(a),a[0],a[(len(a)-1)//2],a[(len(a)*95-1)//100],a[-1]]
    return dict(**views,splits=splits,sessions=sessions,clock=clock,
                timing={k:quant(v) for k,v in times.items()})


def audit(doc):
    before = load('results484c.json')
    old = load('seal484c.json')
    require(doc['seal']['observations']==old['observations'] and doc['seal']['blocks']==324)
    require(doc['seal']['rules']==old['rules'] and doc['seal']['training']==old['training'])
    by_session = defaultdict(Counter)
    for view in ('by','entry','paired'):
        require(set(doc[view])==set(before[view]))
        for key,row in doc[view].items():
            src,rule,q = key.split('/')
            base = before[view][key]
            require(all(row[k]==base.get(k,0) for k in ('n','h','e','empty')))
            parts = Counter()
            group = f'{src}/{view}/{rule}'
            for k in TAGS:
                parts.update(doc['splits'].get(f'{group}/{q}/{k}',{}))
            require(parts==row)
            for name in ENGINES:
                require(row[name+'_allcost']<=row[name+'_strict']<=row[name+'_own']<=row['h'])
            for k in DEADLINES:
                require(row['product_'+k]-row['early_'+k]==row['gain_'+k]-row['loss_'+k])
            by_session[group].update(row)
            by_session[f'{group}/{q}'].update(row)
    require(set(by_session)==set(doc['sessions']))
    for key,row in by_session.items():
        s = doc['sessions'][key]
        for k in DEADLINES:
            require(s['n']==sum(s[k+'_'+v] for v in ('better','worse','same')))
            require(s[k+'_plus']-s[k+'_minus']==row['product_'+k]-row['early_'+k])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results485t.json'
    name = 'seal485t.json'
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
    meta = dict(rules=list(RULES),clock=seal_digest(ticks),**metadata,
                python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
    seal = commit(pins,meta,name) if create else load(name)
    require(seal['observations']==seal_digest(pins))
    require(all(seal[k]==metadata[k] for k in ('training','product')))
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
    print('485t paired outputs equal 484c. Timings vary.')


if __name__=='__main__':
    main()
