"""Two local programs per case. Scenarios stay outside the observer and source."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
from time import perf_counter_ns as now, sleep
import json
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]
from phase_between487 import Between
from phase_reference488 import BOTH, INSPECT, ROUTINE, Pending, direct, estimate
from channel368 import commit, digest, require

RULES = ('open','copy','late','alarm','direct','phase','always')
PAIRS = ('normal','reversed','both_check','both_index')
PROGRAMS = ((0,1),(1,0),(0,0),(1,1))
PREFIX = ('seen','lost','short')
CHANNEL = ('ready','missing','changed','hidden')
PACE = dict(now=0, pause=3_000_000)
N = 16
BOUND = 250_000_000
SEAL, FILE = 'seal488a.json', 'results488a.json'


def plan(smoke):
    rng = Random(488900 if smoke else 48801)
    for block in range(1 if smoke else N):
        specs = list(product(PAIRS,PREFIX,CHANNEL,PACE))
        rng.shuffle(specs)
        for setting in specs:
            b = rng.randrange(8)
            # Balance coincidence separately in every cell.
            offset = list(product(range(8),range(2)))
            Random('488/'+repr(setting)).shuffle(offset)
            distance,previous = offset[block]
            x = (b+distance)%8
            left,right = PROGRAMS[PAIRS.index(setting[0])]
            # Both values of the hidden role occur for every exact visible
            # program across settings. Program choice controls the outcome.
            arms = rng.sample(RULES,len(RULES))
            order = [(k,i) for k in arms for i in rng.sample((0,1),2)]
            yield block,setting,x,b,(left,right),previous,order


def table(f):
    # The answer names both change with the registered reference.
    return tuple(tuple(int(x==b) if f==0 else (x+b)%2 for x in range(8)) for b in range(8))


def warm(prefix):
    s = Between(352_000_000)
    first = 'G' if prefix=='short' else 'O'
    # The prefix is a synthetic replay. Strictly earlier than the real pause.
    t = now()-1_000_000
    s.complete(0,first,None if prefix=='lost' else 401 if first=='O' else 200,'-',True,t,t+1000)
    s.pause(t+2000)
    s.resume(t+3000)
    s.complete(1,'O',200,'session',True,t+4000,t+5000)
    require(s.used(1))
    # Same facts of delivery, field presence and use for the direct rule.
    return s, ((first,True,False,False),('O',True,True,True))


def decide(rule, rows, history, at):
    if rule == 'copy':
        return (0,False)
    obs, facts = history
    if rule == 'direct':
        opened = facts == (('O',True,False,False),('O',True,True,True))
        return 0,direct(rows,opened)
    signal = obs.pause(at)[4]
    if rule == 'alarm':
        return signal or BOTH, bool(signal)
    m = estimate(rows,signal)
    return m, m != ROUTINE


def publish(slot, owner, version, *args):
    ok = slot.publish(owner,version,decide(*args))
    return ok, now()


def sink():
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.executescript('''
    PRAGMA temp_store=MEMORY;
    CREATE TABLE domain(u INTEGER PRIMARY KEY);
    INSERT INTO domain VALUES (0),(1),(2),(3),(4),(5),(6),(7);
    CREATE TABLE received(id INTEGER PRIMARY KEY, narrowed INTEGER, answer INTEGER,
                          f INTEGER, b INTEGER);
    CREATE TABLE log(id INTEGER PRIMARY KEY, narrowed INTEGER, answer INTEGER);
    CREATE TABLE outcome(id INTEGER PRIMARY KEY, value INTEGER);
    CREATE TRIGGER record AFTER INSERT ON received
    BEGIN
      INSERT INTO log VALUES(new.id,new.narrowed,new.answer);
      INSERT INTO outcome
      SELECT new.id, min(result) FROM (
        SELECT CASE new.f WHEN 0 THEN u=new.b ELSE (u+new.b)%2 END AS result
        FROM domain WHERE CASE new.narrowed WHEN 1 THEN u=new.b ELSE u END = new.answer
      ) HAVING min(result)=max(result);
    END;
    ''')
    return db


def receipt(db, ticket, limited, answer, f, reference):
    # No role, policy or unavailable input is passed to the recipient.
    db.execute('INSERT INTO received VALUES (?,?,?,?,?)',(ticket,limited,answer,f,reference))
    return now()


def run(pool, worker, src, dst, ticket, prefix, channel, delay, rule, f, reference, previous):
    history = warm(prefix)
    owner, version = object(), object()
    program = None if channel=='missing' else table(previous if channel in ('changed','hidden') else f)
    slot = Pending(owner,version,now)
    # The same two observations have arrived. Work starts at the pause.
    start = now()
    future = None
    if rule not in ('open','late','always'):
        future = pool.submit(publish,slot,owner,version,rule,program,history,start)
    if delay:
        remaining = start+delay-now()
        if remaining > 0:
            sleep(remaining/1e9)
    sent = now()
    current = object() if channel=='changed' and rule not in ('copy','alarm','always') else version
    if rule=='open':
        mask,narrow,ready,state = 0,False,None,'open'
    elif rule=='always':
        mask,narrow,ready,state = 0,True,now(),'fixed'
    elif rule=='late':
        # No advance work. Same observation as early, evaluated at this call.
        mask,narrow = decide('phase', program, history, sent)
        if current is not version:
            mask,narrow = BOTH,True
        ready,state = now(),'late'
    else:
        fallback = (0,False) if rule=='copy' else (BOTH if rule=='phase' else 0,True)
        (mask,narrow),ready,state = slot.take(owner,current,fallback=fallback)
    read = now()
    (answer,) = src.execute('SELECT x=? FROM data' if narrow else 'SELECT x FROM data',
                            (reference,) if narrow else ()).fetchone()
    done = worker.submit(receipt,dst,ticket,int(narrow),answer,f,reference).result(timeout=5)
    if future:
        applied, upper = future.result(5)
        require(state=='changed' or applied == (state=='applied'))
        if state=='applied':
            require(upper>=ready)
            ready = upper
    return (start,sent,read,done,mask,int(narrow),ready,state)


def collect(smoke):
    rows = []
    with ThreadPoolExecutor(1) as pool, ThreadPoolExecutor(1) as receiver:
        pool.submit(now).result()
        db = receiver.submit(sink).result()
        try:
            with closing(sqlite3.connect(':memory:',isolation_level=None)) as src:
                src.executescript('PRAGMA temp_store=MEMORY;CREATE TABLE data(x INTEGER);INSERT INTO data VALUES(0);')
                i = 0
                for n,cell,x,b,fs,previous,order in plan(smoke):
                    p,h,c,t = cell
                    src.execute('UPDATE data SET x=?',(x,))
                    block = []
                    for k,j in order:
                        i+=1
                        obs = run(pool,receiver,src,db,i,h,c,PACE[t],k,fs[j],b,previous)
                        block.append((k,j,i,obs))
                    rows.append((n,cell,x,b,fs,previous,block))
            def final():
                log = db.execute('SELECT * FROM log ORDER BY id').fetchall()
                require(log==db.execute('SELECT id,narrowed,answer FROM received ORDER BY id').fetchall())
                return db.execute('SELECT l.*,o.value FROM log l LEFT JOIN outcome o ON '
                                  'o.id=l.id ORDER BY l.id').fetchall()
            records = receiver.submit(final).result()
            require(len(records)==i)
        finally:
            receiver.submit(db.close).result()
    return rows,records

def measured(row, log, controls, q, f, x, b):
    start,sent,read,done,mask,narrow,ready,state = row
    require(start<=sent<=read<=done and (ready is None or start<=ready))
    require(log[1]==narrow and log[2]==(int(x==b) if narrow else x))
    # Decode only if all inputs consistent with the receipt have one answer.
    candidates = [u for u in range(8) if (int(u==b) if narrow else u)==log[2]]
    values = {int(u==b) if f==0 else (u+b)%2 for u in candidates}
    require(x in candidates and len(values)==1+(narrow and f==1 and x!=b))
    good = mask==q
    wrong = mask != 0 and not mask & q
    timely = ready is not None and ready<read and ready-start<BOUND
    strict = timely and all(ready-start<r[2]-r[0] and ready-sent<r[2]-r[1] for r in controls)
    require(log[3] == (next(iter(values)) if len(values)==1 else None))
    success = log[3] is not None
    return dict(n=1,delivered=int(success),on_time=int(success and done-start<BOUND),
                bit=narrow,exact=int(good),e=int(wrong),many=int(mask==BOTH),
                none=int(mask==0),before=int(ready is not None and ready<sent),
                own=int(good and timely),strict=int(good and strict),
                applied=int(state=='applied'),pending=int(state=='pending'),
                changed=int(state=='changed'),ready=int(strict),
                protected=int(narrow and strict and ready<sent and state=='applied'),late_answer=int(done-start>=BOUND))


def score(rows,records,smoke):
    count=defaultdict(Counter)
    waits=defaultdict(list)
    ids=set()
    for spec,trial in zip(plan(smoke),rows,strict=True):
        n,cell,x,b,fs,previous,order=spec
        require(tuple(trial[:6])==(n,cell,x,b,fs,previous))
        block=trial[-1]
        require([(k,j) for k,j,i,r in block]==order)
        pairs,obs={},{}
        p,h,c,t=cell
        tags=('all',p,h,c,t,'/'.join((c,t)), '/'.join((p,h,c,t)), 'block'+str(n))
        for k,j,i,r in block:
            require(i not in ids and records[i-1][0]==i)
            ids.add(i)
            obs[k,j]=r
        for k,j,i,r in block:
            controls=[obs[u,j] for u in ('open','copy')]
            item=measured(r,records[i-1],controls,(ROUTINE,INSPECT)[j],fs[j],x,b)
            pairs[k,j]=item
            if k in ('open','copy'):
                require(not item['bit'] and item['delivered'])
            for tag in tags:
                count[tag+'/'+k+('/q0','/q3')[j]].update(item)
            waits[t+'/'+k+('/q0','/q3')[j]].append(r[3]-r[0])
        for k in RULES:
            a,d = pairs[k,0],pairs[k,1]
            useful = a['delivered']*(1-d['delivered'])
            checks=dict(n=1, useful=useful, joint=a['strict']*d['strict'],
                        collision=int(x==b), racing=useful*int(a['pending']!=d['pending']),
                        both_applied=a['applied']*d['applied'],
                        useful_applied=useful*a['applied']*d['applied'],
                        useful_before=useful*d['protected'],
                        both=a['exact']*d['exact'],any_error=max(a['e'],d['e']))
            for base in ('direct','late','always','alarm'):
                b0,b3 = pairs[base,0],pairs[base,1]
                v = b0['delivered']*(1-b3['delivered'])
                checks[base+'_gain']=int(useful>v)
                checks[base+'_loss']=int(useful<v)
                checks[base+'_both_ready'] = a['applied']*b0['applied']+d['applied']*b3['applied']
                checks[base+'_diff']=int(a['bit']!=b0['bit'])+int(d['bit']!=b3['bit'])
            for tag in tags:
                count[tag+'/'+k+'/pair'].update(checks)
        for j in (0,1):
            a,d=pairs['phase',j],pairs['direct',j]
            if a['applied'] and d['applied']:
                require(a['bit']==d['bit'])
    require(len(ids)==len(records)==len(rows)*2*len(RULES))
    def quant(arr):
        v=sorted(arr)
        return [len(v),v[(len(v)-1)//2],v[(95*len(v)-1)//100],v[-1]]
    return dict(groups=count,ns={k:quant(v) for k,v in waits.items()})


def audit(doc,blocks):
    g=doc['groups']
    cells=list(product(PAIRS,PREFIX,CHANNEL,PACE))
    names=['all',*PAIRS,*PREFIX,*CHANNEL,*PACE,
           *('/'.join(s) for s in product(CHANNEL,PACE)),
           *('/'.join(s) for s in cells),*('block'+str(i) for i in range(blocks))]
    require(len(g)==len(names)*3*len(RULES))
    for name,k,unit in product(names,RULES,('q0','q3','pair')):
        suffix='/'+k+'/'+unit
        v=g[name+suffix]
        require(all(type(x) is int and x>=0 for x in v.values()))
        if name.startswith('block'):
            require(v['n']==len(cells))
        else:
            acc=Counter()
            for s in cells:
                if name=='all' or name in s or name in ('/'.join(s),'/'.join(s[2:])):
                    key='/'.join(s)
                    require(g[key+suffix]['n']==blocks)
                    acc.update(g[key+suffix])
            require(Counter(v)==acc)
        if name=='all':
            require(Counter(v)==sum((Counter(g['block'+str(i)+suffix])
                                     for i in range(blocks)),Counter()))
        if unit=='pair':
            require(v['joint']<=v['both']<=v['n']-v['any_error'])
            require(v['useful_before']<=v['useful']<=v['n'])
            for base in ('direct','late','always','alarm'):
                require(v['useful']==g[name+'/'+base+'/pair']['useful']+
                        v[base+'_gain']-v[base+'_loss'])
        else:
            require(v['n']==v['exact']+v['e']+v['many']+v['none'])
            require(v['strict']<=v['own']<=v['exact'] and v['on_time']<=v['delivered']<=v['n'])
            if k not in ('open','late','always'):
                require(v['applied']+v['pending']+v['changed']==v['n'])


def load(p):
    return json.loads((HERE/p).read_bytes())


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke']))
    mode=sys.argv[1]
    if mode=='--audit':
        saved=load(FILE)
        require(saved['seal']==load(SEAL))
        audit(saved,N)
        return
    smoke=mode=='--smoke'
    if not smoke:
        require(not (HERE/FILE).exists() and not (HERE/SEAL).exists())
    rows,log=collect(smoke)
    seal={} if smoke else commit(rows,dict(receipts=digest(log),total=len(log),
        python=sys.version.split()[0],sqlite=sqlite3.sqlite_version),SEAL)
    if not smoke:
        require(seal['receipts']==digest(log))
    doc=dict(seal=seal,**score(rows,log,smoke))
    audit(doc,1 if smoke else N)
    if smoke:
        print('Checked all cells in smoke test')
        return
    with (HERE/FILE).open('x',encoding='utf8',newline='\n') as f:
        json.dump(doc,f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print('488A: all receipts and matched arms checked')


if __name__=='__main__':
    main()
