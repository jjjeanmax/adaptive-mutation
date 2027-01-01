"""An immutable handoff to the reader. Local in-memory arithmetic, no service."""
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from random import Random
import json
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture460c import prepare, GROUPS, commit, seal_digest, load, require, LIMIT
from phase_claim460d import Dispatch, Registry

ORDERS = ('control','entry','reader','live','ready')
SCENES = ('stable','change','after','revised','neighbour','different_use')


def trial(db, plan, job, mode):
    source,refs,initial,final,scene,wide = plan
    db.execute('delete from log')
    db.execute('update contexts set previous=case ref when ? then 101 else 17 end',(refs[1],))
    store = Registry(source)
    queue = Dispatch(job,refs)
    preparation = 0
    table = None
    if mode=='ready':
        before = now()
        table = store.prepare(job,refs)
        preparation = now()-before
    at = now()
    command = (initial,)
    start = now()
    require(queue.offer(*command))
    if mode=='entry':
        mask = store.lookup(initial,job)
        issued = now()
    if scene=='change':
        require(queue.offer(final))
    if scene in ('revised','neighbour'):
        touched = final if scene=='revised' else refs[1-int(wide)]
        active = wide  # flip the touched context only, in either scenario
        db.execute('update contexts set previous=? where ref=?',(101 if active else 17,touched))
        store.visit(touched,active)
    taken = queue.take()
    if mode=='ready':
        mask = store.choose(taken,table)
        issued = now()
    if mode=='live':
        mask = store.lookup(taken.ref,taken.job)
        issued = now()
    if scene=='after':
        require(not queue.offer(refs[1-int(wide)]))
    slot,area = db.execute('select slot,previous from contexts where ref=?',(taken.ref,)).fetchone()
    if mode=='reader':
        mask = store.lookup(taken.ref,taken.job)
        issued = now()
    read = now()
    value, = db.execute('select value from cells where slot=?',(slot,)).fetchone()
    db.execute('insert into log values(?,?,?,?)',(taken.job,taken.ref,area,value))
    end = now()
    if mode=='control':
        issued,mask = read,None
    row, = db.execute('select * from log').fetchall()
    require(row==(job,final,101 if wide else 17,value))
    require(at<=start<=issued<=read<=end)
    return (row,mask),(issued-at,read-at,issued-start,read-start,preparation,end-at)


def block(db,rng,group,scene,q):
    pair = []
    slot,owner = rng.randrange(64),rng.randrange(100,999999)
    wide = (q==3) != (scene=='different_use')
    tasks = [0,q]
    rng.shuffle(tasks)
    seed = rng.randrange(1<<32)
    for target in tasks:
        linked = group=='inside' or (target==0 and group=='transfer')
        source,_,_ = prepare(db,Random(seed),owner,linked,wide,'stable_last',slot)
        refs = tuple(r[0] for r in db.execute('select ref from contexts order by previous'))
        final = refs[int(wide) ^ int(scene=='revised')]
        startref = refs[1-int(wide)] if scene=='change' else final
        plan = source,refs,startref,final,scene,wide
        order = list(ORDERS)
        rng.shuffle(order)
        data,clocks = {},{}
        for name in order:
            data[name],clocks[name] = trial(db,plan,owner+1,name)
        control = data['control'][0]
        require(control[-1]==421+slot and all(row==control for row,_ in data.values()))
        pair.append((target,startref,order,data,clocks))
    a,b = pair
    require(a[3]['control']==b[3]['control'])
    if group!='transfer':
        require(a[3]==b[3])
    return group,scene,q,pair


def capture(smoke):
    rng = Random(46004)
    plan = [(group,scene,q) for _ in range(1 if smoke else 64)
            for group in GROUPS for scene in SCENES for q in (1,3)]
    rng.shuffle(plan)
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript("""
          create table cells(slot integer primary key,value integer);
          create table contexts(ref integer primary key,slot integer,previous integer);
          create table work(job integer primary key,ref integer);
          create table areas(wide integer primary key,value integer);
          insert into areas values(0,17),(1,101);
          create table log(job integer primary key,ref integer,area integer,received integer);
        """)
        db.executemany('insert into cells values(?,?)',[(i,421+i) for i in range(64)])
        return [block(db,rng,*item) for item in plan]


def score(blocks):
    stats = defaultdict(Counter)
    paired = defaultdict(Counter)
    times = defaultdict(list)
    for group,scene,q,pair in blocks:
        for actor,_,_,data,clocks in pair:
            for name in ORDERS:
                issued,start,_,_,pre,end = clocks[name]
                times[name+'_start'].append(start)
                times[name+'_end'].append(end)
                if name!='control':
                    times[name+'_issued'].append(issued)
                if name=='ready':
                    times['preparation'].append(pre)
        for name in ORDERS[1:]:
            p = []
            prefix = f'{group}/{scene}/{name}'
            for target,_,order,data,clocks in pair:
                issued,start,command,read,pre,end = clocks[name]
                _,match,_,ref,_,_ = clocks['control']
                mask = data[name][1]
                h = mask==1<<target
                e = not mask & (1<<target)
                timely = issued < min(LIMIT,start,match) and command < min(read,ref)
                costly = timely and issued+pre < min(LIMIT,match) and command+pre < ref
                p.append((h,e,timely,costly))
                stats[prefix+'/q'+str(target)].update(n=1,h=int(h),e=int(e),
                           timely=int(h and timely),inclusive=int(h and costly))
            h = all(v[0] for v in p)
            e = any(v[1] for v in p)
            paired[prefix+'/q'+str(q)].update(n=1,h=int(h),e=int(e),
                timely=int(h and all(v[2] for v in p)),inclusive=int(h and all(v[3] for v in p)))
    def measures(xs):
        a = sorted(xs)
        return [len(a),a[0],a[(len(a)-1)//2],a[(95*len(a)-1)//100],a[-1]]
    return dict(phases=stats,pairs=paired,ns={k:measures(v) for k,v in times.items()})


def verify(doc,count):
    for category in ('pairs','phases'):
        for key,d in doc[category].items():
            group,scene,name,phase = key.split('/')
            require(d['n']==count*(2 if phase=='q0' else 1))
            require(0<=d['inclusive']<=d['timely']<=d['h']<=d['n']-d['e'])
            if category=='pairs' and group!='transfer':
                require(d['h']==0)
            if name=='ready' and scene=='revised':
                require(d['h']==d['e']==0)
    require(len(doc['pairs'])==len(GROUPS)*len(SCENES)*2*(len(ORDERS)-1))
    require(len(doc['phases'])*2==len(doc['pairs'])*3)
    for n,*t in doc['ns'].values():
        require(n==len(GROUPS)*len(SCENES)*4*count and t==sorted(t) and t[0]>=0)


def main():
    require(sys.argv[1:] in (['--smoke'],['--collect'],['--verify']))
    path = HERE/'results460d.json'
    smoke = sys.argv[1]=='--smoke'
    create = sys.argv[1]=='--collect'
    if create:
        require(not path.exists() and not (HERE/'seal460d.json').exists())
    blocks = capture(smoke)
    if smoke:
        verify(score(blocks),1)
        print('Service and timing structure checked')
        return
    pins = [seal_digest((g,s,q,[r[:-1] for r in p])) for g,s,q,p in blocks]
    meta = dict(clock=seal_digest([[r[-1] for r in p] for g,s,q,p in blocks]))
    seal = commit(pins,meta,'seal460d.json') if create else load('seal460d.json')
    require(seal['blocks']==len(pins)==2304 and seal['observations']==seal_digest(pins))
    if create:
        require(seal['clock']==meta['clock'])
    data = dict(seal=seal,**score(blocks))
    verify(data,64)
    if create:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    old = load(path.name)
    verify(old,64)
    require(old['seal']==seal)
    for table in ('phases','pairs'):
        require(old[table].keys()==data[table].keys())
        for key,v in data[table].items():
            require(all(old[table][key][k]==v[k] for k in ('n','h','e')))
    print(data['ns'])
    for scene in SCENES:
        print(scene,[data['pairs'][f'transfer/{scene}/{n}/q3'] for n in ('live','ready')])


if __name__=='__main__':
    main()
