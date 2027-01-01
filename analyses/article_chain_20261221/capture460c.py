"""A new reader resolves an actual work reference. Synthetic SQLite only."""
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
from capture460 import train, commit, seal_digest, load, require, LIMIT
from phase_active_context460c import Contexts, estimate

GROUPS = ('transfer','ordinary_gap','inside')
SCENES = ('stable_last','stable_other','changed_last','changed_other','different_use')
NAMES = ('reset','recent','chosen','conservative')
ORDERS = ('control','dispatch','reader')


def prepare(db, rng, owner, transfer, wide, scene, slot):
    db.execute('delete from work')
    db.execute('delete from contexts')
    ctx = Contexts()
    ids = rng.sample(range(100,999999),2)
    order = [0,1] if rng.randrange(2) else [1,0]
    for j in order:
        ref = ids[j]
        ctx.open(ref,owner,slot)
        if transfer:
            ctx.share(ref,owner,owner+1)
        db.execute('insert into contexts values(?,?,0)',(ref,slot))
    last = int(wide) ^ int(scene.endswith('_other'))
    # Both contexts actually perform different reads before the trial.
    for j in (1-last,last):
        ref = ids[j]
        v, = db.execute('select value from areas where wide=?',(j,)).fetchone()
        db.execute('update contexts set previous=? where ref=?',(v,ref))
        ctx.visit(ref,v==101)
    final = ids[int(wide)]
    initial = ids[1-int(wide)] if scene.startswith('changed') else final
    return ctx,initial,final


def attempt(db,ctx,job,initial,final,mode,prior):
    db.execute('delete from work')
    db.execute('delete from log')
    out = None
    t0 = now()
    payload = (job,initial)
    begin = now()
    db.execute('insert into work values(?,?)',payload)
    if mode=='dispatch':
        out = estimate(ctx.snapshot(initial,job),prior)
        issued = now()
    if initial!=final:
        db.execute('update work set ref=? where job=?',(final,job))
    live,slot,area = db.execute(
        'select w.ref,c.slot,c.previous from work w join contexts c on w.ref=c.ref where job=?',
        (job,)).fetchone()
    if mode=='reader':
        out = estimate(ctx.snapshot(live,job),prior)
        issued = now()
    start = now()
    value, = db.execute('select value from cells where slot=?',(slot,)).fetchone()
    db.execute('insert into log values(?,?,?,?)',(job,live,area,value))
    end = now()
    observed, = db.execute('select * from log').fetchall()
    require(live==final and observed==(job,final,area,value))
    if out is None:
        issued = start
    require(t0<=begin<=issued<=start<=end)
    return (out,observed),(issued-t0,start-t0,end-t0,issued-begin,start-begin)


def block(db,rng,group,scene,q,prior):
    pair = []
    slot = rng.randrange(64)
    owner = rng.randrange(100,999999)
    wide = (q==3) != (scene=='different_use')
    tasks = [0,q]
    rng.shuffle(tasks)
    seed = rng.randrange(1<<32)
    for target in tasks:
        transfer = group=='inside' or (target==0 and group=='transfer')
        # Paired jobs start from equal numerical records and equal references.
        ctx,initial,final = prepare(db,Random(seed),owner,transfer,wide,scene,slot)
        order = list(ORDERS)
        rng.shuffle(order)
        data,clocks = {},{}
        for name in order:
            data[name],clocks[name] = attempt(db,ctx,owner+1,initial,final,name,prior)
        obs = data['control'][1]
        require(all(v[1]==obs for v in data.values()))
        require(obs[-2:]==(101 if wide else 17,slot+421))
        pair.append((target,initial,order,data,clocks))
    a,b = pair
    require(a[3]['control']==b[3]['control'])
    if group!='transfer':
        require(a[3]==b[3])
    return group,scene,q,pair


def capture(smoke):
    rng = Random(46003)
    bank = train()
    prior = tuple(bank.issue((),'C',k)[0][2] for k in range(4))
    require(prior==(1,1,2,63))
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
        return [block(db,rng,*item,prior) for item in plan]


def score(blocks):
    stats = defaultdict(Counter)
    paired = defaultdict(Counter)
    times = defaultdict(list)
    for group,scene,q,pair in blocks:
        for actor,_,_,data,clocks in pair:
            for name in ORDERS:
                issued,start,end,command,read = clocks[name]
                times[name+'_start'].append(start)
                times[name+'_end'].append(end)
                if name!='control':
                    times[name+'_issued'].append(issued)
        for name in ('dispatch','reader'):
            for j,method in enumerate(NAMES):
                p = []
                prefix = f'{group}/{scene}/{name}/{method}'
                for target,_,order,data,clocks in pair:
                    issued,start,end,command,read = clocks[name]
                    _,match,_,_,ref = clocks['control']
                    masks,direct = data[name][0]
                    require(direct==(masks[2]==8))
                    mask = masks[j]
                    h = mask==1<<target
                    e = not mask & (1<<target)
                    timely = issued < min(LIMIT,start,match) and command < min(read,ref)
                    p.append((h,e,timely))
                    stats[prefix+'/q'+str(target)].update(n=1,h=int(h),e=int(e),
                           timely=int(h and timely),late=int(not timely))
                h = all(v[0] for v in p)
                e = any(v[1] for v in p)
                paired[prefix+'/q'+str(q)].update(n=1,h=int(h),e=int(e),
                       timely=int(h and all(v[2] for v in p)))
    def measures(xs):
        a = sorted(xs)
        return [len(a),a[0],a[(len(a)-1)//2],a[(95*len(a)-1)//100],a[-1]]
    return dict(phases=stats,pairs=paired,ns={k:measures(v) for k,v in times.items()})


def verify(doc,count):
    for category in ('pairs','phases'):
        for key,d in doc[category].items():
            group,scene,name,method,phase = key.split('/')
            require(d['n']==count*(2 if phase=='q0' else 1))
            require(0<=d['timely']<=d['h']<=d['n']-d['e'])
            if category=='pairs' and (group!='transfer' or method=='conservative'):
                require(d['h']==0)
    require(len(doc['pairs'])==len(GROUPS)*len(SCENES)*2*len(NAMES)*2)
    require(len(doc['phases'])*2==len(doc['pairs'])*3)
    for n,*t in doc['ns'].values():
        require(n==len(GROUPS)*len(SCENES)*4*count and t==sorted(t) and t[0]>=0)


def main():
    require(sys.argv[1:] in (['--smoke'],['--collect'],['--verify']))
    path = HERE/'results460c.json'
    smoke = sys.argv[1]=='--smoke'
    create = sys.argv[1]=='--collect'
    if create:
        require(not path.exists() and not (HERE/'seal460c.json').exists())
    blocks = capture(smoke)
    if smoke:
        verify(score(blocks),1)
        print('Service and timing structure checked')
        return
    pins = [seal_digest((g,s,q,[r[:-1] for r in p])) for g,s,q,p in blocks]
    meta = dict(clock=seal_digest([[r[-1] for r in p] for g,s,q,p in blocks]))
    seal = commit(pins,meta,'seal460c.json') if create else load('seal460c.json')
    require(seal['blocks']==len(pins)==1920 and seal['observations']==seal_digest(pins))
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
        print(scene,[data['pairs'][f'transfer/{scene}/{n}/chosen/q3'] for n in ('dispatch','reader')])


if __name__=='__main__':
    main()
