"""Evaluate alternate outputs on a private SQLite copy before a local read.

Synthetic integers only. The real receiver appends the winning source to an
audit table via a trigger. The estimator can only see the projected value.
"""
from collections import defaultdict
from contextlib import closing
from itertools import product
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture452b import Lane, LIMIT, verify, add
from phase_recipient452 import OLD, FRESH, MAP, OBJECT, NORMAL, probe, decide

GROUPS = ('fixed','branch','shared','changed','loss')
NAMES = ('assignment','even','both','guard')
ARMS = ('control',) + NAMES
SCHEMA = """
create table stock(value, even_priority, odd_priority, epoch);
create table inbox(value);
create table posted(source, value);
create table history(source, value);
create trigger choose after insert on inbox begin
    insert into posted
    select source, value from (
        select 1 as source, value, case when new.value%2=0
                   then even_priority else odd_priority end as priority from stock
        union all
        select 2, new.value, 1
    ) order by priority desc limit 1;
end;
create trigger audit after insert on posted begin
    insert into history values(new.source,new.value);
end;
"""


def render(db, value):
    db.execute('savepoint trial')
    try:
        db.execute('insert into inbox values(?)',(value,))
        (body,), = db.execute('select value from posted')
        return body
    finally:
        db.execute('rollback to trial')
        db.execute('release trial')


def measure_one(lane, db, mirror, key, job, col, arm, saved, live, lost):
    db.execute('delete from stock')
    db.execute('delete from inbox')
    db.execute('delete from posted')
    db.execute('delete from history')
    db.execute('insert into stock values(?,?,?,?)',saved)
    # Copy creation and rollback cost included. No job or case identifiers
    # are used to choose the source. Control sends the same read immediately.
    start = now()
    epoch = sources = answer = None
    if arm not in ('control','assignment'):
        simulator = None
        if not lost:
            mirror.deserialize(db.serialize())
            epoch, = mirror.execute('select epoch from stock').fetchone()
            simulator = lambda v: render(mirror,v)
        sources = probe(simulator,parity_contract=True,both=arm!='even')
    if live!=saved:
        db.execute('update stock set value=?,even_priority=?,odd_priority=?,epoch=?',live)
    if arm=='assignment':
        answer = (OLD,NORMAL)
    elif arm!='control':
        current, = db.execute('select epoch from stock').fetchone()
        answer = decide(col,sources,epoch,current,exclusive=arm!='guard')
    at = now()-start if answer else 0
    _,before,wid,output = lane.request(['read','control',job,key,1,[],[0,0]])
    verify(wid==key[0] and start<=before<=now() and len(output)==1)
    if arm not in ('control','assignment') and not lost:
        verify(mirror.execute('select count(*) from history').fetchone()==(0,))
    db.execute('insert into inbox values(?)',(output[0],))
    (primary,), = db.execute('select value from inbox')
    (source,delivered), = db.execute('select source,value from history')
    verify(primary==output[0] and source in (1,2))
    verify(delivered==(primary if source==2 else live[0]))
    return answer,(primary,source,delivered),(at,before-start)


def configs(group, side, value, old):
    new = side or group=='shared'
    chosen = 0 if new else 2
    ranks = [chosen,chosen]
    if group=='branch':
        ranks[1-value%2] = 2-chosen
    if group=='changed':
        return (old,2-chosen,2-chosen,1),(old,*ranks,2)
    return (old,*ranks,1),(old,*ranks,1)


def block(i,lane,db,mirror,rng,digest):
    codes = rng.sample(range(10000,99999),8)
    keys = [codes[j:j+2] for j in range(0,8,2)]
    cases = list(product(GROUPS,(0,1),range(4),(0,1)))
    rng.shuffle(cases)
    ids = rng.sample(range(100000,999999),2*len(cases))
    records,clocks = [],[]
    for group,field,value,diff in cases:
        col = (MAP,OBJECT)[field]
        key = tuple(keys[j][field if j==3 else 0] for j in range(4))
        row = [key[2],0,value,value]
        row[3-field] = (value+1)%4
        verify(lane.request(['setup',keys,[row],key[0]])==1)
        old = (value+(rng.randrange(1,4) if diff else 0))%4
        lost = group=='loss' and (value+i+field+2*diff)%4==0
        order = list(product((False,True),ARMS))
        rng.shuffle(order)
        jobs = {side:ids.pop() for side in (False,True)}
        facts = {}
        for side,arm in order:
            saved,live = configs(group,side,value,old)
            facts[side,arm] = measure_one(lane,db,mirror,key,jobs[side],col,arm,saved,live,lost)
        pair,starts = [],[]
        for side in (False,True):
            receipt = facts[side,'control'][1]
            verify(all(facts[side,a][1]==receipt for a in NAMES))
            verify(receipt[0]==value)
            pair.append((jobs[side],receipt,side,[facts[side,a][0] for a in NAMES]))
            starts.append([facts[side,a][2] for a in ARMS])
        records.append((group,field,value,old,lost,pair))
        clocks.append(starts)
    pins = [digest([[s[0],s[3]] for r in records for s in r[-1]]),digest(records)]
    return records,clocks,pins,digest(clocks)


def measure(n,digest):
    rng = Random(37849307)
    with closing(Lane()) as lane, closing(sqlite3.connect(':memory:', isolation_level=None)) as db, \
         closing(sqlite3.connect(':memory:', isolation_level=None)) as mirror:
        db.executescript(SCHEMA)
        return [block(i,lane,db,mirror,rng,digest) for i in range(n)]


def score(blocks,digest):
    totals,results = {},{}
    times = defaultdict(list)
    for records,clocks,pin,clock_pin in blocks:
        forecasts = [[s[0],s[3]] for r in records for s in r[-1]]
        verify([digest(forecasts),digest(records)]==pin and digest(clocks)==clock_pin)
        for (group,field,value,old,lost,pair),clock in zip(records,clocks,strict=True):
            for i,method in enumerate(NAMES):
                flags = []
                for (_,receipt,study,outputs),starts in zip(pair,clock,strict=True):
                    scope,mask = outputs[i]
                    truth = receipt[1]
                    verify(truth==(2 if study or group=='shared' else 1))
                    q = (3,5)[field] if study and truth==2 else 0
                    h,e = mask==1<<q, not (mask & (1<<q))
                    sh,se = scope==truth, not (scope & truth)
                    at,read = starts[1+i]
                    baseline = starts[0][1]
                    timely = at < min(LIMIT,read,baseline)
                    own = at < min(LIMIT,read)
                    flags.append((h,e,sh,se,timely,own,h and timely,sh and timely))
                    times[method,group].append((at,baseline,read))
                    for label in ('q'+str(q),'all'):
                        add(totals,method,group,label,(1,h,e,sh,se))
                        add(results,method,group,label,(1,timely,own,h and timely,sh and timely))
                a,b = flags
                hp,ep,sp,fp = a[0] and b[0],a[1] or b[1],a[2] and b[2],a[3] or b[3]
                tp = a[4] and b[4]
                add(totals,method,group,'pairs',(1,hp,ep,sp,fp))
                add(results,method,group,'pairs',(1,tp,a[5] and b[5],hp and tp,sp and tp))
    for (m,g),values in times.items():
        vs = [sorted(v) for v in zip(*values)]
        results[g].setdefault('ns',{})[m] = [[v[(len(v)-1)//2],v[(95*len(v)-1)//100],v[-1]] for v in vs]
    return totals,results


def check(totals,results):
    verify(set(totals)==set(results)==set(GROUPS))
    for group in GROUPS:
        for label,n in (('pairs',192),('all',384),('q0',192),('q3',96),('q5',96)):
            for method in NAMES:
                a,h,e,g,b=totals[group][label][method]
                z,t,o,ht,gt=results[group][label][method]
                verify(a==z==n and 0<=h<=n-e and 0<=e<=n and 0<=g<=n-b and 0<=b<=n)
                verify(0<=ht<=min(t,h) and 0<=gt<=min(t,g) and 0<=t<=o<=n)
                if label=='pairs':
                    for array in (totals,results):
                        for index in (1,3,4):
                            if array is totals and index == 4:
                                continue
                            verify(array[group][label][method][index] <=
                                   min(array[group]['q0'][method][index],
                                       sum(array[group][l][method][index] for l in ('q3','q5'))))
                for med,p95,high in results[group]['ns'][method]:
                    verify(0<=med<=p95<=high)


def main():
    from capture451 import commit,seal_digest,load
    verify(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    collect = sys.argv[1]=='--collect'
    smoke = sys.argv[1]=='--smoke'
    path = HERE/'results452c.json'
    if collect:
        verify(not path.exists())
    blocks = measure(1 if smoke else 12,seal_digest)
    if smoke:
        print('one complete technical block',len(blocks[0][0]))
        return
    pins = [r[2] for r in blocks]
    info = dict(operations=9600,pairs=960,clock=seal_digest([r[3] for r in blocks]))
    seal = commit(pins,info,'seal452c.json') if collect else load('seal452c.json')
    verify(seal['observations']==seal_digest(pins) and seal['blocks']==len(pins)
           and seal['pairs']==info['pairs'] and seal['operations']==info['operations'])
    if collect:
        verify(seal['clock']==info['clock'])
    totals,timing = score(blocks,seal_digest)
    check(totals,timing)
    if collect:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(dict(metrics=totals,timing=timing,seal=seal),f,indent=1,sort_keys=True)
            f.write('\n')
    doc = load(path.name)
    verify(doc['seal']==seal and doc['metrics']==totals)
    check(totals,doc['timing'])
    print('measurements', {g:timing[g]['pairs']['both'] for g in GROUPS})


if __name__=='__main__':
    main()
