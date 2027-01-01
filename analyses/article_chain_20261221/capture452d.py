"""Direct local receiver comparison. No network. Generated numeric tasks only."""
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
from capture452c import Lane, LIMIT, verify, add, GROUPS, SCHEMA, MAP, OBJECT
from phase_priority452 import issue

NAMES = ('old','checked','live','guard')
ARMS = ('control',) + NAMES


def one(lane, db, key, job, col, arm, saved, live, lost):
    for table in ('stock','earlier','inbox','posted','history'):
        db.execute('delete from '+table)
    db.execute('insert into earlier values(?,?,1)',saved)
    db.execute('insert into stock values(?,?,?,?)',live)
    answer = None
    start = now()
    db.execute('begin immediate')
    if arm!='control':
        answer = issue(db,col,'live' if arm=='guard' else arm,
                       available=not lost,exclusive=arm!='guard')
    at = now()-start if answer else 0
    _,before,wid,output = lane.request(['read','control',job,key,1,[],[0,0]])
    verify(wid==key[0] and start<=before<=now() and len(output)==1)
    db.execute('insert into inbox values(?)',(output[0],))
    db.commit()
    (primary,), = db.execute('select value from inbox')
    (source,delivered), = db.execute('select source,value from history')
    verify(primary==output[0] and source in (1,2))
    verify(delivered==(primary if source==2 else live[0]))
    return answer,(primary,source,delivered),(at,before-start)


def config(group,slot):
    if group=='shared':
        return (0,0)
    if group=='branch':
        return (2*slot,2-2*slot)
    return (2*slot,2*slot)


def block(i,lane,db,rng,digest):
    codes = rng.sample(range(10000,99999),8)
    keys = [codes[j:j+2] for j in range(0,8,2)]
    cases = list(product(GROUPS,(0,1),range(4),(0,1),(0,1)))
    rng.shuffle(cases)
    ids = rng.sample(range(100000,999999),2*len(cases))
    records,clocks = [],[]
    for group,field,value,diff,swap in cases:
        col = (MAP,OBJECT)[field]
        key = tuple(keys[j][field if j==3 else 0] for j in range(4))
        configs = [config(group,slot^swap) for slot in (0,1)]
        row = [key[2],0,value,value]
        row[3-field] = (value+1)%4
        verify(lane.request(['setup',keys,[row],key[0]])==1)
        old = (value+(rng.randrange(1,4) if diff else 0))%4
        lost = group=='loss' and (value+i+field+2*diff+swap)%4==0
        order = list(product((0,1),ARMS))
        rng.shuffle(order)
        jobs = [ids.pop(),ids.pop()]
        facts = {}
        for slot,arm in order:
            changed = group=='changed'
            saved = configs[slot^int(changed)]
            live = (old,*configs[slot],1+int(changed))
            facts[slot,arm] = one(lane,db,key,jobs[slot],col,arm,saved,live,lost)
        pair,starts = [],[]
        for slot in (0,1):
            receipt = facts[slot,'control'][1]
            verify(all(facts[slot,a][1]==receipt for a in NAMES))
            verify(receipt[0]==value)
            role = slot^swap if group=='shared' else None
            pair.append((jobs[slot],receipt,role,[facts[slot,a][0] for a in NAMES]))
            starts.append([facts[slot,a][2] for a in ARMS])
        records.append((group,field,value,old,lost,pair))
        clocks.append(starts)
    pins = [digest([[s[0],s[3]] for r in records for s in r[-1]]),digest(records)]
    return records,clocks,pins,digest(clocks)


def measure(n,digest):
    rng = Random(934870212)
    with closing(Lane()) as lane, closing(sqlite3.connect(':memory:', isolation_level=None)) as db:
        db.executescript(SCHEMA)
        db.execute('create table earlier(a,b,epoch)')
        return [block(i,lane,db,rng,digest) for i in range(n)]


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
                    verify((study is None)==(group!='shared'))
                    verify(sorted(s[1][1] for s in pair)==([2,2] if group=='shared' else [1,2]))
                    q = (3,5)[field] if truth==2 and study!=0 else 0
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
    path = HERE/'results452d.json'
    if collect:
        verify(not path.exists())
    blocks = measure(1 if smoke else 6,seal_digest)
    if smoke:
        print('one complete technical block',len(blocks[0][0]))
        return
    pins = [r[2] for r in blocks]
    info = dict(operations=9600,pairs=960,clock=seal_digest([r[3] for r in blocks]))
    seal = commit(pins,info,'seal452d.json') if collect else load('seal452d.json')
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
    print('measurements', {g:timing[g]['pairs']['live'] for g in GROUPS})


if __name__=='__main__':
    main()
