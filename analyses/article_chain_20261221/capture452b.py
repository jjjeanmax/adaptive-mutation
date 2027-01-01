"""Two real local read workers and two separate in-memory receipt ledgers.

Only generated integers cross private subprocess pipes. No networking, no
modification or denial of real work. The queue is single-flight per pipe.
"""
from collections import defaultdict
from contextlib import ExitStack, closing
from itertools import product, combinations
import json
from pathlib import Path
from random import Random
import sqlite3
import subprocess
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE),str(LAB)]
from phase_order452 import Reader, Snapshot, NAMES, Decision

GROUPS = ('mixed', 'reuse', 'accident', 'issuer_copy', 'loss', 'changed')
ARMS = ('control',) + NAMES
LIMIT = 250_000_000


def verify(ok):
    if not ok:
        raise ValueError('inconsistent observation, control or ledger')


def snapshot(job,epoch,rows):
    return Snapshot(job,epoch,frozenset(map(tuple,rows)),True) if rows else None


def worker():
    # The source has no incident flag or expected label. All arms read the
    # very same two columns and then select the assigned representation.
    db = sqlite3.connect(':memory:')
    db.execute('create table src(gen, i, a, b, primary key(gen,i))')
    reply = lambda obj: print(json.dumps(obj,separators=(',',':')),flush=True)
    reply(1)
    for line in sys.stdin:
        data = json.loads(line)
        if data[0] == 'setup':
            _,keys,columns,worker_id = data
            db.execute('delete from src')
            db.executemany('insert into src values(?,?,?,?)', columns)
            reader = Reader(*keys[3])
            reply(1)
            continue
        _,arm,job,binding,epoch,rows,prior = data
        key = tuple(binding)
        verify(key[0]==worker_id)
        result = None
        if arm == 'current':
            # Only the data available from the fresh assignment travel here.
            d = Decision(job,1,key,*prior)
            value = reader.use(d,job,key,epoch,snapshot(job,epoch,rows))
            result = [value.scope,value.phases,now()]
        start = now()
        both = db.execute('select a,b from src where gen=? order by i',(key[2],)).fetchall()
        index = keys[3].index(key[3])
        reply([result,start,worker_id,[r[index] for r in both]])
    db.close()


class Lane:
    def __init__(self):
        self.p = subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker'],
                                  stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
                                  creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        verify(self.p.stdout.readline()=='1\n')

    def request(self,payload):
        buf = json.dumps(payload,separators=(',',':'))
        verify(len(buf)<2048)
        self.p.stdin.write(buf.ljust(2048)+'\n')
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def close(self):
        self.p.stdin.close()
        try:
            verify(self.p.wait(timeout=10)==0)
        finally:
            self.p.stdout.close()


def receiver():
    db = sqlite3.connect(':memory:')
    db.executescript("""
      create table app(destination primary key);
      create table assignments(task primary key, extra);
      create table accepted(n primary key, task, channel, body);
      create table extra(n primary key, body);
      create table posted(n primary key, channel, destination, body);
      create trigger receipt after insert on accepted
        begin
          insert into posted select new.n,new.channel,destination,new.body from app;
          insert into extra select new.n,new.body from assignments
            where task=new.task and extra=1;
        end;
    """)
    return db


def perform(lane, dest, n, payload, arm, reader, task, key,
            initial, publisher, active, final_epoch):
    # The order tables are available before dispatch. Include lookup,
    # construction of the reader view and decision in elapsed time.
    start = now()
    forecast = None
    prior = [0,0]
    if arm != 'control':
        view = publisher if arm=='issuer' else initial
        answer = reader.issue(task,key,1,snapshot(task,1,view),
                              triples=arm=='triples',conservative=arm=='conservative')
        prior = [answer.scope,answer.phases]
        forecast = prior + [now()]
    # The independent owner commits the final version here, before dispatch.
    # Work in the control also carries a copy, but runs no estimator.
    epoch,latest = final_epoch,active
    fresh,read,channel,body = lane.request(['read',arm,task,key,epoch,latest,prior])
    if arm=='current':
        forecast = fresh
    else:
        verify(fresh is None)
    verify(0 < read-start and read <= now())
    if forecast is not None:
        verify(start <= forecast[2] <= read)
    # The receiver's independent subscription table controls the extra copy.
    dest.execute('insert into accepted values(?,?,?,?)',(n,task,channel,bytes(body)))
    event = dest.execute('select channel,destination,body from posted where n=?',(n,)).fetchone()
    second = dest.execute('select body from extra where n=?',(n,)).fetchone()
    verify(event is not None and payload==list(event[2]))
    verify(second is None or second[0]==event[2])
    receipt = [event[0],list(event[2]),second is not None,event[1]]
    return (forecast[:2] if forecast else None, receipt,
            (forecast[2]-start if forecast else 0,read-start))


def block(rng, index, lanes, sinks, jobs, seal):
    ids = rng.sample(range(10000,99999),8)
    keys = [ids[j:j+2] for j in range(0,8,2)]
    worker_id, receivers, versions, fields = keys
    # Every published word is distinguishable by content, including generation.
    words = rng.sample(range(1,256),64)
    rows = [(g,i,words[32*j+2*i],words[32*j+2*i+1]) for j,g in enumerate(versions)
            for i in range(16)]
    for lane,wid in zip(lanes,worker_id,strict=True):
        verify(lane.request(['setup',keys,rows,wid])==1)
    for db,dest in zip(sinks,receivers,strict=True):
        db.execute('delete from app')
        db.execute('delete from assignments')
        db.execute('insert into app values(?)',(dest,))
    catalog = {tuple(words[32*j+i:32*j+32:2]):(versions[j],fields[i])
               for i,j in product(range(2),repeat=2)}
    verify(len(catalog)==4)
    reader = Reader(*fields)
    rights = [[],[]]
    cases = []
    for bits in product(range(2), repeat=4):
        key = tuple(col[b] for col,b in zip(keys,bits,strict=True))
        rights[sum(bits)%2].append(key)
        for group in GROUPS:
            cases.append((bits,group,key))
    for part in rights:
        rng.shuffle(part)
    verify(all({tuple(k[i] for i in col) for k in rights[0]}==
               {tuple(k[i] for i in col) for k in rights[1]}
               for col in combinations(range(4),3)))
    rng.shuffle(cases)
    ids = rng.sample(range(100000,999999),2*len(cases))
    dropped = set(rng.sample([key for bits,g,key in cases if g=='loss'],4))
    records = []
    for bits,group,key in cases:
        parity = sum(bits)%2
        w,recv,gen,field = bits
        payload = [r[2+field] for r in rows if r[0]==versions[gen]]
        pair = []
        order = list(product((False,True),ARMS))
        rng.shuffle(order)
        labels = {False:ids.pop(), True:ids.pop()}
        sinks[recv].executemany('insert into assignments values(?,?)',
                                [(labels[side],int(side)) for side in (False,True)])
        facts = {}
        times = {}
        for extra,arm in order:
            j = labels[extra]
            matched = (not extra and group!='accident') or group=='reuse'
            exact = parity if matched else 1-parity
            target = rights[exact]
            changed = group=='changed'
            initial = rights[1-exact] if changed else target
            copied = rights[parity] if group=='issuer_copy' else initial
            missing = group=='loss' and key in dropped
            n = jobs[0]
            jobs[0] += 1
            resp,receipt,timing = perform(
                lanes[w],sinks[recv],n,payload,arm,reader,j,key,
                None if missing else initial,copied,None if missing else target,
                1+int(changed))
            times[extra,arm] = timing
            verified_version,verified_field = catalog[tuple(receipt[1])]
            fact = [receipt[0],receipt[3],verified_version,verified_field]
            verify(fact==list(key) and receipt[2]==extra)
            facts[extra,arm] = (resp,receipt,exact,fact)
        clock = []
        for extra in (False,True):
            _,observed,exact,actual = facts[extra,'control']
            verify(all(facts[extra,a][1:]==facts[extra,'control'][1:] for a in NAMES))
            pair.append([labels[extra],observed,exact,actual,
                         [facts[extra,a][0] for a in NAMES]])
            clock.append([times[extra,a] for a in ARMS])
        verify(pair[0][1][:2]==pair[1][1][:2])
        records.append(([group,key,key in dropped,pair],clock))
    material = [index,keys,rights,rows,[r[0] for r in records]]
    clock = [r[1] for r in records]
    predictions = [[p[0],p[4]] for data,_ in records for p in data[3]]
    return material, clock, [seal(predictions),seal(material)],seal(clock)



def measure(num,seal):
    rng = Random(134524551)
    with ExitStack() as stack:
        lanes = [stack.enter_context(closing(Lane())) for _ in range(2)]
        sinks = [stack.enter_context(closing(receiver())) for _ in range(2)]
        verify(lanes[0].p.pid!=lanes[1].p.pid)
        jobs = [0]
        blocks = [block(rng,i,lanes,sinks,jobs,seal) for i in range(num)]
        for db in sinks:
            verify(db.execute("select count(*) from posted").fetchone()==(num*96*6,))
            verify(db.execute("select count(*) from extra").fetchone()==(num*48*6,))
        verify(jobs[0]==num*96*12)
    return blocks


def add(out,method,group,label,values):
    key = out.setdefault(group,{}).setdefault(label,{}).setdefault(method,[0]*len(values))
    for j,x in enumerate(values):
        key[j] += int(x)


def score(blocks,seal):
    totals, results = {},{}
    times = defaultdict(list)
    for material,clocks,pin,clock_pin in blocks:
        _,keys,rights,_,records = material
        forecasts = [[p[0],p[4]] for data in records for p in data[3]]
        verify([seal(forecasts),seal(material)]==pin and seal(clocks)==clock_pin)
        for (group,key,dropped,pair),clock in zip(records,clocks,strict=True):
            for i,method in enumerate(NAMES):
                flags = []
                for (_,receipt,idx,fact,outputs),starts in zip(pair,clock,strict=True):
                    scope,mask = outputs[i]
                    q = (3 if fact[3]==keys[3][0] else 5) if receipt[2] else 0
                    # Compare the committed receipt against the owner's
                    # original rows without calling match() or using the copy.
                    truth = 1 if any(list(k)==fact for k in rights[idx]) else 2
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
    path = HERE/'results452b.json'
    if collect:
        verify(not path.exists())
    blocks = measure(1 if smoke else 12,seal_digest)
    if smoke:
        print('one complete technical block',len(blocks[0][0][-1]))
        return
    pins = [r[2] for r in blocks]
    info = dict(operations=13824,pairs=1152,clock=seal_digest([r[3] for r in blocks]))
    seal = commit(pins,info,'seal452b.json') if collect else load('seal452b.json')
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
    print('measurements', {g:timing[g]['pairs']['current'] for g in GROUPS})


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        worker()
    else:
        main()
