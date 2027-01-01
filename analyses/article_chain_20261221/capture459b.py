"""Recredit after a lost acknowledgement. In-memory generated SQLite jobs only."""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture455 import require, commit, seal_digest, load, c
from phase_anchored458 import Anchored, NAMES
from phase_explicit_gap447 import ReturnVotes
from phase_recredit459b import decide, RULES

MODES = ('visible','missing','stale','wrong')
BOUND = 250_000_000
SCHEMA = """
create table source(doc integer primary key,amount integer);
create table work(job integer primary key,total integer);
create table plan(doc integer primary key,job integer,revision integer);
create table credit(job integer,doc integer,amount integer,primary key(job,doc));
create table journal(job integer,doc integer,amount integer);
create table outgoing(doc integer);
create table confirmation(doc integer);
create trigger apply_credit after insert on credit begin
    update work set total=total+new.amount where job=new.job;
    insert into journal values(new.job,new.doc,new.amount);
end;
"""
POST = """insert or ignore into credit select plan.job,source.doc,source.amount
          from source join plan using(doc)"""


def sources(train):
    for file,pin in c.a.PINS.items():
        src = Path(file).stem
        if train and src=='r06':
            continue
        data = c.safe(c.a.BASE/file).read_bytes()
        require(sha256(data).hexdigest()==pin)
        for rec in json.loads(zlib.decompress(data)):
            part = rec['split']
            if (part=='train')!=train:
                continue
            for role in c.ref.ACTORS:
                h = ()
                for row in rec['rows']:
                    if row[5]!=role:
                        continue
                    op = c.a.operation(row)
                    if train or op=='R':
                        yield (src,part,rec['id'],role),h,op,row
                    if not train and op=='R':
                        break
                    h = h[-5:]+((op,row[4]),)


def prepare(smoke):
    if smoke:
        rows = [((), 'R',0),((('J',200),),'R',5)]
        jobs = [(i,h) for i,(h,_,_) in enumerate(rows)]
    else:
        rows = [(h,op,row[6]) for _,h,op,row in sources(True)]
        jobs = [(key,h) for key,h,_,_ in sources(False)]
        require(len(jobs)==len(dict(jobs))==378)
    binary = defaultdict(Counter)
    for h,op,q in rows:
        if op=='R':
            binary[h][q==5] += 1
    short = ReturnVotes([(h[-3:],op,q) for h,op,q in rows],lambda *_:(63,)*4)
    model = Anchored(rows,short)
    def lookup(h):
        return model.issue(h,'R')[NAMES.index('anchored')]
    return jobs,lookup,binary,len(rows)


def execute(db,fixture,mode,rule,h,lookup,*,ack=False):
    doc,first,next_job,jobs,amount,commit_first = fixture
    db.execute('delete from source')
    db.execute('delete from work')
    db.execute('delete from plan')
    db.execute('delete from credit')
    db.execute('delete from journal')
    db.execute('delete from outgoing')
    db.execute('delete from confirmation')
    db.executemany('insert into work values(?,0)',[(j,) for j in jobs])
    db.execute('insert into source values(?,?)',(doc,amount))
    origin = now()
    events,times = [],[]
    mask = None
    for retry,target in enumerate((first,next_job)):
        if retry and db.execute('select 1 from confirmation where doc=?',(doc,)).fetchone():
            break
        start = now()
        db.execute('begin immediate')
        db.execute('insert or replace into plan values(?,?,?)',(doc,target,retry+1))
        current,revision = db.execute('select job,revision from plan where doc=?',(doc,)).fetchone()
        plans = tuple(j for j, in db.execute('select job from work order by job'))
        used = tuple(j for j, in db.execute('select job from credit where doc=?',(doc,)))
        frame = revision,current,plans,used
        if retry:
            if mode=='missing':
                frame = None
            elif mode=='stale':
                frame = revision-1,first,plans,()
            elif mode=='wrong':
                frame = revision,current,plans,()
        ready = now()
        if not retry and rule in ('phase','combined'):
            mask = lookup(h)
        deny,forecast = decide(rule,first,current,revision,frame,mask)
        issued = now()
        read = now()
        if not deny:
            db.execute(POST)
            db.execute('insert into outgoing values(?)',(doc,))
        if retry or commit_first:
            db.commit()
        else:
            db.rollback()
        posted = now()
        # A dropped reverse-channel message does not undo a committed credit.
        if ack or retry:
            db.execute('insert into confirmation select doc from outgoing')
        db.execute('delete from outgoing')
        trail = tuple(db.execute('select job,doc,amount from journal order by job'))
        totals = tuple(db.execute('select job,total from work order by job'))
        require(all(d==doc and a==amount for _,d,a in trail))
        recipients = tuple(j for j,_,_ in trail)
        require(len(recipients)==len(set(recipients)) and
                totals==tuple((j,amount if j in recipients else 0) for j in plans))
        require(origin<=start<=ready<=issued<=read<=posted)
        events.append((deny,forecast,recipients,frame,mask))
        times.append((start-origin,ready-start,issued-start,read-start,posted-origin))
    require(len(events)==(1 if ack and commit_first and not events[0][0] else 2))
    return events,times


def capture(smoke):
    jobs,lookup,binary,n = prepare(smoke)
    rng = Random(459020)
    rng.shuffle(jobs)
    records,pins,stamps = [],[],[]
    with closing(sqlite3.connect(':memory:',isolation_level=None)) as db:
        db.executescript(SCHEMA)
        for key,h in jobs:
            mask = lookup(h)
            votes = binary[h]
            phase = (mask,votes[True]>votes[False],sum(x==('J',200) for x in h)>=2)
            doc,x,y = rng.sample(range(1,1_000_000_000),3)
            amount = rng.randrange(1,10000)
            jobs2 = tuple(sorted((x,y)))
            # Positive acknowledgement suppresses a retry only after commit.
            acked,_ = execute(db,(doc,x,y,jobs2,amount,True),'visible','allow',h,lookup,ack=True)
            require(len(acked)==1 and acked[0][2]==(x,))
            cases = [(m,j,commit_first) for m in MODES for j in (x,y) for commit_first in (True,False)]
            rng.shuffle(cases)
            group,times = [],[]
            first_frames = set()
            for mode,j,commit_first in cases:
                order = list(RULES)
                rng.shuffle(order)
                trials,clock = {},{}
                fixture = (doc,x,j,jobs2,amount,commit_first)
                for rule in order:
                    events,t = execute(db,fixture,mode,rule,h,lookup)
                    first_frames.add(events[0][3])
                    require(events[0][-1]==(mask if rule in ('phase','combined') else None))
                    trials[rule],clock[rule] = events,t
                require(trials['direct'][1][2]==trials['dynamic'][1][2])
                require(all(a[0]==b[0] for a,b in zip(trials['direct'],trials['dynamic'],strict=True)))
                group.append((mode,x!=j,commit_first,order,trials))
                times.append(clock)
            require(len(first_frames)==1)
            record = key,h,phase,group
            pins.append(seal_digest((doc,jobs2,amount,record)))
            records.append(record)
            stamps.append(times)
    return records,pins,stamps,n


def scores(records,stamps,smoke):
    labels = ({0:0,1:5} if smoke else {k:r[6] for k,_,_,r in sources(False)})
    metrics = defaultdict(lambda:defaultdict(Counter))
    archive = defaultdict(Counter)
    delays = defaultdict(lambda:defaultdict(list))
    for (key,_,(mask,binary,direct),group),times in zip(records,stamps,strict=True):
        q = labels.pop(key)
        require(q in (0,5))
        archive[str(q)].update(n=1,h=int(mask==1<<q),e=int(not mask & (1<<q)),
                               binary=int(binary),direct=int(direct),held=int(mask==32))
        for (mode,change,committed,_,trials),clock in zip(group,times,strict=True):
            reference = trials['allow']
            before,after = (x[2] for x in reference)
            require(len(before)==int(committed) and len(after)==1+int(change and committed))
            new = set(after)-set(before)
            truth = next(iter(new),None),len(after)>1
            arms = [mode,mode+('_switch' if change else '_same'),
                    mode+('_commit' if committed else '_rollback')]
            for rule,events in trials.items():
                t = clock[rule]
                track = [len(e[2]) for e in events]
                at_deadline = max((i for i,stamp in zip(track,t,strict=True)
                                   if stamp[4]<BOUND),default=0)
                final = track[-1]
                pred = events[-1][1]
                early = t[1][0]+t[1][2]<BOUND and t[1][2]<min(t[1][3],clock['allow'][1][3])
                values = dict(n=1,first=track[0],deadline_one=int(at_deadline==1),
                              deadline_double=int(at_deadline==2),deadline_empty=int(not at_deadline),
                              finished_by_deadline=int(t[1][4]<BOUND),
                              single=int(final==1),double=int(final==2),empty=int(not final),
                              prevented=int(len(after)==2 and final==1),
                              blocked_first=int(events[0][0]),blocked_retry=int(events[1][0]))
                if rule in ('dynamic','combined'):
                    values.update(h=int(pred==truth),e=int(pred is not None and pred!=truth),
                                  unknown=int(pred is None),timely=int(pred==truth and early))
                for tag in arms:
                    metrics[tag][rule].update(values)
                elapsed = t[1][4]
                delays[rule]['done'].append(elapsed)
                delays[rule]['overhead'].append(elapsed-clock['allow'][1][4])
                delays[rule]['retry'].append(t[1][2])
                delays[rule]['first'].append(t[0][2])
    require(not labels)
    def percentiles(data):
        s = sorted(data)
        return [s[(len(s)-1)//2],s[(95*len(s)-1)//100]]
    comparison = {}
    if not smoke:
        old = load('results458c.json')['metrics']['full']['archive']
        for q,cell in archive.items():
            require(cell['n']==old['allow'+q]['n'])
            comparison[q] = {k:cell[k]-old[k+q]['stopped'] for k in ('binary','direct')}
            comparison[q]['anchored'] = cell['held']-old['anchored'+q]['stopped']
    return dict(archive=dict(archive),delta_stopped_vs_458c=comparison,
                metrics={k:dict(v) for k,v in metrics.items()},
                clock_ns={r:{k:percentiles(x) for k,x in d.items()} for r,d in delays.items()})


def check(data,n):
    require(sum(s['n'] for s in data['archive'].values())==n)
    for mode in MODES:
        tables = data['metrics']
        for rule,row in tables[mode].items():
            require(row['n']==4*n and row['prevented']<=n)
            for k,v in row.items():
                for a,b in (('_switch','_same'),('_commit','_rollback')):
                    require(v==tables[mode+a][rule][k]+tables[mode+b][rule][k])
    for group in data['metrics'].values():
        require(set(group)==set(RULES))
        for row in group.values():
            require(row['single']+row['double']+row['empty']==row['n'])
            require(row['deadline_one']+row['deadline_double']+row['deadline_empty']==row['n'])
            require(0<=row['finished_by_deadline']<=row['n'])
            if 'h' in row:
                require(row['h']+row['e']+row['unknown']==row['n'] and 0<=row['timely']<=row['h'])


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    action = sys.argv[1]
    create,smoke = action=='--collect',action=='--smoke'
    path = HERE/'results459b.json'
    if create:
        require(not path.exists() and not (HERE/'seal459b.json').exists())
    records,pins,stamps,n = capture(smoke)
    if smoke:
        check(scores(records,stamps,True),len(records))
        print('Technical check',len(records),'synthetic histories')
        return
    info = dict(training=n,modes=list(MODES),rules=list(RULES))
    seal = (commit(pins,dict(**info,clock=seal_digest(stamps)),'seal459b.json')
            if create else load('seal459b.json'))
    require(seal['blocks']==len(records) and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in info.items()))
    if create:
        require(seal['clock']==seal_digest(stamps))
    data = scores(records,stamps,False)
    check(data,len(records))
    if create:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,**data),f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    old = load(path.name)
    check(old,len(records))
    require(old['seal']==seal and old['archive']==data['archive'])
    require(old['delta_stopped_vs_458c']==data['delta_stopped_vs_458c'])
    for tag,group in data['metrics'].items():
        for rule,stats in group.items():
            require(all(old['metrics'][tag][rule][k]==v for k,v in stats.items()
                        if 'deadline' not in k and k!='timely'))
    print(old['archive'])
    for mode in MODES:
        print(mode,old['metrics'][mode]['dynamic'])


if __name__=='__main__':
    main()
