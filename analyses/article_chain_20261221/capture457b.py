"""Second uses of a shared copy. Only isolated, generated in-memory records."""
from collections import Counter, defaultdict
from contextlib import closing
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture455 import commit, load, require, seal_digest
from phase_consent457b import conclude

MODES = ('repeat','both','revision','mismatch','common','late','lost','hidden')
RULES = ('links','initial','checked')
WINDOW = 250_000_000
SCHEMA = """
create table source (value integer);
create table work (job integer primary key);
create table vote (job integer,person integer);
create table allocation (job integer primary key,person integer);
create table inbox (value integer);
create table document (job integer primary key,value integer);
create table retained (job integer primary key,value integer);
create trigger close_work after insert on vote
begin
    insert or ignore into document
    select work.job, inbox.value from work join vote using(job) cross join inbox
    group by work.job having count(distinct vote.person) >= 2;
end;
"""
APPLY = """insert into vote select allocation.job, allocation.person
           from allocation cross join inbox"""


def specimen(rng, mode):
    a,b,u,v = rng.sample(range(1,1_000_000_000),4)
    history = ((a,u),(b,v)) if mode != 'both' else ((a,u),(b,u))
    value = rng.randrange(20,30000)
    def row(person):
        x = ((a,person),(b,person))
        return x if rng.randrange(2) else x[::-1]
    x,y = row(u),row(v)
    if mode == 'hidden':
        return [(history,value,x,x,x,x,retain) for retain in (True,False)]
    pair = []
    for own,other in ((x,y),(y,x)):
        initial = other if mode == 'revision' else own
        rec = (None if mode in ('late','lost') else
               other if mode == 'mismatch' else own)
        actual = other if mode in ('mismatch','common') else own
        pair.append((history,value,initial,own,rec,actual,True))
    return pair


def course(db, item, method, mode):
    history,value,initial,offered,receipt,actual,retain = item
    for table in ('source','work','vote','allocation','inbox','document','retained'):
        db.execute('delete from '+table)
    db.execute('insert into source values(?)',(value,))
    db.executemany('insert into work values(?)',[(k,) for k,_ in history])
    db.executemany('insert into vote values(?,?)',history)
    start = now()
    answer = None
    if method == 'initial':
        answer = conclude(history,initial,None,single=True)
    original = now()
    # The receiver installs its concrete assignment independently of the observer.
    db.executemany('insert into allocation values(?,?)',actual)
    active = tuple(db.execute('select job,person from allocation'))
    signal = receipt if mode in ('common','late','lost') else active
    current = now()
    if method == 'links':
        answer = conclude(history,offered,None,links=True,single=True)
    if method == 'checked':
        answer = conclude(history,offered,signal)
    reported = original if method=='initial' else now()
    read = now()
    db.execute('insert into inbox select value from source')
    copied = now()
    second = answer
    if method == 'checked' and mode=='late':
        second = conclude(history,offered,active)
    repeated = now()
    use = now()
    db.execute(APPLY)
    finish = now()
    require(db.execute('select value from inbox').fetchall()==[(value,)])
    docs = tuple(db.execute('select job,value from document order by job'))
    require(all(v==value for _,v in docs))
    if retain:
        db.execute('insert into retained select * from document')
    else:
        db.execute('insert into retained select job,1 from document')
    retained = tuple(db.execute('select job,value from retained order by job'))
    require(start<=current<=read and start<=reported<=read<=copied<=repeated<=use<=finish)
    return ((answer,second), (docs,retained),
            tuple(t-start for t in (current,reported,read,copied,repeated,use,finish)))


def reference(db, item):
    # The operation above is repeated once without a new copy. No labelled
    # decisions or rows from the assignment observer enter the reference.
    history,_,_,_,_,actual,_ = item
    db.execute('savepoint without_copy')
    for table in ('vote','inbox','allocation','document'):
        db.execute('delete from '+table)
    db.executemany('insert into vote values(?,?)',history)
    db.executemany('insert into allocation values(?,?)',actual)
    db.execute(APPLY)
    absent = tuple(k for k, in db.execute('select job from document order by job'))
    db.execute('rollback to without_copy')
    db.execute('release without_copy')
    return absent


def capture(count):
    rng = Random(457021)
    plans = [(mode, specimen(rng,mode)) for mode in MODES for _ in range(count)]
    rng.shuffle(plans)
    rows, stamps = [], []
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript(SCHEMA)
        for mode, pair in plans:
            rng.shuffle(pair)
            samples = []
            times = []
            for item in pair:
                answers, clocks, outcomes = {}, {}, []
                order = [*RULES,'control']
                rng.shuffle(order)
                for method in order:
                    choice,outcome,clock = course(db,item,method,mode)
                    answers[method] = choice
                    clocks[method] = clock
                    outcomes.append(outcome)
                require(len(set(outcomes))==1)
                baseline = reference(db,item)
                require(not baseline)
                samples.append((item,order,answers,outcomes[0],baseline))
                times.append(clocks)
            if mode=='hidden':
                left,right = samples
                require(left[0][:-1]==right[0][:-1] and left[2]==right[2])
                require(left[3][0]==right[3][0] and left[3][1]!=right[3][1])
            rows.append((mode,samples))
            stamps.append(times)
    return rows,stamps


def timely(clock, control, second=False):
    start,reported,read,_,repeated,use,_ = clock
    origin = control[0]
    at,own,other = ((repeated,use,control[5]) if second else
                    (reported,read,control[2]))
    return at < min(WINDOW,own,other) and at-start < other-origin


def describe(data):
    s = sorted(data)
    return [s[(len(s)-1)//2],s[(95*len(s)-1)//100]]


def score(rows,stamps):
    counts = defaultdict(lambda:defaultdict(Counter))
    intervals = defaultdict(lambda:defaultdict(lambda:defaultdict(list)))
    for (mode,samples),times in zip(rows,stamps,strict=True):
        for rule in RULES:
            stats = counts[mode][rule]
            durations = intervals[mode][rule]
            exact = strict = both = True
            fail = False
            for (_,_,answers,(documents,_),absent),clocks in zip(samples,times,strict=True):
                jobs = tuple(k for k,_ in documents if k not in absent)
                early,later = answers[rule]
                t,ref = clocks[rule],clocks['control']
                good = early == jobs
                excluded = early is not None and not good
                ontime = timely(t,ref)
                useful = later==jobs and (timely(t,ref,True) if mode=='late' and
                                          rule=='checked' else t[1]<min(WINDOW,t[5],ref[5])
                                          and t[1]-t[0]<ref[5]-ref[0])
                stats.update(n=1,exact=int(good),unknown=int(early is None),e=int(excluded),
                             timely=int(good and ontime),late=int(good and not ontime),
                             usable=int(useful),second_exact=int(later==jobs),
                             second_unknown=int(later is None),second_e=int(later is not None and later!=jobs))
                exact &= good
                strict &= good and ontime
                fail |= excluded
                both &= useful
                for k,v in (('answer',t[1]),('final_check',max(0,t[1]-t[0])),
                            ('read',t[2]),('control_read',ref[2]),('copy',t[3]),
                            ('second_use',t[5]),('control_second_use',ref[5]),
                            ('delta_read',t[2]-ref[2]),('delta_use',t[5]-ref[5]),
                            ('finish',t[6]),('control_finish',ref[6])):
                    durations[k].append(v)
                if mode=='late' and rule=='checked':
                    durations['received_after_copy'].append(t[4]-t[3])
            stats.update(pairs=1,pair_exact=int(exact),pair_timely=int(strict),
                         pair_e=int(fail),pair_usable=int(both))
    return dict(results={k:dict(v) for k,v in counts.items()},
                clock_ns={k:{rule:{name:describe(s) for name,s in d.items()}
                             for rule,d in values.items()} for k,values in intervals.items()})


def check(data,count):
    require(set(data['results'])==set(MODES)==set(data['clock_ns']))
    for mode,cells in data['results'].items():
        require(set(cells)==set(RULES))
        for rule,t in cells.items():
            require(t['n']==2*count and t['pairs']==count)
            require(t['n']==t['exact']+t['unknown']+t['e']==
                    t['second_exact']+t['second_unknown']+t['second_e'])
            require(t['exact']==t['timely']+t['late'] and t['usable']<=t['second_exact'])
            for key in ('exact','timely','usable'):
                require(max(0,t[key]-count)<=t['pair_'+key]<=t[key]//2)
            require(t['pair_e']<=t['e']<=2*t['pair_e'])
            for k,(median,p95) in data['clock_ns'][mode][rule].items():
                require(median<=p95 and (k.startswith('delta') or median>=0))


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    action = sys.argv[1]
    create = action=='--collect'
    path = HERE/'results457b.json'
    if create:
        require(not path.exists() and not (HERE/'seal457b.json').exists())
    count = 2 if action=='--smoke' else 96
    rows,clocks = capture(count)
    if action=='--smoke':
        check(score(rows,clocks),count)
        print('Fixture and controls checked',len(rows))
        return
    pins = [seal_digest(row) for row in rows]
    info = dict(pairs=count,modes=list(MODES),rules=list(RULES))
    seal = (commit(pins,dict(**info,clock=seal_digest(clocks)),'seal457b.json') if create
            else load('seal457b.json'))
    require(seal['blocks']==len(rows) and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in info.items()))
    if create:
        require(seal['clock']==seal_digest(clocks))
    data = score(rows,clocks)
    check(data,count)
    if create:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,**data),f,sort_keys=True,indent=1)
            f.write('\n')
    old = load(path.name)
    require(old['seal']==seal)
    check(old,count)
    for mode,group in data['results'].items():
        for rule,t in group.items():
            require(all(old['results'][mode][rule][k]==v for k,v in t.items()
                        if k not in ('timely','late','usable','pair_timely','pair_usable')))
        r = old['results'][mode]['checked']
        print(mode,r['pair_exact'],r['pair_timely'],r['pair_e'],r['pair_usable'])


if __name__=='__main__':
    main()
