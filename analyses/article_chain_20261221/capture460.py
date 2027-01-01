"""Two opaque jobs read the same values. Only the issuing link may differ."""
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
from capture458 import examples, fit, require, commit, seal_digest, load, NAMES as BASE
from phase_reference460 import References, Line, OriginEstimator, NAMES, UNLINKED, UNKNOWN

CASES = ('transfer','own','ordinary_gap','inside','loss','restart','expired')
LIMIT = 250_000_000


def train():
    bank = fit()
    i = BASE.index('anchored')
    data = list(examples())
    require(len(data)==36043)
    return OriginEstimator(data, lambda h,op:bank.issue(h,op)[i])


def script(rng):
    # This side records intended stages. The monitor sees no script or labels.
    repeat = lambda: rng.randint(1,5)
    stages = [
        [('G',200), ('O',200), ('D',200)],
        [(rng.choice('CDX'),401), ('G',200)]*repeat(),
        [('O',401)]*repeat()+[('O',200)],
        [('C',200)]*repeat(),
        [('H',200),('J',200)]*repeat(),
        [('R',200)]*repeat(),
        [('R',200),('H',200),('J',200),('R',200)],
    ]
    return [(g,op,status) for g,stage in enumerate(stages) for op,status in stage]


def plan(rng, seq, case, actor):
    # Each source emits *both* alternatives for every job, before selection.
    # The book never sees the intended use and has the same shape for all cases.
    ids = iter(rng.sample(range(100000,10000000), 12+6*len(seq)))
    jobs = [next(ids),next(ids)]
    old = [next(ids),next(ids)]
    source = next(ids)
    missing = rng.randrange(5)
    book, worker, target = References(), [], []
    issued, allowed = [], []
    choices = []
    for i,(group,kind,status) in enumerate(seq):
        renew = case == 'restart' and (not i or group!=seq[i-1][0] and group in (3,5))
        if renew and i:
            old = jobs.copy()
            jobs = [next(ids),next(ids)]
        if case == 'expired' and i and group==1 and seq[i-1][0]==0:
            old = jobs.copy()
            jobs = [next(ids),next(ids)]
        slot = rng.randrange(64)
        rows = []
        order = [0,1]
        rng.shuffle(order)
        for side in order:
            job = jobs[side]
            local,assigned,other = next(ids),next(ids),next(ids)
            for ref,owner in ((local,job),(assigned,source),(other,source)):
                book.issue(ref,owner,slot)
                issued.append((ref,owner,slot))
            # The two foreign handles always resolve to the same value.
            for ref,to in ((assigned,job),(other,old[side])):
                book.transfer(ref,source,to)
                allowed.append((ref,to))
            visible = not (case=='loss' and i%5==missing)
            rows.append((side,job,visible,local,assigned,other))
        choices.append((kind,status,tuple(rows)))
        target.append((group,slot))
    for (group,_),(kind,status,rows) in zip(target,choices,strict=True):
        calls = []
        for side,job,visible,local,assigned,other in rows:
            # Scripted consumers use their own queue, or a previous work item.
            ref = local if case=='own' and side!=actor else assigned
            if group not in (0,6) and case!='inside' and (side==actor or case=='ordinary_gap'):
                ref = other
            calls.append((side,job,ref,visible))
        worker.append((kind,status,tuple(calls)))
    return book, worker, target, issued, allowed


def setup(db, issued, allowed):
    db.execute('delete from issued')
    db.execute('delete from allowed')
    db.executemany('insert into issued values(?,?,?)',issued)
    db.executemany('insert into allowed values(?,?)',allowed)


def invoke(db, book, worker, model):
    # Same dispatcher and service for control and measured runs.
    lanes, out = {}, []
    for i,(kind,code,rows) in enumerate(worker):
        pair = []
        for lane,job,ref,visible in rows:
            start = now()
            current = lanes.get(lane)
            if current is None or current[0]!=job:
                lanes[lane] = (job,Line(model) if model else None)
            entry = book.resolve(ref)
            if model:
                link = book.relationship(ref,job,complete=visible)
                answer = lanes[lane][1].issue(kind,link)
            else:
                answer,link = (),None
            # Consumption of the forecast is synchronous here.
            received = now()
            read = now()
            result, = db.execute('select value from cells where slot=?',(entry,)).fetchone()
            db.execute('insert into delivered values(?,?,?,?)',(i,job,ref,result))
            end = now()
            if model:
                lanes[lane][1].finish(code)
            pair.append((lane,job,ref,link,answer,result,start,received,read,end))
        out.append(pair)
    return out


def send(db, book, worker, model, groups):
    # Dispatcher timestamps group changes outside the monitor, prior to preparation.
    transitions = {}
    def messages():
        for i,row in enumerate(worker):
            if not i or groups[i]!=groups[i-1]:
                transitions[i] = now()
            yield row
    db.execute('delete from delivered')
    db.execute('delete from receipt')
    frames = invoke(db,book,messages(),model)
    log = db.execute("""select r.step,r.job,r.ref,r.value,i.slot,c.value,
        (i.owner!=r.job and a.ref is null) from receipt r
        join issued i on r.ref=i.ref join cells c on c.slot=i.slot
        left join allowed a on r.ref=a.ref and r.job=a.job
        order by r.step,r.job""").fetchall()
    require(len(log)==len(frames)*2)
    require(all(v==expected for i,j,r,v,s,expected,x in log))
    return frames,transitions,log


def one(db, model, rng, seq, case, actor):
    book,worker,target,issued,allowed = plan(rng,seq,case,actor)
    setup(db,issued,allowed)
    groups = [g for g,_ in target]
    results = {}
    order = [True,False]
    rng.shuffle(order)
    for monitored in order:
        results[monitored] = send(db,book,worker,model if monitored else None,groups)
    live, starts, log = results[True]
    base, controls, control_log = results[False]
    require(log==control_log and starts.keys()==controls.keys() and len(starts)==7)
    audit = {(i,j):(r,v,s,x) for i,j,r,v,s,_,x in log}
    forecast, clock, truth = [], [], []
    for i,(events,match) in enumerate(zip(live,base,strict=True)):
        local = []
        interval = []
        label = []
        group,slot = target[i]
        for event,other,request in zip(events,match,worker[i][-1],strict=True):
            lane,job,ref,link,answer,result,a,b,d,e = event
            u,_,v,w = other[-4:]
            require(event[:3]==other[:3]==request[:3] and result==other[5])
            require(a<=b<=d<=e and u<=v<=w)
            _,_,_,visible = request
            r,value,s,foreign = audit[i,job]
            require((r,value,s)==(ref,result,slot))
            require((link==UNLINKED)==bool(foreign) if visible else link==UNKNOWN)
            first = i in starts and i>0
            shift = (b-starts[i],v-controls[i]) if first else (0,0)
            local.append((lane,job,ref,worker[i][0],link,answer,result))
            interval.append((b-a,d-a,v-u,shift[0],shift[1],e-a,w-u))
            label.append((group%6 if lane==actor else 0,first,foreign))
        require(local[0][-1]==local[1][-1])
        if case in ('ordinary_gap','inside'):
            require(local[0][4:]==local[1][4:])
        forecast.append(local)
        clock.append(interval)
        truth.append(label)
    return (case,actor,order[0],forecast,truth,clock)


def capture(smoke):
    model = train()
    rng = Random(460)
    trials = []
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript("""
          create table cells(slot integer primary key,value integer);
          create table issued(ref integer primary key,owner integer,slot integer);
          create table allowed(ref integer,job integer,primary key(ref,job));
          create table delivered(step integer,job integer,ref integer,value integer);
          create table receipt(step integer,job integer,ref integer,value integer,
                               primary key(step,job));
          create trigger item after insert on delivered
            begin insert into receipt values(new.step,new.job,new.ref,new.value); end;
        """)
        db.executemany('insert into cells values(?,?)',[(i,900+17*i) for i in range(64)])
        for k in range(1 if smoke else 32):
            seq = script(rng)
            cases = list(CASES)
            rng.shuffle(cases)
            for case in cases:
                trials.append(one(db,model,rng,seq,case,rng.randrange(2)))
    return trials


def score(trials):
    phases = defaultdict(Counter)
    pairs = defaultdict(Counter)
    actions = defaultdict(Counter)
    times = defaultdict(list)
    for case,actor,order,forecasts,truth,clock in trials:
        for i,(pair,labels,stamps) in enumerate(zip(forecasts,truth,clock,strict=True)):
            partner = []
            for point,label,stamp in zip(pair,labels,stamps,strict=True):
                lane,job,ref,op,link,(masks,alarm,direct),result = point
                q,changed,foreign = label
                first = changed and lane==actor
                delivery,read,ctrl,shift,ctrl_shift,done,ctrl_done = stamp
                require(delivery<=read<=done and ctrl<=ctrl_done)
                timely = delivery<min(read,ctrl,LIMIT)
                early = shift<min(LIMIT,ctrl_shift) if first else True
                focus = masks[2] in (8,16)
                actions[case].update(n=1,visible=int(link!=UNKNOWN),positive=int(q>0),
                    detected=int(alarm and q>0), false=int(alarm and q==0),
                    unresolved=int(link==UNKNOWN),misread=int(link!=UNKNOWN and alarm!=bool(foreign)),
                    phase=int(focus),binary=int(direct),diff=int(focus!=direct))
                for kind,t in [('decision',delivery),('control',ctrl),('total',done),
                               ('control_total',ctrl_done)]:
                    times[kind].append(t)
                if first:
                    times['transition'].append(shift)
                types = ['all']
                if first:
                    types.append('first')
                if lane!=actor:
                    types.append('ordinary')
                for m,mask in zip(NAMES,masks,strict=True):
                    h = mask==1<<q
                    e = not mask & (1<<q)
                    for sub in types:
                        phases[f'{case}/{sub}/{m}/q{q}'].update(n=1,h=int(h),e=int(e),
                            local=int(h and delivery<min(read,LIMIT) and (not first or shift<LIMIT)),
                            timely=int(h and timely and (sub!='first' or early)))
                partner.append((q,masks,timely,early))
            if partner[0][0]==partner[1][0]:
                continue
            for m,name in enumerate(NAMES):
                h = all(masks[m]==1<<q for q,masks,_,_ in partner)
                e = any(not masks[m] & (1<<q) for q,masks,_,_ in partner)
                p = all(t and early for _,_,t,early in partner)
                for sub in (('all','first') if changed else ('all',)):
                    pairs[f'{case}/{sub}/{name}'].update(n=1,h=int(h),e=int(e),timely=int(h and p))
    def summary(xs):
        a = sorted(xs)
        return [len(a),a[0],a[(len(a)-1)//2],a[(95*len(a)-1)//100],a[-1]]
    return dict(phases=phases,pairs=pairs,actions=actions,ns={k:summary(v) for k,v in times.items()})


def verify(doc, n):
    for case in CASES:
        act = doc['actions'][case]
        require(act['misread']==0 and act['detected']<=act['positive'])
        for m in NAMES:
            for sub in ('all','first'):
                rows = [doc['phases'][f'{case}/{sub}/{m}/q{q}'] for q in range(6)]
                if sub=='first':
                    require(all(v['n']==n for v in rows))
                else:
                    require(sum(v['n'] for v in rows)==act['n'])
                v = doc['pairs'][f'{case}/{sub}/{m}']
                require(v['n']==sum(r['n'] for r in rows[1:]))
                if case in ('ordinary_gap','inside') or m in ('anchored','compatible'):
                    require(v['h']==0)
    for table in ('phases','pairs'):
        for data in doc[table].values():
            require(0<=data['timely']<=data['h']<=data['n']-data['e'])
            if 'local' in data:
                require(data['timely']<=data['local']<=data['h'])
    for k,(count,*bounds) in doc['ns'].items():
        require(count==(6*n*len(CASES) if k=='transition' else sum(x['n'] for x in doc['actions'].values())))
        require(bounds==sorted(bounds) and min(bounds)>=0)


def main():
    require(sys.argv[1:] in (['--smoke'],['--collect'],['--verify']))
    path = HERE/'results460.json'
    smoke = sys.argv[1]=='--smoke'
    create = sys.argv[1]=='--collect'
    if create:
        require(not path.exists() and not (HERE/'seal460.json').exists())
    trials = capture(smoke)
    if smoke:
        verify(score(trials),1)
        print('Synthetic pair and receiver invariants checked')
        return
    pins = [seal_digest(row[:-1]) for row in trials]
    meta = dict(clock=seal_digest([t[-1] for t in trials]), variants=list(CASES))
    seal = commit(pins,meta,'seal460.json') if create else load('seal460.json')
    require(seal['blocks']==len(pins)==32*len(CASES) and seal['variants']==list(CASES))
    require(seal['observations']==seal_digest(pins))
    if create:
        require(seal['clock']==meta['clock'])
    data = dict(seal=seal,**score(trials))
    verify(data,32)
    if create:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    old = load(path.name)
    verify(old,32)
    require(old['seal']==seal and old['actions']==data['actions'])
    for table in ('phases','pairs'):
        require(old[table].keys()==data[table].keys())
        for key,v in data[table].items():
            require(all(old[table][key][k]==v[k] for k in ('n','h','e')))
    print({case:data['pairs'][case+'/first/transfer'] for case in CASES})
    print(data['ns'])


if __name__=='__main__':
    main()
