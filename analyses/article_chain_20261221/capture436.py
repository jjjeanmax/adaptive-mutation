"""One local, serial, passive consumer. Only totals and commitments leave memory."""
from collections import defaultdict, deque
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture434b import fit, require, commit, digest
from capture403 import records, DATA
from phase_consumed_step436 import Frontier, Receipt, Answer, ALL

METHODS = ('last','reset','union','consumed','absent','common_error')
MODES = ('full','loss4')
N = 41295


def matches(lines):
    wait = defaultdict(deque)
    for i,(path,_,_) in enumerate(lines[0]):
        wait[path].append(i)
    for j,(path,_,_) in enumerate(lines[1]):
        if wait[path]:
            yield wait[path].popleft(), j


def window(line,i,shift,loss):
    return tuple((line[k][1], None if loss and (k+shift)%32<4 else line[k][2])
                 for k in range(max(0,i-3),i))


def database():
    db = sqlite3.connect(':memory:',isolation_level=None)
    db.executescript("""
    PRAGMA temp_store=MEMORY;
    CREATE TABLE page(id INTEGER PRIMARY KEY, data BLOB);
    CREATE TABLE finished(seq INTEGER PRIMARY KEY, transport INTEGER, step INTEGER UNIQUE,
                          revision INTEGER, owner INTEGER UNIQUE);
    CREATE TABLE pending(step INTEGER PRIMARY KEY, revision INTEGER, owner INTEGER UNIQUE);
    CREATE TRIGGER next AFTER INSERT ON finished BEGIN
       INSERT INTO pending VALUES(NEW.step,NEW.revision,NEW.owner);
    END;
    CREATE TABLE accepted(ordinal INTEGER PRIMARY KEY CHECK(ordinal=1), step INTEGER,
                          owner INTEGER, transport INTEGER, operation TEXT);
    CREATE TABLE delivered(owner INTEGER PRIMARY KEY, step INTEGER, data BLOB);
    CREATE TABLE audit(n INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, step INTEGER,
                       owner INTEGER, size INTEGER);
    CREATE TRIGGER intake AFTER INSERT ON accepted BEGIN
       INSERT INTO audit(kind,step,owner,size) VALUES('in',NEW.step,NEW.owner,0);
    END;
    CREATE TRIGGER result AFTER INSERT ON delivered BEGIN
       INSERT INTO audit(kind,step,owner,size) VALUES('out',NEW.step,NEW.owner,length(NEW.data));
    END;
    """)
    db.execute('INSERT INTO page VALUES(1,?)',(DATA,))
    return db


def perform(db,address,op,transport,observer):
    # Fresh executor instance per call. The same worker and route in every arm.
    sql = db.execute
    inbox = deque()
    start = now()
    sql('BEGIN')
    step,rev,owner = sql('DELETE FROM pending WHERE step=? RETURNING step,revision,owner',
                         (address,)).fetchone()
    ordinal, = sql('INSERT INTO accepted VALUES(1,?,?,?,?) RETURNING ordinal',
                   (step,owner,transport,op)).fetchone()
    db.commit()
    ready = now()
    if observer is not None:
        inbox.append(observer(ordinal,op,step,rev))
        answer = inbox.popleft()
        received = now()
    # Identical local dispatch in the paired control and each observed arm.
    destination,source = sql('SELECT owner,step FROM accepted WHERE transport=? AND operation=?',
                             (transport,op)).fetchone()
    read = now()
    payload, = sql('SELECT data FROM page WHERE id=1').fetchone()
    sql('INSERT INTO delivered VALUES(?,?,?)',(destination,source,payload))
    log = sql('SELECT n,kind,step,owner,size FROM audit ORDER BY n').fetchall()
    n = log[0][0]
    require(log==[(n,'in',step,owner,0),(n+1,'out',step,owner,len(DATA))])
    dest,actual,body = sql('SELECT owner,step,data FROM delivered').fetchone()
    require(body==DATA and actual==address and start<=ready<=read)
    if observer is None:
        return dest, (read-start, read-ready)
    require(ready<=received<=read)
    linked = 0 if answer.step is None else 1 if answer.step==actual else -1
    return dest, (answer.mask, linked, received-start, received-ready, read-received)


def observe(method,model,entries,history,last,rotated,index):
    # The observer sees the prior operations indexed by anonymous step only.
    # No owner, destination, selected side or task-change bit enters it.
    f = Frontier(model)
    for step,version in sorted(entries):
        f.append(step,version,history[step])

    def observer(ordinal,op,step,rev):
        if method=='consumed':
            return f.choose(ordinal,op,Receipt(ordinal,op,step,rev))
        if method=='absent':
            return f.choose(ordinal,op,None)
        if method=='common_error':
            # Fault injection at the trusted source: both coordinates substituted.
            other = index[step]
            return f.choose(ordinal,op,Receipt(ordinal,op,other,f.live[other][0]))
        if method=='union':
            a,b = history.values()
            return Answer(None,model.table.get((a,op),ALL) | model.table.get((b,op),ALL))
        if method=='reset' and rotated:
            return Answer(None,model.table.get(((),op),ALL))
        return Answer(last,model.table.get((history[last],op),ALL))
    return observer


def trial(db,model,rng,op,histories,target,changed,rotated):
    step = rng.sample(range(1,2**30),2)
    owners = rng.sample(range(1,2**30),2)
    entries = [(s,rng.randrange(1,2**30),k) for s,k in zip(step,owners)]
    index = {step[0]:step[1],step[1]:step[0]}
    previous,current = rng.sample(range(1,2**30),2)
    transport = current if rotated else previous
    # Each completed predecessor schedules exactly one continuation. The two
    # completed histories are replayed in the order of the assigned condition.
    order = [entries[1-(target^changed)],entries[target^changed]]
    history = [dict(zip(step,h)) for h in histories]
    arms = [None] + [(mode,m) for mode in range(2) for m in METHODS]
    rng.shuffle(arms)
    outcomes = {}
    for arm in arms:
        for table in ('pending','finished','accepted','delivered','audit'):
            db.execute('DELETE FROM '+table)
        db.executemany('INSERT INTO finished(transport,step,revision,owner) VALUES(?,?,?,?)',
                       [(previous,*entry) for entry in order])
        last,session = db.execute(
            'SELECT step,transport FROM finished ORDER BY seq DESC LIMIT 1').fetchone()
        require((last!=step[target])==changed and (session!=transport)==rotated)
        watcher = None if arm is None else observe(
            arm[1],model,[(s,v) for s,v,_ in entries],history[arm[0]],last,session!=transport,index)
        dest,v = perform(db,step[target],op,transport,watcher)
        require(dest==owners[target])
        outcomes[arm] = v
    for mode,h in enumerate(histories):
        expected = [model.table.get((x,op),ALL) for x in h]
        require(outcomes[mode,'consumed'][:2]==(expected[target],1))
        require(outcomes[mode,'common_error'][:2]==(expected[1-target],-1))
        require(outcomes[mode,'last'][:2]==(expected[target^changed],1-2*changed))
        require(outcomes[mode,'union'][:2]==outcomes[mode,'absent'][:2]==(expected[0]|expected[1],0))
        require(outcomes[mode,'reset'][:2]==((model.table.get(((),op),ALL),0)
                                             if rotated else outcomes[mode,'last'][:2]))
    return outcomes[None], tuple(tuple(outcomes[k,m] for m in METHODS) for k in range(2))


def capture(smoke):
    rng = Random(436)
    allocation = [i%4 for i in range(N)]
    rng.shuffle(allocation)
    db = database()
    model = fit()
    rows = []
    count = 0
    for name,key,lines in records():
        shift = sha256(('403/'+key).encode()).digest()[0]
        pairs = []
        for pos in matches(lines):
            changed,rotated = divmod(allocation[count],2)
            op = lines[0][pos[0]][1]
            require(op==lines[1][pos[1]][1])
            histories = [[window(line,i,shift,loss) for line,i in zip(lines,pos)]
                         for loss in (False,True)]
            sides = [None,None]
            for t in rng.sample([0,1],2):
                sides[t] = trial(db,model,rng,op,histories,t,changed,rotated)
            pairs.append((pos,changed,rotated,sides))
            count += 1
            if smoke and count==20:
                db.close()
                return
        rows.append((name,key,pairs))
    db.close()
    require(len(rows)==276 and count==N)
    return rows


FIELDS = ('n','unique_correct','excluded','ambiguous','wrong_step','unlinked',
          'linked_correct','before_read_250','earlier_start','earlier_commit',
          'timely','linked_timely','wrong_single')
PAIR = ('n','both_correct','both_linked_correct','both_linked_timely','any_exclusion')


def add(total,v):
    for k,item in enumerate(v):
        total[k] += item


def assess(control,forecast,q):
    mask,link,start,ready,lead = forecast
    hit = mask==1<<q
    excluded = not mask & (1<<q)
    immediate = lead>0 and start<=250_000_000
    a,b = start<control[0],ready<control[1]
    early = immediate and a and b
    return (1,hit,excluded,mask.bit_count()>1,link<0,link==0,
            hit and link==1,immediate,a,b,early,early and hit and link==1,
            excluded and mask.bit_count()==1)


def grade(rows):
    results = {}
    clocks = []
    for mode in MODES:
        results[mode] = {m:dict(calls=defaultdict(lambda:[0]*len(FIELDS)),
                                pairs=defaultdict(lambda:[0]*len(PAIR))) for m in METHODS}
    for (name,key,group),(ref,token,truth) in zip(rows,records(True),strict=True):
        require((ref,token)==(name,key))
        for pos,change,rotation,sides in group:
            labels = [line[i] for line,i in zip(truth,pos)]
            groups = ('all',f'rotate{rotation}',f'change{change}/rotate{rotation}',
                      'different' if labels[0]!=labels[1] else 'same',name)
            for k,mode in enumerate(MODES):
                for j,m in enumerate(METHODS):
                    target = results[mode][m]
                    x = []
                    for q,(control,fc) in zip(labels,sides):
                        v = assess(control,fc[k][j],q)
                        x.append(v)
                        for g in (*groups,'q'+str(q)):
                            add(target['calls'][g],v)
                        if m=='consumed' and k==0:
                            clocks.append((*control,*fc[k][j][2:]))
                    u,v = x
                    together = (1,u[1] and v[1],u[6] and v[6],u[11] and v[11],u[2] or v[2])
                    for g in groups:
                        add(target['pairs'][g],together)
    quantiles = {}
    for field,c in zip(('control_start','control_commit','start','commit','lead'),
                       zip(*clocks),strict=True):
        t = sorted(c)
        quantiles[field] = [t[(len(t)*p-1)//100] for p in (50,95,99,100)]
    return dict(results=results,calls=FIELDS,pairs=PAIR,consumed_full_ns=quantiles)


def main():
    smoke = sys.argv[1:]==['--smoke']
    require(smoke or sys.argv[1:]==['--collect'])
    rows = capture(smoke)
    if smoke:
        print('20 pairs, 520 admissions verified')
        return
    hashes = [digest(r) for r in rows]
    header = dict(pairs=N,admissions=N*2*(1+len(MODES)*len(METHODS)),seed=436,
                  python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
    seal = commit(hashes,header,'seal436.json')
    doc = dict(seal=seal,**grade(rows))
    require(hashes==[digest(r) for r in rows])
    with (HERE/'results436.json').open('x',encoding='utf8',newline='\n') as out:
        json.dump(doc,out,sort_keys=True,indent=1)
        out.write('\n')
    print(doc['consumed_full_ns'])
    for k,v in doc['results'].items():
        print(k,{m:r['pairs']['all'] for m,r in v.items()})


if __name__=='__main__':
    main()
