"""Paired, local, two-process timing. No files for events or clocks."""
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture436 import (records, window, matches, sha256, fit, DATA, MODES, N,
                        digest, require, commit)
from phase_early_assignment437 import Binding, Index, Pending, validate, valid, ALL
from phase_prepared_step436 import Prepared

METHODS = ('table436','direct','early','cold')
ARMS = tuple((loss,m) for loss in range(2) for m in (None,*METHODS))
CASES = ('same','replace','return','cancel')


def open_db():
    db = sqlite3.connect(':memory:',isolation_level=None)
    db.executescript("""
    PRAGMA temp_store=MEMORY;
    CREATE TABLE page(id INTEGER PRIMARY KEY, payload BLOB);
    CREATE TABLE work(cmd INTEGER PRIMARY KEY, gen INTEGER, step INTEGER, version INTEGER,
                      owner INTEGER, channel INTEGER, op TEXT);
    CREATE TABLE posted(cmd INTEGER PRIMARY KEY, gen INTEGER, step INTEGER, version INTEGER,
                        owner INTEGER, channel INTEGER, op TEXT);
    CREATE TABLE delivered(cmd INTEGER PRIMARY KEY, gen INTEGER, owner INTEGER, data BLOB);
    CREATE TABLE log(seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, cmd INTEGER,
                     gen INTEGER, owner INTEGER);
    CREATE TRIGGER start AFTER INSERT ON work BEGIN
      INSERT INTO log(kind,cmd,gen,owner) VALUES('start',NEW.cmd,NEW.gen,NEW.owner);
    END;
    CREATE TRIGGER edit AFTER UPDATE ON work BEGIN
      INSERT INTO log(kind,cmd,gen,owner) VALUES('edit',NEW.cmd,NEW.gen,NEW.owner);
    END;
    CREATE TRIGGER admit AFTER INSERT ON posted BEGIN
      INSERT INTO log(kind,cmd,gen,owner) VALUES('accept',NEW.cmd,NEW.gen,NEW.owner);
    END;
    CREATE TRIGGER output AFTER INSERT ON delivered BEGIN
      INSERT INTO log(kind,cmd,gen,owner) VALUES('done',NEW.cmd,NEW.gen,NEW.owner);
    END;
    """)
    db.execute('INSERT INTO page VALUES(1,?)',(DATA,))
    return db


def worker(pipe):
    model = fit()
    t = now()
    index = Index(model)
    compiled = now()-t
    db = open_db()
    sql = db.execute
    counts = dict(committed=0,stale_released=0,cancelled=0,cancelled_read=0,
                  cancelled_answer=0,pages=0,changed_transport=0,outputs=0)
    def observe_page(data):
        counts['pages'] += 1
        return data
    db.create_function('observe_page',1,observe_page)
    seen = 0
    pipe.send((compiled,len(index.rows)))
    while True:
        packet = pipe.recv()
        if packet is None:
            break
        method,entries,prior_channel,provided = packet
        history = now()
        pages = counts['pages']
        validate(entries)
        catalog = {(s,v,o):h for s,v,o,h in entries}
        first_ready = None
        if method=='early':
            rows = index.histories(entries)
            first_ready = now()
        initial,sent = pipe.recv()
        arrival = now()
        require(provided<=history<=arrival and provided<=sent<=arrival)
        require(valid(initial) and initial.generation==1 and initial.command>seen)
        seen = initial.command
        require(initial[2:5] in catalog)
        conditional = None
        if method=='table436':
            frozen = Prepared(model,sorted((s,v,h) for s,v,_,h in entries))
        elif method in ('early','cold'):
            if method=='cold':
                rows = index.histories(entries)
            early = Pending(rows,initial)
            conditional = early.mask
        begin = now()
        sql('BEGIN')
        sql('INSERT INTO work VALUES(?,?,?,?,?,?,?)',initial)
        old = Binding(*sql('SELECT * FROM work WHERE cmd=?',(seen,)).fetchone())
        require(old==initial)
        db.commit()
        # At this point the request has been extracted. Each authorized edit
        # commits independently. No transaction holds the assignment fixed.
        revoked = False
        changes = pipe.recv()
        for change in changes:
            if change is None:
                require(sql('DELETE FROM work WHERE cmd=? AND gen=?',
                            (seen,old.generation)).rowcount==1)
                revoked = True
                continue
            require(not revoked and valid(change) and change.command==seen
                    and change.generation==old.generation+1
                    and change.operation==initial.operation and change[2:5] in catalog)
            require(sql('UPDATE work SET gen=?,step=?,version=?,owner=?,channel=?,op=? '
                        'WHERE cmd=? AND gen=?',(*change[1:],seen,old.generation)).rowcount==1)
            old = change
        sql('BEGIN')
        raw = sql('DELETE FROM work WHERE cmd=? RETURNING *',(seen,)).fetchone()
        if raw is not None:
            current = Binding(*raw)
            require(valid(current) and current.command==seen and current[2:5] in catalog
                    and current.operation==initial.operation)
            sql('INSERT INTO posted VALUES(?,?,?,?,?,?,?)',current)
        db.commit()
        ready = now()
        if raw is None:
            require(revoked)
            answer = early.consume(None) if conditional is not None else None
            require(answer is None and not sql('SELECT * FROM posted').fetchall()
                    and not sql('SELECT * FROM delivered').fetchall())
            counts['cancelled'] += 1
            counts['cancelled_read'] += counts['pages']-pages
            counts['cancelled_answer'] += int(answer is not None)
            result = None
        else:
            require(not revoked)
            if method in ('early','cold'):
                answer = early.receive(current)
            elif method=='direct':
                answer = (current,model.table.get((catalog[current[2:5]],current.operation),ALL))
            elif method=='table436':
                proposal = frozen(1,current.operation,current.step,current.revision)
                answer = (current,proposal.mask) if proposal.step==current.step else None
            else:
                require(method is None)
                answer = None
            # The consumer has received this version's answer. No waits or
            # synthetic work are inserted before dispatch or the page read.
            received = now()
            routed = sql('SELECT * FROM posted WHERE cmd=? AND channel=?',
                         (seen,current.session)).fetchone()
            read = now()
            data, = sql('SELECT observe_page(payload) FROM page WHERE id=1').fetchone()
            sql('INSERT INTO delivered VALUES(?,?,?,?)',(routed[0],routed[1],routed[4],data))
            written, = sql('SELECT * FROM delivered').fetchall()
            require(routed==current==old and written==(seen,current.generation,current.owner,DATA))
            require(arrival<=begin<=ready<=received<=read)
            require((method is None)==(answer is None))
            tick = read if method is None else received
            counts['committed'] += 1
            counts['changed_transport'] += int(current.session!=prior_channel)
            if answer is not None:
                counts['outputs'] += 1
                counts['stale_released'] += int(answer[0]!=routed)
                require(answer[0]==routed)
            require(counts['pages']==pages+1)
            result = (current,None if answer is None else answer[1],conditional,
                      (tick-history,tick-sent,tick-arrival,tick-ready,read-tick,
                       tick-begin,begin-arrival,read-sent,
                       None if first_ready is None else sent-first_ready,
                       tick-provided,arrival-sent))
        audit = sql('SELECT * FROM log ORDER BY seq').fetchall()
        expected = [('start',seen,1,initial.owner)]
        expected.extend(('edit',seen,t.generation,t.owner) for t in changes if t is not None)
        if not revoked:
            expected.extend([(kind,seen,current.generation,current.owner) for kind in ('accept','done')])
        require(audit==[(i+audit[0][0],*row) for i,row in enumerate(expected)])
        for table in ('log','delivered','posted'):
            sql('DELETE FROM '+table)
        require(not sql('SELECT * FROM work').fetchall())
        pipe.send(result)
    db.close()
    pipe.send(counts)
    pipe.close()


def run_side(pipe,rng,sequence,op,histories,target,case,rotate):
    """The dispatcher never passes the side number or phase to the observer."""
    steps = rng.sample(range(1,2**30),2)
    versions = rng.sample(range(1,2**30),2)
    recipients = rng.sample(range(1,2**30),2)
    channels = rng.sample(range(1,2**30),3)
    chain = ((target,),(1-target,target),(target,1-target,target),(target,None))[case]
    order = rng.sample([0,1],2)
    todo = list(ARMS)
    rng.shuffle(todo)
    results = {}
    for arm in todo:
        sequence += 1
        loss,m = arm
        entries = tuple((steps[i],versions[i],recipients[i],histories[loss][i]) for i in order)
        commands = tuple(None if t is None else Binding(
            sequence,j+1,steps[t],versions[t],recipients[t],channels[rotate],op)
            for j,t in enumerate(chain))
        pipe.send((m,entries,channels[0],now()))
        pipe.send((commands[0],now()))
        pipe.send(commands[1:])
        value = pipe.recv()
        if case==3:
            require(value is None)
            continue
        actual,mask,first,clocks = value
        require(actual==commands[-1] and actual.owner==recipients[target])
        require((actual.session!=channels[0])==rotate)
        results[arm] = (mask,first,clocks)
    if case==3:
        return sequence,None
    for loss in range(2):
        baseline = results[loss,'direct'][0]
        require(all(results[loss,m][0]==baseline for m in METHODS))
        require(results[loss,'cold'][1]==results[loss,'early'][1])
    return sequence,(tuple(results[k,None][2] for k in range(2)),tuple(tuple(results[k,m] for m in METHODS) for k in range(2)))


def collect(pipe,smoke):
    rng = Random(437)
    plan = [divmod(i%6,2) for i in range(N)]
    rng.shuffle(plan)
    number = seq = cancelled = 0
    rows = []
    for name,key,lines in records():
        shift = sha256(('403/'+key).encode()).digest()[0]
        pairs = []
        for pos in matches(lines):
            case,rotate = plan[number]
            op = lines[0][pos[0]][1]
            require(op==lines[1][pos[1]][1])
            histories = [[window(line,i,shift,loss) for line,i in zip(lines,pos)]
                         for loss in (False,True)]
            sides = [None,None]
            for t in rng.sample([0,1],2):
                seq,sides[t] = run_side(pipe,rng,seq,op,histories,t,case,rotate)
            number += 1
            if number%16==0:
                seq,_ = run_side(pipe,rng,seq,op,histories,rng.randrange(2),3,rotate)
                cancelled += 1
            pairs.append((pos,case,rotate,sides))
            if smoke:
                from score437 import evaluate, FIELDS
                for ctrl,out in sides:
                    for parity,alt in enumerate(out):
                        for snapshot in alt:
                            v = evaluate(ctrl[parity],snapshot,0,case)
                            require(len(v)==len(FIELDS))
            if smoke and number==48:
                return [],seq,cancelled
        rows.append((name,key,pairs))
    require(len(rows)==276 and number==N and seq==(2*N+N//16)*len(ARMS))
    return rows,seq,cancelled


def main():
    smoke = sys.argv[1:]==['--smoke']
    require(smoke or sys.argv[1:]==['--collect'])
    ctx = mp.get_context('spawn')
    pipe,remote = ctx.Pipe()
    child = ctx.Process(target=worker,args=(remote,))
    child.start()
    remote.close()
    cost,size = pipe.recv()
    try:
        rows,n,cancel = collect(pipe,smoke)
        pipe.send(None)
        counts = pipe.recv()
    finally:
        pipe.close()
        child.join()
    require(child.exitcode==0)
    require(counts['committed']==n-cancel*len(ARMS)==counts['pages'] and
            counts['cancelled']==cancel*len(ARMS))
    if smoke:
        from score437 import evaluate, FIELDS
        print(n,cancel,'smoke',len(FIELDS))
        return
    hashes = [digest(r) for r in rows]
    header = dict(audit=counts,commands=n,cancelled=cancel*len(ARMS),pairs=N,
                  python=sys.version.split()[0],sqlite=sqlite3.sqlite_version,
                  training_rows=size,compilation_ns=cost)
    seal = commit(hashes,header,'seal437.json')
    from score437 import score
    doc = dict(seal=seal,**score(rows))
    require(hashes==[digest(r) for r in rows])
    with (HERE/'results437.json').open('x',encoding='utf8',newline='\n') as out:
        json.dump(doc,out,sort_keys=True,indent=1)
        out.write('\n')
    print(n,cancel,doc['results']['full']['early']['calls']['all'])


if __name__=='__main__':
    main()
