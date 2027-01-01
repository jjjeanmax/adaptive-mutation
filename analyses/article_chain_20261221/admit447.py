"""Passive two-queue admission experiment. No network, no persistent source logs."""
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from hashlib import sha256
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import sys
import threading
from time import perf_counter_ns as now, sleep

HERE = Path(__file__).parent
N = 12
LIMIT = 250_000_000
KINDS = ('full', 'incomplete', 'changed', 'same_sink', 'lost', 'late',
         'owner', 'id', 'revision', 'uncommitted')
RULES = ('none', 'order', 'graph', 'fixed', 'release')
UNKNOWN, WITHIN, OUTSIDE = 0, 1, 2


def check(ok):
    if not ok:
        raise AssertionError('trial invariant failed')


@dataclass(frozen=True)
class Order:
    holder: int
    owner: int
    work: int
    revision: int
    root: int
    recipients: tuple


@dataclass(frozen=True)
class Route:
    number: int
    edges: tuple
    complete: bool


def terminal(route, root):
    # Closed-world, complete policy only. Positive numbers denote groups.
    if not route.complete:
        return None
    children = defaultdict(set)
    for a, b in route.edges:
        children[a].add(b)
    todo, seen, members = [root], set(), set()
    while todo:
        node = todo.pop()
        if node < 0:
            members.add(node)
        elif node not in seen:
            if node not in children:
                return None
            seen.add(node)
            todo.extend(children[node])
    return frozenset(members) or None


def identity(order):
    return (order.holder, order.owner, order.work, order.revision, order.root)


def decide(active, ticket, view, version, fixed):
    # Neither a scenario field nor the actual destination journal enters here.
    valid = ticket is not None and active == identity(ticket)
    simple = WITHIN if valid else UNKNOWN
    found = terminal(view, active[-1]) if valid and view.number == version else None
    graph = UNKNOWN
    if found:
        graph = WITHIN if found == frozenset(ticket.recipients) else OUTSIDE
    return (UNKNOWN, simple, graph, graph if fixed else UNKNOWN)


def groups(ids, extra, version):
    a, b, d, x = ids
    arcs = ((a,b), (b,d), (d,b), (a,x), (x,d), (d,-1), (b,-2))
    if extra:
        arcs += ((x,-3),)
    return Route(version, arcs, True)


def enqueue(q, slot):
    rng = Random(447000+slot)
    plan = Random(447100+slot)
    # Owner orders are independent of later treatment. A separate routing
    # service consumes the treatment parameters below.
    serial = 0
    for block in range(N):
        for kind in rng.sample(KINDS, len(KINDS)):
            order = plan.sample((False,True),2)
            owner = rng.randrange(100,300)
            ids = tuple(rng.sample(range(1,100),4))
            pause = rng.randrange(2)
            committed = kind not in ('changed','uncommitted')
            for pos, more in enumerate(order):
                serial += 1
                current = Order(slot, owner, rng.randrange(1000,10**10), rng.randrange(2,40),
                                ids[0], (-1,-2))
                # Both queues receive real current work, including when the
                # observer's order copy is stale or points to another task.
                posted = now()
                ticket = current
                if kind == 'owner':
                    ticket = replace(current, owner=owner+1)
                if kind == 'id':
                    ticket = replace(current, work=current.work+1)
                if kind == 'revision':
                    ticket = replace(current, revision=current.revision-1)
                if kind == 'lost':
                    ticket = None
                if kind == 'late':
                    early = None
                else:
                    early = ticket
                version = rng.randrange(1, 10**8)
                secondary = kind == 'same_sink' and more
                active_extra = more and not secondary
                preliminary = not active_extra if kind == 'changed' else active_extra
                old = groups(ids, preliminary, version)
                final = groups(ids, active_extra, version+int(not committed))
                if kind == 'incomplete':
                    partial = replace(old, edges=old.edges[:-1], complete=False)
                    early_route, late_route = partial, replace(partial,number=final.number)
                else:
                    early_route, late_route = old, final
                # The order copy, router and executor share a process and a schedule.
                # Only the binding and router view reach the observer.
                delivery = SimpleQueue()
                if early is not None:
                    delivery.put(early)
                deferred = ticket if early is None else None
                q.put((serial, block, kind, pos, pause, posted, current,
                       delivery, deferred, early_route, late_route,
                       old, final, committed, secondary))
    q.put(None)


def store():
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.create_function('stamp',0,now)
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE source(value INTEGER);
        INSERT INTO source VALUES (71);
        CREATE TABLE edges(a INTEGER,b INTEGER);
        CREATE TABLE received(job INTEGER, dst INTEGER, result INTEGER);
        CREATE TABLE derived(job INTEGER, dst INTEGER, result INTEGER);
        CREATE TABLE log(job INTEGER, dst INTEGER, kind INTEGER, result INTEGER, t INTEGER);
        CREATE TRIGGER record_copy AFTER INSERT ON received BEGIN
          INSERT INTO log VALUES(new.job,new.dst,1,new.result,stamp());
        END;
        CREATE TRIGGER record_use AFTER INSERT ON derived BEGIN
          INSERT INTO log VALUES(new.job,new.dst,2,new.result,stamp());
        END;
    """)
    db.executescript("""
        CREATE TABLE active(owner INTEGER, work INTEGER, revision INTEGER, root INTEGER, channel INTEGER);
        CREATE TABLE routing(version INTEGER, sealed INTEGER);
        CREATE TRIGGER protect BEFORE UPDATE ON routing WHEN old.sealed=1 BEGIN
          SELECT RAISE(ABORT,'route already fixed');
        END;
    """)
    return db


def transfer(db, job, root, value, route, extra_use):
    # A separate implementation. Cycles and
    # repeated paths are deduplicated by SQL UNION.
    check(db.execute('SELECT version,sealed FROM routing').fetchone()==(route.number,1))
    db.execute('DELETE FROM edges')
    db.executemany('INSERT INTO edges VALUES(?,?)', route.edges)
    db.execute("""
        WITH RECURSIVE reach(x) AS (
          SELECT ?
          UNION
          SELECT b FROM edges JOIN reach ON a=x
        )
        INSERT INTO received SELECT ?,x,? FROM reach WHERE x<0
    """, (root,job,value))
    if extra_use:
        db.execute("""INSERT INTO derived SELECT job,dst,result*result FROM received
                   WHERE job=? AND dst=-1""", (job,))


def run(slot, assess, gate, q, output):
    db = store()
    reads = []
    db.set_trace_callback(lambda s: reads.append((s,now())) if s.startswith("SELECT value FROM source") else None)
    observations = []
    try:
        gate.wait(timeout=10)
        while True:
            work = q.get()
            if work is None:
                break
            (job, block, kind, pos, pause, posted, current, delivery, deferred,
             first, last, preview, route, fixed, extra) = work
            db.execute('DELETE FROM routing')
            db.execute('INSERT INTO routing VALUES(?,?)',(preview.number, fixed))
            db.execute('DELETE FROM active')
            db.execute('INSERT INTO active VALUES(?,?,?,?,?)',
                       (current.owner,current.work,current.revision,current.root,slot))
            if pause:
                sleep(.001)
            begin = now()
            # Admission follows queue preparation and any inter-job pause.
            # Charge the live reads of the holder and router from here.
            check(current.holder == slot and posted < begin)
            holder = db.execute('SELECT channel,owner,work,revision,root FROM active').fetchone()
            version, immutable = db.execute('SELECT version,sealed FROM routing').fetchone()
            early = None if delivery.empty() else delivery.get()
            arrived = now() if early else None
            if assess:
                initial = decide(holder, early, first, version, immutable)
                ready = now()
            read = now()
            value, = db.execute("SELECT value FROM source").fetchone()
            if not immutable:
                db.execute('UPDATE routing SET version=?,sealed=1',(route.number,))
            number, frozen = db.execute('SELECT version,sealed FROM routing').fetchone()
            ticket = early
            if deferred is not None:
                delivery.put(deferred)
                ticket = delivery.get()
                arrived = now()
            if assess:
                final = decide(holder, ticket, last, number, frozen)[3]
                confirmed = now()
            send = now()
            transfer(db, current.work, current.root, value, route, extra)
            done = now()
            stamps = (begin, read, send, done, arrived)
            if assess:
                observations.append((job,block,kind,pos,pause,current,stamps,
                                     (*initial,final),ready,confirmed))
            else:
                observations.append((job,block,kind,pos,pause,current,stamps))
        db.set_trace_callback(None)
        check(len(reads) == len(observations))
        for (stmt, t), row in zip(reads, observations, strict=True):
            check(stmt == 'SELECT value FROM source' and row[6][1] <= t <= row[6][2])
        logs = list(db.execute('SELECT * FROM log ORDER BY rowid'))
        output[slot] = (observations, logs)
    finally:
        db.close()


def collect(assess):
    queues = [SimpleQueue() for _ in range(2)]
    gate = threading.Barrier(2)
    result = {}
    workers = []
    for slot, q in enumerate(queues):
        enqueue(q, slot)
        workers.append(threading.Thread(target=run,args=(slot,assess,gate,q,result)))
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    check(len(result)==2)
    return result


def verify_outcome(rows, log):
    by_id = defaultdict(list)
    for job, dst, kind, result, t in log:
        by_id[job].append((dst,kind,result,t))
    check(len(rows) == len(by_id) == 2*len(KINDS)*N)
    check(len({row[5].work for row in rows}) == len(rows))
    codes = []
    for job, block, kind, pos, pause, current, stamps, *_ in rows:
        begin, read, send, done, arrived = stamps
        copies = by_id[current.work]
        check(begin <= read <= send <= done)
        check(all(send <= t <= done for *_, t in copies))
        real = sorted((dst,k,v) for dst,k,v,_ in copies)
        canonical = sorted((dst,1,71) for dst in current.recipients)
        check(all(x in real for x in canonical))
        if real == canonical:
            codes.append('within')
        elif real == sorted(canonical + [(-3,1,71)]):
            codes.append('other_recipient')
        elif real == sorted(canonical + [(-1,2,71*71)]):
            codes.append('other_use')
        else:
            raise AssertionError('unexpected delivery')
    return codes

def summary(seq):
    times = sorted(seq)
    return dict(n=len(seq), minimum=times[0], median=times[(len(times)-1)//2],
                p95=times[(95*len(times)-1)//100], maximum=times[-1])


def evaluate(measured, control):
    total = Counter()
    groups = defaultdict(lambda: defaultdict(Counter))
    delays = defaultdict(list)
    cases = defaultdict(Counter)
    pairs = defaultdict(Counter)
    observed = []
    for slot in (0,1):
        for row in measured[slot][0]:
            observed.append((slot,row[0],row[7],row[8],row[9],row[6]))
    # No reference log in the prediction digest. It is an in-process pin.
    digest = sha256(json.dumps(observed).encode()).hexdigest()
    for slot in (0,1):
        rows, log = measured[slot]
        other, audit = control[slot]
        codes = verify_outcome(rows, log)
        check(codes == verify_outcome(other, audit))
        pending = {}
        for j, (row, base, outcome) in enumerate(zip(rows,other,codes,strict=True)):
            check(row[:6] == base[:6])
            job, block, kind, pos, pause, active, times, choices, ready, final = row
            begin, read, send, done, arrived = times
            baseline = base[6]
            check(begin <= ready <= read <= final <= send <= done)
            target = WITHIN if outcome == 'within' else OUTSIDE
            dest = OUTSIDE if outcome == 'other_recipient' else WITHIN
            total[outcome] += 1
            cases[kind][outcome] += 1
            labels = ['total', kind, outcome if outcome != 'within' else 'ordinary']
            if j:
                check(rows[j-1][6][3] < begin)
                delays['pause' if pause else 'no_pause'].append(begin-rows[j-1][6][3])
            if j and codes[j-1] != 'within' and target == WITHIN:
                labels.extend(('new_ordinary', 'new_after_pause' if pause else 'new_immediate'))
            if j and codes[j-1] == 'within' and target == OUTSIDE:
                labels.append('new_other')
            if arrived is None:
                total['missing'] += 1
            else:
                total['arrived_pre_read'] += int(arrived < read)
                total['arrived_pre_send'] += int(arrived < send)
                delays['arrival_minus_read_'+('ordinary_delivery' if kind != 'late' else 'late_delivery')].append(arrived-read)
            delays['before_read'].append(ready-begin)
            delays['before_send'].append(final-begin)
            delays['control_to_read'].append(baseline[1]-baseline[0])
            delays['control_to_send'].append(baseline[2]-baseline[0])
            delays['measured_to_read'].append(read-begin)
            delays['measured_to_send'].append(send-begin)
            for tag, pick in zip(RULES, choices, strict=True):
                release = tag == 'release'
                t = final if release else ready
                bound = send if release else read
                other_deadline = baseline[2 if release else 1]-baseline[0]
                local = t < min(bound,begin+LIMIT)
                strict = local and t-begin < other_deadline
                facts = dict(n=1, correct=pick == target, wrong=pick not in (0,target),
                             unknown=pick == 0, route_correct=pick == dest,
                             route_wrong=pick not in (0,dest),
                             early=local, paired_early=strict,
                             hit=local and pick == target, paired_hit=strict and pick == target,
                             false_routine=pick == WITHIN and target != WITHIN,
                             false_other=pick == OUTSIDE and target != OUTSIDE)
                for label in labels:
                    groups[label][tag].update(facts)
                if pos == 0:
                    pending[tag] = (target, local and pick == target, strict and pick == target)
                else:
                    prev, hit, strict_hit = pending.pop(tag)
                    check(prev != target and rows[j-1][2] == kind)
                    check(rows[j-1][5].owner == active.owner and rows[j-1][5].root == active.root)
                    pairs[tag].update(n=1, both=hit and local and pick == target,
                                      strict_both=strict_hit and strict and pick == target)
        check(not pending)
    return dict(events=total, rules={k:dict(v) for k,v in groups.items()},
                pairs=dict(pairs), treatments=dict(cases),
                times_ns={k:summary(v) for k,v in delays.items()}, observations=digest)


def run_experiment():
    # The control receives the same queues and routing revisions, no model.
    measured = collect(True)
    control = collect(False)
    return evaluate(measured, control)


def check_report(report):
    n = 2*N
    total = report['events']
    check(total['within'] == n*len(KINDS))
    check(total['other_recipient'] == n*(len(KINDS)-1))
    check(total['other_use'] == n)
    check(total['missing'] == n*2)
    for k in KINDS:
        s = report['treatments'][k]
        check(s['within'] == n and sum(s.values()) == 2*n)
    for tag in RULES:
        main = report['rules']['total'][tag]
        for metric, count in main.items():
            check(count == sum(report['rules'][k][tag][metric] for k in KINDS))
            check(count == sum(report['rules'][k][tag][metric]
                               for k in ('ordinary','other_use','other_recipient')))
        for label, rows in report['rules'].items():
            stats = rows[tag]
            check(stats['n'] == stats['correct'] + stats['wrong'] + stats['unknown'])
            check(stats['n'] == stats['route_correct'] + stats['route_wrong'] + stats['unknown'])
            check(stats['paired_hit'] <= stats['hit'] <= stats['correct'])
            check(stats['wrong'] == stats['false_routine'] + stats['false_other'])
        check(report['pairs'][tag]['n'] == n*len(KINDS))
        check(main['n'] == 2*n*len(KINDS))
    check(report['rules']['total']['none']['correct'] == 0)
    check(report['rules']['total']['release']['route_wrong'] == 0)
    check(report['rules']['same_sink']['release']['wrong'] == n)
    check(report['rules']['changed']['graph']['wrong'] == 2*n)
    check(report['rules']['changed']['fixed']['unknown'] == 2*n)


def fixtures():
    order = Order(0,8,90,3,7,(-1,-2))
    clean = groups((7,8,9,10),False,12)
    spill = groups((7,8,9,10),True,13)
    key = identity(order)
    check(decide(key,order,clean,12,True) == (0,1,1,1))
    check(decide(key,order,spill,13,True) == (0,1,2,2))
    check(decide(key,order,spill,13,False) == (0,1,2,0))
    check(decide(key,order,spill,12,True) == (0,1,0,0))
    check(decide(key,order,replace(clean,complete=False),12,True) == (0,1,0,0))
    check(decide(key,order,replace(clean,edges=((7,8),)),12,True) == (0,1,0,0))
    for keyname in ('owner','holder','revision','work','root'):
        wrong = replace(order,**{keyname:getattr(order,keyname)+1})
        check(decide(key,wrong,clean,12,True) == (0,0,0,0))
    check(decide(key,None,clean,12,True) == (0,0,0,0))


def prepared(slot, live, barrier, out):
    rng = Random(447200+slot)
    db = store()
    db.executescript("""
        CREATE TABLE plans(job INTEGER, a INTEGER, coefficient INTEGER);
        CREATE TABLE fence(job INTEGER PRIMARY KEY);
        CREATE TRIGGER closed_plan BEFORE INSERT ON plans
          WHEN EXISTS (SELECT 1 FROM fence WHERE job=new.job)
          BEGIN SELECT RAISE(ABORT,'closed'); END;
    """)
    orders, rows = SimpleQueue(), []
    serial = 0

    def add_plan(order):
        db.execute('INSERT INTO plans VALUES(?, -1, 71)', (order.work,))

    for block in range(N):
        for closed in rng.sample([0,1],2):
            graph = groups(tuple(rng.sample(range(1,100),4)),False,rng.randrange(1,10**8))
            owner = rng.randrange(100,300)
            for extra in rng.sample([0,1],2):
                serial += 1
                job = Order(slot,owner,rng.randrange(1000,10**10),1,graph.edges[0][0],(-1,-2))
                if closed and extra:
                    add_plan(job)
                if closed:
                    db.execute('INSERT INTO fence VALUES(?)',(job.work,))
                orders.put((job,graph,extra and not closed))
    orders.put(None)
    barrier.wait(timeout=10)
    while True:
        task = orders.get()
        if task is None:
            break
        job,graph,later = task
        db.execute('DELETE FROM routing')
        db.execute('INSERT INTO routing VALUES(?,1)',(graph.number,))
        db.execute('DELETE FROM active')
        db.execute('INSERT INTO active VALUES(?,?,?,?,?)',
                   (job.owner,job.work,job.revision,job.root,slot))
        first = now()
        if live:
            recipients = terminal(graph,job.root)
            uses = db.execute('SELECT a,coefficient FROM plans WHERE job=?',(job.work,)).fetchall()
            sealed = db.execute('SELECT job FROM fence WHERE job=?',(job.work,)).fetchone()
            ordinary = recipients == frozenset(job.recipients)
            route_only = WITHIN if ordinary else OUTSIDE
            use = WITHIN if ordinary and not uses else OUTSIDE
            cache = (identity(job),graph.number,(route_only,use,use if sealed else UNKNOWN))
            indexed = now()
        accepted = now()
        owner = db.execute('SELECT channel,owner,work,revision,root FROM active').fetchone()
        number, fixed = db.execute('SELECT version,sealed FROM routing').fetchone()
        if live:
            check((owner,number)==cache[:2] and fixed)
            choices = cache[-1]
            ready = now()
        read = now()
        value, = db.execute("SELECT value FROM source").fetchone()
        if later:
            add_plan(job)
        transfer(db,job.work,job.root,value,graph,False)
        db.execute("""INSERT INTO derived
           SELECT r.job, r.dst, r.result*p.coefficient FROM received r JOIN plans p
           ON p.job=r.job AND p.a=r.dst WHERE r.job=?""",(job.work,))
        stamp = now()
        records = db.execute('SELECT * FROM log WHERE job=?',(job.work,)).fetchall()
        actual = sorted((dst,k,v) for id_,dst,k,v,t in records if read <= t <= stamp)
        check(len(actual)==len(records) and len(actual) in (2,3))
        check(actual[:2]==[(-2,1,71),(-1,1,71)])
        check(len(actual)==2 or actual[-1]==(-1,2,5041))
        refs = (job,len(actual)-1)
        if live:
            rows.append((refs,first,accepted,read,ready,choices,indexed,bool(sealed)))
        else:
            rows.append((refs,first,accepted,read))
    db.close()
    out[slot] = rows


def extra_trial():
    attempts = []
    for live in (False,True):
        out = {}
        gate = threading.Barrier(2)
        ts = [threading.Thread(target=prepared,args=(i,live,gate,out)) for i in (0,1)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        check(len(out)==2)
        attempts.append(out)
    groups = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(list)
    for slot in (0,1):
        for ctrl,row in zip(*(o[slot] for o in attempts),strict=True):
            check(row[0]==ctrl[0])
            (_,target), start, begin, read, ready, choices, indexed, locked = row
            local = ready < min(read,begin+LIMIT)
            by_accept = local and ready-begin < ctrl[3]-ctrl[2]
            strict = by_accept and ready-start < ctrl[3]-ctrl[1]
            delays['prepare'].append(indexed-start)
            delays['control'].append(ctrl[3]-ctrl[1])
            delays['end_to_end'].append(ready-start)
            for tag, answer in zip(('route','use','fixed'),choices,strict=True):
                for label in ('all','closed' if locked else 'open'):
                    groups[label][tag].update(n=1, correct=answer==target,
                        wrong=answer not in (0,target), unknown=answer==0,
                        early=answer==target and local, by_accept=answer==target and by_accept,
                        strict=answer==target and strict)
    return dict(rows={k:dict(v) for k,v in groups.items()},
                delays={k:summary(v) for k,v in delays.items()})


def validate_extra(data):
    g = data['rows']
    n = 4*N
    for tag in ('route','use','fixed'):
        check(Counter(g['closed'][tag])+Counter(g['open'][tag]) == Counter(g['all'][tag]))
        for label in ('closed','open'):
            d = g[label][tag]
            check(d['n']==n and d['correct']+d['wrong']+d['unknown']==n)
            check(d['strict']<=d['by_accept']<=d['early']<=d['correct'])
    check(g['all']['route']['wrong']==n)
    check(g['closed']['fixed']['correct']==n and g['open']['fixed']['unknown']==n)
    check(g['open']['use']['wrong']==n//2)


if __name__ == '__main__':
    fixtures()
    check(sys.argv[1:] in (['--collect'],['--verify'],['--extra']))
    path = HERE/'admit447.json'
    code = sha256(Path(__file__).read_bytes().replace(b'\r\n',b'\n')).hexdigest()
    if sys.argv[1:] == ['--collect']:
        check(not path.exists())
        report = run_experiment()
        check_report(report)
        doc = dict(code=code, python=sys.version.split()[0], sqlite=sqlite3.sqlite_version,
                   blocks=N, results=report)
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=2)
            f.write('\n')
        print(report['events'], report['pairs'])
    else:
        doc = json.loads(path.read_bytes())
        check(doc['blocks']==N)
        check_report(doc['results'])
        if sys.argv[1:] == ['--extra']:
            check('extra' not in doc)
            doc['control_revision'] = doc['code']
            doc['extra'] = extra_trial()
            doc['code'] = code
            validate_extra(doc['extra'])
            with path.open('w',encoding='utf8',newline='\n') as f:
                json.dump(doc,f,sort_keys=True,indent=2)
                f.write('\n')
            print(doc['extra'])
        else:
            check(doc['code']==code)
            if 'extra' in doc:
                validate_extra(doc['extra'])
            print('447: rule fixtures, source fingerprint and aggregate checks passed')
