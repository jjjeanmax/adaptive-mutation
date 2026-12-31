"""Local read coalescing. No outgoing calls, no raw records persisted."""
from collections import defaultdict, deque, Counter
from hashlib import sha256
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as clock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture403 import c, State, digest, records, require, DATA
from guard402b import protect
from phase_graph_closure import Closure
from phase_roster411 import Scope, Pending, Notice, Applied

ARMS = ('control', 'full', 'loss')


def pairs(params, tree):
    graph = tree.freeze()
    robust = Closure(tree)
    for name, key, lines in records():
        shift = sha256(('403/'+key).encode()).digest()[0]
        waiting = defaultdict(deque)
        prepared = [[], []]
        matches = []
        prefix_equal = exact = visible_prefix = True
        same_history = []
        for n, (u, v) in enumerate(zip(*lines)):
            same_history.append((prefix_equal, exact, visible_prefix))
            exact &= u == v
            visible_prefix &= u[1] == v[1] and ((n+shift) % 32 < 4 or u[2] == v[2])
            prefix_equal &= u[1:] == v[1:]
        for side, line in enumerate(lines):
            full, loss = State(params, graph), State(params, graph)
            states = robust.initial
            for i, (path, op, status) in enumerate(line):
                if not side:
                    waiting[path].append(i)
                elif waiting[path]:
                    j = waiting[path].popleft()
                    require(lines[0][j][1] == op)
                    matches.append((j, i))
                first = full.issue(i, op)[1]
                extra, pending = robust.issue(states, op)
                second = protect(loss.issue(i, op)[0], extra)
                prepared[side].append((first, second))
                visible = None if (i+shift) % 32 < 4 else status
                full.returned(op, status)
                loss.returned(op, visible)
                states = robust.finish(pending, op, visible)
        yield name, key, [(i, j, same_history[i] if i == j else (False,)*3,
                           tuple(zip(prepared[0][i], prepared[1][j], strict=True)))
                          for i, j in matches]


def start_db():
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.executescript("""
    PRAGMA temp_store=MEMORY;
    CREATE TABLE requests(attempt INTEGER,revision INTEGER,job INTEGER,
                          PRIMARY KEY(attempt,revision,job));
    CREATE TABLE fifo(attempt INTEGER PRIMARY KEY,revision INTEGER,n INTEGER,
                      operation INTEGER,source INTEGER,resource INTEGER,recipient INTEGER);
    CREATE TABLE pages(source INTEGER, resource INTEGER, data BLOB, PRIMARY KEY(source,resource));
    CREATE TABLE used(job INTEGER PRIMARY KEY,attempt INTEGER,payload BLOB);
    CREATE TABLE ledger(job INTEGER,attempt INTEGER,size INTEGER,head BLOB);
    CREATE TRIGGER record_use AFTER INSERT ON used BEGIN
        INSERT INTO ledger VALUES(NEW.job,NEW.attempt,length(NEW.payload),substr(NEW.payload,1,16));
    END;
    """)
    db.execute('INSERT INTO pages VALUES(?,?,?)', (7, 11, DATA))
    return db


def change(db, scope, revision, choices):
    # Application work even in the control. Every complete version is immutable.
    db.execute('BEGIN')
    db.executemany('INSERT INTO requests VALUES(?,?,?)',
                   [(scope.attempt, revision, j) for j in choices])
    db.execute('COMMIT')


def perform(db, scope, first, final, inputs):
    key, op, source, resource, dest, jobs = scope
    start = clock()
    change(db, scope, 1, first)
    committed = clock()
    if inputs:
        p = Pending(scope, inputs, closed=True)
        require(p.observe(Notice(scope, 1, frozenset(first))))
    if final != first:
        change(db, scope, 2, final)
        committed = clock()
        if inputs:
            require(p.observe(Notice(scope, 2, frozenset(final))))
    sent = clock()
    # Service computes the version and size that it will ACTUALLY consume.
    db.execute("""INSERT INTO fifo SELECT attempt,revision,count(*),?,?,?,?
                  FROM requests WHERE attempt=? GROUP BY revision
                  ORDER BY revision DESC LIMIT 1""", (op, source, resource, dest, key))
    entered = clock()
    cur = db.execute("""DELETE FROM fifo WHERE attempt=(SELECT min(attempt) FROM fifo)
                        RETURNING attempt,revision,n,operation,source,resource,recipient""")
    (attempt, rev, count, operation, src, obj, recipient), = cur.fetchall()
    confirmed = clock()
    if inputs:
        observed = Scope(attempt, operation, src, obj, recipient, jobs)
        answer = p.receive(Applied(observed, rev, count))
    else:
        answer = None
    received = clock()
    # Actual distribution needs the registered jobs, not just their number.
    destinations = [x for x, in db.execute(
        'SELECT job FROM requests WHERE attempt=? AND revision=?', (attempt, rev))]
    require((attempt, operation, src, obj, recipient) == scope[:5] and
            len(destinations) == count and count in (1, 2))
    read = clock()
    (payload,), = db.execute('SELECT data FROM pages WHERE source=? AND resource=?', (src,obj))
    db.executemany('INSERT INTO used VALUES(?,?,?)', [(j,attempt,payload) for j in destinations])
    done = clock()
    uses = list(db.execute('SELECT job,attempt,size,head FROM ledger'))
    stored = list(db.execute('SELECT job,payload FROM used'))
    require(len(uses) == len(final) and {j for j, *_ in uses} == set(final)
            and all(k == key and size == len(DATA) and head == DATA[:16] for _,k,size,head in uses)
            and set(stored) == {(j, DATA) for j in final} and payload == DATA)
    actual = sum(1 << jobs.index(j) for j, *_ in uses)
    require(not list(db.execute('SELECT * FROM fifo')))
    db.executescript('DELETE FROM requests; DELETE FROM used; DELETE FROM ledger;')
    return (actual, answer, committed-start, sent-start, entered-start,
            received-start, read-start, done-start, confirmed-start)


def measure(smoke):
    rng = Random(411310)
    before = clock()
    if smoke:
        histories = [('smoke','test',[(i, i, (False,)*3, ((1,8),(3,24))) for i in range(24)])]
    else:
        histories = list(pairs(c.fit(), c.training()[0]))
    prep = clock() - before
    print('Histories prepared', len(histories), prep, flush=True)
    db = start_db()
    total = serial = 0
    rows = []
    for name, key, batch in histories:
        group = []
        for i,j,same,forecasts in batch:
            jobs = tuple(rng.sample((101, 109), 2))
            initial = rng.randint(1,3)
            def recipients(mask):
                return tuple(t for k,t in enumerate(jobs) if mask & (1 << k))
            old = recipients(initial)
            trials = []
            for chosen in rng.sample((1,2,3),3):
                serial += 1
                scope = Scope(serial, 17, 7, 11, 13, jobs)
                final = recipients(chosen)
                triplet = {}
                for arm in rng.sample(ARMS,3):
                    m = None if arm == 'control' else forecasts[arm == 'loss']
                    triplet[arm] = perform(db, scope, old, final, m)
                require({v[0] for v in triplet.values()} == {chosen})
                trials.append((scope, tuple(triplet), tuple(triplet[k] for k in ARMS)))
            group.append((i,j,same,forecasts,initial,trials))
            total += 1
        rows.append((name,key,group))
        if len(rows) % 60 == 0:
            print(len(rows), total, flush=True)
    db.close()
    if smoke:
        print('SMOKE', total, serial, flush=True)
        return
    require(len(rows) == 276 and total == 41295 and serial == 123885)
    hashes = [digest(row) for row in rows]
    header = dict(pairs=total, triplets=serial, reads=3*serial,
                  use_events=12*total, prep_ns=prep, forecasts=digest(hashes))
    c.commit(hashes, dict(summary=header), 'seal411.json')
    from score411 import score
    result = score(rows)
    require([digest(row) for row in rows] == hashes)
    c.verify_or_write('results411.json', dict(summary=header, **result))
    print('Scored', result['groups']['dual_diff']['full'])


if __name__ == '__main__':
    require(sys.argv[1:] in ([],['--smoke']))
    measure(bool(sys.argv[1:]))
