"""Paired cost of an immutable job summary on the executing application queue."""
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as clock

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture411 import (pairs, start_db, change, perform, Scope, DATA, digest,
                        c, require, ARMS as EARLIER)
from phase_execution411 import Execution

ARMS = ('control','modified','previous','full','loss')


def modified(db, scope, first, final, inputs):
    key, op, source, resource, dest, jobs = scope
    start = clock()
    change(db, scope, 1, first)
    committed = clock()
    if inputs:
        p = Execution(scope, inputs, closed=True)
    if final != first:
        change(db, scope, 2, final)
        committed = clock()
    sent = clock()
    db.execute("""INSERT INTO fifo SELECT attempt,revision,count(*),?,?,?,?,min(job)
                  FROM requests WHERE attempt=? GROUP BY revision
                  ORDER BY revision DESC LIMIT 1""", (op, source, resource, dest, key))
    entered = clock()
    cur = db.execute("""DELETE FROM fifo WHERE attempt=(SELECT min(attempt) FROM fifo)
                        RETURNING attempt,operation,source,resource,recipient,revision,n,smallest""")
    (row,) = cur.fetchall()
    confirmed = clock()
    answer = p.receive(row) if inputs else None
    received = clock()
    attempt,operation,src,obj,recipient,rev,count,_ = row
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


def collect(smoke):
    rng = Random(411310)
    order_rng = Random(411311)
    before = clock()
    if smoke:
        histories = [('smoke','test',[(i, i, (False,)*3, ((1,8),(3,24))) for i in range(24)])]
    else:
        histories = list(pairs(c.fit(), c.training()[0]))
    prep = clock() - before
    print('Histories prepared', len(histories), prep, flush=True)
    baseline = start_db()
    revised = start_db()
    revised.execute('ALTER TABLE fifo ADD COLUMN smallest INTEGER')
    total = serial = 0
    rows = []
    for name,key,batch in histories:
        group = []
        for i,j,same,forecasts in batch:
            jobs = tuple(rng.sample((101,109),2))
            initial = rng.randint(1,3)
            def recipients(mask):
                return tuple(t for k,t in enumerate(jobs) if mask & (1<<k))
            old = recipients(initial)
            trials = []
            for chosen in rng.sample((1,2,3),3):
                serial += 1
                scope = Scope(serial,17,7,11,13,jobs)
                final = recipients(chosen)
                rng.sample(EARLIER,3)  # preserve the original assignment stream
                runs = {}
                for arm in order_rng.sample(ARMS,5):
                    masks = None if arm in ('control','modified') else forecasts[arm=='loss']
                    if arm == 'control' or arm == 'previous':
                        runs[arm] = perform(baseline, scope, old, final, masks)
                    else:
                        runs[arm] = modified(revised, scope, old, final, masks)
                require({v[0] for v in runs.values()} == {chosen})
                require(runs['previous'][1] == runs['full'][1])
                for index,tag in enumerate(('full','loss')):
                    ans = runs[tag][1]
                    require(ans.must == ans.may == chosen)
                    require(ans.phases == tuple(v if chosen & (1<<k) else 0
                                                for k,v in enumerate(forecasts[index])))
                trials.append((tuple(runs),tuple(runs[k] for k in ARMS)))
            group.append((i,j,same,forecasts,initial,trials))
            total += 1
        rows.append((name,key,group))
        if len(rows) % 60 == 0:
            print(len(rows),total,flush=True)
    baseline.close()
    revised.close()
    if smoke:
        print('SMOKE',total,serial,flush=True)
        return
    require(len(rows) == 276 and total == 41295 and serial == 123885)
    hashes = [digest(row) for row in rows]
    header = dict(pairs=total, quintuples=serial, reads=5*serial,
                  use_events=20*total, prep_ns=prep, forecasts=digest(hashes))
    c.commit(hashes, dict(summary=header),'seal411b.json')
    from score411b import score
    result = score(rows)
    require([digest(row) for row in rows] == hashes)
    c.verify_or_write('results411b.json',dict(summary=header,**result))
    print('Scored', result['groups']['dual_diff']['full'])


if __name__ == '__main__':
    require(sys.argv[1:] in ([],['--smoke']))
    collect(bool(sys.argv[1:]))
