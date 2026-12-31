"""Local replica experiment. No network, external data, or on-disk database."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import SimpleQueue
from random import Random
import json
import sqlite3
import sys
from threading import Lock, Thread
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from channel368 import commit, digest
from phase_replica_need428 import Need, estimate

CASES = ('base', 'repeat', 'neighbour', 'cancel', 'changed', 'continuation',
         'split', 'contested', 'dual', 'current', 'late_transfer', 'incomplete')
LIMIT = 250_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent replica experiment')


def database():
    db = sqlite3.connect(':memory:', isolation_level=None, check_same_thread=False)
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE source(cell INTEGER PRIMARY KEY, rev INTEGER, data INTEGER);
        CREATE TABLE replica(cell INTEGER PRIMARY KEY, rev INTEGER, data INTEGER, writer INTEGER);
        CREATE TABLE claims(worker INTEGER PRIMARY KEY, rev INTEGER, cells INTEGER);
        CREATE TABLE log(cell INTEGER, rev INTEGER, data INTEGER, writer INTEGER);
        CREATE TABLE second_use(worker INTEGER, total INTEGER);
        CREATE TRIGGER record AFTER UPDATE ON replica WHEN new.rev > old.rev BEGIN
            INSERT INTO log VALUES(new.cell, new.rev, new.data, new.writer);
        END;
    """)
    return db


def claim(db, w):
    return db.execute('SELECT rev,cells FROM claims WHERE worker=?', (w,)).fetchone()


def prepare(db, case, value, primary):
    other = 1-primary
    for name in ('log', 'source', 'replica', 'claims', 'second_use'):
        db.execute('DELETE FROM '+name)
    db.execute('INSERT INTO source VALUES(0,1,?),(1,1,?)', (value, value+1))
    db.execute('INSERT INTO replica SELECT *,NULL FROM source')
    # Change the source before any work item exists.
    db.execute('UPDATE source SET rev=rev+1,data=data+10')
    if case in ('continuation', 'current'):
        db.execute('UPDATE replica SET rev=2,data=data+10 WHERE cell<=?',
                   (int(case == 'current'),))
    if case != 'neighbour':
        db.execute('INSERT INTO claims VALUES(?,2,?)', (primary, 1 if case == 'split' else 3))
    if case in ('neighbour', 'split', 'contested', 'incomplete'):
        db.execute('INSERT INTO claims VALUES(?,2,?)', (other, 2 if case == 'split' else 3))
    if case == 'cancel':
        db.execute('DELETE FROM claims')
    if case == 'changed':
        db.execute('UPDATE source SET rev=rev+1,data=data+10')


def observer(inbox):
    while (item := inbox.get()) is not None:
        view, result = item
        direct, bound = estimate(view)
        # An alternative using only this worker's active claim and the same versions.
        local = bool(view.local and view.local[0] == view.source and any(
            old < view.source and view.local[1] & (1 << k)
            for k,old in enumerate(view.replicas)))
        answers = direct, bound, local
        result.append((answers, now()))


def worker(db, lock, inbox):
    while (task := inbox.get()) is not None:
        target, completed = task
        entered = now()
        with lock:
            read = now()
            rows = db.execute('SELECT cell,rev,data FROM source ORDER BY cell').fetchall()
            finished = now()
        completed.put((target, entered, read, finished, rows))


def exercise(db, lock, queues, observer_in, case, value, primary, order, apply, active):
    prepare(db, case, value, primary)
    # The source and claims are frozen until both workers return.
    completed = SimpleQueue()
    result = [[], []]
    jobs = [{}, {}]
    for w in order:
        issued = now()
        with lock:
            rev, = db.execute('SELECT max(rev) FROM source').fetchone()
            copy = tuple(x for x, in db.execute('SELECT rev FROM replica ORDER BY cell'))
            known = {w: claim(db, w)}
            if case != 'incomplete':
                known[1-w] = claim(db, 1-w)
            view = Need(rev, copy, known[w], known.get(1-w), len(known) == 2)
        snapshot = now()
        if active:
            observer_in.put((view, result[w]))
        queues[w].put((w, completed))
        jobs[w].update(issued=issued, snapshot=snapshot, view=view)
    for _ in range(2):
        w, entered, read, finished, rows = completed.get(timeout=10)
        jobs[w].update(entered=entered, read=read, finished=finished, rows=rows)
    if case == 'late_transfer':
        db.execute('UPDATE claims SET worker=? WHERE worker=?', (1-primary, primary))
    # Apply only data actually returned to each worker. The update trigger
    # records which operation changed each version, including partial work.
    for w in apply:
        rows = jobs[w]['rows']
        for cell, version, data in rows:
            db.execute("""UPDATE replica SET rev=?,data=?,writer=?
                          WHERE cell=? AND rev<? AND EXISTS
                          (SELECT 1 FROM claims WHERE worker=? AND rev=? AND (cells & ?) != 0)""",
                       (version, data, w, cell, version, w, version, 1 << cell))
        if case in ('dual', 'cancel') and w == primary:
            db.execute('INSERT INTO second_use VALUES(?,?)', (w, sum(r[2] for r in rows)))
    output = dict(log=db.execute('SELECT * FROM log ORDER BY cell').fetchall(),
                  replica=db.execute('SELECT * FROM replica ORDER BY cell').fetchall(),
                  second=db.execute('SELECT * FROM second_use ORDER BY worker').fetchall())
    return jobs, result, output


def collect(smoke):
    rng = Random(42802)
    runs = []
    db = database()
    queues = SimpleQueue(), SimpleQueue()
    inbox, lock = SimpleQueue(), Lock()
    receiver = Thread(target=observer, args=(inbox,))
    receiver.start()
    try:
        with ThreadPoolExecutor(2) as pool:
            workers = [pool.submit(worker, db, lock, q) for q in queues]
            try:
                for block in range(1 if smoke else 24):
                    primary = rng.randrange(2)
                    order, apply = rng.sample(range(2), 2), rng.sample(range(2), 2)
                    value = rng.randrange(1, 1000000)
                    for case in rng.sample(CASES, len(CASES)):
                        arms = {}
                        for arm in rng.sample(('control','live'), 2):
                            arms[arm] = exercise(db, lock, queues, inbox, case, value, primary,
                                                 order, apply, arm == 'live')
                        runs.append((block, case, primary, order, apply, arms))
            finally:
                for queue in queues:
                    queue.put(None)
                for future in workers:
                    future.result()
    finally:
        inbox.put(None)
        receiver.join()
        db.close()
    return runs


def outcome(jobs, output):
    rows = jobs[0]['rows']
    check(rows == jobs[1]['rows'] and len(rows) == 2)
    applied = set()
    for cell, rev, data, writer in output['log']:
        check(rows[cell] == (cell, rev, data))
        check(output['replica'][cell] == (cell, rev, data, writer))
        if writer is not None:
            applied.add(writer)
    secondary = set()
    for worker_id, total in output['second']:
        check(total == sum(r[2] for r in jobs[worker_id]['rows']))
        secondary.add(worker_id)
    check(applied == {w for *_,w in output['replica'] if w is not None})
    return tuple((w in applied, w in secondary) for w in range(2))


def score(runs):
    summary = defaultdict(Counter)
    groups = defaultdict(dict)
    paired = defaultdict(Counter)
    for block, case, primary, order, apply, arms in runs:
        live, answers, actual = arms['live']
        ref, blank, control = arms['control']
        check(actual == control and blank == [[], []])
        truth = outcome(live, actual)
        check(truth == outcome(ref, control))
        observations = []
        for w, (job, base) in enumerate(zip(live, ref, strict=True)):
            for entry in (job, base):
                check(entry['issued'] <= entry['snapshot'] <= entry['entered']
                      <= entry['read'] <= entry['finished'])
            check(job['view'] == base['view'])
            ((guesses, received),) = answers[w]
            check(received >= job['snapshot'])
            observations.append((job['view'], guesses))
            applied, secondary = truth[w]
            delay = received - job['issued']
            worker_delay = received - job['entered']
            timely = received < job['read'] and delay < LIMIT
            strict = (timely and delay < base['read'] - base['issued']
                      and worker_delay < base['read'] - base['entered'])
            for arm, answer in zip(('direct','bound','local'), guesses, strict=True):
                hit = answer is applied
                wrong = answer is not None and not hit
                tally = dict(n=1, applied=int(applied), secondary=int(secondary),
                             dual=int(applied and secondary), correct=int(hit), error=int(wrong),
                             unknown=int(answer is None), before_start=int(worker_delay < 0),
                             before_read=int(received < job['read']), timely=int(timely and hit),
                             window=int(strict), strict=int(strict and hit), timely_error=int(timely and wrong),
                             strict_error=int(strict and wrong),
                             gained=int(strict and hit and guesses[0] is not applied),
                             lost=int(strict and not hit and guesses[0] is applied))
                if arm == 'bound':
                    tally.update(gain_local=int(strict and hit and guesses[2] is not applied),
                                 loss_local=int(strict and not hit and guesses[2] is applied))
                paired[block][arm] += tally['strict']
                for tag in ('all', case, 'primary' if w == primary else 'neighbour_worker'):
                    summary[arm+'/'+tag].update(tally)
        groups[block][case] = observations, truth, actual
    for group in groups.values():
        check(set(group) == set(CASES) and group['base'] == group['repeat'])
        check(group['base'][0] == group['dual'][0] == group['late_transfer'][0])
        check(group['base'][2]['replica'] == group['dual'][2]['replica'])
        check(sum(a[1] != b[1] for a,b in zip(group['base'][1],group['dual'][1])) == 1)
        check(all(a[0] != b[0] for a,b in zip(group['base'][1],group['late_transfer'][1])))
    a,b = summary['direct/all'],summary['bound/all']
    check(a['n'] == b['n'] == 2*len(runs))
    for alt in ('direct','local'):
        check(sum(x['bound'] - x[alt] for x in paired.values())
              == b['strict'] - summary[alt+'/all']['strict'])
    return dict(counts=summary, by_block=[paired[k] for k in sorted(paired)], repeats=len(groups), identical=len(groups)*2,
                dual_controls=len(groups), changed_controls=len(groups)*2,
                improved=b['strict'] > a['strict'] and b['error'] <= a['error'])


if __name__ == '__main__':
    check(sys.argv[1:] in (['--smoke'], ['--collect']))
    smoke = sys.argv[1] == '--smoke'
    if not smoke:
        check(not any((HERE / p).exists() for p in ('seal428b.json','results428b.json')))
    rows = collect(smoke)
    check(len(rows) == len(CASES)*(1 if smoke else 24))
    signature = digest(rows)
    if not smoke:
        seal = commit(rows, dict(repeats=24, version=sys.version.split()[0]), 'seal428b.json')
    results = score(rows)
    check(signature == digest(rows))
    if smoke:
        print('Technical check only', len(rows), 'paired executions')
    else:
        with (HERE/'results428b.json').open('x', encoding='utf8') as f:
            json.dump(dict(seal=seal, **results), f, sort_keys=True, indent=1)
            f.write('\n')
        print('Scored', len(rows), 'pairs')
