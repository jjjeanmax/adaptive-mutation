"""Frozen local SQLite experiment. No external actions, incident data or training.

Run once with --record to create the archive. A new measurement needs a new path.
--verify rebuilds the two journals and every observer input. No historical timing
is inferred by replay. check.py independently scores the archived decisions.
"""
import argparse
from contextlib import closing
from copy import deepcopy
import gzip
import hashlib
from itertools import product
import json
from pathlib import Path
from queue import Queue
from random import Random
import sqlite3
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter_ns

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[2] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(HERE.parent / "counter76"))
from trial import observe
from workflow_phase_review.task_acceptance import Finding
from workflow_phase_review.task_commit_order import AGE, exercise_set, recipient_sets
from workflow_phase_review.task_properties import support
from workflow_phase_review.task_response import COMPARISONS

UNITS = ['left', 'right']
GEN = 'local-epoch-1'
ARCHIVE = HERE / 'records.jsonl.gz'
SEED = 278178
DIMS = ('owner','start','first','lane','dest','kind','diverted','closed')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def encode(x):
    return json.dumps(x, separators=(',', ':'), sort_keys=True, allow_nan=False).encode()


def setup(executor, owner):
    # The observer never sees the owner connection, executor SQL or the design row.
    owner.execute("create table appointments(batch integer, lane integer, unit text, "
                  "kind integer, primary key(batch,lane))")
    executor.executescript("""
        create table pending(unit text primary key, n integer not null check(n in (0,1)));
        insert into pending values ('left',0),('right',0);
        create table debit(seq integer primary key autoincrement, unit text not null);
        create trigger account after update of n on pending
        when old.n = 1 and new.n = 0
        begin insert into debit(unit) values (new.unit); end;
    """)


def tail(db):
    return db.execute('select coalesce(max(seq),0) from debit').fetchone()[0]


def counters(reader):
    return [n for n, in reader.execute("select n from pending order by unit")]


def pair(batch, d, writer, reader, owner):
    # The owner fixes two orders before either worker is started.
    orders = [UNITS[i ^ d['owner']] for i in range(2)]
    with owner:
        owner.executemany('insert into appointments values(?,?,?,?)',
                          [(batch, j, name, d['kind']) for j,name in enumerate(orders)])
    with writer:
        writer.execute('update pending set n=1')
    base = tail(reader)
    keys = [[str(batch),'session','service',str(i),'page','user','r2'] for i in range(2)]
    starts = [20 if i == d['start'] else 25 for i in range(2)]
    windows = [[start, 80] for start in starts]
    if d['closed']:
        windows[d['first']][1] = 40
    else:
        windows[d['start']][1] = 75
    samples = [[10, counters(reader)]]
    workers, receipts, served = [None]*2, [None]*2, [None]*2
    for position in range(2):
        j = position ^ d['first']
        unit = orders[j ^ d['diverted']]
        prior = counters(reader)
        with writer:
            writer.execute('begin immediate')
            before = tail(writer)
            cur = writer.execute('update pending set n=0 where unit=? and n=1', (unit,))
            require(cur.rowcount == 1, 'no debit')
            after = tail(writer)
        post = counters(reader)
        diff = [a-b for a,b in zip(prior,post)]
        require(sorted(diff) == [0,1], 'ambiguous physical effect')
        served[j] = diff.index(1)
        workers[j] = dict(attempt=keys[j], generation=GEN, before=before, after=after)
        samples.append([50 if not position else 90, post])
        receipts[j] = dict(attempt=keys[j], revision=2, unit=unit)
    journal = [dict(generation=GEN, ordinal=n, unit=u) for n,u in
               reader.execute('select seq,unit from debit where seq>? order by seq',(base,))]
    require(len(journal) == 2 and tail(reader) == base+2, 'journal coverage')
    frame = dict(keys=keys, units=UNITS, lane=d['lane'], target=UNITS[d['dest']],
                 results=observe(writer, d['kind']),
                 receipts=dict(rows=receipts, received=94),
                 demand=dict(attempts=keys, units=UNITS, revision=2, complete=True, windows=windows,
                             samples=samples, arrivals=[[0,0],[0,0]], cancellations=[[0,0],[0,0]],
                             received=95),
                 order=dict(workers=workers, journal=journal, generation=GEN, revision=2,
                            complete=True, received=96),
                 scope=dict(generation=GEN, opened=10, base=base, tick=100))
    return frame, served


def distort(source, fault):
    frame = deepcopy(source)
    journal = frame['order']['journal']
    if fault < 8:
        if fault & 1:
            for row in frame['receipts']['rows']:
                row['unit'] = UNITS[1-UNITS.index(row['unit'])]
        if fault & 2:
            for _, counts in frame['demand']['samples']:
                counts.reverse()
        if fault & 4:
            for row in journal:
                row['unit'] = UNITS[1-UNITS.index(row['unit'])]
    elif fault == 8:
        journal.pop()
    elif fault == 9:
        journal[1] = journal[0].copy()
    elif fault == 10:
        journal[0]['generation'] = 'prior'
    elif fault == 11:
        # Receipt at the decision boundary is too late for the strict cut.
        frame['order']['received'] = frame['scope']['tick']
    return frame


def predict(keys,units,lane,target,results,receipts,demand,order,scope):
    findings = recipient_sets(keys,units,lane,receipts,demand,order,**scope)
    values, comparisons = results
    possible = support('relations',values).intersection(COMPARISONS[tuple(comparisons)])
    first_started = min(range(2),key=lambda j: demand['windows'][j][0])
    early = demand['samples'][1][1].index(0) ^ int(first_started != lane)
    findings['early'] = Finding(units[early],'conditional',scope['opened']+AGE)
    return {arm: sorted(exercise_set(item, units, target, possible, at=scope['tick'], exercise=True))
            for arm,item in findings.items()}


def consume(requests, responses):
    # Each call carries serialized observations only. No owner database or design row.
    while (payload := requests.get()) is not None:
        try:
            responses.put(encode(predict(**json.loads(payload))))
        except Exception as error:
            responses.put(error)


def measurement(frame, requests, responses):
    start = perf_counter_ns()
    requests.put(encode(frame))
    blob = responses.get(timeout=10)
    if isinstance(blob, Exception):
        raise blob
    answers = json.loads(blob)
    received = perf_counter_ns()
    return answers, received-start


def trial(writer,reader,owner,requests,responses):
    rng = Random(SEED)
    groups = list(product(*(range(1,6) if name=='kind' else range(2) for name in DIMS)))
    rng.shuffle(groups)
    for batch,values in enumerate(groups):
        d = dict(zip(DIMS,values))
        raw, served = pair(batch,d,writer,reader,owner)
        faults = list(range(12))
        rng.shuffle(faults)
        for fault in faults:
            frame = distort(raw,fault)
            answers, elapsed = measurement(frame,requests,responses)
            # Ground truth is read only after receipt. The two references are distinct.
            lane, dest = d['lane'], d['dest']
            unit, kind = owner.execute("select unit,kind from appointments where batch=? and lane=?",
                                       (batch,lane)).fetchone()
            assigned = UNITS.index(unit)
            def phase(who):
                return 'q0' if who == dest else 'q'+str(kind)
            yield dict(design=dict(d,fault=fault), assigned=assigned, served=served[lane],
                       truth=phase(assigned), actual=phase(served[lane]), answers=answers,
                       frame=frame, elapsed_ns=elapsed)


def run():
    requests, responses = Queue(), Queue()
    thread = Thread(target=consume,args=(requests,responses),daemon=True)
    thread.start()
    try:
        with TemporaryDirectory(prefix='two-queues-') as name:
            path = Path(name) / 'service.sqlite'
            with (closing(sqlite3.connect(path)) as writer,
                  closing(sqlite3.connect(Path(name) / 'owner.sqlite')) as owner):
                setup(writer,owner)
                with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True)) as reader:
                    yield from trial(writer,reader,owner,requests,responses)
    finally:
        requests.put(None)
        thread.join(timeout=10)
        require(not thread.is_alive(),'local receiver still running')


def main():
    parser = argparse.ArgumentParser()
    args = parser.add_mutually_exclusive_group(required=True)
    args.add_argument('--record',type=Path,metavar='NEW_FILE')
    args.add_argument('--verify',action='store_true')
    opt = parser.parse_args()
    if opt.record:
        require(not opt.record.exists(), 'file already exists')
        rows = list(run())
        require(len(rows) == 7680,'partial trial')
        with gzip.open(opt.record,'xb') as f:
            for row in rows:
                f.write(encode(row)+b'\n')
        print('rows', len(rows),'sha256',hashlib.sha256(opt.record.read_bytes()).hexdigest())
    else:
        with gzip.open(ARCHIVE,'rb') as f:
            for i,(current,line) in enumerate(zip(run(),f,strict=True),1):
                previous = json.loads(line)
                del previous['elapsed_ns'], current['elapsed_ns']
                require(encode(previous)==encode(current),f'row mismatch at {i}')
        require(i==7680,'incomplete archive')
        print('reproduced',i,'inputs and six answer sets per input, excluding old timings')


if __name__ == '__main__':
    main()
