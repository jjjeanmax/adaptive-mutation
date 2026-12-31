"""Paired SQLite work queues. No live accounts, network, files or defense actions."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import statistics
import subprocess
import sys
import threading
import time
from time import perf_counter_ns as now
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / 'experiments/article2-attack-state-lab-v02')]
from phase_publication_origin import Key, Publication, Ledger, UNKNOWN, decide

# Information in the packet is the entire input to the classifier.
class Packet(NamedTuple):
    publication: Publication
    key: Key
    designation: int
    operation: int


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(x):
    return sha256(json.dumps(x, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def predict(p):
    book, key, alias, op = p
    ledger = Ledger()
    ledger.publish(book)
    forecast = ledger.accept(key, alias, op)
    opaque = decide(book, key, alias, None)
    # A naive model orders the aliases numerically instead of consulting provenance.
    first = 1 if alias == min(book.primary, book.reference) else 1 << op
    return (forecast, opaque, first)


class Channel:
    def __init__(self):
        self.queue = SimpleQueue()
        self.out = SimpleQueue()
        self.log = SimpleQueue()
        self.errors = SimpleQueue()
        self.threads = []

    def observe(self):
        try:
            while (envelope := self.queue.get()) is not None:
                ticket, packet = envelope
                received = now()
                result = predict(packet)
                self.out.put((ticket, packet, received, result))
        except BaseException as e:
            self.errors.put(e)
        finally:
            self.out.put(None)

    def consume(self):
        while (item := self.out.get()) is not None:
            delivered = now()
            self.log.put((*item, delivered))

    def __enter__(self):
        self.threads = [threading.Thread(target=f) for f in (self.observe, self.consume)]
        for t in self.threads:
            t.start()
        return self

    def __exit__(self, *exc):
        self.queue.put(None)
        for t in self.threads:
            t.join()
        if not self.errors.empty():
            raise self.errors.get()


def connect():
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.execute('pragma temp_store=memory')
    return db


def receiver():
    db = connect()
    db.executescript("""
        create table log(kind integer, value integer);
        create table descriptions(k integer primary key, v integer);
        create table sessions(k integer primary key, v integer);
        create table links(k integer primary key, v integer);
        create table transit(k integer primary key, v integer);
        create table copies(k integer primary key, v integer);
    """)
    for kind, table in enumerate(TABLES, 1):
        db.execute(f'create trigger record{kind} after insert on {table} begin '
                   f'insert into log values({kind},new.v); end')
    return db


TABLES = ('descriptions', 'sessions', 'links', 'transit', 'copies')


def workspace():
    db = connect()
    db.executescript("""
        create table resources(k integer primary key, payload integer);
        insert into resources values(25,193);
        create table aliases(channel integer primary key, token integer, object integer);
        create table orders(ticket integer primary key, tag integer);
        create table available(k integer primary key, minimum integer);
        insert into available values(25,190);
        create table areas(k integer primary key, payload integer);
        create table workload(n integer);
        create table taps(ticket integer, channel integer);
        create table reads(ticket integer, k integer, payload integer);
    """)
    db.executemany('insert into workload values(?)', ((i % 251,) for i in range(4096)))
    return db


def make(seed, op, source, shared):
    # The receiver and the queue length have no influence on these random choices.
    rng = Random(397000 + 20*seed + op)
    a, b = rng.sample(range(10000, 10000000), 2)
    if shared:
        b = a
    key = Key(7, 1, seed+1, 2)
    return Packet(Publication(key, a, b), key, (a, b)[source], op)


def execute(db, sink, packet, source, depth, serial, channel):
    book, key, alias, op = packet
    db.execute('delete from aliases')
    db.executemany('insert into aliases values(?,?,25)', enumerate(book[1:]))
    start = now()
    # Read a real published entry and collect an audit record on the publisher.
    db.execute('insert into taps select ?,channel from aliases where channel=?', (serial, source))
    db.execute('insert into orders select ?,token from aliases where channel=?',
               (serial, source))
    accepted = now()
    saved, = db.execute('select tag from orders where ticket=?', (serial,)).fetchone()
    event = Packet(book, key, saved, op)
    if channel is not None:
        channel.queue.put(((serial,0),event))
    (target,), = db.execute('select distinct object from aliases where token=?', (saved,))
    completed = 0
    for _ in range(depth):
        completed += db.execute('select sum(n) from workload').fetchone()[0]
    if channel is not None:
        channel.queue.put(((serial,1),event))
    before = now()
    # Same resource, same statement and same value for both recipients and all channels.
    payload, = db.execute('select payload from resources where k=?', (target,)).fetchone()
    db.execute('insert into reads values(?,?,?)', (serial, target, payload))
    if op == 1:  # index a public description by object number
        result = target
    elif op == 2:  # evaluate an eligibility request on synthetic numbers only
        result, = db.execute('select ?>=minimum from available where k=?',
                             (payload, target)).fetchone()
    elif op == 3:  # record an edge between source and referenced object
        result = target*1000 + payload
    elif op == 4:  # transfer a row to the receiving area
        db.execute('insert into areas values(?,?)', (serial,payload))
        result, = db.execute('select payload from areas where k=?', (serial,)).fetchone()
    else:
        result = payload
    sink.execute(f'insert into {TABLES[op-1]} values(?,?)', (serial, result))
    end = now()
    return start, accepted, before, end, completed


def journal(db, sinks):
    # Never used during prediction. Destination is determined by the database changed.
    taps = list(db.execute('select * from taps order by ticket'))
    reads = list(db.execute('select * from reads order by ticket'))
    receipts = []
    for owner, sink in enumerate(sinks):
        for kind, table in enumerate(TABLES, 1):
            receipts.extend((key, owner, kind, v) for key,v in sink.execute(f'select * from {table}'))
        logged = Counter(sink.execute('select * from log'))
        require(logged == Counter((kind,v) for _,i,kind,v in receipts if i==owner), 'trigger')
    return list(zip(taps, reads, sorted(receipts), strict=True))


def collect(count):
    plans = list(product(range(count), range(1,6), range(2), range(2), range(2), (0,1,8)))
    rng = Random(397131)
    rng.shuffle(plans)
    db = workspace()
    sinks = (receiver(), receiver())
    rows = []
    try:
        # Keep each workspace and sink active across alternating users.
        with Channel() as ch:
            for i, plan in enumerate(plans):
                seed, op, source, owner, shared, depth = plan
                p = make(seed, op, source, shared)
                states = [None, None]
                for active in rng.sample([0,1],2):
                    states[active] = execute(db, sinks[owner], p, source, depth, i*2+active,
                                             ch if active else None)
                rows.append((plan, p, states))
        effects = journal(db, sinks)
        result = []
        for i, (plan, packet, states) in enumerate(rows):
            envelope = [ch.log.get_nowait() for _ in range(2)]
            require([x[0] for x in envelope] == [(2*i+1,0),(2*i+1,1)], 'wrong ticket')
            stream = [x[1:] for x in envelope]
            require(all(x[0] == packet for x in stream), 'delivery sequence')
            result.append((plan, packet, states, stream, effects[2*i:2*i+2]))
        require(ch.log.empty() and len(effects) == 2*len(plans), 'count')
        return result
    finally:
        for connection in (db, *sinks):
            connection.close()


def perturbations(count):
    db = workspace()
    sinks = (receiver(), receiver())
    seq = []
    try:
        # Distinct controlled substitution, not a latency observation.
        for i, (seed, op, source, owner) in enumerate(product(
                range(count), range(1,6), range(2), range(2))):
            p = make(seed, op, source, False)
            pub, key, alias, _ = p
            ledger = Ledger()
            old = key._replace(attempt=1)
            ledger.publish(pub._replace(key=old))
            ledger.accept(old, alias, op)
            ledger.cancel(old)
            cancelled = ledger.current(old)
            ledger.publish(pub)
            current = ledger.accept(key, alias, op)
            late = ledger.accept(old, alias, op)
            fresh = ledger.current(key)
            ledger.accept(key, alias, op)
            repeated = ledger.current(key)
            renewed = key._replace(generation=key.generation+1, attempt=1)
            ledger.publish(pub._replace(key=renewed))
            ledger.accept(renewed, alias, op)
            previous = ledger.current(key)
            missing = decide(pub._replace(primary=None), key, alias, op)
            unlinked = decide(pub, None, alias, op)
            # The next attempt really consumes the other publication.
            p2 = make(seed, op, 1-source, False)
            execute(db, sinks[owner], p2, 1-source, 0, i, None)
            changed = decide(pub, key, p2.designation, op)
            seq.append((op, owner, source, (cancelled, late, repeated, previous,
                         missing, unlinked), current, fresh, changed))
        return list(zip(seq, journal(db, sinks), strict=True))
    finally:
        for connection in (db, *sinks):
            connection.close()


def score(rows, extra, count=12):
    by = defaultdict(Counter)
    timing = defaultdict(list)
    twins = {}
    equal = {}
    require(len(rows) == 120*count and len(extra) == 20*count, 'matrix')
    for i, (plan, packet, states, stream, effects) in enumerate(rows):
        seed, op, src, dest, shared, depth = plan
        ref = (25, 1, 25193, 193, 193)[op-1]
        for j, (tap, read, receipt) in enumerate(effects):
            ix = 2*i+j
            require(tap == (ix, src) and read == (ix,25,193), 'source')
            require(receipt == (ix, dest, op, ref), 'receipt')
        _, side, kind, v = effects[1][-1]
        actual = kind if side else 0
        source = effects[1][0][1]
        partner = (seed, op, src, shared, depth)
        twins.setdefault(partner, []).append((packet, side))
        equal.setdefault((seed, op, src, dest, depth), []).append((shared, kind, v, side))
        c, a, r, ce, cw = states[0]
        s, b, t, e, aw = states[1]
        require(s <= b <= t <= e and c <= a <= r <= ce, 'time order')
        require(cw == aw == depth*sum(k % 251 for k in range(4096)), 'queue work')
        require(stream[0][2] == stream[1][2], 'forecast stability')
        publication = 'same' if shared else 'distinct'
        alignment = 'matched' if source == side else 'crossed'
        for stage, event in zip(('intake','read'), stream, strict=True):
            sent, received, (d, opaque, first), at = event
            require(sent == packet and b <= received <= at, 'arrival')
            require(not (d.automatic_defender_action_authorized or
                         opaque.automatic_defender_action_authorized), 'automatic')
            origin_right = d.origin == 1 << source
            origin_error = not d.origin & (1 << source)
            own = at < min(t, e, b+250000000)
            strict = own and at-b < r-a and at-s < r-c
            for suffix in ('all', str(depth), 'q'+str(actual), alignment,
                           f'{depth}/q{actual}', f'{depth}/{alignment}'):
                group = f'{publication}/{stage}/{suffix}'
                by[group+'/origin'].update(n=1, correct=int(origin_right),
                    excluded=int(origin_error), ambiguous=int(d.origin==3),
                    delivered=int(strict), own=int(own), timely=int(origin_right and strict))
                for label, mask in (('assumed',d.assumed), ('guard',d.possible),
                        ('opaque',opaque.assumed), ('numeric',first),
                        ('forced',1<<op), ('no_source',1|(1<<op))):
                    right = mask == 1 << actual
                    excluded = not mask & (1 << actual)
                    by[group+'/'+label].update(n=1, correct=int(right), excluded=int(excluded),
                        ambiguous=int(not right and not excluded), own=int(own and right),
                        timely=int(strict and right))
            for metric, value in (('receipt',at-b), ('input',received-b),
                                  ('control',r-a), ('own',t-b), ('end',e-b),
                                  ('delivery',at-received), ('margin',min(t-at,r-a-at+b,r-c-at+s))):
                timing[f'{publication}/{stage}/{depth}/{metric}'].append(value)
    require(len(twins)==len(equal)==60*count, 'paired groups')
    for pair in twins.values():
        require(len(pair)==2 and pair[0][0]==pair[1][0] and pair[0][1]!=pair[1][1],
                'recipient pair differs in input')
    for pair in equal.values():
        require(len(pair)==2 and pair[0][0]!=pair[1][0] and pair[0][1:]==pair[1][1:],
                'publication pair differs in effect')
    faults = Counter()
    for i, (item, (tap, read, receipt)) in enumerate(extra):
        op, owner, original, negatives, stored, reissued, replacement = item
        require(len(negatives)==6 and all(x==UNKNOWN for x in negatives), 'stale context')
        require(stored==reissued and stored.origin==1<<original, 'old delivery')
        require(tap==(i,1-original) and read==(i,25,193) and
                receipt==(i,owner,op,(25,1,25193,193,193)[op-1]), 'replacement')
        actual = op if owner else 0
        faults.update(n=1, withdrawn_or_missing=len(negatives), kept_after_late=1,
            hidden_source_error=int(stored.origin!=1<<tap[1]),
            visible_source_error=int(replacement.origin!=1<<tap[1]),
            hidden_phase_error=int(not stored.assumed & (1<<actual)),
            visible_phase_error=int(not replacement.assumed & (1<<actual)),
            guard_error=int(not stored.possible & (1<<actual)))
    stats = {k:dict(n=len(v), median=statistics.median(v),
             p95=sorted(v)[(95*len(v)+99)//100-1]) for k,v in timing.items()}
    return dict(by=by, timing_ns=stats, faults=faults, twins=len(twins), pairs=len(equal))


def main():
    if sys.argv[1:] == ['--smoke']:
        rows = collect(1)
        require(score(rows,perturbations(1),1)['twins']==60, 'smoke')
        return
    require(not sys.argv[1:] and sys.version_info[:2]==(3,12), 'command')
    seal_file = HERE/'seal397.json'
    target = HERE/'results397.json'
    require(not seal_file.exists() and not target.exists(), 'existing results')
    code = subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip()
    rows = collect(12)
    extra = perturbations(12)
    seal = dict(program=code, pairs=len(rows), observations=digest((rows,extra)),
                forecasts=digest([[x[2] for x in row[3]] for row in rows]),
                effects=digest([row[4] for row in rows]), control=digest(extra))
    print(json.dumps(seal),flush=True)
    for _ in range(1800):
        if seal_file.exists():
            prior=subprocess.run(['git','show','HEAD:./seal397.json'],cwd=HERE,capture_output=True)
            if prior.returncode==0 and json.loads(prior.stdout)==seal:
                break
        time.sleep(1)
    else:
        raise TimeoutError('no matching seal')
    require(digest((rows,extra))==seal['observations'], 'changed')
    result=score(rows,extra)
    require(digest((rows,extra))==seal['observations'], 'mutated')
    with target.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=1)
        f.write('\n')
    print('scored', len(rows),flush=True)


if __name__ == '__main__':
    main()
