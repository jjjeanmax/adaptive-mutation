"""Paired benign reload. A local executor, an SQL scheduler and in-memory receipts."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from itertools import combinations, product
import json
from pathlib import Path
from random import Random
from secrets import randbits
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture442b import compatible, setup, require, commit, digest
from phase_allocation443 import Snapshot, Slot, uses, UNKNOWN

ARMS = ('control', 'parallel', 'prepare')
LIMIT = 250_000_000
DDL = """
PRAGMA temp_store=MEMORY;
CREATE TABLE current_service(instance TEXT PRIMARY KEY, endpoint TEXT);
CREATE TABLE duty(src INTEGER, sink INTEGER, PRIMARY KEY(src,sink));
CREATE TABLE receiver(sink INTEGER PRIMARY KEY, map_sink INTEGER);
CREATE TABLE outputs(src INTEGER PRIMARY KEY, sink INTEGER UNIQUE, endpoint TEXT);
CREATE TABLE receipt(src INTEGER PRIMARY KEY, sink INTEGER UNIQUE, mapped INTEGER, value TEXT);
CREATE TABLE ended(id INTEGER PRIMARY KEY, stamp INTEGER);
CREATE TRIGGER record_use AFTER INSERT ON outputs BEGIN
 INSERT INTO receipt SELECT NEW.src, NEW.sink, map_sink, NEW.endpoint
 FROM receiver WHERE sink=NEW.sink;
END;
"""
# The service applies its own relational constraints. It does not import
# the allocation routine or inspect the prediction to choose a destination.
PLAN = """
SELECT a.sink,b.sink,c.sink,d.sink
FROM duty a, duty b, duty c, duty d
WHERE a.src=0 AND b.src=1 AND c.src=2 AND d.src=3
 AND a.sink NOT IN (b.sink,c.sink,d.sink)
 AND b.sink NOT IN (c.sink,d.sink) AND c.sink<>d.sink
ORDER BY CASE ? WHEN 0 THEN a.sink WHEN 1 THEN b.sink
               WHEN 2 THEN c.sink ELSE d.sink END {order},
         a.sink,b.sink,c.sink,d.sink LIMIT 1
"""


def cases(rng, repetitions):
    two = list(combinations(range(4), 2))
    graphs = [v for v in product([(0, 1)], two, two, [(i,) for i in range(4)])
              if [sum(k in row for row in v) for k in range(4)] == [2, 2, 2, 1]]
    require(len(graphs) == 12)
    out = []
    for _ in range(repetitions):
        src, sink = (rng.sample(range(4), 4) for _ in range(2))
        for g in graphs:
            edges = tuple(sorted((src[i], sink[j]) for i, row in enumerate(g) for j in row))
            for order in ('ASC', 'DESC'):
                out.append((edges, src[0], sink[0], order))
    rng.shuffle(out)
    return out


def prepare(db, edges, map_sink):
    with db:
        for name in ('current_service', 'receiver', 'duty', 'outputs', 'receipt'):
            db.execute('DELETE FROM ' + name)
        db.execute("INSERT INTO current_service VALUES('alpha', 'local-1')")
        db.executemany("INSERT INTO duty VALUES(?,?)", edges)
        db.executemany("INSERT INTO receiver VALUES(?,?)", [(i, i == map_sink) for i in range(4)])
    def catalog():
        row = db.execute("SELECT endpoint FROM current_service WHERE instance='alpha'").fetchone()
        return 200 if row else 409
    first = (catalog(), catalog())
    with db:
        db.execute("UPDATE current_service SET instance='beta', endpoint='local-2'")
    notice = now()
    start = now()
    last = catalog()
    finish = now()
    registered = now()
    require(first == (200, 200) and last == 409)
    usable = compatible('alpha', registered/1e9, 'alpha', notice/1e9, (finish-start)/1e6)
    return tuple(('C', i) for i in (*first, last)), usable


def read_snapshot(db, generation):
    rows = [set() for _ in range(4)]
    for src, sink in db.execute('SELECT src, sink FROM duty'):
        rows[src].add(sink)
    roles = tuple(1 << t for t, in db.execute('SELECT map_sink FROM receiver ORDER BY sink'))
    return Snapshot(generation, 7, tuple(map(frozenset, rows)), roles)


def execute(db, slot, generation, focus, order):
    item, use_time = slot.peek(generation)
    value, = db.execute("SELECT endpoint FROM current_service").fetchone()
    allocation = db.execute(PLAN.format(order=order), (focus,)).fetchone()
    require(allocation is not None)
    with db:
        db.executemany('INSERT INTO outputs VALUES(?,?,?)',
                       [(i, target, value) for i, target in enumerate(allocation)])
        db.execute('INSERT INTO ended VALUES(?,clock_ns())', (generation,))
    closed = now()
    require(slot.end(generation))
    cleared = now()
    return item, use_time, closed, cleared


def trial(db, slot, pool, generation, arm, case, model):
    edges, focus, map_sink, order = case
    history, compatible_notice = prepare(db, edges, map_sink)
    before = now()
    slot.begin(generation)
    snapshot = read_snapshot(db, generation)

    def estimate():
        mask = uses(snapshot, generation, focus)
        accepted = slot.publish(generation, mask)
        return mask, accepted

    prediction = None
    if arm == 'prepare':
        prediction = estimate()
    work = pool.submit(execute, db, slot, generation, focus, order)
    if arm == 'parallel':
        prediction = estimate()
    item, use_time, closed, cleared = work.result()
    require(slot.peek(generation)[0] is None)
    require(not slot.publish(generation, 2))
    require(slot.peek(generation)[0] is None)
    stamp, = db.execute('SELECT stamp FROM ended WHERE id=?', (generation,)).fetchone()
    require(before <= use_time <= stamp <= closed <= cleared)
    if item is not None:
        require(before <= item[1] <= use_time and prediction == (item[0], True))
    if arm == 'control':
        require(item is None)
    # Delayed old work must not touch the live stream on the next generation.
    slot.begin(generation+1)
    require(not slot.publish(generation, 2) and not slot.end(generation))
    require(slot.peek(generation+1)[0] is None and slot.end(generation+1))
    # Offline, matched replay of alternatives from the pre-read fields only.
    old = model.answer(history, 'G', compatible_notice)
    hidden = model.answer(history[:-1]+(('C', None),), 'G', compatible_notice)
    own = 0
    for j in snapshot.rows[focus]:
        own |= snapshot.types[j]
    partial = list(snapshot.rows)
    partial[focus] = frozenset([min(partial[focus])])
    masks = dict(prior=old, prior_hidden=hidden, own=own, missing=uses(None, generation, focus),
                 notice_supported=model.answer(history, 'G', True),
                 notice_absent=model.answer(history, 'G', False),
                 lost=uses(replace(snapshot, rows=tuple(partial)), generation, focus),
                 stale=uses(snapshot, generation+1, focus), full=uses(snapshot, generation, focus))
    if prediction is not None:
        require(prediction[0] == masks['full'])
    report = dict(arm=arm, masks=masks, compatible=compatible_notice, item=item, issue=prediction,
                  start=before, read=use_time, stamp=stamp, close=closed, cleared=cleared)
    receipts = tuple(db.execute('SELECT src,sink,mapped,value FROM receipt ORDER BY src'))
    return report, receipts


def capture(repetitions, rng, model):
    db = sqlite3.connect(':memory:', check_same_thread=False)
    slot = Slot()
    results, pins = [], []
    generation = 1
    try:
        db.create_function('clock_ns', 0, now)
        db.executescript(DDL)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(now).result()
            for case in cases(rng, repetitions):
                entries, truths = {}, []
                for arm in rng.sample(ARMS, 3):
                    report, rows = trial(db, slot, pool, generation, arm, case, model)
                    generation += 2
                    entries[arm] = report
                    truths.append(rows)
                pins.append(digest([case[:3], list(entries.values())]))
                results.append((case, entries, truths))
    finally:
        db.close()
    return results, pins


def distribution(values):
    seq = sorted(values)
    def at(p):
        return seq[max(0, (len(seq)*p+99)//100-1)]
    return dict(n=len(seq), minimum=seq[0], median=at(50), p95=at(95), maximum=seq[-1])


def assess(results):
    by_class, ordinary = {}, {}
    observations = defaultdict(Counter)
    matches = Counter()
    timings = defaultdict(list)
    prior_by_notice = {}
    status = Counter()

    def add(container, key, method, mask, truth, timely):
        count = container.setdefault(key, {}).setdefault(method, Counter())
        count.update(n=1, correct=int(mask == truth), excluded=int(not truth & mask),
                     timely_correct=int(mask == truth and timely))

    for (edges, focus, map_sink, order), entries, truths in results:
        receipt = truths[0]
        require(all(r == receipt for r in truths))
        require(len(receipt) == len(set(r[1] for r in receipt)) == 4)
        for i, (src, sink, mapped, value) in enumerate(receipt):
            require(i == src and (src, sink) in edges)
            require(mapped == (sink == map_sink) and value == 'local-2')
        truth = 1 << receipt[focus][2]
        role = {1:'recovery', 2:'inventory'}[truth]
        observations[edges, focus, map_sink][truth] += 1
        matches[edges, focus, map_sink] |= truth
        ref = entries['control']
        elapsed = ref['read'] - ref['start']
        status['blocks'] += 1
        for arm, rec in entries.items():
            status['trials'] += 1
            status['usable_notice'] += int(rec['compatible'])
            lead = rec['read'] - rec['start']
            revoke = rec['cleared'] - rec['stamp']
            status['cleared_by_250ms'] += int(revoke <= LIMIT)
            timings[arm+'_to_read'].append(lead)
            timings['finish_record_to_clear'].append(revoke)
            timings['committed_to_clear'].append(rec['cleared']-rec['close'])
            if arm == 'control':
                continue
            timings[arm+'_minus_control'].append(lead - elapsed)
            status[arm+'_read_by_250ms'] += int(lead <= LIMIT)
            if rec['item'] is not None:
                mask, issued = rec['item']
                status[arm+'_present'] += 1
                timings[arm+'_to_issue'].append(issued-rec['start'])
                timings[arm+'_reserve'].append(rec['read']-issued)
                timely = issued < rec['read'] and issued-rec['start'] <= LIMIT
                status[arm+'_on_time'] += int(timely)
            else:
                mask, timely = UNKNOWN, False
            add(by_class, role, arm, mask, truth, timely)
            add(ordinary, 'all', arm, mask, 1, timely)
        subkey = role + ('_notice' if ref['compatible'] else '_no_notice')
        add(prior_by_notice, subkey, 'prior', ref['masks']['prior'], truth, False)
        for key, mask in ref['masks'].items():
            add(by_class, role, key, mask, truth, False)
            add(ordinary, 'all', key, mask, 1, False)
    for (edges, focus, map_sink, _), entries, _ in results:
        require(matches[edges, focus, map_sink] == entries['control']['masks']['full'])
    for container in by_class, ordinary, prior_by_notice:
        for methods in container.values():
            for method, row in methods.items():
                if method not in ('parallel', 'prepare'):
                    del row['timely_correct']
    n = len(results)
    pairs = sum(min(c[1], c[2]) for c in observations.values())
    require(pairs * 6 == n)
    status.update(conflicting_pairs=pairs, maximum_single_choice=n-pairs,
                  maximum_exact_with_exclusion_budget=n-2*pairs+2*(n//40),
                  late_idle_rejected=status['trials'], late_next_rejected=status['trials'])
    return dict(checks=status, uses=by_class, all_benign=ordinary, prior_by_notice=prior_by_notice,
                timing_ns={k:distribution(v) for k,v in timings.items()})


def main():
    require(sys.argv[1:] in (['--collect'], ['--smoke']))
    live = sys.argv[1] == '--collect'
    target = HERE/'results443.json'
    if live:
        require(not target.exists() and not (HERE/'seal443.json').exists())
    model, _ = setup()
    results, pins = capture(16 if live else 1, Random(randbits(128)), model)
    if live:
        seal = commit(pins, dict(python=sys.version.split()[0], sqlite=sqlite3.sqlite_version),
                      'seal443.json')
    doc = assess(results)
    if live:
        doc['seal'] = seal
        with target.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, indent=2)
            f.write('\n')
        require(json.loads(target.read_bytes()) == doc)
    print(doc['checks'])


if __name__ == '__main__':
    main()
