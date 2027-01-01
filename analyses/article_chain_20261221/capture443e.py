"""One local service, immutable operation receipts and no attack traffic."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path
import json
from queue import SimpleQueue, Empty
from random import SystemRandom
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture442b import setup, require, commit, digest, compatible
from capture443 import distribution
from phase_binding443e import Key, Receipt, check
from phase_ledger443d import amend

SCENARIOS = ('retire','content','after','routine')
DELIVERY = ('early','concurrent','late','lost','foreign','generation')
METHODS = ('old','guard','live','revision','codes')
LIMIT = 250_000_000


def registry(db, box, operation):
    owner, gen, op, live, rev = db.execute(
        'SELECT service,gen,op,live,revision FROM witness WHERE id=?', (operation,)).fetchone()
    box.put(Receipt(Key(owner, gen, op), bool(live), rev, now()))


def trial(model, db, pool, k, case, deliver, mode):
    # The independent registry snapshots version and identity on acceptance.
    db.execute('UPDATE service SET live=1, revision=1')
    key = Key('catalog', k, k)
    history = ()
    for _ in range(2):
        live, rev = db.execute('SELECT live, revision FROM service').fetchone()
        history += (('C', 200 if live and rev == 1 else 409),)
    retired = None
    if case == 'retire':
        db.execute('UPDATE service SET live=0, revision=2')
        retired = now()
    elif case == 'content':
        db.execute('UPDATE service SET revision=2')
    db.commit()
    start = now()
    with db:
        db.execute('INSERT INTO witness SELECT ?,?,?,?,live,revision FROM service',
                   (k, key.service, k, k))
        live, rev = db.execute('SELECT live, revision FROM service').fetchone()
        code = 200 if live and rev == 1 else 409
        # These are genuine unrelated witness rows and cannot authorize k.
        db.execute("INSERT INTO witness VALUES(?,'neighbor',?,?,1,1)", (k+1, k, k))
        db.execute("INSERT INTO witness VALUES(?,'catalog',?,?,1,1)", (k+2, k-1, k))
    stop = now()
    registered = now()
    flag = bool(deliver and retired is not None and compatible(
        'alpha', registered/1e9, 'alpha', retired/1e9, (stop-start)/1e6))
    if case == 'after':
        with db:
            db.execute('UPDATE service SET live=0, revision=2')
    current, = db.execute('SELECT revision FROM service').fetchone()
    box = SimpleQueue()
    future = None
    if mode == 'concurrent':
        future = pool.submit(registry, db, box, k)
    elif mode in ('early', 'foreign', 'generation'):
        registry(db, box, k + {'early':0,'foreign':1,'generation':2}[mode])
    masked = (*history, ('C',None))
    original = model.answer(masked, 'G', flag)
    full = model.answer((*history, ('C',code)), 'G', flag)
    try:
        witness = box.get_nowait()
    except Empty:
        witness = None
    readout = now()
    deadline = min(readout, start+LIMIT)
    bound = check(key, witness, start, deadline)
    revised = check(key, witness, start, deadline, current)
    masks = (original, amend(original, masked, 'G', flag, None),
             amend(original, masked, 'G', flag, bound),
             amend(original, masked, 'G', flag, revised), full)
    issued = now()
    read = now()
    db.execute('SELECT live, revision FROM service').fetchone()
    if future is not None:
        future.result()
    if mode == 'late':
        registry(db, box, k)
        require(check(key, box.get_nowait(), start, deadline) is None)
    if mode in ('foreign','generation','late','lost'):
        require(bound is None and revised is None)
    return dict(masks=masks, start=start, read=read, issued=issued, seen=readout,
                bound=bound, revised=revised, flag=flag)


def capture(model, repeats):
    db = sqlite3.connect(':memory:',check_same_thread=False)
    db.executescript('PRAGMA temp_store=MEMORY; CREATE TABLE service(live, revision);'
                     'INSERT INTO service VALUES(1,1);'
                     'CREATE TABLE witness(id INTEGER PRIMARY KEY,service,gen,op,live,revision);')
    blocks, pins = [], []
    rng = SystemRandom()
    k = 10
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(now).result()
            for _ in range(repeats):
                entries = []
                items = list(product(SCENARIOS, (True,False), DELIVERY))
                rng.shuffle(items)
                for case, deliver, mode in items:
                    r = trial(model, db, pool, k, case, deliver, mode)
                    k += 4
                    entries.append((case, deliver, mode, r))
                pins.append(digest([row for *_,row in entries]))
                blocks.append(entries)
    finally:
        db.close()
    return blocks, pins


def assess(blocks):
    counts, paths, modes = {}, {}, {}
    samples = defaultdict(list)
    for entries in blocks:
        for case, deliver, mode, r in entries:
            timely = r['issued'] < r['read'] and r['issued']-r['start'] <= LIMIT
            samples[mode].append(r['read']-r['start'])
            timing = modes.setdefault(mode, Counter())
            timing.update(n=1, on_time=int(timely), received=int(r['bound'] is not None),
                          active=int(r['bound'] is True), same_revision=int(r['revised'] is True))
            for method, mask in zip(METHODS, r['masks'], strict=True):
                for container, key in ((counts,case), (paths,case+'/'+mode)):
                    v = container.setdefault(key, {}).setdefault(method, Counter())
                    v.update(n=1, correct=int(mask==1), excluded=int(not mask&1),
                             timely_correct=int(mask==1 and timely))
    return dict(conditions=counts, by_delivery=paths, modes=modes,
                to_read_ns={k:distribution(v) for k,v in samples.items()})


def main():
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    live = sys.argv[1]=='--collect'
    target = HERE/'results443e.json'
    if live:
        require(not target.exists() and not (HERE/'seal443e.json').exists())
    model, _ = setup()
    blocks, pins = capture(model, 32 if live else 1)
    if live:
        seal = commit(pins, dict(operations=sum(map(len,blocks))), 'seal443e.json')
    result = assess(blocks)
    if live:
        result['seal'] = seal
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=1)
            f.write('\n')
        require(json.loads(target.read_bytes())==result)
    print(result['modes']['concurrent'])


if __name__ == '__main__':
    main()
