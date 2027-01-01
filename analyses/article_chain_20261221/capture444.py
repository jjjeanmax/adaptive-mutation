"""An isolated in-memory service with a receipt in the preceding reply."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from itertools import product
import json
from pathlib import Path
from queue import Empty, SimpleQueue
from random import SystemRandom
import sqlite3
import sys
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture442b import setup, require, commit, digest
from capture443 import distribution
from phase_binding443e import Key, Receipt
from phase_reply444 import Envelope, NextLookup


HISTORIES = ('CCC','DGC')
MODES = ('control','parallel','attached','lost','foreign','missing_revision')
STATES = ('stable','before','after','content')
TASKS = ('routine','inventory','restart')
LIMIT = 250_000_000


def previous(db, ident, history, state, mode):
    # No elapsed time, task role, actual continuation or schedule is sent.
    with db:
        db.execute('INSERT INTO directory VALUES(?,1,1)',(ident,))
        queries = {'C':'SELECT active FROM directory WHERE id=?',
                   'G':'SELECT revision FROM directory WHERE id=?',
                   'D':'SELECT active AND revision FROM directory WHERE id=?'}
        for op in history[:2]:
            require(db.execute(queries[op],(ident,)).fetchone()==(1,))
        if state=='before':
            db.execute('UPDATE directory SET active=0, revision=2 WHERE id=?',(ident,))
        start = now()
        live,rev = db.execute('SELECT active,revision FROM directory WHERE id=?',
                              (ident,)).fetchone()
        code = 200 if live else 409
        request = (ident, 'directory', ident, 3, bool(live), rev, now())
        if mode=='foreign':
            # Substitute a neighboring task with a valid record.
            db.execute('INSERT INTO directory VALUES(?,1,1)',(ident+2,))
            alternate = db.execute('SELECT id,active,revision FROM directory WHERE id=?',
                                   (ident+2,)).fetchone()
            reply = (alternate[0], 'directory', ident, 3, bool(alternate[1]), alternate[2], now())
        else:
            reply = request
    attached = mode in ('attached','foreign','missing_revision')
    with db:
        db.execute('INSERT INTO snapshot VALUES(?,?,?)',(ident,live,rev))
    return json.dumps((code, start, live==0, rev, reply if attached else None)).encode()


def decode(payload):
    if payload is None:
        return None
    task, svc, gen, op, active, rev, created = payload
    return Envelope(task,Receipt(Key(svc,gen,op),active,rev,created))


def poll(db, box, ident):
    # A separate query, issued only after the next lookup is requested.
    live,rev = db.execute('SELECT active,revision FROM snapshot WHERE id=?',(ident,)).fetchone()
    box.put(json.dumps((ident,'directory',ident,3,bool(live),rev,now())).encode())


def read(db, task, ident, value, started):
    # Decision delivery is timestamped in the consumer before the SELECT.
    accepted = now()
    mask, confirmation = value
    require(mask is None or type(mask) is int and 1<=mask<=63)
    read_at = now()
    require(read_at >= accepted >= started)
    record = db.execute('SELECT active,revision FROM directory WHERE id=?',(ident,)).fetchone()
    return accepted, read_at, mask, confirmation, (task, *record)


def trial(db, service, pool, executor, model, ident, h, pause, state, task, mode):
    task_id = ident
    matcher = NextLookup(model)
    matcher.begin(task_id)
    payload = service.submit(previous, db, ident, h, state, mode).result()
    returned = now()
    code, start, flag, revision, row = json.loads(payload)
    key = Key('directory',ident,3)
    masked = tuple((op,200) for op in h[:2])+(('C',None),)
    receipt = decode(row)
    if mode!='control':
        matcher.completed(task_id,masked,flag,key,start,returned,receipt)
    revoked = None
    if task=='restart':
        matcher.end(task_id)
        revoked = now()
        require(not matcher.active and matcher.envelope is None and not matcher.history)
    if state in ('after','content'):
        with db:
            db.execute('UPDATE directory SET active=?,revision=2 WHERE id=?',
                       (state=='content',ident))
        revision = 2
    if mode=='missing_revision':
        revision = None
    return (ident,h,pause,state,task,mode,returned,matcher,key,flag,code,start,masked,
            revision,revoked,receipt)


def consume(db, service, pool, executor, model, entry):
    (ident,h,pause,state,task,mode,returned,matcher,key,flag,code,start,masked,
     revision,revoked,receipt) = entry
    start_use = now()
    task_id = ident
    if task=='restart':
        task_id += 1
        matcher.begin(task_id)
    pending = None
    if mode=='parallel':
        box = SimpleQueue()
        pending = pool.submit(poll,db,box,ident)
        try:
            envelope = decode(json.loads(box.get_nowait()))
        except Empty:
            envelope = None
        if envelope and task_id==ident:
            matcher.attach(task_id,envelope,now())
    value = matcher.issue(task_id, revision) if mode!='control' else (None,None)
    sent = now()
    received, read_at, mask, confirmed, observed = executor.submit(
        read,db,task_id,ident,value,start_use).result()
    if pending:
        pending.result()
    require(mask==value[0] and received>=sent and returned>=start)
    matcher.end(task_id)
    # The sink is selected after reading and cannot supply a model feature.
    with db:
        if task=='inventory':
            db.execute('INSERT INTO inventory VALUES(?,?,?)', observed)
        else:
            db.execute('INSERT INTO cache VALUES(?,?,?)', observed)
    actual, = db.execute('SELECT sink FROM receipts WHERE id=?',(task_id,)).fetchone()
    # Full-code reference, no claim of an independently timed issue.
    prior = () if task=='restart' else masked[:-1]+(('C',code),)
    full = model.answer(prior,'G',task!='restart' and flag)
    from phase_ledger443d import amend
    full = amend(full,prior,'G',task!='restart' and flag,confirmed)
    return dict(h=h, pause=pause, state=state, mode=mode, start=start_use,
                sent=sent, accepted=received, read=read_at, returned=returned,
                live=confirmed, mask=mask, full=full, revoked=revoked,
                attached=receipt is not None), (task,actual)


def capture(model, blocks):
    db = sqlite3.connect(':memory:',check_same_thread=False,cached_statements=0)
    db.executescript("""
    PRAGMA temp_store=MEMORY;
    CREATE TABLE snapshot(id INTEGER PRIMARY KEY,active INTEGER,revision INTEGER);
    CREATE TABLE directory(id INTEGER PRIMARY KEY,active INTEGER,revision INTEGER);
    CREATE TABLE inventory(id INTEGER PRIMARY KEY,active INTEGER,revision INTEGER);
    CREATE TABLE cache(id INTEGER PRIMARY KEY,active INTEGER,revision INTEGER);
    CREATE TABLE receipts(id INTEGER PRIMARY KEY,sink TEXT);
    CREATE TRIGGER record_use AFTER INSERT ON cache BEGIN
        INSERT INTO receipts VALUES(NEW.id,'cache');
    END;
    CREATE TRIGGER record_map AFTER INSERT ON inventory BEGIN
        INSERT INTO receipts VALUES(NEW.id,'map');
    END;
    """)
    results, pins = [],[]
    rng = SystemRandom()
    ident = 1
    try:
        with (ThreadPoolExecutor(1) as service, ThreadPoolExecutor(1) as pool,
              ThreadPoolExecutor(1) as executor):
            args = db, service, pool, executor, model
            for thread in service,pool,executor:
                thread.submit(now).result()
            for _ in range(blocks):
                options = list(product(HISTORIES,(False,True),STATES,TASKS,MODES))
                rng.shuffle(options)
                observations, waiting = [],[]
                for case in options:
                    entry = trial(*args,ident,*case)
                    ident += 4
                    if case[1]:
                        waiting.append(entry)
                    else:
                        observations.append(consume(*args,entry))
                for entry in waiting:
                    delay = (entry[6]+280_000_000-now())/1e9
                    if delay>0:
                        time.sleep(delay)
                    observations.append(consume(*args,entry))
                pins.append(digest([x for x,_ in observations]))
                results.append(observations)
    finally:
        db.close()
    return results,pins


def assess(results):
    groups = {}
    raw = defaultdict(list)
    status = Counter()
    for block in results:
        times, labels = {}, {}
        for r, (use, actual) in block:
            k = r['h'],r['pause'],r['state'],use
            truth = 2 if actual=='map' else 1
            require((use=='inventory')==(truth==2))
            mode = r['mode']
            seen = r['live'] is not None
            mask = r['mask']
            gap = r['start']-r['returned']
            latency = r['accepted']-r['start']
            reserve = r['read']-r['accepted']
            if r['pause']:
                require(gap>=LIMIT)
            status['long_observed'] += int(gap>=LIMIT)
            status['long_planned'] += int(r['pause'])
            status['runs'] += 1
            if r['revoked'] is not None:
                raw['clear'].append(r['revoked']-r['returned'])
                require(use=='restart' and not seen)
            require(seen == (mode=='attached' and use!='restart') if mode!='parallel' else True)
            if seen:
                require(r['live']==(r['state']=='stable'))
            timing = latency<=LIMIT and reserve>0
            elapsed = r['read']-r['start']
            raw[mode+'_read'].append(elapsed)
            times[k,mode] = elapsed
            if mode=='control':
                continue
            labels[k,mode] = mask
            valid = timing and mask==truth
            v = dict(n=1, receipt=int(seen), live=int(r['live'] is True),
                     h=int(mask==truth), e=int(not mask & truth),
                     correct_before_read=int(valid),
                     correct_from_return=int(valid and r['accepted']-r['returned']<=LIMIT),
                     tied=int(reserve==0), by_250=int(latency<=LIMIT),
                     full_h=int(r['full']==truth),full_e=int(not r['full'] & truth))
            raw[mode+'_reserve'].append(reserve)
            raw[mode+'_delivery'].append(latency)
            for name in ('all',use,r['h']+'/'+use,r['h']+'/'+use+'/'+r['state'],
                         ('long' if r['pause'] else 'short')+'/'+use):
                groups.setdefault(mode,{}).setdefault(name,Counter()).update(v)
        require(len(times)==len(HISTORIES)*2*len(STATES)*len(TASKS)*len(MODES))
        for (k,mode),v in times.items():
            if mode!='control':
                raw[mode+'_minus_control'].append(v-times[k,'control'])
        for (h,pause,state,use),mode in labels:
            if use!='inventory':
                continue
            left = labels[(h,pause,state,'routine'),mode]
            right = labels[(h,pause,state,'inventory'),mode]
            status[mode+'_same'] += int(left==right)
            status[mode+'_both'] += int(left==1 and right==2)
    return dict(checks=status, by_mode=groups, timing_ns={k:distribution(v) for k,v in raw.items()})


def main():
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    live = sys.argv[1]=='--collect'
    target = HERE/'results444.json'
    if live:
        require(not target.exists() and not (HERE/'seal444.json').exists())
    model, _ = setup()
    blocks, pins = capture(model, 12 if live else 1)
    if live:
        seal = commit(pins, dict(operations=sum(map(len,blocks))), 'seal444.json')
    result = assess(blocks)
    if live:
        result['seal'] = seal
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=1)
            f.write('\n')
        require(json.loads(target.read_bytes())==result)
    print(result['checks'])


if __name__ == '__main__':
    main()
