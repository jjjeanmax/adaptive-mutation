"""Passive measurements over a local application queue. No raw records on disk."""
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from copy import copy
from hashlib import sha256
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import sys
import threading
from time import perf_counter_ns as clock

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from admission424b import Ticket
from capture403 import DATA, State, a, c, digest, records, require
from phase_request_anonymous import _fork

ARMS = ('ctrl','early','late','early_loss','late_loss')


def clone(source):
    # The 382 model supplies the original 364B cursor, with immutable prefixes.
    state = copy(source)
    state.cursor = copy(source.cursor)
    state.cursor._source = _fork(source.cursor._source)
    state.cursor._prefix = copy(source.cursor._prefix)
    return state


def snapshots(smoke):
    params = c.fit()
    graph = c.training()[0].freeze()
    pairs, pages, references = [], [], []
    count = matched = 0
    for rec, (_,key,lines) in enumerate(records()):
        count += 1
        queues = defaultdict(deque)
        for i,(path,*_) in enumerate(lines[0]):
            queues[path].append(i)
        selected = []
        prefix = True
        same = []
        for u,v in zip(*lines):
            same.append(prefix)
            prefix &= u == v
        for j,(path,op,_) in enumerate(lines[1]):
            if not queues[path]:
                continue
            i = queues[path].popleft()
            require(lines[0][i][1] == op)
            matched += 1
            keep = sha256(f'424b/{key}/{i}/{j}'.encode()).digest()[-1] % 32 == 0
            if op in 'HJR' or keep:
                selected.append((i,j,op,i==j and same[i]))
        if not selected:
            continue
        shift = sha256(('403/'+key).encode()).digest()[0]
        saved, expected = {}, {}
        for side,line in enumerate(lines):
            indices = {t[side] for t in selected}
            streams = [State(params,graph),State(params,graph)]
            for n,(_,op,code) in enumerate(line):
                if n in indices:
                    # Only immutable pre-request state, ordinal and visible operation.
                    saved[side,n] = tuple((clone(s),n,op) for s in streams)
                masks = tuple(s.issue(n,op)[1] for s in streams)
                if n in indices:
                    expected[side,n] = masks
                streams[0].returned(op,code)
                streams[1].returned(op,None if (n+shift)%32<4 else code)
        for i,j,op,eq in selected:
            pages.append((saved[0,i],saved[1,j]))
            references.append((expected[0,i],expected[1,j]))
            pairs.append((rec,i,j,op,eq))
        if smoke and len(pairs)>=32:
            return pairs[:32],pages[:32],references[:32]
    require(count==276 and matched==41295)
    return pairs,pages,references


def predictor(inbox):
    require(threading.current_thread() is not threading.main_thread())
    while (item:=inbox.get()) is not None:
        if isinstance(item,SimpleQueue):
            item.put(True)
            continue
        ticket, attempt, owner, context, result = item
        state,n,op = context
        mask = clone(state).issue(n,op)[1]
        ok = ticket.receive(attempt,owner,mask)
        result.append((mask,ok))


def database():
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.executescript("""
      PRAGMA temp_store=MEMORY;
      CREATE TABLE queue(id INTEGER PRIMARY KEY, rev INTEGER, recipient INTEGER, page INTEGER);
      CREATE TABLE pages(id INTEGER PRIMARY KEY, content BLOB);
      CREATE TABLE delivered(id INTEGER PRIMARY KEY, rev INTEGER, recipient INTEGER, content BLOB);
      CREATE TABLE ledger(id INTEGER, rev INTEGER, recipient INTEGER, size INTEGER);
      CREATE TRIGGER record AFTER INSERT ON delivered BEGIN
        INSERT INTO ledger VALUES(new.id,new.rev,new.recipient,length(new.content));
      END;
    """)
    db.execute('INSERT INTO pages VALUES(1,?)',(DATA,))
    return db


def exercise(batch, pages, arm, inbox, db):
    db.executescript('DELETE FROM delivered; DELETE FROM ledger;')
    bindings = []
    addresses = []
    directory = {}
    calls = []
    outcomes = [None]*len(batch)
    receipts = {}
    stats = Counter()
    early = arm.startswith('early')
    loss = int(arm.endswith('_loss'))

    def submit(k,v):
        ticket,attempt,owner,context = bindings[k][v]
        result = []
        calls.append((k,v,result))
        inbox.put((ticket,attempt,owner,context,result))

    # Application identities are opaque to the model. Revisions start at zero.
    expected = []
    for k,(pi,side,changes,origin,flip) in enumerate(batch):
        ticket = Ticket() if arm!='ctrl' else None
        owners = object(),object()
        versions = []
        bindings.append(versions)
        addresses.append((flip,1-flip))
        for side_key in (0,1):
            directory[k,addresses[k][side_key]] = owners[side_key]
        for v in range(changes+1):
            target = origin ^ (v%2)
            versions.append((ticket,object(),owners[target],pages[pi][target][loss]))
        if side>=0:
            require(side==target)
            expected.append((k,changes,addresses[k][target],len(DATA)))

    stamps = []
    for k,(_,side,changes,origin,_) in enumerate(batch):
        start = clock()
        for v,(ticket,attempt,owner,_) in enumerate(bindings[k]):
            db.execute('INSERT OR REPLACE INTO queue VALUES(?,?,?,1)',(k,v,addresses[k][origin^(v%2)]))
            accepted = clock()
            if ticket is not None:
                ticket.assign(attempt,owner)
                if early:
                    submit(k,v)
        stamps.append((start,accepted))
        if side<0:
            db.execute('DELETE FROM queue WHERE id=?',(k,))
            if ticket is not None:
                ticket.cancel()

    for _ in expected:
        begin = clock()
        (row,) = db.execute("""DELETE FROM queue WHERE id=(SELECT min(id) FROM queue)
                               RETURNING id,rev,recipient,page""").fetchall()
        fetched = clock()
        k,v,recipient,page = row
        side = addresses[k].index(recipient)
        ticket,attempt,registered,_ = bindings[k][v]
        owner = directory[k,recipient]
        require(owner is registered)
        require(batch[k][1:3]==(side,v) and page==1)
        if ticket is not None and not early:
            submit(k,v)
        message = ticket.take(attempt,owner) if ticket is not None else None
        taken = clock()
        read = clock()
        (content,), = db.execute('SELECT content FROM pages WHERE id=?',(page,)).fetchall()
        db.execute('INSERT INTO delivered VALUES(?,?,?,?)',(k,v,recipient,content))
        start,accepted = stamps[k]
        require(start<=accepted<=begin<=fetched<=taken<=read)
        mask,issued = message or (None,None)
        if message is not None:
            require(accepted<=issued<=taken)
        receipts[k] = (mask,issued)
        outcomes[k] = dict(accepted=accepted-start,begin=begin-start,fetched=fetched-start,
                           taken=taken-start,read=read-start,mask=mask,model=None,
                           published=issued-start if issued is not None else None)
    require(not db.execute('SELECT id FROM queue').fetchall())
    require(db.execute('SELECT * FROM ledger ORDER BY id').fetchall()==expected)
    require(db.execute('SELECT content FROM delivered').fetchall()==[(DATA,)]*len(expected))

    # No waiting for the estimator until ALL application reads and writes have finished.
    if arm!='ctrl':
        done = SimpleQueue()
        inbox.put(done)
        require(done.get(timeout=15))
    stats.update(assigned=len(batch),cancelled=len(batch)-len(expected),reads=len(expected))
    for k,v,result in calls:
        (_,side,changes,_,_) = batch[k]
        (mask,ok), = result
        if side<0 or v!=changes:
            category = 'cancel' if side<0 else 'replaced'
            stats[category+'_attempts']+=1
            stats[category+'_published_before_change']+=int(ok)
            if side<0:
                ticket,attempt,owner,_ = bindings[k][v]
                require(ticket.take(attempt,owner) is None)
        else:
            require(outcomes[k]['model'] is None)
            outcomes[k]['model'] = mask
            require((mask if ok else None)==receipts[k][0])
            stats['published'] += int(ok)
    return outcomes, stats, [(k,v,*result[0]) for k,v,result in calls]

def run(smoke):
    require(smoke or not any((HERE / f).exists() for f in ('seal424b.json','results424b.json')))
    pairs,pages,references = snapshots(smoke)
    print('Prepared',len(pairs), flush=True)
    rng = Random(42405)
    tasks = []
    for pi in range(len(pairs)):
        for side in (0,1,-1):
            changes = rng.randrange(3) if side>=0 else 0
            origin = (side ^ (changes%2)) if side>=0 else rng.randrange(2)
            tasks.append((pi,side,changes,origin,rng.randrange(2)))
    rng.shuffle(tasks)
    stats = {k:Counter() for k in ARMS}
    pieces, work = [], []
    db, inbox = database(),SimpleQueue()
    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(predictor,inbox)
        try:
            for n in range(0,len(tasks),32):
                batch = tasks[n:n+32]
                run_order = rng.sample(ARMS,5)
                controls = {}
                signatures = []
                for arm in run_order:
                    value,observed,audit = exercise(batch,pages,arm,inbox,db)
                    controls[arm] = value
                    stats[arm].update(observed)
                    for k,v,mask,_ in audit:
                        pi,_,_,origin,_ = batch[k]
                        require(references[pi][origin^(v%2)][int(arm.endswith('_loss'))]==mask)
                    signatures.append(digest(audit))
                rows = [(pi,side,changes,{arm:controls[arm][k] for arm in ARMS})
                        for k,(pi,side,changes,*_) in enumerate(batch)]
                work.extend(rows)
                pieces.append((run_order,signatures))
        finally:
            inbox.put(None)
            future.result(timeout=15)
            db.close()
    if smoke:
        print('Technical check only', stats)
        return
    def sums():
        return [digest(x) for x in (pairs,tasks,pieces,work,stats)]
    sealed = sums()
    seal = c.commit(sealed, dict(pairs=len(pairs),batches=len(pieces),version=sys.version.split()[0]),
                    'seal424b.json')
    from score424b import score
    scored = score(pairs,work)
    require(sums()==sealed)
    c.verify_or_write('results424b.json',dict(seal=seal,checks=stats,**scored))
    print('Scored',len(pairs))


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    run(sys.argv[1]=='--smoke')
