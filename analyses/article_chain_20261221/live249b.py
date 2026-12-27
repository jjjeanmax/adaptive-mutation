"""249B. Replay 249 outputs through two connections to an ephemeral numeric DB."""
from contextlib import closing
import json
from pathlib import Path
import random
import sqlite3
import sys
import tempfile
from time import perf_counter_ns as tick

from live248 import read,save,digest,pack,LAB,HERE
import live249 as x
from live249 import check,MODES
import phase_request_revision_store as m

LOCK = HERE/'pins249b.json'
OUT = HERE/'records249b.zb64'
CASES = ('none','unrelated','rollback','locked','common',
         'restore0','restore1','recreate0','recreate1','change0','change1')
DATA = 'INSERT INTO assignment VALUES(?,11,12,1,1)'


def pins():
    paths = (HERE/'PLAN249B.md',Path(__file__),Path(m.__file__),x.OUT,HERE/'records249.sha256',
             HERE/'live248.py',HERE/'live249.py')
    return {f.name:digest(f) for f in paths}


def schedule(data,probe=False):
    items = []
    for i in range(12):
        for mode in MODES:
            for rev in range(2):
                block = data['records'][f'{i}/{mode}/{rev}/4096/scoped'][0]
                for g,(_,_,rows) in enumerate(block):
                    if len(rows)==2 and {r[0] for r in rows}=={0,1}:
                        pairs = tuple((r[0],(r[1],r[2]),r[4]) for r in rows)
                        for case in range(len(CASES)):
                            items.append((i,MODES.index(mode),rev,g,case,pairs))
    check(len(items)==553*44)
    random.Random(2492803).shuffle(items)
    return items[:80] if probe else items


def make_change(db,case):
    if case=='none':
        return
    db.execute('BEGIN IMMEDIATE')
    if case=='locked':
        return
    if case=='rollback':
        db.execute('UPDATE assignment SET plan=17')
        db.rollback()
        return
    if case=='common':
        k = 3
    elif case=='unrelated':
        k = 4
    else:
        k = int(case[-1])+1
    if case.startswith('recreate'):
        db.execute('DELETE FROM assignment WHERE id=?',(k,))
        db.execute(DATA,(k,))
    else:
        db.execute('UPDATE assignment SET plan=13 WHERE id=?',(k,))
        if case.startswith('restore') or case=='common':
            db.execute('UPDATE assignment SET plan=12 WHERE id=?',(k,))
    db.commit()


def experiment(write,readout,store,idx,job):
    i,mode,rev,group,case,pairs = job
    write.execute('UPDATE assignment SET plan=12 WHERE plan!=12')
    anchor = write.execute('SELECT max(seq) FROM changes').fetchone()[0]
    tickets = []
    for side,mask,life in pairs:
        key = m.Key(i+1,side+1,1,idx,3)
        ticket = store.begin(key,life)
        check(ticket is not None and ticket.global_seq==anchor)
        check(store.issue(ticket,key,mask))
        tickets.append(ticket)
    make_change(write,CASES[case])
    results = [None,None]
    for j in ((1,0) if rev else (0,1)):
        ticket = tickets[j]
        start = ticket.start
        out = store.consume(ticket,ticket.key)
        returned = tick()
        fields = [t-start if t else -1 for t in (out.checked,out.used,out.done)]
        results[j] = [*out[:5],*fields,returned-start, ticket.until-start]
    if write.in_transaction:
        check(CASES[case]=='locked')
        write.rollback()
    # Read actual committed changes and applications from the other connection.
    journal = write.execute('SELECT item FROM changes WHERE seq>? ORDER BY seq',(anchor,)).fetchall()
    # Key lookup by primary key, never by order of consumption.
    observed = [write.execute('SELECT shared,mask,fixed FROM accounted WHERE '
        'session=? AND task=? AND attempt=? AND request=?',q.key[:4]).fetchone() for q in tickets]
    real = write.execute('SELECT id,plan,version FROM assignment ORDER BY id').fetchall()
    check(not readout.in_transaction and len(real)==4)
    return [i,mode,rev,group,case,[r[0] for r in journal],real,observed,results]


def run(probe=False):
    stamp = pins()
    check(stamp[x.OUT.name]==(HERE/'records249.sha256').read_text(encoding='ascii').strip())
    check(probe or stamp==json.loads(LOCK.read_bytes()))
    jobs = schedule(read(x.OUT),probe)
    with tempfile.TemporaryDirectory() as folder:
        path = str(Path(folder)/'tasks.sqlite')
        def session():
            db = sqlite3.connect(path,timeout=0,isolation_level=None)
            check(db.execute('PRAGMA journal_mode=WAL').fetchone()[0]=='wal')
            db.execute('PRAGMA synchronous=NORMAL')
            return closing(db)
        with session() as writer, session() as reader:
            writer.executescript(m.SCHEMA)
            writer.executemany(DATA,[(1,),(2,),(3,),(4,)])
            store = m.Store(reader)
            output = []
            for index,job in enumerate(jobs,1):
                output.append(experiment(writer,reader,store,index,job))
                if index%4000==0:
                    print(index,flush=True)
            count = writer.execute('SELECT count(*) FROM accounted').fetchone()[0]
            check(count==sum(2 for j in jobs if CASES[j[4]]!='locked'))
    check(pins()==stamp)
    return dict(pins=stamp,rows=output,stored=count,sqlite=sqlite3.sqlite_version,
                python=list(sys.version_info[:3]),corporate=None,original_delivery=None)


if __name__=='__main__':
    args = sys.argv[1:]
    if args==['--pin']:
        with LOCK.open('xb') as f:
            f.write(pack(pins()))
    elif args==['--smoke']:
        print(run(True)['stored'])
    else:
        check(args==['--record'] and not OUT.exists())
        save(OUT,run())
