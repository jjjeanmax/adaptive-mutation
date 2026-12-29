"""Balanced two-fragment control with independent read-back on a different connection."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from queue import Queue
from random import Random
from threading import Barrier, Event
from time import perf_counter_ns as now, sleep
from tempfile import TemporaryDirectory
import json
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture310 import Binding, Part, FLAT, MS, sha, check, recipes, deliver, compile_part, measure_probes
from phase_release_alternatives import Options, review

FILES = ('PLAN310B.md','capture310b.py','capture310.py','oracle310.py','oracle310b.py',
         '../../experiments/article2-attack-state-lab-v02/phase_release_scope.py',
         '../../experiments/article2-attack-state-lab-v02/phase_release_alternatives.py')
SUM = tuple(tuple(int(i//2==j) for i in range(8)) for j in range(4))
DIFF = tuple(tuple(x*(-1)**k for k,x in enumerate(row)) for row in SUM)
DUE = 250*MS


def pins():
    return {f:sha(HERE/f) for f in FILES}


def task(sync, ready, path, output, binding, plan, approval, origin):
    file = (path/'catalog').read_bytes().decode('ascii')
    sync.wait(timeout=3)
    admit = now()
    parts = tuple(Part(binding,j,compile_part(ops)) for j,ops in enumerate(plan))
    assessment = review(binding,parts,approval,complete=True)
    issued = now()
    ready.put((binding,assessment,issued,admit))
    # Stamp the local enqueue only. The queue is not an actuator.
    registered = now()
    active = (issued<registered<admit+DUE)
    begin = now()
    raw = (path/file).read_bytes()
    source = FLAT.unpack(raw)
    payload = deliver(plan,source)
    finish = now()
    output.put((binding,payload,finish))
    return dict(binding=list(binding),file=file,hash=sha256(raw).hexdigest(),
                parts=[p.rows for p in parts],prediction=list(assessment),active=active,
                times=[z-origin for z in (admit,issued,registered,begin,finish)])


def apply(db,output,keymap,origin,signal):
    writes = {}
    packets = {}
    con = sqlite3.connect(db)
    try:
        for i in range(2):
            key,buf,t = output.get(timeout=4)
            check(key not in packets and key in keymap)
            packets[key] = (buf,t)
        # One independent transaction per row. Do not retain a write lock in the pause.
        for key in sorted(packets,key=lambda k:keymap[k]=='delay'):
            buf,t = packets[key]
            if keymap[key]=='delay':
                sleep(.300)
            con.execute('insert into applied values (?, ?, ?)',(key.task,key.version,buf))
            if keymap[key]=='cancel':
                con.rollback()
            else:
                con.commit()
            writes[key] = now()-origin
        signal.set()
        return packets,writes
    finally:
        con.close()


def monitor(db, keys, origin, signal, started):
    con = sqlite3.connect(db)
    con.execute('pragma query_only=ON')
    try:
        check(not con.execute('select * from applied').fetchall())
        observed = {}
        started.set()
        while True:
            final = signal.is_set()
            entries = con.execute('select work,version,payload from applied').fetchall()
            stamp = now()
            for work,version,buf in entries:
                key = keys[work]
                check(key.version==version)
                if key not in observed:
                    observed[key] = (stamp-origin,buf)
                check(observed[key][1]==buf)
            if final:
                check(len(entries)==len(observed))
                return observed,stamp-origin
            check(stamp-origin<4_000*MS)
            sleep(.0005)
    finally:
        con.close()


def pair(pool,path,block,no,data,plans,permit,control):
    db = path/'consumer.sqlite'
    con = sqlite3.connect(db)
    con.execute('delete from applied')
    con.commit()
    con.close()
    origin = now()
    keys = [Binding(block+1,1,2*no+j+1,block+1,2*no+j+1) for j in (0,1)]
    payloads,ready = Queue(),Queue()
    sync = Barrier(2)
    signal,started = Event(),Event()
    jobs = dict(zip(keys,('delay','cancel') if control else ('apply','apply'),strict=True))
    reader = pool.submit(monitor,db,{k.task:k for k in keys},origin,signal,started)
    check(started.wait(3))
    writer = pool.submit(apply,db,payloads,jobs,origin,signal)
    running = {k:pool.submit(task,sync,ready,path,payloads,k,plan,Options(k,(SUM,DIFF),permit),origin)
               for k,plan in zip(keys,plans,strict=True)}
    records = {key:f.result(timeout=5) for key,f in running.items()}
    messages = [ready.get(timeout=3) for _ in keys]
    packets,writes = writer.result(timeout=5)
    observed,last = reader.result(timeout=5)
    check({m[0] for m in messages}==set(keys))
    for k,decision,issued,admit in messages:
        check(list(decision)==records[k]['prediction'])
        check([admit-origin,issued-origin]==records[k]['times'][:2])
    for key,plan in zip(keys,plans,strict=True):
        packet,done = packets[key]
        row = records[key]
        check(done-origin==row['times'][-1])
        when,stored = observed.get(key,(None,None))
        if stored is not None:
            check(stored==packet)
        row.update(pair=no,block=block,condition=jobs[key],writer=writes[key],
                   visible=when,last_check=last,stored=list(FLAT.unpack(stored)) if stored else None,
                   evidence=measure_probes(plan,data,list(FLAT.unpack(packet)),permit))
        # A cancelled computation still has its calculated value but no committed result.
    return list(records.values())


def run():
    rng = Random(3100292)
    rows = []
    with TemporaryDirectory() as d, ThreadPoolExecutor(4) as pool:
        folder = Path(d)
        (folder/'catalog').write_bytes(b'record')
        init = sqlite3.connect(folder/'consumer.sqlite')
        init.execute('pragma journal_mode=WAL')
        init.execute('create table applied (work integer primary key, version integer, payload blob)')
        init.commit()
        init.close()
        for block in range(48):
            data = [rng.randint(-25000,25000) for _ in range(8)]
            (folder/'record').write_bytes(FLAT.pack(*data))
            # Make the actual typed plans identical by column AND row of a 2x2.
            first = (recipes(rng,False)[0],recipes(rng,True)[1])
            second = (recipes(rng,False)[0],recipes(rng,True)[1])
            check(all(compile_part(a)!=compile_part(b) for a in first for b in second))
            combinations = [(first[i],second[j]) for i in range(2) for j in range(2)]
            if block<32:
                permissions = [False,True]
                rng.shuffle(permissions)
                for auth in permissions:
                    # No forced complement on the neighbouring task.
                    both = list(combinations)
                    rng.shuffle(both)
                    for start in (0,2):
                        rows += pair(pool,folder,block,len(rows)//2,data,both[start:start+2],auth,False)
            else:
                both = [rng.choice(combinations[::3]),rng.choice(combinations[1:3])]
                rng.shuffle(both)
                rows += pair(pool,folder,block,len(rows)//2,data,both,False,True)
    check(len(rows)==288)
    return dict(inputs=pins(),records=rows)


if __name__=='__main__':
    dest = HERE/'records310b.json'
    check(not dest.exists())
    payload = json.dumps(run(),sort_keys=True,separators=(',',':'))+'\n'
    with dest.open('xb') as f:
        f.write(payload.encode('ascii'))
    print('sealed',sha(dest))
