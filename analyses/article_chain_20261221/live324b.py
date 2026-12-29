"""One local, synthetic release series. No network or operational incident activity."""
from contextlib import closing
from dataclasses import astuple
from hashlib import sha256
import json
from multiprocessing import get_context
from pathlib import Path
import random
import sqlite3
import sys
import tempfile
from threading import Event,Thread
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_assignment_release import Revision, Authority, Release
from phase_source_rows import SOURCE,packet,unpack

STEMS = ('design','authority','records','outcomes','seal')


def check(ok):
    if not ok:
        raise ValueError('incomplete local trial')


def pins():
    paths = (HERE/'PLAN324B.md',Path(__file__),HERE/'verify324b.py',
             LAB/'phase_assignment_release.py',LAB/'phase_source_rows.py',
             LAB/'phase_row_dependency.py',LAB/'tests'/'test_phase_assignment_release.py')
    return {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for f in paths}


def design():
    rng = random.Random(324142)
    blocks = []
    for version in range(41,61):
        positions = rng.sample(range(16),16)
        first = tuple(positions[:8])
        other = tuple(positions[8:10]+positions[2:8])
        for waiting in (first,other):
            for case in range(1,10):
                for role in (0,1):
                    blocks.append((version,3 if version%2 else 5,case,role,first,other,waiting))
    rng.shuffle(blocks)
    index = 0
    for v,f,c,role,first,other,w in blocks:
        for rule in rng.sample(range(3),3):
            index += 1
            yield index,v,f,c,role,rule,first,other,w


def consumer(pipe,path):
    with pipe,closing(sqlite3.connect(path)) as db:
        db.execute('create table results(job integer primary key,payload blob,values_json text)')
        db.commit()
        pipe.send('ready')
        expected = 0
        while True:
            request = pipe.recv()
            if request is None:
                return
            start = now()
            job,v,f,rows = request
            expected += 1
            check(job==expected)
            pipe.send((job,start,rows))
            received_job,body = pipe.recv()
            arrived = now()
            check(received_job==job)
            data = {t[0]:t[1 if f==3 else 2] for t in unpack(body)} if body else {}
            derived = [(j,data[j]*(j+2)+v) for j in rows if j in data]
            db.execute('insert into results values(?,?,?)',(job,body,json.dumps(derived)))
            db.commit()
            pipe.send((job,arrived,now()))


def issue(pipe,event):
    job,v,f,case,_,rule,original,changed,waiting = event
    doc = SOURCE.pack(*(x for j in range(16) for x in
                        (100000*v+13*j+7,(v+3)*(j+17)+11)))
    initial = Revision(job,v,1,original)
    authority = Authority(initial,now)
    amendment = Revision(job,v,2,original if case==2 else changed)
    blocked = Event()
    writer = Thread(target=authority.amend,args=(amendment,blocked),daemon=True)

    def revise():
        writer.start()
        writer.join(10)
        check(not writer.is_alive() and len(authority.journal)==2)

    dispatch = now()
    pipe.send((job,v,f,waiting))
    check(pipe.poll(20))
    key,start,need = pipe.recv()
    ready = now()
    check(key==job and need==waiting)
    if case in (2,3,4,9):
        revise()
    cached = authority.snapshot() if case in (2,3) else initial
    rule_obj = Release(authority,cached,rule,case not in (8,9))
    query = now()
    checked = rule_obj.check()
    observed = now()
    if case==5:
        revise()

    def deliver(selected,extra):
        issued = now()
        record = (selected.number if selected else None,extra)
        registered = now()
        # The sender only knows the row set passed by the policy. The harness
        # can inject a concurrent amendment, never edit the selected result.
        if case==6:
            if rule==2:
                writer.start()
                check(blocked.wait(10))
            else:
                revise()
        body = packet(doc,selected.rows,1) if selected else b''
        send = now()
        pipe.send((job,body))
        return issued,registered,*record,send,now()

    issued,registered,revision,extra,send,end = rule_obj.transmit(need,deliver)
    if case==6 and rule==2:
        writer.join(10)
        check(not writer.is_alive() and len(authority.journal)==2)
    if case==7:
        revise()
    check(pipe.poll(20))
    received_job,arrived,committed = pipe.recv()
    check(received_job==job)
    check(dispatch<=start<=ready<=query<=observed<=issued<=registered<=send<=end)
    check(send<=arrived<=committed)
    events = [[job,asked,accepted,late,*astuple(r)] for asked,accepted,late,r in authority.journal]
    record = (job,dispatch,start,ready,query,observed,issued,registered,send,end,
              need,cached.number,checked.number if checked else None,revision,extra)
    return events,record,(arrived,committed)


def collect(program):
    journal,records,outcomes = [],[],[]
    clocks = {}
    ctx = get_context('spawn')
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/'consumer.db'
        client,worker = ctx.Pipe()
        child = ctx.Process(target=consumer,args=(worker,path),daemon=True)
        child.start()
        worker.close()
        with client:
            check(client.poll(20) and client.recv()=='ready')
            for event in program:
                events,record,times = issue(client,event)
                journal.extend(events)
                records.append(record)
                clocks[event[0]] = times
            client.send(None)
        child.join(20)
        check(child.exitcode==0)
        child.close()
        with closing(sqlite3.connect(path)) as db:
            for job,blob,values in db.execute('select * from results order by job'):
                outcomes.append((job,*clocks.pop(job),blob.hex(),json.loads(values)))
        check(not clocks and len(outcomes)==2160)
    return journal,records,outcomes


if __name__=='__main__':
    files = [HERE/(stem+'324b.json') for stem in STEMS]
    check(sys.argv[1:]==['--collect-once'] and not any(p.exists() for p in files))
    original = pins()
    schedule = list(design())
    data = collect(schedule)
    check(original==pins())
    hashes = {}
    for path,rows in zip(files,[schedule,*data,dict(code=original,archives=hashes)],strict=True):
        raw = (json.dumps(rows,separators=(',',':'),sort_keys=True)+'\n').encode()
        with path.open('xb') as f:
            f.write(raw)
        hashes[path.name] = sha256(raw).hexdigest()
        print(path.name,len(rows),hashes[path.name])
