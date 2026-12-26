"""Cross-process delivery of passive estimates with byte-for-byte acknowledgement."""
from pathlib import Path
from time import perf_counter_ns as clock
from multiprocessing import get_context
from struct import Struct
import sys
import stream199 as live
import score200b as s
from stream199 import p, HERE, check, c, save, digest, profile, CONDITIONS
from phase_request_onset import TaskObserver
from phase_request_prefix import Prefix

HEADER = Struct('>II')
ACK = Struct('>QI')


def pins():
    paths = (Path(__file__),HERE/'PLAN200C.md',p.LAB/'phase_request_onset.py')
    check(digest(HERE/'model200b.json')==s.MODEL and digest(HERE/'sealed200b.json')==s.SEAL)
    return dict(parent=s.b.pins(),prior=live.pins(),model=s.MODEL,
                **{x.name:digest(x) for x in paths})


def restore():
    tables = []
    for i,rows in enumerate(c.read('model200b')['rows']):
        table = {}
        for key,(train,valid,n) in rows:
            field = key[0] if i else key
            prefix = Prefix(field[0],tuple(map(tuple,field[1])))
            k = (prefix,tuple(map(tuple,key[1]))) if i else prefix
            table[k] = tuple(train),tuple(valid),n
        check(len(table)==len(rows))
        tables.append(table)
    return tuple(tables)


def update(total,masks):
    for v in masks:
        total = (67*total+v)%2147483647
    return total


def accept(data,expected,total):
    check(len(data)>HEADER.size)
    seq,n = HEADER.unpack_from(data)
    values = data[HEADER.size:]
    check(seq==expected and n==len(values) and 1<=n<=4096 and 1<=min(values)<=max(values)<=63)
    return update(total,values)


def receiver(pipe):
    seq = total = 0
    with pipe:
        pipe.send_bytes(b'ready')
        while True:
            data = pipe.recv_bytes(HEADER.size+4096)
            if not data:
                break
            total = accept(data,seq,total)
            used = clock()
            pipe.send_bytes(ACK.pack(used,total)+data)
            seq+=1


def replay(raw,groups,lost,table,prefixes,models,condition,pipe,state):
    observer = TaskObserver(p.SCOPE,table,prefixes,*models,p.LIMITS)
    rows,times = [],[]
    first = state[0]
    for at,batch in groups:
        t = at+10
        fields = tuple(p.Hint(x.query.request,x.query.before,x.query.method,x.service)
                       if lost[j] else x for j,x,_ in batch)
        start = clock()
        choices = observer.begin(t,fields,complete=True)
        replies = {}
        for (_,item,_),choice in zip(batch,choices,strict=True):
            if choice.question and condition!='missing':
                q = choice.question
                yes = item.query.resource in q.members
                replies[q.hint.request] = p.Answer(q,yes^(condition=='inverse'),t+1)
        answers = observer.issue(t+2,replies,trusted=True)
        issued = clock()
        masks = bytes(z.candidate for z in answers)
        blob = HEADER.pack(state[0],len(fields))+masks
        pipe.send_bytes(blob)
        check(pipe.poll(10))
        packet = pipe.recv_bytes()
        ack = clock()
        used,checksum = ACK.unpack_from(packet)
        check(issued<=used<=ack and packet[ACK.size:]==blob and update(state[1],masks)==checksum)
        state[:] = state[0]+1,checksum
        status = {}
        for j,item,link in batch:
            code = raw[j][2][1]
            if condition=='absent_code' or condition=='lost_code' and lost[j]:
                continue
            if condition=='wrong_code' and lost[j]:
                code = 500 if code==200 else 200
            status[item.query.request] = code
        links = tuple(x for _,_,x in batch)
        check(observer.close(links,t+4,status,verified=True) and observer.valid)
        end = clock()
        times.append([issued-start,used-start,ack-start,end-start])
        rows.extend(answers)
    check(len(rows)==len(raw))
    return dict(first=first,last=state[0],total=state[1],
                columns=[p.coded(x) for x in zip(*rows,strict=True)],
                times=p.saved.a.c.p.p.coded(times))


def run(root):
    check(digest(HERE/'model199.json')==profile.TRAINED)
    manifest = pins()
    table,prefixes,models = profile.restore(),restore(),p.models()
    records = {}
    ctx = get_context('spawn')
    here,remote = ctx.Pipe()
    worker = ctx.Process(target=receiver,args=(remote,))
    worker.start()
    remote.close()
    state = [0,0]
    try:
        check(here.poll(30) and here.recv_bytes()==b'ready')
        for i,rec in enumerate(c.model.b.m.source(root)):
            raw = c.model.b.m.incoming(rec)
            batches = c.r.batches(raw)
            for mode in ('single','bursts'):
                lost = tuple(c.model.b.m.losses(len(raw),mode,i))
                for cond in CONDITIONS:
                    records[f'{mode}/{i}/{cond}'] = replay(
                        raw,batches,lost,table,prefixes,models,cond,here,state)
            print(i+1,state[0],flush=True)
        here.send_bytes(b'')
    finally:
        here.close()
        worker.join(10)
        if worker.is_alive():
            worker.terminate()
            worker.join()
    check(worker.exitcode==0 and len(records)==144 and state[0]==61440 and pins()==manifest)
    return dict(pins=manifest,records=records)


if __name__ == '__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'stream200.json').exists())
    save('stream200',run(Path(sys.argv[1])),sys.argv[2:])
