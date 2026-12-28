"""Two consumer policies, identical arrival protocol, task does not wait."""
from collections import Counter
import json
import multiprocessing as mp
from pathlib import Path
import random
import sys
import time
from time import perf_counter_ns as now
import timing263c as ref
from timing263c import (HERE,DATA,MODES,check,sha,save,recv,m,ext,
                        Book,Demand,Request)
import phase_request_owner_mailbox as box

DEST = HERE/'timing263d.json'
OLD = 'batch'
NEW = 'immediate'


def pins():
    paths = (Path(__file__),Path(box.__file__),HERE/'PLAN263D.md')
    return {**ref.pins(),**{f.name:sha(f.read_bytes().replace(b'\r\n',b'\n')) for f in paths}}


def cases(folder):
    objects,cases = ref.cases(folder)
    rng = random.Random(26304)
    jobs = []
    for job in cases:
        for policy in rng.sample([OLD,NEW],2):
            jobs.append((*job,policy))
    return objects,jobs


def wait(start,i):
    end = now()+20_000_000_000
    while start.value!=i:
        if now()>end:
            raise TimeoutError('no start signal')


def owner(objects, control, link, start):
    for i in range(1,10001):
        cmd = recv(control)
        if cmd is None:
            return
        a,b,mode = cmd
        def emit(token, rev, lane):
            if token is None:
                link.send((i,None))
                return
            begin = now()
            status = ext.scoped(objects[token],complete=True)
            issued = now()
            link.send((i,(rev,lane,status,begin,issued)))
        if mode in ('prepared','updated_then_old'):
            emit(b,2,'work')
        else:
            emit(None,0,'')
        control.send(i)
        wait(start,i)
        if mode=='start':
            emit(b,2,'work')
        elif mode=='sibling':
            emit(b,2,'other')
        elif mode in ('old','updated_then_old'):
            emit(a,1,'work')
        else:
            emit(None,0,'')


def consumer(control, link, start):
    for i in range(1,10001):
        policy = recv(control)
        if policy is None:
            return
        scope = ('session','work',str(i),'book','version','receiver')
        at = now()
        until = at+60_000_000_000
        book = Book(scope,2,at-2,until,True,(Demand('a',(1,),at-3,until),
                                             Demand('b',(1,2),at-3,until)))
        past = (Request(scope,2,1,'one',1,at-1,at-1),)
        current = Request(scope,2,2,'two',2,at,at)
        mailbox = box.OwnerMailbox(book,scope,2,current,past,at,16)
        registered = now()
        trace,uses = [],[]
        counts = Counter()

        def receive():
            j,packet = recv(link)
            received = now()
            check(j==i)
            if packet is None:
                trace.append([None,received])
                return
            rev,lane,status,begin,issued = packet
            key = (scope[0],lane,*scope[2:])
            owner = m.OwnerVersion(key,rev,'two',0,received,until,True,status)
            stored = mailbox.observe(owner,received)
            trace.append([[rev,lane,status,begin,issued,stored],received])

        def apply():
            cut = now()
            result = mailbox.diagnostic(scope,2,'two',cut)
            counts[result.owner,result.phases]+=1
            applied = now()
            uses.append([cut,applied,*result])

        receive()
        control.send(i)
        wait(start,i)
        if policy==NEW:
            apply()
        receive()
        apply()
        control.send((registered-at,trace,uses))


def record(folder):
    clock = time.get_clock_info('perf_counter')
    check(clock.monotonic and not clock.adjustable and sys.maxsize>2**32)
    objects,jobs = cases(folder)
    context = mp.get_context('spawn')
    read,write = context.Pipe(False)
    a,aw = context.Pipe()
    b,bw = context.Pipe()
    start = context.RawValue('I',0)
    used = {u for x,y,_,_ in jobs for u in (x,y)}
    left = context.Process(target=owner,args=({u:objects[u] for u in used},aw,write,start))
    right = context.Process(target=consumer,args=(bw,read,start))
    rows = []
    left.start()
    right.start()
    try:
        for i,(before,after,mode,policy) in enumerate(jobs,1):
            b.send(policy)
            a.send((before,after,mode))
            check(recv(a)==i and recv(b)==i)
            t = now()
            start.value = i
            total = sum(DATA)
            end = now()
            cost,trace,uses = recv(b)
            for packet in trace:
                packet[1]-=t
                if packet[0] is not None:
                    packet[0][3]-=t
                    packet[0][4]-=t
            for u in uses:
                u[0]-=t
                u[1]-=t
            rows.append([before,after,mode,policy,cost,trace,uses,end-t,total])
        a.send(None)
        b.send(None)
        left.join(10)
        right.join(10)
        check(left.exitcode==right.exitcode==0)
    finally:
        for proc in (left,right):
            if proc.is_alive():
                proc.terminate()
                proc.join()
    return dict(pins=pins(),rows=rows,clock=[clock.implementation,clock.resolution],
                payload=len(DATA),reader='separate process',corporate=None)


def verify(folder, data):
    objects,jobs = cases(folder)
    check(data['pins']==pins() and len(jobs)==len(data['rows']) and len(jobs)==172*len(MODES))
    check(data['payload']==65536)
    expected = {id_:ext.scoped(row,complete=True) for id_,row in objects.items()}
    for job,row in zip(jobs,data['rows'],strict=True):
        x,y,mode,policy,cost,trace,uses,end,total = row
        check(job==(x,y,mode,policy) and total==8355840 and end>0 and cost>=0)
        check(len(uses)==(2 if policy==NEW else 1))
        early,late = trace
        check(early[1]<=0<=late[1])
        packets = [(2,'work') if mode in ('prepared','updated_then_old') else None,
                   {'start':(2,'work'),'sibling':(2,'other'),'old':(1,'work'),
                    'updated_then_old':(1,'work')}.get(mode)]
        for idx,((pkt,received),wanted) in enumerate(zip(trace,packets,strict=True)):
            if wanted is None:
                check(pkt is None)
                continue
            rev,lane,answer,begin,issued,stored = pkt
            check(wanted==(rev,lane) and answer==expected[x if rev==1 else y])
            check(begin<=issued<=received and (idx==0 or begin>=0))
            check(stored is (rev==2 and lane=='work' and answer!=m.UNKNOWN))
        check(late[1]<=uses[-1][0])
        if policy==NEW:
            check(uses[0][1]<=late[1])
        for pos,(cut,applied,answer,assignment,mask) in enumerate(uses):
            has = packets[0] or ((pos or policy==OLD) and packets[1]==(2,'work'))
            correct = expected[y] if has else m.UNKNOWN
            check(0<=cut<=applied and answer==correct)
            check(mask==(17 if correct==m.PRESENT else 16))
            check(assignment==(m.UNKNOWN if has and correct==m.UNKNOWN else 'compatible'))
    return len(jobs)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--record'])
    folder = Path(sys.argv[1])
    if len(sys.argv)==3:
        check(not DEST.exists())
        save(DEST,record(folder),True)
    print(verify(folder,json.loads(DEST.read_bytes())))
