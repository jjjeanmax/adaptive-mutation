"""291T. Single writer, two numeric work items, monotonic generation."""
from base64 import b64encode, b64decode
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from statistics import median
import ctypes
import platform
import asyncio
import json
import sqlite3
import sys
import zlib

import diagnostic290t as prev
from diagnostic290t import make, revise, live
from diagnostic288t import install, decide
from diagnostic289t import unpack
from diagnostic289t import (HERE, a, c, check, now, receive, s, store, d,
                            copy, stream, seal, WIRE)

LOCK = HERE/'pins291t.json'
RAW = HERE/'timing291t.json'
SCORE = HERE/'scores291t.json'
FIELDS = prev.FIELDS+('ticket','progress','published','finish','retired','returned','seen','sent_frame','accepted','observed')


def pins():
    paths=(HERE/'PLAN291T.md', Path(__file__), HERE/'audit291t.py',HERE/'test291t.py')
    return prev.pins() | {p.name:c.a.c.digest(p) for p in paths}


SQL = 'SELECT observed_total(sum(x)) FROM book'


def slot(ctx):
    # One writer. A distinct nonzero number is used for each operation.
    # This experiment assumes naturally aligned, coherent 32-bit loads/stores
    # on local x86-64. It is not a distributed synchronization protocol.
    cell=ctx.RawValue('i',0)
    check(platform.machine().lower() in ('amd64','x86_64') and
          ctypes.sizeof(cell)==4 and ctypes.addressof(cell)%4==0)
    return cell


class Work:
    def __init__(self,db,cell):
        self.db=db
        self.cell=cell
        self.ticket=0
        db.create_function('observed_total',1,self.finish_sum)
        # Reject any altered program which might invoke progress before a
        # row has been read. The only loop is Column, AggStep(sum), Next.
        program=list(db.execute('EXPLAIN '+SQL))
        check([r[1] for r in program]==
              'Init Null OpenRead Rewind Column AggStep Next AggFinal SCopy Function '
              'ResultRow Halt Transaction Goto'.split())
        check(program[5][5]=='sum(1)' and program[6][3]==4 and program[9][5]=='observed_total(1)')
        db.execute(SQL).fetchone()  # compile and cache before installing a progress handler

    def first_rows(self):
        # Warm, fixed program, first callback after 64 VDBE operations, well
        # inside the sum loop. Disable further callbacks immediately.
        self.progress=now()
        self.db.set_progress_handler(None,0)
        self.cell.value=self.ticket
        self.published=now()
        return 0

    def finish_sum(self,value):
        self.finish=now()
        self.cell.value=-self.ticket
        self.retired=now()
        return value

    def read(self,ticket):
        check(type(ticket) is int and ticket>0)
        self.ticket=ticket
        self.progress=self.published=self.finish=self.retired=0
        self.db.set_progress_handler(self.first_rows,64)
        begin=now()
        value=self.db.execute(SQL).fetchone()[0]
        returned=now()
        check(begin<self.progress<=self.published<self.finish<=self.retired<returned)
        return begin,self.progress,self.published,self.finish,self.retired,returned,value


def serve(pipe,cell):
    with pipe, closing(c.book(a.SIZES[0])) as small, closing(c.book(a.SIZES[1])) as large:
        tables=dict(zip(a.SIZES,(small,large)))
        work={}
        for n,db in tables.items():
            db.executescript(a.SCHEMA+'CREATE TABLE clock(planned); CREATE TABLE orders(task,gen);')
            work[n]=Work(db,cell)
        pipe.send(True)
        last=0
        while True:
            pending=pipe.recv()
            if pending is None:
                break
            n,token,ticket,original=pending
            check(ticket==last+1 and cell.value==-last)
            last=ticket
            db=tables[n]
            install(db,original)
            l0,l1,x=c.query(db)
            pipe.send(l1-l0)
            call,revision,delta=pipe.recv()
            check(call==token)
            if delta is not None:
                install(db,delta)
            versions,=db.execute('SELECT DISTINCT gen FROM orders')
            check(versions==(revision,))
            stamp=decide(db)
            clocks=work[n].read(ticket)
            r0,r1,y=c.query(db)
            check(x==y==clocks[-1])
            pipe.send((call,stamp,clocks,r1-r0,versions[0],copy(db)))


def may_send(cell,ticket):
    # Poll only in the observer process. Never suspend the reader.
    until=now()+s.LIMIT_NS
    while now()<until:
        seen=cell.value
        if seen==ticket or seen==-ticket:
            return seen==ticket
    return False


def receive_active(reply,gated,ticket,observed):
    return int(bool(reply) and (not gated or observed==ticket))


def receiver(pipe,revision,cell):
    with pipe:
        pipe.send(True)
        while True:
            pending=pipe.recv()
            if pending is None:
                break
            token,names,ticket,gated=pending
            pipe.send(True)
            frame=pipe.recv_bytes()
            with revision.get_lock():
                gen=revision.value
                reply=unpack(frame,(token,names),gen,now()) if frame else None
                observed=cell.value
                accepted=receive_active(reply,gated,ticket,observed)
                stamp=now()
            pipe.send((reply,stamp,gen,accepted,observed))


async def trial(reader,sink,revision,setup,n,initial,revision_event,cell,ticket,gated):
    first_input=now()
    with closing(sqlite3.connect(':memory:')) as db:
        clients,tasks,pending,source=await stream(db,initial)
        feed=now()
        q=initial.call
        model,packet,record,times,prior,opened=seal(db,clients,tasks,pending,q,source,setup)
        changes=db.total_changes
        del pending
        names=tuple(w.scope.task for w in clients)
        token=q.token.encode('ascii')
        check(0<len(token)<=8 and b'\0' not in token)
        gen,=db.execute('SELECT DISTINCT gen FROM orders').fetchone()
        state=make(record,packet,copy(db))
        ready=now()
        revision.value=gen
        reader.send((n,q.token,ticket,state.image))
        left=receive(reader)
        sink.send((q.token,names,ticket,gated))
        check(receive(sink))
        revoked=0
        old_first=packet.first
        start=active=now()
        change=revision_event()
        if change:
            original=packet
            with revision.get_lock():
                check(revision.value==gen and db.total_changes==changes)
                state=revise(state)
                packet=state.decision
                gen=packet.scopes[0].generation
                clients[0].scope,clients[1].scope=packet.scopes
                revision.value=gen
            active=now()
            revoked=int(live(state,original,q,clients,tasks,gen,db,changes) is None)
            check(revoked)
        notified=now()
        reader.send((q.token,gen,state.image if change else None))
        permit=may_send(cell,ticket) if gated else True
        seen=now()
        answer=live(state,packet,q,clients,tasks,gen,db,changes)
        verified=now()
        check(answer is not None)
        owner=-1 if answer.task is None else names.index(answer.task)
        frame=WIRE.pack(token,gen,owner,answer.phases,source)
        sent_frame=int(permit and (not gated or cell.value==ticket))
        if not sent_frame:
            frame=b''  # explicit abstention, no owner or phase is sent
        send=now()
        sink.send_bytes(frame)
        # Reproduce the original SQL write with separate mirrors only. The
        # operation reader has already been sent the authoritative new image.
        if change:
            workers=[c.Client(sc,w.slot,w.result) for sc,w in zip(record.scopes,clients,strict=True)]
            a.switch(db,workers)
            check(tuple(w.scope for w in workers)==packet.scopes)
        mirror=now()
        reply,received,received_gen,accepted,observed=receive(sink)
        label,remote,clocks,right,read_gen,dispatched=receive(reader)
        begin,progress,published,end,retired,returned,value=clocks
        check(reply==((q.token,gen,*answer) if sent_frame else None))
        check(label==q.token and value==n*(n+1)//2)
        check(read_gen==gen==received_gen and copy(db)==dispatched and remote is not None)
        demand,admit=remote
        check(state.image==dispatched and
              a.current(packet,q,tuple(w.scope for w in clients),verified)==answer)
        check(tuple(dict(db.execute('SELECT task,minimum FROM demand'))[w.scope.task]
                    for w in clients)==state.minima)
        if change:
            d.same(record,initial)
            check(a.current(original,q,packet.scopes,verified)==(None,63))
            reference=a.MaterialEstimate(*setup)
            first,prev_token,last=opened
            reference.estimate(first,c.Call(prev_token,'line0','POST',q.service,c.prior.OPEN))
            reference.close(c.Result(prev_token,q.before,200,False),True,access_source=True,closed=last)
            full,record,_=d.collect(1,db,clients,tasks,q,active,reference,prior)
            check(full.value==answer and full.scopes==packet.scopes)
        recheck=now()
        model.close(c.Result(q.token,q.before,200,False),closed=now())
        check(not model.broken)
        with db:
            db.execute('BEGIN IMMEDIATE')
            check(list(db.execute('SELECT DISTINCT gen FROM orders'))==[(gen,)])
            clients[0].result.set_result(value)
            await asyncio.gather(*tasks)
        committed=now()
        check(db.execute('SELECT count(*) FROM destination WHERE value=?',(value,)).fetchone()==(2,))
        which=-1 if answer.task is None else names.index(answer.task)
        return record,(start,active,*times,verified,send,received,demand,admit,notified,
                       begin,end,left,right,which,answer.phases,revoked,gen,read_gen,
                       received_gen,committed,first_input,source,feed,ready,old_first,mirror,recheck,
                       ticket,progress,published,end,retired,returned,seen,sent_frame,accepted,observed)


async def run(reader,sink,revision,rows,cell):
    ticket=0
    setup=c.f.model()
    out=[]
    for row,(block,n,mode,side) in zip(rows,a.schedule(),strict=True):
        previous=row['previous']
        initial=d.inputs((previous or row)['observation'])
        results=[None]*2
        order=(0,1) if (block+mode+side)%2==0 else (1,0)
        for method in order:
            ticket+=1
            record,line=await trial(reader,sink,revision,setup,n,initial,
                                    lambda: previous is not None,cell,ticket,method==1)
            d.same(record,d.inputs(row['observation']))
            results[method]=line
        out.append((order,results))
    return out


def measure():
    check(not RAW.exists() and not SCORE.exists())
    stamp=pins()
    lock=store(LOCK,stamp)
    data,digest=s.load(a.OBS)
    check(digest==s.OBS and len(data['rows'])==768 and
          all(stamp[k]==v for k,v in data['pins'].items()))
    ctx=a.get_context('spawn')
    revision=ctx.Value('q',0)
    cell=slot(ctx)
    conns,procs=[],[]
    try:
        for target,extra in ((serve,(cell,)),(receiver,(revision,cell))):
            source,peer=ctx.Pipe()
            worker=ctx.Process(target=target,args=(peer,*extra),daemon=True)
            worker.start()
            peer.close()
            conns.append(source)
            procs.append(worker)
            check(receive(source))
        values=asyncio.run(run(*conns,revision,data['rows'],cell))
        for conn in conns:
            conn.send(None)
        for proc in procs:
            proc.join(10)
            check(proc.exitcode==0)
    finally:
        for conn in conns:
            conn.close()
        for proc in procs:
            if proc.is_alive():
                proc.terminate()
                proc.join(10)
    check(pins()==stamp and len(values)==768)
    payload=json.dumps(values,separators=(',',':')).encode()
    return store(RAW,dict(pins=lock,fields=FIELDS,clock='perf_counter_ns',
        rows=b64encode(zlib.compress(payload,9)).decode(),python=list(sys.version_info[:3]),
        sqlite=sqlite3.sqlite_version),True)



def score():
    lock=store(LOCK,pins())
    raw=json.loads(RAW.read_bytes())
    check(raw['pins']==lock and raw['fields']==list(FIELDS))
    pairs=json.loads(zlib.decompress(b64decode(raw['rows'],validate=True)))
    data,h=s.load(a.OBS)
    ledger,k=s.load(a.APP)
    check(h==s.OBS and k==s.APP and ledger['observations']==h and len(pairs)==768)
    counts=defaultdict(Counter)
    stamps=defaultdict(lambda:defaultdict(list))
    for (order,arms),src,y,plan in zip(pairs,data['rows'],ledger['ledger'],a.schedule(),
                                       strict=True):
        block,n,mode,side=plan
        check((block,n,mode)==(y['block'],y['n'],y['mode']) and
              tuple(order)==((0,1) if (block+mode+side)%2==0 else (1,0)) and len(arms)==2)
        expected=s.TRACES[tuple(y['trace'])]
        check((expected is None)==(mode in (4,5)))
        check(y['token']==src['observation'][1][0])
        target=-1 if expected is None else expected
        check(src['answer']==[None if expected is None else y['tasks'][expected],1])
        outcomes=[]
        for method,line in enumerate(arms):
            (start,active,entry,snap,parts,issued,checked,sent,got,demand,admit,notified,begin,end,
             left,right,which,phases,revoked,gen,read_gen,sink_gen,committed,
             first_input,source,feed,ready,old_first,mirror,recheck,
             ticket,progress,published,finish,retired,returned,seen,sent_frame,accepted,observed)=line
            check(first_input<start<=active<=notified<=demand<admit<=begin<end<committed
                  and entry<snap<=parts<issued<=checked<=sent<=got<committed
                  and min(left,right)>0 and gen==read_gen==sink_gen==1+int(mode==6))
            check(active<=notified<=checked and revoked==int(mode==6))
            check(first_input<source==old_first<feed<ready<start and got-source<=s.LIMIT_NS)
            check(feed<=entry<issued<=ready and sent<=mirror<=recheck<=committed)
            check(max(got,returned)<=recheck and begin<progress<=published<end==finish<=retired<returned)
            check(notified<=seen<=checked and sent_frame in (0,1))
            check(accepted==int(bool(sent_frame and (not method or observed==ticket))))
            check(not method or not sent_frame or progress<=seen<=sent)
            ok=which==target
            budget=min(left,right)
            bounded=got-start<budget and got-start<=s.LIMIT_NS and got<end
            valid=bool(accepted and progress<=sent<=got<end and observed==ticket)
            passed=bounded and valid
            full=passed and got-first_input<budget and got-first_input<=s.LIMIT_NS and got<end
            outcomes.append(passed)
            tally=dict(n=1,correct=int(ok),same=int(phases==src['answer'][1] and ok),
                       stale_withheld=revoked,required_rejections=int(mode==6),
                       q0=int(phases==1),strict_q0=int(phases==1 and passed),
                       unique=int(target!=-1),timely=int(ok and target!=-1 and passed),
                       sent=sent_frame,accepted=accepted,refused=1-accepted,
                       early_send=int(sent_frame and sent<progress),early_accept=int(accepted and got<progress),
                       late_accept=int(accepted and got>=end),late_send=int(sent_frame and sent>=end),
                       old_clock=int(accepted and ok and target!=-1 and bounded),
                       valid=int(valid),valid_unique=int(valid and target!=-1),
                       within=int(got-start<=s.LIMIT_NS),before_end=int(accepted and got<end),
                       within_controls=int(got-start<budget),
                       overlaps=int(max(entry,begin)<min(issued,end)),
                       overlaps_model=int(max(parts,begin)<min(issued,end)),
                       all_input_timely=int(ok and target!=-1 and full),
                       mirror_timely=int(ok and target!=-1 and passed and
                                         max(got,mirror,demand)-start<budget and max(mirror,demand)<end
                                         and max(mirror,demand)-start<=s.LIMIT_NS),
                       source_timely=int(ok and target!=-1 and passed and got-(source or start)<budget))
            intervals=dict(control=budget,total=got-start,revision=active-start,
                           wait=snap-entry,material=parts-snap,estimate=issued-parts,
                           verify=checked-max(issued,notified),dispatch=admit-demand,wire=got-sent,
                           from_setup=got-first_input,setup=start-first_input,tail=got-checked,
                           delay=begin-start,read=end-begin,slack=end-got)
            intervals.update(prepare=ready-source,feed=feed-source,preload=start-ready,
                             from_input=got-source,committed=committed-first_input)
            intervals.update(mirror=mirror-start,both=max(mirror,got,demand)-start,
                             audited=recheck-first_input,first_row=progress-start,
                             callback=published-progress,retire=retired-end,after_row=got-progress,
                             live_span=end-progress,after_ready=sent-progress,driver=returned-end)
            for tag in ('all',str(n),f'{n}/{mode}/{side}',f'{n}/rank{order.index(method)}',
                        f'{n}/revised{revoked}'):
                key=f'{method}/{tag}'
                counts[key].update(tally)
                if '/' not in tag or 'revised' in tag:
                    for k,v in intervals.items():
                        stamps[key][k].append(v)
        if expected is not None:
            counts[f'joint/{n}'][''.join(map(str,map(int,outcomes)))]+=1
    medians={k:{field:median(v) for field,v in times.items()} for k,times in stamps.items()}
    for method in range(2):
        for size in a.SIZES:
            keys=[f'{method}/{size}/{mode}/{side}' for mode in (1,2,3,6) for side in (0,1)]
            check(all(counts[k]['n']==32 for k in keys))
            counts[f'{method}/{size}']['cells_passed']=sum(counts[k]['timely']>=26 for k in keys)
    return dict(raw=c.a.c.digest(RAW),pins=lock,counts=counts,medians_ns=medians,
                corporate=None,study='independent SQLite work marker')


if __name__=='__main__':
    args=sys.argv[1:]
    check(args in ([],['--pin'],['--collect'],['--score']))
    prev.prev.controls()
    if args==['--pin']:
        print(store(LOCK,pins(),True))
    elif args==['--collect']:
        print(measure())
    else:
        print(store(SCORE,score(),args==['--score']))
