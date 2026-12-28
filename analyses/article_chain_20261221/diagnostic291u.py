"""291U. Single writer, two numeric work items, monotonic generation."""
from base64 import b64encode, b64decode
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from statistics import median
import asyncio
import json
import sqlite3
import sys
import zlib

import diagnostic291t as prev
from diagnostic291t import slot, may_send
from diagnostic290t import make, revise, live
from diagnostic288t import install, decide
from diagnostic289t import unpack
from diagnostic289t import (HERE, a, c, check, now, receive, s, store, d,
                            copy, stream, seal, WIRE)

LOCK = HERE/'pins291u.json'
RAW = HERE/'timing291u.json'
SCORE = HERE/'scores291u.json'
FIELDS = prev.FIELDS+('local_applied','local_owner','local_mask','local_gen','dispatch_check','worker_setup','worker_ready','validation','provisional')


def pins():
    paths=(HERE/'PLAN291U.md', Path(__file__), HERE/'audit291u.py',HERE/'test291u.py',HERE/'timing291t.json')
    return prev.pins() | {p.name:c.a.c.digest(p) for p in paths}


def eligible(ticket,version,current,previous,first,stamp):
    return ticket>0 and previous==1-ticket and version==current and first<stamp<=first+s.LIMIT_NS


def commit_copy(ticket,first_sample,second_sample,has_reply):
    # The first sample admits a provisional record. Require uninterrupted
    # membership through its timestamp. A retired ticket never reappears.
    return int(bool(has_reply and first_sample==ticket==second_sample))


def assign(image,names,revision):
    wanted,done,enabled,clock,orders=image
    check(len(names)==2 and len(set(names))==2 and len(orders)==2
          and dict(orders)==dict.fromkeys(names,revision)
          and set(enabled)=={(k,) for k in names} and clock in (((0,),),((1,),)))
    for source in (wanted,done):
        check(len(source)==6 and len({(k,p) for k,p,_ in source})==6 and
              all(sum(k==name for k,p,v in source)==3 for name in names))
    remaining=set(wanted)-set(done)
    jobs={item[0] for item in remaining}
    check(jobs.issubset(names))
    return -1 if clock[0][0] or len(jobs)!=1 else names.index(jobs.pop())


class Local(prev.Work):
    def arm(self,revision,live_version,source,mask,names,image):
        self.gen=revision
        self.live_version=live_version
        self.source=source
        self.mask=mask
        self.names=names
        self.image=image
        self.applied=0
        self.actual=-2
        self.version=0
        self.use_count=[0,0,0]

    def first_rows(self):
        self.progress=now()
        self.db.set_progress_handler(None,0)
        # Local side effect: charge one active read to a task or the shared
        # bucket. All required work is inside this callback. No wait or IPC.
        who=assign(self.image,self.names,self.gen)
        self.version=self.live_version.value
        stamp=now()
        check(eligible(self.ticket,self.gen,self.version,self.cell.value,self.source,stamp)
              and 0<self.mask<64 and not self.finish and self.applied==0)
        self.actual=who
        self.use_count[who+1]+=1
        self.applied=now()
        check(self.applied<=self.source+s.LIMIT_NS)
        self.cell.value=self.ticket
        self.published=now()
        return 0


def phase(setup,q,opened):
    # Same phase inputs as the owner. Never receive its decision or target.
    start,token,closed=opened
    model=a.MaterialEstimate(*setup)
    model.estimate(start,c.Call(token,'line0','POST',q.service,c.prior.OPEN))
    model.close(c.Result(token,q.before,200,False),True,access_source=True,closed=closed)
    mask=model.estimate(now(),q,(c.Seen(token,q.before,closed),)).possible
    check(not model.broken and 0<mask<64)
    return mask


def serve(pipe,cell,version):
    with pipe, closing(c.book(a.SIZES[0])) as small, closing(c.book(a.SIZES[1])) as large:
        tables=dict(zip(a.SIZES,(small,large)))
        work={}
        setup=c.f.model()
        for n,db in tables.items():
            db.executescript(a.SCHEMA+'CREATE TABLE clock(planned); CREATE TABLE orders(task,gen);')
            work[n]=Local(db,cell)
        pipe.send(True)
        last=0
        while True:
            pending=pipe.recv()
            if pending is None:
                break
            n,q,ticket,original,extra=pending
            check(ticket==last+1 and cell.value==-last)
            last=ticket
            db=tables[n]
            install(db,original)
            op=work[n]
            if extra:
                start=now()
                opened,source,names=extra
                mask=phase(setup,q,opened)
                ready=now()
            l0,l1,x=c.query(db)
            pipe.send(l1-l0)
            call,revision,delta=pipe.recv()
            check(call==q.token)
            if delta is not None:
                install(db,delta)
            versions,=db.execute('SELECT DISTINCT gen FROM orders')
            check(versions==(revision,))
            stamp=decide(db)
            if extra:
                # The dispatcher just installed this immutable data on the
                # same connection. No active writer until the sum returns.
                op.arm(revision,version,source,mask,names,delta if delta is not None else original)
                clocks=op.read(ticket)
                check(sum(op.use_count)==op.use_count[op.actual+1]==1)
                result=(op.applied,op.actual,op.mask,op.version,op.progress,start,ready)
            else:
                # Same Work implementation as 291T on the same connection.
                op.first_rows=prev.Work.first_rows.__get__(op)
                clocks=op.read(ticket)
                del op.first_rows
                result=(0,-2,0,0,0,0,0)
            r0,r1,y=c.query(db)
            check(x==y==clocks[-1])
            pipe.send((call,stamp,clocks,r1-r0,versions[0],copy(db),result))


def receiver(pipe,revision,cell):
    with pipe:
        pipe.send(True)
        while True:
            pending=pipe.recv()
            if pending is None:
                break
            token,names,ticket,upgraded=pending
            pipe.send(True)
            frame=pipe.recv_bytes()
            with revision.get_lock():
                gen=revision.value
                reply=unpack(frame,(token,names),gen,now()) if frame else None
                observed=cell.value
                provisional=prev.receive_active(reply,True,ticket,observed)
                if upgraded:
                    # Do not publish a provisional record if the operation
                    # finished in between reading its state and storing it.
                    first_record=now()
                    accepted=commit_copy(ticket,observed,cell.value,provisional)
                    stamp=now()
                    accepted=commit_copy(ticket,observed,cell.value,accepted)
                    stamp=now()
                else:
                    accepted=provisional
                    first_record=stamp=now()
            pipe.send((reply,stamp,gen,accepted,observed,first_record,provisional))


async def trial(reader,sink,revision,setup,n,initial,revision_event,cell,ticket,upgraded):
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
        reader.send((n,q,ticket,state.image,(opened,source,names) if upgraded else None))
        left=receive(reader)
        sink.send((q.token,names,ticket,upgraded))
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
        permit=may_send(cell,ticket)
        seen=now()
        answer=live(state,packet,q,clients,tasks,gen,db,changes)
        verified=now()
        check(answer is not None)
        owner=-1 if answer.task is None else names.index(answer.task)
        frame=WIRE.pack(token,gen,owner,answer.phases,source)
        sent_frame=int(permit and cell.value==ticket)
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
        reply,received,received_gen,accepted,observed,validation,provisional=receive(sink)
        label,remote,clocks,right,read_gen,dispatched,local=receive(reader)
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
        if upgraded:
            check(local[1:4]==(which,answer.phases,gen))
        return record,(start,active,*times,verified,send,received,demand,admit,notified,
                       begin,end,left,right,which,answer.phases,revoked,gen,read_gen,
                       received_gen,committed,first_input,source,feed,ready,old_first,mirror,recheck,
                       ticket,progress,published,end,retired,returned,seen,sent_frame,accepted,observed,*local,validation,provisional)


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
        for target,extra in ((serve,(cell,revision.get_obj())),(receiver,(revision,cell))):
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
             ticket,progress,published,finish,retired,returned,seen,sent_frame,accepted,observed,
             used,local_owner,mask,local_gen,dispatch_check,worker_setup,worker_ready,validation,
             provisional)=line
            check(first_input<start<=active<=notified<=demand<admit<=begin<end<committed
                  and entry<snap<=parts<issued<=checked<=sent<=got<committed
                  and min(left,right)>0 and gen==read_gen==sink_gen==1+int(mode==6))
            check(active<=notified<=checked and revoked==int(mode==6))
            check(first_input<source==old_first<feed<ready<start and got-source<=s.LIMIT_NS)
            check(feed<=entry<issued<=ready and sent<=mirror<=recheck<=committed)
            check(max(got,returned)<=recheck and begin<progress<=published<end==finish<=retired<returned)
            check(notified<=seen<=checked and sent_frame in (0,1))
            check(provisional==int(bool(sent_frame and observed==ticket)) and accepted<=provisional)
            check(sent<=validation<=got)
            check(not sent_frame or progress<=seen<=sent)
            if method:
                check((which,phases,gen)==(local_owner,mask,local_gen))
                check(progress==dispatch_check<=used<=published<end and ready<worker_setup<worker_ready<start)
            else:
                check(used==mask==local_gen==worker_setup==worker_ready==0 and local_owner==-2)
                check(provisional==accepted)
            ok=which==target
            budget=min(left,right)
            bounded=got-start<budget and got-start<=s.LIMIT_NS and got<end
            valid=bool(accepted and progress<=sent<=got<end and observed==ticket)
            passed=bounded and valid
            full=passed and got-first_input<budget and got-first_input<=s.LIMIT_NS and got<end
            local_ok=bool(method and ok and progress<=used<end and used-start<budget
                          and used-start<=s.LIMIT_NS)
            outcomes.append(passed)
            tally=dict(n=1,local_timely=int(local_ok and target!=-1),
                       local_live=int(bool(method and progress<=used<end)),
                       local_unique=int(bool(method and target!=-1 and progress<=used<end)),
                       local_mirror=int(local_ok and target!=-1 and mirror<end and mirror-start<budget),
                       retracted=provisional-accepted,
                       correct=int(ok),same=int(phases==src['answer'][1] and ok),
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
            if method:
                intervals.update(local=used-start,apply=used-progress,worker_setup=worker_ready-worker_setup,
                                 local_first=used-first_input,local_source=used-source,
                                 review=got-validation)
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
            counts[f'{method}/{size}']['local_cells_passed']=sum(counts[k]['local_timely']>=26 for k in keys)
            counts[f'{method}/{size}']['cells_passed']=sum(counts[k]['timely']>=26 for k in keys)
    return dict(raw=c.a.c.digest(RAW),pins=lock,counts=counts,medians_ns=medians,
                corporate=None,study='local application and separate notification')


if __name__=='__main__':
    args=sys.argv[1:]
    check(args in ([],['--pin'],['--collect'],['--score']))
    prev.prev.prev.controls()
    if args==['--pin']:
        print(store(LOCK,pins(),True))
    elif args==['--collect']:
        print(measure())
    else:
        print(store(SCORE,score(),args==['--score']))
