"""290T. Single writer, two numeric work items, monotonic generation."""
from base64 import b64encode, b64decode
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from statistics import median
from typing import NamedTuple
from types import MappingProxyType as immutable
import asyncio
import json
import sqlite3
import sys
import zlib

import diagnostic289t as prev
from diagnostic289t import (HERE, a, c, check, now, receive, s, store, d, serve,
                            copy, stream, seal, WIRE, receiver)

LOCK = HERE/'pins290t.json'
RAW = HERE/'timing290t.json'
SCORE = HERE/'scores290t.json'
FIELDS = prev.FIELDS+('mirror','recheck')


def pins():
    paths=(HERE/'PLAN290T.md', Path(__file__), HERE/'audit290t.py',HERE/'test290t.py')
    return prev.pins() | {p.name:c.a.c.digest(p) for p in paths}


class State(NamedTuple):
    decision: tuple
    image: tuple
    minima: tuple
    versions: tuple
    planned: bool
    done: tuple
    fragments: tuple
    missing: tuple


def make(record,packet,image):
    # No flag, schedule, later input or label is passed to the constructor.
    check(packet.scopes==record.scopes and packet.call==record.call and
          a.current(packet,record.call,record.scopes,now())==packet.value)
    fragments=tuple(immutable(dict(o.pieces)) for o in record.orders)
    done=tuple(immutable(dict(j.pieces)) for j in record.journal)
    missing=tuple(frozenset(k for k,v in w.items() if h.get(k)!=v)
                  for w,h in zip(fragments,done,strict=True))
    cache={k.slot:k.version for k in record.batch.copies}
    versions=tuple(cache[r.record.waiting.slot] for r in record.batch.requests)
    minima=tuple(r.minimum for r in record.batch.requests)
    for tables,sources in zip(image[:2],(record.orders,record.journal),strict=True):
        check(sorted(tables)==sorted((x.scope.task,p,v) for x in sources for p,v in x.pieces))
    return State(packet,image,minima,versions,record.batch.scheduled,done,fragments,missing)


def revise(state):
    # This command executes only after activation. It has no reference to a later
    # observation. The restricted two-row transaction reproduces switch() in 286.
    old=state.decision
    wanted=[]
    changed=[]
    needs=[]
    minima=[]
    scopes=[]
    for i,scope in enumerate(old.scopes):
        w=state.fragments[i].copy()
        h=state.done[i]
        check(len(w)==len(h)==3 and w.keys()=={'0','1','2'})
        missing=w.keys()-h.keys()
        left=state.missing[i]
        if missing:
            check(len(missing)==1 and '3' in h)
            part=missing.pop()
            del w[part]
            w['3']=h['3']
            left=left-{part}
        else:
            w['0']+=1
            left=left-{'0'} if w['0']==h['0'] else left|{'0'}
        needs.append(left)
        changed.append(immutable(w))
        wanted.extend((scope.task,p,v) for p,v in w.items())
        ver=state.versions[i]
        minimum=ver-1 if state.minima[i]>ver else ver+1
        check(0<=minimum<=scope.version)
        minima.append(minimum)
        scopes.append(scope._replace(generation=scope.generation+1))
    pick=None
    if not state.planned and bool(needs[0])!=bool(needs[1]):
        pick=scopes[0 if needs[0] else 1].task
    image=(tuple(sorted(wanted)),*state.image[1:-1],
           tuple(sorted((u.task,u.generation) for u in scopes)))
    # Evidence for the phase is unchanged. The call, receipts, copies, waiting
    # futures and accepted source are immutable. Never renew the original TTL.
    value=old.value._replace(task=pick)
    updated=old._replace(scopes=tuple(scopes),at=now(),value=value)
    return State(updated,image,tuple(minima),state.versions,state.planned,
                 state.done,tuple(changed),tuple(needs))


def live(state,packet,q,clients,tasks,gen,db,changes):
    if (packet is not state.decision or q!=packet.call or db.total_changes!=changes
            or db.in_transaction or len(clients)!=2 or len(tasks)!=2
            or not packet.first<=packet.at<now()<=packet.first+s.LIMIT_NS):
        return None
    for i in (0,1):
        w=clients[i]
        t=tasks[i]
        if (w.scope!=packet.scopes[i] or w.scope.generation!=gen
                or t.done() or w.result.done() or t._fut_waiter is not w.result):
            return None
    return packet.value



async def trial(reader,sink,revision,setup,n,initial,revision_event):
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
        reader.send((n,q.token,True,state.image))
        left=receive(reader)
        sink.send((q.token,names,True))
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
        answer=live(state,packet,q,clients,tasks,gen,db,changes)
        verified=now()
        check(answer is not None)
        owner=-1 if answer.task is None else names.index(answer.task)
        frame=WIRE.pack(token,gen,owner,answer.phases,source)
        send=now()
        sink.send_bytes(frame)
        # Reproduce the original SQL write with separate mirrors only. The
        # operation reader has already been sent the authoritative new image.
        if change:
            workers=[c.Client(sc,w.slot,w.result) for sc,w in zip(record.scopes,clients,strict=True)]
            a.switch(db,workers)
            check(tuple(w.scope for w in workers)==packet.scopes)
        mirror=now()
        reply,received,received_gen=receive(sink)
        label,remote,begin,end,value,right,read_gen,dispatched=receive(reader)
        check(reply==(q.token,gen,*answer) and label==q.token and value==n*(n+1)//2)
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
                       received_gen,committed,first_input,source,feed,ready,old_first,mirror,recheck)


async def run(reader,sink,revision,rows):
    setup=c.f.model()
    out=[]
    for row,(block,n,mode,side) in zip(rows,a.schedule(),strict=True):
        previous=row['previous']
        initial=d.inputs((previous or row)['observation'])
        results=[None]*2
        order=(0,1) if (block+mode+side)%2==0 else (1,0)
        for method in order:
            if method:
                record,line=await trial(reader,sink,revision,setup,n,initial,lambda: previous is not None)
            else:
                record,line=await prev.trial(reader,sink,revision,setup,n,initial,previous is not None)
                line=(*line,0,0)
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
    conns,procs=[],[]
    try:
        for target,extra in ((serve,()),(receiver,(revision,))):
            source,peer=ctx.Pipe()
            worker=ctx.Process(target=target,args=(peer,*extra),daemon=True)
            worker.start()
            peer.close()
            conns.append(source)
            procs.append(worker)
            check(receive(source))
        values=asyncio.run(run(*conns,revision,data['rows']))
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
             first_input,source,feed,ready,old_first,mirror,recheck)=line
            check(first_input<start<=active<=notified<=demand<admit<=begin<end<committed
                  and entry<snap<=parts<issued<=checked<=sent<=got<committed
                  and min(left,right)>0 and gen==read_gen==sink_gen==1+int(mode==6))
            check(active<=notified<=checked and revoked==int(mode==6))
            check(first_input<source==old_first<feed<ready<start and got-source<=s.LIMIT_NS)
            check((notified<=entry) if mode==6 and not method else (feed<=entry<issued<=ready))
            if method:
                check(sent<=mirror<=recheck<=committed and max(got,end)<=recheck)
            else:
                check(mirror==recheck==0)
            ok=which==target
            budget=min(left,right)
            passed=got-start<budget and got-start<=s.LIMIT_NS and got<end
            full=got-first_input<budget and got-first_input<=s.LIMIT_NS and got<end
            outcomes.append(passed)
            tally=dict(n=1,correct=int(ok),same=int(phases==src['answer'][1] and ok),
                       stale_withheld=revoked,required_rejections=int(mode==6),
                       q0=int(phases==1),strict_q0=int(phases==1 and passed),
                       unique=int(target!=-1),timely=int(ok and target!=-1 and passed),
                       within=int(got-start<=s.LIMIT_NS),before_end=int(got<end),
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
            if method:
                intervals.update(mirror=mirror-start,both=max(mirror,got,demand)-start,
                                 audited=recheck-first_input)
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
                corporate=None,study='paired incremental local ownership')


if __name__=='__main__':
    args=sys.argv[1:]
    check(args in ([],['--pin'],['--collect'],['--score']))
    prev.controls()
    if args==['--pin']:
        print(store(LOCK,pins(),True))
    elif args==['--collect']:
        print(measure())
    else:
        print(store(SCORE,score(),args==['--score']))
