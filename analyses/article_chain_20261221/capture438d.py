"""438D. Observer collocated with the admitting service. No phase sent to client."""
import json
import multiprocessing as mp
from pathlib import Path
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture438 import (Service, executor, collect, fit, parts, unpack, METHODS, SEED,
                        M, ARMS, DATA, require, commit, digest, Route, SOURCE, COPY)


class Owner(Service):
    def __init__(self):
        super().__init__()
        self.table = fit().table
        self.costs = []

    def serve(self,pipe,method,entries,offers):
        """None at the end of offers means revocation without replacement."""
        sql = self.sql
        self.reads.clear()
        observer = preview = output = None
        setup = 0
        begin = now()
        # Even the two controls carry the same histories. No observer on client.
        pipe.send((entries,None))
        sql('INSERT INTO ledger VALUES(?,?,?,?,?,?,?,?,?,?)',parts(offers[0]))
        first = unpack(sql('SELECT * FROM ledger').fetchone())
        initial = issued = now()
        pipe.send(first)
        active = first
        if method=='preview':
            start = now()
            observer = Route(self.table,entries,True)
            setup = now()-start
            p = observer.start(first)
            preview = (p.ticket,p.mask,now())
        request = pipe.recv()
        submitted = now()
        require(request==first==offers[0])
        last = first
        for change in offers[1:]:
            b = last.binding
            if change is None:
                cursor = sql('DELETE FROM ledger WHERE cmd=? AND gen=?',
                             (b.command,b.generation))
            else:
                cursor = sql('UPDATE ledger SET gen=?,step=?,rev=?,owner=?,channel=?,op=?,'
                             'origin=?,replica=?,route=? WHERE cmd=? AND gen=?',
                             (*parts(change)[1:],b.command,b.generation))
            require(cursor.rowcount==1)
            last = change
        edited = now()
        admitted = self.admit(request)
        accepted = now()
        if len(offers)>1:
            require(admitted is None and not self.reads)
            if observer is not None:
                require(observer.finish(None) is None)
            self.audit['refused'] += 1
            pipe.send(None)
            row = sql('SELECT * FROM ledger').fetchone()
            fresh = None if row is None else unpack(row)
            require(fresh==last)
            issued = now()
            pipe.send(fresh)
            if fresh is not None:
                active = fresh
                if observer is not None:
                    observer.start(fresh)
                request = pipe.recv()
                admitted = self.admit(request)
                accepted = now()
                require(request==fresh)
        if last is None:
            if observer is not None:
                observer.close()
            require(output is None)
        else:
            require(admitted==last)
            if method=='direct':
                start = now()
                observer = Route(self.table,entries,False)
                setup = now()-start
                observer.start(active)
            if observer is not None:
                output = observer.finish(admitted)
                # The answer becomes available at the owner, not the client.
                published = now()
            pipe.send(admitted)
            read = now()
            if admitted.route==SOURCE:
                payload, = sql('SELECT access(1,body) FROM original WHERE k=1').fetchone()
            else:
                payload, = sql('SELECT access(2,body) FROM cached WHERE k=?',
                               (1+admitted.origin-admitted.replica,)).fetchone()
            pipe.send_bytes(payload)
            sql('INSERT INTO delivered VALUES(?,?,?,?,?)',(
                *admitted.binding[:2],admitted.binding.owner,self.reads[0],len(payload)))
        rejected,client_preview,final = pipe.recv()
        require(client_preview is None)
        require(rejected==int(len(offers)>1) and not sql('SELECT * FROM ledger').fetchall())
        # Retry exactly the initial ticket after a read or a terminal refusal.
        require(self.admit(first) is None)
        self.audit['replay_refused'] += 1
        require((method=='preview')==(preview is not None))
        if preview is not None:
            require(preview[0]==first)
            self.audit['discarded'] += rejected
            self.audit['discarded_before_change'] += int(rejected and preview[2]<edited)
        dest = sql('SELECT * FROM delivered').fetchall()
        expected = [('offer',first.binding.generation,first.binding.owner)]
        expected.extend(('change',t.binding.generation,t.binding.owner)
                        for t in offers[1:] if t is not None)
        if last is None:
            require(not self.reads and not dest and final is None and admitted is None)
            self.audit['cancelled'] += 1
            result = None
        else:
            b = last.binding
            require(self.reads==[last.route] and dest==[(*b[:2],b.owner,last.route,len(DATA)+1)])
            expected.append(('issued',b.generation,b.owner))
            self.audit['copy' if self.reads[0]==COPY else 'source'] += 1
            client,history,received,arrival,sent,ack,done,end = final
            require(client is None)
            require(begin<=history<=received<=arrival<=sent<=accepted<=ack<=done<=end)
            require(begin<=initial<=received<=submitted<=edited<=accepted<=read<=end)
            require(initial<=issued<=arrival)
            if rejected:
                require(edited<=issued)
            require((output is None)==(method in METHODS[:2]))
            if output is not None:
                require(output.ticket==admitted and accepted<=published<=read)
                require(0<=setup<=published-begin)
                if method=='direct':
                    require(setup<=published-accepted)
                self.audit['outputs'] += 1
            base = (begin,history,initial,received,issued,arrival,sent,accepted)
            event = read if output is None else published
            intervals = tuple(event-s for s in base)
            if preview is not None:
                # Owner's tentative computation can precede client receipt.
                require(initial<=preview[2]<=submitted)
                preview = (first.route,preview[1],tuple(preview[2]-s for s in base[:4]),
                           preview[2]<read,preview[2]<edited)
            self.costs.append((method,setup,ack-accepted,read-ack,
                               preview is not None and preview[2][3]<0))
            # In score438 the third coordinate locates when the authoritative
            # acknowledgement arrives, relative to admission. Here they coincide.
            result = (intervals,read-event,0,end-begin,
                      None if output is None else output.mask,preview)
        require(sql('SELECT kind,gen,owner FROM audit ORDER BY n').fetchall()==expected)
        sql('DELETE FROM audit')
        sql('DELETE FROM delivered')
        return result


def main():
    smoke = sys.argv[1:]==['--smoke']
    require(smoke or sys.argv[1:]==['--collect'])
    ctx = mp.get_context('spawn')
    pipe,remote = ctx.Pipe()
    child = ctx.Process(target=executor,args=(remote,))
    child.start()
    remote.close()
    service = Owner()
    try:
        table_size = pipe.recv()
        require(table_size==len(service.table))
        rows,n = collect(service,pipe,smoke)
        pipe.send(None)
    finally:
        pipe.close()
        child.join()
        service.db.close()
    require(child.exitcode==0)
    pairs = 16 if smoke else M
    counts = service.audit
    require(counts['copy']==counts['source']==4*pairs*len(ARMS)==counts['outputs'])
    require(counts['cancelled']==(pairs//16)*len(ARMS))
    require(n==counts['replay_refused']==8*pairs*len(ARMS)+counts['cancelled'])
    require(counts['refused']==counts['discarded']*4)
    require(len(service.costs)==n-counts['cancelled'])
    from score438d import costs
    timing = costs(service.costs,pairs)
    if smoke:
        print(n,dict(counts),timing['direct']['n'])
        return
    hashes = [digest(r) for r in rows]
    header = dict(audit=counts,commands=n,pairs=pairs,seed=SEED,training_rows=table_size,
                  cost_digest=digest(service.costs),
                  python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
    seal = commit(hashes,header,'seal438d.json')
    from score438d import evaluate
    require(digest(service.costs)==header['cost_digest'])
    doc = dict(seal=seal,**evaluate(rows,timing))
    require(hashes==[digest(r) for r in rows])
    with (HERE/'results438d.json').open('x',encoding='utf8',newline='\n') as out:
        json.dump(doc,out,sort_keys=True,indent=1)
        out.write('\n')
    print(n,doc['results']['full']['preview']['calls']['all'])


if __name__=='__main__':
    main()
