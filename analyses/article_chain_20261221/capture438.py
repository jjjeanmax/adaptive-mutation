"""438. Two serial processes, SQLite in RAM, no waiting for a phase estimate."""
from collections import Counter
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture436 import sha256, fit, DATA, require, commit, digest, records, matches, window, MODES
from phase_route438 import Binding, Ticket, Route, acceptable, SOURCE, COPY


M = 5938
SEED = 438
METHODS = ('controlA','controlB','direct','preview')
CASES = ('same','owner','path','both','return','cancel')
CELLS = ('current_local','current_origin','stale_local','stale_origin')
ARMS = [(k,m) for k in range(2) for m in METHODS]
# Route tag plus a 4 KiB body. Current copies have identical application bytes.
PAYLOAD = {SOURCE:b'O'+DATA, COPY:b'C'+DATA, 'stale':b'C'+DATA[::-1]}


def payload_for(ticket):
    if ticket.route==COPY and ticket.origin!=ticket.replica:
        return PAYLOAD['stale']
    return PAYLOAD[ticket.route]


def executor(pipe):
    table = fit().table
    pipe.send(len(table))
    while True:
        job = pipe.recv()
        if job is None:
            break
        history = now()
        entries,method = job
        observer = None if method is None else Route(table,entries,method=='preview')
        ticket = pipe.recv()
        initial = arrived = now()
        first = None
        rejected = 0
        while True:
            sent = now()
            pipe.send(ticket)
            if observer is not None:
                p = observer.start(ticket)
                if method=='preview' and not rejected:
                    first = (p.ticket,p.mask,now())
            accepted = pipe.recv()
            ack = now()
            output = None if observer is None else observer.finish(accepted)
            received = now()
            if accepted is None:
                require(output is None and not rejected)
                rejected += 1
                ticket = pipe.recv()
                arrived = now()
                if ticket is None:
                    if observer is not None:
                        observer.close()
                    pipe.send((rejected,first,None))
                    break
                continue
            require(accepted==ticket and (output is None)==(observer is None))
            body = pipe.recv_bytes()
            end = now()
            require(body==payload_for(ticket))
            pipe.send((rejected,first,(output,history,initial,arrived,sent,ack,received,end)))
            break
    pipe.close()


def unpack(row):
    return Ticket(Binding(*row[:7]),*row[7:])


def parts(ticket):
    return (*ticket.binding,*ticket[1:])


class Service:
    """A single event loop. Ledger, not the estimate, determines each read."""
    def __init__(self):
        self.db = sqlite3.connect(':memory:',isolation_level=None)
        self.sql = self.db.execute
        self.db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE original(k INTEGER PRIMARY KEY, body BLOB);
        CREATE TABLE cached(k INTEGER PRIMARY KEY, body BLOB);
        CREATE TABLE ledger(cmd INTEGER PRIMARY KEY, gen INTEGER, step INTEGER,
          rev INTEGER, owner INTEGER, channel INTEGER, op TEXT, origin INTEGER,
          replica INTEGER, route INTEGER);
        CREATE TABLE delivered(cmd INTEGER PRIMARY KEY, gen INTEGER, owner INTEGER,
          route INTEGER, bytes INTEGER);
        CREATE TABLE audit(n INTEGER PRIMARY KEY, kind TEXT, gen INTEGER, owner INTEGER);
        CREATE TRIGGER offered AFTER INSERT ON ledger BEGIN
          INSERT INTO audit(kind,gen,owner) VALUES('offer',NEW.gen,NEW.owner);
        END;
        CREATE TRIGGER modified AFTER UPDATE ON ledger BEGIN
          INSERT INTO audit(kind,gen,owner) VALUES('change',NEW.gen,NEW.owner);
        END;
        CREATE TRIGGER sent AFTER INSERT ON delivered BEGIN
          INSERT INTO audit(kind,gen,owner) VALUES('issued',NEW.gen,NEW.owner);
        END;
        """)
        self.sql('INSERT INTO original VALUES(1,?)',(PAYLOAD[SOURCE],))
        self.sql('INSERT INTO cached VALUES(1,?)',(PAYLOAD[COPY],))
        self.sql('INSERT INTO cached VALUES(2,?)',(PAYLOAD['stale'],))
        self.reads = []
        def access(route,data):
            self.reads.append(route)
            return data
        self.db.create_function('access',2,access)
        self.audit = Counter()

    def admit(self,request):
        require(acceptable(request))
        row = self.sql('DELETE FROM ledger WHERE cmd=? AND gen=? AND step=? AND rev=? '
                       'AND owner=? AND channel=? AND op=? AND origin=? AND replica=? '
                       'AND route=? RETURNING *',parts(request)).fetchone()
        return None if row is None else unpack(row)

    def serve(self,pipe,method,entries,offers):
        """None at the end of offers means revocation without replacement."""
        sql = self.sql
        self.reads.clear()
        begin = now()
        pipe.send((entries,method if method in METHODS[2:] else None))
        sql('INSERT INTO ledger VALUES(?,?,?,?,?,?,?,?,?,?)',parts(offers[0]))
        first = unpack(sql('SELECT * FROM ledger').fetchone())
        initial = issued = now()
        pipe.send(first)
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
            self.audit['refused'] += 1
            pipe.send(None)
            row = sql('SELECT * FROM ledger').fetchone()
            fresh = None if row is None else unpack(row)
            require(fresh==last)
            issued = now()
            pipe.send(fresh)
            if fresh is not None:
                request = pipe.recv()
                admitted = self.admit(request)
                accepted = now()
                require(request==fresh)
        if last is not None:
            require(admitted==last)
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
        rejected,preview,final = pipe.recv()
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
            output,history,received,arrival,sent,ack,done,end = final
            require(begin<=history<=received<=arrival<=sent<=accepted<=ack<=done<=end)
            require(begin<=initial<=received<=submitted<=edited<=accepted<=read<=end)
            require(initial<=issued<=arrival)
            if rejected:
                require(edited<=issued)
            require((output is None)==(method in METHODS[:2]))
            if output is not None:
                require(output.ticket==admitted)
                self.audit['outputs'] += 1
            base = (begin,history,initial,received,issued,arrival,sent,accepted)
            event = read if output is None else done
            intervals = tuple(event-s for s in base)
            if preview is not None:
                require(received<=preview[2]<=ack)
                preview = (first.route,preview[1],tuple(preview[2]-s for s in base[:4]),
                           preview[2]<read,preview[2]<edited)
            result = (intervals,read-event,ack-accepted,end-begin,
                      None if output is None else output.mask,preview)
        require(sql('SELECT kind,gen,owner FROM audit ORDER BY n').fetchall()==expected)
        sql('DELETE FROM audit')
        sql('DELETE FROM delivered')
        return result


def assignment(seq,op,ids,target,cell,case):
    steps,revisions,owners,channel,version = ids
    stale,force_origin = divmod(cell,2)
    # The *application* explicitly chooses the path. Conditional on the same
    # version pair, either path is possible. Only the resulting ticket travels.
    current = SOURCE if force_origin else COPY
    same = (target,current)
    other = (1-target,COPY if current==SOURCE else SOURCE)
    chains = ((same,),((1-target,current),same),((target,other[1]),same),
              (other,same),(same,other,same),(same,None))
    offers = []
    for gen,t in enumerate(chains[case],1):
        if t is None:
            offers.append(None)
            continue
        j,path = t
        b = Binding(seq,gen,steps[j],revisions[j],owners[j],channel,op)
        offers.append(Ticket(b,version,version-stale,path))
    return offers


def side(service,pipe,rng,seq,op,histories,target,case,smoke):
    ids = [rng.sample(range(1,2**30),2) for _ in range(3)]
    channel,version = rng.sample(range(2,2**30),2)
    ids.extend((channel,version))
    order = rng.sample([0,1],2)
    cells = range(4) if case!=5 else (rng.randrange(4),)
    todo = [(cell,k,m) for cell in cells for k,m in ARMS]
    rng.shuffle(todo)
    results = {}
    for cell,k,m in todo:
        seq += 1
        offers = assignment(seq,op,ids,target,cell,case)
        entries = tuple((ids[0][i],ids[1][i],ids[2][i],histories[k][i]) for i in order)
        value = service.serve(pipe,m,entries,offers)
        if case==5:
            require(value is None)
        else:
            require(offers[-1].binding.owner==ids[2][target])
            require(offers[-1].route==(SOURCE if cell%2 else COPY))
            results[k,cell,m] = value
    if case==5:
        return seq,None
    outcomes = []
    for k in range(2):
        groups = []
        for cell in range(4):
            group = tuple(results[k,cell,m] for m in METHODS)
            require(group[2][4]==group[3][4] and (group[2][4] is None)==(not cell%2))
            if smoke:
                from score438 import compare
                compare(group,cell,case,0,1)
            groups.append(group)
        outcomes.append(groups)
    return seq,outcomes


def collect(service,pipe,smoke):
    rng = Random(SEED)
    schedule = [i%5 for i in range(M)]
    rng.shuffle(schedule)
    n = seq = 0
    rows = []
    for name,key,lines in records():
        shift = sha256(('403/'+key).encode()).digest()[0]
        block = []
        for i,j in matches(lines):
            op = lines[0][i][1]
            require(op==lines[1][j][1])
            if op not in 'HJR' and sha256(f'424b/{key}/{i}/{j}'.encode()).digest()[-1]%32:
                continue
            histories = [[window(line,pos,shift,loss) for line,pos in zip(lines,(i,j))]
                         for loss in (False,True)]
            case = schedule[n]
            sides = [None,None]
            for t in rng.sample([0,1],2):
                seq,sides[t] = side(service,pipe,rng,seq,op,histories,t,case,smoke)
            block.append((i,j,case,sides))
            n += 1
            if n%16==0:
                seq,_ = side(service,pipe,rng,seq,op,histories,rng.randrange(2),5,smoke)
            if smoke and n==16:
                require(set(schedule[:n])==set(range(5)))
                return [],seq
        rows.append((name,key,block))
    require(n==M and len(rows)==276)
    return rows,seq


def main():
    smoke = sys.argv[1:]==['--smoke']
    require(smoke or sys.argv[1:]==['--collect'])
    ctx = mp.get_context('spawn')
    pipe,remote = ctx.Pipe()
    child = ctx.Process(target=executor,args=(remote,))
    child.start()
    remote.close()
    service = Service()
    try:
        table_size = pipe.recv()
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
    if smoke:
        print(n,dict(counts))
        return
    hashes = [digest(r) for r in rows]
    header = dict(audit=counts,commands=n,pairs=pairs,seed=SEED,training_rows=table_size,
                  python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
    seal = commit(hashes,header,'seal438.json')
    from score438 import score
    doc = dict(seal=seal,**score(rows))
    require(hashes==[digest(r) for r in rows])
    with (HERE/'results438.json').open('x',encoding='utf8',newline='\n') as out:
        json.dump(doc,out,sort_keys=True,indent=1)
        out.write('\n')
    print(n,doc['results']['full']['preview']['calls']['all'])


if __name__=='__main__':
    main()
