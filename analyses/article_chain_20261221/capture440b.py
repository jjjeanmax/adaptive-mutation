"""Two local readers, one request per new loopback connection, all data in RAM."""
from concurrent.futures import ThreadPoolExecutor
from itertools import count, product
from pathlib import Path
from queue import SimpleQueue
from random import Random
from socket import AF_INET, SOCK_STREAM, socket
from struct import Struct
from threading import Barrier, Lock, Thread
from time import perf_counter_ns as now, sleep
import json
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture440 import fit, require, commit, seal_digest, Branches
from phase_connection440 import Registry
from phase_obligation440 import History

HEADER = Struct('!cII')
REPLY = Struct('!HIII')
PAGE = bytes(range(256))*16
LONG = ('','GXD','GXDCG','GXDCGO','GXDCGOCCC','GXDCGOCCCHJHJHJ')
SHORT = ('','G','G','GO','GOC','GOCHJ')
FINAL = '-DOCHR'
KINDS = ('different','same','both','neither')
LOOP = '127.0.0.1'


def plan(smoke):
    rng = Random(4401 if smoke else 4400)
    cases = []
    for q,kind,i in product(range(1,6),KINDS,range(1 if smoke else 12)):
        who,order = rng.randrange(2),rng.randrange(2)
        jobs = []
        for j in (0,1):
            other = j==who
            history = SHORT[q] if kind=='different' and not other else LONG[q]
            previous = kind=='both' or (kind in ('different','same') and not other)
            jobs.append((history,FINAL[q],previous,q if other else 0))
        cases.append((kind,i,order,jobs))
    rng.shuffle(cases)
    return cases


def exact(s,n):
    b = s.recv(n)
    while len(b)<n:
        x = s.recv(n-len(b))
        if not x:
            raise OSError('truncated local reply')
        b += x
    return b


class Sink:
    def __init__(self):
        self.items,self.receipts = SimpleQueue(),{}
        self.worker = Thread(target=self.collect)
        self.worker.start()

    def collect(self):
        for ticket,v in iter(self.items.get,None):
            self.receipts[ticket] = now(),v

    def close(self):
        self.items.put(None)
        self.worker.join()


class Server:
    def __init__(self):
        self.registry = Registry()
        self.s = socket(AF_INET,SOCK_STREAM)
        self.s.bind((LOOP,0))
        self.s.listen(8)
        self.addr = self.s.getsockname()
        self.pool = ThreadPoolExecutor(max_workers=2)
        self.early,self.late = Sink(),Sink()
        self.seq = count(1)
        self.issued = {}
        self.readings = {}
        self.mutex = Lock()
        self.live = True
        self.listener = Thread(target=self.accept)
        self.listener.start()

    def accept(self):
        while self.live:
            s,_ = self.s.accept()
            if not self.live:
                s.close()
                break
            self.pool.submit(self.respond,s)

    def close(self):
        self.live = False
        with socket(AF_INET,SOCK_STREAM) as wake:
            wake.settimeout(4)
            wake.connect(self.addr)
        self.listener.join()
        self.s.close()
        self.pool.shutdown()
        self.early.close()
        self.late.close()
        require(self.registry.empty())

    def respond(self,s):
        with s:
            s.settimeout(5)
            raw,primary,child = HEADER.unpack(exact(s,HEADER.size))
            op = raw.decode('ascii')
            seen = now()
            found = self.registry.receive(s.getsockname(),s.getpeername(),('page',op))
            require(found is not None)
            ticket,payload = found
            accepted = now()
            if payload:
                self.late.items.put((ticket,payload))
            read = now()
            page = bytes(bytearray(PAGE))
            with self.mutex:
                stamp = next(self.seq)
                if primary:
                    require(self.issued[primary]==0)
                if child:
                    require(primary and self.issued[child]==primary)
                if op=='O':
                    primary,child = next(self.seq),0
                    self.issued[primary] = 0
                elif op=='J':
                    require(primary)
                    child = next(self.seq)
                    self.issued[child] = primary
                elif op=='R':
                    require(primary and child)
                status = 404 if op=='X' else 401 if op=='C' and not primary else 200
                self.readings[ticket] = (seen,accepted,read,stamp,op,status)
            s.sendall(REPLY.pack(status,primary,child,stamp)+page)


class Consumer:
    """Independent local record of the destination of the returned page."""
    def __init__(self,prior):
        self.db = sqlite3.connect(':memory:',isolation_level=None)
        self.db.executescript("""
        CREATE TABLE copies(k INTEGER PRIMARY KEY, rev INTEGER, data INTEGER);
        CREATE TABLE wanted(k INTEGER PRIMARY KEY, rev INTEGER);
        CREATE TABLE applied(k INTEGER, rev INTEGER, usage INTEGER, result INTEGER);
        CREATE TABLE audit(oldrev INTEGER, revision INTEGER, usage INTEGER, result INTEGER);
        CREATE TRIGGER observed AFTER INSERT ON applied BEGIN
          INSERT INTO audit VALUES ((SELECT rev FROM copies WHERE k=new.k),
                                     new.rev,new.usage,new.result);
          INSERT OR REPLACE INTO copies VALUES(new.k,new.rev,new.result);
          DELETE FROM wanted WHERE k=new.k AND rev=new.rev;
        END;
        """)
        if prior:
            self.db.execute('INSERT INTO copies VALUES(1,1,7)')
        self.db.execute('INSERT INTO wanted VALUES(1,2)')

    def request(self):
        prev,active = self.db.execute(
            'SELECT EXISTS(SELECT 1 FROM copies WHERE k=1 AND rev=1),'
            'EXISTS(SELECT 1 FROM wanted WHERE k=1 AND rev=2)').fetchone()
        return bool(prev),bool(active)

    def apply(self,usage,page):
        # Fabricated maintenance check and five independent uses of local data.
        if usage==0:
            value = sum(page)%997
        elif usage==1:
            value = len(set(page))
        elif usage==2:
            value = int(page[9]<page[10])
        elif usage==3:
            value = sum(page[:32])
        elif usage==4:
            value = page[31]*256+page[63]
        else:
            value = int.from_bytes(page[-4:],'big')
        self.db.execute('INSERT INTO applied VALUES(1,2,?,?)',(usage,value))
        end = now()
        record, = self.db.execute('SELECT * FROM audit')
        require(not self.db.execute('SELECT * FROM wanted').fetchall())
        return end,record


def execute(server,branches,job,rep,gate):
    history,final,prior,usage = job
    db = Consumer(prior)
    gate.wait(timeout=10)
    start = now()
    model = History(branches) if branches else None
    primary = child = 0
    trace = []
    for i,op in enumerate(history+final):
        goal = i==len(history)
        before = bool(primary),bool(child)
        flags = db.request() if goal else (False,False)
        if goal:
            begin = now()
            if rep%3==2:
                sleep(.28)
        sent = now()
        pred = model.issue(i,op,*flags) if model else ()
        with socket(AF_INET,SOCK_STREAM) as s:
            s.settimeout(5)
            s.connect(server.addr)
            ticket = server.registry.post(s.getsockname(),s.getpeername(),('page',op),pred)
            if model:
                server.early.items.put((ticket,pred))
            s.sendall(HEADER.pack(op.encode('ascii'),primary,child))
            ans = exact(s,REPLY.size+len(PAGE))
            code,main,peer,stamp = REPLY.unpack_from(ans)
            page = ans[REPLY.size:]
            require(server.registry.finish(ticket) and page==PAGE)
        require((main==primary if op!='O' else main>0 and main!=primary)
                and (peer==child if op!='J' else peer>0 and peer!=child))
        primary,child = main,peer
        if model:
            model.returned(i,code,(i+rep)%32<4)
        trace.append((op,code,before,ticket,stamp,sent,pred))
    end,record = db.apply(usage,page)
    db.db.close()
    return (trace,start,begin,end,record,flags)


def collect(cases):
    branches = Branches(fit())
    server = Server()
    runs = []
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            for kind,rep,order,jobs in cases:
                block = {}
                for active in (order,1-order):
                    gate = Barrier(2)
                    jobs_live = [pool.submit(execute,server,branches if active else None,j,rep,gate)
                                 for j in jobs]
                    block[active] = [f.result() for f in jobs_live]
                runs.append(block)
    finally:
        server.close()
    pins,records = [],[]
    early,late = server.early.receipts,server.late.receipts
    checked = set()
    for block in runs:
        output = []
        for active in (0,1):
            pair = []
            for trace,start,begin,end,record,flags in block[active]:
                calls = []
                for op,code,before,ticket,stamp,sent,pred in trace:
                    seen,accepted,read,actual,verb,result = server.readings[ticket]
                    require((stamp,op,code)==(actual,verb,result) and ticket not in checked
                            and start<=sent<=seen<=accepted<=read<=end)
                    checked.add(ticket)
                    if active:
                        a,p = early[ticket]
                        b,r = late[ticket]
                        require(p==pred==r and sent<=a and accepted<=b)
                    else:
                        a = b = None
                        require(ticket not in early and ticket not in late)
                    calls.append((op,code,before,sent,seen,accepted,read,a,b,pred))
                pair.append((calls,start,begin,end,record,flags))
            output.append(pair)
        records.append(output)
        pins.append(seal_digest(output))
    require(len(checked)==len(server.readings)==2*len(early)==2*len(late))
    return records,pins,dict(registrations=len(checked),deliveries=len(early),targets=2*len(records))


def main():
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    smoke = sys.argv[1]=='--smoke'
    cases = plan(smoke)
    rows,pins,info = collect(cases)
    seal = None if smoke else commit(pins,info,'seal440b.json')
    from score440b import score
    doc = dict(seal=seal,**score(cases,rows))
    require([seal_digest(row) for row in rows]==pins)
    if not smoke:
        with (HERE/'results440b.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write('\n')
    print(info,doc['groups']['all']['full']['base'])


if __name__=='__main__':
    main()
