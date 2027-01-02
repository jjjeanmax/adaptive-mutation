"""One local claim race, optional handback and ten reads on its final worker.

The observer sees precomputed masks and either an external registration
or the active execution context, never the truth, data value or journal.
Silent handback invalidates the registration. Outside also withholds the
local context. No control incurs a second race. No masks are evaluated
on the shared admission path.
"""
from concurrent.futures import ThreadPoolExecutor
from queue import Queue
import sqlite3
from threading import Barrier, Lock, get_ident
from time import perf_counter_ns as now


MODES=('keep','retry','lost','silent','outside')
ORDER=('open','copy','first','union','current','direct9','joint','local','local9','local_joint')
_TIMEOUT=10
_START=object()
_EXIT=object()


def _pair(values):
    pair=tuple(values)
    if len(pair)!=2 or any(type(x) is not int or not 1<=x<64 for x in pair):
        raise ValueError('two nonempty six-bit sets required')
    return pair


def _choose(owner,pair):
    return pair[0]|pair[1] if owner is None else pair[owner]


def _journal(slot):
    # Each executor has one persistent thread. Its private receipt table
    # records its own slot; no worker can use the other connection.
    db=sqlite3.connect(':memory:')
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE identity(slot INTEGER PRIMARY KEY);
        CREATE TABLE inbox(step TEXT PRIMARY KEY, number INTEGER);
        CREATE TABLE ledger(step TEXT PRIMARY KEY, worker INTEGER, number INTEGER);
        CREATE TRIGGER record_result AFTER INSERT ON inbox BEGIN
            INSERT INTO ledger SELECT NEW.step,slot,NEW.number FROM identity;
        END;
    """)
    db.execute('INSERT INTO identity VALUES(?)',(slot,))
    db.commit()
    return db


def _reads(db,source,order,first,owner,local,profiles):
    phase,direct9,joint=profiles
    masks={}
    steps={}
    for r in order:
        # Evaluate the current method independently. Reset only the
        # local decision slot. Controls bypass selection and its timestamp.
        box=None
        control=r in ('open','copy')
        start=now()
        if control:
            issued=start
        else:
            if r=='first':
                box=phase[first]
            elif r=='union':
                box=phase[0]|phase[1]
            elif r=='current':
                box=_choose(owner,phase)
            elif r=='direct9':
                box=_choose(owner,direct9)
            elif r=='joint':
                box=_choose(owner,joint)
            elif r=='local':
                box=_choose(local,phase)
            elif r=='local9':
                box=_choose(local,direct9)
            else:
                box=_choose(local,joint)
            issued=now()
        # This is the ordinary reader's work even without an estimate.
        # SQLite binds the argument on execute, after the read boundary.
        cursor=source.cursor()
        params=(1,)
        edge=now()
        number,=cursor.execute('SELECT number FROM source WHERE id=?',params).fetchone()
        cursor.close()
        db.execute('INSERT INTO inbox VALUES(?,?)',(r,number))
        db.commit()
        finished=now()
        steps[r]=(start,issued,edge,finished)
        if not control:
            masks[r]=box
    rows=db.execute('SELECT step,worker,number FROM ledger').fetchall()
    return masks,steps,rows


def _worker(slot,db,source,ready,queue,mode,profiles,order):
    db.executescript('DELETE FROM inbox; DELETE FROM ledger;')
    ready.wait(_TIMEOUT)
    ticket=queue.get(timeout=_TIMEOUT)
    take=now()
    thread=get_ident()
    if ticket is _EXIT:
        return thread,None
    if ticket is _START:
        first,claim=slot,take
        if mode!='keep':
            # Relinquish this call before touching its data. This worker
            # exits the race permanently. Only its competitor may dequeue.
            returned=now()
            queue.put((first,claim,returned))
            return thread,None
        returned=None
        queue.put(_EXIT)
    else:
        first,claim,returned=ticket
        if first==slot or mode=='keep':
            raise RuntimeError('unexpected second claim')
    if mode=='lost':
        owner=None
    elif mode in ('silent','outside'):
        owner=first
    else:
        owner=slot
    local=None if mode=='outside' else slot
    known=now()
    masks,steps,rows=_reads(db,source,order,first,owner,local,profiles)
    return thread,(first,owner,local,claim,returned,take,known,masks,steps,rows)


class Race:
    """Run one call at a time. Physical slots 0 and 1 are not phase labels.

    All stamps are absolute perf_counter_ns samples. 'return' precedes
    putting the ticket back. 'ready' follows identification of the external
    owner and active local slot, before any selection. No common acceptance
    timestamp is used. Per-method stamps are (start, issued,
    before_execute, after_commit). Setup and racing are outside those
    ten durations. The two open executions have issued == start. The
    interval from take to any later step includes earlier executions.
    """
    def __init__(self):
        self.lock=Lock()
        self.source=None

    def __enter__(self):
        if self.source is not None:
            raise RuntimeError('race already active')
        # Main thread writes before release and waits for both workers
        # before mutating again. Exactly one worker reads this source.
        self.source=sqlite3.connect(':memory:',check_same_thread=False)
        self.pools=[]
        self.journals=[]
        try:
            self.source.executescript("""
                PRAGMA temp_store=MEMORY;
                CREATE TABLE source(id INTEGER PRIMARY KEY, number INTEGER);
            """)
            for i in range(2):
                executor=ThreadPoolExecutor(1)
                self.pools.append(executor)
                self.journals.append(executor.submit(_journal,i).result(_TIMEOUT))
        except BaseException:
            self.__exit__(None,None,None)
            raise
        return self

    def __exit__(self,*exc):
        with self.lock:
            try:
                for pool,db in zip(self.pools,self.journals):
                    pool.submit(db.close).result(_TIMEOUT)
            finally:
                for pool in self.pools:
                    pool.shutdown(wait=True)
                self.source.close()
                self.source=None

    def run(self,mode,value,phase,direct9,joint,order):
        order=tuple(order)
        if mode not in MODES or len(order)!=len(ORDER) or set(order)!=set(ORDER):
            raise ValueError('invalid mode or method order')
        if type(value) is not int or not -(1<<63)<=value<(1<<63):
            raise ValueError('expected one SQLite integer')
        profiles=tuple(map(_pair,(phase,direct9,joint)))
        with self.lock:
            if self.source is None:
                raise RuntimeError('use Race as a context manager')
            self.source.execute('INSERT OR REPLACE INTO source VALUES(1,?)',(value,))
            self.source.commit()
            ready=Barrier(3)
            queue=Queue()
            jobs=[p.submit(_worker,i,self.journals[i],self.source,ready,queue,
                           mode,profiles,order) for i,p in enumerate(self.pools)]
            ready.wait(_TIMEOUT)
            release=now()
            queue.put(_START)
            outcomes=[job.result(_TIMEOUT) for job in jobs]
            if len({ident for ident,_ in outcomes})!=2 or not queue.empty():
                raise RuntimeError('incomplete race')
            (slot,data),=[(i,result) for i,(_,result) in enumerate(outcomes)
                          if result is not None]
            first,owner,local,claim,returned,take,known,masks,steps,rows=data
            readers={i for _,i,_ in rows}
            values={name:v for name,_,v in rows}
            if readers!={slot} or len(rows)!=len(ORDER) or values!=dict.fromkeys(ORDER,value):
                raise RuntimeError('receipt mismatch')
            reader,=readers
            if local is not None and local!=reader:
                raise RuntimeError('local worker and journal disagree')
            logical=dict(winner=first,reader=reader,owner=owner,local=local,masks=masks,values=values)
            timing={'release':release,'claim':claim,'return':returned,'take':take,
                    'ready':known,'steps':steps}
            return logical,timing
