"""Serial local handback and delivery of a single prior-outcome bit.

The caller supplies outcomes, not a phase or model answer. A producer on
another thread compares a requested code to one registered past outcome.
Task slots, dispatch generations and operation indices are local transport
identifiers. The caller is responsible for matching the two past outcomes
to the source histories. Nothing here reconstructs those histories.
"""
from contextvars import Context, ContextVar
from queue import SimpleQueue
import sqlite3
from threading import Event, Thread, get_ident
from time import perf_counter_ns as now


MODES=('clean','lost','late','reorder')
ACTIONS=('open','copy','estimate')
_TIMEOUT=10
_ACTIVE=ContextVar('mail_reader')
_DONE=object()
_EXIT=object()


def _produce(address,key,records,mode,outbox,release):
    """Only this thread inspects a registered code to produce a bit."""
    slot,generation,index=address
    response=records[address]==key
    if mode=='lost':
        return
    if mode=='reorder':
        for wrong in [(slot,generation-1,index),(1-slot,generation,index),
                      (slot,generation,index-1)]:
            outbox.put((wrong,not response))
    if release is not None and not release.wait(_TIMEOUT):
        raise RuntimeError('unreleased delayed response')
    outbox.put((address,response))


def _serve(requests):
    while True:
        work=requests.get()
        if work is _EXIT:
            return
        outbox=work[4]
        try:
            _produce(*work)
        except Exception as error:
            outbox.put(error)
        finally:
            outbox.put(_DONE)
            del work,outbox


def _receive(outbox,expected):
    ignored=0
    reply=None
    while True:
        item=outbox.get(timeout=_TIMEOUT)
        if item is _DONE:
            return reply,ignored
        if isinstance(item,Exception):
            raise RuntimeError('producer failed') from item
        address,bit=item
        if address!=expected:
            ignored+=1
            continue
        if type(bit) is not bool or reply is not None:
            raise RuntimeError('malformed or duplicate response')
        reply=bit


def _journal(slot):
    db=sqlite3.connect(':memory:')
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE identity(slot INTEGER PRIMARY KEY);
        CREATE TABLE inbox(id INTEGER PRIMARY KEY, generation INTEGER, number INTEGER);
        CREATE TABLE ledger(id INTEGER PRIMARY KEY, generation INTEGER, worker INTEGER, number INTEGER);
        CREATE TRIGGER record_result AFTER INSERT ON inbox BEGIN
            INSERT OR REPLACE INTO ledger SELECT NEW.id,NEW.generation,slot,NEW.number FROM identity;
        END;
    """)
    db.execute('INSERT INTO identity VALUES(?)',(slot,))
    db.commit()
    return db


def _handback(queue):
    token=queue.get_nowait()
    queue.put(token)
    return _ACTIVE.get()[0]


def _read(queue,source,requests,action,prepare,mode,records):
    generation=queue.get_nowait()
    take=now()
    slot,db,index=_ACTIVE.get()
    key=reply=mask=None
    ignored=0
    issued=take
    release=None
    if action=='estimate':
        key,finish=prepare(slot)
        if key is not None:
            address=slot,generation,index
            if type(key) is not int or address not in records:
                raise ValueError('question needs a registered prior outcome')
            # One return queue per question. A generation cannot leave mail
            # in another generation's queue even after an aborted estimate.
            outbox=SimpleQueue()
            release=Event() if mode=='late' else None
            requests.put((address,key,records,mode,outbox,release))
            if release is None:
                reply,ignored=_receive(outbox,address)
    try:
        if action=='estimate':
            mask=finish(reply)
            if type(mask) is not int or not 1<=mask<=63:
                raise ValueError('invalid phase mask')
            issued=now()
        cursor=source.cursor()
        params=(generation,)
        edge=now()
        number,=cursor.execute('SELECT number FROM source WHERE generation=?',params).fetchone()
        cursor.close()
        db.execute('INSERT OR REPLACE INTO inbox VALUES(1,?,?)',(generation,number))
        db.commit()
        committed=now()
    finally:
        if release is not None:
            release.set()
            late,discarded=_receive(outbox,address)
            if late is None or discarded:
                raise RuntimeError('missing or displaced late response')
    if key is not None and not outbox.empty():
        raise RuntimeError('residual response')
    return dict(key=key,reply=reply,mask=mask,ignored=ignored,take=take,
                issued=issued,edge=edge,committed=committed)


class MailService:
    """One reader thread with two ordered task contexts, one producer.

    start precedes per-call registration, source staging and input delivery.
    take marks receipt after the handback. issued includes prepare, exchange
    and finish. For controls issued=take is a placeholder. edge is just before
    the SELECT and committed just after committing the receipt. Stamps are
    absolute perf_counter_ns. Verification and draining late mail follow
    committed. A lost item closes its queue without a bit, not by timeout.
    ignored counts misaddressed bits only. Modes impose delivery conditions,
    not estimated probabilities of delay, packet loss or reassignment.
    """
    def __init__(self):
        self.source=None
        self.busy=False
        self.generation=0
        self.indices=[0,0]

    def __enter__(self):
        if self.source is not None:
            raise RuntimeError('already active')
        self.owner=get_ident()
        self.source=sqlite3.connect(':memory:')
        self.journals=[]
        self.requests=SimpleQueue()
        self.producer=Thread(target=_serve,args=(self.requests,),name='prior-outcome')
        try:
            self.source.executescript("""
                PRAGMA temp_store=MEMORY;
                CREATE TABLE source(id INTEGER PRIMARY KEY, generation INTEGER, number INTEGER);
            """)
            for slot in (0,1):
                self.journals.append(_journal(slot))
            self.producer.start()
        except BaseException:
            self.__exit__(None,None,None)
            raise
        return self

    def __exit__(self,*exc):
        if self.busy:
            raise RuntimeError('read in progress')
        if self.producer.is_alive():
            self.requests.put(_EXIT)
            self.producer.join(_TIMEOUT)
        for journal in self.journals:
            journal.close()
        self.source.close()
        self.source=None
        if self.producer.is_alive():
            raise RuntimeError('producer did not stop')

    def run(self,first,value,previous,mode,action,prepare):
        if self.source is None or self.busy or self.owner!=get_ident():
            raise RuntimeError('use a single active reader in the creating thread')
        if type(first) is not int or first not in (0,1) or type(value) is not int or not 0<value<2**63:
            raise ValueError('expected first slot and positive SQLite integer')
        if mode not in MODES or action not in ACTIONS:
            raise ValueError('invalid mode or action')
        if type(previous) is not tuple or len(previous)!=2 or any(
                k is not None and type(k) is not int for k in previous):
            raise ValueError('expected two prior outcomes or missing values')
        self.busy=True
        try:
            start=now()
            self.generation+=1
            generation=self.generation
            records={}
            contexts=(Context(),Context())
            for slot,code in enumerate(previous):
                if code is not None:
                    self.indices[slot]+=1
                    records[slot,generation,self.indices[slot]]=code
                contexts[slot].run(_ACTIVE.set,(slot,self.journals[slot],self.indices[slot]))
            self.source.execute('INSERT OR REPLACE INTO source VALUES(1,?,?)',(generation,value))
            self.source.commit()
            queue=SimpleQueue()
            queue.put(generation)
            winner=contexts[first].run(_handback,queue)
            result=contexts[1-first].run(_read,queue,self.source,self.requests,action,prepare,mode,records)
            receipts=[row for db in self.journals for row in
                      db.execute('SELECT worker,number FROM ledger WHERE generation=?',(generation,))]
            if winner!=first or receipts!=[(1-first,value)] or not queue.empty():
                raise RuntimeError('misdirected or missing receipt')
            reader,number=receipts[0]
            result.update(reader=reader,value=number,start=start)
            return result
        finally:
            self.busy=False
