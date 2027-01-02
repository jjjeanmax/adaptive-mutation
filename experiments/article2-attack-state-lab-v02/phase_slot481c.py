"""A fresh, ordered asyncio handback for each precomputed decision or control.

The two consumers share one thread and queue, not a phase label. Each has
its own active profile in its task context. The first takes and returns the
token without accessing the value. Only the second consumer reads SQLite.
The physical receipt does not depend on either profile or on a prediction.
"""
import asyncio
from contextvars import ContextVar
import sqlite3
from threading import get_ident
from time import perf_counter_ns as now
from types import MappingProxyType


ORDER=('open','copy','first','local','local9','local_joint')
ALPHABET=frozenset('GDCRXOHJL')
_ACTIVE=ContextVar('active_profile',default=None)
_INITIAL=ContextVar('initial_profile',default=None)
_FIELDS={'first':(_INITIAL,0),'local':(_ACTIVE,0),
         'local9':(_ACTIVE,1),'local_joint':(_ACTIVE,2)}


def _snapshot(table):
    if not isinstance(table,dict) or set(table)!=ALPHABET:
        raise ValueError('expected a complete operation table')
    frozen={}
    for symbol,masks in table.items():
        if not isinstance(masks,(tuple,list)) or len(masks)!=3 or any(
                type(x) is not int or not 1<=x<=63 for x in masks):
            raise ValueError('expected three nonempty phase masks')
        frozen[symbol]=tuple(masks)
    return MappingProxyType(frozen)


def _journal(slot):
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


def _estimate(field,symbol,take):
    variable,column=field
    mask=variable.get()[symbol][column]
    return mask,now()


def _control(field,symbol,take):
    return None,take


async def _handback(queue,ready):
    ready.set()
    ticket=await queue.get()
    queue.put_nowait(ticket)
    queue.task_done()


async def _read(queue,ready,source,db,step,issue,field):
    ready.set()
    symbol=await queue.get()
    take=now()
    mask,issued=issue(field,symbol,take)
    cursor=source.cursor()
    params=(1,)
    edge=now()
    number,=cursor.execute('SELECT number FROM source WHERE id=?',params).fetchone()
    cursor.close()
    db.execute('INSERT INTO inbox VALUES(?,?)',(step,number))
    db.commit()
    committed=now()
    queue.task_done()
    return mask,take,issued,edge,committed


async def _in_context(profile,initial,action,*args):
    previous=(_ACTIVE.get(),_INITIAL.get())
    local=_ACTIVE.set(profile)
    original=_INITIAL.set(initial)
    try:
        return get_ident(),await action(*args)
    finally:
        _INITIAL.reset(original)
        _ACTIVE.reset(local)
        if _ACTIVE.get() is not previous[0] or _INITIAL.get() is not previous[1]:
            raise RuntimeError('consumer context not restored')


class LoopService:
    """Run a single batch at a time in the thread owning the connections.

    The logical result contains winner, reader, masks for the four estimates,
    and all six values. Each method has its own absolute perf_counter_ns
    stamps. Begin precedes publication after the two waiters are installed.
    Take is the second consumer's receipt. Controls mark issued=take only
    as a placeholder. Edge precedes execute; committed follows COMMIT.
    Profile construction, input staging and receipt checks are outside the
    measured interval. The test measures selection, not training or inference.
    """
    def __init__(self):
        self.source=None
        self.busy=False

    def __enter__(self):
        if self.source is not None:
            raise RuntimeError('already active')
        self.source=sqlite3.connect(':memory:')
        self.journals=[]
        try:
            self.source.executescript("""
                PRAGMA temp_store=MEMORY;
                CREATE TABLE source(id INTEGER PRIMARY KEY, number INTEGER);
            """)
            for slot in (0,1):
                self.journals.append(_journal(slot))
        except BaseException:
            self.__exit__(None,None,None)
            raise
        return self

    def __exit__(self,*exc):
        if self.busy:
            raise RuntimeError('batch still running')
        for db in self.journals:
            db.close()
        self.source.close()
        self.source=None

    async def _one(self,first,op,value,profiles,step):
        service_thread=get_ident()
        self.source.execute('INSERT OR REPLACE INTO source VALUES(1,?)',(value,))
        self.source.commit()
        for db in self.journals:
            db.executescript('DELETE FROM inbox; DELETE FROM ledger;')
        queue=asyncio.Queue()
        left,right=asyncio.Event(),asyncio.Event()
        field=_FIELDS.get(step)
        issue=_control if field is None else _estimate
        initial=profiles[first]
        # A waiter is installed before the event loop can resume the
        # publisher. FIFO then gives the first claimant exactly one take.
        async with asyncio.TaskGroup() as group:
            claimant=group.create_task(_in_context(initial,initial,_handback,queue,left))
            await left.wait()
            worker=group.create_task(_in_context(profiles[1-first],initial,_read,queue,right,
                                     self.source,self.journals[1-first],step,issue,field))
            await right.wait()
            begin=now()
            queue.put_nowait(op)
        worker_thread,outcome=worker.result()
        if claimant.result()!=(service_thread,None) or worker_thread!=service_thread or not queue.empty():
            raise RuntimeError('unexpected handback')
        mask,take,issued,edge,committed=outcome
        receipts=[row for db in self.journals for row in
                  db.execute('SELECT step,worker,number FROM ledger')]
        if receipts!=[(step,1-first,value)]:
            raise RuntimeError('wrong or missing committed receipt')
        _,reader,number=receipts[0]
        return reader,number,mask,dict(begin=begin,take=take,issued=issued,
                                       edge=edge,committed=committed)

    async def run(self,first:int,op:str,value:int,profiles,order):
        if self.source is None or self.busy:
            raise RuntimeError('use one active LoopService batch at a time')
        order=tuple(order)
        if len(order)!=len(ORDER) or set(order)!=set(ORDER):
            raise ValueError('invalid execution order')
        if type(first) is not int or first not in (0,1) or type(op) is not str or op not in ALPHABET:
            raise ValueError('invalid first claimant or operation')
        if type(value) is not int or not -(1<<63)<=value<(1<<63):
            raise ValueError('expected one SQLite integer')
        snapshots=tuple(map(_snapshot,profiles))
        if len(snapshots)!=2:
            raise ValueError('expected two profiles')
        previous=(_ACTIVE.get(),_INITIAL.get())
        masks,values,timing={},{},{}
        self.busy=True
        try:
            for step in order:
                reader,values[step],mask,timing[step]=await self._one(first,op,value,snapshots,step)
                if mask is not None:
                    masks[step]=mask
            return dict(winner=first,reader=reader,masks=masks,values=values),timing
        finally:
            self.busy=False
            if _ACTIVE.get() is not previous[0] or _INITIAL.get() is not previous[1]:
                raise RuntimeError('caller context changed')
