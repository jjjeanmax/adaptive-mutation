"""Optional attribution of existing defensive estimates to a specific assignment.

The approval stream must have its own trusted document key, version boundaries
and completeness signal. The claim that a caller used a given document must
come from execution independently. No absence, denial, or match predicts q.
"""
from typing import NamedTuple
from phase_invocation import ALL, Invocation, valid, time_ok


class Document(NamedTuple):
    session: str
    task: str
    resource: str


class Basis(NamedTuple):
    document: Document
    version: str
    approval: str
    at: int


def scope_valid(doc):
    return type(doc) is Document and all(map(valid,doc))


class Ledger:
    """One epoch. Only the single, current, strictly prior approval may bind.

    Times are availability times on a trusted common clock. A batch closes a
    timestamp. Call query() *before* admitting records on its own timestamp.
    A declared gap or a repeated event key invalidates the epoch. This is a
    one-shot model, not a recurrent permission.
    """
    def __init__(self, doc):
        if not scope_valid(doc):
            raise ValueError('document key')
        self.doc=doc
        self.last=-1
        self.used=set()
        self.valid=True
        self.version=None
        self.live=None

    def stop(self):
        self.live=self.version=None
        self.valid=False

    def query(self, doc, at):
        if self.valid and scope_valid(doc) and doc==self.doc and time_ok(at) and at>self.last:
            return self.live
        return None

    def advance(self, doc, at, changes, *, complete):
        if not self.valid:
            return
        if not (complete is True and scope_valid(doc) and doc==self.doc
                and time_ok(at) and at>self.last and type(changes) is tuple):
            self.stop()
            return
        self.last=at
        for item in changes:
            if not (type(item) is tuple and len(item)==2 and all(map(valid,item))
                    and item[0] in ('submit','approve','reject','use')
                    and item[1] not in self.used):
                self.stop()
                return
            self.used.add(item[1])
        if not changes:
            return
        if len(changes)!=1:
            self.live=self.version=None
            return
        kind,ref=changes[0]
        if kind=='submit':
            self.live=None
            self.version=ref
        elif kind=='approve' and self.version is not None and self.live is None:
            self.live=Basis(self.doc,self.version,ref,at)
        else:
            self.live=self.version=None


class Binding(NamedTuple):
    call: Invocation
    basis: Basis
    opened: int


class Observation(NamedTuple):
    binding: Binding
    at: int


class Scoped(NamedTuple):
    observed: tuple
    attributed: tuple
    reason: str


def _call(c):
    return (type(c) is Invocation and valid(c.session) and valid(c.task)
            and valid(c.call) and time_ok(c.serial) and c.serial>0)


def _basis(b):
    return (type(b) is Basis and scope_valid(b.document) and valid(b.version)
            and valid(b.approval) and b.version!=b.approval and time_ok(b.at))


class ScopedConsumer:
    """Preserve the unmodified CallConsumer view and a separate task view.

    Use a single bounded instance per execution stream. An independently
    maintained execution owner must return the actual live binding on every
    query. A known disagreement is terminal for this invocation.
    """
    def __init__(self, session, task, mode='agree'):
        from phase_invocation_stream import CallConsumer
        self.base=CallConsumer(session,task,mode)
        self.binding=None
        self.used=set()
        self.ledger=None
        self.closed_at=None

    def begin(self, call, start, arrived, ledger, doc, *, complete):
        self.base.begin(call,start,arrived)
        self.binding=None
        self.ledger=None
        self.closed_at=None
        if type(ledger) is not Ledger or not _call(call):
            return
        b=ledger.query(doc,start)
        if not scope_valid(doc) or doc != ledger.doc or (doc.session,doc.task)!=call[:2]:
            return
        ledger.advance(doc,start,(('use',call.call),),complete=complete)
        if ledger.valid and _basis(b) and (b.document,b.approval) not in self.used:
            self.used.add((b.document,b.approval))
            self.binding=Binding(call,b,start)
            self.ledger=ledger
            self.closed_at=start

    def receive(self, envelope, at):
        result=self.base.receive(envelope,at)
        if self.base.live is None:
            self.binding=None
        return result

    def end(self, call, at):
        ok=self.base.end(call,at)
        if ok:
            self.binding=None
        return ok

    def current(self, call, at, owner, *, complete):
        raw=self.base.current(call,at)
        if not (self.binding and _call(call) and self.binding.call==call):
            return Scoped(raw.possible,ALL,'unbound')
        if not (complete is True and self.ledger.valid and self.ledger.last==self.closed_at
                and type(owner) is Observation and time_ok(owner.at) and owner.at==at
                and type(owner.binding) is Binding and _call(owner.binding.call)
                and _basis(owner.binding.basis) and time_ok(owner.binding.opened)
                and self.binding==owner.binding):
            self.binding=None
            return Scoped(raw.possible,ALL,'owner_not_confirmed')
        return Scoped(raw.possible,raw.possible,raw.reason)
