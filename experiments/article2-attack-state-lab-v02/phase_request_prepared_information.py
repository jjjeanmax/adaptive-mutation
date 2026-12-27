"""Local read-only observer for ONE fixed aggregate on a private SQLite connection.

Use only when the adapter owns the entire in-memory schema and serializes
all writes. No concurrent access, connection sharing, schema changes, external
writers, triggers with side effects, or mutable inputs. total_changes is a
conservative invalidation signal on this profile, not a row version in general.
Each new attempt must use its own key. No action follows from the answer.
"""
from dataclasses import dataclass
import sqlite3

from phase_request_information import Answer, EMPTY, Observation, _ints, estimate


@dataclass(frozen=True, slots=True)
class Prepared:
    connection: sqlite3.Connection
    generation: int
    key: tuple
    totals: object
    inputs: object
    owner: object
    cut: int
    ready: Answer
    teaching: bool

    def current(self,db,key,totals,inputs,owner):
        return (db is self.connection and totals is self.totals and inputs is self.inputs
                and owner is self.owner and self.key==key and not db.in_transaction
                and self.generation==db.total_changes)

    def issue(self,db,key,totals,inputs,owner,start,cut):
        if (not _ints(key,7,1,2**63-1) or type(start) is not int or type(cut) is not int
                or not self.cut<start<cut<self.ready.until
                or not self.current(db,key,totals,inputs,owner)):
            return EMPTY
        return self.ready

    def consume(self,db,key,totals,inputs,owner,value,start,cut,issued,received,now):
        if (value is not self.ready or not _ints(key,7,1,2**63-1)
                or not _ints((start,cut,issued,received,now),5,0,2**63-1)
                or not self.cut<start<cut<issued<received<now<self.ready.until
                or not self.current(db,key,totals,inputs,owner)):
            return EMPTY
        return self.ready


def prepare(db,key,totals,inputs,owner,cut,*,teaching=False):
    """Match the live slot table before taking a generation snapshot.

    cut is a real time *before* this preparation. The estimate from this
    snapshot never receives credit as an issued response. Its expiry is
    conservatively limited to 250 ms from receipt of the last required input.
    """
    if (type(db) is not sqlite3.Connection or db.in_transaction
            or type(cut) is not int or cut<1):
        return None
    generation = db.total_changes
    docs = totals,inputs,owner
    if not all(type(d) is Observation and type(d.received) is int for d in docs):
        return None
    latest = max(d.received for d in docs)
    result = estimate(key,latest,cut,totals,inputs,owner,teaching=teaching)
    if not result.until or not result.agreement:
        return None
    slots = db.execute('SELECT slot,weight FROM pending ORDER BY slot').fetchall()
    if (len(slots)!=3 or any(type(i) is not int or type(w) is not int for i,w in slots)
            or slots!=list(enumerate(inputs.data)) or db.total_changes!=generation):
        return None
    return Prepared(db,generation,key,totals,inputs,owner,cut,result,teaching)
