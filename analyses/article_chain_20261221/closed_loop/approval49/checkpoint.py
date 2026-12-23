"""Additional offline control for a frozen approval epoch, no cross-clock joins."""
from dataclasses import dataclass
from types import MappingProxyType
from hashlib import sha256
from pathlib import Path
from contextlib import closing
import sqlite3

from reservation.sink import check, encode
from approval49 import observer


@dataclass(frozen=True)
class Epoch:
    digest: str
    by_box: object

    @classmethod
    def load(cls, origin, expected):
        blob = Path(origin).read_bytes()
        check(sha256(blob).hexdigest()==expected)
        # Query the very bytes checked above. A temporary copy cannot acquire
        # later reservations or effects, even when the path on disk changes.
        with closing(sqlite3.connect(':memory:')) as db:
            db.deserialize(blob)
            db.execute('PRAGMA query_only=ON')
            check(db.execute('SELECT count(*) FROM reservations').fetchone()==(0,))
            check(db.execute('SELECT count(*) FROM receipts').fetchone()==(0,))
            decisions = {}
            for ref,seq,parent,event,dest in db.execute(
                    'SELECT ref,seq,parent,event,destination FROM decisions ORDER BY ref,seq'):
                decisions.setdefault(ref,[]).append([seq,parent,event,dest])
            pairs = {}
            for ref,box in db.execute('SELECT ref,box FROM positions ORDER BY ref,box'):
                pairs.setdefault(ref,[]).append(box)
            versions = dict(db.execute('SELECT ref,version FROM head'))
        check(decisions.keys()==versions.keys()==pairs.keys())
        pinned = {}
        for ref,pair in pairs.items():
            check(len(pair)==2)
            for box in pair:
                check(box not in pinned)
                pinned[box] = encode(dict(ref=ref,version=versions[ref],box=box,
                                          pair=pair,events=decisions[ref]))
        return cls(expected,MappingProxyType(pinned))

    def estimate(self,who,window,tick,epoch):
        policy,seed,records,packet = window
        check(policy in ('ledger_phase','ledger_direct'))
        try:
            target = records[1]['reply']['answer']['target']
            history = dict(packet['history'])
            identity = history.pop('binding')
            check(identity==who and self.digest==epoch and self.by_box[target]==encode(history))
        except (ValueError, KeyError, TypeError, IndexError, AttributeError):
            return dict(valid=False, phases=list(observer.monitor.PHASES), mechanism=None,
                        dependency=None, reason='unverified_epoch', facts=None, selected='a0',
                        policy=policy, evidence='unverified_epoch')
        return observer.estimate(who,window,tick)
