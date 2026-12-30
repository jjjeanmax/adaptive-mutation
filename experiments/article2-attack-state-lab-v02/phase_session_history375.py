"""Diagnostic session attribution on an ordered, pseudonymous event stream.

An adapter authenticates account/session keys and supplies complete batches.
Scores are issued BEFORE ingesting any observation in the current time bucket.
A candidate is an association hypothesis, not proof of intent or permission.
"""

from collections import defaultdict
from typing import NamedTuple


class Choice(NamedTuple):
    latest: str | None
    latest_open: str | None
    unique_open: str | None
    compatible: str | None
    candidates: int


def compatible(old, new):
    # Missing values cannot distinguish two sessions.
    return all(not a or not b or a==b for a,b in zip(old,new,strict=True))


def _one(keys):
    return next(iter(keys)) if len(keys)==1 else None


class SessionHistory:
    """One local bank per identity namespace. No inference across accounts.

    A tie is never broken by stream order. Both opening and closing in a
    single bucket leaves an uncertain generation and blocks its selection.
    An explicit later login may reintroduce the key. An administrative close
    with another subject is not a self-event.
    """
    def __init__(self):
        self._through = -1
        self._latest = {}
        self._open = defaultdict(dict)
        self._closed = defaultdict(dict)

    def predict(self, stamp, actor, device, mismatch=False):
        if type(stamp) is not int or stamp<=self._through or not actor or actor=="system":
            raise ValueError("unknown actor or noncausal prefix")
        if type(device) is not tuple or len(device)!=3 or type(mismatch) is not bool:
            raise ValueError("invalid device context")
        current=self._open.get(actor,{})
        last=max((since for since,d in current.values()),default=None)
        at_last=[k for k,(since,d) in current.items() if since==last]
        certain=[k for k,(since,d) in current.items() if d is not None]
        single=_one(certain) if len(current)==1 else None
        # A mismatch warning itself invalidates reasoning from a changed client.
        fit=[k for k,(since,d) in current.items() if d is None or compatible(d,device)]
        guessed=_one(fit) if not mismatch else None
        if guessed not in certain:
            guessed=None
        recent=_one(at_last)
        return Choice(self._latest.get(actor),recent if recent in certain else None,
                      single,guessed,len(current))

    def status(self,actor,session):
        """For evaluation after predictions. Never pass a true session into predict."""
        active=self._open.get(actor,{})
        return session in active,any(k!=session for k in active),self._closed.get(actor,{}).get(session)

    def ingest(self, stamp, events):
        if type(stamp) is not int or stamp<=self._through:
            raise ValueError("each bucket is single use")
        opened=defaultdict(lambda:defaultdict(set))
        closed=defaultdict(set)
        for actor,session,action,other,device in events:
            if not actor or actor=="system" or not session:
                continue
            if type(device) is not tuple or len(device)!=3:
                raise ValueError("bad device")
            if action=="log_in" and not other:
                opened[actor][session].add(device)
            if action in ("log_out","close_session") and not other:
                closed[actor].add(session)
        for actor in opened.keys()|closed.keys():
            live=self._open[actor]
            gone=self._closed[actor]
            new=opened[actor]
            if new:
                self._latest[actor]=_one(new) if not new.keys() & closed[actor] else None
            for s in closed[actor]-new.keys():
                live.pop(s,None)
                gone[s]=stamp
            for s,devices in new.items():
                gone.pop(s,None)
                live[s]=(stamp,None if s in closed[actor] else _one(devices))
        self._through=stamp

    def restrict(self, stamp, actor, device, generation, mismatch=False):
        """Attach only the histories present in an authenticated candidate map.

        Map keys are (session, opening bucket), values are phase masks from
        independent per-session observers. An unavailable or extra history
        forbids restriction. The diagnostic never grants an action.
        """
        self.predict(stamp,actor,device,mismatch)
        live=self._open.get(actor,{})
        if not live or type(generation) is not dict:
            return 63
        if {(k,t) for k,(t,d) in live.items()}!=generation.keys():
            return 63
        mask=0
        for key,(since,context) in live.items():
            value=generation[key,since]
            if context is None or type(value) is not int or value<1 or value>63:
                return 63
            # Device similarity alone must not remove possible phases.
            mask |= value
        return mask
