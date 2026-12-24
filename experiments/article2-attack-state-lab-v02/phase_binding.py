"""Passive two-caller correlation on a certified, ordered, loss-free prefix.

No roles, labels, resource names, scores or deadlines enter the tracker.
The key is a pseudonymous lane within a session. A lane is not an intent.
Each instance owns one session epoch. Reset requires a new, empty epoch.
"""
from typing import NamedTuple


class Binding(NamedTuple):
    candidates: tuple
    reason: str
    # Time of the last required record, never the wall time of receipt or use.
    evidence_at: int | None = None


class Correlator:
    """Propagate all assignments compatible with two serial, synchronous callers.

    The provider certifies both journals complete strictly below each watermark.
    If that assurance fails, invalidate the epoch instead of guessing an identity.
    """
    def __init__(self, lanes):
        if (type(lanes) is not tuple or len(lanes) != 2 or lanes[0] == lanes[1]
                or not all(type(v) is str and v.strip() for v in lanes)):
            raise ValueError('two distinct caller pseudonyms required')
        self.lanes = lanes
        self.end = 0
        self.last = -1
        self.invalid = None
        self.pending = {(None, None): {}}
        self.done = {}
        self.closed = False

    def _stop(self, reason):
        self.invalid = reason
        self.pending.clear()
        self.done.clear()

    def _advance(self, at, event, lane, status):
        newer = {}
        def add(key, origin, item=None):
            # A mask is a union of possible owners for each event conditional
            # on this exact pair of pending calls. Future compatibility depends
            # only on pending calls, never on a completed call's owner.
            mask = newer.setdefault(key, {})
            for identifier, owners in origin.items():
                mask[identifier] = mask.get(identifier, 0) | owners
            if item is not None:
                identifier, owner = item
                mask[identifier] = mask.get(identifier, 0) | (1 << owner)
        for slots, history in self.pending.items():
            for i, current in enumerate(slots):
                nxt = list(slots)
                if event is not None and current is None:
                    nxt[i] = (event,status)
                    add(tuple(nxt),history,(event,i))
                if lane == self.lanes[i] and current is not None and current[1] == status:
                    nxt[i] = None
                    add(tuple(nxt),history)
        if not newer:
            self._stop('conflict')
            return
        self.pending = newer
        totals = {}
        for history in newer.values():
            for identifier, owners in history.items():
                totals[identifier] = totals.get(identifier,0) | owners
        for identifier, owners in totals.items():
            if owners in (1,2):
                self.done[identifier] = Binding((self.lanes[owners-1],),'unique',at)
                for history in newer.values():
                    history.pop(identifier, None)
        if (None,None) in newer:
            # Empty pending state means every possible order closed the block.
            for identifier in totals:
                if identifier not in self.done:
                    self.done[identifier] = Binding(self.lanes,'ambiguous')
            self.pending = {(None,None):{}}

    def feed(self, end, rows, *, complete, final=False):
        """Rows are (time, event_number, None, status) or (time, None, lane, status).

        Input times are integer offsets from a common origin, strictly less
        than end. Event numbers are consecutive from zero. Closed records may
        be discarded by the caller after consuming their result.
        """
        if self.closed or self.invalid:
            raise ValueError('retired observation epoch')
        if (type(end) is not int or end < self.end or type(complete) is not bool
                or type(final) is not bool):
            self._stop('invalid_input')
            raise ValueError('invalid prefix')
        if not complete:
            self._stop('missing_source')
            return
        try:
            for at, event, lane, status in rows:
                if (type(at) is not int or not self.end <= at < end or
                        type(status) is not int or not 100 <= status <= 599 or
                        not ((type(event) is int and event == self.last+1 and lane is None)
                             or (event is None and type(lane) is str and lane in self.lanes))):
                    self._stop('conflict')
                    return
                if event is not None:
                    self.last = event
                self._advance(at,event,lane,status)
                if self.invalid:
                    return
                self.end = at + 1
        except (ValueError, TypeError):
            self._stop('invalid_input')
            raise ValueError('invalid journal row') from None
        except Exception:
            self._stop('missing_source')
            raise
        self.end = end
        if final:
            self.closed = True
            if (None,None) not in self.pending:
                self._stop('incomplete_end')

    def get(self, identifier):
        if type(identifier) is not int or identifier < 0:
            raise ValueError('invalid event key')
        if self.invalid:
            return Binding(self.lanes, self.invalid)
        if identifier in self.done:
            return self.done[identifier]
        if identifier > self.last:
            return Binding(self.lanes, 'not_visible')
        if any(identifier in h for h in self.pending.values()):
            return Binding(self.lanes, 'pending')
        return Binding(self.lanes, 'retired')

    def forget(self, identifier):
        if type(identifier) is not int or identifier < 0:
            raise ValueError('invalid event key')
        self.done.pop(identifier, None)
