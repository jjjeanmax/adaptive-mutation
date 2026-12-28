"""Passive numeric observer for a single serialized local consumer.

The owner of the actual accumulator slots must call replace for every
mutation of mandate, policy, plan, slot list or validity, even a restoration.
The consumer uses the immutable published state directly. A detached copy,
hidden update, concurrent writer or a decision on another host is out of
contract. No work is authorised or dispatched by this observer.
"""
from typing import NamedTuple
import phase_party_binding as m


class State(NamedTuple):
    snapshot: m.Snapshot
    totals: m.info.Observation
    weights: m.info.Observation


class Prepared(NamedTuple):
    state: State
    cut: int
    answer: m.Report


class Consumer:
    __slots__ = ('_current', '_ready')

    def __init__(self):
        self._current = None
        self._ready = None

    @property
    def current(self):
        return self._current

    def replace(self, snapshot, totals, weights):
        self._ready = None
        self._current = State(snapshot, totals, weights)

    def prepare(self, cut, *, teaching=False):
        self._ready = None
        state = self._current
        if (state is None or type(state.snapshot) is not m.Snapshot
                or type(cut) is not int):
            return None
        witnesses = state.snapshot[2:]
        if not all(type(d) is m.Witness for d in witnesses):
            return None
        docs = tuple(d.observation for d in witnesses) + state[1:]
        if not all(type(d) is m.info.Observation and type(d.received) is int
                   for d in docs):
            return None
        latest = max(d.received for d in docs)
        spec = m.bind_numeric(*state, latest, cut)
        if spec is None:
            return None
        answer = m.assess(*spec, latest, cut, teaching=teaching)
        if answer == m.EMPTY:
            return None
        self._ready = Prepared(state, cut, answer)
        return self._ready

    def issue(self, ticket, start, now):
        if (ticket is None or ticket is not self._ready
                or ticket.state is not self._current
                or type(start) is not int or type(now) is not int
                or not ticket.cut < start < now < ticket.answer.until):
            return m.EMPTY
        return ticket.answer

    def consume(self, ticket, answer, start, emitted, received, now):
        if (ticket is None or ticket is not self._ready or ticket.state is not self._current
                or answer is not ticket.answer
                or not m.info._ints((start, emitted, received, now), 4, 0, m.MAX_ID)
                or not ticket.cut < start < emitted < received < now < answer.until):
            return m.EMPTY
        self._ready = None
        return answer
