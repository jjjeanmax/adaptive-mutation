"""Refresh execution-state hypotheses on app events. No meter input.

The adapter should call update at arrival with monotonically observed times,
and poll separately. No bound on runtime is inferred from a missing response.
"""
from typing import NamedTuple
from phase_activity412 import (Activity, Receipt, Task, assess, tick, IDLE, RUNNING,
                               UNCERTAIN, ALL, _valid)
from phase_roster411 import Answer, UNKNOWN

EMPTY = Activity(UNCERTAIN,ALL)


class Update(NamedTuple):
    computed: int
    current: Activity
    after_start: Activity
    delayed: Activity
    forced: Activity


class Refresh:
    """One bounded pair in a verified stream. Times use the caller's clock."""
    def __init__(self, a, b, publication, *, lag, phases=ALL):
        if not (_valid(a) and _valid(b) and a[:-1]==b[:-1] and a!=b
                and tick(publication) and tick(lag) and tick(phases) and 1<=phases<=ALL):
            raise ValueError('invalid binding, lag, or prior')
        self.a, self.b = a,b
        self.publication, self.lag, self.phases = publication,lag,phases
        self._bad=False
        self._events={}
        self._clock=0

    def refine(self, at, context, pair):
        """One binding supplied by the adapter, in the same slot order."""
        if (type(context) is not tuple or len(context)!=2
                or not all(_valid(t) for t in context) or context!=(self.a,self.b)):
            return UNKNOWN
        return _constrain(pair,self.poll(at).current)

    def observe(self, kind, event):
        if (type(event) is not Receipt or not _valid(event.task)
                or kind not in ('start','finish','dispatch')
                or event.task!=(self.b if kind=='dispatch' else self.a)
                or not tick(event.arrived) or not tick(event.happened)
                or not self._clock<=event.arrived or event.happened>event.arrived
                or (kind=='dispatch' and event.happened<self.publication)
                or (kind in self._events and self._events[kind].happened!=event.happened)):
            self._bad=True
            return
        self._events.setdefault(kind,event)
        self._clock=event.arrived

    def poll(self, at):
        if not tick(at) or at < max(self._clock,self.publication):
            raise ValueError('time reversal')
        self._clock=at
        if self._bad or at==self.publication:
            return Update(at,EMPTY,EMPTY,EMPTY,EMPTY)
        start=self._events.get('start')
        finish=self._events.get('finish')
        dispatch=self._events.get('dispatch')
        if (start and finish and max(start.arrived,finish.arrived)<at
                and start.happened>finish.happened):
            return Update(at,EMPTY,EMPTY,EMPTY,EMPTY)
        vote=assess(self.a,at,start,finish,0,phases=self.phases,complete_binding=True)
        slow=assess(self.a,at,start,finish,self.lag,phases=self.phases,complete_binding=True)
        late=(vote if vote.states==IDLE or (dispatch and dispatch.arrived<at) else EMPTY)
        forced=vote if vote.states!=UNCERTAIN else Activity(IDLE,ALL)
        return Update(at,vote,late,slow,forced)


def _constrain(pair, status):
    """Keep assignment and current phase precision separate.

    A refers to the first slot in a freshly bound, exact two-job execution.
    If A might have ended, widen only its phase set. B is a separate task.
    Never reassign a withdrawn phase or translate the end of A to q0.
    """
    if (type(pair) is not Answer or not tick(pair.must) or not tick(pair.may)
            or not pair.exact or pair.must not in (1,2,3) or not tick(pair.count)
            or pair.count!=pair.must.bit_count() or type(pair.phases) is not tuple
            or len(pair.phases)!=2 or any(not tick(m) or m>ALL
                or bool(m)!=bool(pair.must & (1<<j)) for j,m in enumerate(pair.phases))
            or pair.automatic_defender_action_authorized is not False):
        return UNKNOWN
    if not pair.must & 1:
        return pair
    if (type(status) is Activity and tick(status.states) and status.states==RUNNING
            and tick(status.phases) and status.phases==pair.phases[0]
            and status.automatic_defender_action_authorized is False):
        return pair
    return pair._replace(phases=(ALL,pair.phases[1]))
