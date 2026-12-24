"""Passive per-task renewal. No label, wall time, role or delivery mode as a feature."""
from phase_monitor import (ALL, DUE, FIRST, LAST, STEP, Monitor, View, code, key, require)
from phase_schedule import UNKNOWN

MODES = ('current', 'majority', 'prior_only', 'interval_only', 'renew')


def peak(probabilities):
    if not probabilities:
        return UNKNOWN, -1
    require(len(probabilities) == 6 and all(0 <= p <= 1 for p in probabilities))
    p = max(probabilities)
    return probabilities.index(p), round(p*1_000_000)


class Renewal:
    """A proposal can use the previous raw code, never a previous proposal."""
    def __init__(self, mode='renew'):
        require(mode in MODES)
        self.mode = mode
        self.entries = {}

    def decide(self, ids, tick, current, interval, top, score, *, status, final):
        require(type(tick) is int and FIRST <= tick <= LAST and type(final) is bool
                and all(type(q) is int and q in range(7) for q in (current, interval, top))
                and type(score) is int and status in ('observed', 'empty_window',
                                                       'missing_source', 'recovering'))
        observed = status == 'observed'
        require((observed and top != UNKNOWN and 0 <= score <= 1_000_000
                 and (current == UNKNOWN or current == top))
                or (not observed and top == current == interval == UNKNOWN and score == -1))
        previous_tick, prior = self.entries.get(ids, (FIRST-1, UNKNOWN))
        require(previous_tick + 1 == tick)
        if final:
            self.entries.pop(ids, None)
        else:
            self.entries[ids] = tick, current
        if not observed or current != UNKNOWN or score <= 500_000:
            return current
        if self.mode == 'majority':
            return top
        if self.mode in ('renew', 'interval_only') and top == interval:
            return top
        if self.mode in ('renew', 'prior_only') and interval == UNKNOWN and prior == top:
            return top
        return UNKNOWN


class RenewalMonitor(Monitor):
    def __init__(self, mode='renew'):
        super().__init__()
        self.rule = Renewal(mode)

    def issue(self, row, ids, tick, status, answer, other, confidence, final):
        q = self.rule.decide(ids, tick, code(answer.possible), code(other),
                             *peak(answer.probabilities), status=status, final=final)
        self.last[ids] = -1 if final else tick
        if final:
            self.features.close(ids)
        return dict(session=ids[0], task=ids[1], tick=tick, final=final,
                    mode=self.rule.mode, source=status, responses=reply(tick, q, status))


def reply(tick, q, status):
    why = status if status != 'observed' or q != UNKNOWN else 'uncertain'
    return [[tick, q, why]]


class RenewalReceiver:
    """One direct response per tick. No pending queue or late resurrection."""
    def __init__(self, mode='renew'):
        require(mode in MODES)
        self.mode = mode
        self.entries = {}

    def current(self, session, task, now_ns):
        ids = key(dict(session=session, task=task))
        require(type(now_ns) is int and now_ns >= 0)
        if ids not in self.entries:
            return View(ALL, 'no_reply')
        _, arrival, view = self.entries[ids]
        require(now_ns >= arrival)
        if view.expires_ns is not None and now_ns >= view.expires_ns:
            return View(ALL, 'expired', view.request_ns, arrival, view.expires_ns)
        return view

    def receive(self, msg, received_ns):
        require(type(msg) is dict and msg.keys() == {'session','task','tick','final','mode',
                                                     'source','responses'} and msg['mode']==self.mode)
        ids = key(msg)
        last, arrival, _ = self.entries.get(ids, (FIRST-1, 0, None))
        tick, final, status = msg['tick'], msg['final'], msg['source']
        require(type(tick) is int and FIRST <= tick <= LAST and type(final) is bool
                and (final or tick < LAST) and type(received_ns) is int
                and received_ns >= max(arrival, tick*STEP) and tick > last >= 0)
        items = msg['responses']
        require(type(items) is list and len(items)==1 and type(items[0]) is list
                and len(items[0])==3 and type(items[0][0]) is int)
        _, q, reason = items[0]
        require(type(q) is int and 0 <= q <= UNKNOWN and items == reply(tick, q, status)
                and (status == 'observed' or
                     (status in ('empty_window','recovering','missing_source') and q==UNKNOWN)))
        cut = tick*STEP
        if final:
            view = View(ALL, 'observation_ended', received_ns=received_ns)
        elif tick != last+1:
            view = View(ALL, 'delivery_gap', received_ns=received_ns)
        else:
            view = View((q,) if q != UNKNOWN else ALL, reason, cut, received_ns, cut+DUE)
        self.entries[ids] = (-1 if final else tick), received_ns, view
        return self.current(*ids, received_ns)
