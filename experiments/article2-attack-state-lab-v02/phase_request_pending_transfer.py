"""Passive two-line inference with incomplete ownership and no oracle lane.

One outstanding request per serial line, one observer per session. A returned
line is an opaque local slot. Its role is never a feature. Predictions do not
remove feasible line assignments. Any source contradiction invalidates the
stream until a fresh session. The result always includes at least one phase.
"""
from functools import lru_cache
from typing import NamedTuple

from phase_request_task_intake import operation, status_ok
from phase_request_two_lines import DEPTH, GAP, METHOD, ALL, SCALE
from phase_request_handler_history import signature, HandlerPhase, FORWARD, COUNT
from phase_request_dispatch_tree import DispatchModel
from phase_request_relative_span import update, extend
from phase_request_prior_transfer import AMBIGUOUS, CROSS


NAMES = ('union','union_relay','union_any','preferred','preferred_relay','preferred_any')
UNKNOWN = (ALL,)*len(NAMES)


class Line(NamedTuple):
    history: tuple = ()
    stamp: int = -1
    pending: int = 0
    series: tuple | None = None
    prior: int = 0  # 0 other, 1 successful forward, 2 successful relay


def replace(state, lane, line):
    return (state[0],line) if lane else (line,state[1])


class PendingTransfers:
    def __init__(self, spec, capacity=256):
        if type(capacity) is not int or not 1<=capacity<=256:
            raise ValueError('capacity')
        self.capacity = capacity
        self.states = {(Line(),Line())}
        self.tick = -1
        self.pending = None
        self.reason = ''
        self.model = DispatchModel(spec)
        probability = HandlerPhase(spec).owner

        @lru_cache(maxsize=16384)
        def weight(a,b):
            return probability(a+b)[1] + probability(b+a)[0]
        self.weight = weight
        self.peak = 1

    def stop(self, why):
        self.reason = self.reason or why
        self.pending = None
        self.states.clear()
        return False

    def begin(self, at, start, method, service, kind):
        if (self.reason or self.pending is not None or not operation(method,service,kind)
                or type(at) is not int or type(start) is not int or not 0<=start<=at
                or at<=self.tick):
            self.stop('order_or_input')
            return UNKNOWN
        self.tick = at
        paths = []
        answers = [0]*len(NAMES)
        for state in self.states:
            possible = []
            for lane, line in enumerate(state):
                if line.pending:
                    continue
                history = line.history if at-line.stamp<=GAP else ()
                series = update(line.series,method,at)
                mask = extend(self.model.infer(history,method,service,kind),series)[0]
                matches = (mask==AMBIGUOUS and method=='POST' and kind==FORWARD
                           and line.stamp<start and 0<at-line.stamp<=GAP)
                specific = CROSS if matches and line.prior==2 else mask
                generic = CROSS if matches and line.prior else mask
                possible.append((history,(mask,specific,generic)))
                paths.append((state,lane,history,series))
            if not possible:
                continue
            w = SCALE
            if len(possible)==2:
                left,right = (signature(h,method,service,kind) for h,_ in possible)
                w = self.weight(left,right)
            for i,(_,values) in enumerate(possible):
                preferred = (w>=SCALE if i==0 else w<=SCALE)
                for k,mask in enumerate(values):
                    answers[k] |= mask
                    if preferred:
                        answers[k+3] |= mask
        if not paths:
            self.stop('overlap')
            return UNKNOWN
        self.pending = (method,service,kind,paths)
        return tuple(answers)

    def close(self, status, relay):
        if (self.reason or self.pending is None or type(relay) is not bool
                or status is not None and not status_ok(status)):
            return self.stop('closure')
        method,service,kind,paths = self.pending
        self.pending = None
        code = 0 if status is None else 1 if 200<=status<300 else 2
        event = METHOD[method],code,COUNT*service+kind
        prior = (1+int(relay)) if code==1 and kind==FORWARD and method=='POST' else 0
        new = set()
        for state,lane,h,series in paths:
            line = Line((*h,event)[-DEPTH:],self.tick,status or -1,series,prior)
            new.add(replace(state,lane,line))
            if len(new)>self.capacity:
                return self.stop('capacity')
        self.peak = max(self.peak,len(new))
        self.states = new
        return True

    def returned(self, at, lane, status):
        if (self.reason or self.pending is not None or type(at) is not int or at<=self.tick
                or type(lane) is not int or lane not in (0,1) or not status_ok(status)):
            return self.stop('return')
        possible = {replace(state,lane,state[lane]._replace(pending=0))
                    for state in self.states if state[lane].pending in (-1,status)}
        if not possible:
            return self.stop('conflict')
        self.tick,self.states = at,possible
        return True
