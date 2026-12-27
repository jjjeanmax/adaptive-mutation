"""Receipt of concurrent passive observations, under one serialized local owner.

Same immutable input contract and two fixed executions as GroupReceiver.
Field names are the only shared parser data. Decisions and evidence are
private to an attempt. No receipt is returned before the group is checked.
"""
from types import MethodType

from phase_request_direct import adjusted
from phase_request_fixed_session import Answer, Call, FixedSession, EMPTY, GAP, require
from phase_request_group_receiver import GroupReceiver, _resolve
from phase_request_relative_span import update
from phase_request_revision_receiver import UNKNOWN
from phase_request_task_intake import COUNT, METHOD

try:
    from _phase_fields250 import parse
except ImportError:
    parse = None

NATIVE = parse is not None and COUNT==7 and set(METHOD)=={'GET','POST'}


def _single(hist,cut,q,note):
    # Equivalent to AttemptHistory.estimate on a length-one group. No
    # temporary set of methods, projected work list, or transfer lookahead.
    run = update(hist.run,q.method,cut)
    if run and hist.interrupted:
        run = (*run[:4],0)
    prior = hist.engine._infer(q,hist.past,run,hist.transfer)
    return adjusted(prior,q,cut,0,hist.kept,note)


def _issue(state,events,calls,samples):
    require(state.pending is None)
    packed = parse(events,state.session,state.last)
    if packed is None:
        return FixedSession._issue(state,events,calls,samples)
    row = events[-1]
    cut = row['at']
    positions = _resolve(state,packed,samples,cut)
    if positions is None:
        return FixedSession._issue(state,events,calls,samples)

    for ack in row['receipts']:
        alias,stamp = state.receipts.pop(ack['token'])
        require(ack['after']==alias and stamp<=ack['available'])
    issued,indices = [],[]
    for j,(k,until) in enumerate(positions):
        c = calls[j]
        token,before = c['token'],c['before']
        require(token not in state.seen and before not in state.retired)
        state.seen.add(token)
        f,operand,t = samples[j]
        require(state.registry.check(f,operand,t,0))
        issued.append(Call(token,before,c['method'],c['service'],c['kind']))
        indices.append(k)

    n = len(issued)
    answers = [None]*n
    # Keep invocation order within each history and evaluation order across
    # histories. Concurrent calls of one job need the full mixed-method rule.
    for index in ((indices[0],) if n==1 else (0,1)):
        if index not in indices:
            continue
        hist = state.histories[index]
        fresh = hist.last>=0 and 0<cut-hist.last<=GAP
        where = indices.index(index)
        if n==1 or indices.count(index)==1:
            q = issued[where]
            pair = _single(hist,cut,q,state.notice) if fresh else UNKNOWN
            if state.live.get(q.before)!=index:
                pair = UNKNOWN
            reply = Answer(*pair,index,positions[where][1])
            answers[where] = reply
            if reply.main.bit_count()==1:
                state.active[q.token] = reply
            continue
        js = [i for i,k in enumerate(indices) if k==index]
        values = (hist.estimate(cut,[issued[i] for i in js],state.notice)
                  if fresh else (UNKNOWN,)*len(js))
        for j,pair in zip(js,values,strict=True):
            q = issued[j]
            if state.live.get(q.before)!=index:
                pair = UNKNOWN
            reply = Answer(*pair,index,positions[j][1])
            answers[j] = reply
            if reply.main.bit_count()==1:
                state.active[q.token] = reply
    state.pending = cut,issued,indices
    state.last = cut
    state.optimized += 1
    return tuple(answers)


class PreparedReceiver(GroupReceiver):
    """Reuse the receiver lock, revocation checks, expiry and atomic accounting."""
    fast = NATIVE

    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        state = self._entry.state
        if self.fast:
            state._issue = MethodType(_issue,state)

    def begin(self,events,samples,start):
        if not self.fast:
            return super().begin(events,samples,start)
        with self._lock:
            e = self._entry
            s = e.state
            self._pending.clear()
            e._active.clear()
            if e._start is not None or not e._time(start):
                s.stop()
            e._start = start
            replies = s.issue(events,samples)
            if s.failed:
                return replies
            cut,calls,_ = s.pending
            if e._revoked:
                replies = tuple(EMPTY if c.token in e._revoked else v
                                for c,v in zip(calls,replies,strict=True))
            for call,reply in zip(calls,replies,strict=True):
                token = call.token
                if token in e._revoked:
                    s.active.pop(token,None)
                    continue
                k = reply.index
                if k<0:
                    continue
                remaining = min(GAP,reply.until-cut)
                e._active[token] = (self.frames[k],remaining,(reply.main,reply.fixed))
                stamp = self._stamp(k)
                if stamp is not None:
                    self._pending[token] = (k,stamp,start+remaining)
            return replies
