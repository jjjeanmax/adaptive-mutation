"""Accelerated validation for a complete group at the local passive receiver.

The owner serializes calls exactly as in Receiver. Only a fixed trusted session
with plain data, held stable until begin returns, is supported. A compiler is
optional. Unusual observations take the full FixedSession path on original input.
No new prediction feature, model, sharing of history or authorization.
"""
from types import MethodType

from phase_request_fixed_session import Answer, Call, FixedSession, GAP, natural, require
from phase_request_revision_receiver import Receiver, UNKNOWN
from phase_request_task_intake import COUNT, METHOD

try:
    from _phase_group250 import parse
except ImportError:
    parse = None

NATIVE = parse is not None and COUNT == 7 and set(METHOD)=={'GET','POST'}


def _resolve(s, parsed, samples, cut):
    """Check all ownership constraints without mutation before committing a group."""
    if type(samples) not in (list,tuple) or len(samples)!=len(parsed):
        return None
    positions = []
    observed = s.registry._last
    for sample,(binding,work,_sent,started,until,first) in zip(samples,parsed):
        if type(sample) is not tuple or len(sample)!=3:
            return None
        index = s.jobs.get((binding['task'],binding['version'],binding['attempt']))
        f,operand,stamp = sample
        if (index is None or s.frames[index] is not f or f.operand is not operand
                or not s.registry.current(f) or not natural(stamp)
                or stamp<observed or stamp<s.last or not f.opened<started<stamp<cut
                or f.slot!=work['slot'] or f.generation!=work['generation']):
            return None
        observed = stamp
        deadline = min(until,first+GAP,s.seats[index][1])
        if deadline<=cut:
            return None
        positions.append((index,deadline))
    return positions


def _issue(s,events,calls,samples):
    require(s.pending is None)
    parsed = parse(events,s.session,s.last)
    if parsed is None:
        return FixedSession._issue(s,events,calls,samples)
    row = events[-1]
    cut = row['at']
    positions = _resolve(s,parsed,samples,cut)
    if positions is None:
        return FixedSession._issue(s,events,calls,samples)

    for ack in row['receipts']:
        alias,old = s.receipts.pop(ack['token'])
        require(ack['after']==alias and old<=ack['available'])
    # Each complete singleton has exactly one local sample. Keep the same
    # estimate path and final state, avoiding the two group lists.
    if len(positions)==1:
        index,until = positions[0]
        c = calls[0]
        token,before = c['token'],c['before']
        require(token not in s.seen and before not in s.retired)
        s.seen.add(token)
        f,operand,t = samples[0]
        require(s.registry.check(f,operand,t,0))
        q = Call(token,before,c['method'],c['service'],c['kind'])
        pair = UNKNOWN
        hist = s.histories[index]
        if hist.last>=0 and cut-hist.last<=GAP:
            value, = hist.estimate(cut,[q],s.notice)
            if s.live.get(before)==index:
                pair = value
        reply = Answer(*pair,index,until)
        if reply.main.bit_count()==1:
            s.active[token] = reply
        s.pending = cut,[q],[index]
        s.last = cut
        s.optimized += 1
        return (reply,)
    groups = [[],[]]
    issued,indices,answers = [],[],[]
    for j,(index,until) in enumerate(positions):
        c = calls[j]
        token,before = c['token'],c['before']
        require(token not in s.seen and before not in s.retired)
        s.seen.add(token)
        f,operand,t = samples[j]
        require(s.registry.check(f,operand,t,0))
        q = Call(token,before,c['method'],c['service'],c['kind'])
        issued.append(q)
        indices.append(index)
        groups[index].append((j,q))
        answers.append(Answer(*UNKNOWN,index,until))

    # One prior snapshot per attempt for every call sharing this timestamp.
    for index,group in enumerate(groups):
        hist = s.histories[index]
        if not group or hist.last<0 or cut-hist.last>GAP:
            continue
        values = hist.estimate(cut,[q for _,q in group],s.notice)
        for (j,q),pair in zip(group,values,strict=True):
            if s.live.get(q.before)==index:
                reply = Answer(*pair,index,positions[j][1])
                answers[j] = reply
                if reply.main.bit_count()==1:
                    s.active[q.token] = reply
    s.pending = cut,issued,indices
    s.last = cut
    s.optimized += 1
    return tuple(answers)


class GroupReceiver(Receiver):
    """Use the unchanged receiver and error boundary, specializing one instance."""
    fast = NATIVE

    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        state = self._entry.state
        state.optimized = 0
        if self.fast:
            # Preserve the registered frames and histories. Never patch the class.
            state._issue = MethodType(_issue,state)

    @property
    def optimized(self):
        return self._entry.state.optimized
