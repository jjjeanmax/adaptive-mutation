"""Permission evidence for an enrolled, live, single-node teaching receiver.

An access list is a fallible proxy for a task mandate. It cannot certify
autonomy or intent. Only the receiver supplies the kernel sender binding.
The rules do not block operations or authorize a defensive action.
"""
from time import monotonic_ns
from .evaluate import names, natural, require
from .task_live_object import ALL, mechanism

RULES = ('anchor','permission','joint','permission_only')


def assess(identity, target, local, anchor, grant, registered, arrived, tick, ttl):
    """Same task, epoch, transaction, enrolled process and actual destination."""
    out = {k:list(ALL) for k in RULES}
    try:
        require(names(identity) and len(identity)==5 and names([target]), 'identity')
        require(all(map(natural,(registered,arrived,tick,ttl))) and
                registered<=arrived<tick<registered+ttl,'clock')
        q = mechanism(identity[3],local)
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        return out
    pair = ['q0',q]
    if names([anchor]):
        out['anchor'] = ['q0' if target==anchor else q]
    else:
        out['anchor'] = pair
    out['permission'] = out['joint'] = pair
    if (type(grant) is not dict or set(grant)!={'identity','target','effective','seen','allowed'}
            or grant['identity']!=identity or grant['target']!=target
            or type(grant['allowed']) is not bool
            or not natural(grant['effective']) or grant['effective']!=registered
            or not natural(grant['seen']) or not arrived<=grant['seen']<tick):
        return out
    out['permission_only'] = ['q0'] if grant['allowed'] else list(ALL[1:])
    out['permission'] = ['q0' if grant['allowed'] else q]
    if out['permission']==out['anchor']:
        out['joint'] = out['permission']
    return out


def deliver(packet, identity, target, registered, ttl, *, active, clock=monotonic_ns):
    """Validate the decoded results at consumption, even after a slow calculation."""
    unknown = {k:list(ALL) for k in RULES}
    try:
        current = clock()
        if (active is not True or not names(identity) or len(identity)!=5
                or not names([target]) or packet['identity']!=identity or packet['target']!=target
                or not all(map(natural,(registered,ttl,packet['tick'],packet['finished'],current)))
                or not registered<=packet['tick']<=packet['finished']<=current<registered+ttl):
            return unknown
        answers = packet['answers']
        if type(answers) is not dict or set(answers)!=set(RULES):
            return unknown
        if not all(names(a) and a and set(a)<=set(ALL) for a in answers.values()):
            return unknown
        return {k:list(a) for k,a in answers.items()}
    except (KeyError,TypeError,AttributeError):
        return unknown
