"""Passive diagnostic for two binary inputs of an enrolled, side-effect-free gate.

Only the exercise defines single-source control in terms of hidden task roles.
Never evaluate user programs, replay a real action or grant authority here.
"""
from .evaluate import names, natural
from .relation import PHASES
from .task_live_object import mechanism


RULES = ('open','marker','dependency','mandate')
SEQUENCE = ((1,1),(0,1),(1,0),(0,0),(1,1))


def exclusive(samples, start, tick):
    """Classify a complete truth table, including an initial and a final replay."""
    if (not natural(start) or not natural(tick) or type(samples) is not list
            or len(samples)!=len(SEQUENCE)):
        return None
    outputs = []
    last = start
    for row,(a,b) in zip(samples,SEQUENCE):
        if (type(row) is not list or len(row)!=4 or not all(type(x) is int for x in row)
                or row[:2]!=[a,b] or row[2] not in (0,1) or not last<row[3]<tick):
            return None
        outputs.append(row[2])
        last = row[3]
    return {(1,0,1,0,1):'owner',(1,1,0,0,1):'external'}.get(tuple(outputs))


def current(doc, key, start, tick):
    if (type(doc) is not dict or set(doc)!={'key','delegated','signed','received','end'}
            or doc['key']!=key or type(doc['delegated']) is not bool
            or not all(natural(doc[t]) for t in ('signed','received','end'))
            or not doc['signed']<=doc['received']<start<tick<doc['end']):
        return None
    return doc['delegated']


def estimate(key, report, order, mark, begin, tick, ttl):
    """One result for each policy, no narrowing from missing evidence."""
    result = {k:list(PHASES) for k in RULES}
    try:
        if (type(key) is not list or len(key)!=7 or not names(key)
                or not all(natural(v) for v in (begin,tick,ttl)) or not begin<tick<begin+ttl
                or type(report) is not dict or set(report)!={'key','start','seen','work','samples'}
                or report['key']!=key or not natural(report['start']) or not natural(report['seen'])
                or not begin<report['start']<report['seen']<tick):
            return result
        q = mechanism(key[3],report['work'])
        if q not in PHASES[1:]:
            return result
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        return result
    result = {k:['q0',q] for k in RULES}
    if type(mark) is bool:
        result['marker'] = [q if mark else 'q0']
    source = exclusive(report['samples'],report['start'],report['seen'])
    if source is not None:
        result['dependency'] = [q if source=='external' else 'q0']
        passed = current(order,key,report['start'],tick)
        if passed is not None and order['signed']>=begin and order['end']==begin+ttl:
            result['mandate'] = [q if source=='external' and not passed else 'q0']
    return result
