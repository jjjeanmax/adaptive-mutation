"""Passive two-obligation observer. The closed-world interpretation is opt-in.

A service runs a job selected by one ticket. A product can subsequently
reach another obligation. Receipt identity and claimed cell are distinct
observations. The registration can itself be wrong. No action is authorised.
"""
from .evaluate import names, natural, require
from .relation import PHASES
from .task_live_object import mechanism


RULES = ('open', 'ticket', 'reported', 'sender', 'agreed')


def empty():
    return {name:list(PHASES) for name in RULES}


def before(t, left, right):
    return natural(t) and left <= t < right


def evaluate(key, data, begin, tick, ttl, *, exercise=False):
    """Report a set on every call. No access to later settlement or the plan."""
    result = empty()
    try:
        require(type(key) is list and len(key)==5 and names(key) and
                all(natural(x) for x in (begin,tick,ttl)) and begin < tick < begin+ttl, 'key')
        require(type(data) is dict and data['key']==key, 'binding')
        service = data['service']
        require(service['key']==key and names([service['ticket']]) and
                before(service['started'],begin,tick) and
                before(service['seen'],service['started'],tick), 'service scope')
        q = mechanism(key[3],service['work'])
        require(q in PHASES[1:], 'work')
        result = {name:['q0',q] for name in RULES}
        if exercise is not True:
            return result
        order, roster = data['order'], data['roster']
        require(order['key']==key and order['end']==begin+ttl and natural(order['end'])
                and before(order['signed'],begin,service['started'])
                and before(order['received'],order['signed'],service['started'])
                and type(roster) is dict and len(roster)==2 and names(list(roster))
                and names(list(roster.values())) and order['cell'] in roster.values(), 'order')
        proposals = data['offers']
        require(type(proposals) is list and len(proposals)==2
                and all(o['key']==key and before(o['seen'],order['received'],service['started'])
                        for o in proposals)
                and {o['sender'] for o in proposals}==set(roster)
                and names([o['ticket'] for o in proposals]), 'offers')
        origins = {o['ticket']:o['sender'] for o in proposals}
        def outcome(cell):
            return ['q0' if cell==order['cell'] else q]
        result['ticket'] = outcome(roster[origins[service['ticket']]])
        use = data.get('use')
        if use is None:
            return result
        require(use['key']==key and use['ticket']==service['ticket']
                and before(use['written'],service['seen'],tick)
                and before(use['seen'],use['written'],tick)
                and use['product']==service['work']['product']
                and tuple(map(type,use['product']))==tuple(map(type,service['work']['product'])),
                'no observation of this use')
        claimed = use['cell']
        observed = roster.get(use['sender'])
        if claimed in roster.values():
            result['reported'] = outcome(claimed)
        if observed is not None:
            result['sender'] = outcome(observed)
            if claimed==observed:
                result['agreed'] = outcome(observed)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        pass
    return result
