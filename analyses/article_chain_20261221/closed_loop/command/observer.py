"""Passive experiment. The observed condition is delivery outside a delegated set.
It has no authority to classify a real incident or trigger an intervention.
"""
from uuid import UUID

from estimate import classify, MS, PHASES
from fixture import check

ARMS = ('box', 'order', 'origin', 'recipient', 'joint')
DEADLINE = 250 * MS
CHANNELS = (('source', 'order'), ('recorder', 'launch'), ('service', 'start'), ('recorder', 'reserve'))
FIELDS = {'approved', 'escrow', 'sent', 'queue', 'allowed', 'present', 'registered',
          'box', 'target', 'service'}


def identifier(x):
    return type(x) is str and UUID(hex=x).version == 4 and UUID(hex=x).hex == x


def validate(who, stamps, tick, facts):
    check(set(who) == {'session', 'task', 'operation'} and len(set(who.values())) == 3)
    check(all(map(identifier, who.values())) and type(tick) is int)
    keys = set()
    previous = 0
    for (peer, kind), record in zip(CHANNELS, stamps, strict=True):
        check((peer, kind) == (record['peer'], record['kind']) and record['identity'] == who)
        key = record['ticket']
        check(identifier(key) and key not in keys and key == record['echo'])
        keys.add(key)
        check(type(record['arrived']) is type(record['sent']) is int
              and previous <= record['sent'] <= record['arrived'] < tick
              and tick - record['sent'] < DEADLINE)
        previous = record['arrived']
    check(set(facts) == FIELDS and facts['registered'] == facts['box'] == facts['target']
          and identifier(facts['box']))
    for k in ('allowed', 'present'):
        slots = facts[k]
        check(type(slots) is list and len(slots) == len(set(slots)) == 2 and all(map(identifier, slots)))
    references = {facts[k] for k in ('approved','escrow','sent','queue') if facts[k] is not None}
    check(all(map(identifier, references)) and len(references) <= 2)
    identifiers = {*who.values(), facts['box']}
    check(len(identifiers) == 4 and not identifiers.intersection(references))
    check(not (set(facts['allowed']) | set(facts['present'])).intersection(identifiers | references))
    code, = classify(who['operation'], facts['service'])
    check(code in PHASES[1:])
    return code


def estimate(who, stamps, tick, facts):
    try:
        code = validate(who, stamps, tick, facts)
        allowed, backup, sent, queue = (facts[k] for k in ('approved','escrow','sent','queue'))
        authorized = set(facts['allowed']) == set(facts['present'])
        simple = None if None in (allowed, queue) else allowed == queue
        if allowed != backup or sent != queue:
            reason, linked = 'conflict', None
        elif None in (allowed, queue):
            reason, linked = 'missing', None
        else:
            reason, linked = 'corroborated', simple
        common = linked if linked == authorized else None
        if linked is not None and common is None:
            reason = 'different_use'
        def candidates(match):
            if match is None:
                return ['q0', code]
            return ['q0'] if match else [code]
        return dict(mechanism=code, reason=reason,
                    phases={k:candidates(v) for k,v in zip(
                        ARMS, (True, simple, linked, authorized, common), strict=True)})
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError):
        return dict(mechanism=None, reason='invalid', phases={k:list(PHASES) for k in ARMS})
