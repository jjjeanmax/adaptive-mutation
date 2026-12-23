"""Passive activity check against two pre-enrolled read-only sources.

Only the closed fixture maps a mismatch to a mechanism role. Neither a
mismatch nor missing evidence is sufficient to attribute a real incident.
"""
from .evaluate import natural, require
from .task_pool import ALL, valid_key
from .task_effect import LIMIT, estimate as prior, quantity, stamp
from .task_live_object import mechanism


def checked(data, review, tick):
    """The owner is authoritative for allowed, never for what was consumed."""
    require(type(review) is dict and set(review) == {'doc','at','revoked'}
            and natural(review['at']) and data['arrived'] <= review['at'] < tick
            and review['revoked'] is False, 'unavailable_order')
    doc = review['doc']
    supplied = data['assignment']
    require(type(doc) is dict and type(supplied) is dict
            and doc.keys() == supplied.keys() and 'allowed' in doc
            and stamp(dict(supplied, allowed=doc['allowed'])) == stamp(doc),
            'foreign_or_old_order')
    corrected = dict(data, assignment=doc)
    verified = prior(corrected, tick)
    require(verified['reason'] == 'purpose_not_established', 'invalid_scope')
    return corrected


def effective_data(data, review, effect, tick):
    """Validate both reads on the same local monotonic clock before projecting."""
    corrected = checked(data, review, tick)
    doc = corrected['assignment']
    event = effect
    require(type(event) is dict and set(event) == {
        'key','part','at','path','receipt','payload','effects'}
        and valid_key(event['key']) and event['key'] == data['key']
        and type(event['part']) is int and event['part'] == data['part']
        and event['receipt'] == doc['receipt'] and event['path'] == doc['path']
        and event['payload'] == stamp(data['work'])
        and natural(event['at']) and data['arrived'] <= event['at'] <= review['at'] < tick,
        'unavailable_effect')
    entries = event['effects']
    amount = quantity(data['work'], data['part'])
    require(type(entries) is list and len(entries) == 2
            and all(type(z) is list and len(z) == 2 and natural(z[1])
                    and z[1] in (0, amount) for z in entries)
            and sorted(z[0] for z in entries) == sorted(doc['accounts']), 'invalid_delta')
    # Both submitted copies may be wrong. Only use the direct receiver read.
    return dict(corrected, pointer=None, reread=event, arrived=review['at'])


def estimate(data, review, effect, tick, *, exercise=False):
    default = dict(tick=tick, phases=list(ALL), reason='invalid',
                   automatic_defender_action_authorized=False)
    try:
        require(type(data) is dict and valid_key(data['key']) and natural(tick)
                and natural(data['begin']) and natural(data['arrived'])
                and data['begin'] <= data['arrived'] < tick < data['begin'] + LIMIT, 'time')
        kind = mechanism(data['key'][3], data['work'])
        require(kind in ALL[1:] and (kind != 'q4' or data['work']['channel'] == data['key'][3]),
                'unknown_step')
        default.update(phases=['q0',kind], reason='unconfirmed')
        verified = effective_data(data, review, effect, tick)
        if exercise is not True:
            default['reason'] = 'purpose_not_established'
            return default
        touched = {a for a, units in effect['effects'] if units}
        if not touched:
            default['reason'] = 'zero_effect'
            return default
        match = touched == {verified['assignment']['allowed']}
        default.update(phases=['q0'] if match else [kind], reason='agreed' if match else 'other')
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        pass
    return default


def still_current(data, review, effect, answer, received, last, now):
    """One-use read at the consumer, not a lease for future action."""
    try:
        tick = answer['tick']
        return (natural(received) and natural(now) and natural(tick)
                and tick <= received <= last['at'] < now < data['begin'] + LIMIT
                and natural(last['at']) and set(last) == {'at','doc','revoked'}
                and last['revoked'] is False and stamp(last['doc']) == stamp(review['doc'])
                and answer == estimate(data, review, effect, tick, exercise=True)
                and len(answer['phases']) == 1)
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        return False
