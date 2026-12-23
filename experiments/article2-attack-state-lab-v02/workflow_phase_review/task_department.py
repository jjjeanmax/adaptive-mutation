"""Join a requester's department and a separately administered directory before use.

The two registration receipts check consistency of publication, not trust in
the publisher. Exercise roles describe the destination of a local posting.
"""
from .evaluate import names, natural, require
from .task_effect import stamp
from .task_need import read_evidence
from .task_verified_use import estimate as original, still_current

SCOPE = {'key', 'part', 'path', 'accounts'}
ERRORS = (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError)


def resolve(data, authority, *, receipts):
    doc = data['assignment']
    directory, request = authority['register'], authority['request']
    for row, field, seal in ((directory, 'bindings', 'register_hash'),
                             (request, 'department', 'request_hash')):
        require(type(row) is dict and set(row) == SCOPE | {'at', field}
                and all(stamp(row[k]) == stamp(doc[k]) for k in SCOPE)
                and natural(row['at']), 'wrong_scope')
        if receipts:
            require(stamp(row) == authority[seal], 'changed_publication')
    require(data['begin'] <= directory['at'] < request['at'] < doc['at'], 'late_request')
    links = directory['bindings']
    require(type(links) is list and len(links) == 2
            and all(type(pair) is list and len(pair) == 2 for pair in links)
            and names([links[0][0], links[1][0], *doc['accounts']])
            and {pair[1] for pair in links} == set(doc['accounts']), 'not_bijective')
    return dict(links)[request['department']]


def unanimous(data, review, need, tick):
    votes = read_evidence(data, need, tick)
    account = review['doc']['allowed']
    require(votes == [account, account] and data['assignment']['allowed'] == account,
            'directions_disagree')
    missing, = (target - avail for a, avail, target in need['plan']['stock'] if a == account)
    require(need['hold']['units'] == missing, 'amounts_disagree')
    return account


def estimate(data, review, effect, need, authority, tick, *, exercise=False, raw=False):
    default = original(data, review, effect, tick)
    if default['reason'] != 'purpose_not_established' or exercise is not True:
        return default
    try:
        require(type(authority) is dict and set(authority) == {
                    'register', 'request', 'register_hash', 'request_hash', 'at'}
                and natural(authority['at'])
                and effect['at'] <= need['at'] <= authority['at'] <= review['at'] < tick,
                'reading_order')
        read_evidence(data, need, tick)  # includes the hold withdrawal
        changed = {a for a, units in effect['effects'] if units}
        if not changed:
            return dict(default, reason='zero_effect')
        try:
            account = resolve(data, authority, receipts=not raw)
            route = 'unchecked' if raw else 'registered'
        except ERRORS:
            if raw:
                return dict(default, reason='no_binding')
            account = unanimous(data, review, need, tick)
            route = 'derived_only'
        return dict(default, phases=['q0' if changed == {account} else default['phases'][1]],
                    reason=route)
    except ERRORS:
        return dict(default, reason='unconfirmed')


def usable(data, review, effect, need, authority, answer, received, last, final_need,
           final_authority, use):
    """Receipt-time decisions are immutable. Recheck sources at recorded consumption."""
    try:
        tick = answer['tick']
        baseline = original(data, review, effect, tick, exercise=True)
        return (len(answer['phases']) == 1
                and stamp(answer) == stamp(estimate(data, review, effect, need, authority,
                                                   tick, exercise=True))
                and still_current(data, review, effect, baseline, received, last, use)
                and natural(final_need['at']) and natural(final_authority['at'])
                and received <= final_need['at'] <= final_authority['at'] <= last['at'] < use
                and stamp(dict(need, at=final_need['at'])) == stamp(final_need)
                and stamp(dict(authority, at=final_authority['at'])) == stamp(final_authority))
    except ERRORS:
        return False
